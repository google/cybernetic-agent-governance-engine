# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Verification tests for PR 4a externalized per-region runtime metadata."""

from __future__ import annotations

import copy
import json
import logging
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from jsonschema import Draft202012Validator

from src.gateway.governance.jurisdiction import catalog as cat_mod
from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    compute_content_tree_sha256,
    compute_manifest_sha256,
    load_catalog,
    load_runtime_metadata,
    load_runtime_metadata_optional,
    resolve_logical_artifact,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_SCHEMA_PATH = REPO_ROOT / "schemas" / "jurisdiction_runtime.schema.json"


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _in_tree_catalog_entry(base_catalog: dict, region: str = "US_FED") -> dict:
    """Return a clean in_tree catalog entry even after US_FED relocates to package."""
    entry = copy.deepcopy(base_catalog["jurisdictions"][region])
    for pkg_key in (
        "kind",
        "distribution",
        "version",
        "content_tree_sha256",
        "artifacts",
    ):
        entry.pop(pkg_key, None)
    entry["origin"] = "in_tree"
    entry["trust_tier"] = "core"
    entry["attestation"] = {
        "mode": "in_tree_git",
        "trust_anchor_ref": None,
        "evidence_basis": "mixed",
    }
    return entry


def test_live_runtime_metadata_validates_against_schema() -> None:
    from src.gateway.governance.jurisdiction.catalog import resolve_artifact

    schema = json.loads(RUNTIME_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    cat = load_catalog()
    for region, entry in cat.jurisdictions.items():
        assert (
            entry.runtime_metadata_path == f"config/jurisdictions/{region}_RUNTIME.json"
        )
        raw = json.loads(
            resolve_artifact(region, entry.runtime_metadata_path).read_text(
                encoding="utf-8"
            )
        )
        validator.validate(raw)
        loaded = load_runtime_metadata(region)
        assert loaded.region == region


def test_runtime_metadata_fails_closed_on_malformed_or_unlisted_package_artifact(
    tmp_path: Path,
) -> None:
    sample = json.loads(
        resolve_logical_artifact(
            "config/jurisdictions/US_FED_RUNTIME.json", repo_root=REPO_ROOT
        ).read_text(encoding="utf-8")
    )
    bad_region = copy.deepcopy(sample)
    bad_region["region"] = "EU_ECB"
    bad_path = _write_json(
        tmp_path / "config" / "jurisdictions" / "US_FED_RUNTIME.json", bad_region
    )

    base_catalog = json.loads(
        (REPO_ROOT / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    us_in_tree = _in_tree_catalog_entry(base_catalog, "US_FED")
    cat_path = _write_json(
        tmp_path / "config" / "jurisdictions.json",
        {
            "schema_version": "cage-jurisdictions/1",
            "manifest_sha256": compute_manifest_sha256({"US_FED": us_in_tree}),
            "jurisdictions": {"US_FED": us_in_tree},
        },
    )
    with pytest.raises(JurisdictionCatalogError, match="region mismatch"):
        load_runtime_metadata("US_FED", catalog_path=cat_path, repo_root=tmp_path)

    bad_bool_sla = copy.deepcopy(sample)
    bad_bool_sla["compliance_bridge"]["sla_seconds"]["SC-8"] = True
    bad_path.write_text(json.dumps(bad_bool_sla), encoding="utf-8")
    with pytest.raises(JurisdictionCatalogError, match="invalid SLA target"):
        load_runtime_metadata("US_FED", catalog_path=cat_path, repo_root=tmp_path)

    # Package entry declaring runtime_metadata_path not in artifacts[] must fail at load_catalog()
    pkg_dir = tmp_path / "site" / "cage_pkg"
    (pkg_dir / "data").mkdir(parents=True)
    (pkg_dir / "data" / "other.json").write_text("{}\n", encoding="utf-8")
    pkg_entry = {
        **copy.deepcopy(base_catalog["jurisdictions"]["APAC_MAS"]),
        "origin": "package",
        "kind": "data",
        "trust_tier": "first_party_pinned",
        "distribution": "cage-pkg",
        "version": "0.1.0",
        "content_tree_sha256": compute_content_tree_sha256(pkg_dir),
        "artifacts": [{"logical": "config/other.json", "resource": "data/other.json"}],
    }
    bad_pkg_cat = _write_json(
        tmp_path / "bad_pkg.json",
        {
            "schema_version": "cage-jurisdictions/1",
            "manifest_sha256": compute_manifest_sha256({"APAC_MAS": pkg_entry}),
            "jurisdictions": {"APAC_MAS": pkg_entry},
        },
    )
    with pytest.raises(JurisdictionCatalogError, match="absent from artifacts"):
        load_catalog(bad_pkg_cat)
    assert load_runtime_metadata_optional("LOCAL") is None


def test_registry_resolves_catalog_obligation_factory_without_code_edits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.gateway.governance.jurisdiction import registry

    assert {"US_FED", "EU_ECB", "APAC_MAS"} <= set(registry.JURISDICTIONS.keys())
    with pytest.raises(ValueError, match="no jurisdiction entry"):
        registry.resolve_jurisdiction("LOCAL")

    # Add synthetic data-only region ZZ_SYNTH using obligation_factory='none'
    base_catalog = json.loads(
        (REPO_ROOT / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    zz_entry = {
        **_in_tree_catalog_entry(base_catalog, "US_FED"),
        "framework_key": "ZZ_SYNTH_FW",
        "obligation_factory": "none",
        "runtime_metadata_path": "config/jurisdictions/ZZ_SYNTH_RUNTIME.json",
    }
    synth_cat_path = _write_json(
        tmp_path / "config" / "jurisdictions.json",
        {
            "schema_version": "cage-jurisdictions/1",
            "manifest_sha256": compute_manifest_sha256({"ZZ_SYNTH": zz_entry}),
            "jurisdictions": {"ZZ_SYNTH": zz_entry},
        },
    )
    monkeypatch.setattr(cat_mod, "DEFAULT_CATALOG_PATH", synth_cat_path)
    contrib = registry.resolve_jurisdiction("ZZ_SYNTH")
    assert contrib.region == "ZZ_SYNTH"
    assert contrib.tiers == ()


def test_refactored_runtime_readers_preserve_exact_regional_behavior(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from src.compliance_bridge.cmek_guard import validate_cmek_configuration
    from src.compliance_bridge.governance_webhook import WebhookRegistry
    from src.compliance_bridge.types import (
        FRAMEWORK_CONTROLS,
        SUPPORTED_CONTROLS,
        get_control_meta,
        get_iso_control_map,
        get_sla_seconds,
    )
    from src.gateway.governance.iso_control import stamp_iso_control
    from src.gateway.governance.uca_logger import UCALogger
    from src.gateway.infrastructure.privacy import scrub_pii

    # iso_control + types parity
    for region, expected_attr, expected_val in (
        ("US_FED", "cage.nist_control", "AU-12"),
        ("EU_ECB", "cage.eu_ai_act_control", "Art. 12 (Record-Keeping)"),
        ("APAC_MAS", "cage.mas_feat_control", "MAS Notice 655 §4.3 (Audit Logging)"),
    ):
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", region)
        span = MagicMock()
        stamp_iso_control(span=span, ingress_stage=2, control="A.5.3", outcome="PASS")
        attrs = {c.args[0]: c.args[1] for c in span.set_attribute.call_args_list}
        assert attrs[expected_attr] == expected_val

    assert get_iso_control_map("US_FED")["stpa_compile"] == "SA-11"
    assert "stpa_compile" not in get_iso_control_map("EU_ECB")
    assert "stpa_compile" not in get_iso_control_map("LOCAL")
    assert "SA-11" in get_control_meta("US_FED")
    assert "Article 12" in get_control_meta("EU_ECB")
    assert "MAS-FEAT-1" in get_control_meta("APAC_MAS")
    assert "SA-11" not in get_control_meta("LOCAL")
    assert get_sla_seconds("EU_ECB")["Article 12"] == 14400
    assert "SC-8" not in get_sla_seconds("EU_ECB")
    assert "SA-11" in SUPPORTED_CONTROLS and "SA-11" in FRAMEWORK_CONTROLS["fedramp"]

    # cmek_guard citations (permissive skip unset vs explicit region resolution)
    monkeypatch.setenv("CAGE_ENV", "dev")
    monkeypatch.delenv("CMEK_CHECK_DISABLED", raising=False)
    monkeypatch.setenv(
        "CMEK_KEY_RESOURCE_NAME",
        "projects/p/locations/europe-west1/keyRings/r/cryptoKeys/k",
    )
    res_eu = validate_cmek_configuration(region="EU_ECB")
    assert (
        res_eu["regulatory_citation"]
        == "GDPR Art. 32 (encryption of personal data at rest)"
    )
    res_unk = validate_cmek_configuration(region="LOCAL")
    assert (
        res_unk["regulatory_citation"]
        == "ISO 42001 A.8.4 (AI system operation controls)"
    )

    # privacy erasure audit logs
    with caplog.at_level(logging.INFO):
        caplog.clear()
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
        scrub_pii("alice@example.com", emit_jurisdiction_audit=True)
        assert any("GDPR Art. 17" in rec.message for rec in caplog.records)

        caplog.clear()
        scrub_pii("iban DE89370400440532013000", emit_jurisdiction_audit=True)
        assert any(
            "GDPR Art. 17" in rec.message and "IBAN" in rec.message
            for rec in caplog.records
        )

        caplog.clear()
        scrub_pii("enc YWxpY2VAZXhhbXBsZS5jb20=", emit_jurisdiction_audit=True)
        assert any(
            "GDPR Art. 17" in rec.message and "ENCODED_PII" in rec.message
            for rec in caplog.records
        )

        caplog.clear()
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        scrub_pii("alice@example.com", emit_jurisdiction_audit=True)
        assert not any("PII erasure audit" in rec.message for rec in caplog.records)

    # uca_logger permissive bucket lookup via worm_bucket_env_var
    monkeypatch.setenv("CAGE_ENV", "dev")
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
    monkeypatch.setenv("OSCAL_S3_BUCKET_EU_ECB", "worm-test-eu-bucket")
    monkeypatch.delenv("EVIDENCE_COLD_STORE_BUCKET", raising=False)
    assert (
        UCALogger(
            signer=None,
            redis_client=None,
            bucket="",
            pii_sanitizer=None,
            test_mode=True,
        )._get_worm_bucket()
        == "worm-test-eu-bucket"
    )

    # governance_webhook enforces narrowed runtime region suffixes in enforcing mode
    monkeypatch.setenv("CAGE_ENV", "production")
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
    reg = WebhookRegistry()
    reg._check_region_guard("https://hook.europe-west1.run.app/events")
    with pytest.raises(ValueError, match="violates region guard"):
        reg._check_region_guard("https://hook.us-central1.run.app/events")


def test_runtime_cold_store_and_webhook_strict_subset_mutations(
    tmp_path: Path,
) -> None:
    """Packaged APAC_MAS cold_store vs webhook_residency enforces strict subset and fails closed on mutations."""
    from src.gateway.governance.evidence.residency import get_regional_rule

    apac_meta = load_runtime_metadata("APAC_MAS")
    assert apac_meta.cold_store is not None
    assert apac_meta.cold_store.env_var == "EVIDENCE_COLD_STORE_BUCKET_APAC"
    assert set(apac_meta.webhook_allowed_region_suffixes) == {
        "asia-southeast1",
        "asia-southeast2",
    }
    assert set(apac_meta.cold_store.allowed_locations) == {
        "asia-southeast1",
        "asia-southeast2",
        "asia-east1",
        "ap-southeast-1",
        "ap-southeast-2",
    }
    eu_meta = load_runtime_metadata("EU_ECB")
    assert eu_meta.cold_store is not None
    assert eu_meta.cold_store.env_var == "EVIDENCE_COLD_STORE_BUCKET_EU"
    assert set(eu_meta.webhook_allowed_region_suffixes) == {
        "europe-west1",
        "europe-west3",
        "europe-west4",
    }
    assert set(eu_meta.cold_store.allowed_locations) == {
        "europe-west1",
        "europe-west3",
        "europe-west4",
        "europe-central2",
        "eu-central-1",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
    }
    us_meta = load_runtime_metadata("US_FED")
    assert us_meta.cold_store is not None
    assert us_meta.cold_store.env_var == "EVIDENCE_COLD_STORE_BUCKET_US"
    assert set(us_meta.webhook_allowed_region_suffixes) == {
        "us-central1",
        "us-east1",
        "us-east4",
        "us-west1",
    }
    assert set(us_meta.cold_store.allowed_locations) == {
        "us-central1",
        "us-east1",
        "us-east4",
        "us-west1",
        "us-west2",
        "us-west3",
        "us-west4",
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
    }
    base_cat = json.loads(
        (REPO_ROOT / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    for region, entry in base_cat["jurisdictions"].items():
        meta = load_runtime_metadata(region)
        rule = get_regional_rule(region)
        if entry["origin"] == "in_tree":
            assert meta.cold_store is None
            assert set(meta.webhook_allowed_region_suffixes) < set(
                rule.allowed_locations
            )
        else:
            assert meta.cold_store is not None
            assert set(meta.webhook_allowed_region_suffixes) < set(
                meta.cold_store.allowed_locations
            )
            assert rule.allowed_locations == meta.cold_store.allowed_locations
    assert set(apac_meta.webhook_allowed_region_suffixes) < set(
        apac_meta.cold_store.allowed_locations
    )

    # Plant mutations on a staged package runtime metadata file
    base_rt_path = resolve_logical_artifact(
        "config/jurisdictions/APAC_MAS_RUNTIME.json", repo_root=REPO_ROOT
    )
    base_rt = json.loads(base_rt_path.read_text(encoding="utf-8"))

    def _stage_and_load(mutated_rt: dict) -> None:
        sub = tmp_path / "case"
        if sub.exists():
            import shutil

            shutil.rmtree(sub)
        rt_dst = sub / "config" / "jurisdictions" / "APAC_MAS_RUNTIME.json"
        _write_json(rt_dst, mutated_rt)
        in_tree_entry = _in_tree_catalog_entry(base_cat, "US_FED")
        in_tree_entry["framework_key"] = "MAS_FEAT"
        in_tree_entry["runtime_metadata_path"] = (
            "config/jurisdictions/APAC_MAS_RUNTIME.json"
        )
        cat_file = _write_json(
            sub / "config" / "jurisdictions.json",
            {
                "schema_version": "cage-jurisdictions/1",
                "manifest_sha256": compute_manifest_sha256({"APAC_MAS": in_tree_entry}),
                "jurisdictions": {"APAC_MAS": in_tree_entry},
            },
        )
        cat_mod._RUNTIME_METADATA_CACHE.clear()
        load_runtime_metadata("APAC_MAS", catalog_path=cat_file, repo_root=sub)

    # 1. Widen webhook to match cold_store (all 5 locations)
    widened = copy.deepcopy(base_rt)
    widened["webhook_residency"]["allowed_region_suffixes"] = list(
        widened["evidence"]["cold_store"]["allowed_locations"]
    )
    with pytest.raises(JurisdictionCatalogError, match="strictly narrower"):
        _stage_and_load(widened)

    # 2. Inverse mutation: narrow cold_store to match webhook
    narrowed_cold = copy.deepcopy(base_rt)
    narrowed_cold["evidence"]["cold_store"]["allowed_locations"] = list(
        narrowed_cold["webhook_residency"]["allowed_region_suffixes"]
    )
    with pytest.raises(JurisdictionCatalogError, match="strictly narrower"):
        _stage_and_load(narrowed_cold)

    # 3. Disjoint suffix of smaller cardinality (len 2 < 5)
    disjoint = copy.deepcopy(base_rt)
    disjoint["webhook_residency"]["allowed_region_suffixes"] = [
        "asia-southeast1",
        "us-central1",
    ]
    with pytest.raises(
        JurisdictionCatalogError, match="outside evidence.cold_store.allowed_locations"
    ):
        _stage_and_load(disjoint)
