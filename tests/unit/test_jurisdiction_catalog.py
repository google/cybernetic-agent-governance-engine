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

"""Unit tests for ``src/gateway/governance/jurisdiction/catalog.py`` and D2 schema."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from src.gateway.governance.jurisdiction.catalog import (
    EXPECTED_MANIFEST_ENV_VAR,
    JurisdictionCatalogError,
    compute_content_tree_sha256,
    compute_manifest_sha256,
    framework_keys_by_region,
    load_catalog,
    resolve_artifact,
    resolve_framework_mapping,
    resolve_in_tree_artifact,
    verify_package_entry,
    verify_single_posture_startup,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG_PATH = REPO_ROOT / "config" / "jurisdictions.json"
SCHEMA_PATH = REPO_ROOT / "schemas" / "jurisdictions.schema.json"


def _base_in_tree_entry(framework_key: str = "NIST") -> dict[str, Any]:
    return {
        "origin": "in_tree",
        "trust_tier": "core",
        "framework_key": framework_key,
        "target_governing_version": "cage-policy-2.1.0",
        "provenance": {
            "author": "cage-maintainers",
            "publisher": "cage-maintainers",
            "maintainer_standing": "first_party",
        },
        "attestation": {
            "mode": "in_tree_git",
            "trust_anchor_ref": None,
            "evidence_basis": "mixed",
        },
        "endorsement": {
            "level": "reference_only",
            "legal_warranty": False,
        },
    }


def _wrap_catalog(jurisdictions: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": "cage-jurisdictions/1",
        "manifest_sha256": compute_manifest_sha256(jurisdictions),
        "jurisdictions": jurisdictions,
    }


def _write_json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def test_live_catalog_validates_against_d2_schema_and_all_regions_in_tree() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(raw)

    catalog = load_catalog(CATALOG_PATH)
    assert frozenset({"US_FED", "EU_ECB", "APAC_MAS"}) <= catalog.supported_regions
    for entry in catalog.jurisdictions.values():
        expected_tier = "core" if entry.origin == "in_tree" else "first_party_pinned"
        assert entry.trust_tier == expected_tier
        assert entry.endorsement.level == "reference_only"
        assert entry.endorsement.legal_warranty is False
        assert entry.provenance.maintainer_standing == "first_party"


def test_catalog_enumerated_malformed_cases_produce_distinct_readable_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every malformed startup case must fail closed with a distinct readable error."""
    messages: dict[str, str] = {}

    # 1. Missing file
    missing = tmp_path / "missing.json"
    with pytest.raises(JurisdictionCatalogError) as exc_missing:
        load_catalog(missing)
    messages["missing"] = str(exc_missing.value)
    assert "not found" in messages["missing"]

    # 2. Unreadable file (simulated PermissionError via read_text, plus directory check)
    unreadable_dir = tmp_path / "dir_not_file.json"
    unreadable_dir.mkdir()
    with pytest.raises(JurisdictionCatalogError) as exc_dir:
        load_catalog(unreadable_dir)
    assert "directory" in str(exc_dir.value)

    unreadable_file = tmp_path / "unreadable.json"
    unreadable_file.write_text("{}", encoding="utf-8")

    def _raise_perm(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == unreadable_file:
            raise PermissionError("Permission denied")
        return original_read_text(self, *args, **kwargs)

    original_read_text = Path.read_text
    monkeypatch.setattr(Path, "read_text", _raise_perm)
    with pytest.raises(JurisdictionCatalogError) as exc_unreadable:
        load_catalog(unreadable_file)
    monkeypatch.undo()
    messages["unreadable"] = str(exc_unreadable.value)
    assert "unreadable" in messages["unreadable"]

    # 3. Non-JSON content
    non_json = tmp_path / "non_json.json"
    non_json.write_text("{not: valid json", encoding="utf-8")
    with pytest.raises(JurisdictionCatalogError) as exc_non_json:
        load_catalog(non_json)
    messages["non_json"] = str(exc_non_json.value)
    assert "invalid JSON" in messages["non_json"]

    # 4. Valid JSON failing schema (e.g. missing separated D2 provenance/endorsement)
    bad_schema_data = _wrap_catalog({"US_FED": _base_in_tree_entry()})
    del bad_schema_data["jurisdictions"]["US_FED"]["provenance"]
    bad_schema_data["manifest_sha256"] = compute_manifest_sha256(
        bad_schema_data["jurisdictions"]
    )
    bad_schema = _write_json(tmp_path / "bad_schema.json", bad_schema_data)
    with pytest.raises(JurisdictionCatalogError) as exc_schema:
        load_catalog(bad_schema)
    messages["bad_schema"] = str(exc_schema.value)
    assert "missing required keys" in messages["bad_schema"]

    # 5. Empty regions / jurisdictions map
    empty_regions = _write_json(tmp_path / "empty_regions.json", _wrap_catalog({}))
    with pytest.raises(JurisdictionCatalogError) as exc_empty:
        load_catalog(empty_regions)
    messages["empty_regions"] = str(exc_empty.value)
    assert "zero regions declared" in messages["empty_regions"]

    # 6. Region key failing ^[A-Z][A-Z0-9_]+$
    for bad_key in ("us_fed", "EU-ECB", "1REG", "X"):
        bad_key_path = _write_json(
            tmp_path / f"bad_key_{bad_key}.json",
            _wrap_catalog({bad_key: _base_in_tree_entry()}),
        )
        with pytest.raises(JurisdictionCatalogError) as exc_bad_key:
            load_catalog(bad_key_path)
        assert "^[A-Z][A-Z0-9_]+$" in str(exc_bad_key.value)
    messages["bad_region_key"] = str(exc_bad_key.value)

    assert len(set(messages.values())) == len(messages)


def test_catalog_enforces_external_data_only_tier_and_disclosure_defects(
    tmp_path: Path,
) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)

    ext_base = {
        "origin": "package",
        "trust_tier": "external",
        "kind": "data",
        "distribution": "cage-jurisdiction-external",
        "version": "0.1.0",
        "content_tree_sha256": "0" * 64,
        "framework_key": "MAS_FEAT",
        "target_governing_version": "cage-policy-2.1.0",
        "warrant_policy": "mandatory_all_overrides",
        "obligation_factory": "none",
        "artifacts": [{"logical": "config/x.json", "resource": "data/x.json"}],
        "provenance": {
            "author": "partner-org",
            "publisher": "partner-publisher",
            "maintainer_standing": "partner",
        },
        "attestation": {
            "mode": "signed_manifest",
            "trust_anchor_ref": "sha256:" + ("a" * 64),
            "evidence_basis": "primary",
        },
        "endorsement": {
            "level": "unendorsed_third_party",
            "legal_warranty": False,
        },
    }
    ext_valid_raw = _wrap_catalog({"APAC_MAS": ext_base})
    validator.validate(ext_valid_raw)
    ext_valid_path = _write_json(tmp_path / "ext_valid.json", ext_valid_raw)
    loaded = load_catalog(ext_valid_path)
    disclosure = loaded.entry_for("APAC_MAS").to_disclosure_dict()
    assert disclosure["trust_tier"] == "external"
    assert disclosure["kind"] == "data"
    assert disclosure["warrant_policy"] == "mandatory_all_overrides"
    assert disclosure["endorsement"] == {
        "level": "unendorsed_third_party",
        "legal_warranty": False,
    }
    assert disclosure["provenance"]["maintainer_standing"] == "partner"

    # external + kind="spi" MUST remain refused until out-of-process runner exists.
    ext_spi = {**copy.deepcopy(ext_base), "kind": "spi"}
    ext_spi_path = _write_json(
        tmp_path / "ext_spi.json", _wrap_catalog({"APAC_MAS": ext_spi})
    )
    with pytest.raises(JurisdictionCatalogError, match="kind='data'"):
        load_catalog(ext_spi_path)

    # external + non-"none" obligation_factory or missing/permissive warrant_policy fails closed.
    ext_factory = {**copy.deepcopy(ext_base), "obligation_factory": "eu_ai_act"}
    with pytest.raises(JurisdictionCatalogError, match="obligation_factory"):
        load_catalog(
            _write_json(
                tmp_path / "ext_factory.json", _wrap_catalog({"APAC_MAS": ext_factory})
            )
        )

    ext_per_norm = {**copy.deepcopy(ext_base), "warrant_policy": "per_norm_declaration"}
    with pytest.raises(JurisdictionCatalogError, match="mandatory_all_overrides"):
        load_catalog(
            _write_json(
                tmp_path / "ext_per_norm.json",
                _wrap_catalog({"APAC_MAS": ext_per_norm}),
            )
        )

    ext_no_policy = copy.deepcopy(ext_base)
    del ext_no_policy["warrant_policy"]
    with pytest.raises(JurisdictionCatalogError, match="mandatory_all_overrides"):
        load_catalog(
            _write_json(
                tmp_path / "ext_no_policy.json",
                _wrap_catalog({"APAC_MAS": ext_no_policy}),
            )
        )

    # Schema validator rejects external+spi and external+legal_warranty=true too.
    from jsonschema import ValidationError as JsonSchemaValidationError

    with pytest.raises(JsonSchemaValidationError):
        validator.validate(_wrap_catalog({"APAC_MAS": ext_spi}))
    ext_warranty = copy.deepcopy(ext_base)
    ext_warranty["endorsement"]["legal_warranty"] = True
    ext_warranty["endorsement"]["level"] = "maintainer_curated"
    with pytest.raises(JsonSchemaValidationError):
        validator.validate(_wrap_catalog({"APAC_MAS": ext_warranty}))
    with pytest.raises(JurisdictionCatalogError, match="legal_warranty=true"):
        load_catalog(
            _write_json(
                tmp_path / "ext_warranty.json",
                _wrap_catalog({"APAC_MAS": ext_warranty}),
            )
        )

    warranty_entry = copy.deepcopy(_base_in_tree_entry("NIST"))
    warranty_entry["endorsement"]["legal_warranty"] = True
    warranty_path = _write_json(
        tmp_path / "warranty.json", _wrap_catalog({"US_FED": warranty_entry})
    )
    with pytest.raises(JurisdictionCatalogError, match="legal_warranty=true"):
        load_catalog(warranty_path)

    unknown_key_entry = {**_base_in_tree_entry("NIST"), "extra_field": 1}
    unknown_path = _write_json(
        tmp_path / "unknown.json", _wrap_catalog({"US_FED": unknown_key_entry})
    )
    with pytest.raises(JurisdictionCatalogError, match="unexpected keys"):
        load_catalog(unknown_path)


def test_catalog_rejects_digest_mismatch_env_pin_mismatch_and_duplicate_framework(
    tmp_path: Path,
) -> None:
    good = _wrap_catalog({"US_FED": _base_in_tree_entry("NIST")})
    bad_digest = {**good, "manifest_sha256": "f" * 64}
    bad_digest_path = _write_json(tmp_path / "bad_digest.json", bad_digest)
    with pytest.raises(JurisdictionCatalogError, match="manifest_sha256 mismatch"):
        load_catalog(bad_digest_path)

    good_path = _write_json(tmp_path / "good.json", good)
    assert (
        load_catalog(
            good_path, env={EXPECTED_MANIFEST_ENV_VAR: good["manifest_sha256"]}
        ).manifest_sha256
        == good["manifest_sha256"]
    )
    with pytest.raises(JurisdictionCatalogError, match="pin mismatch"):
        load_catalog(good_path, env={EXPECTED_MANIFEST_ENV_VAR: "0" * 64})

    dup_fw = _wrap_catalog(
        {
            "US_FED": _base_in_tree_entry("NIST"),
            "EU_ECB": _base_in_tree_entry("NIST"),
        }
    )
    dup_path = _write_json(tmp_path / "dup.json", dup_fw)
    with pytest.raises(JurisdictionCatalogError, match="duplicate framework_key"):
        load_catalog(dup_path)


def test_package_entry_verifies_without_importing_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = tmp_path / "site"
    pkg_dir = site / "cage_jurisdiction_apac_mas"
    data_dir = pkg_dir / "data"
    data_dir.mkdir(parents=True)
    # Poison __init__.py to prove verify_package_entry never executes package code.
    (pkg_dir / "__init__.py").write_text(
        'raise RuntimeError("package code must not be imported")\n', encoding="utf-8"
    )
    (data_dir / "baseline.json").write_text('{"ok": true}\n', encoding="utf-8")

    dist_info = site / "cage_jurisdiction_apac_mas-0.1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: cage-jurisdiction-apac-mas\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (dist_info / "RECORD").write_text("", encoding="utf-8")

    tree_digest = compute_content_tree_sha256(pkg_dir)
    pkg_entry = {
        "origin": "package",
        "kind": "data",
        "trust_tier": "first_party_pinned",
        "distribution": "cage-jurisdiction-apac-mas",
        "version": "0.1.0",
        "content_tree_sha256": tree_digest,
        "framework_key": "MAS_FEAT",
        "target_governing_version": "cage-policy-2.1.0",
        "warrant_policy": "per_norm_declaration",
        "provenance": {
            "author": "cage-maintainers",
            "publisher": "cage-maintainers",
            "maintainer_standing": "first_party",
        },
        "attestation": {
            "mode": "repo_sha256_pin",
            "trust_anchor_ref": None,
            "evidence_basis": "mixed",
        },
        "endorsement": {
            "level": "reference_only",
            "legal_warranty": False,
        },
        "artifacts": [
            {
                "logical": "config/thresholds/APAC_MAS_BASELINE.json",
                "resource": "data/baseline.json",
            }
        ],
    }
    catalog_path = _write_json(
        tmp_path / "pkg_catalog.json", _wrap_catalog({"APAC_MAS": pkg_entry})
    )
    catalog = load_catalog(catalog_path)
    entry = catalog.entry_for("APAC_MAS")

    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop("cage_jurisdiction_apac_mas", None)
    located_root = verify_package_entry(
        entry, expected_governing_version="cage-policy-2.1.0"
    )
    assert located_root == pkg_dir
    assert "cage_jurisdiction_apac_mas" not in sys.modules

    # Editable install (PEP 610 direct_url.json) must fail closed
    (dist_info / "direct_url.json").write_text(
        json.dumps({"url": "file:///tmp/pkg", "dir_info": {"editable": True}}),
        encoding="utf-8",
    )
    with pytest.raises(JurisdictionCatalogError, match="editable install"):
        verify_package_entry(entry)
    (dist_info / "direct_url.json").unlink()

    # Wrong governing version must fail closed
    with pytest.raises(
        JurisdictionCatalogError, match="target_governing_version mismatch"
    ):
        verify_package_entry(entry, expected_governing_version="cage-policy-9.9.9")

    # Symlink inside package content must fail closed before reading
    (data_dir / "escape.json").symlink_to(tmp_path)
    with pytest.raises(JurisdictionCatalogError, match="Symlink forbidden"):
        verify_package_entry(entry)
    (data_dir / "escape.json").unlink()

    # Content-tree tampering must fail closed
    (data_dir / "baseline.json").write_text('{"ok": false}\n', encoding="utf-8")
    with pytest.raises(JurisdictionCatalogError, match="content_tree_sha256 mismatch"):
        verify_package_entry(entry)


def test_single_posture_startup_guards_fail_closed() -> None:
    catalog = load_catalog(CATALOG_PATH)
    # Multi-posture default leaves multi-region catalog green
    verify_single_posture_startup("US_FED", catalog=catalog, single_posture=False)

    # Single-posture passes iff installed_regions == {active_region}
    verify_single_posture_startup(
        "EU_ECB",
        installed_regions=["EU_ECB"],
        catalog=catalog,
        single_posture=True,
    )
    with pytest.raises(JurisdictionCatalogError, match="exactly 1 installed"):
        verify_single_posture_startup(
            "US_FED",
            installed_regions=["US_FED", "EU_ECB"],
            catalog=catalog,
            single_posture=True,
        )
    with pytest.raises(
        JurisdictionCatalogError, match="Single-posture region mismatch"
    ):
        verify_single_posture_startup(
            "US_FED",
            installed_regions=["EU_ECB"],
            catalog=catalog,
            single_posture=True,
        )


def test_resolve_in_tree_artifact_validates_paths_and_rejects_symlinks(
    tmp_path: Path,
) -> None:
    target = tmp_path / "config" / "compliance" / "US_FED_BASELINE.json"
    target.parent.mkdir(parents=True)
    target.write_text("{}\n", encoding="utf-8")

    assert (
        resolve_in_tree_artifact(
            "./config/compliance/US_FED_BASELINE.json", repo_root=tmp_path
        )
        == target.resolve()
    )

    for bad in ("", "/etc/passwd", "config\\compliance\\a.json", "../secret.json"):
        with pytest.raises(JurisdictionCatalogError):
            resolve_in_tree_artifact(bad, repo_root=tmp_path)

    outside = tmp_path / "outside.json"
    outside.write_text("{}\n", encoding="utf-8")
    link = tmp_path / "config" / "compliance" / "link.json"
    link.symlink_to(outside)
    with pytest.raises(JurisdictionCatalogError, match="Symlinked"):
        resolve_in_tree_artifact("config/compliance/link.json", repo_root=tmp_path)


def test_resolve_artifact_and_framework_mapping_for_verified_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = tmp_path / "site"
    pkg_dir = site / "cage_jurisdiction_apac_mas"
    thresholds = pkg_dir / "data" / "thresholds"
    mappings = pkg_dir / "data" / "framework_mappings"
    thresholds.mkdir(parents=True)
    mappings.mkdir(parents=True)
    baseline_file = thresholds / "APAC_MAS_BASELINE.json"
    baseline_file.write_text('{"ok": true}\n', encoding="utf-8")
    mapping_file = mappings / "MAS_FEAT.json"
    mapping_file.write_text('{"_framework_id": "MAS_FEAT"}\n', encoding="utf-8")

    dist_info = site / "cage_jurisdiction_apac_mas-0.1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: cage-jurisdiction-apac-mas\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (dist_info / "RECORD").write_text("", encoding="utf-8")

    repo = tmp_path / "repo"
    residency = repo / "config" / "compliance" / "residency.json"
    residency.parent.mkdir(parents=True)
    residency.write_text('{"regions": {}}\n', encoding="utf-8")

    pkg_entry = {
        "origin": "package",
        "kind": "data",
        "trust_tier": "first_party_pinned",
        "distribution": "cage-jurisdiction-apac-mas",
        "version": "0.1.0",
        "content_tree_sha256": compute_content_tree_sha256(pkg_dir),
        "framework_key": "MAS_FEAT",
        "target_governing_version": "cage-policy-2.1.0",
        "warrant_policy": "per_norm_declaration",
        "provenance": {
            "author": "cage-maintainers",
            "publisher": "cage-maintainers",
            "maintainer_standing": "first_party",
        },
        "attestation": {
            "mode": "repo_sha256_pin",
            "trust_anchor_ref": None,
            "evidence_basis": "mixed",
        },
        "endorsement": {
            "level": "reference_only",
            "legal_warranty": False,
        },
        "artifacts": [
            {
                "logical": "config/thresholds/APAC_MAS_BASELINE.json",
                "resource": "data/thresholds/APAC_MAS_BASELINE.json",
            },
            {
                "logical": "config/oscal/framework_mappings/MAS_FEAT.json",
                "resource": "data/framework_mappings/MAS_FEAT.json",
            },
        ],
    }
    catalog_path = _write_json(
        repo / "config" / "jurisdictions.json",
        _wrap_catalog({"APAC_MAS": pkg_entry}),
    )
    catalog = load_catalog(catalog_path)
    monkeypatch.syspath_prepend(str(site))

    assert (
        resolve_artifact(
            "APAC_MAS",
            "config/thresholds/APAC_MAS_BASELINE.json",
            catalog=catalog,
            repo_root=repo,
        )
        == baseline_file.resolve()
    )
    assert (
        resolve_framework_mapping(
            "MAS_FEAT", "MAS_FEAT", catalog=catalog, repo_root=repo
        )
        == mapping_file.resolve()
    )
    with pytest.raises(JurisdictionCatalogError, match="declares no artifact"):
        resolve_artifact(
            "APAC_MAS",
            "config/compliance/residency.json",
            catalog=catalog,
            repo_root=repo,
        )
    assert (
        resolve_artifact(
            "APAC_MAS",
            "config/compliance/residency.json",
            catalog=catalog,
            repo_root=repo,
            allow_in_tree_fallback=True,
        )
        == residency.resolve()
    )
    assert framework_keys_by_region(catalog=catalog) == {"APAC_MAS": "MAS_FEAT"}


def test_d3_logical_resolver_iterates_and_maps_package_without_hardcoded_region(
    tmp_path: Path,
) -> None:
    """D3 resolver discovers, maps, and rejects conflicts cleanly without knowing the region."""
    from src.gateway.governance.jurisdiction.catalog import (
        iter_resolved_artifacts,
        logical_path_for_physical,
        resolve_logical_artifact,
    )

    repo = tmp_path / "repo"
    (repo / "config" / "compliance").mkdir(parents=True)
    (repo / "config" / "thresholds").mkdir(parents=True)
    (repo / "compliance" / "lula").mkdir(parents=True)

    # In-tree artifacts for US_FED
    us_comp = repo / "config" / "compliance" / "US_FED_BASELINE.json"
    us_comp.write_text('{"_region": "US_FED"}', encoding="utf-8")
    (repo / "config" / "compliance" / "lula-unrelated.txt").write_text(
        "ignored", encoding="utf-8"
    )
    us_lula = repo / "compliance" / "lula" / "lula-validation-ac2.yaml"
    us_lula.write_text("control: ac-2\n", encoding="utf-8")

    # Package artifacts for APAC_MAS under workspace packages/
    pkg_root = (
        repo
        / "packages"
        / "cage-jurisdiction-apac-mas"
        / "src"
        / "cage_jurisdiction_apac_mas"
    )
    (pkg_root / "data" / "compliance").mkdir(parents=True)
    (pkg_root / "data" / "lula").mkdir(parents=True)
    apac_comp = pkg_root / "data" / "compliance" / "APAC_MAS_BASELINE.json"
    apac_comp.write_text('{"_region": "APAC_MAS"}', encoding="utf-8")
    apac_lula = pkg_root / "data" / "lula" / "lula-validation-mas-feat.yaml"
    apac_lula.write_text("control: mas-feat\n", encoding="utf-8")

    def _pkg_entry(
        region: str,
        fw_key: str,
        dist: str,
        digest: str,
        artifacts: list[dict[str, str]],
    ) -> dict[str, Any]:
        entry = copy.deepcopy(_base_in_tree_entry(fw_key))
        entry.update(
            {
                "origin": "package",
                "trust_tier": "first_party_pinned",
                "kind": "data",
                "distribution": dist,
                "version": "0.1.0",
                "content_tree_sha256": digest,
                "artifacts": artifacts,
                "attestation": {
                    "mode": "repo_sha256_pin",
                    "trust_anchor_ref": None,
                    "evidence_basis": "primary",
                },
            }
        )
        return entry

    apac_artifacts = [
        {
            "logical": "config/compliance/APAC_MAS_BASELINE.json",
            "resource": "data/compliance/APAC_MAS_BASELINE.json",
        },
        {
            "logical": "compliance/lula/lula-validation-mas-feat.yaml",
            "resource": "data/lula/lula-validation-mas-feat.yaml",
        },
    ]
    entries = {
        "US_FED": _base_in_tree_entry("NIST"),
        "APAC_MAS": _pkg_entry(
            "APAC_MAS",
            "MAS_FEAT",
            "cage-jurisdiction-apac-mas",
            compute_content_tree_sha256(pkg_root),
            apac_artifacts,
        ),
    }
    catalog_path = repo / "config" / "jurisdictions.json"
    _write_json(catalog_path, _wrap_catalog(entries))

    # Logical path resolution works for both in-tree and package without naming region
    assert (
        resolve_logical_artifact(
            "config/compliance/APAC_MAS_BASELINE.json", repo_root=repo
        )
        == apac_comp.resolve()
    )
    assert (
        resolve_logical_artifact(
            "config/compliance/US_FED_BASELINE.json", repo_root=repo
        )
        == us_comp.resolve()
    )
    with pytest.raises(JurisdictionCatalogError, match="declares logical path"):
        resolve_logical_artifact(
            "config/compliance/US_FED_BASELINE.json",
            repo_root=repo,
            allow_in_tree_fallback=False,
        )

    # Iteration merges package + in-tree logically without leaking packages/
    baseline_pairs = iter_resolved_artifacts(
        "config/compliance",
        filename_glob="*_BASELINE.json",
        recursive=False,
        repo_root=repo,
    )
    assert [logical for logical, _ in baseline_pairs] == [
        "config/compliance/APAC_MAS_BASELINE.json",
        "config/compliance/US_FED_BASELINE.json",
    ]
    lula_pairs = iter_resolved_artifacts(
        "compliance/lula",
        filename_glob="lula-validation-*.yaml",
        recursive=False,
        repo_root=repo,
    )
    assert [logical for logical, _ in lula_pairs] == [
        "compliance/lula/lula-validation-ac2.yaml",
        "compliance/lula/lula-validation-mas-feat.yaml",
    ]

    # Reverse mapping maps physical package payload back to canonical logical path
    assert (
        logical_path_for_physical(apac_lula, repo_root=repo)
        == "compliance/lula/lula-validation-mas-feat.yaml"
    )
    assert (
        logical_path_for_physical(us_lula, repo_root=repo)
        == "compliance/lula/lula-validation-ac2.yaml"
    )

    # Duplicate logical claim across two package entries fails closed
    dup_pkg_root = (
        repo
        / "packages"
        / "cage-jurisdiction-eu-ecb"
        / "src"
        / "cage_jurisdiction_eu_ecb"
    )
    (dup_pkg_root / "data" / "compliance").mkdir(parents=True)
    (dup_pkg_root / "data" / "compliance" / "APAC_MAS_BASELINE.json").write_text(
        "{}", encoding="utf-8"
    )
    entries["EU_ECB"] = _pkg_entry(
        "EU_ECB",
        "EU_AI_ACT",
        "cage-jurisdiction-eu-ecb",
        compute_content_tree_sha256(dup_pkg_root),
        [
            {
                "logical": "config/compliance/APAC_MAS_BASELINE.json",
                "resource": "data/compliance/APAC_MAS_BASELINE.json",
            }
        ],
    )
    _write_json(catalog_path, _wrap_catalog(entries))
    with pytest.raises(JurisdictionCatalogError, match="multiple packages"):
        resolve_logical_artifact(
            "config/compliance/APAC_MAS_BASELINE.json", repo_root=repo
        )
