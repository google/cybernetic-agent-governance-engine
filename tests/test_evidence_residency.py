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
# Regression coverage binding: POAM-2026-220

"""Unit tests for locked evidence cold-store data residency (residency.py).

Verifies:
- Every enforcing posture (``production``, ``staging``, ``local``, unknown
  ``CAGE_ENV``) enforces geographic residency; only permissive postures
  (``dev``, ``test``, ``ci``) skip location validation.
- Bucket residency is verified exclusively against the bucket's cloud location
  (``location`` argument or ``EVIDENCE_COLD_STORE_LOCATION``). Bucket-name
  prefixes and caller-pod ``GOOGLE_CLOUD_LOCATION`` / ``AWS_REGION`` variables
  never satisfy residency.
- ``residency.json`` defines rules for ``SUPPORTED_REGIONS`` only (no ``LOCAL``
  rule, no ``allowed_prefixes`` / ``allow_prefixes`` / ``default_bucket``).
- The ``POAM-2026-220`` production compliance-bridge environment
  (``<project>-evidence-worm-prod`` + ``EVIDENCE_COLD_STORE_LOCATION``) resolves
  cleanly in both ``prod`` and ``staging``, and fails closed when the location
  is omitted or out-of-region, including through ``get_cold_store(bucket=...)``.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from src.gateway.governance.env_posture import SUPPORTED_REGIONS, DeploymentRegionError
from src.gateway.governance.evidence import residency as residency_mod
from src.gateway.governance.evidence.factory import get_cold_store
from src.gateway.governance.evidence.residency import (
    COLD_STORE_LOCATION_ENV_VAR,
    MissingBucketConfigError,
    ResidencyViolationError,
    clear_residency_cache,
    get_regional_rule,
    load_residency_config,
    resolve_cold_store_bucket,
)
from src.gateway.governance.jurisdiction import catalog as catalog_mod
from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    compute_content_tree_sha256,
    compute_manifest_sha256,
    load_catalog,
    resolve_logical_artifact,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure clean residency-related environment variables for each test."""
    clear_residency_cache()
    for var in (
        "CAGE_DEPLOYMENT_REGION",
        "EVIDENCE_COLD_STORE",
        "EVIDENCE_COLD_STORE_BUCKET",
        "EVIDENCE_COLD_STORE_BUCKET_US",
        "EVIDENCE_COLD_STORE_BUCKET_EU",
        "EVIDENCE_COLD_STORE_BUCKET_APAC",
        COLD_STORE_LOCATION_ENV_VAR,
        "GOOGLE_CLOUD_LOCATION",
        "AWS_REGION",
    ):
        monkeypatch.delenv(var, raising=False)


def test_residency_config_matches_supported_regions_without_prefixes_or_local() -> None:
    """residency.json covers in_tree regions only; get_regional_rule covers all SUPPORTED_REGIONS."""
    catalog = load_catalog()
    in_tree_regions = {
        r for r, e in catalog.jurisdictions.items() if e.origin == "in_tree"
    }
    package_regions = {
        r for r, e in catalog.jurisdictions.items() if e.origin == "package"
    }
    if in_tree_regions:
        cfg = load_residency_config()
        regions = cfg["regions"]
        assert set(regions) == in_tree_regions
        for pkg_region in package_regions:
            assert pkg_region not in regions
        for region, rule in regions.items():
            assert rule.get("allowed_locations"), region
            for retired in ("allowed_prefixes", "allow_prefixes", "default_bucket"):
                assert retired not in rule, (region, retired)
    else:
        with pytest.raises((FileNotFoundError, JurisdictionCatalogError)):
            load_residency_config()

    for region in sorted(SUPPORTED_REGIONS):
        resolved = get_regional_rule(region)
        assert resolved.allowed_locations, region
        assert resolved.env_var, region


@pytest.mark.parametrize("region", ["APAC_MAS", "EU_ECB", "US_FED"])
def test_load_residency_config_refuses_in_tree_fallback_for_packaged_region(
    region: str,
) -> None:
    """Option B + no fallback: load_residency_config refuses in-tree fallback for packaged regions."""
    with pytest.raises(JurisdictionCatalogError, match="declares no artifact"):
        load_residency_config(region=region)


def test_us_fed_get_regional_rule_resolves_packaged_cold_store() -> None:
    """Live US_FED resolves cold-store residency directly from packaged US_FED_RUNTIME.json."""
    rule = get_regional_rule("US_FED")
    assert rule.env_var == "EVIDENCE_COLD_STORE_BUCKET_US"
    assert set(rule.allowed_locations) == {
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


def test_eu_ecb_get_regional_rule_resolves_packaged_cold_store() -> None:
    """Live EU_ECB resolves cold-store residency directly from packaged EU_ECB_RUNTIME.json."""
    rule = get_regional_rule("EU_ECB")
    assert rule.env_var == "EVIDENCE_COLD_STORE_BUCKET_EU"
    assert set(rule.allowed_locations) == {
        "europe-west1",
        "europe-west3",
        "europe-west4",
        "europe-central2",
        "eu-central-1",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
    }


def _stage_residency_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    region: str,
    origin: str,
    include_in_tree_residency: bool,
    include_cold_store: bool,
) -> tuple[Path, Path]:
    repo_root = tmp_path / "repo"
    (repo_root / "config" / "compliance").mkdir(parents=True)
    (repo_root / "config" / "jurisdictions").mkdir(parents=True)
    real_repo = Path(__file__).resolve().parents[1]
    real_catalog = json.loads(
        (real_repo / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    entry = copy.deepcopy(real_catalog["jurisdictions"][region])

    rt_path = resolve_logical_artifact(
        "config/jurisdictions/EU_ECB_RUNTIME.json", repo_root=real_repo
    )
    rt_sample = json.loads(rt_path.read_text(encoding="utf-8"))
    rt_sample["region"] = region
    if include_cold_store:
        rt_sample["evidence"]["cold_store"] = {
            "jurisdiction": f"Test ({region})",
            "env_var": "EVIDENCE_COLD_STORE_BUCKET_APAC",
            "allowed_locations": [
                "asia-southeast1",
                "asia-southeast2",
                "asia-east1",
            ],
        }
        rt_sample["webhook_residency"]["allowed_region_suffixes"] = [
            "asia-southeast1",
            "asia-southeast2",
        ]
    else:
        rt_sample["evidence"].pop("cold_store", None)
        rt_sample["webhook_residency"]["allowed_region_suffixes"] = [
            "asia-southeast1",
        ]

    if include_in_tree_residency:
        (repo_root / "config" / "compliance" / "residency.json").write_text(
            json.dumps(
                {
                    "regions": {
                        region: {
                            "jurisdiction": f"InTree ({region})",
                            "env_var": "EVIDENCE_COLD_STORE_BUCKET_TEST",
                            "allowed_locations": [
                                "asia-southeast1",
                                "asia-southeast2",
                                "asia-east1",
                            ],
                        }
                    }
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    else:
        (repo_root / "config" / "compliance" / "residency.json").write_text(
            json.dumps(
                {
                    "regions": {
                        "OTHER_REGION": {
                            "env_var": "X",
                            "allowed_locations": ["us-central1"],
                        }
                    }
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    if origin == "package":
        site_dir = tmp_path / "site"
        pkg_dir = site_dir / "cage_test_juris"
        rt_rel = f"data/jurisdictions/{region}_RUNTIME.json"
        rt_file = pkg_dir / rt_rel
        rt_file.parent.mkdir(parents=True, exist_ok=True)
        rt_file.write_text(json.dumps(rt_sample, indent=2) + "\n", encoding="utf-8")
        dist_info = site_dir / "cage_test_juris-0.1.0.dist-info"
        dist_info.mkdir(parents=True)
        (dist_info / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: cage-test-juris\nVersion: 0.1.0\n",
            encoding="utf-8",
        )
        (dist_info / "RECORD").write_text("", encoding="utf-8")
        entry.update(
            {
                "origin": "package",
                "kind": "data",
                "trust_tier": "first_party_pinned",
                "distribution": "cage-test-juris",
                "version": "0.1.0",
                "content_tree_sha256": compute_content_tree_sha256(pkg_dir),
                "runtime_metadata_path": f"config/jurisdictions/{region}_RUNTIME.json",
                "artifacts": [
                    {
                        "logical": f"config/jurisdictions/{region}_RUNTIME.json",
                        "resource": rt_rel,
                    }
                ],
            }
        )
        monkeypatch.syspath_prepend(str(site_dir))
    else:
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
        entry["runtime_metadata_path"] = f"config/jurisdictions/{region}_RUNTIME.json"
        (repo_root / "config" / "jurisdictions" / f"{region}_RUNTIME.json").write_text(
            json.dumps(rt_sample, indent=2) + "\n", encoding="utf-8"
        )

    cat_path = repo_root / "config" / "jurisdictions.json"
    cat_doc = {
        "schema_version": "cage-jurisdictions/1",
        "manifest_sha256": compute_manifest_sha256({region: entry}),
        "jurisdictions": {region: entry},
    }
    cat_path.write_text(json.dumps(cat_doc, indent=2) + "\n", encoding="utf-8")

    res_path = repo_root / "config" / "compliance" / "residency.json"
    monkeypatch.setattr(catalog_mod, "_REPO_ROOT", repo_root)
    monkeypatch.setattr(catalog_mod, "DEFAULT_CATALOG_PATH", cat_path)
    monkeypatch.setattr(residency_mod, "_REPO_RESIDENCY_PATH", res_path)
    monkeypatch.setattr(residency_mod, "_DEFAULT_CONFIG_PATH", res_path)
    catalog_mod._CATALOG_CACHE.clear()
    catalog_mod._RUNTIME_METADATA_CACHE.clear()
    clear_residency_cache()
    return repo_root, res_path


def test_get_regional_rule_resolves_package_without_residency_json_and_fails_on_both_or_neither(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Option B semantics: package reads evidence.cold_store; both or neither fails closed."""
    # 1. Package with cold_store and NO residency.json entry succeeds (even if residency.json absent).
    _, res_ok = _stage_residency_workspace(
        tmp_path / "pkg_ok",
        monkeypatch,
        region="APAC_MAS",
        origin="package",
        include_in_tree_residency=False,
        include_cold_store=True,
    )
    res_ok.unlink()
    rule = get_regional_rule("APAC_MAS")
    assert rule.env_var == "EVIDENCE_COLD_STORE_BUCKET_APAC"
    assert "asia-east1" in rule.allowed_locations

    # 2. Both exist on package -> fails closed with Shadowed semantics (even with warm cache).
    _stage_residency_workspace(
        tmp_path / "pkg_both",
        monkeypatch,
        region="APAC_MAS",
        origin="package",
        include_in_tree_residency=True,
        include_cold_store=True,
    )
    load_residency_config()
    with pytest.raises(
        ResidencyViolationError, match="Shadowed in-tree artifact still exists"
    ):
        get_regional_rule("APAC_MAS")

    # 3. Package omits cold_store while residency.json still holds it -> shadowed fail closed.
    _stage_residency_workspace(
        tmp_path / "pkg_shadow_only",
        monkeypatch,
        region="APAC_MAS",
        origin="package",
        include_in_tree_residency=True,
        include_cold_store=False,
    )
    with pytest.raises(
        ResidencyViolationError, match="Shadowed in-tree artifact still exists"
    ):
        get_regional_rule("APAC_MAS")

    # 4. Neither exists on package -> fails closed.
    _stage_residency_workspace(
        tmp_path / "pkg_neither",
        monkeypatch,
        region="APAC_MAS",
        origin="package",
        include_in_tree_residency=False,
        include_cold_store=False,
    )
    with pytest.raises(
        ResidencyViolationError,
        match="defines neither packaged 'evidence.cold_store' nor in-tree residency rule",
    ):
        get_regional_rule("APAC_MAS")

    # 5. Both exist on in_tree -> fails closed.
    _stage_residency_workspace(
        tmp_path / "intree_both",
        monkeypatch,
        region="EU_ECB",
        origin="in_tree",
        include_in_tree_residency=True,
        include_cold_store=True,
    )
    with pytest.raises(
        ResidencyViolationError, match="Shadowed in-tree artifact still exists"
    ):
        get_regional_rule("EU_ECB")

    # 6. Neither exists on in_tree -> fails closed.
    _stage_residency_workspace(
        tmp_path / "intree_neither",
        monkeypatch,
        region="EU_ECB",
        origin="in_tree",
        include_in_tree_residency=False,
        include_cold_store=False,
    )
    with pytest.raises(
        ResidencyViolationError, match="Unknown deployment region 'EU_ECB'"
    ):
        get_regional_rule("EU_ECB")


@pytest.mark.parametrize(
    "region,env_var,location,bucket",
    [
        (
            "US_FED",
            "EVIDENCE_COLD_STORE_BUCKET_US",
            "us-central1",
            "proj-evidence-worm-prod",
        ),
        ("US_FED", "EVIDENCE_COLD_STORE_BUCKET_US", "US-EAST4", "unprefixed-us-vault"),
        (
            "EU_ECB",
            "EVIDENCE_COLD_STORE_BUCKET_EU",
            "europe-west1",
            "proj-evidence-worm-eu",
        ),
        (
            "EU_ECB",
            "EVIDENCE_COLD_STORE_BUCKET_EU",
            "EUROPE-WEST4",
            "custom-enterprise-vault",
        ),
        (
            "APAC_MAS",
            "EVIDENCE_COLD_STORE_BUCKET_APAC",
            "asia-southeast1",
            "proj-evidence-worm-apac",
        ),
        (
            "APAC_MAS",
            "EVIDENCE_COLD_STORE_BUCKET_APAC",
            "ap-southeast-1",
            "s3-apac-vault",
        ),
    ],
)
@pytest.mark.parametrize("posture", ["production", "staging", "local", "unknown-env"])
def test_enforcing_postures_accept_verified_bucket_location(
    monkeypatch: pytest.MonkeyPatch,
    posture: str,
    region: str,
    env_var: str,
    location: str,
    bucket: str,
) -> None:
    monkeypatch.setenv("CAGE_ENV", posture)
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", region)
    monkeypatch.setenv(env_var, bucket)
    monkeypatch.setenv(COLD_STORE_LOCATION_ENV_VAR, location)

    assert resolve_cold_store_bucket(backend_id="gcs") == bucket


@pytest.mark.parametrize(
    "posture", ["production", "staging", "local", "uat", "preprod"]
)
def test_enforcing_postures_refuse_missing_bucket_location_even_with_regional_prefix_or_pod_location(
    monkeypatch: pytest.MonkeyPatch,
    posture: str,
) -> None:
    """Neither a regional bucket-name prefix nor GOOGLE_CLOUD_LOCATION/AWS_REGION satisfies residency."""
    monkeypatch.setenv("CAGE_ENV", posture)
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
    monkeypatch.setenv("EVIDENCE_COLD_STORE_BUCKET_US", "us-prefixed-worm-bucket")
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "us-central1")
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    with pytest.raises(ResidencyViolationError, match=COLD_STORE_LOCATION_ENV_VAR):
        resolve_cold_store_bucket(backend_id="gcs")


@pytest.mark.parametrize(
    "region,bad_location",
    [
        ("US_FED", "europe-west1"),
        ("EU_ECB", "us-central1"),
        ("APAC_MAS", "us-central1"),
    ],
)
@pytest.mark.parametrize("posture", ["production", "staging", "local"])
def test_enforcing_postures_refuse_cross_region_bucket_location(
    monkeypatch: pytest.MonkeyPatch,
    posture: str,
    region: str,
    bad_location: str,
) -> None:
    """Staging enforces residency identically to production: out-of-region buckets fail closed."""
    monkeypatch.setenv("CAGE_ENV", posture)
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", region)
    monkeypatch.setenv("EVIDENCE_COLD_STORE_BUCKET", "proj-evidence-worm")
    monkeypatch.setenv(COLD_STORE_LOCATION_ENV_VAR, bad_location)

    with pytest.raises(
        ResidencyViolationError, match=f"violates data residency for region '{region}'"
    ):
        resolve_cold_store_bucket(backend_id="gcs")


@pytest.mark.parametrize("posture", ["dev", "development", "test", "testing", "ci"])
def test_permissive_postures_skip_geographic_validation(
    monkeypatch: pytest.MonkeyPatch,
    posture: str,
) -> None:
    monkeypatch.setenv("CAGE_ENV", posture)
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
    monkeypatch.setenv("EVIDENCE_COLD_STORE_BUCKET_EU", "dev-bucket-any-name")

    assert resolve_cold_store_bucket(backend_id="gcs") == "dev-bucket-any-name"


def test_poam_2026_220_compliance_bridge_prod_and_staging_parity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard for POAM-2026-220: prod and staging behave identically on the bridge env."""
    for posture in ("prod", "staging"):
        monkeypatch.setenv("CAGE_ENV", posture)
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        monkeypatch.setenv("EVIDENCE_COLD_STORE", "gcs")
        monkeypatch.setenv(
            "EVIDENCE_COLD_STORE_BUCKET", "sample-proj-evidence-worm-prod"
        )
        monkeypatch.delenv(COLD_STORE_LOCATION_ENV_VAR, raising=False)

        with pytest.raises(ResidencyViolationError, match=COLD_STORE_LOCATION_ENV_VAR):
            resolve_cold_store_bucket(backend_id="gcs")

        monkeypatch.setenv(COLD_STORE_LOCATION_ENV_VAR, "US-CENTRAL1")
        assert (
            resolve_cold_store_bucket(backend_id="gcs")
            == "sample-proj-evidence-worm-prod"
        )


def test_get_cold_store_with_explicit_bucket_still_enforces_residency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Passing bucket= to get_cold_store() must not bypass resolve_cold_store_bucket()."""
    monkeypatch.setenv("CAGE_ENV", "staging")
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
    monkeypatch.setenv(COLD_STORE_LOCATION_ENV_VAR, "us-central1")

    with pytest.raises(
        ResidencyViolationError, match="violates data residency for region 'EU_ECB'"
    ):
        get_cold_store(backend="gcs", bucket="eu-named-but-us-located-bucket")


def test_missing_bucket_raises_missing_bucket_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAGE_ENV", "test")
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")

    with pytest.raises(
        MissingBucketConfigError, match="Missing required bucket configuration"
    ):
        resolve_cold_store_bucket()


def test_local_and_unknown_regions_are_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "LOCAL")
    with pytest.raises(DeploymentRegionError, match="not a supported region"):
        resolve_cold_store_bucket()

    with pytest.raises(
        ResidencyViolationError, match="Unknown deployment region 'LOCAL'"
    ):
        resolve_cold_store_bucket(region="LOCAL", bucket_override="b")
