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

"""Unit tests for ``scripts/check_jurisdiction_registry.py`` lockstep enforcement."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from scripts.check_jurisdiction_registry import (
    EXPECTED_CORE_REGIONS,
    check_jurisdiction_registry,
)
from src.gateway.governance.jurisdiction.catalog import (
    compute_manifest_sha256,
    framework_keys_by_region,
    load_catalog,
    resolve_artifact,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
FW_MAP = {"US_FED": "NIST", "EU_ECB": "EU_AI_ACT", "APAC_MAS": "MAS_FEAT"}


def _clone_config_tree(tmp_path: Path) -> Path:
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    (tmp_path / "schemas").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        REPO_ROOT / "config" / "jurisdictions.json",
        tmp_path / "config" / "jurisdictions.json",
    )
    shutil.copy2(
        REPO_ROOT / "schemas" / "jurisdictions.schema.json",
        tmp_path / "schemas" / "jurisdictions.schema.json",
    )
    shutil.copy2(
        REPO_ROOT / "schemas" / "jurisdiction_runtime.schema.json",
        tmp_path / "schemas" / "jurisdiction_runtime.schema.json",
    )
    src_jurisdictions = REPO_ROOT / "config" / "jurisdictions"
    if src_jurisdictions.is_dir():
        shutil.copytree(
            src_jurisdictions,
            tmp_path / "config" / "jurisdictions",
        )
    else:
        (tmp_path / "config" / "jurisdictions").mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        REPO_ROOT / "config" / "compliance",
        tmp_path / "config" / "compliance",
    )
    shutil.copytree(
        REPO_ROOT / "config" / "thresholds",
        tmp_path / "config" / "thresholds",
    )
    cat_doc = json.loads(
        (tmp_path / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    changed_cat = False
    for region, entry in cat_doc.get("jurisdictions", {}).items():
        for logical in (
            f"config/jurisdictions/{region}_RUNTIME.json",
            f"config/compliance/{region}_BASELINE.json",
            f"config/thresholds/{region}_BASELINE.json",
        ):
            dst = tmp_path / logical
            if not dst.is_file():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(
                    resolve_artifact(region, logical, repo_root=REPO_ROOT), dst
                )
        if isinstance(entry, dict) and entry.get("origin") == "package":
            rt_file = tmp_path / "config" / "jurisdictions" / f"{region}_RUNTIME.json"
            rt_doc = json.loads(rt_file.read_text(encoding="utf-8"))
            cold_store = rt_doc.get("evidence", {}).pop("cold_store", None)
            if isinstance(cold_store, dict):
                rt_file.write_text(
                    json.dumps(rt_doc, indent=2) + "\n", encoding="utf-8"
                )
                res_path = tmp_path / "config" / "compliance" / "residency.json"
                if res_path.is_file():
                    res_doc = json.loads(res_path.read_text(encoding="utf-8"))
                else:
                    res_doc = {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "version": "2.0.0",
                        "description": "Declarative cold storage evidence residency rules across CAGE jurisdictions.",
                        "regions": {},
                    }
                res_doc.setdefault("regions", {})[region] = cold_store
                res_path.write_text(
                    json.dumps(res_doc, indent=2) + "\n", encoding="utf-8"
                )
            for pkg_only_key in (
                "kind",
                "distribution",
                "version",
                "content_tree_sha256",
                "artifacts",
            ):
                entry.pop(pkg_only_key, None)
            entry["origin"] = "in_tree"
            entry["trust_tier"] = "core"
            if isinstance(entry.get("attestation"), dict):
                entry["attestation"]["mode"] = "in_tree_git"
            changed_cat = True
    if changed_cat:
        cat_doc["manifest_sha256"] = compute_manifest_sha256(cat_doc["jurisdictions"])
        (tmp_path / "config" / "jurisdictions.json").write_text(
            json.dumps(cat_doc, indent=2) + "\n", encoding="utf-8"
        )
    return tmp_path


def _rewrite_catalog(root: Path, mutator: Any) -> None:
    path = root / "config" / "jurisdictions.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    mutator(doc["jurisdictions"])
    doc["manifest_sha256"] = compute_manifest_sha256(doc["jurisdictions"])
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


@pytest.mark.no_cover
def test_live_repo_jurisdiction_registry_passes_lockstep() -> None:
    rc, errors = check_jurisdiction_registry(verbose=False)
    assert rc == 0, errors
    assert errors == []


def test_planted_missing_compliance_or_threshold_baseline_fails_explicitly(
    tmp_path: Path,
) -> None:
    root = _clone_config_tree(tmp_path)
    (root / "config" / "compliance" / "APAC_MAS_BASELINE.json").unlink()
    rc, errors = check_jurisdiction_registry(
        repo_root=root,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc == 1
    assert any(
        "config/compliance/*_BASELINE.json" in err and "APAC_MAS" in err
        for err in errors
    )

    root2 = _clone_config_tree(tmp_path / "t2")
    (root2 / "config" / "thresholds" / "EU_ECB_BASELINE.json").unlink()
    rc2, errors2 = check_jurisdiction_registry(
        repo_root=root2,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc2 == 1
    assert any(
        "config/thresholds/*_BASELINE.json" in err and "EU_ECB" in err
        for err in errors2
    )


def test_planted_unregistered_baseline_or_residency_mismatch_fails(
    tmp_path: Path,
) -> None:
    root = _clone_config_tree(tmp_path)
    extra_path = root / "config" / "compliance" / "JP_FSA_BASELINE.json"
    extra_path.write_text(json.dumps({"_region": "JP_FSA"}), encoding="utf-8")
    rc, errors = check_jurisdiction_registry(
        repo_root=root,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc == 1
    assert any(
        "unregistered in config/jurisdictions.json" in err and "JP_FSA" in err
        for err in errors
    )

    root2 = _clone_config_tree(tmp_path / "r2")
    res_path = root2 / "config" / "compliance" / "residency.json"
    res_doc = json.loads(res_path.read_text(encoding="utf-8"))
    del res_doc["regions"]["EU_ECB"]
    res_path.write_text(json.dumps(res_doc, indent=2), encoding="utf-8")
    rc2, errors2 = check_jurisdiction_registry(
        repo_root=root2,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc2 == 1
    assert any(
        "config/compliance/residency.json" in err and "EU_ECB" in err for err in errors2
    )


def test_planted_partial_correspondence_when_baselines_exist_but_runtime_table_omits_region(
    tmp_path: Path,
) -> None:
    """Adding a region with baselines in place still fails if JURISDICTIONS or REGIONAL_PROFILES omits it."""
    root = _clone_config_tree(tmp_path)
    base_fw = framework_keys_by_region(
        catalog=load_catalog(root / "config" / "jurisdictions.json")
    )
    base_regions = set(base_fw.keys())
    with_jp = base_regions | {"JP_FSA"}
    _rewrite_catalog(
        root,
        lambda j: j.__setitem__(
            "JP_FSA",
            {
                **copy.deepcopy(j["US_FED"]),
                "framework_key": "JP_FSA_FRAMEWORK",
                "runtime_metadata_path": "config/jurisdictions/JP_FSA_RUNTIME.json",
            },
        ),
    )
    jp_runtime = json.loads(
        (root / "config" / "jurisdictions" / "APAC_MAS_RUNTIME.json").read_text(
            encoding="utf-8"
        )
    )
    jp_runtime["region"] = "JP_FSA"
    (root / "config" / "jurisdictions" / "JP_FSA_RUNTIME.json").write_text(
        json.dumps(jp_runtime, indent=2), encoding="utf-8"
    )
    (root / "config" / "compliance" / "JP_FSA_BASELINE.json").write_text(
        json.dumps({"_region": "JP_FSA"}), encoding="utf-8"
    )
    (root / "config" / "thresholds" / "JP_FSA_BASELINE.json").write_text(
        json.dumps({"_region": "JP_FSA"}), encoding="utf-8"
    )
    res_path = root / "config" / "compliance" / "residency.json"
    res_doc = json.loads(res_path.read_text(encoding="utf-8"))
    res_doc["regions"]["JP_FSA"] = copy.deepcopy(res_doc["regions"]["APAC_MAS"])
    res_path.write_text(json.dumps(res_doc, indent=2), encoding="utf-8")

    # When exact_expected_regions=True, missing/extra region vs EXPECTED_CORE_REGIONS fails too;
    # default exact_expected_regions=False still fails when JURISDICTIONS/REGIONAL_PROFILES diverge.
    rc, errors = check_jurisdiction_registry(
        repo_root=root,
        expected_regions=EXPECTED_CORE_REGIONS,
        runtime_jurisdictions=base_regions,  # missing JP_FSA
        runtime_regional_profiles=base_regions,  # missing JP_FSA
        runtime_framework_keys={**base_fw, "JP_FSA": "JP_FSA_FRAMEWORK"},
        runtime_supported_regions=with_jp,
        exact_expected_regions=True,
    )
    assert rc == 1
    assert any("expected core regions" in err and "JP_FSA" in err for err in errors)
    assert any(
        "JURISDICTIONS (registry.py)" in err and "JP_FSA" in err for err in errors
    )
    assert any(
        "REGIONAL_PROFILES (oscal_ssp_exporter.py)" in err and "JP_FSA" in err
        for err in errors
    )

    # Extra complete region in lockstep across all surfaces PASSES extension mode (exact_expected_regions=False).
    rc_ext, errors_ext = check_jurisdiction_registry(
        repo_root=root,
        expected_regions=EXPECTED_CORE_REGIONS,
        runtime_jurisdictions=with_jp,
        runtime_regional_profiles=with_jp,
        runtime_framework_keys={**base_fw, "JP_FSA": "JP_FSA_FRAMEWORK"},
        runtime_supported_regions=with_jp,
        exact_expected_regions=False,
    )
    assert rc_ext == 0, errors_ext


def _cloned_pkg_names(orig_dist: str) -> tuple[str, str]:
    """Map an existing distribution name to an isolated test dist/import pair."""
    suffix = orig_dist.removeprefix("cage-jurisdiction-")
    test_dist = f"cage-test-{suffix}"
    return test_dist, test_dist.replace("-", "_")


def _clone_package_repo_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path]:
    """Clone config/, schemas/, and all packaged jurisdiction dists into tmp_path."""
    from src.gateway.governance.jurisdiction import catalog as cat_mod
    from src.gateway.governance.jurisdiction.catalog import compute_content_tree_sha256

    root = tmp_path / "repo"
    site_dir = tmp_path / "site_packages"
    site_dir.mkdir(parents=True, exist_ok=True)

    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "schemas").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        REPO_ROOT / "config" / "jurisdictions.json",
        root / "config" / "jurisdictions.json",
    )
    shutil.copy2(
        REPO_ROOT / "schemas" / "jurisdictions.schema.json",
        root / "schemas" / "jurisdictions.schema.json",
    )
    shutil.copy2(
        REPO_ROOT / "schemas" / "jurisdiction_runtime.schema.json",
        root / "schemas" / "jurisdiction_runtime.schema.json",
    )
    src_jurisdictions = REPO_ROOT / "config" / "jurisdictions"
    if src_jurisdictions.is_dir():
        shutil.copytree(src_jurisdictions, root / "config" / "jurisdictions")
    else:
        (root / "config" / "jurisdictions").mkdir(parents=True, exist_ok=True)
    shutil.copytree(REPO_ROOT / "config" / "compliance", root / "config" / "compliance")
    shutil.copytree(REPO_ROOT / "config" / "thresholds", root / "config" / "thresholds")

    cat_doc = json.loads(
        (REPO_ROOT / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    updates: dict[str, tuple[str, str]] = {}
    for region, entry in cat_doc.get("jurisdictions", {}).items():
        if not isinstance(entry, dict) or entry.get("origin") != "package":
            continue
        orig_dist = str(entry["distribution"])
        orig_import_pkg = orig_dist.replace("-", "_")
        test_dist, test_import_pkg = _cloned_pkg_names(orig_dist)

        src_pkg = REPO_ROOT / "packages" / orig_dist / "src" / orig_import_pkg
        repo_pkg_dir = root / "packages" / test_dist / "src" / test_import_pkg
        shutil.copytree(src_pkg, repo_pkg_dir)

        installed_pkg_dir = site_dir / test_import_pkg
        shutil.copytree(src_pkg, installed_pkg_dir)
        dist_info = site_dir / f"{test_import_pkg}-0.1.0.dist-info"
        dist_info.mkdir(parents=True)
        (dist_info / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: {test_dist}\nVersion: 0.1.0\n",
            encoding="utf-8",
        )
        (dist_info / "RECORD").write_text("", encoding="utf-8")
        updates[region] = (test_dist, compute_content_tree_sha256(repo_pkg_dir))

    monkeypatch.syspath_prepend(str(site_dir))
    cat_mod._CATALOG_CACHE.clear()
    cat_mod._RUNTIME_METADATA_CACHE.clear()

    def _update_cloned(j: dict[str, Any]) -> None:
        for region, (test_dist, sha) in updates.items():
            j[region]["distribution"] = test_dist
            j[region]["content_tree_sha256"] = sha

    _rewrite_catalog(root, _update_cloned)
    return root, site_dir


def _refresh_cloned_pkg_digest(
    root: Path, site_dir: Path, region: str = "APAC_MAS"
) -> None:
    from src.gateway.governance.jurisdiction import catalog as cat_mod
    from src.gateway.governance.jurisdiction.catalog import compute_content_tree_sha256

    cat_doc = json.loads((root / "config" / "jurisdictions.json").read_text("utf-8"))
    test_dist = str(cat_doc["jurisdictions"][region]["distribution"])
    test_import_pkg = test_dist.replace("-", "_")
    repo_pkg_dir = root / "packages" / test_dist / "src" / test_import_pkg
    installed_pkg_dir = site_dir / test_import_pkg
    shutil.rmtree(installed_pkg_dir)
    shutil.copytree(repo_pkg_dir, installed_pkg_dir)
    cat_mod._CATALOG_CACHE.clear()
    cat_mod._RUNTIME_METADATA_CACHE.clear()
    new_sha = compute_content_tree_sha256(repo_pkg_dir)
    _rewrite_catalog(
        root, lambda j: j[region].__setitem__("content_tree_sha256", new_sha)
    )


def _refresh_cloned_apac_digest(root: Path, site_dir: Path) -> None:
    _refresh_cloned_pkg_digest(root, site_dir, "APAC_MAS")


def test_package_residency_shadowing_and_missing_cold_store_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shadowed residency.json entry, duplicated cold_store, or missing cold_store fails."""
    # 1. Re-adding APAC_MAS into residency.json alongside package entry fails closed.
    root_shadow, _ = _clone_package_repo_tree(tmp_path / "shadow_pkg", monkeypatch)
    res_path = root_shadow / "config" / "compliance" / "residency.json"
    if res_path.is_file():
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
    else:
        res_doc = {"version": "2.0.0", "regions": {}}
    res_doc.setdefault("regions", {})["APAC_MAS"] = {
        "jurisdiction": "Singapore (Shadow)",
        "env_var": "EVIDENCE_COLD_STORE_BUCKET_APAC",
        "allowed_locations": ["asia-southeast1"],
    }
    res_path.write_text(json.dumps(res_doc, indent=2) + "\n", encoding="utf-8")
    rc, errs = check_jurisdiction_registry(
        repo_root=root_shadow,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc == 1
    assert any(
        "Shadowed in-tree artifact still exists" in e and "APAC_MAS" in e for e in errs
    ), errs

    # 2. Adding evidence.cold_store onto an in_tree runtime file fails closed.
    root_intree_dup = _clone_config_tree(tmp_path / "shadow_intree")
    us_rt = root_intree_dup / "config" / "jurisdictions" / "US_FED_RUNTIME.json"
    us_doc = json.loads(us_rt.read_text(encoding="utf-8"))
    us_doc["evidence"]["cold_store"] = {
        "jurisdiction": "US",
        "env_var": "EVIDENCE_COLD_STORE_BUCKET_US",
        "allowed_locations": [
            "us-central1",
            "us-east1",
            "us-east4",
            "us-west1",
            "us-east-1",
        ],
    }
    us_rt.write_text(json.dumps(us_doc, indent=2) + "\n", encoding="utf-8")
    rc2, errs2 = check_jurisdiction_registry(
        repo_root=root_intree_dup,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc2 == 1
    assert any(
        "Shadowed cold-store residency rule exists" in e and "US_FED" in e
        for e in errs2
    ), errs2

    # 3. Removing evidence.cold_store from packaged APAC_MAS_RUNTIME.json fails closed.
    root_missing, site_missing = _clone_package_repo_tree(
        tmp_path / "missing_cold_store", monkeypatch
    )
    apac_rt = (
        root_missing
        / "packages"
        / "cage-test-apac-mas"
        / "src"
        / "cage_test_apac_mas"
        / "data"
        / "jurisdictions"
        / "APAC_MAS_RUNTIME.json"
    )
    apac_doc = json.loads(apac_rt.read_text(encoding="utf-8"))
    del apac_doc["evidence"]["cold_store"]
    apac_rt.write_text(json.dumps(apac_doc, indent=2) + "\n", encoding="utf-8")
    _refresh_cloned_apac_digest(root_missing, site_missing)
    rc3, errs3 = check_jurisdiction_registry(
        repo_root=root_missing,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc3 == 1
    assert any(
        "missing required evidence.cold_store" in e and "APAC_MAS" in e for e in errs3
    ), errs3


def _cloned_runtime_path(root: Path, region: str) -> Path:
    cat_doc = json.loads((root / "config" / "jurisdictions.json").read_text("utf-8"))
    entry = cat_doc["jurisdictions"][region]
    if entry["origin"] != "package":
        return root / "config" / "jurisdictions" / f"{region}_RUNTIME.json"
    dist = str(entry["distribution"])
    import_pkg = dist.replace("-", "_")
    return (
        root
        / "packages"
        / dist
        / "src"
        / import_pkg
        / "data"
        / "jurisdictions"
        / f"{region}_RUNTIME.json"
    )


def _apply_packaged_subset_mutation(
    root: Path, site_dir: Path, region: str, mode: str
) -> None:
    rt_path = _cloned_runtime_path(root, region)
    doc = json.loads(rt_path.read_text(encoding="utf-8"))
    if mode == "widen_webhook":
        doc["webhook_residency"]["allowed_region_suffixes"] = list(
            doc["evidence"]["cold_store"]["allowed_locations"]
        )
    elif mode == "narrow_cold_store":
        doc["evidence"]["cold_store"]["allowed_locations"] = list(
            doc["webhook_residency"]["allowed_region_suffixes"]
        )
    elif mode == "disjoint":
        first = doc["webhook_residency"]["allowed_region_suffixes"][0]
        disjoint_loc = "europe-west1" if region == "US_FED" else "us-central1"
        doc["webhook_residency"]["allowed_region_suffixes"] = [first, disjoint_loc]
    rt_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    _refresh_cloned_pkg_digest(root, site_dir, region)


@pytest.mark.parametrize(
    "mutation_kind",
    [
        "widen_apac_webhook_to_cold_store",
        "narrow_apac_cold_store_to_match_webhook",
        "disjoint_smaller_apac_webhook",
        "widen_eu_webhook_to_cold_store",
        "narrow_eu_cold_store_to_match_webhook",
        "disjoint_smaller_eu_webhook",
        "widen_us_webhook_to_cold_store",
        "narrow_us_cold_store_to_match_webhook",
        "disjoint_smaller_us_webhook",
    ],
)
def test_planted_webhook_and_cold_store_subset_mutations_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation_kind: str
) -> None:
    """Planted widening, inverse cold-store narrowing, and smaller disjoint mutations all fail."""
    root, site_dir = _clone_package_repo_tree(tmp_path, monkeypatch)
    cat_doc = json.loads((root / "config" / "jurisdictions.json").read_text("utf-8"))
    res_path = root / "config" / "compliance" / "residency.json"

    mode_map = {
        "widen_apac_webhook_to_cold_store": ("APAC_MAS", "widen_webhook"),
        "narrow_apac_cold_store_to_match_webhook": ("APAC_MAS", "narrow_cold_store"),
        "disjoint_smaller_apac_webhook": ("APAC_MAS", "disjoint"),
        "widen_eu_webhook_to_cold_store": ("EU_ECB", "widen_webhook"),
        "narrow_eu_cold_store_to_match_webhook": ("EU_ECB", "narrow_cold_store"),
        "disjoint_smaller_eu_webhook": ("EU_ECB", "disjoint"),
        "widen_us_webhook_to_cold_store": ("US_FED", "widen_webhook"),
        "narrow_us_cold_store_to_match_webhook": ("US_FED", "narrow_cold_store"),
        "disjoint_smaller_us_webhook": ("US_FED", "disjoint"),
    }
    region, mode = mode_map[mutation_kind]
    if cat_doc["jurisdictions"][region]["origin"] == "package":
        _apply_packaged_subset_mutation(root, site_dir, region, mode)
    else:
        rt_path = _cloned_runtime_path(root, region)
        rt_doc = json.loads(rt_path.read_text(encoding="utf-8"))
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
        if mode == "widen_webhook":
            rt_doc["webhook_residency"]["allowed_region_suffixes"] = list(
                res_doc["regions"][region]["allowed_locations"]
            )
            rt_path.write_text(json.dumps(rt_doc, indent=2) + "\n", encoding="utf-8")
        elif mode == "narrow_cold_store":
            res_doc["regions"][region]["allowed_locations"] = list(
                rt_doc["webhook_residency"]["allowed_region_suffixes"]
            )
            res_path.write_text(json.dumps(res_doc, indent=2) + "\n", encoding="utf-8")
        elif mode == "disjoint":
            first = rt_doc["webhook_residency"]["allowed_region_suffixes"][0]
            disjoint_loc = "europe-west1" if region == "US_FED" else "us-central1"
            rt_doc["webhook_residency"]["allowed_region_suffixes"] = [
                first,
                disjoint_loc,
            ]
            rt_path.write_text(json.dumps(rt_doc, indent=2) + "\n", encoding="utf-8")

    rc, errs = check_jurisdiction_registry(
        repo_root=root,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc == 1
    assert any("webhook" in e.lower() for e in errs), errs


def test_all_package_catalog_passes_when_in_tree_jurisdictions_dir_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fresh git clones drop empty config/jurisdictions/ once all regions are packaged."""
    root, _ = _clone_package_repo_tree(tmp_path / "clean_clone", monkeypatch)
    # Strip any synthetic extension region (e.g. ZZ_SYNTH added during the
    # relocation extension leg) so clean_clone models an all-packaged repo.
    cat_path = root / "config" / "jurisdictions.json"
    cat_doc = json.loads(cat_path.read_text(encoding="utf-8"))
    extra_regions = [
        r
        for r in list(cat_doc.get("jurisdictions", {}))
        if r not in EXPECTED_CORE_REGIONS
    ]
    for region in extra_regions:
        cat_doc["jurisdictions"].pop(region, None)
        for p in (
            root / "config" / "compliance" / f"{region}_BASELINE.json",
            root / "config" / "thresholds" / f"{region}_BASELINE.json",
        ):
            p.unlink(missing_ok=True)
    if extra_regions:
        cat_doc["manifest_sha256"] = compute_manifest_sha256(cat_doc["jurisdictions"])
        cat_path.write_text(json.dumps(cat_doc, indent=2) + "\n", encoding="utf-8")
        (root / "config" / "compliance" / "residency.json").unlink(missing_ok=True)
    shutil.rmtree(root / "config" / "jurisdictions", ignore_errors=True)
    rc, errs = check_jurisdiction_registry(
        repo_root=root,
        runtime_jurisdictions=EXPECTED_CORE_REGIONS,
        runtime_regional_profiles=EXPECTED_CORE_REGIONS,
        runtime_framework_keys=FW_MAP,
        runtime_supported_regions=EXPECTED_CORE_REGIONS,
    )
    assert rc == 0, errs
    assert errs == []
