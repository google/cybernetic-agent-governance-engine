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
    shutil.copytree(
        REPO_ROOT / "config" / "jurisdictions",
        tmp_path / "config" / "jurisdictions",
    )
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
