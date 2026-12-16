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

"""End-to-end package-relocation tests for PR 2 catalog-backed readers."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.lib import jurisdiction_relocation as jr
from src.gateway.governance.jurisdiction.catalog import (
    compute_content_tree_sha256,
    compute_manifest_sha256,
    resolve_logical_artifact,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _build_relocated_apac_workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create a minimal scratch workspace where APAC_MAS artifacts live only in a package."""
    work_repo = tmp_path / "repo"
    work_repo.mkdir()

    # Share src/ via symlink only ABOVE repo subdirectories we don't resolve through catalog;
    # wait: copy lightweight config/ and compliance/ needed by readers, and set PYTHONPATH=work_repo
    # ? No: modules derive _REPO_ROOT from Path(__file__). So copy the light src/ tree + config/ + compliance/.
    shutil.copytree(REPO_ROOT / "src", work_repo / "src")
    shutil.copytree(REPO_ROOT / "config", work_repo / "config")
    shutil.copytree(REPO_ROOT / "compliance", work_repo / "compliance")

    # Build package root containing relocated APAC_MAS artifacts under data/...
    site_dir = tmp_path / "site_packages"
    pkg_dir = site_dir / "cage_jurisdiction_apac_mas"
    data_dir = pkg_dir / "data"

    artifact_mappings: list[dict[str, str]] = []
    for art in jr.ARTIFACTS:
        in_copied = work_repo / art.legacy
        src_file = (
            in_copied
            if in_copied.is_file()
            else resolve_logical_artifact(art.legacy, repo_root=REPO_ROOT)
        )
        rel_in_data = art.relocated.split("/data/", 1)[1]
        dst_file = data_dir / rel_in_data
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)
        # Remove legacy in-tree copy so readers can succeed ONLY via catalog resolution.
        if in_copied.exists():
            in_copied.unlink()
        artifact_mappings.append(
            {
                "logical": art.legacy,
                "resource": f"data/{rel_in_data}",
            }
        )

    runtime_logical = "config/jurisdictions/APAC_MAS_RUNTIME.json"
    in_copied_rt = work_repo / runtime_logical
    runtime_src = (
        in_copied_rt
        if in_copied_rt.is_file()
        else resolve_logical_artifact(runtime_logical, repo_root=REPO_ROOT)
    )
    runtime_dst = data_dir / "jurisdictions" / "APAC_MAS_RUNTIME.json"
    runtime_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(runtime_src, runtime_dst)
    if in_copied_rt.exists():
        in_copied_rt.unlink()
    artifact_mappings.append(
        {
            "logical": runtime_logical,
            "resource": "data/jurisdictions/APAC_MAS_RUNTIME.json",
        }
    )

    dist_info = site_dir / "cage_jurisdiction_apac_mas-0.1.0.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: cage-jurisdiction-apac-mas\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (dist_info / "RECORD").write_text("", encoding="utf-8")

    # Rewrite work_repo/config/jurisdictions.json with APAC_MAS -> origin: package.
    catalog_path = work_repo / "config" / "jurisdictions.json"
    catalog_data = json.loads(catalog_path.read_text(encoding="utf-8"))
    apac = dict(catalog_data["jurisdictions"]["APAC_MAS"])
    apac.update(
        {
            "origin": "package",
            "kind": "data",
            "trust_tier": "first_party_pinned",
            "distribution": "cage-jurisdiction-apac-mas",
            "version": "0.1.0",
            "content_tree_sha256": compute_content_tree_sha256(pkg_dir),
            "attestation": {
                "mode": "repo_sha256_pin",
                "trust_anchor_ref": None,
                "evidence_basis": "mixed",
            },
            "artifacts": artifact_mappings,
        }
    )
    catalog_data["jurisdictions"]["APAC_MAS"] = apac
    catalog_data["manifest_sha256"] = compute_manifest_sha256(
        catalog_data["jurisdictions"]
    )
    catalog_path.write_text(json.dumps(catalog_data, indent=2) + "\n", encoding="utf-8")
    return work_repo, site_dir, pkg_dir


def test_pr2_readers_resolve_relocated_apac_mas_package_end_to_end(
    tmp_path: Path,
) -> None:
    """Verify all PR 2 kernel readers resolve relocated APAC_MAS artifacts cleanly and fail closed on tampering."""
    work_repo, site_dir, pkg_dir = _build_relocated_apac_workspace(tmp_path)
    cache_dir = tmp_path / "writable_normative_cache"

    probe_script = """
import asyncio
import os
from pathlib import Path

from src.gateway.governance.constants import (
    ControlRegistry,
    GovernanceControl,
    HITL_CITATIONS,
    INJECTION_CITATION,
    PII_RETENTION_AUTHORITY,
)
from src.gateway.governance.evidence.residency import get_regional_rule
from src.gateway.governance.normative_provider import (
    NormativeBaseline,
    NormativeProviderDaemon,
    StubNormativeProvider,
)
from src.gateway.governance.oscal_ssp_exporter import (
    FrameworkRouter,
    _REGION_TO_FRAMEWORK_KEY,
    main as exporter_main,
)
from src.gateway.governance.schemas.regional_overlay import (
    load_regional_domains,
    regional_baseline_path,
)

pkg_dir = Path(os.environ["_TEST_PKG_DIR"])
cache_dir = Path(os.environ["_TEST_CACHE_DIR"])

# 1. Legacy paths must be absent in relocated repo.
assert not Path("config/compliance/APAC_MAS_BASELINE.json").exists()
assert not Path("config/thresholds/APAC_MAS_BASELINE.json").exists()
assert not Path("config/oscal/framework_mappings/MAS_FEAT.json").exists()
assert not Path("compliance/oscal/system-security-plan-apac-mas.yaml").exists()
assert not Path("config/jurisdictions/APAC_MAS_RUNTIME.json").exists()

# Verify PR 4a runtime metadata & refactored readers also resolve from the package.
from src.compliance_bridge.types import get_control_meta, get_sla_seconds
from src.gateway.governance.jurisdiction.catalog import load_runtime_metadata
rt_meta = load_runtime_metadata("APAC_MAS")
assert rt_meta.region == "APAC_MAS"
assert "MAS-FEAT-1" in get_control_meta("APAC_MAS")
assert get_sla_seconds("APAC_MAS")["MAS-FEAT-1"] == 86400

# 2. ControlRegistry + import-time HITL constants resolved from package.
reg = ControlRegistry()
assert reg.active_region == "APAC_MAS"
assert "MAS FEAT" in reg.get_mapping(GovernanceControl.AGENT_CONFIDENCE_THRESHOLD)["primary_framework"]
assert "APAC_MAS" in HITL_CITATIONS
assert "APAC_MAS" in PII_RETENTION_AUTHORITY
assert "APAC_MAS" in INJECTION_CITATION

# 3. Threshold overlay resolved from package.
thresh_path = regional_baseline_path("APAC_MAS")
assert thresh_path.is_relative_to(pkg_dir.resolve())
domains = load_regional_domains("APAC_MAS")
assert "finance" in domains

# 4. Residency rule resolves from packaged APAC_MAS_RUNTIME.json (no residency.json fallback).
from src.gateway.governance.evidence.residency import load_residency_config
from src.gateway.governance.jurisdiction.catalog import JurisdictionCatalogError
from src.compliance_bridge.governance_webhook import WebhookRegistry

assert not Path("config/compliance/residency.json").exists() or "APAC_MAS" not in load_residency_config()["regions"]
try:
    load_residency_config(region="APAC_MAS")
except JurisdictionCatalogError:
    pass
else:
    raise AssertionError("load_residency_config(region='APAC_MAS') must fail closed")

rule = get_regional_rule("APAC_MAS")
assert rule.env_var == "EVIDENCE_COLD_STORE_BUCKET_APAC"
assert set(rule.allowed_locations) == {
    "asia-southeast1",
    "asia-southeast2",
    "asia-east1",
    "ap-southeast-1",
    "ap-southeast-2",
}

os.environ["CAGE_ENV"] = "production"
wh_reg = WebhookRegistry()
wh_reg._check_region_guard("https://svc.asia-southeast1.run.app/events")
wh_reg._check_region_guard("https://svc.asia-southeast2.run.app/events")
for blocked_loc in ("asia-east1", "ap-southeast-1", "ap-southeast-2"):
    try:
        wh_reg._check_region_guard(f"https://svc.{blocked_loc}.run.app/events")
    except ValueError:
        pass
    else:
        raise AssertionError(f"Webhook allowed cold-store-only location {blocked_loc}")
os.environ["CAGE_ENV"] = "test"

# Removing config/compliance/residency.json (if still present) leaves APAC_MAS package rule resolvable.
residency_file = Path("config/compliance/residency.json")
if residency_file.is_file():
    residency_file.unlink()
assert get_regional_rule("APAC_MAS").env_var == "EVIDENCE_COLD_STORE_BUCKET_APAC"

# 5. Normative provider reads package baseline and writes fetched updates to cache_dir.
stub = StubNormativeProvider()
fetched = asyncio.run(stub.fetch_baseline("APAC_MAS"))
assert fetched.is_valid

class FakeProvider:
    async def fetch_baseline(self, region: str) -> NormativeBaseline:
        return NormativeBaseline(region=region, profile={"ok": True})

daemon = NormativeProviderDaemon(provider=FakeProvider())
asyncio.run(daemon.boot_fetch())
assert (cache_dir / "APAC_MAS_BASELINE.json").exists()

# 6. Exporter FrameworkRouter, region->framework key map, and export --check pass on relocated SSP.
assert _REGION_TO_FRAMEWORK_KEY["APAC_MAS"] == "MAS_FEAT"
router = FrameworkRouter.get("MAS_FEAT")
assert router.framework_id == "MAS_FEAT"
assert exporter_main(["export", "--check"]) == 0
"""

    env = dict(os.environ)
    env["PYTHONPATH"] = f"{work_repo}{os.pathsep}{site_dir}"
    env["CAGE_ENV"] = "test"
    env["CAGE_DEPLOYMENT_REGION"] = "APAC_MAS"
    env["CAGE_NORMATIVE_CACHE_DIR"] = str(cache_dir)
    env["_TEST_PKG_DIR"] = str(pkg_dir)
    env["_TEST_CACHE_DIR"] = str(cache_dir)
    env.pop("CAGE_EXPECTED_JURISDICTIONS_SHA256", None)

    res = subprocess.run(
        [sys.executable, "-c", probe_script],
        cwd=work_repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"

    # Tamper a packaged resource file and confirm cold startup fails closed with digest error.
    tamper_target = pkg_dir / "data" / "thresholds" / "APAC_MAS_BASELINE.json"
    orig_thresh = tamper_target.read_text(encoding="utf-8")
    tamper_target.write_text('{"tampered": true}\n', encoding="utf-8")
    tamper_res = subprocess.run(
        [
            sys.executable,
            "-c",
            "from src.gateway.governance.schemas.regional_overlay import load_regional_domains; load_regional_domains('APAC_MAS')",
        ],
        cwd=work_repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert tamper_res.returncode != 0
    assert "content_tree_sha256 mismatch" in tamper_res.stderr

    tamper_target.write_text(orig_thresh, encoding="utf-8")
    rt_pkg_file = pkg_dir / "data" / "jurisdictions" / "APAC_MAS_RUNTIME.json"
    rt_pkg_file.write_text('{"tampered": true}\n', encoding="utf-8")
    rt_tamper_res = subprocess.run(
        [
            sys.executable,
            "-c",
            "from src.gateway.governance.evidence.residency import get_regional_rule; get_regional_rule('APAC_MAS')",
        ],
        cwd=work_repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert rt_tamper_res.returncode != 0
    assert "content_tree_sha256 mismatch" in rt_tamper_res.stderr
