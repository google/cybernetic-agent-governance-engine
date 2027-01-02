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

"""Tests for ``cage-conformance verify --jurisdiction`` (``jurisdiction-v1``, PR 5).

Verifies:
1. Stdlib-only isolated execution (``python -I -S``) with zero ``src`` /
   ``proof`` imports on ``vectors/jurisdiction_v1.json``.
2. Real repository ``US_FED``, ``EU_ECB``, and ``APAC_MAS`` bundles, plus a
   simulated D2 ``package`` bundle for ``APAC_MAS`` whose digests agree
   bit-for-bit with ``src.gateway.governance.jurisdiction.catalog``.
3. Strict architectural boundary keeping threshold polarity, ``superset_required``,
   ``overridden_paths``-to-``NormBinding`` coverage, and anti-self-waiver in the
   kernel (``assemble_governor()``) rather than duplicating them in stdlib.
4. Planted-defect failures across every ``JURISDICTION_RULES`` assertion
   (``bundle_structure``, ``manifest_integrity``, ``digest_integrity``,
   ``oscal_shape``, ``lula_envelope``, ``anti_stub``, ``ast_purity``) and CLI
   exit codes (0 conformant, 1 rule failure, 2 malformed/bad args).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import tomllib
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PACKAGE_ROOT = _REPO_ROOT / "packages" / "cage-conformance"
_PACKAGE_SRC = _PACKAGE_ROOT / "src"
if str(_PACKAGE_SRC) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_SRC))

import cage_conformance as cc  # noqa: E402
from cage_conformance.cli import main as cli_main  # noqa: E402
from cage_conformance.stream_invariants import jcs_bytes  # noqa: E402

from src.gateway.governance.jurisdiction.catalog import (  # noqa: E402
    JurisdictionCatalog,
    compute_content_tree_sha256,
    compute_manifest_sha256,
    load_catalog,
    resolve_logical_artifact,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

_VECTOR_PATH = _PACKAGE_SRC / "cage_conformance" / "vectors" / "jurisdiction_v1.json"

_PROVENANCE_FLAGS = [
    "--provider-id",
    "cage-jurisdiction-check",
    "--adapter-author-org",
    "Google LLC",
    "--counterparty-org",
    "Example Deployer",
    "--adapter-version",
    cc.__version__,
    "--adapter-commit",
    "2c88cb91",
    "--runner-org",
    "Google LLC",
    "--runner-identity",
    "ci@example.com",
]


def _jurisdiction_provenance(org: str = "Google LLC") -> cc.Provenance:
    adapter = cc.AdapterUnderTest(
        provider_id="cage-jurisdiction-check",
        adapter_author_org="Google LLC",
        counterparty_org="Example Deployer",
        adapter_version=cc.__version__,
        adapter_commit="2c88cb91",
        contract_profile=cc.MODE_PROFILES["jurisdiction"],
    )
    runner = cc.RunnerProvenance(
        runner_org=org,
        runner_identity="ci@example.com",
        cage_conformance_version=cc.__version__,
        timestamp_utc="2026-12-10T12:00:00+00:00",
    )
    return cc.build_provenance(adapter, runner)


def _fresh_vector() -> dict[str, Any]:
    return copy.deepcopy(json.loads(_VECTOR_PATH.read_text(encoding="utf-8")))


def _rehash_package_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Recompute file sha256, content_tree_sha256, and manifest_sha256 cleanly."""
    tree_entries: list[list[str]] = []
    for pf in bundle["package_files"]:
        if pf.get("content_b64") is not None:
            raw = base64.b64decode(pf["content_b64"].encode("ascii"))
        else:
            raw = str(pf["text"]).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        pf["sha256"] = digest
        tree_entries.append([pf["resource"], digest])
    tree_entries.sort(key=lambda item: item[0])
    tree_sha = hashlib.sha256(jcs_bytes(tree_entries)).hexdigest()
    bundle["catalog_entry"]["content_tree_sha256"] = tree_sha
    region = bundle["region"]
    if "catalog_manifest" in bundle:
        bundle["catalog_manifest"]["jurisdictions"][region] = copy.deepcopy(
            bundle["catalog_entry"]
        )
        bundle["catalog_manifest"]["manifest_sha256"] = hashlib.sha256(
            jcs_bytes(dict(bundle["catalog_manifest"]["jurisdictions"]))
        ).hexdigest()
    return bundle


def _load_yaml_lula_as_json(path: Path) -> dict[str, Any]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    comp_def = doc.get("component-definition")
    if isinstance(comp_def, dict):
        resources = comp_def.get("back-matter", {}).get("resources", [])
        for res in resources:
            if isinstance(res, dict) and isinstance(res.get("description"), str):
                res["description"] = yaml.safe_load(res["description"])
    return {"name": path.name, "document": doc}


def _build_real_region_bundle(
    *,
    region: str,
    ssp_rel: str,
    profile_rel: str,
    lula_rels: tuple[str, ...],
    repo_root: Path = _REPO_ROOT,
) -> dict[str, Any]:
    catalog_path = repo_root / "config" / "jurisdictions.json"
    catalog_doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    catalog_obj: JurisdictionCatalog = load_catalog(catalog_path)
    entry = copy.deepcopy(catalog_doc["jurisdictions"][region])
    fw_key = entry["framework_key"]
    fw_map = "NIST_SP800_53" if fw_key == "NIST" else fw_key

    def _resolve_path(logical: str) -> Path:
        return resolve_logical_artifact(
            logical,
            catalog=catalog_obj,
            repo_root=repo_root,
            allow_source_package_fallback=True,
            allow_in_tree_fallback=True,
        )

    def _read_text(logical: str) -> str:
        return _resolve_path(logical).read_text(encoding="utf-8")

    def _read_bytes(logical: str) -> bytes:
        return _resolve_path(logical).read_bytes()

    residency_path = _resolve_path("config/compliance/residency.json")
    if residency_path.is_file():
        in_tree_residency = json.loads(residency_path.read_text(encoding="utf-8"))
        include_in_tree_residency = region in in_tree_residency.get("regions", {})
    else:
        in_tree_residency = None
        include_in_tree_residency = False

    rel_paths = [
        f"config/compliance/{region}_BASELINE.json",
        f"config/thresholds/{region}_BASELINE.json",
        f"config/oscal/framework_mappings/{fw_map}.json",
        *(("config/compliance/residency.json",) if include_in_tree_residency else ()),
        entry["runtime_metadata_path"],
        ssp_rel,
        profile_rel,
        *lula_rels,
    ]
    artifact_digests = {
        rel: hashlib.sha256(_read_bytes(rel)).hexdigest() for rel in rel_paths
    }
    bundle: dict[str, Any] = {
        "schema_version": "cage-jurisdiction-bundle/1",
        "region": region,
        "catalog_entry": entry,
        "catalog_manifest": catalog_doc,
        "artifact_digests": artifact_digests,
        "compliance_baseline": json.loads(
            _read_text(f"config/compliance/{region}_BASELINE.json")
        ),
        "thresholds_baseline": json.loads(
            _read_text(f"config/thresholds/{region}_BASELINE.json")
        ),
        "framework_mapping": json.loads(
            _read_text(f"config/oscal/framework_mappings/{fw_map}.json")
        ),
        **({"residency": in_tree_residency} if include_in_tree_residency else {}),
        "runtime_metadata": json.loads(_read_text(entry["runtime_metadata_path"])),
        "oscal": {
            "ssp": yaml.safe_load(_read_text(ssp_rel)),
            "profile": yaml.safe_load(_read_text(profile_rel)),
        },
        "lula_validations": [
            _load_yaml_lula_as_json(_resolve_path(rel)) for rel in lula_rels
        ],
    }
    if entry.get("origin") == "package":
        artifacts = entry.get("artifacts", [])
        res_to_logical = {m["resource"]: m["logical"] for m in artifacts}
        first = artifacts[0]
        first_phys = _resolve_path(first["logical"])
        depth = len(Path(first["resource"]).parts)
        pkg_root = first_phys.parents[depth - 1]
        assert pkg_root / first["resource"] == first_phys
        package_files: list[dict[str, Any]] = []
        for phys in sorted(pkg_root.rglob("*")):
            if not phys.is_file() or phys.is_symlink():
                continue
            rel_parts = phys.relative_to(pkg_root).parts
            if any(
                part == "__pycache__" or part.endswith(".dist-info")
                for part in rel_parts
            ):
                continue
            if phys.suffix in (".pyc", ".pyo", ".pth"):
                continue
            res = phys.relative_to(pkg_root).as_posix()
            raw = phys.read_bytes()
            pf_item: dict[str, Any] = {
                "resource": res,
                "content_b64": base64.b64encode(raw).decode("ascii"),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
            if res in res_to_logical:
                pf_item["logical"] = res_to_logical[res]
            package_files.append(pf_item)
        bundle["package_files"] = package_files
    return bundle


def test_version_mode_profiles_and_parties_include_jurisdiction_v1() -> None:
    parsed = tomllib.loads(
        (_PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    version = parsed["project"]["version"]
    release_status = parsed["tool"]["cage"]["release"]["status"]
    assert version == cc.__version__
    assert tuple(int(part) for part in version.split(".")) >= (0, 5, 0)
    assert release_status in {"published", "unreleased"}
    assert cc.MODE_PROFILES["jurisdiction"] == "jurisdiction-v1"
    parties = cc.default_parties()
    assert "jurisdiction-v1" in parties


def test_jurisdiction_v1_runs_on_stdlib_alone_with_zero_monorepo_imports(
    tmp_path: Path,
) -> None:
    """Standalone verifier must verify vectors/jurisdiction_v1.json under python -I -S."""
    site = tmp_path / "site"
    shutil.copytree(
        _PACKAGE_SRC / "cage_conformance",
        site / "cage_conformance",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    bundle_copy = tmp_path / "bundle_under_test.json"
    shutil.copyfile(_VECTOR_PATH, bundle_copy)
    report_path = tmp_path / "report.json"

    argv = [
        "verify",
        "--jurisdiction",
        str(bundle_copy),
        "--output",
        str(report_path),
        *_PROVENANCE_FLAGS,
    ]
    script = "\n".join(
        [
            "import sys",
            f"sys.path.insert(0, {str(site)!r})",
            "from cage_conformance.cli import main",
            f"code = main({argv!r})",
            "leaked = sorted(m for m in sys.modules if m.split('.')[0] in {'src', 'proof', 'yaml', 'jsonschema', 'cryptography'})",
            "assert not leaked, leaked",
            "raise SystemExit(code)",
        ]
    )
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-I", "-S", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    raw_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert str(tmp_path) not in report_path.read_text(encoding="utf-8")
    validated = cc.validate_report(raw_report)
    assert validated.conformant is True
    assert validated.mode == "jurisdiction"
    assert validated.provenance.adapter_under_test.contract_profile == "jurisdiction-v1"
    assert [a.assertion_id for a in validated.assertions] == [
        cc.INPUT_ASSERTION,
        *cc.JURISDICTION_RULES,
    ]


@pytest.mark.parametrize(
    ("region", "ssp_rel", "profile_rel", "lula_rels"),
    [
        (
            "US_FED",
            "compliance/oscal/system-security-plan.yaml",
            "compliance/oscal/sp800053-profile.yaml",
            (
                "compliance/lula/lula-validation-a52.yaml",
                "compliance/lula/lula-validation-ftra.yaml",
            ),
        ),
        (
            "EU_ECB",
            "compliance/oscal/system-security-plan-eu-ecb.yaml",
            "compliance/oscal/eu-ai-act-profile.yaml",
            (
                "compliance/lula/lula-validation-eu-ai-act-art9.yaml",
                "compliance/lula/lula-validation-eu-fria.yaml",
                "compliance/lula/lula-validation-dora-art10.yaml",
                "compliance/lula/lula-validation-gdpr-art22.yaml",
            ),
        ),
        (
            "APAC_MAS",
            "compliance/oscal/system-security-plan-apac-mas.yaml",
            "compliance/oscal/mas-feat-profile.yaml",
            (
                "compliance/lula/lula-validation-mas-feat.yaml",
                "compliance/lula/lula-validation-mas-notice655.yaml",
                "compliance/lula/lula-validation-mas-trm-s6.yaml",
                "compliance/lula/lula-validation-mas-trm-runtime.yaml",
                "compliance/lula/lula-validation-mas-n655-custody.yaml",
            ),
        ),
    ],
)
def test_real_repo_jurisdiction_bundles_pass(
    region: str,
    ssp_rel: str,
    profile_rel: str,
    lula_rels: tuple[str, ...],
) -> None:
    bundle = _build_real_region_bundle(
        region=region,
        ssp_rel=ssp_rel,
        profile_rel=profile_rel,
        lula_rels=lula_rels,
    )
    digest = cc.InputDigest.of_bytes(f"{region.lower()}.json", jcs_bytes(bundle))
    report = cc.verify_jurisdiction(
        bundle, provenance=_jurisdiction_provenance(), inputs=(digest,)
    )
    assert report.conformant is True, [
        f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
    ]


def test_real_apac_mas_d2_package_bundle_agrees_with_catalog_content_tree_digest(
    tmp_path: Path,
) -> None:
    """PR 6b readiness: package bundle built from real APAC_MAS files verifies against catalog.py."""
    catalog_path = _REPO_ROOT / "config" / "jurisdictions.json"
    catalog_obj = load_catalog(catalog_path)

    def _resolve(logical: str) -> Path:
        return resolve_logical_artifact(
            logical,
            catalog=catalog_obj,
            repo_root=_REPO_ROOT,
            allow_source_package_fallback=True,
            allow_in_tree_fallback=True,
        )

    pkg_root = tmp_path / "cage_jurisdiction_apac_mas"
    logical_to_resource = {
        "config/compliance/APAC_MAS_BASELINE.json": "data/compliance/APAC_MAS_BASELINE.json",
        "config/thresholds/APAC_MAS_BASELINE.json": "data/thresholds/APAC_MAS_BASELINE.json",
        "config/oscal/framework_mappings/MAS_FEAT.json": "data/framework_mappings/MAS_FEAT.json",
        "config/jurisdictions/APAC_MAS_RUNTIME.json": "data/runtime/APAC_MAS_RUNTIME.json",
        "compliance/oscal/system-security-plan-apac-mas.yaml": "data/oscal/system-security-plan-apac-mas.yaml",
        "compliance/oscal/mas-feat-profile.yaml": "data/oscal/mas-feat-profile.yaml",
        "compliance/lula/lula-validation-mas-feat.yaml": "data/lula/lula-validation-mas-feat.yaml",
        "compliance/lula/lula-validation-mas-notice655.yaml": "data/lula/lula-validation-mas-notice655.yaml",
        "compliance/lula/lula-validation-mas-trm-s6.yaml": "data/lula/lula-validation-mas-trm-s6.yaml",
        "compliance/lula/lula-validation-mas-trm-runtime.yaml": "data/lula/lula-validation-mas-trm-runtime.yaml",
        "compliance/lula/lula-validation-mas-n655-custody.yaml": "data/lula/lula-validation-mas-n655-custody.yaml",
    }
    package_files: list[dict[str, Any]] = []
    init_path = pkg_root / "__init__.py"
    init_path.parent.mkdir(parents=True, exist_ok=True)
    init_src = (
        '"""CAGE APAC_MAS jurisdiction data package."""\n\n__version__ = "0.1.0"\n'
    )
    init_path.write_text(init_src, encoding="utf-8")
    package_files.append(
        {
            "resource": "__init__.py",
            "content_b64": base64.b64encode(init_src.encode("utf-8")).decode("ascii"),
            "sha256": hashlib.sha256(init_src.encode("utf-8")).hexdigest(),
        }
    )
    for logical, res in logical_to_resource.items():
        raw = _resolve(logical).read_bytes()
        dst = pkg_root / res
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        package_files.append(
            {
                "logical": logical,
                "resource": res,
                "content_b64": base64.b64encode(raw).decode("ascii"),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )

    expected_tree_sha = compute_content_tree_sha256(pkg_root)
    catalog_raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    apac_entry = copy.deepcopy(catalog_raw["jurisdictions"]["APAC_MAS"])
    apac_entry["origin"] = "package"
    apac_entry["trust_tier"] = "first_party_pinned"
    apac_entry["kind"] = "data"
    apac_entry["distribution"] = "cage-jurisdiction-apac-mas"
    apac_entry["version"] = "0.1.0"
    apac_entry["content_tree_sha256"] = expected_tree_sha
    apac_entry["artifacts"] = [
        {"logical": logical, "resource": res}
        for logical, res in logical_to_resource.items()
    ]
    catalog_raw["jurisdictions"]["APAC_MAS"] = apac_entry
    catalog_raw["manifest_sha256"] = compute_manifest_sha256(
        catalog_raw["jurisdictions"]
    )

    lula_rels = (
        "compliance/lula/lula-validation-mas-feat.yaml",
        "compliance/lula/lula-validation-mas-notice655.yaml",
        "compliance/lula/lula-validation-mas-trm-s6.yaml",
        "compliance/lula/lula-validation-mas-trm-runtime.yaml",
        "compliance/lula/lula-validation-mas-n655-custody.yaml",
    )
    bundle = {
        "schema_version": "cage-jurisdiction-bundle/1",
        "region": "APAC_MAS",
        "catalog_entry": apac_entry,
        "catalog_manifest": catalog_raw,
        "package_files": package_files,
        "compliance_baseline": json.loads(
            _resolve("config/compliance/APAC_MAS_BASELINE.json").read_text(
                encoding="utf-8"
            )
        ),
        "thresholds_baseline": json.loads(
            _resolve("config/thresholds/APAC_MAS_BASELINE.json").read_text(
                encoding="utf-8"
            )
        ),
        "framework_mapping": json.loads(
            _resolve("config/oscal/framework_mappings/MAS_FEAT.json").read_text(
                encoding="utf-8"
            )
        ),
        "runtime_metadata": json.loads(
            _resolve("config/jurisdictions/APAC_MAS_RUNTIME.json").read_text(
                encoding="utf-8"
            )
        ),
        "oscal": {
            "ssp": yaml.safe_load(
                _resolve(
                    "compliance/oscal/system-security-plan-apac-mas.yaml"
                ).read_text(encoding="utf-8")
            ),
            "profile": yaml.safe_load(
                _resolve("compliance/oscal/mas-feat-profile.yaml").read_text(
                    encoding="utf-8"
                )
            ),
        },
        "lula_validations": [
            _load_yaml_lula_as_json(_resolve(rel)) for rel in lula_rels
        ],
    }

    digest = cc.InputDigest.of_bytes("apac_mas_package.json", jcs_bytes(bundle))
    report = cc.verify_jurisdiction(
        bundle, provenance=_jurisdiction_provenance(), inputs=(digest,)
    )
    assert report.conformant is True, [
        f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
    ]


def test_real_apac_mas_bundle_resolves_when_relocated_without_in_tree_files(
    tmp_path: Path,
) -> None:
    """Bundle builder resolves APAC_MAS identically after relocation removes legacy files."""
    from scripts.check_relocation_dry_run import relocate_apac_mas_tree

    relocated_repo = tmp_path / "relocated_repo"
    shutil.copytree(_REPO_ROOT / "config", relocated_repo / "config")
    shutil.copytree(_REPO_ROOT / "compliance", relocated_repo / "compliance")
    src_apac_pkg = _REPO_ROOT / "packages" / "cage-jurisdiction-apac-mas"
    if src_apac_pkg.is_dir():
        shutil.copytree(
            src_apac_pkg,
            relocated_repo / "packages" / "cage-jurisdiction-apac-mas",
        )

    catalog_doc = json.loads(
        (relocated_repo / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    if catalog_doc["jurisdictions"]["APAC_MAS"]["origin"] == "in_tree":
        site_dir = (
            relocated_repo
            / ".venv"
            / "lib"
            / f"python{sys.version_info.major}.{sys.version_info.minor}"
            / "site-packages"
        )
        site_dir.mkdir(parents=True, exist_ok=True)
        relocate_apac_mas_tree(relocated_repo)

    assert not (
        relocated_repo / "config" / "compliance" / "APAC_MAS_BASELINE.json"
    ).exists()
    assert not (
        relocated_repo / "compliance" / "lula" / "lula-validation-mas-feat.yaml"
    ).exists()

    bundle = _build_real_region_bundle(
        region="APAC_MAS",
        ssp_rel="compliance/oscal/system-security-plan-apac-mas.yaml",
        profile_rel="compliance/oscal/mas-feat-profile.yaml",
        lula_rels=(
            "compliance/lula/lula-validation-mas-feat.yaml",
            "compliance/lula/lula-validation-mas-notice655.yaml",
            "compliance/lula/lula-validation-mas-trm-s6.yaml",
            "compliance/lula/lula-validation-mas-trm-runtime.yaml",
            "compliance/lula/lula-validation-mas-n655-custody.yaml",
        ),
        repo_root=relocated_repo,
    )
    assert bundle["catalog_entry"]["origin"] == "package"
    assert bundle["package_files"]
    digest = cc.InputDigest.of_bytes("apac_relocated.json", jcs_bytes(bundle))
    report = cc.verify_jurisdiction(
        bundle, provenance=_jurisdiction_provenance(), inputs=(digest,)
    )
    assert report.conformant is True, [
        f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
    ]


def test_jurisdiction_v1_defers_kernel_threshold_and_warrant_rules() -> None:
    """Kernel-enforced polarity, superset_required, NormBinding, and anti-self-waiver stay OUT."""
    bundle = _fresh_vector()
    # Values that kernel assemble_governor() intentionally rejects (#1087):
    # weaker cbf.gamma polarity (0.65 > 0.50), empty enabled_contracts,
    # unbound healthcare override, and requires_warrant=False self-waiver.
    bundle["thresholds_baseline"]["domains"]["finance"] = {
        "cbf": {"gamma": 0.65},
        "enabled_contracts": [],
        "confidence": {
            "min_trade_confidence": {"value": 0.10, "requires_warrant": False}
        },
    }
    bundle["thresholds_baseline"]["domains"]["healthcare"] = {"gamma": 0.25}
    bundle["catalog_entry"]["warrant_policy"] = "mandatory_all_overrides"

    thresh_bytes = (json.dumps(bundle["thresholds_baseline"], indent=2) + "\n").encode(
        "utf-8"
    )
    for pf in bundle["package_files"]:
        if pf.get("logical") == "config/thresholds/REF_JURIS_BASELINE.json":
            pf["content_b64"] = base64.b64encode(thresh_bytes).decode("ascii")
    _rehash_package_bundle(bundle)

    report = cc.verify_jurisdiction(
        bundle,
        provenance=_jurisdiction_provenance(),
        inputs=(cc.InputDigest.of_bytes("kernel_boundary.json", jcs_bytes(bundle)),),
    )
    assert report.conformant is True, [
        f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
    ]
    struct_assertion = next(
        a for a in report.assertions if a.assertion_id == "bundle_structure"
    )
    assert "declared_threshold_overrides=" in struct_assertion.detail
    assert "assemble_governor()" in struct_assertion.detail
    assert "requires_warrant=False" in struct_assertion.detail
    assert "domains.healthcare.gamma" in struct_assertion.detail


def _mutate_bundle_case(case: str) -> tuple[dict[str, Any], set[str]]:
    b = _fresh_vector()
    if case == "bad_schema_version":
        b["schema_version"] = "cage-jurisdiction-bundle/0"
        return b, {"bundle_structure"}
    if case == "unknown_top_key":
        b["unexpected_extra"] = True
        return b, {"bundle_structure"}
    if case == "mismatched_runtime_region":
        b["thresholds_baseline"]["_region"] = "EU_ECB"
        return b, {"bundle_structure", "digest_integrity"}
    if case == "manifest_digest_mismatch":
        b["catalog_manifest"]["manifest_sha256"] = "0" * 64
        return b, {"manifest_integrity"}
    if case == "endorsement_legal_warranty_claim":
        b["catalog_entry"]["endorsement"]["legal_warranty"] = True
        return b, {"manifest_integrity"}
    if case == "in_tree_with_package_keys":
        b["catalog_entry"]["origin"] = "in_tree"
        b["catalog_entry"]["trust_tier"] = "core"
        return b, {"manifest_integrity"}
    if case == "in_tree_missing_digests":
        b["catalog_entry"]["origin"] = "in_tree"
        b["catalog_entry"]["trust_tier"] = "core"
        for pkg_key in (
            "kind",
            "distribution",
            "version",
            "content_tree_sha256",
            "artifacts",
        ):
            b["catalog_entry"].pop(pkg_key, None)
        b.pop("package_files", None)
        b.pop("catalog_manifest", None)
        return b, {"digest_integrity"}
    if case == "package_content_tree_tampered":
        pf = next(
            item
            for item in b["package_files"]
            if item["resource"] == "data/residency.json"
        )
        tampered = json.loads(base64.b64decode(pf["content_b64"]).decode("utf-8"))
        tampered["tampered"] = True
        pf["content_b64"] = base64.b64encode(
            json.dumps(tampered).encode("utf-8")
        ).decode("ascii")
        return b, {"digest_integrity"}
    if case == "package_symlink_rejected":
        b["package_files"][0]["is_symlink"] = True
        return b, {"digest_integrity"}
    if case == "package_path_traversal":
        b["package_files"].append(
            {
                "resource": "../escape.txt",
                "text": "x",
                "sha256": hashlib.sha256(b"x").hexdigest(),
            }
        )
        return b, {"digest_integrity"}
    if case == "split_view_json_mismatch":
        b["runtime_metadata"]["evidence"]["worm_bucket_env_var"] = "TAMPERED_VAR"
        return b, {"digest_integrity"}
    if case == "oscal_ssp_missing_requirements":
        b["oscal"]["ssp"]["system-security-plan"]["control-implementation"][
            "implemented-requirements"
        ] = []
        return b, {"oscal_shape"}
    if case == "oscal_ssp_region_prop_mismatch":
        b["oscal"]["ssp"]["system-security-plan"]["metadata"]["props"][0]["value"] = (
            "EU_ECB"
        )
        return b, {"oscal_shape"}
    if case == "oscal_profile_missing_imports":
        b["oscal"]["profile"]["profile"]["imports"] = []
        return b, {"oscal_shape"}
    if case == "lula_multiple_validate_heads":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["provider"]["opa-spec"]["rego"] += "\nvalidate if {\n  true\n}\n"
        return b, {"lula_envelope"}
    if case == "lula_missing_input_count":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["provider"]["opa-spec"]["rego"] = "\n".join(
            [
                "package lula",
                "import future.keywords.if",
                "validate if {",
                "  input.ref_status.controls_active == true",
                "  input.ref_status.evidence_age_seconds < 172800",
                "  input.ref_status.controls_active == true",
                "}",
            ]
        )
        return b, {"lula_envelope"}
    if case == "lula_k8s_missing_namespaces":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["domain"] = {
            "type": "kubernetes",
            "kubernetes-spec": {
                "resources": [
                    {"name": "ref_status", "resource-rule": {"resource": "deployments"}}
                ]
            },
        }
        return b, {"lula_envelope"}
    if case == "anti_stub_default_allow_true":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["provider"]["opa-spec"]["rego"] = "\n".join(
            [
                "package lula",
                "import future.keywords.if",
                "default allow = true",
                "validate if {",
                "  count(input.ref_status) > 0",
                "  input.ref_status.controls_active == true",
                "}",
            ]
        )
        return b, {"anti_stub"}
    if case == "anti_stub_trivial_rego_lines":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["provider"]["opa-spec"]["rego"] = "\n".join(
            [
                "package lula",
                "validate if {",
                "  count(input.ref_status) > 0",
            ]
        )
        return b, {"anti_stub"}
    if case == "anti_stub_metadata_marker":
        b["lula_validations"][0]["document"]["component-definition"]["metadata"][
            "title"
        ] = "TODO Lula Validation"
        return b, {"anti_stub"}
    if case == "anti_stub_empty_requests":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["domain"]["api-spec"]["requests"] = []
        return b, {"lula_envelope", "anti_stub"}
    if case == "ast_data_package_extra_module":
        b["package_files"].append(
            {
                "resource": "helper.py",
                "text": "def f():\n    return 1\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "ast_spi_src_import":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "tier.py",
                "text": "from src.gateway.governance import constants\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "ast_spi_dynamic_import":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "tier.py",
                "text": "import importlib as imp\nmod = imp.import_module('json')\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "ast_spi_eval_sink":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "tier.py",
                "text": "VALUE = eval('1 + 1')\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "ast_spi_syntax_error":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "tier.py",
                "text": "def broken(:\n    pass\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "empty_bundle_object":
        return {}, {
            cc.INPUT_ASSERTION,
            "bundle_structure",
            "manifest_integrity",
            "digest_integrity",
            "oscal_shape",
            "lula_envelope",
            "anti_stub",
        }
    if case == "malformed_runtime_metadata_and_d2_fields":
        b["runtime_metadata"]["schema_version"] = "bad/0"
        b["runtime_metadata"]["webhook_residency"] = "bad"
        b["catalog_entry"]["provenance"]["maintainer_standing"] = "unknown"
        b["catalog_entry"]["attestation"]["evidence_basis"] = "bad"
        b["catalog_entry"]["warrant_policy"] = "invalid_policy"
        b["catalog_entry"]["runtime_metadata_path"] = "unmapped/runtime.json"
        b["catalog_manifest"]["jurisdictions"]["bad-region"] = {}
        return b, {"bundle_structure", "manifest_integrity"}
    if case == "malformed_runtime_cold_store":
        b["runtime_metadata"]["evidence"]["cold_store"] = {
            "jurisdiction": "",
            "env_var": "",
            "allowed_locations": [],
        }
        return b, {"bundle_structure", "digest_integrity"}
    if case == "lula_kubernetes_valid_shape_bad_component":
        b["lula_validations"][0]["document"]["component-definition"]["components"] = []
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["domain"] = {
            "type": "kubernetes",
            "kubernetes-spec": {
                "resources": [
                    {
                        "name": "k8s-res",
                        "resource-rule": {"namespaces": ["governance-stack"]},
                    }
                ]
            },
        }
        return b, {"lula_envelope"}
    if case == "ast_data_init_with_runtime_call":
        b["package_files"][0].pop("content_b64", None)
        b["package_files"][0]["text"] = "__version__ = '1.0'\nprint('hi')\n"
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "lula_file_domain_and_validate_true":
        res = b["lula_validations"][0]["document"]["component-definition"][
            "back-matter"
        ]["resources"][0]["description"]
        res["domain"] = {"type": "file", "file-spec": {"files": ["a.txt"]}}
        res["provider"]["opa-spec"]["output"]["validation"] = ""
        res["provider"]["opa-spec"]["rego"] = "package lula\nvalidate := true\n"
        return b, {"lula_envelope", "anti_stub"}
    if case == "digest_bad_b64_and_invalid_artifact_hex":
        b["package_files"][0].pop("text", None)
        b["package_files"][0]["content_b64"] = "!!!not-base64!!!"
        b["artifact_digests"] = {"config/compliance/REF.json": "xyz"}
        return b, {"digest_integrity"}
    if case == "ast_spi_forbidden_cloud_and_exec":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "spi_mod.py",
                "text": "import boto3\nfrom subprocess import run\nexec('x=1')\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "ast_spi_builtins_handle_sink":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "spi_mod.py",
                "text": "import builtins\n__builtins__['exec']('x=1')\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "ast_spi_os_process_sink":
        b["catalog_entry"]["kind"] = "spi"
        b["package_files"].append(
            {
                "resource": "spi_mod.py",
                "text": "import os\nos.system('id')\nos.popen('id').read()\n",
            }
        )
        _rehash_package_bundle(b)
        return b, {"ast_purity"}
    if case == "digest_sha256_and_metadata_path_rejected":
        b["package_files"][0]["sha256"] = "0" * 64
        b["package_files"].append(
            {
                "resource": "__pycache__/cached.pyc",
                "text": "bad",
            }
        )
        return b, {"digest_integrity"}
    if case == "external_with_spi_rejected":
        b["catalog_entry"]["trust_tier"] = "external"
        b["catalog_entry"]["kind"] = "spi"
        b["catalog_entry"]["warrant_policy"] = "mandatory_all_overrides"
        b["catalog_entry"]["obligation_factory"] = "none"
        return b, {"manifest_integrity"}
    if case == "external_with_per_norm_warrant_policy_rejected":
        b["catalog_entry"]["trust_tier"] = "external"
        b["catalog_entry"]["kind"] = "data"
        b["catalog_entry"]["warrant_policy"] = "per_norm_declaration"
        b["catalog_entry"]["obligation_factory"] = "none"
        return b, {"manifest_integrity"}
    raise AssertionError(f"Unhandled case {case}")


@pytest.mark.parametrize(
    "case",
    [
        "bad_schema_version",
        "unknown_top_key",
        "mismatched_runtime_region",
        "manifest_digest_mismatch",
        "endorsement_legal_warranty_claim",
        "in_tree_with_package_keys",
        "in_tree_missing_digests",
        "package_content_tree_tampered",
        "package_symlink_rejected",
        "package_path_traversal",
        "split_view_json_mismatch",
        "oscal_ssp_missing_requirements",
        "oscal_ssp_region_prop_mismatch",
        "oscal_profile_missing_imports",
        "lula_multiple_validate_heads",
        "lula_missing_input_count",
        "lula_k8s_missing_namespaces",
        "anti_stub_default_allow_true",
        "anti_stub_trivial_rego_lines",
        "anti_stub_metadata_marker",
        "anti_stub_empty_requests",
        "ast_data_package_extra_module",
        "ast_spi_src_import",
        "ast_spi_dynamic_import",
        "ast_spi_eval_sink",
        "ast_spi_syntax_error",
        "empty_bundle_object",
        "malformed_runtime_metadata_and_d2_fields",
        "malformed_runtime_cold_store",
        "lula_kubernetes_valid_shape_bad_component",
        "ast_data_init_with_runtime_call",
        "lula_file_domain_and_validate_true",
        "digest_bad_b64_and_invalid_artifact_hex",
        "ast_spi_forbidden_cloud_and_exec",
        "ast_spi_builtins_handle_sink",
        "ast_spi_os_process_sink",
        "digest_sha256_and_metadata_path_rejected",
        "external_with_spi_rejected",
        "external_with_per_norm_warrant_policy_rejected",
    ],
)
def test_jurisdiction_v1_rejects_planted_defects(case: str) -> None:
    mutated, expected_failed = _mutate_bundle_case(case)
    report = cc.verify_jurisdiction(
        mutated,
        provenance=_jurisdiction_provenance(),
        inputs=(cc.InputDigest.of_bytes(f"{case}.json", jcs_bytes(mutated)),),
    )
    assert report.conformant is False
    failed = {a.assertion_id for a in report.assertions if not a.passed}
    assert expected_failed <= failed, (
        f"{case}: expected {expected_failed}, got {failed}"
    )


def test_jurisdiction_v1_spi_pure_python_module_passes_and_notes_override_free_text() -> (
    None
):
    bundle = _fresh_vector()
    bundle["catalog_entry"]["kind"] = "spi"
    bundle["package_files"].append(
        {
            "resource": "obligations.py",
            "text": (
                "from dataclasses import dataclass\n\n"
                "@dataclass(frozen=True)\n"
                "class RefObligation:\n"
                "    name: str = 'ref_check'\n"
            ),
        }
    )
    # Match check_lula_stub_count behavior: 'stub' inside Notes: prose is allowed
    bundle["lula_validations"][0]["document"]["component-definition"]["metadata"][
        "remarks"
    ] = "Region: REF_JURIS.\nNotes: Legacy stub reference note (historical)."
    _rehash_package_bundle(bundle)

    report = cc.verify_jurisdiction(
        bundle,
        provenance=_jurisdiction_provenance(),
        inputs=(cc.InputDigest.of_bytes("spi_ok.json", jcs_bytes(bundle)),),
    )
    assert report.conformant is True, [
        f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
    ]


def test_cli_jurisdiction_exit_codes_and_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import io

    out = tmp_path / "juris_report.json"
    assert (
        cli_main(
            [
                "verify",
                "--jurisdiction",
                str(_VECTOR_PATH),
                "--output",
                str(out),
                *_PROVENANCE_FLAGS,
            ]
        )
        == 0
    )
    assert "cage-conformance jurisdiction: CONFORMANT" in capsys.readouterr().out
    assert cli_main(["verify-report", str(out)]) == 0
    assert "posture=AUTHOR_SELF_TEST" in capsys.readouterr().out

    # Stdin support
    raw_bytes = _VECTOR_PATH.read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw_bytes)))
    assert cli_main(["verify", "--jurisdiction", "-", *_PROVENANCE_FLAGS]) == 0
    assert "input:    <stdin>" in capsys.readouterr().out

    # Rule violation -> exit 1
    bad_bundle = _fresh_vector()
    bad_bundle["catalog_entry"]["endorsement"]["legal_warranty"] = True
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(bad_bundle), encoding="utf-8")
    assert (
        cli_main(["verify", "--jurisdiction", str(bad_path), *_PROVENANCE_FLAGS]) == 1
    )

    # Non-JSON / non-object JSON / --profile conflict / missing file -> exit 2
    not_obj = tmp_path / "list.json"
    not_obj.write_text("[]", encoding="utf-8")
    assert cli_main(["verify", "--jurisdiction", str(not_obj), *_PROVENANCE_FLAGS]) == 2
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert (
        cli_main(["verify", "--jurisdiction", str(bad_json), *_PROVENANCE_FLAGS]) == 2
    )
    assert (
        cli_main(
            [
                "verify",
                "--jurisdiction",
                str(_VECTOR_PATH),
                "--profile",
                "substrate-v1",
                *_PROVENANCE_FLAGS,
            ]
        )
        == 2
    )
    assert (
        cli_main(
            [
                "verify",
                "--jurisdiction",
                str(tmp_path / "missing.json"),
                *_PROVENANCE_FLAGS,
            ]
        )
        == 2
    )


def test_oscal_shape_accepts_remarks_and_by_components_narrative() -> None:
    """OSCAL 1.0.4 SSP implemented-requirements may carry narrative in remarks or by-components[].description."""
    for variant in ("remarks", "by_components"):
        bundle = _fresh_vector()
        reqs = bundle["oscal"]["ssp"]["system-security-plan"]["control-implementation"][
            "implemented-requirements"
        ]
        assert reqs
        req0 = dict(reqs[0])
        narrative = str(
            req0.pop("description", "") or req0.pop("remarks", "") or "narrative"
        )
        req0.pop("description", None)
        req0.pop("remarks", None)
        if variant == "remarks":
            req0["remarks"] = narrative
        else:
            req0["by-components"] = [
                {
                    "component-uuid": "11111111-1111-4111-8111-111111111111",
                    "description": narrative,
                }
            ]
        reqs[0] = req0
        _rehash_package_bundle(bundle)
        report = cc.verify_jurisdiction(
            bundle,
            provenance=_jurisdiction_provenance(),
            inputs=(cc.InputDigest.of_bytes(f"{variant}.json", jcs_bytes(bundle)),),
        )
        assert report.conformant is True, [
            f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
        ]

    # Missing all of description, remarks, and non-empty by-components description fails oscal_shape
    bad = _fresh_vector()
    req_bad = dict(
        bad["oscal"]["ssp"]["system-security-plan"]["control-implementation"][
            "implemented-requirements"
        ][0]
    )
    req_bad.pop("description", None)
    req_bad.pop("remarks", None)
    req_bad["by-components"] = [
        {"component-uuid": "11111111-1111-4111-8111-111111111111", "description": "  "}
    ]
    bad["oscal"]["ssp"]["system-security-plan"]["control-implementation"][
        "implemented-requirements"
    ][0] = req_bad
    _rehash_package_bundle(bad)
    bad_report = cc.verify_jurisdiction(
        bad,
        provenance=_jurisdiction_provenance(),
        inputs=(cc.InputDigest.of_bytes("missing_narrative.json", jcs_bytes(bad)),),
    )
    failed = {a.assertion_id for a in bad_report.assertions if not a.passed}
    assert "oscal_shape" in failed
