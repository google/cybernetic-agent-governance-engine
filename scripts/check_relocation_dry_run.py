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

"""Verification gate for jurisdiction externalization (``relocation-dry-run``).

Runs clean scratch-tree legs from ``--source`` at ``--rev``:

1. **integrity**:
   Verifies a packaged region (``APAC_MAS``, ``EU_ECB``, or ``US_FED`` with
   ``origin: "package"``) end-to-end without duplicating the full CI pytest or
   unrelated lint-gate sweeps: asserts zero shadowed legacy files, all expected
   package payload files present, strict dist-only ``site-packages`` resolution
   via ``_run_probe(verify_installed_dist=True)`` (plus live SPI ``FriaTier``
   execution for ``EU_ECB``), passing baselines for nominated gates/tests, and
   strict planted-mutation detection across every defect in the region's
   ``MUTATIONS`` table.

2. **parity** (cross-revision / pre-relocation mode):
   When ``--untouched-rev`` is given or the target region is still ``in_tree``,
   compares ``untouched`` and ``relocated`` trees across the full pytest suite,
   all CI/exporter gates, byte parity, citations, and mutations. Once the
   region is already packaged and ``--untouched-rev`` is unset, delegates to
   ``integrity``.

3. **extension**:
   Builds an ``extension`` tree on top of ``relocated`` with a data-only
   fixture region (``ZZ_SYNTH``) registered solely through data files (zero
   Python source edits). Collects test inventories across both trees, runs the
   pytest suite on the extended tree (without duplicating the full baseline
   suite already covered by ``Pytest Logic Tests``), verifies zero vanished
   tests, zero non-``ZZ_SYNTH`` additions, passing non-skipped ``ZZ_SYNTH``
   additions, zero failing tests, and passing CI/exporter gates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.lib import jurisdiction_relocation as jr  # noqa: E402
from src.gateway.governance.jurisdiction.catalog import (  # noqa: E402
    JurisdictionCatalogError,
    compute_content_tree_sha256,
    compute_manifest_sha256,
    resolve_logical_artifact,
)

try:
    from defusedxml import ElementTree as DefusedET
except ImportError:  # pragma: no cover - runtime checked cleanly in run_dry_run
    DefusedET = None  # type: ignore[assignment]

APAC_RUNTIME_LOGICAL = "config/jurisdictions/APAC_MAS_RUNTIME.json"
APAC_RUNTIME_RESOURCE = "data/jurisdictions/APAC_MAS_RUNTIME.json"
APAC_PKG_DIR_REL = Path("packages/cage-jurisdiction-apac-mas")
APAC_DIST_NAME = "cage-jurisdiction-apac-mas"
APAC_IMPORT_PKG = "cage_jurisdiction_apac_mas"
APAC_PKG_VERSION = "0.1.0"

EU_PKG_DIR_REL = Path("packages/cage-jurisdiction-eu-ecb")
EU_DIST_NAME = "cage-jurisdiction-eu-ecb"
EU_IMPORT_PKG = "cage_jurisdiction_eu_ecb"
EU_PKG_VERSION = "0.1.0"
EU_RUNTIME_LOGICAL = "config/jurisdictions/EU_ECB_RUNTIME.json"
EU_RUNTIME_RESOURCE = "data/jurisdictions/EU_ECB_RUNTIME.json"

US_PKG_DIR_REL = Path("packages/cage-jurisdiction-us-fed")
US_DIST_NAME = "cage-jurisdiction-us-fed"
US_IMPORT_PKG = "cage_jurisdiction_us_fed"
US_PKG_VERSION = "0.1.0"
US_RUNTIME_LOGICAL = "config/jurisdictions/US_FED_RUNTIME.json"
US_RUNTIME_RESOURCE = "data/jurisdictions/US_FED_RUNTIME.json"

ZZ_SYNTH_REGION = "ZZ_SYNTH"
ZZ_SYNTH_FRAMEWORK = "ZZ_SYNTH_FW"

SCRUBBED_ENV: frozenset[str] = frozenset(
    {
        "VIRTUAL_ENV",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTEST_CURRENT_TEST",
        "MPLCONFIGDIR",
    }
)


def _clean_base_env() -> dict[str, str]:
    """Return environment scrubbed of virtualenv overrides and ambient ``CAGE_*`` vars."""
    return {
        k: v
        for k, v in os.environ.items()
        if k not in SCRUBBED_ENV and not k.startswith("CAGE_")
    }


_NODEID_RE = re.compile(r"^[^/\s].*::.+")
_SCAN_COUNT_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("docs_audited", re.compile(r"Auditing\s+(\d+)\s+documentation files")),
    ("manifests_scanned", re.compile(r"Scanned\s+(\d+)\s+manifest\(s\)")),
    ("rego_bodies", re.compile(r"extracted\s+(\d+)\s+Rego policy")),
    ("stubs_found", re.compile(r"Stubs found:\s*(\d+)")),
    (
        "ssp_parity",
        re.compile(
            r"Lula<->SSP status parity:\s+(\d+)\s+planned,\s+(\d+)\s+active\s+across\s+(\d+)\s+SSP"
        ),
    ),
    (
        "yaml_keys_files",
        re.compile(r"Scanning\s+(\d+)\s+YAML file\(s\)\s+\((\d+)\s+mappings\)"),
    ),
    (
        "domain_literals_files",
        re.compile(r"scanned\s+(\d+)\s+files"),
    ),
    (
        "vendor_brands_files",
        re.compile(r"in\s+(\d+)\s+Python files or\s+(\d+)\s+paths"),
    ),
    (
        "stpa_sources",
        re.compile(
            r"Scanned\s+(\d+)\s+STPA source file\(s\)\s+and\s+(\d+)\s+generated"
        ),
    ),
    (
        "lula_rbac",
        re.compile(
            r"verified\s+(\d+)\s+Kubernetes resource-rule\(s\)\s+across\s+(\d+)\s+in-cluster Lula manifest\(s\)"
        ),
    ),
    (
        "k8s_selectors",
        re.compile(r"verified\s+(\d+)\s+Kubernetes selectors"),
    ),
    (
        "oscal_claims",
        re.compile(r"All\s+(\d+)\s+.*?claim\(s\)"),
    ),
)

_MANIFEST_SHA_LINE_RE = re.compile(r"manifest_sha256=[0-9a-f]{16}")
_SITE_PKG_DATA_RE = re.compile(
    r"\.venv/lib/python[0-9.]+/site-packages/" + re.escape(APAC_IMPORT_PKG) + r"/data/"
)
_MPL_TMP_RE = re.compile(r"matplotlib-[A-Za-z0-9_]+")
_ADDED_PKG_COUNT_GATES: frozenset[str] = frozenset(
    {"check_domain_literals", "check_vendor_brands"}
)

#: Candidate test targets (file or nodeid) and gates mapped per planted mutation key.
MUTATION_DETECTORS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "thresholds_baseline": (
        (
            "tests/cage_finance/test_bounded_trade_server_inputs.py",
            "tests/cage_finance/test_fin1_sell_fraction.py",
            "tests/cage_finance/test_trade_confidence_tier.py",
            "tests/governor/test_regional_overlay.py",
            "tests/governor/test_warrant_reliance_e2e.py::test_apac_floor_live_below_096_without_consulting_a_warrant",
        ),
        ("exporter_check_APAC_MAS", "exporter_check_apac_ssp_step"),
    ),
    "compliance_baseline": (
        (
            "tests/test_governance_architecture.py::test_governance_control_enum_covers_all_registry_keys",
            "tests/unit/test_control_attribution_parity.py::test_every_baseline_and_enum_control_maps_in_compliance_aggregator",
            "tests/unit/test_check_jurisdiction_registry.py",
        ),
        (),
    ),
    "framework_mapping": (
        (
            "tests/test_framework_router.py",
            "tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck",
        ),
        ("exporter_check_APAC_MAS", "exporter_check_apac_ssp_step"),
    ),
    "oscal_profile": (
        (
            "tests/unit/test_yaml_unique_keys.py::test_live_repository_yaml_scan_passes_with_zero_violations",
        ),
        ("check_yaml_unique_keys", "check_doc_references_oscal_profile"),
    ),
    "oscal_ssp": (
        ("tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck",),
        (
            "exporter_check_APAC_MAS",
            "exporter_check_apac_ssp_step",
        ),
    ),
    "lula_mas_feat": (
        (
            "tests/test_ci_gate_effectiveness.py::test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w",
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-feat.yaml]",
        ),
        (),
    ),
    "lula_mas_notice655": (
        (
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-notice655.yaml]",
            "tests/unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate",
        ),
        ("check_lula_stub_count",),
    ),
    "lula_mas_trm_s6": (
        (
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-trm-s6.yaml]",
        ),
        (),
    ),
}

EU_ECB_MUTATION_DETECTORS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "eu_thresholds_baseline": (
        (
            "tests/cage_finance/test_bounded_trade_server_inputs.py",
            "tests/cage_finance/test_trade_stpa_inputs.py",
            "tests/governor/test_regional_overlay.py",
        ),
        ("exporter_check_EU_ECB",),
    ),
    "eu_compliance_baseline": (
        (
            "tests/test_governance_architecture.py::test_governance_control_enum_covers_all_registry_keys",
            "tests/unit/test_control_attribution_parity.py::test_every_baseline_and_enum_control_maps_in_compliance_aggregator",
            "tests/unit/test_check_jurisdiction_registry.py",
        ),
        (),
    ),
    "eu_framework_mapping": (
        (
            "tests/test_framework_router.py",
            "tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck",
        ),
        ("exporter_check_EU_ECB",),
    ),
    "eu_oscal_profile": (
        (
            "tests/unit/test_yaml_unique_keys.py::test_live_repository_yaml_scan_passes_with_zero_violations",
        ),
        ("check_yaml_unique_keys", "check_doc_references_eu_profile"),
    ),
    "eu_oscal_ssp": (
        ("tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck",),
        ("exporter_check_EU_ECB",),
    ),
    "lula_eu_fria": (
        (
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-eu-fria.yaml]",
        ),
        ("check_lula_stub_count",),
    ),
    "lula_eu_ai_act_art9": (
        (
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-eu-ai-act-art9.yaml]",
        ),
        (),
    ),
    "lula_gdpr_art22": (
        (
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-gdpr-art22.yaml]",
            "tests/unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate",
        ),
        ("check_lula_stub_count",),
    ),
    "lula_dora_art10": (
        (
            "tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-dora-art10.yaml]",
        ),
        (),
    ),
}

US_FED_MUTATION_DETECTORS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "us_thresholds_baseline": (
        (
            "tests/cage_finance/test_bounded_trade_server_inputs.py",
            "tests/cage_finance/test_trade_stpa_inputs.py",
            "tests/governor/test_regional_overlay.py",
        ),
        ("exporter_check_US_FED",),
    ),
    "us_compliance_baseline": (
        (
            "tests/test_governance_architecture.py::test_governance_control_enum_covers_all_registry_keys",
            "tests/unit/test_control_attribution_parity.py::test_every_baseline_and_enum_control_maps_in_compliance_aggregator",
            "tests/unit/test_check_jurisdiction_registry.py",
        ),
        (),
    ),
    "us_framework_mapping": (
        (
            "tests/test_framework_router.py",
            "tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck",
        ),
        ("exporter_check_US_FED",),
    ),
    "us_oscal_profile": (
        (
            "tests/unit/test_yaml_unique_keys.py::test_live_repository_yaml_scan_passes_with_zero_violations",
        ),
        ("check_yaml_unique_keys", "check_doc_references_us_profile"),
    ),
    "us_oscal_ssp": (
        ("tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck",),
        ("exporter_check_US_FED", "check_stpa_freshness"),
    ),
    **{
        art.key: (
            (
                f"tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[{art.basename}]",
            ),
            (
                ()
                if art.basename.startswith("lula-validation-ai600-")
                else ("check_lula_stub_count",)
            ),
        )
        for art in jr.US_FED_ARTIFACTS
        if art.key.startswith("lula_")
    },
}

BYTE_PARITY_LOGICAL_PATHS: tuple[str, ...] = (
    "docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md",
    "tests/.standard-citation-baseline",
    "compliance/oscal/system-security-plan.yaml",
    "compliance/oscal/system-security-plan-eu-ecb.yaml",
    "compliance/oscal/system-security-plan-apac-mas.yaml",
    "compliance/oscal/eu-ai-act-profile.yaml",
    "compliance/oscal/mas-feat-profile.yaml",
    "compliance/oscal/component-definition.yaml",
)

ALL_EXACT_GATES: tuple[jr.GateSpec, ...] = (
    *jr.CI_GATES,
    jr.GateSpec(
        "check_lula_readme_count",
        ("scripts/check_lula_stub_count.py", "--check-readme-count"),
        ".github/workflows/ci.yml",
    ),
    *jr.EXPORTER_GATES,
)

GATE_BY_NAME: dict[str, jr.GateSpec] = {
    **{spec.name: spec for spec in ALL_EXACT_GATES},
    "check_doc_references_oscal_profile": jr.GateSpec(
        "check_doc_references_oscal_profile",
        (
            "scripts/check_doc_references.py",
            "--path",
            "compliance/oscal/mas-feat-profile.yaml",
            "--path",
            f"{jr.PACKAGE_DATA_DIR}/oscal/mas-feat-profile.yaml",
        ),
        "scripts/check_doc_references.py",
    ),
    "check_doc_references_eu_profile": jr.GateSpec(
        "check_doc_references_eu_profile",
        (
            "scripts/check_doc_references.py",
            "--path",
            "compliance/oscal/eu-ai-act-profile.yaml",
            "--path",
            f"{jr.EU_ECB_PACKAGE_DATA_DIR}/oscal/eu-ai-act-profile.yaml",
        ),
        "scripts/check_doc_references.py",
    ),
    "check_doc_references_us_profile": jr.GateSpec(
        "check_doc_references_us_profile",
        (
            "scripts/check_doc_references.py",
            "--path",
            "compliance/oscal/sp800053-profile.yaml",
            "--path",
            f"{jr.US_FED_PACKAGE_DATA_DIR}/oscal/sp800053-profile.yaml",
        ),
        "scripts/check_doc_references.py",
    ),
}


@dataclass(frozen=True)
class GateResult:
    """Normalized execution result of one CI or exporter gate."""

    name: str
    rc: int
    expected_rc: int
    normalized_output: str
    scan_counts: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ParityReport:
    """Structured parity leg outcome."""

    vanished_nodeids: tuple[str, ...]
    appeared_nodeids: tuple[str, ...]
    unexpected_untouched_failures: tuple[str, ...]
    new_failures: tuple[str, ...]
    newly_skipped: tuple[str, ...]
    gate_failures: tuple[str, ...]
    byte_mismatches: tuple[str, ...]
    probe_mismatch: str | None
    lost_detections: tuple[str, ...]
    unguarded_mutations: tuple[str, ...]

    def all_errors(self) -> list[str]:
        errs: list[str] = []
        if self.vanished_nodeids:
            errs.append(
                f"Parity vanished collected node IDs ({len(self.vanished_nodeids)}): "
                f"{list(self.vanished_nodeids[:10])}"
            )
        if self.appeared_nodeids:
            errs.append(
                f"Parity appeared unexpected collected node IDs ({len(self.appeared_nodeids)}): "
                f"{list(self.appeared_nodeids[:10])}"
            )
        if self.unexpected_untouched_failures:
            errs.append(
                f"Untouched tree had unexpected non-green test(s) ({len(self.unexpected_untouched_failures)}): "
                f"{list(self.unexpected_untouched_failures[:10])}"
            )
        if self.new_failures:
            errs.append(
                f"Relocated tree introduced failing/errored test(s) ({len(self.new_failures)}): "
                f"{list(self.new_failures[:15])}"
            )
        if self.newly_skipped:
            errs.append(
                f"Relocated tree introduced new skip(s) ({len(self.newly_skipped)}): "
                f"{list(self.newly_skipped[:15])}"
            )
        errs.extend(self.gate_failures)
        errs.extend(self.byte_mismatches)
        if self.probe_mismatch:
            errs.append(self.probe_mismatch)
        errs.extend(self.lost_detections)
        errs.extend(self.unguarded_mutations)
        return errs


@dataclass(frozen=True)
class ExtensionReport:
    """Structured extension leg outcome."""

    vanished_nodeids: tuple[str, ...]
    non_fixture_added_nodeids: tuple[str, ...]
    failing_added_nodeids: tuple[str, ...]
    skipped_added_nodeids: tuple[str, ...]
    new_failures: tuple[str, ...]
    newly_skipped: tuple[str, ...]
    gate_failures: tuple[str, ...]

    def all_errors(self) -> list[str]:
        errs: list[str] = []
        if self.vanished_nodeids:
            errs.append(
                f"Extension vanished collected node IDs ({len(self.vanished_nodeids)}): "
                f"{list(self.vanished_nodeids[:10])}"
            )
        if self.non_fixture_added_nodeids:
            errs.append(
                f"Extension added node ID(s) not naming fixture region ({ZZ_SYNTH_REGION}): "
                f"{list(self.non_fixture_added_nodeids[:10])}"
            )
        if self.failing_added_nodeids:
            errs.append(
                f"Extension added fixture test(s) failed/errored ({len(self.failing_added_nodeids)}): "
                f"{list(self.failing_added_nodeids[:10])}"
            )
        if self.skipped_added_nodeids:
            errs.append(
                f"Extension added fixture test(s) skipped ({len(self.skipped_added_nodeids)}): "
                f"{list(self.skipped_added_nodeids[:10])}"
            )
        if self.new_failures:
            errs.append(
                f"Extension worsened pre-existing test(s) ({len(self.new_failures)}): "
                f"{list(self.new_failures[:10])}"
            )
        if self.newly_skipped:
            errs.append(
                f"Extension caused pre-existing test(s) to skip ({len(self.newly_skipped)}): "
                f"{list(self.newly_skipped[:10])}"
            )
        errs.extend(self.gate_failures)
        return errs


@dataclass(frozen=True)
class PostRelocationReport:
    """Structured parity-leg outcome once ``APAC_MAS`` is already ``origin='package'``."""

    unexpected_failures: tuple[str, ...]
    gate_failures: tuple[str, ...]
    missing_artifacts: tuple[str, ...]
    shadowed_legacy_files: tuple[str, ...]
    probe_error: str | None
    unguarded_mutations: tuple[str, ...]

    def all_errors(self) -> list[str]:
        errs: list[str] = []
        if self.unexpected_failures:
            errs.append(
                f"Post-relocation tree had unexpected non-green test(s) "
                f"({len(self.unexpected_failures)}): {list(self.unexpected_failures[:15])}"
            )
        errs.extend(self.gate_failures)
        errs.extend(self.missing_artifacts)
        errs.extend(self.shadowed_legacy_files)
        if self.probe_error:
            errs.append(self.probe_error)
        errs.extend(self.unguarded_mutations)
        return errs


def extract_scan_counts(text: str) -> dict[str, tuple[str, ...]]:
    """Extract deterministic scanned-file/entity counts from gate output."""
    counts: dict[str, tuple[str, ...]] = {}
    for key, pattern in _SCAN_COUNT_RES:
        m = pattern.search(text)
        if m:
            counts[key] = m.groups()
    return counts


def normalize_gate_output_for_parity(
    gate_name: str,
    raw_output: str,
    tree: Path,
    workdir: Path,
) -> str:
    """Normalize ephemeral paths, timestamps, and expected catalog differences."""
    real_tree = str(tree.resolve())
    norm = raw_output.replace(real_tree, str(tree))
    norm = _SITE_PKG_DATA_RE.sub(f"{jr.PACKAGE_DATA_DIR}/", norm)
    norm = re.sub(
        r"\.venv/lib/python[0-9.]+/site-packages/"
        + re.escape(EU_IMPORT_PKG)
        + r"/data/",
        f"{jr.EU_ECB_PACKAGE_DATA_DIR}/",
        norm,
    )
    norm = re.sub(
        r"\.venv/lib/python[0-9.]+/site-packages/"
        + re.escape(US_IMPORT_PKG)
        + r"/data/",
        f"{jr.US_FED_PACKAGE_DATA_DIR}/",
        norm,
    )
    for art in (*jr.ARTIFACTS, *jr.EU_ECB_ARTIFACTS, *jr.US_FED_ARTIFACTS):
        norm = norm.replace(art.relocated, art.legacy)
    norm = norm.replace(
        f"{jr.PACKAGE_DATA_DIR}/jurisdictions/APAC_MAS_RUNTIME.json",
        APAC_RUNTIME_LOGICAL,
    )
    norm = norm.replace(
        f"{jr.EU_ECB_PACKAGE_DATA_DIR}/jurisdictions/EU_ECB_RUNTIME.json",
        EU_RUNTIME_LOGICAL,
    )
    norm = norm.replace(
        f"{jr.US_FED_PACKAGE_DATA_DIR}/jurisdictions/US_FED_RUNTIME.json",
        US_RUNTIME_LOGICAL,
    )
    norm = _MPL_TMP_RE.sub("matplotlib-<TMP>", norm)
    norm = jr.normalize_output(norm, str(tree), str(workdir))
    if gate_name == "check_jurisdiction_registry":
        norm = _MANIFEST_SHA_LINE_RE.sub("manifest_sha256=<SHA>", norm)
    return norm


def _strip_package_scan_counts(gate_name: str, text: str) -> str:
    if gate_name == "exporter_check_apac_ssp_step":
        return text.replace(
            "<TREE>/compliance/oscal/system-security-plan-apac-mas.yaml",
            "compliance/oscal/system-security-plan-apac-mas.yaml",
        )
    if gate_name not in _ADDED_PKG_COUNT_GATES:
        return text
    out = re.sub(r"scanned \d+ files", "scanned <N> files", text)
    out = re.sub(
        r"Scanned \d+ Python files and \d+ paths",
        "Scanned <N> Python files and <M> paths",
        out,
    )
    out = out.replace(", packages/cage-jurisdiction-apac-mas/src", "")
    return re.sub(
        r"in \d+ Python files or \d+ paths", "in <N> Python files or <M> paths", out
    )


def _package_count_growth_ok(
    gate_name: str,
    u_counts: Mapping[str, tuple[str, ...]],
    r_counts: Mapping[str, tuple[str, ...]],
    *,
    code_moves: int = 0,
) -> bool:
    """Allow bounded non-shrinking count increase (or exact code-move shift) across relocation."""
    if gate_name not in _ADDED_PKG_COUNT_GATES or set(u_counts) != set(r_counts):
        return False
    for key, u_vals in u_counts.items():
        r_vals = r_counts[key]
        if len(u_vals) != len(r_vals):
            return False
        for idx, (u_s, r_s) in enumerate(zip(u_vals, r_vals, strict=True)):
            u_i, r_i = int(u_s), int(r_s)
            min_delta = (
                -code_moves
                if code_moves > 0 and (gate_name == "check_domain_literals" or idx == 0)
                else 0
            )
            if (r_i - u_i) < min_delta or (r_i - u_i) > 40:
                return False
    return True


_CODE_MOVE_COUNT_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "check_daemon_lifespans": (
        re.compile(r"(Scanned )(\d+)( Python files in <TREE>/src)"),
        re.compile(r"(wired across )(\d+)( files\.)"),
    ),
    "check_import_boundaries": (
        re.compile(r"(Forward scan: )(\d+)( files in src/gateway/)"),
    ),
    "check_posture_guard_integrity": (re.compile(r"(across )(\d+)( files\.)"),),
    "check_write_only_state": (re.compile(r"(across )(\d+)( files\)\.)"),),
}
_TELEMETRY_EU_LINE_RE = re.compile(
    r"^Clean: <TREE>/src/gateway/governance/jurisdiction/eu_ai_act/(?:__init__|fria_tier)\.py\n?",
    re.MULTILINE,
)


def _normalize_code_move_gate_diff(
    gate_name: str, u_norm: str, r_norm: str, *, code_moves: int
) -> tuple[str, str]:
    """Normalize exact file-count shifts caused by moving ``code_moves`` Python modules."""
    if code_moves <= 0 or u_norm == r_norm:
        return u_norm, r_norm
    if gate_name == "check_telemetry_literals":
        return _TELEMETRY_EU_LINE_RE.sub("", u_norm), _TELEMETRY_EU_LINE_RE.sub(
            "", r_norm
        )
    patterns = _CODE_MOVE_COUNT_PATTERNS.get(gate_name)
    if not patterns:
        return u_norm, r_norm
    u_out, r_out = u_norm, r_norm
    for pat in patterns:
        u_matches = list(pat.finditer(u_out))
        r_matches = list(pat.finditer(r_out))
        if len(u_matches) != len(r_matches) or not u_matches:
            return u_norm, r_norm
        if any(
            int(rm.group(2)) + code_moves != int(um.group(2))
            for um, rm in zip(u_matches, r_matches, strict=True)
        ):
            return u_norm, r_norm
        u_out = pat.sub(r"\g<1><N>\g<3>", u_out)
        r_out = pat.sub(r"\g<1><N>\g<3>", r_out)
    return u_out, r_out


def evaluate_parity_results(
    *,
    untouched_collected: Sequence[str],
    relocated_collected: Sequence[str],
    untouched_results: Mapping[str, jr.CaseResult],
    relocated_results: Mapping[str, jr.CaseResult],
    serial_untouched: Mapping[str, jr.CaseResult] | None = None,
    serial_relocated: Mapping[str, jr.CaseResult] | None = None,
    allowed_untouched_failures: Iterable[str] = (),
    untouched_gates: Mapping[str, GateResult] | None = None,
    relocated_gates: Mapping[str, GateResult] | None = None,
    byte_mismatches: Sequence[str] = (),
    probe_outputs: tuple[str, str] | None = None,
    lost_detections: Sequence[str] = (),
    unguarded_mutations: Sequence[str] = (),
    relocated_code_moves: int = 0,
) -> ParityReport:
    """Pure evaluation of all parity leg pass/fail criteria."""
    u_gates = untouched_gates or {}
    r_gates = relocated_gates or {}
    cmp_res = jr.compare(
        untouched_collected,
        relocated_collected,
        untouched_results,
        relocated_results,
        serial_untouched,
        serial_relocated,
    )
    allowed = set(allowed_untouched_failures)
    u_eff = dict(untouched_results)
    if serial_untouched and serial_relocated:
        for nodeid in set(serial_untouched) & set(serial_relocated):
            u_eff[nodeid] = serial_untouched[nodeid]
    unexpected_u = sorted(n for n, r in u_eff.items() if r.bad and n not in allowed)

    gate_failures: list[str] = []
    for name in sorted(set(u_gates) | set(r_gates)):
        u_gate = u_gates.get(name)
        r_gate = r_gates.get(name)
        if u_gate is None or r_gate is None:
            gate_failures.append(f"Gate {name!r} missing in one tree")
            continue
        if u_gate.rc != u_gate.expected_rc:
            gate_failures.append(
                f"Gate {name!r} exited {u_gate.rc} in untouched tree (expected {u_gate.expected_rc})"
            )
        if r_gate.rc != u_gate.rc:
            gate_failures.append(
                f"Gate {name!r} exit code diverged: untouched={u_gate.rc}, relocated={r_gate.rc}"
            )
        if r_gate.scan_counts != u_gate.scan_counts and not _package_count_growth_ok(
            name,
            u_gate.scan_counts,
            r_gate.scan_counts,
            code_moves=relocated_code_moves,
        ):
            gate_failures.append(
                f"Gate {name!r} scanned count diverged: "
                f"untouched={u_gate.scan_counts}, relocated={r_gate.scan_counts}"
            )
        if name != "check_policy_drift":
            u_norm = _strip_package_scan_counts(name, u_gate.normalized_output)
            r_norm = _strip_package_scan_counts(name, r_gate.normalized_output)
            u_norm, r_norm = _normalize_code_move_gate_diff(
                name, u_norm, r_norm, code_moves=relocated_code_moves
            )
            if r_norm != u_norm:
                gate_failures.append(
                    f"Gate {name!r} normalized output diverged between untouched and relocated"
                )

    probe_mismatch: str | None = None
    if probe_outputs is not None and probe_outputs[0] != probe_outputs[1]:
        probe_mismatch = (
            f"Runtime citation probe diverged:\nuntouched={probe_outputs[0]}\n"
            f"relocated={probe_outputs[1]}"
        )

    return ParityReport(
        vanished_nodeids=tuple(cmp_res.vanished),
        appeared_nodeids=tuple(cmp_res.appeared),
        unexpected_untouched_failures=tuple(unexpected_u),
        new_failures=tuple(sorted(cmp_res.new_failures)),
        newly_skipped=tuple(cmp_res.newly_skipped),
        gate_failures=tuple(gate_failures),
        byte_mismatches=tuple(byte_mismatches),
        probe_mismatch=probe_mismatch,
        lost_detections=tuple(lost_detections),
        unguarded_mutations=tuple(unguarded_mutations),
    )


def evaluate_extension_results(
    *,
    baseline_collected: Sequence[str],
    extension_collected: Sequence[str],
    baseline_results: Mapping[str, jr.CaseResult] | None = None,
    extension_results: Mapping[str, jr.CaseResult],
    serial_baseline: Mapping[str, jr.CaseResult] | None = None,
    serial_extension: Mapping[str, jr.CaseResult] | None = None,
    extension_gates: Mapping[str, GateResult] | None = None,
    allowed_failures: Iterable[str] = (),
    full_extension_suite: bool = False,
    fixture_region: str = ZZ_SYNTH_REGION,
) -> ExtensionReport:
    """Pure evaluation of all extension leg pass/fail criteria."""
    ext_gates = extension_gates or {}
    base_res = baseline_results or {}
    e_eff = dict(extension_results)
    if serial_extension:
        e_eff.update(serial_extension)

    gate_failures: list[str] = []
    for name, g in sorted(ext_gates.items()):
        if g.rc != g.expected_rc:
            gate_failures.append(
                f"Extension gate {name!r} failed (rc={g.rc}, expected={g.expected_rc})"
            )

    if base_res:
        cmp_res = jr.compare(
            baseline_collected,
            extension_collected,
            base_res,
            extension_results,
            serial_baseline,
            serial_extension,
        )
        vanished = cmp_res.vanished
        appeared = cmp_res.appeared
        new_failures = sorted(cmp_res.new_failures)
        newly_skipped = cmp_res.newly_skipped
    else:
        b_ids = set(baseline_collected)
        e_ids = set(extension_collected)
        vanished = sorted(b_ids - e_ids)
        appeared = sorted(e_ids - b_ids)
        allowed = set(allowed_failures)
        failing_pre: list[str] = []
        if full_extension_suite:
            for nodeid in sorted(b_ids & e_ids):
                if nodeid in allowed:
                    continue
                res = e_eff.get(nodeid)
                if res is None or res.bad:
                    failing_pre.append(nodeid)
        else:
            for nodeid in sorted((b_ids & e_ids) & set(e_eff)):
                if nodeid not in allowed and e_eff[nodeid].bad:
                    failing_pre.append(nodeid)
        new_failures = failing_pre
        newly_skipped = []

    non_fixture_added = sorted(n for n in appeared if fixture_region not in n)
    failing_added: list[str] = []
    skipped_added: list[str] = []
    for nodeid in appeared:
        if fixture_region not in nodeid:
            continue
        res = e_eff.get(nodeid)
        if res is None or res.bad:
            failing_added.append(nodeid)
        elif res.outcome == jr.Outcome.SKIPPED:
            skipped_added.append(nodeid)

    return ExtensionReport(
        vanished_nodeids=tuple(vanished),
        non_fixture_added_nodeids=tuple(non_fixture_added),
        failing_added_nodeids=tuple(sorted(failing_added)),
        skipped_added_nodeids=tuple(sorted(skipped_added)),
        new_failures=tuple(new_failures),
        newly_skipped=tuple(newly_skipped),
        gate_failures=tuple(gate_failures),
    )


def evaluate_post_relocation_results(
    *,
    collected: Sequence[str],
    results: Mapping[str, jr.CaseResult],
    serial_results: Mapping[str, jr.CaseResult] | None = None,
    allowed_failures: Iterable[str] = (),
    gates: Mapping[str, GateResult] | None = None,
    missing_artifacts: Sequence[str] = (),
    shadowed_legacy_files: Sequence[str] = (),
    probe_error: str | None = None,
    unguarded_mutations: Sequence[str] = (),
) -> PostRelocationReport:
    """Pure evaluation of post-6b live relocated verification criteria."""
    eff = dict(results)
    if serial_results:
        for nodeid, res in serial_results.items():
            eff[nodeid] = res
    allowed = set(allowed_failures)
    unexpected_failures = sorted(
        {
            *(n for n, r in eff.items() if r.bad and n not in allowed),
            *(n for n in collected if results and n not in eff and n not in allowed),
        }
    )
    gate_failures: list[str] = []
    for name, gate in sorted((gates or {}).items()):
        if gate.rc != gate.expected_rc:
            gate_failures.append(
                f"Gate {name!r} exited {gate.rc} in relocated tree (expected {gate.expected_rc})"
            )
    return PostRelocationReport(
        unexpected_failures=tuple(unexpected_failures),
        gate_failures=tuple(gate_failures),
        missing_artifacts=tuple(missing_artifacts),
        shadowed_legacy_files=tuple(shadowed_legacy_files),
        probe_error=probe_error,
        unguarded_mutations=tuple(unguarded_mutations),
    )


def _run_cmd(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float = 1200.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        cwd=cwd,
        env=dict(env),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _capture(
    argv: Sequence[str], *, cwd: Path, env: Mapping[str, str] | None = None
) -> str:
    proc = _run_cmd(
        argv,
        cwd=cwd,
        env=os.environ if env is None else env,
        timeout=300.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(argv)} failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def _tree_env(tree: Path, workdir: Path, *, name: str) -> dict[str, str]:
    env = _clean_base_env()
    venv = tree / ".venv"
    local_bin = Path.home() / ".local" / "bin"
    extra_bins = [str(venv / "bin")]
    if local_bin.is_dir():
        extra_bins.append(str(local_bin))
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = os.pathsep.join([*extra_bins, os.environ.get("PATH", "")])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["MPLCONFIGDIR"] = str(workdir / "cache" / f"mpl-{name}")
    return env


def clone_tree(
    *,
    source: Path,
    dest: Path,
    rev: str,
    snapshot_worktree: bool,
) -> None:
    """Clone ``source`` at ``rev`` into ``dest`` and optionally sync dirty edits."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    _capture(
        [
            "git",
            "clone",
            "--quiet",
            "--shared",
            "--no-checkout",
            str(source),
            str(dest),
        ],
        cwd=dest.parent,
    )
    _capture(["git", "checkout", "--quiet", "--detach", rev], cwd=dest)
    if not snapshot_worktree:
        return

    deleted_raw = _capture(["git", "ls-files", "-z", "--deleted"], cwd=source)
    for rel in deleted_raw.split("\0"):
        if rel:
            target = dest / rel
            if target.exists():
                target.unlink()

    changed_raw = subprocess.run(
        ["git", "ls-files", "-z", "--modified", "--others", "--exclude-standard"],
        cwd=source,
        capture_output=True,
        check=True,
        timeout=120,
    ).stdout
    for raw_rel in changed_raw.split(b"\0"):
        rel_str = raw_rel.decode("utf-8", errors="surrogateescape")
        if not rel_str or rel_str.startswith((".venv/", ".git/", ".pytest_cache/")):
            continue
        src_path = source / rel_str
        dst_path = dest / rel_str
        if src_path.is_file():
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dst_path)


def setup_venv(tree: Path, workdir: Path, *, name: str, offline: bool) -> Path:
    """Sync isolated ``.venv`` in ``tree`` and verify editable src resolution."""
    argv = ["uv", "sync", "--frozen", "--all-groups", "--all-extras", "--quiet"]
    if offline:
        argv.append("--offline")
    base_env = _clean_base_env()
    local_bin = Path.home() / ".local" / "bin"
    if local_bin.is_dir():
        base_env["PATH"] = f"{local_bin}{os.pathsep}{base_env.get('PATH', '')}"
    proc = _run_cmd(argv, cwd=tree, env=base_env, timeout=1800.0)
    if proc.returncode != 0:
        raise RuntimeError(
            f"uv sync failed in {name} tree (rc={proc.returncode}): {proc.stderr}"
        )
    py = tree / ".venv" / "bin" / "python"
    origin = _capture(
        [
            str(py),
            "-c",
            "import importlib.util as u; print(u.find_spec('gateway').origin)",
        ],
        cwd=tree,
        env=_tree_env(tree, workdir, name=name),
    )
    if not Path(origin).resolve().is_relative_to((tree / "src").resolve()):
        raise RuntimeError(
            f"{name} venv resolved gateway to {origin}, expected {tree / 'src'}"
        )
    return py


def _site_packages_dir(tree: Path) -> Path:
    candidates = sorted((tree / ".venv" / "lib").glob("python*/site-packages"))
    if not candidates:
        raise RuntimeError(f"Could not locate site-packages inside {tree / '.venv'}")
    return candidates[0]


def refresh_relocated_apac_metadata(tree: Path) -> None:
    """Sync relocated APAC_MAS payload to .venv and refresh tree + manifest digests."""
    src_pkg_dir = tree / APAC_PKG_DIR_REL / "src" / APAC_IMPORT_PKG
    digest = compute_content_tree_sha256(src_pkg_dir)

    site_packages = _site_packages_dir(tree)
    dst_pkg_dir = site_packages / APAC_IMPORT_PKG
    if dst_pkg_dir.exists():
        shutil.rmtree(dst_pkg_dir)
    shutil.copytree(src_pkg_dir, dst_pkg_dir)

    dist_info = site_packages / f"{APAC_IMPORT_PKG}-{APAC_PKG_VERSION}.dist-info"
    direct_url_path = dist_info / "direct_url.json"
    direct_url_bytes = (
        direct_url_path.read_bytes() if direct_url_path.is_file() else None
    )
    if dist_info.exists():
        shutil.rmtree(dist_info)
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {APAC_DIST_NAME}\nVersion: {APAC_PKG_VERSION}\n",
        encoding="utf-8",
    )
    (dist_info / "WHEEL").write_text(
        "Wheel-Version: 1.0\nGenerator: cage-relocation-dry-run\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        encoding="utf-8",
    )
    (dist_info / "RECORD").write_text("", encoding="utf-8")
    if direct_url_bytes is not None:
        direct_url_path.write_bytes(direct_url_bytes)

    artifact_mappings = [
        {
            "logical": art.legacy,
            "resource": f"data/{art.relocated.split('/data/', 1)[1]}",
        }
        for art in jr.ARTIFACTS
    ]
    artifact_mappings.append(
        {
            "logical": APAC_RUNTIME_LOGICAL,
            "resource": APAC_RUNTIME_RESOURCE,
        }
    )

    catalog_path = tree / "config" / "jurisdictions.json"
    doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    apac = dict(doc["jurisdictions"]["APAC_MAS"])
    apac.update(
        {
            "origin": "package",
            "kind": "data",
            "trust_tier": "first_party_pinned",
            "distribution": APAC_DIST_NAME,
            "version": APAC_PKG_VERSION,
            "content_tree_sha256": digest,
            "artifacts": artifact_mappings,
            "attestation": {
                "mode": "repo_sha256_pin",
                "trust_anchor_ref": None,
                "evidence_basis": "primary",
            },
        }
    )
    doc["jurisdictions"]["APAC_MAS"] = apac
    doc["manifest_sha256"] = compute_manifest_sha256(doc["jurisdictions"])
    catalog_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _expected_relocated_payload_paths() -> tuple[str, ...]:
    runtime_rel = f"{APAC_PKG_DIR_REL}/src/{APAC_IMPORT_PKG}/{APAC_RUNTIME_RESOURCE}"
    return (*(art.relocated for art in jr.ARTIFACTS), runtime_rel)


def _shadowed_legacy_apac_files(tree: Path) -> list[str]:
    legacy_paths = (*(art.legacy for art in jr.ARTIFACTS), APAC_RUNTIME_LOGICAL)
    return sorted(rel for rel in legacy_paths if (tree / rel).exists())


def is_apac_mas_relocated(tree: Path) -> bool:
    """Return True when ``APAC_MAS`` is already ``origin == 'package'`` in ``tree``.

    Fails closed if legacy in-tree files coexist with ``origin == 'package'`` or if
    any relocated package payload file is absent.
    """
    catalog_path = tree / "config" / "jurisdictions.json"
    doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    apac = doc.get("jurisdictions", {}).get("APAC_MAS")
    if not isinstance(apac, Mapping):
        raise RuntimeError(f"Missing APAC_MAS entry in {catalog_path}")
    origin = apac.get("origin")
    if origin == "in_tree":
        return False
    if origin != "package":
        raise RuntimeError(f"Unexpected APAC_MAS origin {origin!r} in {catalog_path}")
    shadowed = _shadowed_legacy_apac_files(tree)
    if shadowed:
        raise RuntimeError(
            f"Mixed APAC_MAS state in {tree}: legacy file(s) coexist with origin='package': {shadowed}"
        )
    missing = sorted(
        rel for rel in _expected_relocated_payload_paths() if not (tree / rel).is_file()
    )
    if missing:
        raise RuntimeError(
            f"Incomplete APAC_MAS package relocation in {tree}: missing {missing}"
        )
    return True


def relocate_apac_mas_tree(tree: Path) -> None:
    """Apply PR 6b APAC_MAS package relocation inside scratch checkout ``tree``."""
    if is_apac_mas_relocated(tree):
        return
    pkg_dir = tree / APAC_PKG_DIR_REL
    import_pkg = pkg_dir / "src" / APAC_IMPORT_PKG
    pkg_dir.mkdir(parents=True, exist_ok=True)
    import_pkg.mkdir(parents=True, exist_ok=True)
    (import_pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "pyproject.toml").write_text(
        "[build-system]\n"
        'requires = ["uv_build>=0.12.2,<0.14"]\n'
        'build-backend = "uv_build"\n\n'
        "[project]\n"
        f'name = "{APAC_DIST_NAME}"\n'
        f'version = "{APAC_PKG_VERSION}"\n'
        'description = "Dry-run relocated APAC_MAS data package"\n'
        'license = "Apache-2.0"\n'
        'requires-python = ">=3.11"\n',
        encoding="utf-8",
    )
    root_license = tree / "LICENSE"
    if root_license.is_file():
        shutil.copy2(root_license, pkg_dir / "LICENSE")

    for art in jr.ARTIFACTS:
        src_path = tree / art.legacy
        dst_path = tree / art.relocated
        if not src_path.is_file():
            raise RuntimeError(f"Missing expected legacy artifact: {src_path}")
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_path), str(dst_path))

    rt_src = tree / APAC_RUNTIME_LOGICAL
    rt_dst = import_pkg / APAC_RUNTIME_RESOURCE
    if not rt_src.is_file():
        raise RuntimeError(f"Missing expected runtime artifact: {rt_src}")
    rt_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(rt_src), str(rt_dst))

    refresh_relocated_apac_metadata(tree)


def _sync_pkg_to_venv_and_refresh_catalog(
    tree: Path,
    *,
    region: str,
    pkg_dir_rel: Path,
    dist_name: str,
    import_pkg: str,
    pkg_version: str,
    kind: str,
    evidence_basis: str,
    artifact_mappings: list[dict[str, str]],
) -> None:
    """Sync a relocated package into .venv and refresh tree + manifest digests."""
    src_pkg_dir = tree / pkg_dir_rel / "src" / import_pkg
    digest = compute_content_tree_sha256(src_pkg_dir)

    site_packages = _site_packages_dir(tree)
    dst_pkg_dir = site_packages / import_pkg
    if dst_pkg_dir.exists():
        shutil.rmtree(dst_pkg_dir)
    shutil.copytree(src_pkg_dir, dst_pkg_dir)

    dist_info = site_packages / f"{import_pkg}-{pkg_version}.dist-info"
    direct_url_path = dist_info / "direct_url.json"
    direct_url_bytes = (
        direct_url_path.read_bytes() if direct_url_path.is_file() else None
    )
    if dist_info.exists():
        shutil.rmtree(dist_info)
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {pkg_version}\n",
        encoding="utf-8",
    )
    (dist_info / "WHEEL").write_text(
        "Wheel-Version: 1.0\nGenerator: cage-relocation-dry-run\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        encoding="utf-8",
    )
    (dist_info / "RECORD").write_text("", encoding="utf-8")
    if direct_url_bytes is not None:
        direct_url_path.write_bytes(direct_url_bytes)

    catalog_path = tree / "config" / "jurisdictions.json"
    doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    entry = dict(doc["jurisdictions"][region])
    entry.update(
        {
            "origin": "package",
            "kind": kind,
            "trust_tier": "first_party_pinned",
            "distribution": dist_name,
            "version": pkg_version,
            "content_tree_sha256": digest,
            "artifacts": artifact_mappings,
            "attestation": {
                "mode": "repo_sha256_pin",
                "trust_anchor_ref": None,
                "evidence_basis": evidence_basis,
            },
        }
    )
    doc["jurisdictions"][region] = entry
    doc["manifest_sha256"] = compute_manifest_sha256(doc["jurisdictions"])
    catalog_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def refresh_relocated_eu_ecb_metadata(tree: Path) -> None:
    """Sync relocated EU_ECB payload to .venv and refresh tree + manifest digests."""
    artifact_mappings = [
        {
            "logical": art.legacy,
            "resource": f"data/{art.relocated.split('/data/', 1)[1]}",
        }
        for art in jr.EU_ECB_ARTIFACTS
    ]
    rt_rel = f"{EU_PKG_DIR_REL}/src/{EU_IMPORT_PKG}/{EU_RUNTIME_RESOURCE}"
    if (tree / rt_rel).is_file():
        artifact_mappings.append(
            {
                "logical": EU_RUNTIME_LOGICAL,
                "resource": EU_RUNTIME_RESOURCE,
            }
        )
    _sync_pkg_to_venv_and_refresh_catalog(
        tree,
        region="EU_ECB",
        pkg_dir_rel=EU_PKG_DIR_REL,
        dist_name=EU_DIST_NAME,
        import_pkg=EU_IMPORT_PKG,
        pkg_version=EU_PKG_VERSION,
        kind="spi",
        evidence_basis="mixed",
        artifact_mappings=artifact_mappings,
    )


def _shadowed_legacy_eu_files(tree: Path) -> list[str]:
    legacy_paths = (
        *(art.legacy for art in jr.EU_ECB_ARTIFACTS),
        EU_RUNTIME_LOGICAL,
        *(src for src, _dst in jr.EU_ECB_CODE_MOVES),
    )
    return sorted(rel for rel in legacy_paths if (tree / rel).exists())


def is_eu_ecb_relocated(tree: Path) -> bool:
    """Return True when ``EU_ECB`` already has ``origin == 'package'`` in ``tree``."""
    catalog_path = tree / "config" / "jurisdictions.json"
    doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    eu = doc.get("jurisdictions", {}).get("EU_ECB")
    if not isinstance(eu, Mapping):
        raise RuntimeError(f"Missing EU_ECB entry in {catalog_path}")
    origin = eu.get("origin")
    if origin == "in_tree":
        return False
    if origin != "package":
        raise RuntimeError(f"Unexpected EU_ECB origin {origin!r} in {catalog_path}")
    shadowed = _shadowed_legacy_eu_files(tree)
    if shadowed:
        raise RuntimeError(
            f"Mixed EU_ECB state in {tree}: legacy file(s) coexist with origin='package': {shadowed}"
        )
    rt_rel = f"{EU_PKG_DIR_REL}/src/{EU_IMPORT_PKG}/{EU_RUNTIME_RESOURCE}"
    expected = (
        *(art.relocated for art in jr.EU_ECB_ARTIFACTS),
        rt_rel,
        *(dst for _s, dst in jr.EU_ECB_CODE_MOVES),
    )
    missing = sorted(rel for rel in expected if not (tree / rel).is_file())
    if missing:
        raise RuntimeError(
            f"Incomplete EU_ECB package relocation in {tree}: missing {missing}"
        )
    return True


def relocate_eu_ecb_tree(tree: Path) -> None:
    """Apply PR 8b EU_ECB code + 9-data relocation inside scratch checkout ``tree``."""
    if is_eu_ecb_relocated(tree):
        return
    pkg_dir = tree / EU_PKG_DIR_REL
    import_pkg = pkg_dir / "src" / EU_IMPORT_PKG
    import_pkg.mkdir(parents=True, exist_ok=True)
    for src_rel, dst_rel in jr.EU_ECB_CODE_MOVES:
        src_path = tree / src_rel
        dst_path = tree / dst_rel
        if not src_path.is_file():
            raise RuntimeError(
                f"Missing expected legacy EU_ECB code module: {src_path}"
            )
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_path), str(dst_path))
    old_dir = tree / "src" / "gateway" / "governance" / "jurisdiction" / "eu_ai_act"
    if old_dir.exists():
        shutil.rmtree(old_dir, ignore_errors=True)

    for art in jr.EU_ECB_ARTIFACTS:
        src_path = tree / art.legacy
        dst_path = tree / art.relocated
        if not src_path.is_file():
            raise RuntimeError(f"Missing expected legacy EU_ECB artifact: {src_path}")
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_path), str(dst_path))

    rt_src = tree / EU_RUNTIME_LOGICAL
    rt_dst = import_pkg / EU_RUNTIME_RESOURCE
    if not rt_src.is_file():
        raise RuntimeError(f"Missing expected EU_ECB runtime artifact: {rt_src}")
    rt_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(rt_src), str(rt_dst))

    res_path = tree / "config" / "compliance" / "residency.json"
    if res_path.is_file():
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
        eu_cold_store = res_doc.get("regions", {}).pop("EU_ECB", None)
        if eu_cold_store is not None:
            rt_doc = json.loads(rt_dst.read_text(encoding="utf-8"))
            rt_doc.setdefault("evidence", {})["cold_store"] = eu_cold_store
            rt_dst.write_text(json.dumps(rt_doc, indent=2) + "\n", encoding="utf-8")
            res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(res_doc, indent=2) + "\n", encoding="utf-8")

    # Mirror PR 8b doc/covers/OSCAL path updates in scratch tree so G9 and coverage gates validate parity.
    wiring_test = tree / "tests" / "governor" / "test_jurisdiction_wiring.py"
    if wiring_test.is_file():
        wiring_txt = wiring_test.read_text(encoding="utf-8")
        wiring_txt = wiring_txt.replace(
            "src.gateway.governance.jurisdiction.eu_ai_act.fria_tier:",
            "cage_jurisdiction_eu_ecb.fria_tier:",
        ).replace(
            "src.gateway.governance.jurisdiction.eu_ai_act:",
            "cage_jurisdiction_eu_ecb:",
        )
        wiring_test.write_text(wiring_txt, encoding="utf-8")

    old_code_prefix = "src/gateway/governance/jurisdiction/eu_ai_act/"
    new_code_prefix = "packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/"
    for md_path in sorted(tree.rglob("*.md")):
        rel_md = md_path.relative_to(tree).as_posix()
        if rel_md.startswith((".venv/", ".git/", "plans/")):
            continue
        txt = md_path.read_text(encoding="utf-8")
        if old_code_prefix in txt:
            md_path.write_text(
                txt.replace(old_code_prefix, new_code_prefix), encoding="utf-8"
            )
    for rel_extra in (
        f"{EU_PKG_DIR_REL}/src/{EU_IMPORT_PKG}/data/oscal/system-security-plan-eu-ecb.yaml",
        "compliance/oscal/evidence_claim_census.jsonl",
    ):
        extra_path = tree / rel_extra
        if extra_path.is_file():
            txt = extra_path.read_text(encoding="utf-8")
            if old_code_prefix in txt:
                extra_path.write_text(
                    txt.replace(old_code_prefix, new_code_prefix), encoding="utf-8"
                )

    refresh_relocated_eu_ecb_metadata(tree)


def refresh_relocated_us_fed_metadata(tree: Path) -> None:
    """Sync relocated US_FED payload to .venv and refresh tree + manifest digests."""
    artifact_mappings = [
        {
            "logical": art.legacy,
            "resource": f"data/{art.relocated.split('/data/', 1)[1]}",
        }
        for art in jr.US_FED_ARTIFACTS
    ]
    rt_rel = f"{US_PKG_DIR_REL}/src/{US_IMPORT_PKG}/{US_RUNTIME_RESOURCE}"
    if (tree / rt_rel).is_file():
        artifact_mappings.append(
            {
                "logical": US_RUNTIME_LOGICAL,
                "resource": US_RUNTIME_RESOURCE,
            }
        )
    _sync_pkg_to_venv_and_refresh_catalog(
        tree,
        region="US_FED",
        pkg_dir_rel=US_PKG_DIR_REL,
        dist_name=US_DIST_NAME,
        import_pkg=US_IMPORT_PKG,
        pkg_version=US_PKG_VERSION,
        kind="data",
        evidence_basis="mixed",
        artifact_mappings=artifact_mappings,
    )


def _shadowed_legacy_us_files(tree: Path) -> list[str]:
    legacy_paths = (
        *(art.legacy for art in jr.US_FED_ARTIFACTS),
        US_RUNTIME_LOGICAL,
    )
    return sorted(rel for rel in legacy_paths if (tree / rel).exists())


def is_us_fed_relocated(tree: Path) -> bool:
    """Return True when ``US_FED`` already has ``origin == 'package'`` in ``tree``."""
    catalog_path = tree / "config" / "jurisdictions.json"
    doc = json.loads(catalog_path.read_text(encoding="utf-8"))
    us = doc.get("jurisdictions", {}).get("US_FED")
    if not isinstance(us, Mapping):
        raise RuntimeError(f"Missing US_FED entry in {catalog_path}")
    origin = us.get("origin")
    if origin == "in_tree":
        return False
    if origin != "package":
        raise RuntimeError(f"Unexpected US_FED origin {origin!r} in {catalog_path}")
    shadowed = _shadowed_legacy_us_files(tree)
    if shadowed:
        raise RuntimeError(
            f"Mixed US_FED state in {tree}: legacy file(s) coexist with origin='package': {shadowed}"
        )
    rt_rel = f"{US_PKG_DIR_REL}/src/{US_IMPORT_PKG}/{US_RUNTIME_RESOURCE}"
    expected = (*(art.relocated for art in jr.US_FED_ARTIFACTS), rt_rel)
    missing = sorted(rel for rel in expected if not (tree / rel).is_file())
    if missing:
        raise RuntimeError(
            f"Incomplete US_FED package relocation in {tree}: missing {missing}"
        )
    return True


def relocate_us_fed_tree(tree: Path) -> None:
    """Apply PR 9b US_FED 23-artifact relocation + cold-store residency migration in ``tree``."""
    if is_us_fed_relocated(tree):
        return
    pkg_dir = tree / US_PKG_DIR_REL
    import_pkg = pkg_dir / "src" / US_IMPORT_PKG
    import_pkg.mkdir(parents=True, exist_ok=True)
    for art in jr.US_FED_ARTIFACTS:
        src_path = tree / art.legacy
        dst_path = tree / art.relocated
        if not src_path.is_file():
            raise RuntimeError(f"Missing expected legacy US_FED artifact: {src_path}")
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_path), str(dst_path))

    rt_src = tree / US_RUNTIME_LOGICAL
    rt_dst = import_pkg / US_RUNTIME_RESOURCE
    if not rt_src.is_file():
        raise RuntimeError(f"Missing expected US_FED runtime artifact: {rt_src}")
    rt_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(rt_src), str(rt_dst))

    res_path = tree / "config" / "compliance" / "residency.json"
    if res_path.is_file():
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
        us_cold_store = res_doc.get("regions", {}).pop("US_FED", None)
        if us_cold_store is not None:
            rt_doc = json.loads(rt_dst.read_text(encoding="utf-8"))
            rt_doc.setdefault("evidence", {})["cold_store"] = us_cold_store
            rt_dst.write_text(json.dumps(rt_doc, indent=2) + "\n", encoding="utf-8")
            if res_doc.get("regions"):
                res_path.write_text(
                    json.dumps(res_doc, indent=2) + "\n", encoding="utf-8"
                )
            else:
                res_path.unlink()
                head_sha = _run_cmd(
                    ["git", "rev-parse", "--short=8", "HEAD"],
                    cwd=tree,
                    env=os.environ,
                    timeout=10.0,
                ).stdout.strip()
                if head_sha:
                    res_link_re = re.compile(
                        r"\[`?(?:config/compliance/)?residency\.json`?\]"
                        r"\((?:\.\./){0,2}config/compliance/residency\.json\)"
                    )
                    res_bt_re = re.compile(
                        r"(?<![A-Za-z0-9_/:])`config/compliance/residency\.json`"
                    )
                    for md_path in sorted(tree.rglob("*.md")):
                        rel_md = md_path.relative_to(tree).as_posix()
                        if rel_md.startswith((".venv/", ".git/", "plans/")):
                            continue
                        txt = md_path.read_text(encoding="utf-8")
                        if "config/compliance/residency.json" in txt:
                            updated = res_link_re.sub(
                                f"`{head_sha}:config/compliance/residency.json`", txt
                            )
                            updated = res_bt_re.sub(
                                f"`{head_sha}:config/compliance/residency.json`",
                                updated,
                            )
                            if updated != txt:
                                md_path.write_text(updated, encoding="utf-8")

    refresh_relocated_us_fed_metadata(tree)


class RegionRelocationOps(NamedTuple):
    """Typed dispatch table for per-region relocation and verification helpers."""

    is_relocated: Callable[[Path], bool]
    relocate: Callable[[Path], None]
    refresh: Callable[[Path], None]
    shadowed: Callable[[Path], list[str]]
    detectors_map: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]
    mutations_by_key: Mapping[str, jr.Mutation]
    artifacts_by_key: Mapping[str, jr.Artifact]
    threshold_logical: str


def _region_relocation_ops(region: str) -> RegionRelocationOps:
    specs: dict[str, RegionRelocationOps] = {
        "APAC_MAS": RegionRelocationOps(
            is_relocated=is_apac_mas_relocated,
            relocate=relocate_apac_mas_tree,
            refresh=refresh_relocated_apac_metadata,
            shadowed=_shadowed_legacy_apac_files,
            detectors_map=MUTATION_DETECTORS,
            mutations_by_key=jr.MUTATIONS_BY_KEY,
            artifacts_by_key=jr.ARTIFACTS_BY_KEY,
            threshold_logical="config/thresholds/APAC_MAS_BASELINE.json",
        ),
        "EU_ECB": RegionRelocationOps(
            is_relocated=is_eu_ecb_relocated,
            relocate=relocate_eu_ecb_tree,
            refresh=refresh_relocated_eu_ecb_metadata,
            shadowed=_shadowed_legacy_eu_files,
            detectors_map=EU_ECB_MUTATION_DETECTORS,
            mutations_by_key=jr.EU_ECB_MUTATIONS_BY_KEY,
            artifacts_by_key=jr.EU_ECB_ARTIFACTS_BY_KEY,
            threshold_logical="config/thresholds/EU_ECB_BASELINE.json",
        ),
        "US_FED": RegionRelocationOps(
            is_relocated=is_us_fed_relocated,
            relocate=relocate_us_fed_tree,
            refresh=refresh_relocated_us_fed_metadata,
            shadowed=_shadowed_legacy_us_files,
            detectors_map=US_FED_MUTATION_DETECTORS,
            mutations_by_key=jr.US_FED_MUTATIONS_BY_KEY,
            artifacts_by_key=jr.US_FED_ARTIFACTS_BY_KEY,
            threshold_logical="config/thresholds/US_FED_BASELINE.json",
        ),
    }
    if region not in specs:
        raise ValueError(f"Unsupported relocation region {region!r}")
    return specs[region]


def apply_zz_synth_extension(tree: Path) -> None:
    """Add data-only ``ZZ_SYNTH`` fixture region with zero Python edits."""
    comp_src = resolve_logical_artifact(
        "config/compliance/US_FED_BASELINE.json",
        repo_root=tree,
        allow_source_package_fallback=True,
        allow_in_tree_fallback=True,
    )
    comp_doc = json.loads(comp_src.read_text(encoding="utf-8"))
    comp_doc["_region"] = ZZ_SYNTH_REGION
    (tree / "config" / "compliance" / f"{ZZ_SYNTH_REGION}_BASELINE.json").write_text(
        json.dumps(comp_doc, indent=2) + "\n", encoding="utf-8"
    )

    thr_src = resolve_logical_artifact(
        "config/thresholds/US_FED_BASELINE.json",
        repo_root=tree,
        allow_source_package_fallback=True,
        allow_in_tree_fallback=True,
    )
    thr_doc = json.loads(thr_src.read_text(encoding="utf-8"))
    thr_doc["_region"] = ZZ_SYNTH_REGION
    thr_doc["jurisdiction"] = ZZ_SYNTH_REGION
    thr_doc["cage_deployment_region"] = ZZ_SYNTH_REGION
    (tree / "config" / "thresholds" / f"{ZZ_SYNTH_REGION}_BASELINE.json").write_text(
        json.dumps(thr_doc, indent=2) + "\n", encoding="utf-8"
    )

    rt_src = resolve_logical_artifact(
        "config/jurisdictions/US_FED_RUNTIME.json",
        repo_root=tree,
        allow_source_package_fallback=True,
        allow_in_tree_fallback=True,
    )
    rt_doc = json.loads(rt_src.read_text(encoding="utf-8"))
    us_cold_store = rt_doc.get("evidence", {}).pop("cold_store", None)
    rt_doc["region"] = ZZ_SYNTH_REGION
    rt_doc["iso_control"] = {
        "span_attribute": "cage.zz_synth_control",
        "annex_a_crosswalk": {},
        "event_control_map": {},
    }
    rt_doc["compliance_bridge"]["encryption_citation"] = "AES-256 encryption at rest"
    rt_doc["privacy"]["erasure_citation"] = "Right to erasure procedure"
    zz_rt_path = tree / "config" / "jurisdictions" / f"{ZZ_SYNTH_REGION}_RUNTIME.json"
    zz_rt_path.parent.mkdir(parents=True, exist_ok=True)
    zz_rt_path.write_text(json.dumps(rt_doc, indent=2) + "\n", encoding="utf-8")

    res_path = tree / "config" / "compliance" / "residency.json"
    if res_path.is_file():
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
    else:
        res_doc = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "2.0.0",
            "description": "Declarative cold storage evidence residency rules across CAGE jurisdictions.",
            "regions": {},
        }
    zz_cold_store = res_doc.get("regions", {}).get("US_FED") or us_cold_store
    if zz_cold_store is None:
        raise RuntimeError("Missing US_FED cold-store rule while constructing ZZ_SYNTH")
    res_doc.setdefault("regions", {})[ZZ_SYNTH_REGION] = json.loads(
        json.dumps(zz_cold_store)
    )
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(res_doc, indent=2) + "\n", encoding="utf-8")

    fw_src = resolve_logical_artifact(
        "config/oscal/framework_mappings/NIST_SP800_53.json",
        repo_root=tree,
        allow_source_package_fallback=True,
        allow_in_tree_fallback=True,
    )
    fw_doc = json.loads(fw_src.read_text(encoding="utf-8"))
    fw_doc["_framework_id"] = ZZ_SYNTH_FRAMEWORK
    fw_doc["_framework_label"] = "ZZ Synthetic Framework"
    (
        tree / "config" / "oscal" / "framework_mappings" / f"{ZZ_SYNTH_FRAMEWORK}.json"
    ).write_text(json.dumps(fw_doc, indent=2) + "\n", encoding="utf-8")

    cat_path = tree / "config" / "jurisdictions.json"
    cat_doc = json.loads(cat_path.read_text(encoding="utf-8"))
    cat_doc["jurisdictions"][ZZ_SYNTH_REGION] = {
        "origin": "in_tree",
        "trust_tier": "core",
        "framework_key": ZZ_SYNTH_FRAMEWORK,
        "target_governing_version": "cage-policy-2.1.0",
        "obligation_factory": "none",
        "runtime_metadata_path": f"config/jurisdictions/{ZZ_SYNTH_REGION}_RUNTIME.json",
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
    cat_doc["manifest_sha256"] = compute_manifest_sha256(cat_doc["jurisdictions"])
    cat_path.write_text(json.dumps(cat_doc, indent=2) + "\n", encoding="utf-8")


def _load_junit(path: Path) -> dict[tuple[str, str], jr.CaseResult]:
    if not path.is_file() or DefusedET is None:
        return {}
    try:
        root = DefusedET.parse(path).getroot()
    except Exception:
        return {}
    out: dict[tuple[str, str], jr.CaseResult] = {}
    for tc in root.iter("testcase"):
        key = (tc.get("classname", ""), tc.get("name", ""))
        result = jr.case_from_children(
            (child.tag, child.get("message") or "", child.text or "") for child in tc
        )
        out[key] = jr.merge_case(out.get(key), result)
    return out


def _collect_nodeids(
    tree: Path,
    env: Mapping[str, str],
    test_paths: Sequence[str],
) -> list[str]:
    py = tree / ".venv" / "bin" / "python"
    proc = _run_cmd(
        [
            str(py),
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:langsmith",
            "-p",
            "no:langsmith_plugin",
            "--collect-only",
            "-q",
            "-n",
            "0",
            *test_paths,
        ],
        cwd=tree,
        env=env,
        timeout=900.0,
    )
    if proc.returncode != 0:
        tail = "\n".join((proc.stdout + "\n" + proc.stderr).splitlines()[-80:])
        raise RuntimeError(
            f"pytest --collect-only failed in {tree} (rc={proc.returncode}):\n{tail}"
        )
    return sorted(
        {ln.rstrip("\n") for ln in proc.stdout.splitlines() if _NODEID_RE.match(ln)}
    )


def _run_cmd_to_log(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    log_path: Path,
    timeout: float = 1200.0,
) -> int:
    run_env = dict(env)
    run_env["PYTHONUNBUFFERED"] = "1"
    with log_path.open("w", encoding="utf-8") as fh:
        proc = subprocess.run(
            list(argv),
            cwd=cwd,
            env=run_env,
            stdout=fh,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
            timeout=timeout,
        )
    return proc.returncode


def _run_pytest_with_recovery(
    tree: Path,
    env: Mapping[str, str],
    collected: Sequence[str],
    *,
    tag: str,
    logs_dir: Path,
    workers: str,
    targets: Sequence[str],
) -> dict[str, jr.CaseResult]:
    py = tree / ".venv" / "bin" / "python"
    junit = logs_dir / f"junit_{tag}.xml"
    xdist_restart = ["--max-worker-restart=0"] if str(workers) != "0" else []
    _run_cmd_to_log(
        [
            str(py),
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:langsmith",
            "-p",
            "no:langsmith_plugin",
            "-v",
            "-n",
            workers,
            *xdist_restart,
            "-rfE",
            f"--junitxml={junit}",
            *targets,
        ],
        cwd=tree,
        env=env,
        log_path=logs_dir / f"pytest_{tag}.log",
        timeout=2400.0,
    )
    results = jr.results_by_nodeid(_load_junit(junit), collected)
    missing = jr.unreported(collected, results)
    if missing:
        rerun_files = sorted({n.split("::", 1)[0] for n in missing})
        rerun_junit = logs_dir / f"junit_{tag}_rerun.xml"
        _run_cmd_to_log(
            [
                str(py),
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:langsmith",
                "-p",
                "no:langsmith_plugin",
                "-v",
                "-n",
                "0",
                f"--junitxml={rerun_junit}",
                *rerun_files,
            ],
            cwd=tree,
            env=env,
            log_path=logs_dir / f"pytest_{tag}_rerun.log",
            timeout=1800.0,
        )
        rerun_res = jr.results_by_nodeid(_load_junit(rerun_junit), collected)
        results = jr.complete_results(collected, results, rerun_res, rerun_files)
    return results


def _run_serial_nodeids(
    tree: Path,
    env: Mapping[str, str],
    targets: Sequence[str],
    *,
    collected: Sequence[str],
    tag: str,
    logs_dir: Path,
) -> dict[str, jr.CaseResult]:
    if not targets:
        return {}
    py = tree / ".venv" / "bin" / "python"
    junit = logs_dir / f"junit_{tag}.xml"
    _run_cmd_to_log(
        [
            str(py),
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:langsmith",
            "-p",
            "no:langsmith_plugin",
            "-v",
            "-n",
            "0",
            f"--junitxml={junit}",
            *targets,
        ],
        cwd=tree,
        env=env,
        log_path=logs_dir / f"pytest_{tag}.log",
        timeout=1800.0,
    )
    return jr.results_by_nodeid(_load_junit(junit), collected)


def _run_gate(
    tree: Path,
    workdir: Path,
    env: Mapping[str, str],
    spec: jr.GateSpec,
) -> GateResult:
    py = tree / ".venv" / "bin" / "python"
    gate_env = dict(env)
    gate_env.update(dict(spec.env))
    if spec.region is not None:
        runner = tree / "scripts" / "lib" / "run_exporter_check.sh"
        argv = ["bash", str(runner), str(py), spec.region, *spec.args]
    else:
        argv = [str(py), *(("-m",) if spec.module else ()), *spec.args]
    start = time.monotonic()
    proc = _run_cmd(argv, cwd=tree, env=gate_env, timeout=300.0)
    elapsed = time.monotonic() - start
    print(f"    gate {tree.name}/{spec.name}: rc={proc.returncode} ({elapsed:.1f}s)")
    combined = proc.stdout + proc.stderr
    norm = normalize_gate_output_for_parity(spec.name, combined, tree, workdir)
    return GateResult(
        name=spec.name,
        rc=proc.returncode,
        expected_rc=spec.expected_rc,
        normalized_output=norm,
        scan_counts=extract_scan_counts(norm),
    )


def _check_byte_parity(
    untouched: Path, relocated: Path, *, region: str = "APAC_MAS"
) -> list[str]:
    mismatches: list[str] = []
    census_paths = sorted(
        p.relative_to(untouched).as_posix()
        for p in (untouched / "compliance" / "oscal").rglob("*.jsonl")
    )
    for logical in (*BYTE_PARITY_LOGICAL_PATHS, *census_paths):
        try:
            u_path = resolve_logical_artifact(
                logical,
                repo_root=untouched,
                allow_source_package_fallback=True,
                allow_in_tree_fallback=True,
            )
        except JurisdictionCatalogError as exc:
            mismatches.append(
                f"Byte parity lookup failed in untouched tree for {logical}: {exc}"
            )
            continue
        try:
            r_path = resolve_logical_artifact(
                logical,
                repo_root=relocated,
                allow_source_package_fallback=True,
                allow_in_tree_fallback=True,
            )
        except JurisdictionCatalogError as exc:
            mismatches.append(
                f"Byte parity lookup failed in relocated tree for {logical}: {exc}"
            )
            continue
        if not u_path.is_file() or not r_path.is_file():
            mismatches.append(
                f"Byte parity file missing for {logical}: untouched={u_path.is_file()}, relocated={r_path.is_file()}"
            )
            continue
        u_bytes = u_path.read_bytes()
        r_bytes = r_path.read_bytes()
        if region == "EU_ECB" and logical in {
            "compliance/oscal/system-security-plan-eu-ecb.yaml",
            "compliance/oscal/evidence_claim_census.jsonl",
        }:
            u_bytes = u_bytes.replace(
                b"src/gateway/governance/jurisdiction/eu_ai_act/",
                b"packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/",
            )
        u_hash = hashlib.sha256(u_bytes).hexdigest()
        r_hash = hashlib.sha256(r_bytes).hexdigest()
        if u_hash != r_hash:
            mismatches.append(
                f"Byte parity mismatch for {logical}: untouched={u_hash[:12]}, relocated={r_hash[:12]}"
            )
    return mismatches


def _run_probe(
    tree: Path,
    env: Mapping[str, str],
    *,
    verify_installed_dist: bool = False,
    region: str = "APAC_MAS",
) -> str:
    py = tree / ".venv" / "bin" / "python"
    script = jr.CITATION_PROBE
    if verify_installed_dist:
        threshold_logical = _region_relocation_ops(region).threshold_logical
        script += (
            "\nfrom pathlib import Path\n"
            "from src.gateway.governance.jurisdiction.catalog import resolve_logical_artifact\n"
            f"p = resolve_logical_artifact({threshold_logical!r}, "
            "repo_root=Path.cwd(), allow_source_package_fallback=False, allow_in_tree_fallback=False)\n"
            "assert 'site-packages' in str(p), f'expected installed .dist-info resolution, got {p}'\n"
        )
        if region == "EU_ECB":
            script += (
                "\nimport asyncio\n"
                "from datetime import datetime, timedelta, timezone\n"
                "from opentelemetry.sdk.trace import TracerProvider\n"
                "from cage_jurisdiction_spi.consequence_magnitude import ConsequenceMagnitudes\n"
                "from src.cage_finance import CONSEQUENCE_MAGNITUDES\n"
                "from src.gateway.governance.contracts import ReadOnlyTier\n"
                "from src.gateway.governance.jurisdiction import load_obligation_module\n"
                "from src.gateway.governance.seams.normative import ValidationResult\n"
                "mod = load_obligation_module('EU_ECB')\n"
                "assert 'site-packages' in str(getattr(mod, '__file__', '')), "
                "f'expected installed SPI module, got {mod!r}'\n"
                "class _ProbeProvider:\n"
                "    def __init__(self, admitted: bool):\n"
                "        self._admitted = admitted\n"
                "    async def fetch_baseline(self, region): raise NotImplementedError\n"
                "    async def validate_fria(self, payload): return ValidationResult(admitted=self._admitted)\n"
                "    async def submit_evidence(self, receipt): raise NotImplementedError\n"
                "mags = ConsequenceMagnitudes(CONSEQUENCE_MAGNITUDES)\n"
                "fresh = {'assessed_at': (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()}\n"
                "with TracerProvider().get_tracer('probe').start_as_current_span('probe'):\n"
                "    c_allow = mod.contribution("
                "provider=_ProbeProvider(True), assessment_lookup=lambda _a: fresh, "
                "caller_identity=lambda: 'probe-caller', consequence_magnitudes=mags)\n"
                "    assert len(c_allow.tiers) == 1 and isinstance(c_allow.tiers[0], ReadOnlyTier), c_allow.tiers\n"
                "    v_allow = asyncio.run(c_allow.tiers[0].evaluate('execute_trade', {'amount': 100}))\n"
                "    assert v_allow == [], f'expected empty violations on ALLOW, got {v_allow}'\n"
                "    c_deny = mod.contribution("
                "provider=_ProbeProvider(False), assessment_lookup=lambda _a: fresh, "
                "caller_identity=lambda: 'probe-caller', consequence_magnitudes=mags)\n"
                "    v_deny = asyncio.run(c_deny.tiers[0].evaluate('execute_trade', {'amount': 100}))\n"
                "    assert len(v_deny) == 1 and v_deny[0].code == 'FRIA_REJECTED', f'expected FRIA_REJECTED, got {v_deny}'\n"
            )
    proc = _run_cmd([str(py), "-c", script], cwd=tree, env=env, timeout=120.0)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Runtime citation probe failed in {tree} (rc={proc.returncode}): {proc.stderr}"
        )
    return proc.stdout.strip()


def _ensure_extra_gate_baselines(
    tree: Path,
    workdir: Path,
    env: Mapping[str, str],
    base_gates: Mapping[str, GateResult],
    detectors_map: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]],
) -> dict[str, GateResult]:
    """Run any nominated gates absent from ``base_gates`` on the unmutated tree."""
    out = dict(base_gates)
    missing = sorted(
        {gn for _, gns in detectors_map.values() for gn in gns if gn not in out}
    )
    if missing:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {
                gn: pool.submit(_run_gate, tree, workdir, env, GATE_BY_NAME[gn])
                for gn in missing
            }
            for gn in missing:
                out[gn] = futs[gn].result()
    return out


def _verify_mutations(
    *,
    untouched: Path,
    relocated: Path,
    workdir: Path,
    u_env: Mapping[str, str],
    r_env: Mapping[str, str],
    u_collected: Sequence[str],
    r_collected: Sequence[str],
    u_results: Mapping[str, jr.CaseResult],
    r_results: Mapping[str, jr.CaseResult],
    u_gates: Mapping[str, GateResult],
    r_gates: Mapping[str, GateResult],
    logs_dir: Path,
    region: str = "APAC_MAS",
) -> tuple[list[str], list[str]]:
    """Run all planted defects for ``region`` in both trees and check zero lost detections."""
    ops = _region_relocation_ops(region)
    is_relocated_fn = ops.is_relocated
    refresh_fn = ops.refresh
    detectors_map = ops.detectors_map
    mutations_by_key = ops.mutations_by_key
    artifacts_by_key = ops.artifacts_by_key
    lost: list[str] = []
    unguarded: list[str] = []

    if u_results and r_results:
        u_base_all = dict(u_results)
        r_base_all = dict(r_results)
    else:
        all_targets = sorted(
            {target for targets, _ in detectors_map.values() for target in targets}
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_u_base = pool.submit(
                _run_serial_nodeids,
                untouched,
                u_env,
                all_targets,
                collected=u_collected,
                tag="mut_base_u_all",
                logs_dir=logs_dir,
            )
            f_r_base = pool.submit(
                _run_serial_nodeids,
                relocated,
                r_env,
                all_targets,
                collected=r_collected,
                tag="mut_base_r_all",
                logs_dir=logs_dir,
            )
            u_base_all = f_u_base.result()
            r_base_all = f_r_base.result()

    u_relocated = is_relocated_fn(untouched)
    r_relocated = is_relocated_fn(relocated)
    u_gates = _ensure_extra_gate_baselines(
        untouched, workdir, u_env, u_gates, detectors_map
    )
    r_gates = _ensure_extra_gate_baselines(
        relocated, workdir, r_env, r_gates, detectors_map
    )

    for key, (candidate_targets, candidate_gate_names) in detectors_map.items():
        print(f"  [mutation] planting {key}...")
        mutation = mutations_by_key[key]
        artifact = artifacts_by_key[key]
        u_target = untouched / (artifact.relocated if u_relocated else artifact.legacy)
        r_target = relocated / (artifact.relocated if r_relocated else artifact.legacy)
        u_orig = u_target.read_text(encoding="utf-8")
        r_orig = r_target.read_text(encoding="utf-8")
        u_cat_path = untouched / "config" / "jurisdictions.json"
        u_cat_orig = u_cat_path.read_text(encoding="utf-8")
        r_cat_path = relocated / "config" / "jurisdictions.json"
        r_cat_orig = r_cat_path.read_text(encoding="utf-8")

        try:
            u_target.write_text(mutation.apply(u_orig), encoding="utf-8")
            r_target.write_text(mutation.apply(r_orig), encoding="utf-8")
            if u_relocated:
                refresh_fn(untouched)
            if r_relocated:
                refresh_fn(relocated)

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_u_mut = pool.submit(
                    _run_serial_nodeids,
                    untouched,
                    u_env,
                    candidate_targets,
                    collected=u_collected,
                    tag=f"mut_u_{key}",
                    logs_dir=logs_dir,
                )
                f_r_mut = pool.submit(
                    _run_serial_nodeids,
                    relocated,
                    r_env,
                    candidate_targets,
                    collected=r_collected,
                    tag=f"mut_r_{key}",
                    logs_dir=logs_dir,
                )
                u_mut_res = f_u_mut.result()
                r_mut_res = f_r_mut.result()

            candidate_nodeids = sorted(set(u_mut_res) | set(r_mut_res))
            untouched_detectors = 0
            for nodeid in candidate_nodeids:
                u_b = u_base_all.get(nodeid)
                u_m = u_mut_res.get(nodeid)
                r_b = r_base_all.get(nodeid)
                r_m = r_mut_res.get(nodeid)
                cat = jr.detector_category(
                    u_b.outcome if u_b else None,
                    u_m.outcome if u_m else None,
                    r_b.outcome if r_b else None,
                    r_m.outcome if r_m else None,
                )
                if cat in (
                    jr.DETECTED_BOTH,
                    jr.LOST_PASSING,
                    jr.LOST_FAILING,
                    jr.LOST_UNCOLLECTED,
                ):
                    untouched_detectors += 1
                if cat in (jr.LOST_PASSING, jr.LOST_FAILING, jr.LOST_UNCOLLECTED):
                    lost.append(f"Mutation {key!r} test detector {cat}: {nodeid}")

            with ThreadPoolExecutor(max_workers=4) as pool:
                u_gate_futs = {
                    gn: pool.submit(
                        _run_gate, untouched, workdir, u_env, GATE_BY_NAME[gn]
                    )
                    for gn in candidate_gate_names
                }
                r_gate_futs = {
                    gn: pool.submit(
                        _run_gate, relocated, workdir, r_env, GATE_BY_NAME[gn]
                    )
                    for gn in candidate_gate_names
                }
                for gate_name in candidate_gate_names:
                    spec = GATE_BY_NAME[gate_name]
                    u_base_g = u_gates[gate_name]
                    r_base_g = r_gates[gate_name]
                    u_mut_g = u_gate_futs[gate_name].result()
                    r_mut_g = r_gate_futs[gate_name].result()
                    cat = jr.detector_category(
                        jr.rc_outcome(u_base_g.rc, spec.expected_rc),
                        jr.rc_outcome(u_mut_g.rc, spec.expected_rc),
                        jr.rc_outcome(r_base_g.rc, spec.expected_rc),
                        jr.rc_outcome(r_mut_g.rc, spec.expected_rc),
                    )
                    if cat in (
                        jr.DETECTED_BOTH,
                        jr.LOST_PASSING,
                        jr.LOST_FAILING,
                        jr.LOST_UNCOLLECTED,
                    ):
                        untouched_detectors += 1
                    if cat in (jr.LOST_PASSING, jr.LOST_FAILING, jr.LOST_UNCOLLECTED):
                        lost.append(
                            f"Mutation {key!r} gate detector {cat}: {gate_name}"
                        )
                    elif cat != jr.DETECTED_BOTH:
                        unguarded.append(
                            f"Mutation {key!r} nominated gate {gate_name!r} "
                            f"failed to detect in untouched tree"
                        )

            if untouched_detectors == 0:
                unguarded.append(
                    f"Mutation {key!r} fired 0 detectors in untouched tree"
                )
        finally:
            u_target.write_text(u_orig, encoding="utf-8")
            r_target.write_text(r_orig, encoding="utf-8")
            u_cat_path.write_text(u_cat_orig, encoding="utf-8")
            r_cat_path.write_text(r_cat_orig, encoding="utf-8")
            if u_relocated:
                refresh_fn(untouched)
            if r_relocated:
                refresh_fn(relocated)

    return lost, unguarded


def _check_relocated_logical_artifacts(
    relocated: Path, *, region: str = "APAC_MAS"
) -> list[str]:
    missing: list[str] = []
    census_paths = sorted(
        p.relative_to(relocated).as_posix()
        for p in (relocated / "compliance" / "oscal").rglob("*.jsonl")
    )
    # Include all regional SSPs and all moved APAC_MAS / EU_ECB / US_FED logical paths.
    logical_paths = sorted(
        {
            *BYTE_PARITY_LOGICAL_PATHS,
            *census_paths,
            *(art.legacy for art in jr.ARTIFACTS),
            APAC_RUNTIME_LOGICAL,
            *(art.legacy for art in jr.EU_ECB_ARTIFACTS),
            EU_RUNTIME_LOGICAL,
            *(art.legacy for art in jr.US_FED_ARTIFACTS),
            US_RUNTIME_LOGICAL,
        }
    )
    for logical in logical_paths:
        try:
            resolved = resolve_logical_artifact(
                logical,
                repo_root=relocated,
                allow_source_package_fallback=True,
                allow_in_tree_fallback=True,
            )
        except JurisdictionCatalogError as exc:
            missing.append(f"Logical artifact lookup failed for {logical}: {exc}")
            continue
        if not resolved.is_file():
            missing.append(f"Resolved artifact file missing for {logical}: {resolved}")
    if region == "EU_ECB":
        for _src, dst in jr.EU_ECB_CODE_MOVES:
            dst_path = relocated / dst
            if not dst_path.is_file():
                missing.append(f"Relocated EU_ECB SPI module missing: {dst}")
    return missing


def _verify_post_relocation_mutations(
    *,
    relocated: Path,
    workdir: Path,
    r_env: Mapping[str, str],
    r_collected: Sequence[str],
    r_base_all: Mapping[str, jr.CaseResult],
    r_gates: Mapping[str, GateResult],
    logs_dir: Path,
    region: str = "APAC_MAS",
) -> list[str]:
    """Verify all planted defects for ``region`` still fire >= 1 detector on relocated ``HEAD``."""
    ops = _region_relocation_ops(region)
    refresh_fn = ops.refresh
    detectors_map = ops.detectors_map
    mutations_by_key = ops.mutations_by_key
    artifacts_by_key = ops.artifacts_by_key
    r_gates = _ensure_extra_gate_baselines(
        relocated, workdir, r_env, r_gates, detectors_map
    )
    unguarded: list[str] = []
    for key, (candidate_targets, candidate_gate_names) in detectors_map.items():
        print(f"  [mutation] planting {key}...")
        mutation = mutations_by_key[key]
        artifact = artifacts_by_key[key]
        r_target = relocated / artifact.relocated
        r_orig = r_target.read_text(encoding="utf-8")
        r_cat_path = relocated / "config" / "jurisdictions.json"
        r_cat_orig = r_cat_path.read_text(encoding="utf-8")
        try:
            r_target.write_text(mutation.apply(r_orig), encoding="utf-8")
            refresh_fn(relocated)

            r_mut_res = _run_serial_nodeids(
                relocated,
                r_env,
                candidate_targets,
                collected=r_collected,
                tag=f"mut_post_{key}",
                logs_dir=logs_dir,
            )
            detectors = 0
            for nodeid in sorted(r_mut_res):
                base_r = r_base_all.get(nodeid)
                mut_r = r_mut_res.get(nodeid)
                if (
                    base_r is not None
                    and mut_r is not None
                    and jr.detects(base_r.outcome, mut_r.outcome)
                ):
                    detectors += 1

            with ThreadPoolExecutor(max_workers=4) as pool:
                r_gate_futs = {
                    gn: pool.submit(
                        _run_gate, relocated, workdir, r_env, GATE_BY_NAME[gn]
                    )
                    for gn in candidate_gate_names
                }
                for gate_name in candidate_gate_names:
                    spec = GATE_BY_NAME[gate_name]
                    r_base_g = r_gates[gate_name]
                    r_mut_g = r_gate_futs[gate_name].result()
                    if jr.detects(
                        jr.rc_outcome(r_base_g.rc, spec.expected_rc),
                        jr.rc_outcome(r_mut_g.rc, spec.expected_rc),
                    ):
                        detectors += 1
                    else:
                        unguarded.append(
                            f"Mutation {key!r} nominated gate {gate_name!r} "
                            "failed to detect in relocated tree"
                        )

            if detectors == 0:
                unguarded.append(
                    f"Mutation {key!r} fired 0 detectors in relocated tree"
                )
        finally:
            r_target.write_text(r_orig, encoding="utf-8")
            r_cat_path.write_text(r_cat_orig, encoding="utf-8")
            refresh_fn(relocated)
    return unguarded


def _prepare_parity_trees(
    args: argparse.Namespace, workdir: Path
) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
    untouched = workdir / "trees" / "untouched"
    relocated = workdir / "trees" / "relocated"
    untouched_rev = args.untouched_rev or args.rev
    untouched_snapshot = False if args.untouched_rev else args.snapshot_worktree
    clone_tree(
        source=args.source,
        dest=untouched,
        rev=untouched_rev,
        snapshot_worktree=untouched_snapshot,
    )
    clone_tree(
        source=args.source,
        dest=relocated,
        rev=args.rev,
        snapshot_worktree=args.snapshot_worktree,
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_u = pool.submit(
            setup_venv, untouched, workdir, name="untouched", offline=args.offline
        )
        f_r = pool.submit(
            setup_venv, relocated, workdir, name="relocated", offline=args.offline
        )
        f_u.result()
        f_r.result()

    ops = _region_relocation_ops(args.region)
    if not ops.is_relocated(relocated):
        ops.relocate(relocated)
    u_env = _tree_env(untouched, workdir, name="untouched")
    r_env = _tree_env(relocated, workdir, name="relocated")
    return untouched, relocated, u_env, r_env


def _matching_collected_nodeids(
    targets: Sequence[str], collected: Sequence[str]
) -> tuple[list[str], list[str]]:
    """Return ``(matched_nodeids, unmatched_targets)`` for ``targets`` against ``collected``."""
    matched: list[str] = []
    seen: set[str] = set()
    missing_targets: list[str] = []
    for target in targets:
        hits = [
            n
            for n in collected
            if n == target or n.startswith(f"{target}::") or n.startswith(f"{target}[")
        ]
        if not hits:
            missing_targets.append(target)
        for n in hits:
            if n not in seen:
                seen.add(n)
                matched.append(n)
    return matched, missing_targets


def _run_post_relocation_integrity_leg(
    args: argparse.Namespace, workdir: Path, logs_dir: Path
) -> list[str]:
    """Verify packaged layout, dist-only probes, and strict mutations without duplicating full CI."""
    if getattr(args, "untouched_rev", None):
        return [
            "--leg integrity validates the live packaged layout at --rev and cannot be combined with --untouched-rev"
        ]
    region = getattr(args, "region", "APAC_MAS")
    ops = _region_relocation_ops(region)
    is_relocated_fn = ops.is_relocated
    shadowed_fn = ops.shadowed
    detectors_map = ops.detectors_map
    relocated = workdir / "trees" / f"integrity_{region.lower()}"
    clone_tree(
        source=args.source,
        dest=relocated,
        rev=args.rev,
        snapshot_worktree=args.snapshot_worktree,
    )
    setup_venv(
        relocated, workdir, name=f"integrity_{region.lower()}", offline=args.offline
    )
    shadowed = shadowed_fn(relocated)
    shadowed_msgs = [
        f"Shadowed legacy {region} file still on disk: {p}" for p in shadowed
    ]
    if not shadowed and not is_relocated_fn(relocated):
        return [f"Region {region} is not packaged (origin != 'package') in {relocated}"]
    r_env = _tree_env(relocated, workdir, name=f"integrity_{region.lower()}")

    nominated_gate_names = sorted(
        {gn for _, gns in detectors_map.values() for gn in gns}
    )
    print(
        f"[integrity/{region}] running {len(nominated_gate_names)} nominated baseline gate(s)..."
    )
    r_gates = _ensure_extra_gate_baselines(relocated, workdir, r_env, {}, detectors_map)

    missing_artifacts = _check_relocated_logical_artifacts(relocated, region=region)
    probe_error: str | None = None
    try:
        _run_probe(relocated, r_env, verify_installed_dist=True, region=region)
    except RuntimeError as exc:
        probe_error = str(exc)

    r_collected: list[str] = []
    r_base_all: dict[str, jr.CaseResult] = {}
    matched_targets: list[str] = []
    unguarded: list[str] = []
    if not args.skip_mutations:
        print(f"[integrity/{region}] collecting tests for nominated targets...")
        r_collected = _collect_nodeids(relocated, r_env, args.test_paths)
        all_targets = sorted(
            {target for targets, _ in detectors_map.values() for target in targets}
        )
        matched_targets, missing_targets = _matching_collected_nodeids(
            all_targets, r_collected
        )
        if missing_targets:
            return [
                f"Nominated mutation test target(s) matched 0 collected tests for {region}: {missing_targets}"
            ]
        print(
            f"[integrity/{region}] running baseline for {len(matched_targets)} nominated test(s)..."
        )
        r_base_all = _run_serial_nodeids(
            relocated,
            r_env,
            all_targets,
            collected=r_collected,
            tag=f"integrity_{region}_mut_base",
            logs_dir=logs_dir,
        )
        print(
            f"[integrity/{region}] verifying all {len(detectors_map)} planted mutations..."
        )
        unguarded = _verify_post_relocation_mutations(
            relocated=relocated,
            workdir=workdir,
            r_env=r_env,
            r_collected=r_collected,
            r_base_all=r_base_all,
            r_gates=r_gates,
            logs_dir=logs_dir,
            region=region,
        )

    report = evaluate_post_relocation_results(
        collected=matched_targets,
        results=r_base_all,
        allowed_failures=args.allow_untouched_failure,
        gates=r_gates,
        missing_artifacts=missing_artifacts,
        shadowed_legacy_files=shadowed_msgs,
        probe_error=probe_error,
        unguarded_mutations=unguarded,
    )
    return report.all_errors()


def _run_post_relocation_parity_leg(
    args: argparse.Namespace, workdir: Path, logs_dir: Path
) -> list[str]:
    """Compatibility alias routing post-relocation parity runs to slim integrity checks."""
    return _run_post_relocation_integrity_leg(args, workdir, logs_dir)


def run_integrity_leg(args: argparse.Namespace, workdir: Path) -> list[str]:
    """Execute packaged integrity + strict mutation contract verification for ``--region``."""
    region = getattr(args, "region", "APAC_MAS")
    logs_dir = workdir / "logs" / f"integrity_{region.lower()}"
    logs_dir.mkdir(parents=True, exist_ok=True)
    return _run_post_relocation_integrity_leg(args, workdir, logs_dir)


def run_parity_leg(args: argparse.Namespace, workdir: Path) -> list[str]:
    """Execute the full parity leg for ``args.region`` (APAC_MAS, EU_ECB, or US_FED)."""
    logs_dir = workdir / "logs" / "parity"
    logs_dir.mkdir(parents=True, exist_ok=True)
    if (
        args.region in ("APAC_MAS", "EU_ECB", "US_FED")
        and args.untouched_rev is None
        and args.rev == "HEAD"
        and not args.snapshot_worktree
    ):
        probe_catalog = args.source / "config" / "jurisdictions.json"
        if probe_catalog.is_file():
            doc = json.loads(probe_catalog.read_text(encoding="utf-8"))
            if (
                doc.get("jurisdictions", {}).get(args.region, {}).get("origin")
                == "package"
            ):
                return _run_post_relocation_parity_leg(args, workdir, logs_dir)
    probe_dir = workdir / "trees" / "_probe_rev"
    if args.untouched_rev is None:
        clone_tree(
            source=args.source,
            dest=probe_dir,
            rev=args.rev,
            snapshot_worktree=args.snapshot_worktree,
        )
        already_relocated = _region_relocation_ops(args.region).is_relocated(probe_dir)
        shutil.rmtree(probe_dir, ignore_errors=True)
        if already_relocated:
            return _run_post_relocation_parity_leg(args, workdir, logs_dir)
    untouched, relocated, u_env, r_env = _prepare_parity_trees(args, workdir)

    print("[parity] collecting tests in untouched and relocated trees...")
    with ThreadPoolExecutor(max_workers=2) as pool:
        u_col_fut = pool.submit(_collect_nodeids, untouched, u_env, args.test_paths)
        r_col_fut = pool.submit(_collect_nodeids, relocated, r_env, args.test_paths)
        u_collected = u_col_fut.result()
        r_collected = r_col_fut.result()

    u_results: dict[str, jr.CaseResult] = {}
    r_results: dict[str, jr.CaseResult] = {}
    serial_u: dict[str, jr.CaseResult] = {}
    serial_r: dict[str, jr.CaseResult] = {}
    if not args.skip_suite:
        print(
            f"[parity] running pytest suite ({len(u_collected)} tests) in both trees..."
        )
        targets = args.test_paths or ()
        u_results = _run_pytest_with_recovery(
            untouched,
            u_env,
            u_collected,
            tag="parity_u",
            logs_dir=logs_dir,
            workers=args.workers,
            targets=targets,
        )
        r_results = _run_pytest_with_recovery(
            relocated,
            r_env,
            r_collected,
            tag="parity_r",
            logs_dir=logs_dir,
            workers=args.workers,
            targets=targets,
        )
        diff_ids = jr.differing_tests(u_results, r_results)
        if diff_ids:
            print(f"[parity] serially re-running {len(diff_ids)} differing test(s)...")
            serial_u = _run_serial_nodeids(
                untouched,
                u_env,
                diff_ids,
                collected=u_collected,
                tag="parity_serial_u",
                logs_dir=logs_dir,
            )
            serial_r = _run_serial_nodeids(
                relocated,
                r_env,
                diff_ids,
                collected=r_collected,
                tag="parity_serial_r",
                logs_dir=logs_dir,
            )

    print(
        f"[parity] running {len(ALL_EXACT_GATES)} CI and exporter gates in both trees..."
    )
    u_gates: dict[str, GateResult] = {}
    r_gates: dict[str, GateResult] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        u_futs = {
            spec.name: pool.submit(_run_gate, untouched, workdir, u_env, spec)
            for spec in ALL_EXACT_GATES
        }
        r_futs = {
            spec.name: pool.submit(_run_gate, relocated, workdir, r_env, spec)
            for spec in ALL_EXACT_GATES
        }
        for spec in ALL_EXACT_GATES:
            u_gates[spec.name] = u_futs[spec.name].result()
            r_gates[spec.name] = r_futs[spec.name].result()

    byte_mismatches = _check_byte_parity(untouched, relocated, region=args.region)
    u_probe = _run_probe(untouched, u_env, region=args.region)
    r_probe = _run_probe(
        relocated, r_env, verify_installed_dist=True, region=args.region
    )

    lost: list[str] = []
    unguarded: list[str] = []
    if not args.skip_mutations:
        detectors_for_region = _region_relocation_ops(args.region).detectors_map
        print(
            f"[parity] verifying all {len(detectors_for_region)} planted mutations ({args.region})..."
        )
        lost, unguarded = _verify_mutations(
            untouched=untouched,
            relocated=relocated,
            workdir=workdir,
            u_env=u_env,
            r_env=r_env,
            u_collected=u_collected,
            r_collected=r_collected,
            u_results=u_results,
            r_results=r_results,
            u_gates=u_gates,
            r_gates=r_gates,
            logs_dir=logs_dir,
            region=args.region,
        )

    report = evaluate_parity_results(
        untouched_collected=u_collected,
        relocated_collected=r_collected,
        untouched_results=u_results,
        relocated_results=r_results,
        serial_untouched=serial_u,
        serial_relocated=serial_r,
        allowed_untouched_failures=args.allow_untouched_failure,
        untouched_gates=u_gates,
        relocated_gates=r_gates,
        byte_mismatches=byte_mismatches,
        probe_outputs=(u_probe, r_probe),
        lost_detections=lost,
        unguarded_mutations=unguarded,
        relocated_code_moves=len(jr.EU_ECB_CODE_MOVES)
        if args.region == "EU_ECB" and not is_eu_ecb_relocated(untouched)
        else 0,
    )
    return report.all_errors()


def run_extension_leg(args: argparse.Namespace, workdir: Path) -> list[str]:
    """Execute the extension leg comparing relocated baseline vs data-only ``ZZ_SYNTH``."""
    logs_dir = workdir / "logs" / "extension"
    logs_dir.mkdir(parents=True, exist_ok=True)
    relocated = workdir / "trees" / "ext_base"
    extended = workdir / "trees" / "ext_zz_synth"
    clone_tree(
        source=args.source,
        dest=relocated,
        rev=args.rev,
        snapshot_worktree=args.snapshot_worktree,
    )
    clone_tree(
        source=args.source,
        dest=extended,
        rev=args.rev,
        snapshot_worktree=args.snapshot_worktree,
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        pool.submit(
            setup_venv, relocated, workdir, name="ext_base", offline=args.offline
        ).result()
        pool.submit(
            setup_venv, extended, workdir, name="ext_zz_synth", offline=args.offline
        ).result()

    relocate_apac_mas_tree(relocated)
    relocate_apac_mas_tree(extended)
    apply_zz_synth_extension(extended)

    r_env = _tree_env(relocated, workdir, name="ext_base")
    e_env = _tree_env(extended, workdir, name="ext_zz_synth")

    print(
        "[extension] collecting tests in relocated base and ZZ_SYNTH extension trees..."
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        r_col = pool.submit(_collect_nodeids, relocated, r_env, args.test_paths)
        e_col = pool.submit(_collect_nodeids, extended, e_env, args.test_paths)
        rel_collected = r_col.result()
        ext_collected = e_col.result()

    e_results: dict[str, jr.CaseResult] = {}
    serial_e: dict[str, jr.CaseResult] = {}
    added_ids = sorted(set(ext_collected) - set(rel_collected))
    full_suite = not args.skip_suite
    if full_suite:
        print(f"[extension] running pytest suite ({len(ext_collected)} tests)...")
        targets = args.test_paths or ()
        e_results = _run_pytest_with_recovery(
            extended,
            e_env,
            ext_collected,
            tag="ext_zz",
            logs_dir=logs_dir,
            workers=args.workers,
            targets=targets,
        )
        allowed = set(args.allow_untouched_failure)
        bad_ids = sorted(
            n for n, res in e_results.items() if res.bad and n not in allowed
        )
        if bad_ids:
            print(
                f"[extension] serially re-running {len(bad_ids)} failing extended test(s)..."
            )
            serial_e = _run_serial_nodeids(
                extended,
                e_env,
                bad_ids,
                collected=ext_collected,
                tag="ext_serial_e",
                logs_dir=logs_dir,
            )
    elif added_ids:
        print(f"[extension] running {len(added_ids)} newly added fixture test(s)...")
        e_results = _run_serial_nodeids(
            extended,
            e_env,
            added_ids,
            collected=ext_collected,
            tag="ext_added_only",
            logs_dir=logs_dir,
        )

    print(f"[extension] running {len(ALL_EXACT_GATES)} CI and exporter gates...")
    with ThreadPoolExecutor(max_workers=4) as pool:
        ext_futs = {
            spec.name: pool.submit(_run_gate, extended, workdir, e_env, spec)
            for spec in ALL_EXACT_GATES
        }
        ext_gates = {
            spec.name: ext_futs[spec.name].result() for spec in ALL_EXACT_GATES
        }
    report = evaluate_extension_results(
        baseline_collected=rel_collected,
        extension_collected=ext_collected,
        extension_results=e_results,
        serial_extension=serial_e,
        extension_gates=ext_gates,
        allowed_failures=args.allow_untouched_failure,
        full_extension_suite=full_suite,
        fixture_region=ZZ_SYNTH_REGION,
    )
    return report.all_errors()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run jurisdiction relocation parity and extension dry-run checks."
    )
    parser.add_argument(
        "--leg",
        choices=("integrity", "parity", "extension", "both"),
        default="both",
        help="Dry-run leg to execute (default: both).",
    )
    parser.add_argument(
        "--region",
        choices=("APAC_MAS", "EU_ECB", "US_FED"),
        default="APAC_MAS",
        help="Target jurisdiction for parity relocation dry-run (default: APAC_MAS).",
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=REPO_ROOT,
        help="Source repository root (default: current checkout).",
    )
    parser.add_argument(
        "--rev", default="HEAD", help="Git revision to clone (default: HEAD)."
    )
    parser.add_argument(
        "--untouched-rev",
        default=None,
        help="Optional git revision for the untouched baseline tree (cross-revision parity).",
    )
    parser.add_argument(
        "--snapshot-worktree",
        action="store_true",
        help="Overlay uncommitted tracked/untracked edits from --source into scratch clones.",
    )
    parser.add_argument(
        "--workdir",
        type=Path,
        default=None,
        help="Scratch working directory outside --source (defaults to temp dir removed on exit).",
    )
    parser.add_argument(
        "--keep-workdir",
        action="store_true",
        help="Do not delete temporary --workdir on exit.",
    )
    parser.add_argument("--workers", default="auto", help="pytest-xdist worker count.")
    parser.add_argument(
        "--online",
        dest="offline",
        action="store_false",
        default=True,
        help="Allow network access during uv sync (default: offline).",
    )
    parser.add_argument(
        "--skip-suite",
        action="store_true",
        help="Skip whole pytest execution (smoke/dev only).",
    )
    parser.add_argument(
        "--skip-mutations",
        action="store_true",
        help="Skip mutation step (smoke/dev only).",
    )
    parser.add_argument(
        "--test-paths",
        nargs="*",
        default=[],
        help="Optional pytest paths to scope collection and execution during smoke runs.",
    )
    parser.add_argument(
        "--allow-untouched-failure",
        action="append",
        default=[],
        help="Explicitly allowlisted failing node ID in untouched tree (repeatable).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(line_buffering=True)
    args = parse_args(argv)
    args.source = args.source.resolve()

    owned_tmpdir: tempfile.TemporaryDirectory[str] | None = None
    if args.workdir is None:
        owned_tmpdir = tempfile.TemporaryDirectory(prefix="cage-relocation-dry-run-")
        workdir = Path(owned_tmpdir.name).resolve()
    else:
        workdir = args.workdir.resolve()
        if workdir == args.source or args.source in workdir.parents:
            print(f"--workdir {workdir} must be outside {args.source}", file=sys.stderr)
            return 2
        workdir.mkdir(parents=True, exist_ok=True)

    try:
        all_errors: list[str] = []
        if args.leg == "integrity":
            all_errors.extend(run_integrity_leg(args, workdir))
        if args.leg in ("parity", "both"):
            all_errors.extend(run_parity_leg(args, workdir))
        if args.leg in ("extension", "both"):
            all_errors.extend(run_extension_leg(args, workdir))
        if all_errors:
            print(
                f"FAILED relocation dry-run ({args.leg}) with {len(all_errors)} issue(s):",
                file=sys.stderr,
            )
            for err in all_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(f"OK: relocation dry-run ({args.leg}) passed all checks.")
        return 0
    finally:
        if owned_tmpdir is not None and not args.keep_workdir:
            owned_tmpdir.cleanup()


if __name__ == "__main__":
    sys.exit(main())
