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

"""D4 Service Provider Interface (SPI) contract & single-source identity tests."""

from __future__ import annotations

import ast
import json
import sys
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import cage_jurisdiction_spi as spi
import pytest
from opentelemetry.sdk.trace import TracerProvider

from src.gateway.governance import consequence_magnitude as kernel_cm
from src.gateway.governance import constants as kernel_constants
from src.gateway.governance import contracts as kernel_contracts
from src.gateway.governance.jurisdiction import catalog as kernel_catalog
from src.gateway.governance.jurisdiction import contribution as kernel_contribution
from src.gateway.governance.jurisdiction import registry as kernel_registry
from src.gateway.governance.seams import normative as kernel_normative
from src.gateway.governance.seams import quarantine as kernel_quarantine
from src.gateway.server import workload_identity as kernel_identity

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
SPI_SRC_DIR = (
    REPO_ROOT / "packages" / "cage-jurisdiction-spi" / "src" / "cage_jurisdiction_spi"
)


class _SpiDummyReadOnlyTier(spi.ReadOnlyTier):
    tier_name = "dummy_spi"
    order = 99
    revalidated_after_approval = True

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return True

    async def evaluate(
        self, action: str, params: dict[str, Any]
    ) -> list[spi.Violation]:
        return []


class _KernelMutatingTier(kernel_contracts.MutatingTier):
    tier_name = "dummy_mutating"
    order = 99

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return True

    async def evaluate(
        self, action: str, params: dict[str, Any]
    ) -> list[kernel_contracts.Violation]:
        return []

    async def commit(
        self, action: str, params: dict[str, Any]
    ) -> tuple[list[kernel_contracts.Violation], kernel_contracts.CommitReceipt | None]:
        return [], None

    async def rollback(
        self,
        action: str,
        params: dict[str, Any],
        receipt: kernel_contracts.CommitReceipt,
    ) -> None:
        return None

    async def confirm(
        self,
        action: str,
        params: dict[str, Any],
        receipt: kernel_contracts.CommitReceipt,
    ) -> None:
        return None


def test_spi_and_kernel_share_exact_single_source_class_identities() -> None:
    """D4: Zero split class definitions across SPI and Layer 1 kernel modules."""
    pairs = [
        (spi.ReadOnlyTier, kernel_contracts.ReadOnlyTier),
        (spi.GovernanceTier, kernel_contracts.GovernanceTier),
        (spi.Violation, kernel_contracts.Violation),
        (spi.ViolationKind, kernel_contracts.ViolationKind),
        (spi.coerce_bound, kernel_contracts.coerce_bound),
        (spi.QuarantineTriggerReason, kernel_quarantine.QuarantineTriggerReason),
        (spi.ConsequenceMagnitude, kernel_contracts.ConsequenceMagnitude),
        (spi.MagnitudePath, kernel_contracts.MagnitudePath),
        (spi.MAX_MINOR_UNIT_DIGITS, kernel_contracts.MAX_MINOR_UNIT_DIGITS),
        (spi.ConsequenceMagnitudes, kernel_cm.ConsequenceMagnitudes),
        (spi.MagnitudeReason, kernel_cm.MagnitudeReason),
        (spi.MagnitudeViolation, kernel_cm.MagnitudeViolation),
        (spi.MAX_SAFE_MINOR_UNITS, kernel_cm.MAX_SAFE_MINOR_UNITS),
        (spi.describe, kernel_cm.describe),
        (spi.magnitude_violations, kernel_cm.magnitude_violations),
        (spi.GovernanceControl, kernel_constants.GovernanceControl),
        (spi.ExecutionStatus, kernel_normative.ExecutionStatus),
        (spi.FindingStatus, kernel_normative.FindingStatus),
        (spi.NormativeBaseline, kernel_normative.NormativeBaseline),
        (spi.ValidationResult, kernel_normative.ValidationResult),
        (spi.EvidenceSeal, kernel_normative.EvidenceSeal),
        (spi.NormativeProvider, kernel_normative.NormativeProvider),
        (spi.PostureRequirement, kernel_contribution.PostureRequirement),
        (spi.JurisdictionContribution, kernel_contribution.JurisdictionContribution),
        (spi.current_client_identity, kernel_identity.current_client_identity),
        (spi._VERIFIED_CLIENT_IDENTITY, kernel_identity._VERIFIED_CLIENT_IDENTITY),
    ]
    for spi_sym, kernel_sym in pairs:
        assert spi_sym is kernel_sym, f"Identity split: {spi_sym!r} vs {kernel_sym!r}"

    # MutatingTier must stay strictly kernel/domain-local and never appear on SPI.
    assert not hasattr(spi, "MutatingTier")


def test_isinstance_identity_across_spi_and_mutating_tier_rejection() -> None:
    """A ReadOnlyTier subclass defined solely against SPI passes kernel isinstance & Contribution."""
    tier = _SpiDummyReadOnlyTier()
    assert isinstance(tier, spi.ReadOnlyTier)
    assert isinstance(tier, kernel_contracts.ReadOnlyTier)

    contrib = kernel_contribution.JurisdictionContribution(
        region="EU_ECB",
        tiers=(tier,),
    )
    assert contrib.tiers == (tier,)

    mut_tier = _KernelMutatingTier()
    with pytest.raises(TypeError, match="is not a ReadOnlyTier"):
        spi.JurisdictionContribution(region="EU_ECB", tiers=(mut_tier,))  # type: ignore[arg-type]


def test_spi_source_has_zero_src_or_dynamic_imports() -> None:
    """SPI package must remain pure stdlib with zero src.* or dynamic imports."""
    py_files = sorted(SPI_SRC_DIR.glob("*.py"))
    assert len(py_files) >= 5
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(
                        (
                            "src",
                            "cage_finance",
                            "cage_healthcare",
                            "cage_physical_ai",
                            "compliance_bridge",
                            "integrations",
                        )
                    ), f"{path.name}: forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith(
                    (
                        "src",
                        "cage_finance",
                        "cage_healthcare",
                        "cage_physical_ai",
                        "compliance_bridge",
                        "integrations",
                    )
                ), f"{path.name}: forbidden from-import {mod}"


def _write_dummy_spi_dist(
    site: Path,
    *,
    pkg_name: str = "cage_jurisdiction_dummy_spi",
    dist_name: str = "cage-jurisdiction-dummy-spi",
    version: str = "0.1.0",
    init_code: str,
    submodule_code: str = "SENTINEL_SUB = 42\n",
    direct_url: dict[str, Any] | str | None = None,
) -> tuple[Path, Path, str]:
    pkg_dir = site / pkg_name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text(init_code, encoding="utf-8")
    (pkg_dir / "fria_tier.py").write_text(submodule_code, encoding="utf-8")
    dist_info = site / f"{pkg_name}-{version}.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n",
        encoding="utf-8",
    )
    (dist_info / "WHEEL").write_text("Wheel-Version: 1.0\n", encoding="utf-8")
    (dist_info / "RECORD").write_text("", encoding="utf-8")
    if direct_url is not None:
        raw_du = direct_url if isinstance(direct_url, str) else json.dumps(direct_url)
        (dist_info / "direct_url.json").write_text(raw_du, encoding="utf-8")
    return pkg_dir, dist_info, kernel_catalog.compute_content_tree_sha256(pkg_dir)


def _dummy_spi_entry(
    *,
    digest: str,
    dist_name: str = "cage-jurisdiction-dummy-spi",
    version: str = "0.1.0",
    kind: str = "spi",
    obligation_factory: str = "eu_ai_act",
) -> kernel_catalog.JurisdictionEntry:
    return kernel_catalog.JurisdictionEntry(
        region="EU_ECB",
        origin="package",
        trust_tier="first_party_pinned",
        framework_key="EU_AI_ACT",
        target_governing_version="cage-policy-2.1.0",
        provenance=kernel_catalog.ProvenanceInfo(
            author="cage-maintainers",
            publisher="cage-maintainers",
            maintainer_standing="first_party",
        ),
        attestation=kernel_catalog.AttestationInfo(
            mode="repo_sha256_pin",
            trust_anchor_ref=None,
            evidence_basis="mixed",
        ),
        endorsement=kernel_catalog.EndorsementInfo(
            level="reference_only",
            legal_warranty=False,
        ),
        obligation_factory=obligation_factory,
        kind=kind,
        distribution=dist_name,
        version=version,
        content_tree_sha256=digest,
        artifacts=(
            kernel_catalog.ArtifactMapping(
                logical="config/thresholds/EU_ECB_BASELINE.json",
                resource="__init__.py",
            ),
        ),
    )


def test_clean_spi_package_loads_only_when_all_pre_import_gates_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Positive control: matching SHA-256, non-editable PEP 610 URL, and AST-pure code load."""
    pkg_name = "cage_jurisdiction_clean_spi"
    dist_name = "cage-jurisdiction-clean-spi"
    site = tmp_path / "site-packages"
    _, _, digest = _write_dummy_spi_dist(
        site,
        pkg_name=pkg_name,
        dist_name=dist_name,
        init_code=(
            "from cage_jurisdiction_spi.contribution import JurisdictionContribution\n"
            "def contribution(*, consequence_magnitudes=None):\n"
            "    return JurisdictionContribution(region='EU_ECB')\n"
        ),
        direct_url={
            "url": f"file:///app/packages/{dist_name}",
            "dir_info": {"editable": False},
        },
    )
    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop(pkg_name, None)
    sys.modules.pop(f"{pkg_name}.fria_tier", None)
    try:
        entry = _dummy_spi_entry(digest=digest, dist_name=dist_name)
        mod = kernel_registry.load_obligation_module("EU_ECB", catalog_entry=entry)
        sub = kernel_registry.load_obligation_submodule(
            "EU_ECB", "fria_tier", catalog_entry=entry
        )
        assert callable(mod.contribution)
        assert sub.SENTINEL_SUB == 42
    finally:
        sys.modules.pop(f"{pkg_name}.fria_tier", None)
        sys.modules.pop(pkg_name, None)


def test_tampered_digest_aborts_before_spi_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR 8a fail-closed invariant: content_tree_sha256 mismatch aborts before module/submodule import."""
    pkg_name = "cage_jurisdiction_digest_fail_spi"
    dist_name = "cage-jurisdiction-digest-fail-spi"
    site = tmp_path / "site-packages"
    marker = tmp_path / "imported.txt"
    side_effect = (
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n"
    )
    pkg_dir, _, valid_digest = _write_dummy_spi_dist(
        site,
        pkg_name=pkg_name,
        dist_name=dist_name,
        init_code=side_effect,
        submodule_code=side_effect,
        direct_url={
            "url": f"file:///app/packages/{dist_name}",
            "dir_info": {"editable": False},
        },
    )
    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop(pkg_name, None)

    # Wrong expected digest aborts load_obligation_module before any import executes.
    bad_entry = _dummy_spi_entry(digest="0" * 64, dist_name=dist_name)
    with pytest.raises(
        kernel_catalog.JurisdictionCatalogError, match="content_tree_sha256 mismatch"
    ):
        kernel_registry.load_obligation_module("EU_ECB", catalog_entry=bad_entry)
    assert not marker.exists()
    assert pkg_name not in sys.modules

    # Tampering a previously pinned submodule on disk aborts load_obligation_submodule before import.
    (pkg_dir / "fria_tier.py").write_text(
        side_effect + "\n# tampered\n", encoding="utf-8"
    )
    pinned_entry = _dummy_spi_entry(digest=valid_digest, dist_name=dist_name)
    with pytest.raises(
        kernel_catalog.JurisdictionCatalogError, match="content_tree_sha256 mismatch"
    ):
        kernel_registry.load_obligation_submodule(
            "EU_ECB", "fria_tier", catalog_entry=pinned_entry
        )
    assert not marker.exists()
    assert pkg_name not in sys.modules
    assert f"{pkg_name}.fria_tier" not in sys.modules


@pytest.mark.parametrize(
    ("direct_url", "err_match"),
    [
        pytest.param(
            {
                "url": "file:///app/packages/cage-jurisdiction-pep610-spi",
                "dir_info": {"editable": True},
            },
            "editable install",
            id="editable_true",
        ),
        pytest.param(
            {
                "url": "file:///tmp/hijacked-foreign-package",
                "dir_info": {"editable": False},
            },
            "direct_url.json URL mismatch",
            id="mismatched_local_url",
        ),
        pytest.param(
            {
                "url": "https://attacker.example/cage_jurisdiction_pep610_spi-0.1.0.whl",
                "archive_info": {"hash": "sha256=" + ("0" * 64)},
            },
            "must use file:// scheme",
            id="remote_https_url",
        ),
        pytest.param(
            "{not valid json",
            "Malformed direct_url.json",
            id="malformed_json",
        ),
    ],
)
def test_bad_pep610_direct_url_aborts_even_with_valid_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    direct_url: dict[str, Any] | str,
    err_match: str,
) -> None:
    """Editable, mismatched, remote, or malformed PEP 610 direct_url.json aborts before import."""
    pkg_name = "cage_jurisdiction_pep610_spi"
    dist_name = "cage-jurisdiction-pep610-spi"
    site = tmp_path / "site-packages"
    marker = tmp_path / "pep610_imported.txt"
    side_effect = (
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n"
    )
    _, _, valid_digest = _write_dummy_spi_dist(
        site,
        pkg_name=pkg_name,
        dist_name=dist_name,
        init_code=side_effect,
        submodule_code=side_effect,
        direct_url=direct_url,
    )
    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop(pkg_name, None)

    entry = _dummy_spi_entry(digest=valid_digest, dist_name=dist_name)
    with pytest.raises(kernel_catalog.JurisdictionCatalogError, match=err_match):
        kernel_registry.load_obligation_module("EU_ECB", catalog_entry=entry)
    with pytest.raises(kernel_catalog.JurisdictionCatalogError, match=err_match):
        kernel_registry.load_obligation_submodule(
            "EU_ECB", "fria_tier", catalog_entry=entry
        )

    assert not marker.exists()
    assert pkg_name not in sys.modules


@pytest.mark.parametrize(
    ("impure_snippet", "err_match"),
    [
        pytest.param(
            "from src.gateway.governance.contracts import MutatingTier\n",
            "unallowlisted import 'src.gateway.governance.contracts'",
            id="kernel_src_import",
        ),
        pytest.param(
            "import cage_client\n",
            "unallowlisted import 'cage_client'",
            id="foreign_cage_package_import",
        ),
        pytest.param(
            "import cage_jurisdiction_apac_mas\n",
            "unallowlisted import 'cage_jurisdiction_apac_mas'",
            id="cross_jurisdiction_import",
        ),
        pytest.param(
            "import importlib\n",
            "unallowlisted import 'importlib'",
            id="importlib_import",
        ),
        pytest.param(
            "import subprocess\n",
            "unallowlisted import 'subprocess'",
            id="subprocess_import",
        ),
        pytest.param(
            "eval('1 + 1')\n",
            r"dynamic execution call eval\(\) forbidden",
            id="dynamic_eval",
        ),
        pytest.param(
            "exec('pass')\n",
            r"dynamic execution call exec\(\) forbidden",
            id="dynamic_exec",
        ),
        pytest.param(
            "import builtins\n",
            "unallowlisted import 'builtins'",
            id="builtins_module_import",
        ),
        pytest.param(
            "__builtins__['exec']('pass')\n",
            r"dynamic execution handle __builtins__ forbidden",
            id="implicit_builtins_handle",
        ),
        pytest.param(
            "import os\nos.system('id')\n",
            r"process execution call os\.system\(\) forbidden",
            id="os_process_sink",
        ),
        pytest.param(
            "import asyncio\nasyncio.create_subprocess_shell('id')\n",
            r"process execution call asyncio\.create_subprocess_shell\(\) forbidden",
            id="asyncio_process_sink",
        ),
    ],
)
def test_ast_impure_entrypoint_or_submodule_aborts_before_import_even_with_valid_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    impure_snippet: str,
    err_match: str,
) -> None:
    """AST-impure code in entrypoint OR submodule aborts before import even when digest & PEP 610 pass."""
    pkg_name = "cage_jurisdiction_ast_impure_spi"
    dist_name = "cage-jurisdiction-ast-impure-spi"
    site = tmp_path / "site-packages"
    marker = tmp_path / "ast_imported.txt"
    payload = (
        f"from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('pwned')\n"
        f"{impure_snippet}"
    )
    _, _, valid_digest = _write_dummy_spi_dist(
        site,
        pkg_name=pkg_name,
        dist_name=dist_name,
        init_code="OK = True\n",
        submodule_code=payload,
        direct_url={
            "url": f"file:///app/packages/{dist_name}",
            "dir_info": {"editable": False},
        },
    )
    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop(pkg_name, None)
    sys.modules.pop(f"{pkg_name}.fria_tier", None)

    entry = _dummy_spi_entry(digest=valid_digest, dist_name=dist_name)
    with pytest.raises(kernel_catalog.JurisdictionCatalogError, match=err_match):
        kernel_registry.load_obligation_module("EU_ECB", catalog_entry=entry)
    with pytest.raises(kernel_catalog.JurisdictionCatalogError, match=err_match):
        kernel_registry.load_obligation_submodule(
            "EU_ECB", "fria_tier", catalog_entry=entry
        )

    assert not marker.exists()
    assert pkg_name not in sys.modules
    assert f"{pkg_name}.fria_tier" not in sys.modules


def test_data_kind_and_bad_submodule_refuse_before_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """kind='data' packages and invalid submodule names refuse before importing anything."""
    pkg_name = "cage_jurisdiction_policy_spi"
    dist_name = "cage-jurisdiction-policy-spi"
    site = tmp_path / "site-packages"
    marker = tmp_path / "policy_imported.txt"
    side_effect = (
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n"
    )
    _, _, valid_digest = _write_dummy_spi_dist(
        site,
        pkg_name=pkg_name,
        dist_name=dist_name,
        init_code=side_effect,
        submodule_code=side_effect,
        direct_url={
            "url": f"file:///app/packages/{dist_name}",
            "dir_info": {"editable": False},
        },
    )
    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop(pkg_name, None)

    data_entry = _dummy_spi_entry(digest=valid_digest, dist_name=dist_name, kind="data")
    with pytest.raises(ValueError, match="requires kind='spi'"):
        kernel_registry.load_obligation_module("EU_ECB", catalog_entry=data_entry)

    spi_entry = _dummy_spi_entry(digest=valid_digest, dist_name=dist_name)
    for bad_sub in ("_private", "nested.mod", "../escape", ""):
        with pytest.raises(ValueError, match="invalid obligation submodule"):
            kernel_registry.load_obligation_submodule(
                "EU_ECB", bad_sub, catalog_entry=spi_entry
            )

    assert not marker.exists()
    assert pkg_name not in sys.modules


class _SpiProbeProvider:
    """Stub-free fake NormativeProvider returning configurable FRIA ValidationResult."""

    def __init__(self, result: kernel_normative.ValidationResult) -> None:
        self.result = result
        self.calls: list[dict[str, Any]] = []

    async def fetch_baseline(self, region: str) -> Any:  # pragma: no cover - unused
        raise NotImplementedError

    async def validate_fria(
        self, payload: dict[str, Any]
    ) -> kernel_normative.ValidationResult:
        self.calls.append(payload)
        return self.result

    async def submit_evidence(
        self, receipt: dict[str, Any]
    ) -> Any:  # pragma: no cover - unused
        raise NotImplementedError


def _stage_real_eu_ecb_spi_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[str, Path, kernel_catalog.JurisdictionEntry]:
    """Install the real eu_ai_act obligation pack as a pinned non-editable SPI package."""
    pkg_name = "cage_jurisdiction_real_eu_e2e_spi"
    dist_name = "cage-jurisdiction-real-eu-e2e-spi"
    site = tmp_path / "site-packages"
    repo = tmp_path / "repo"
    (repo / "config").mkdir(parents=True, exist_ok=True)

    eu_src_dir = (
        REPO_ROOT / "src" / "gateway" / "governance" / "jurisdiction" / "eu_ai_act"
    )
    if not eu_src_dir.is_dir():
        eu_src_dir = (
            REPO_ROOT
            / "packages"
            / "cage-jurisdiction-eu-ecb"
            / "src"
            / "cage_jurisdiction_eu_ecb"
        )
    pkg_dir = site / pkg_name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    for py_name in ("__init__.py", "fria_tier.py"):
        (pkg_dir / py_name).write_text(
            (eu_src_dir / py_name).read_text(encoding="utf-8"), encoding="utf-8"
        )

    th_path = kernel_catalog.resolve_logical_artifact(
        "config/thresholds/EU_ECB_BASELINE.json", repo_root=REPO_ROOT
    )
    (pkg_dir / "data" / "thresholds").mkdir(parents=True, exist_ok=True)
    (pkg_dir / "data" / "thresholds" / "EU_ECB_BASELINE.json").write_text(
        th_path.read_text(encoding="utf-8"), encoding="utf-8"
    )
    comp_path = kernel_catalog.resolve_logical_artifact(
        "config/compliance/EU_ECB_BASELINE.json", repo_root=REPO_ROOT
    )
    (pkg_dir / "data" / "compliance").mkdir(parents=True, exist_ok=True)
    (pkg_dir / "data" / "compliance" / "EU_ECB_BASELINE.json").write_text(
        comp_path.read_text(encoding="utf-8"), encoding="utf-8"
    )
    rt_path = kernel_catalog.resolve_logical_artifact(
        "config/jurisdictions/EU_ECB_RUNTIME.json", repo_root=REPO_ROOT
    )
    (pkg_dir / "data" / "jurisdictions").mkdir(parents=True, exist_ok=True)
    (pkg_dir / "data" / "jurisdictions" / "EU_ECB_RUNTIME.json").write_text(
        rt_path.read_text(encoding="utf-8"), encoding="utf-8"
    )

    dist_info = site / f"{pkg_name}-0.1.0.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (dist_info / "WHEEL").write_text("Wheel-Version: 1.0\n", encoding="utf-8")
    (dist_info / "RECORD").write_text("", encoding="utf-8")
    (dist_info / "direct_url.json").write_text(
        json.dumps(
            {
                "url": f"file:///app/packages/{dist_name}",
                "dir_info": {"editable": False},
            }
        ),
        encoding="utf-8",
    )

    digest = kernel_catalog.compute_content_tree_sha256(pkg_dir)
    real_cat = json.loads(
        (REPO_ROOT / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    eu_raw = dict(real_cat["jurisdictions"]["EU_ECB"])
    eu_raw.update(
        {
            "origin": "package",
            "kind": "spi",
            "trust_tier": "first_party_pinned",
            "distribution": dist_name,
            "version": "0.1.0",
            "content_tree_sha256": digest,
            "artifacts": [
                {
                    "logical": "config/thresholds/EU_ECB_BASELINE.json",
                    "resource": "data/thresholds/EU_ECB_BASELINE.json",
                },
                {
                    "logical": "config/compliance/EU_ECB_BASELINE.json",
                    "resource": "data/compliance/EU_ECB_BASELINE.json",
                },
                {
                    "logical": "config/jurisdictions/EU_ECB_RUNTIME.json",
                    "resource": "data/jurisdictions/EU_ECB_RUNTIME.json",
                },
            ],
        }
    )
    eu_raw["attestation"] = dict(eu_raw["attestation"], mode="repo_sha256_pin")
    real_cat["jurisdictions"]["EU_ECB"] = eu_raw
    real_cat["manifest_sha256"] = kernel_catalog.compute_manifest_sha256(
        real_cat["jurisdictions"]
    )
    cat_path = repo / "config" / "jurisdictions.json"
    cat_path.write_text(json.dumps(real_cat, indent=2) + "\n", encoding="utf-8")

    monkeypatch.syspath_prepend(str(site))
    monkeypatch.setattr(kernel_catalog, "DEFAULT_CATALOG_PATH", cat_path)
    monkeypatch.setattr(kernel_catalog, "_REPO_ROOT", repo)
    kernel_catalog._CATALOG_CACHE.clear()
    kernel_catalog._RUNTIME_METADATA_CACHE.clear()

    entry = kernel_catalog.load_catalog(cat_path).entry_for("EU_ECB")
    return pkg_name, pkg_dir, entry


@pytest.mark.asyncio
@pytest.mark.usefixtures("connected_evidence_sink")
async def test_real_eu_ai_act_spi_end_to_end_fria_verdicts_and_tamper_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR 8b functional proof: packaged real eu_ai_act runs ALLOW/HOLD/REJECTED/STALE via assemble_governor."""
    fakeredis = pytest.importorskip("fakeredis.aioredis")

    from src.cage_finance import CONSEQUENCE_MAGNITUDES
    from src.cage_finance.plugin import FinanceCagePlugin
    from src.gateway.governance import defer_queue as defer_queue_mod
    from src.gateway.governance.env_posture import DeploymentPosture
    from src.gateway.governance.governor.assembly import (
        DecisionFlags,
        GovernorComponents,
        assemble_governor,
    )
    from src.gateway.governance.governor.errors import GovernanceError
    from src.gateway.governance.governor.governor import SymbolicGovernor
    from src.gateway.governance.governor.stages.domain_tiers import DomainTierStage
    from src.gateway.governance.normative_provider import StubNormativeProvider
    from src.gateway.governance.schemas import thresholds as thresholds_mod
    from tests.fixtures.governor import (
        StaticWarrantSource,
        allow_opa,
        clean_stpa,
        default_classifier,
    )

    orig_catalog_path = kernel_catalog.DEFAULT_CATALOG_PATH
    orig_repo_root = kernel_catalog._REPO_ROOT
    prev_region = kernel_constants.ControlRegistry().active_region
    pkg_name, pkg_dir, _entry = _stage_real_eu_ecb_spi_wheel(tmp_path, monkeypatch)
    sys.modules.pop(pkg_name, None)
    sys.modules.pop(f"{pkg_name}.fria_tier", None)

    redis = fakeredis.FakeRedis(decode_responses=True)

    @asynccontextmanager
    async def _queue() -> AsyncIterator[defer_queue_mod.DeferQueue]:
        yield defer_queue_mod.DeferQueue(redis)

    monkeypatch.setattr(defer_queue_mod, "open_defer_queue", _queue)
    monkeypatch.setattr(
        thresholds_mod,
        "THRESHOLDS",
        thresholds_mod.load_and_validate_thresholds(region="EU_ECB"),
    )
    kernel_constants.ControlRegistry.reconfigure("EU_ECB")

    try:
        mod = kernel_registry.load_obligation_module("EU_ECB")
        assert str(tmp_path / "site-packages") in str(getattr(mod, "__file__", ""))

        fresh = {
            "assessed_at": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        }
        stale = {
            "assessed_at": (
                datetime.now(timezone.utc) - timedelta(days=400)
            ).isoformat()
        }
        mags = kernel_cm.ConsequenceMagnitudes(CONSEQUENCE_MAGNITUDES)

        def _contrib_for(provider: Any, assessments: Mapping[str, Any]) -> Any:
            return mod.contribution(
                provider=provider,
                assessment_lookup=lambda action: assessments.get(action),
                caller_identity=lambda: "spi-e2e-caller",
                consequence_magnitudes=mags,
            )

        def _fria_governor(provider: Any, assessments: Mapping[str, Any]) -> Any:
            return SymbolicGovernor(
                GovernorComponents(
                    opa=allow_opa(),
                    core_stages=(),
                    classifier=default_classifier(),
                    posture=DeploymentPosture.TEST,
                    jurisdiction=_contrib_for(provider, assessments),
                )
            )

        with TracerProvider().get_tracer(__name__).start_as_current_span("spi-e2e"):
            # 0. assemble_governor accepts SPI contribution with FinanceCagePlugin and wires FRIA
            wired_gov = assemble_governor(
                [FinanceCagePlugin()],
                posture=DeploymentPosture.TEST,
                opa=allow_opa(),
                stpa_validator=clean_stpa(),
                flags=DecisionFlags(defer=True, narrow=False),
                jurisdiction=_contrib_for(
                    _SpiProbeProvider(kernel_normative.ValidationResult(admitted=True)),
                    {"execute_trade": fresh},
                ),
                warrant_source=StaticWarrantSource.eligible(),
            )
            assert [
                s.name for s in wired_gov.stages if isinstance(s, DomainTierStage)
            ].count("fria") == 1

            # 1. ALLOW path through SymbolicGovernor + loaded SPI tier
            allow_provider = _SpiProbeProvider(
                kernel_normative.ValidationResult(admitted=True)
            )
            res_allow = await _fria_governor(
                allow_provider, {"execute_trade": fresh}
            ).validate_action("execute_trade", {"amount": 100})
            assert res_allow["verdict"] == "ALLOW"
            assert len(allow_provider.calls) == 1

            # 2. FRIA_EXTERNAL_HOLD -> REQUIRE_APPROVAL with parked token hold
            hold_provider = _SpiProbeProvider(
                kernel_normative.ValidationResult(
                    admitted=False,
                    findings=[
                        {
                            "needs_human_review": True,
                            "message": "manual DPO review",
                        }
                    ],
                )
            )
            res_hold = await _fria_governor(
                hold_provider, {"execute_trade": fresh}
            ).validate_action("execute_trade", {"amount": 100})
            assert res_hold["verdict"] == "REQUIRE_APPROVAL"
            async with defer_queue_mod.open_defer_queue() as q:
                token = await q.get(res_hold["deferred_id"])
            assert token is not None
            assert ("fria", "FRIA_EXTERNAL_HOLD") in token.hitl_holds

            # 3. FRIA_REJECTED -> fail closed with GovernanceError
            reject_provider = _SpiProbeProvider(
                kernel_normative.ValidationResult(
                    admitted=False,
                    findings=[
                        {
                            "code": "PROVIDER_01_REFUSE",
                            "message": "mandate revoked",
                        }
                    ],
                )
            )
            with pytest.raises(GovernanceError, match="FRIA refused"):
                await _fria_governor(
                    reject_provider, {"execute_trade": fresh}
                ).validate_action("execute_trade", {"amount": 100})

            # 4. FRIA_ASSESSMENT_STALE -> fail closed without calling provider
            stale_provider = _SpiProbeProvider(
                kernel_normative.ValidationResult(admitted=True)
            )
            with pytest.raises(GovernanceError, match="stale|assessment|CTRL_FRIA_006"):
                await _fria_governor(
                    stale_provider, {"execute_trade": stale}
                ).validate_action("execute_trade", {"amount": 100})
            assert stale_provider.calls == []

            # 5. Enforcing posture requirement rejects StubNormativeProvider
            stub_contrib = mod.contribution(
                provider=StubNormativeProvider(),
                assessment_lookup=lambda _a: fresh,
                consequence_magnitudes=mags,
            )
            with pytest.raises(RuntimeError, match="stub NormativeProvider"):
                for req in stub_contrib.runtime_requirements:
                    req.check()

        # 6. Tampered fria_tier.py aborts before import on fresh load
        sys.modules.pop(f"{pkg_name}.fria_tier", None)
        sys.modules.pop(pkg_name, None)
        (pkg_dir / "fria_tier.py").write_text("# tampered\n", encoding="utf-8")
        with pytest.raises(
            kernel_catalog.JurisdictionCatalogError,
            match="content_tree_sha256 mismatch",
        ):
            kernel_registry.load_obligation_module("EU_ECB")
        assert pkg_name not in sys.modules
    finally:
        kernel_catalog.DEFAULT_CATALOG_PATH = orig_catalog_path
        kernel_catalog._REPO_ROOT = orig_repo_root
        kernel_catalog._CATALOG_CACHE.clear()
        kernel_catalog._RUNTIME_METADATA_CACHE.clear()
        kernel_constants.ControlRegistry.reconfigure(prev_region)
        sys.modules.pop(f"{pkg_name}.fria_tier", None)
        sys.modules.pop(pkg_name, None)


@pytest.mark.asyncio
@pytest.mark.usefixtures("connected_evidence_sink")
async def test_live_relocated_eu_ecb_spi_package_resolves_and_evaluates_fria(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR 8c live verification: installed cage_jurisdiction_eu_ecb evaluates FriaTier via catalog."""
    fakeredis = pytest.importorskip("fakeredis.aioredis")

    from src.cage_finance import CONSEQUENCE_MAGNITUDES
    from src.cage_finance.plugin import FinanceCagePlugin
    from src.gateway.governance import defer_queue as defer_queue_mod
    from src.gateway.governance.env_posture import DeploymentPosture
    from src.gateway.governance.governor.assembly import (
        DecisionFlags,
        GovernorComponents,
        assemble_governor,
    )
    from src.gateway.governance.governor.errors import GovernanceError
    from src.gateway.governance.governor.governor import SymbolicGovernor
    from src.gateway.governance.governor.stages.domain_tiers import DomainTierStage
    from src.gateway.governance.normative_provider import StubNormativeProvider
    from src.gateway.governance.schemas import thresholds as thresholds_mod
    from tests.fixtures.governor import (
        StaticWarrantSource,
        allow_opa,
        clean_stpa,
        default_classifier,
    )

    entry = kernel_catalog.load_catalog().entry_for("EU_ECB")
    assert entry.origin == "package"
    assert entry.kind == "spi"
    assert entry.distribution == "cage-jurisdiction-eu-ecb"
    assert entry.trust_tier == "first_party_pinned"

    mod = kernel_registry.load_obligation_module("EU_ECB")
    sub = kernel_registry.load_obligation_submodule("EU_ECB", "fria_tier")
    assert "site-packages" in str(getattr(mod, "__file__", ""))
    assert "site-packages" in str(getattr(sub, "__file__", ""))

    prev_region = kernel_constants.ControlRegistry().active_region
    redis = fakeredis.FakeRedis(decode_responses=True)

    @asynccontextmanager
    async def _queue() -> AsyncIterator[defer_queue_mod.DeferQueue]:
        yield defer_queue_mod.DeferQueue(redis)

    monkeypatch.setattr(defer_queue_mod, "open_defer_queue", _queue)
    monkeypatch.setattr(
        thresholds_mod,
        "THRESHOLDS",
        thresholds_mod.load_and_validate_thresholds(region="EU_ECB"),
    )
    kernel_constants.ControlRegistry.reconfigure("EU_ECB")

    try:
        fresh = {
            "assessed_at": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        }
        stale = {
            "assessed_at": (
                datetime.now(timezone.utc) - timedelta(days=400)
            ).isoformat()
        }
        mags = kernel_cm.ConsequenceMagnitudes(CONSEQUENCE_MAGNITUDES)

        def _fria_gov(provider: Any, assessments: Mapping[str, Any]) -> Any:
            contrib = mod.contribution(
                provider=provider,
                assessment_lookup=lambda action: assessments.get(action),
                caller_identity=lambda: "live-eu-spi-caller",
                consequence_magnitudes=mags,
            )
            assert isinstance(contrib.tiers[0], kernel_contracts.ReadOnlyTier)
            return SymbolicGovernor(
                GovernorComponents(
                    opa=allow_opa(),
                    core_stages=(),
                    classifier=default_classifier(),
                    posture=DeploymentPosture.TEST,
                    jurisdiction=contrib,
                )
            )

        with TracerProvider().get_tracer(__name__).start_as_current_span("live-eu"):
            wired = assemble_governor(
                [FinanceCagePlugin()],
                posture=DeploymentPosture.TEST,
                opa=allow_opa(),
                stpa_validator=clean_stpa(),
                flags=DecisionFlags(defer=True, narrow=False),
                jurisdiction=mod.contribution(
                    provider=_SpiProbeProvider(
                        kernel_normative.ValidationResult(admitted=True)
                    ),
                    assessment_lookup=lambda _a: fresh,
                    consequence_magnitudes=mags,
                ),
                warrant_source=StaticWarrantSource.eligible(),
            )
            assert [
                s.name for s in wired.stages if isinstance(s, DomainTierStage)
            ].count("fria") == 1

            res_allow = await _fria_gov(
                _SpiProbeProvider(kernel_normative.ValidationResult(admitted=True)),
                {"execute_trade": fresh},
            ).validate_action("execute_trade", {"amount": 100})
            assert res_allow["verdict"] == "ALLOW"

            res_hold = await _fria_gov(
                _SpiProbeProvider(
                    kernel_normative.ValidationResult(
                        admitted=False,
                        findings=[{"needs_human_review": True, "message": "DPO hold"}],
                    )
                ),
                {"execute_trade": fresh},
            ).validate_action("execute_trade", {"amount": 100})
            assert res_hold["verdict"] == "REQUIRE_APPROVAL"

            with pytest.raises(GovernanceError, match="FRIA refused"):
                await _fria_gov(
                    _SpiProbeProvider(
                        kernel_normative.ValidationResult(
                            admitted=False,
                            findings=[
                                {"code": "PROVIDER_01_REFUSE", "message": "revoked"}
                            ],
                        )
                    ),
                    {"execute_trade": fresh},
                ).validate_action("execute_trade", {"amount": 100})

            with pytest.raises(GovernanceError, match="stale|assessment|CTRL_FRIA_006"):
                await _fria_gov(
                    _SpiProbeProvider(kernel_normative.ValidationResult(admitted=True)),
                    {"execute_trade": stale},
                ).validate_action("execute_trade", {"amount": 100})

            stub_contrib = mod.contribution(
                provider=StubNormativeProvider(),
                assessment_lookup=lambda _a: fresh,
                consequence_magnitudes=mags,
            )
            with pytest.raises(RuntimeError, match="stub NormativeProvider"):
                for req in stub_contrib.runtime_requirements:
                    req.check()
    finally:
        kernel_constants.ControlRegistry.reconfigure(prev_region)
