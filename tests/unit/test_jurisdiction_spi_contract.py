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
from pathlib import Path
from typing import Any

import cage_jurisdiction_spi as spi
import pytest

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
