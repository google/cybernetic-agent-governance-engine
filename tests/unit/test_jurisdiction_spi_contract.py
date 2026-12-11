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


def test_catalog_verifies_content_digest_before_spi_package_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR 8a fail-closed invariant: content_tree_sha256 mismatch aborts before importing package code."""
    site = tmp_path / "site-packages"
    pkg_dir = site / "cage_jurisdiction_dummy_spi"
    pkg_dir.mkdir(parents=True)
    marker = tmp_path / "imported.txt"
    (pkg_dir / "__init__.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n",
        encoding="utf-8",
    )
    dist_info = site / "cage_jurisdiction_dummy_spi-0.1.0.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: cage-jurisdiction-dummy-spi\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (dist_info / "WHEEL").write_text("Wheel-Version: 1.0\n", encoding="utf-8")
    (dist_info / "RECORD").write_text("", encoding="utf-8")

    monkeypatch.syspath_prepend(str(site))
    sys.modules.pop("cage_jurisdiction_dummy_spi", None)

    entry = kernel_catalog.JurisdictionEntry(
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
        obligation_factory="eu_ai_act",
        kind="spi",
        distribution="cage-jurisdiction-dummy-spi",
        version="0.1.0",
        content_tree_sha256="0" * 64,
        artifacts=(
            kernel_catalog.ArtifactMapping(
                logical="config/thresholds/EU_ECB_BASELINE.json",
                resource="__init__.py",
            ),
        ),
    )

    with pytest.raises(
        kernel_catalog.JurisdictionCatalogError, match="content_tree_sha256 mismatch"
    ):
        kernel_registry.load_obligation_module("EU_ECB", catalog_entry=entry)

    assert not marker.exists()
    assert "cage_jurisdiction_dummy_spi" not in sys.modules
