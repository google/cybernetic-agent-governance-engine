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

"""POST_HITL regression coverage for GHSA-hq43-7vrg-6v42.

Verifies that ``SymbolicGovernor.revalidate_post_hitl()`` re-evaluates STPA,
epistemic confidence, and all six dynamic/telemetry/consensus Phase 1 domain
tiers (``trade_confidence``, ``bounding``, ``causal``, ``consensus``,
``clinical_consensus``, and ``physical_safety_consensus``) before any Phase 2
barrier commit or routing seal minting.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.cage_finance.plugin import FinanceCagePlugin
from src.cage_finance.safety.bounding.registry import BoundingContractRegistry
from src.cage_finance.tiers.bounding_tier import BoundingContractTierPlugin
from src.cage_finance.tiers.causal_tier import CausalTierPlugin
from src.cage_finance.tiers.consensus_tier import ConsensusTierPlugin
from src.cage_finance.tiers.trade_confidence_tier import (
    TRADE_CONFIDENCE_NORM_ID,
    TradeConfidenceTier,
)
from src.cage_healthcare.tiers.clinical_consensus_tier import ClinicalConsensusTier
from src.cage_physical_ai.tiers.physical_consensus_tier import (
    PhysicalSafetyConsensusTier,
)
from src.gateway.governance.causal.gatekeeper import CausalDecision
from src.gateway.governance.contracts import (
    CommitReceipt,
    MutatingTier,
    NormBinding,
    Violation,
)
from src.gateway.governance.env_posture import DeploymentPosture
from src.gateway.governance.governor.assembly import (
    GovernorComponents,
    kernel_stages,
)
from src.gateway.governance.governor.errors import (
    GovernanceError,
    GovernanceInfrastructureError,
)
from src.gateway.governance.governor.governor import SymbolicGovernor
from src.gateway.governance.stpa_validator import STPAValidator
from tests.fixtures.approval import granted_approval
from tests.fixtures.governor import (
    WARRANT_TEST_GOVERNING_VERSION,
    allow_opa,
    default_classifier,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.local,
    pytest.mark.usefixtures("connected_evidence_sink"),
]

_MINT = "src.gateway.governance.routing_seal.generate_seal_with_evidence"


class _SpyBarrier(MutatingTier):
    """Minimal claiming Phase 2 tier asserting commit never fires on failure."""

    tier_name = "spy_barrier"
    order = 9

    def __init__(self, action: str = "execute_trade") -> None:
        self._action = action
        self.commits: list[str] = []

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return action == self._action

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        return []

    async def commit(
        self, action: str, params: dict[str, Any]
    ) -> tuple[list[Violation], CommitReceipt | None]:
        self.commits.append(action)
        return [], CommitReceipt(tier=self.tier_name, magnitude=1.0)

    async def rollback(
        self, action: str, params: dict[str, Any], receipt: CommitReceipt
    ) -> None:
        return None

    async def confirm(
        self, action: str, params: dict[str, Any], receipt: CommitReceipt
    ) -> None:
        return None


def _finance_uca_governor(*extra_tiers: Any) -> tuple[SymbolicGovernor, _SpyBarrier]:
    opa = allow_opa()
    stpa = STPAValidator(rules=FinanceCagePlugin().contribute().uca_rules)
    barrier = _SpyBarrier(action="execute_trade")
    gov = SymbolicGovernor(
        GovernorComponents(
            opa=opa,
            core_stages=kernel_stages(opa, stpa),
            classifier=default_classifier(),
            domain_tiers=(*extra_tiers, barrier),
            posture=DeploymentPosture.TEST,
        )
    )
    return gov, barrier


def _safe_finance_params(**overrides: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "amount": 100.0,
        "confidence": 0.99,
        "side": "buy",
        "latency_ms": 10.0,
        "drawdown": 0.01,
        "current_drawdown": 0.01,
        "order_size": 100.0,
        "daily_vol": 1_000_000.0,
        "risk_assessed": True,
        "compliance_checked": True,
        "portfolio_total": 100_000.0,
    }
    params.update(overrides)
    return params


@pytest.mark.parametrize(
    ("label", "param_overrides", "expected_uca"),
    [
        ("uca2_stale_latency", {"latency_ms": 50_000.0}, "STPA_UCA_UCA_2"),
        (
            "uca5_drawdown_breach",
            {"drawdown": 0.50, "current_drawdown": 0.50},
            "STPA_UCA_UCA_5",
        ),
        (
            "uca6_daily_vol_fraction",
            {"order_size": 500_000.0, "daily_vol": 1_000_000.0},
            "STPA_UCA_UCA_6",
        ),
        (
            "uca13_sell_fraction",
            {
                "side": "sell",
                "amount": 50_000.0,
                "portfolio_total": 100_000.0,
            },
            "STPA_UCA_UCA_13",
        ),
        (
            "uca5_missing_drawdown_on_trade_input_unavailable",
            {"drawdown": None, "current_drawdown": None},
            "STPA_UCA_UCA_5",
        ),
        (
            "uca13_missing_portfolio_total_on_trade_input_unavailable",
            {"side": "sell", "portfolio_total": None},
            "STPA_UCA_UCA_13",
        ),
    ],
)
@pytest.mark.asyncio
async def test_post_hitl_reruns_stpa_uca_rules_and_trade_input_gaps(
    label: str,
    param_overrides: dict[str, Any],
    expected_uca: str,
) -> None:
    gov, barrier = _finance_uca_governor()
    params = _safe_finance_params(**param_overrides)
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError) as exc_info:
            await gov.revalidate_post_hitl(
                "execute_trade", params, approval=granted_approval()
            )
    assert (
        expected_uca in str(exc_info.value) or expected_uca in exc_info.value.violations
    ), label
    mint.assert_not_called()
    assert barrier.commits == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("label", "param_overrides"),
    [
        ("absent", {}),
        ("none", {"confidence": None}),
        ("bool_true", {"confidence": True}),
        ("string", {"confidence": "0.99"}),
        ("nan", {"confidence": float("nan")}),
        ("gt_one", {"confidence": 1.5}),
        ("negative", {"confidence": -0.1}),
        ("inf", {"confidence": float("inf")}),
        ("neg_inf", {"confidence": float("-inf")}),
    ],
)
async def test_post_hitl_rejects_absent_and_invalid_confidence(
    label: str,
    param_overrides: dict[str, Any],
) -> None:
    """ConfidenceStage under POST_HITL must fail closed when confidence is missing or invalid."""
    gov, barrier = _finance_uca_governor()
    params = _safe_finance_params()
    params.pop("confidence", None)
    params.update(param_overrides)
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match="CTRL_AGT_001") as exc_info:
            await gov.revalidate_post_hitl(
                "execute_trade", params, approval=granted_approval()
            )
    assert "CONFIDENCE_INVALID" in exc_info.value.violations or "CTRL_AGT_001" in str(
        exc_info.value
    ), label
    mint.assert_not_called()
    assert barrier.commits == []


@pytest.mark.asyncio
async def test_post_hitl_reruns_confidence_stage_and_trade_confidence_tier() -> None:
    tier = TradeConfidenceTier(
        NormBinding(
            norm_id=TRADE_CONFIDENCE_NORM_ID,
            value=0.97,
            requires_warrant=False,
            actions=frozenset({"execute_trade"}),
            governing_version=WARRANT_TEST_GOVERNING_VERSION,
        )
    )
    gov, barrier = _finance_uca_governor(tier)

    # 1. Universal ConfidenceStage catches low score (< 0.95) after approval
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match="CTRL_AGT_001"):
            await gov.revalidate_post_hitl(
                "execute_trade",
                _safe_finance_params(confidence=0.60),
                approval=granted_approval(),
            )
    mint.assert_not_called()
    assert barrier.commits == []

    # 2. TradeConfidenceTier catches post-approval drift below 0.97 regional floor
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match="TRADE_CONFIDENCE_BELOW_FLOOR"):
            await gov.revalidate_post_hitl(
                "execute_trade",
                _safe_finance_params(confidence=0.96),
                approval=granted_approval(),
            )
    mint.assert_not_called()
    assert barrier.commits == []


@pytest.mark.asyncio
async def test_post_hitl_reruns_bounding_drawdown_and_b10_contracts() -> None:
    opa = allow_opa()
    stpa = STPAValidator(rules=())
    barrier = _SpyBarrier(action="execute_trade_bounded")
    registry = BoundingContractRegistry(
        thresholds={
            "bounding": {
                "enabled_contracts": ["B1", "B2"],
                "max_single_order_usd": 100_000.0,
            },
            "drawdown": {"limit": 0.05},
        }
    )
    gov = SymbolicGovernor(
        GovernorComponents(
            opa=opa,
            core_stages=kernel_stages(opa, stpa),
            classifier=default_classifier(),
            domain_tiers=(BoundingContractTierPlugin(registry), barrier),
            posture=DeploymentPosture.TEST,
        )
    )
    params = {
        "symbol": "AAPL",
        "amount": 100.0,
        "side": "buy",
        "venue": "NYSE",
        "confidence": 0.99,
        "drawdown": 25.0,
    }
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match="BOUNDING_B2"):
            await gov.revalidate_post_hitl(
                "execute_trade_bounded", params, approval=granted_approval()
            )
    mint.assert_not_called()
    assert barrier.commits == []

    # 2. B10 closed rollback window after HITL approval also blocks execution
    closed_rollback_provider = MagicMock()
    closed_rollback_provider.verify_rollback_window.return_value = {
        "supported": False,
        "api_available": True,
        "max_window_seconds": 0,
    }
    b10_registry = BoundingContractRegistry(
        thresholds={
            "bounding": {
                "enabled_contracts": ["B1", "B10"],
                "max_single_order_usd": 100_000.0,
                "b10_min_rollback_window_seconds": 60,
            }
        },
        rollback_provider=closed_rollback_provider,
    )
    b10_barrier = _SpyBarrier(action="execute_trade_bounded")
    b10_gov = SymbolicGovernor(
        GovernorComponents(
            opa=opa,
            core_stages=kernel_stages(opa, stpa),
            classifier=default_classifier(),
            domain_tiers=(BoundingContractTierPlugin(b10_registry), b10_barrier),
            posture=DeploymentPosture.TEST,
        )
    )
    b10_params = {
        "symbol": "AAPL",
        "amount": 100.0,
        "side": "buy",
        "venue": "NYSE",
        "confidence": 0.99,
        "rollback_window_seconds": 10,
    }
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match="B10_ROLLBACK_WINDOW_CLOSED"):
            await b10_gov.revalidate_post_hitl(
                "execute_trade_bounded", b10_params, approval=granted_approval()
            )
    mint.assert_not_called()
    assert b10_barrier.commits == []


@pytest.mark.asyncio
async def test_post_hitl_reruns_causal_staleness_and_refutation() -> None:
    # 1. Stale world-model telemetry raises GovernanceInfrastructureError (no seal)
    stale_refresher = MagicMock()
    stale_refresher.telemetry_provider = None
    stale_refresher.snapshot = object()
    stale_refresher.current_verdict.return_value = (None, "telemetry expired")
    stale_gk = MagicMock()
    stale_gk._synthetic_telemetry_permitted.return_value = False

    gov_stale, barrier_stale = _finance_uca_governor(
        CausalTierPlugin(
            causal_gatekeeper=stale_gk, world_model_refresher=stale_refresher
        )
    )
    with patch(_MINT) as mint:
        with pytest.raises(
            GovernanceInfrastructureError, match="CAUSAL_TELEMETRY_UNAVAILABLE"
        ):
            await gov_stale.revalidate_post_hitl(
                "execute_trade", _safe_finance_params(), approval=granted_approval()
            )
    mint.assert_not_called()
    assert barrier_stale.commits == []

    # 2. Failed causal verdict refuses execution
    failing_gk = MagicMock()
    failing_gk.evaluate.return_value = CausalDecision(False, "refutation_failed")
    gov_fail, barrier_fail = _finance_uca_governor(
        CausalTierPlugin(causal_gatekeeper=failing_gk)
    )
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match="CAUSAL_CHECK_FAILED"):
            await gov_fail.revalidate_post_hitl(
                "execute_trade", _safe_finance_params(), approval=granted_approval()
            )
    mint.assert_not_called()
    assert barrier_fail.commits == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tier_factory", "action", "params", "expected_code"),
    [
        (
            ConsensusTierPlugin,
            "execute_trade",
            {"amount": 100.0, "confidence": 0.99},
            "CONSENSUS_REJECTED",
        ),
        (
            ClinicalConsensusTier,
            "administer_medication",
            {"dose_mg": 10.0, "confidence": 0.99},
            "CLINICAL_CONSENSUS_REJECTED",
        ),
        (
            PhysicalSafetyConsensusTier,
            "dispatch_trajectory",
            {"speed": 1.0, "confidence": 0.99},
            "CTRL_PHYS_004",
        ),
    ],
)
async def test_post_hitl_reruns_domain_consensus_tiers(
    tier_factory: type[Any],
    action: str,
    params: dict[str, Any],
    expected_code: str,
) -> None:
    opa = allow_opa()
    stpa = STPAValidator(rules=())
    barrier = _SpyBarrier(action=action)
    engine = AsyncMock()
    engine.check_consensus.return_value = {"status": "REJECT", "reason": "vetoed"}
    gov = SymbolicGovernor(
        GovernorComponents(
            opa=opa,
            core_stages=kernel_stages(opa, stpa),
            classifier=default_classifier(),
            domain_tiers=(tier_factory(engine), barrier),
            posture=DeploymentPosture.TEST,
        )
    )
    with patch(_MINT) as mint:
        with pytest.raises(GovernanceError, match=expected_code):
            await gov.revalidate_post_hitl(action, params, approval=granted_approval())
    engine.check_consensus.assert_awaited_once()
    mint.assert_not_called()
    assert barrier.commits == []
