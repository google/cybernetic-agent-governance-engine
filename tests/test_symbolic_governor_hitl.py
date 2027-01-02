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

"""
test_symbolic_governor_hitl.py — Post-HITL Revalidation Security Tests

Tests for the STERA Pipeline Security Fixes, focusing on post-HITL revalidation
paths that must fail closed when CBF or OPA refuse to commit.

C1 Fix: Post-HITL revalidation must record violations for ALL CBF refusal reasons,
not just those starting with "UNSAFE".
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.cage_finance.tiers.cbf_tier import CBFTierPlugin
from src.gateway.governance.governor.governor import GovernanceError
from src.gateway.governance.governor.sealing import SealedAction
from tests.fixtures.approval import SpendCounter, granted_approval
from tests.fixtures.governor import make_governor

# Test markers per AGENTS.md
pytestmark = [
    pytest.mark.unit,
    pytest.mark.local,
    pytest.mark.usefixtures("connected_evidence_sink"),
]


@pytest.fixture
def mock_governor(classification_engine):
    """Create a SymbolicGovernor instance with mocked dependencies."""
    with patch("src.gateway.governance.governor.governor.tracer"):
        # Create mocked dependencies
        mock_opa_client = MagicMock()
        mock_safety_filter = MagicMock()
        mock_consensus_engine = MagicMock()

        # Instantiate SymbolicGovernor with mocked dependencies
        gov = make_governor(
            domain_tiers=[CBFTierPlugin(mock_safety_filter)],
            opa=mock_opa_client,
            safety_filter=mock_safety_filter,
            consensus=mock_consensus_engine,
            classifier=classification_engine,
        )
        return gov


class TestC1PostHITLRevalidationFailClosed:
    """Test suite for C1: Post-HITL Revalidation Fail-Open Fix.

    Verifies that revalidate_post_hitl() records violations for ALL CBF
    refusal reasons, not just "UNSAFE" prefix matches.
    """

    @pytest.mark.asyncio
    async def test_revalidate_fails_on_reconciliation_unavailable(self, mock_governor):
        """C1 + FA-2: CBF RECONCILIATION_UNAVAILABLE blocks fail-closed via GovernanceInfrastructureError without burning approval."""
        from src.gateway.governance.governor.errors import (
            GovernanceInfrastructureError,
        )
        from src.gateway.governance.safety.barrier_tier import (
            BarrierCommitResult,
            BarrierFailureKind,
        )

        mock_governor.components.safety_filter.commit_barrier_checked = AsyncMock(
            return_value=BarrierCommitResult(
                committed=False,
                message="RECONCILIATION_UNAVAILABLE: Redis unavailable",
                magnitude=0.0,
                failure_kind=BarrierFailureKind.RECONCILIATION_UNAVAILABLE,
            )
        )
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )
        spend = SpendCounter()
        approval = granted_approval(counter=spend)

        with pytest.raises(GovernanceInfrastructureError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=approval,
            )

        assert "RECONCILIATION_UNAVAILABLE" in str(exc_info.value)
        assert exc_info.value.receipt is None
        assert exc_info.value.dependency == "cbf"
        assert exc_info.value.failure_code == "CBF_RECONCILIATION_UNAVAILABLE"
        assert spend.calls == 0

    @pytest.mark.asyncio
    async def test_revalidate_fails_on_fence_regression(self, mock_governor):
        """C1: Assert DENY + violation when CBF returns (False, 'Fence epoch regression')."""
        # Setup: CBF refuses with fence epoch regression (concurrent modification)
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(False, "Fence epoch regression: expected 42, got 43", 0.0)
        )
        # OPA approves
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )

        # Execute
        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

        # Assert
        assert "Fence epoch regression" in str(exc_info.value)
        assert exc_info.value.receipt is not None

    @pytest.mark.asyncio
    async def test_revalidate_fails_on_balance_unavailable(self, mock_governor):
        """C1: Assert DENY + violation when CBF returns (False, 'Ground truth balance unavailable')."""
        # Setup: CBF refuses with balance fetch failure
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(False, "Ground truth balance unavailable", 0.0)
        )
        # OPA approves
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )

        # Execute
        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

        # Assert
        assert "Ground truth balance unavailable" in str(exc_info.value)
        assert exc_info.value.receipt is not None

    @pytest.mark.asyncio
    async def test_revalidate_passes_on_cbf_commit_success(self, mock_governor):
        """C1: Assert ALLOW when CBF returns (True, 'OK') and OPA approves."""
        # Setup: CBF commits successfully
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(True, "OK", 0.0)
        )
        # OPA approves
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )

        # Mock generate_seal_with_evidence at the import location
        with patch(
            "src.gateway.governance.routing_seal.generate_seal_with_evidence"
        ) as mock_seal:
            mock_seal.return_value = "mock_seal_12345"

            # Execute: should return the sealed action (non-empty routing seal)
            governed = await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

            # Assert: Seal issued means approval
            assert isinstance(governed, SealedAction)
            assert isinstance(governed.seal, str)
            assert len(governed.seal) > 0
            assert governed.seal == "mock_seal_12345"
            # The seal commits to the evaluated params (no server input binds
            # anything for execute_trade here, so they equal the request).
            assert governed.params == {
                "symbol": "AAPL",
                "amount": 100,
                "confidence": 0.99,
            }

    @pytest.mark.asyncio
    async def test_revalidate_still_fails_on_unsafe_prefix(self, mock_governor):
        """C1: Assert existing UNSAFE behavior still works (regression check)."""
        # Setup: CBF refuses with UNSAFE prefix (original behavior)
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(False, "UNSAFE: CBF barrier violated", 0.0)
        )
        # OPA approves
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )

        # Execute
        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

        # Assert
        assert "CBF_BARRIER_VIOLATED" in str(exc_info.value)
        assert exc_info.value.receipt is not None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "params",
        [
            {"symbol": "AAPL", "amount": 100},
            {"symbol": "AAPL", "amount": 100, "confidence": None},
            {"symbol": "AAPL", "amount": 100, "confidence": True},
            {"symbol": "AAPL", "amount": 100, "confidence": float("nan")},
            {"symbol": "AAPL", "amount": 100, "confidence": 1.5},
            {"symbol": "AAPL", "amount": 100, "confidence": -0.1},
            {"symbol": "AAPL", "amount": 100, "confidence": float("inf")},
            {"symbol": "AAPL", "amount": 100, "confidence": float("-inf")},
        ],
        ids=[
            "absent",
            "none",
            "bool",
            "nan",
            "gt_one",
            "negative",
            "inf",
            "neg_inf",
        ],
    )
    async def test_revalidate_fails_closed_when_confidence_absent_or_invalid(
        self, mock_governor, params
    ):
        """ConfidenceStage must reject missing/invalid confidence under POST_HITL before CBF commit."""
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(True, "OK", 0.0)
        )
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )

        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params=params,
                approval=granted_approval(),
            )

        assert "CTRL_AGT_001" in str(exc_info.value)
        assert exc_info.value.receipt is not None
        mock_governor.components.safety_filter.atomic_verify_and_commit.assert_not_called()


class TestC2PostHITLSequentialOrdering:
    """Test suite for C2: Post-HITL Concurrent CBF/OPA Budget Leakage Fix.

    Verifies that revalidate_post_hitl() executes OPA first (read-only), then
    CBF commit only if OPA passes. This prevents budget leakage where CBF debits
    balance even when OPA subsequently denies.
    """

    @pytest.mark.asyncio
    async def test_opa_deny_prevents_cbf_commit(self, mock_governor):
        """C2: Assert CBF is never called when OPA denies (budget leakage prevented)."""
        # Setup: OPA denies
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "DENY", "reason": "Policy violation"}
        )
        # Setup: CBF mock (should never be called)
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(True, "OK", 0.0)
        )

        # Execute: revalidate_post_hitl should raise GovernanceError
        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

        # Assert: OPA violation recorded
        assert "OPA Denied Action" in str(exc_info.value)
        assert exc_info.value.receipt is not None

        # C2 Critical Assertion: CBF was NEVER called (budget leak prevented)
        mock_governor.components.safety_filter.atomic_verify_and_commit.assert_not_called()

    @pytest.mark.asyncio
    async def test_opa_governance_violation_prevents_cbf_commit(self, mock_governor):
        """C2: Assert CBF is never called when OPA returns GOVERNANCE_VIOLATION."""
        # Setup: OPA returns GOVERNANCE_VIOLATION
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={
                "allow": "GOVERNANCE_VIOLATION",
                "reason": "Regulatory breach",
            }
        )
        # Setup: CBF mock (should never be called)
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(True, "OK", 0.0)
        )

        # Execute
        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

        # Assert: OPA violation recorded
        assert "OPA Denied Action" in str(exc_info.value)

        # C2 Critical Assertion: CBF was NEVER called
        mock_governor.components.safety_filter.atomic_verify_and_commit.assert_not_called()

    @pytest.mark.asyncio
    async def test_cbf_only_called_after_opa_allows(self, mock_governor):
        """C2: Assert CBF commit happens only after OPA passes."""
        # Setup: OPA allows
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            return_value={"allow": "ALLOW"}
        )
        # Setup: CBF commits successfully
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(True, "OK", 0.0)
        )

        # Mock generate_seal_with_evidence
        with patch(
            "src.gateway.governance.routing_seal.generate_seal_with_evidence"
        ) as mock_seal:
            mock_seal.return_value = "mock_seal_c2_test"

            # Execute
            governed = await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

            # Assert: Seal issued (happy path)
            assert governed.seal == "mock_seal_c2_test"
            assert governed.params == {
                "symbol": "AAPL",
                "amount": 100,
                "confidence": 0.99,
            }

            # C2 Assertion: CBF was called exactly once (after OPA passed)
            mock_governor.components.safety_filter.atomic_verify_and_commit.assert_called_once()

    @pytest.mark.asyncio
    async def test_opa_exception_prevents_cbf_commit(self, mock_governor):
        """C2: Assert CBF is never called when OPA raises an exception."""
        # Setup: OPA raises exception (network failure, etc.)
        mock_governor.components.opa.evaluate_policy = AsyncMock(
            side_effect=RuntimeError("OPA service unavailable")
        )
        # Setup: CBF mock (should never be called)
        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            return_value=(True, "OK", 0.0)
        )

        # Execute: revalidate_post_hitl should raise GovernanceError
        with pytest.raises(GovernanceError) as exc_info:
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

        # Assert: Exception recorded as violation
        assert "OPA service unavailable" in str(exc_info.value)

        # C2 Critical Assertion: CBF was NEVER called (no budget leak on OPA failure)
        mock_governor.components.safety_filter.atomic_verify_and_commit.assert_not_called()

    @pytest.mark.asyncio
    async def test_sequential_ordering_observable_via_call_order(self, mock_governor):
        """C2: Assert OPA is called strictly before CBF (observable call order)."""
        call_order = []

        # Setup: OPA allows and records call
        async def opa_side_effect(*args, **kwargs):
            call_order.append("OPA")
            return {"allow": "ALLOW"}

        mock_governor.components.opa.evaluate_policy = AsyncMock(
            side_effect=opa_side_effect
        )

        # Setup: CBF commits and records call
        async def cbf_side_effect(*args, **kwargs):
            call_order.append("CBF")
            return (True, "OK", 100.0)

        mock_governor.components.safety_filter.atomic_verify_and_commit = AsyncMock(
            side_effect=cbf_side_effect
        )

        # Mock generate_seal_with_evidence
        with patch(
            "src.gateway.governance.routing_seal.generate_seal_with_evidence"
        ) as mock_seal:
            mock_seal.return_value = "mock_seal_order_test"

            # Execute
            await mock_governor.revalidate_post_hitl(
                action="execute_trade",
                params={"symbol": "AAPL", "amount": 100, "confidence": 0.99},
                approval=granted_approval(),
            )

            # C2 Critical Assertion: OPA called strictly before CBF
            assert call_order == ["OPA", "CBF"], (
                f"Expected OPA→CBF sequential order, got {call_order}"
            )
