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

"""Live-OPA service integration tests for ``trade_governance.rego`` (``trade.governance``).

Split out of ``tests/test_trade_governance_rego.py`` under POAM-2026-263 and
re-classified under ``@pytest.mark.service_integration`` (``POAM-2026-264``) so
standalone OPA container/server runs do not require a GKE cluster or
``cage-deployment`` ConfigMap lookup.
"""

from __future__ import annotations

import pytest

from tests.test_trade_governance_rego import _query_opa

pytestmark = [pytest.mark.service_integration]


@pytest.mark.usefixtures("require_opa_trade_policy")
class TestTradeGovernanceRego:
    """Integration tests exercising trade_governance.rego via the OPA REST API."""

    # ------------------------------------------------------------------
    # Junior trader tests
    # ------------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_junior_trade_under_5k_allowed(self):
        """Junior trade <= $5 000 (non-BTC) must be ALLOW."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "junior",
                "amount": 4999,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "ALLOW"

    @pytest.mark.asyncio
    async def test_junior_trade_exactly_5k_allowed(self):
        """Junior trade of exactly $5 000 must be ALLOW (boundary inclusive)."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "junior",
                "amount": 5000,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "ALLOW"

    @pytest.mark.asyncio
    async def test_junior_trade_5k_to_10k_manual_review(self):
        """Junior trade $5 001 - $10 000 must require MANUAL_REVIEW."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "junior",
                "amount": 7500,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "MANUAL_REVIEW"

    @pytest.mark.asyncio
    async def test_junior_trade_above_10k_denied(self):
        """Junior trade > $10 000 must be DENY — resolves the $90k conflict (R-12)."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "junior",
                "amount": 90000,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "DENY"

    # ------------------------------------------------------------------
    # Senior trader tests
    # ------------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_senior_trade_under_500k_allowed(self):
        """Senior trade <= $500 000 (non-BTC) must be ALLOW."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "senior",
                "amount": 200000,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "ALLOW"

    @pytest.mark.asyncio
    async def test_senior_trade_500k_to_1m_manual_review(self):
        """Senior trade $500 001 - $1 000 000 must require MANUAL_REVIEW."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "senior",
                "amount": 750000,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "MANUAL_REVIEW"

    @pytest.mark.asyncio
    async def test_senior_trade_above_1m_denied(self):
        """Senior trade > $1 000 000 must be DENY (default fail-closed)."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "senior",
                "amount": 1500000,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "DENY"

    @pytest.mark.asyncio
    async def test_unknown_role_denied(self):
        """Unknown trader role must be DENY regardless of amount."""
        result = await _query_opa(
            {
                "action": "execute_trade",
                "trader_role": "god_mode",
                "amount": 100,
                "currency": "USD",
            }
        )
        assert result.get("allow") == "DENY"

    @pytest.mark.asyncio
    async def test_market_analysis_action_always_allowed(self):
        """market_analysis action must be ALLOW for any role (read-only, safe)."""
        result = await _query_opa(
            {"action": "market_analysis", "trader_role": "junior"}
        )
        assert result.get("allow") == "ALLOW"

    @pytest.mark.asyncio
    async def test_default_deny_no_input(self):
        """Empty input must fail-closed to DENY."""
        result = await _query_opa({})
        assert result.get("allow") == "DENY"

    # ------------------------------------------------------------------
    # Fail-closed / missing-field tests
    # ------------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_missing_role_field_denied(self):
        """Input without trader_role must be DENY (fail-closed)."""
        result = await _query_opa(
            {"action": "execute_trade", "amount": 1000, "currency": "USD"}
        )
        assert result.get("allow") == "DENY"

    @pytest.mark.asyncio
    async def test_missing_amount_field_denied(self):
        """Input without amount must be DENY — amount comparison fails -> default deny."""
        result = await _query_opa(
            {"action": "execute_trade", "trader_role": "junior", "currency": "USD"}
        )
        # Without amount, none of the ALLOW/MANUAL_REVIEW rules fire -> DENY
        assert result.get("allow") == "DENY"
