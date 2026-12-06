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
tests/test_governance_contracts_runtime.py
==========================================
Runtime behavior supplement to tests/test_governance_contracts.py.

Gap 11: test_governance_contracts.py gives false confidence (import and
structural checks only). This file exercises ACTUAL RUNTIME BEHAVIOR by:

  - Instantiating concrete classes that implement the Protocols
  - Calling methods and asserting return types and values
  - Testing structural Protocol compatibility via duck-typing
  - Exercising the ComplianceMetrics and OscalFinding Pydantic models
  - Testing the get_control_meta() / get_sla_seconds() typed accessors
    from compliance_bridge.types

Do NOT modify tests/test_governance_contracts.py.

Marks
-----
- ``local`` : safe to run with no live services (CI default)
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

import fakeredis
import fakeredis.aioredis
import httpx
import pytest

from tests.fixtures.enforcing_bootstrap import (
    install_hermetic_enforcing_bootstrap,
    seed_signed_cash_snapshot,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


def _make_real_cbf(server: fakeredis.FakeServer | None = None):
    from src.cage_finance.invariants import CashBarrier, finance_cost_resolver
    from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction

    fake_redis = fakeredis.aioredis.FakeRedis(server=server, decode_responses=False)
    cbf = ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5),
        cost_resolver=finance_cost_resolver,
        skip_epoch_seed=True,
    )
    return cbf, fake_redis


async def _seed_cbf_redis(fake_redis: Any, cash_balance: float) -> None:
    await fake_redis.set("safety:current_cash", str(cash_balance))
    await fake_redis.set("safety:fence_epoch", "1")


class TestSafetyFilterRuntimeBehavior:
    """Runtime tests for real ControlBarrierFunction implementing SafetyFilter."""

    @pytest.mark.asyncio
    async def test_verify_action_returns_safe_within_balance(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = fakeredis.FakeServer()
        boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=server)
        await asyncio.to_thread(seed_signed_cash_snapshot, boot, cash_balance=5_000.0)
        cbf, fake_redis = _make_real_cbf(server=server)
        await _seed_cbf_redis(fake_redis, 5_000.0)
        with (
            patch("src.gateway.governance.safety.cbf_engine.redis_client", fake_redis),
            patch(
                "src.gateway.governance.safety.cbf_engine.sync_redis_client",
                boot.sync_redis,
            ),
        ):
            result = await cbf.verify_action("execute_trade", {"amount": 1_000.0})
        assert result == "SAFE"

    @pytest.mark.asyncio
    async def test_verify_action_returns_unsafe_over_balance(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = fakeredis.FakeServer()
        boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=server)
        await asyncio.to_thread(seed_signed_cash_snapshot, boot, cash_balance=100.0)
        cbf, fake_redis = _make_real_cbf(server=server)
        await _seed_cbf_redis(fake_redis, 100.0)
        with (
            patch("src.gateway.governance.safety.cbf_engine.redis_client", fake_redis),
            patch(
                "src.gateway.governance.safety.cbf_engine.sync_redis_client",
                boot.sync_redis,
            ),
        ):
            result = await cbf.verify_action("execute_trade", {"amount": 5_000.0})
        assert isinstance(result, str)
        assert result != "SAFE"
        assert "Safety Violation" in result and "h(next)=" in result

    @pytest.mark.asyncio
    async def test_atomic_verify_and_commit_updates_and_rollback_restores(
        self,
    ) -> None:
        cbf, fake_redis = _make_real_cbf()
        await _seed_cbf_redis(fake_redis, 10_000.0)
        cbf._lua_sha = await fake_redis.script_load(cbf.LUA_ATOMIC_CBF)

        with (
            patch("src.gateway.governance.safety.cbf_engine.redis_client", fake_redis),
            patch(
                "src.gateway.governance.safety.cbf_engine._get_raw_redis",
                AsyncMock(return_value=fake_redis),
            ),
            patch(
                "src.gateway.governance.reconciliation.daemon.read_verified_snapshot",
                return_value=None,
            ),
            patch("src.gateway.governance.safety.cbf_engine._WAIT_REPLICAS", 0),
            patch("src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", False),
        ):
            ok, msg, cost = await cbf.atomic_verify_and_commit(
                "execute_trade", {"amount": 1_000.0}
            )
            assert ok is True
            assert msg == "COMMITTED"
            assert cost == 1_000.0
            assert float(await fake_redis.get("safety:current_cash")) == 9_000.0

            await cbf.rollback_state(1_000.0)
            assert float(await fake_redis.get("safety:current_cash")) == 10_000.0


class TestConsensusProviderRuntimeBehavior:
    """Runtime tests for real ConsensusGate implementing ConsensusProvider."""

    @pytest.mark.asyncio
    async def test_below_threshold_skips_and_above_escalates(self) -> None:
        from src.gateway.governance.consensus.engine import ConsensusGate

        gate = ConsensusGate(threshold=10_000.0, critics_enabled=False)
        below = await gate.check_consensus(
            "execute_trade",
            context={"amount": 100.0, "symbol": "GOOG"},
            magnitude=100.0,
        )
        assert below["status"] == "SKIPPED"
        assert "reason" in below

        above = await gate.check_consensus(
            "execute_trade",
            context={"amount": 50_000.0, "symbol": "GOOG"},
            magnitude=50_000.0,
        )
        assert above["status"] == "ESCALATE"
        assert above["status"] in ("APPROVE", "REJECT", "ESCALATE", "DENY", "SKIPPED")


class TestPolicyClientRuntimeBehavior:
    """Runtime tests for real OPAClient implementing PolicyClient."""

    def test_opa_client_satisfies_protocol(self) -> None:
        from src.gateway.core.policy import OPAClient
        from src.gateway.governance.contracts import PolicyClient

        assert isinstance(OPAClient(package="test.governance"), PolicyClient)

    @pytest.mark.asyncio
    async def test_evaluate_policy_and_close_via_mock_transport(self) -> None:
        from src.gateway.core.policy import OPAClient

        for allow, expected in ((True, "ALLOW"), (False, "DENY")):
            client = OPAClient(package="test.governance")
            client._endpoint = ("http://opa.local/v1/data/test/governance", None)
            client._endpoint_error = None
            client._http_client = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda _req, a=allow: httpx.Response(
                        200, json={"result": {"allow": a}}
                    )
                )
            )
            verdict = await client.evaluate_policy(
                {"action": "execute_trade", "amount": 1000}
            )
            assert verdict == expected
            await client.close()


class TestCausalGatekeeperRuntimeBehavior:
    """Runtime tests for real CausalGatekeeper."""

    def test_causal_safety_check_fails_closed_on_invalid_treatment(self) -> None:
        from src.cage_finance.tiers.causal_tier import build_finance_causal_spec
        from src.gateway.governance.causal.gatekeeper import CausalGatekeeper

        gk = CausalGatekeeper(build_finance_causal_spec())
        assert gk.causal_safety_check({"amount": 0}) is False
        assert gk.causal_safety_check({"amount": -100}) is False
        assert gk.causal_safety_check({}) is False

    def test_evaluate_fails_closed_without_telemetry_under_enforcing_posture(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from src.cage_finance.tiers.causal_tier import build_finance_causal_spec
        from src.gateway.governance.causal.gatekeeper import CausalGatekeeper

        monkeypatch.setenv("CAGE_DEPLOYMENT_POSTURE", "production")
        gk = CausalGatekeeper(build_finance_causal_spec())
        decision = gk.evaluate({"amount": 1000.0}, current_telemetry=None)
        assert decision.safe is False


class TestFiscalGuardRuntimeBehavior:
    """Runtime tests for real FiscalLimitGuard against FakeRedis."""

    @pytest.mark.asyncio
    async def test_reserve_release_and_cap_rejection(self) -> None:
        from src.cage_finance.safety.fiscal_limit_guard import FiscalLimitGuard

        fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=False)
        fg = FiscalLimitGuard(redis_client=fake_redis, daily_cap_usd=100_000.0)

        tok1 = await fg.reserve("agent-a", 10_000.0)
        assert tok1.rejected is False

        tok2 = await fg.reserve("agent-b", 200_000.0)
        assert tok2.rejected is True

        new_total = await fg.release(tok1)
        assert isinstance(new_total, float)
        assert new_total == 0.0


# ---------------------------------------------------------------------------
# Tests: ComplianceMetrics and OscalFinding Pydantic models
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestComplianceMetricsModel:
    """Runtime tests for the ComplianceMetrics Pydantic model."""

    def test_compliance_metrics_instantiation(self) -> None:
        """ComplianceMetrics must instantiate with valid fields."""
        from src.compliance_bridge.types import ComplianceMetrics

        now = "2026-01-15T08:00:00+00:00"
        m = ComplianceMetrics(
            control_id="A.5.2",
            safety_rate=0.95,
            total_traces=100,
            blocked_traces=5,
            passed_traces=95,
            window_hours=24.0,
            last_event_utc=now,
            evidence_age_seconds=120.0,
            startup_grace_active=False,
            startup_grace_remaining_hours=0.0,
        )
        assert m.control_id == "A.5.2"
        assert m.safety_rate == 0.95
        assert m.total_traces == 100
        assert m.passed_traces == 95
        assert m.blocked_traces == 5

    def test_compliance_metrics_safety_rate_none_allowed(self) -> None:
        """ComplianceMetrics must accept safety_rate=None (M-10 requirement)."""
        from src.compliance_bridge.types import ComplianceMetrics

        m = ComplianceMetrics(
            control_id="SC-4",
            safety_rate=None,
            total_traces=0,
            blocked_traces=0,
            passed_traces=0,
            window_hours=24.0,
            last_event_utc="2026-01-01T00:00:00+00:00",
            evidence_age_seconds=0.0,
            startup_grace_active=True,
            startup_grace_remaining_hours=5.5,
        )
        assert m.safety_rate is None, "safety_rate=None must be accepted"

    def test_compliance_metrics_model_copy_updates_field(self) -> None:
        """model_copy(update=...) must return an updated ComplianceMetrics."""
        from src.compliance_bridge.types import ComplianceMetrics

        m = ComplianceMetrics(
            control_id="A.8.4",
            safety_rate=0.8,
            total_traces=10,
            blocked_traces=2,
            passed_traces=8,
            window_hours=24.0,
            last_event_utc="2026-01-01T00:00:00+00:00",
            evidence_age_seconds=30.0,
            startup_grace_active=False,
            startup_grace_remaining_hours=0.0,
        )
        updated = m.model_copy(update={"evidence_age_seconds": 999.0})
        assert updated.evidence_age_seconds == 999.0, (
            "model_copy must update evidence_age_seconds"
        )
        assert updated.control_id == "A.8.4", "Other fields must be preserved"

    def test_compliance_metrics_safety_rate_bounds(self) -> None:
        """ComplianceMetrics must reject safety_rate outside [0.0, 1.0]."""
        from pydantic import ValidationError

        from src.compliance_bridge.types import ComplianceMetrics

        with pytest.raises(ValidationError):
            ComplianceMetrics(
                control_id="A.5.2",
                safety_rate=1.5,  # invalid: > 1.0
                total_traces=10,
                blocked_traces=0,
                passed_traces=10,
                window_hours=24.0,
                last_event_utc="2026-01-01T00:00:00+00:00",
                evidence_age_seconds=0.0,
                startup_grace_active=False,
                startup_grace_remaining_hours=0.0,
            )


@pytest.mark.local
class TestOscalFindingModel:
    """Runtime tests for the OscalFinding Pydantic model."""

    def test_oscal_finding_instantiation(self) -> None:
        """OscalFinding must instantiate with valid fields."""
        from src.compliance_bridge.types import OscalFinding

        f = OscalFinding(
            control_id="A.5.2",
            result="PASS",
            safety_rate=0.95,
            evidence_age_s=120.0,
            finding_id="finding-001",
            remarks="All traces passed ISO 42001 A.5.2",
        )
        assert f.control_id == "A.5.2"
        assert f.result == "PASS"
        assert f.finding_id == "finding-001"
        assert f.remarks is not None

    def test_oscal_finding_is_frozen(self) -> None:
        """OscalFinding must be frozen (immutable) after construction."""
        from pydantic import ValidationError

        from src.compliance_bridge.types import OscalFinding

        f = OscalFinding(
            control_id="A.9.2",
            result="FAIL",
            finding_id="finding-002",
        )
        with pytest.raises((ValidationError, TypeError)):
            # Frozen models must reject in-place mutation
            f.result = "PASS"  # type: ignore[misc]

    def test_oscal_finding_model_copy_creates_new_instance(self) -> None:
        """model_copy must create a new OscalFinding with updated fields."""
        from src.compliance_bridge.types import OscalFinding

        f = OscalFinding(
            control_id="SC-4",
            result="PASS",
            finding_id="finding-003",
        )
        f2 = f.model_copy(update={"finding_id": "finding-003-copy", "result": "FAIL"})
        assert f2.finding_id == "finding-003-copy", "Copy must have updated finding_id"
        assert f2.result == "FAIL", "Copy must have updated result"
        assert f.result == "PASS", "Original must be unchanged"

    def test_oscal_finding_valid_results(self) -> None:
        """OscalFinding must accept all valid OscalResult literals."""
        from src.compliance_bridge.types import OscalFinding

        valid_results = (
            "PASS",
            "FAIL",
            "INSUFFICIENT_EVIDENCE",
            "NOT_APPLICABLE",
            "ERROR",
        )
        for result in valid_results:
            f = OscalFinding(
                control_id="A.5.3",
                result=result,  # type: ignore[arg-type]
                finding_id=f"finding-{result}",
            )
            assert f.result == result, f"OscalFinding must accept result={result!r}"


# ---------------------------------------------------------------------------
# Tests: get_control_meta() and get_sla_seconds() typed accessors
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestControlMetaAccessors:
    """Runtime tests for get_control_meta() and get_sla_seconds() accessors."""

    def test_get_control_meta_us_fed_includes_universal(self) -> None:
        """get_control_meta('US_FED') must include universal ISO 42001 controls."""
        from src.compliance_bridge.types import get_control_meta

        meta = get_control_meta("US_FED")
        assert "A.5.2" in meta, "US_FED meta must include universal control A.5.2"
        assert "A.8.4" in meta, "US_FED meta must include universal control A.8.4"

    def test_get_control_meta_us_fed_includes_nist_controls(self) -> None:
        """get_control_meta('US_FED') must include US_FED-specific NIST controls."""
        from src.compliance_bridge.types import get_control_meta

        meta = get_control_meta("US_FED")
        assert "SA-11" in meta, "US_FED meta must include NIST SA-11"
        assert "SC-7" in meta, "US_FED meta must include NIST SC-7"
        assert "SC-8" in meta, "US_FED meta must include NIST SC-8"

    def test_get_control_meta_eu_ecb_excludes_nist_controls(self) -> None:
        """get_control_meta('EU_ECB') must NOT include US_FED-only NIST controls."""
        from src.compliance_bridge.types import get_control_meta

        meta = get_control_meta("EU_ECB")
        assert "SA-11" not in meta, "EU_ECB meta must NOT include US_FED-only SA-11"
        assert "SC-7" not in meta, "EU_ECB meta must NOT include US_FED-only SC-7"

    def test_get_control_meta_eu_ecb_includes_eu_ai_act(self) -> None:
        """get_control_meta('EU_ECB') must include EU AI Act controls."""
        from src.compliance_bridge.types import get_control_meta

        meta = get_control_meta("EU_ECB")
        assert "Article 12" in meta, "EU_ECB meta must include EU AI Act Article 12"
        assert "Article 13" in meta, "EU_ECB meta must include EU AI Act Article 13"

    def test_get_control_meta_apac_mas_includes_mas_feat(self) -> None:
        """get_control_meta('APAC_MAS') must include MAS FEAT controls."""
        from src.compliance_bridge.types import get_control_meta

        meta = get_control_meta("APAC_MAS")
        assert "MAS-FEAT-1" in meta, "APAC_MAS meta must include MAS-FEAT-1"

    def test_get_control_meta_returns_dict_of_dicts(self) -> None:
        """get_control_meta() must return a dict where all values are dicts."""
        from src.compliance_bridge.types import get_control_meta

        for region in ("US_FED", "EU_ECB", "APAC_MAS"):
            meta = get_control_meta(region)
            assert isinstance(meta, dict), (
                f"get_control_meta({region!r}) must return dict"
            )
            for ctrl_id, ctrl_meta in meta.items():
                assert isinstance(ctrl_meta, dict), (
                    f"Control {ctrl_id!r} in region {region!r} must have dict metadata"
                )

    def test_get_sla_seconds_us_fed_includes_nist_slas(self) -> None:
        """get_sla_seconds('US_FED') must include NIST SC-8 and SC-7 SLA targets."""
        from src.compliance_bridge.types import get_sla_seconds

        sla = get_sla_seconds("US_FED")
        assert "SC-8" in sla, "US_FED SLA must include SC-8"
        assert "SC-7" in sla, "US_FED SLA must include SC-7"
        # These are daily infrastructure checks — 86400s
        assert sla["SC-8"] == 86_400, f"Expected SC-8 SLA=86400s, got {sla['SC-8']}"

    def test_get_sla_seconds_eu_ecb_excludes_nist_slas(self) -> None:
        """get_sla_seconds('EU_ECB') must NOT include US_FED-only NIST SLAs."""
        from src.compliance_bridge.types import get_sla_seconds

        sla = get_sla_seconds("EU_ECB")
        assert "SC-8" not in sla, "EU_ECB SLA must NOT include US_FED-only SC-8"

    def test_get_sla_seconds_universal_controls_present_in_all_regions(self) -> None:
        """Universal SLA targets must be present in every region."""
        from src.compliance_bridge.types import get_sla_seconds

        universal_controls = ("A.9.2", "SC-4", "A.8.4", "A.5.3")
        for region in ("US_FED", "EU_ECB", "APAC_MAS"):
            sla = get_sla_seconds(region)
            for ctrl in universal_controls:
                assert ctrl in sla, (
                    f"Universal control {ctrl!r} must have SLA in region {region!r}"
                )
                assert isinstance(sla[ctrl], int) and sla[ctrl] > 0, (
                    f"SLA for {ctrl!r} in {region!r} must be a positive int"
                )
