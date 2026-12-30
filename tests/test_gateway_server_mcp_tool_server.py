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
Unit tests for src.cage_finance.tools.tool_provider.py.

Tests the rate-limiting logic (_check_rate_limit) and module-level constants
without spinning up FastAPI, MCP, NeMo, OPA, or Redis.

Heavy dependencies (FastMCP, NeMo, tracing, etc.) are bypassed by patching at
the sys.modules level before import. The governor is read from
``app.state.governor``, so tests install a mock governor there.
"""

from __future__ import annotations

import asyncio
import collections
import sys
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

_MISSING = object()


@pytest.fixture(autouse=True)
def _restore_mcp_tool_server_parent_attr():
    """Undo parent-package attribute binding left by patch.dict(sys.modules) imports."""
    parent = sys.modules.get("src.gateway.server")
    prev_attr = (
        getattr(parent, "mcp_tool_server", _MISSING) if parent is not None else _MISSING
    )
    yield
    live_parent = sys.modules.get("src.gateway.server")
    if live_parent is None:
        return
    if prev_attr is _MISSING:
        if hasattr(live_parent, "mcp_tool_server"):
            delattr(live_parent, "mcp_tool_server")
    else:
        live_parent.mcp_tool_server = prev_attr


# ---------------------------------------------------------------------------
# Stub patches — minimum surface to allow import
# ---------------------------------------------------------------------------


def _mcp_import_stubs():
    """Return sys.modules patches that make the mcp_tool_server importable."""
    mock_fastmcp = MagicMock()
    mock_fastmcp.FastMCP.return_value = MagicMock(
        _tool_manager=MagicMock(
            call_tool=AsyncMock(),
            list_tools=MagicMock(return_value=[]),
        ),
        tool=MagicMock(return_value=lambda f: f),
        sse_app=MagicMock(return_value=MagicMock()),
        streamable_http_app=MagicMock(return_value=MagicMock()),
    )

    return {
        "mcp.server.fastmcp": mock_fastmcp,
        "mcp.server.transport_security": MagicMock(),
        "src.gateway.core.tools": MagicMock(),
        "src.integrations.nemo.manager": MagicMock(
            initialize_rails=MagicMock(return_value=MagicMock()),
            validate_with_nemo=AsyncMock(return_value=(True, "SAFE", True)),
        ),
        "src.gateway.governance.schemas.thresholds": MagicMock(
            load_and_validate_thresholds=MagicMock()
        ),
        "src.gateway.observability.mcp_tracing": MagicMock(patch_mcp_tools=MagicMock()),
        "src.gateway.server.governance_middleware": MagicMock(
            enforce_governance=AsyncMock(return_value=MagicMock()),
        ),
        "src.gateway.tracing_setup": MagicMock(setup_tracing=MagicMock()),
        "src.governed_financial_advisor.infrastructure.config_manager": MagicMock(
            config_manager=MagicMock(get=MagicMock(return_value="http://vllm:8000/v1"))
        ),
        "src.governed_financial_advisor.tools.market_data_tool": MagicMock(
            get_market_data=MagicMock(return_value="OPEN: AAPL at $150")
        ),
        "opentelemetry.instrumentation.fastapi": MagicMock(),
        "src.gateway.governance.routing_seal": MagicMock(
            verify_seal=MagicMock(),
            SymbolicGovernorViolation=Exception,
        ),
        "src.gateway.infrastructure.redis_client": MagicMock(
            redis_client=MagicMock(set=AsyncMock(), setex=AsyncMock())
        ),
        "src.cage_finance.consensus.consensus": MagicMock(
            _background_audit_worker=AsyncMock()
        ),
        "src.governed_financial_advisor.utils.telemetry": MagicMock(
            configure_telemetry=MagicMock()
        ),
    }


def _mock_governor(
    *, verify_result: dict | None = None, opa_decision: str = "ALLOW"
) -> MagicMock:
    """A ``SymbolicGovernor``-shaped mock for ``app.state.governor``."""
    from src.gateway.governance.governor.governor import SymbolicGovernor

    governor = MagicMock(spec=SymbolicGovernor)
    governor.verify = AsyncMock(return_value=verify_result or {"violations": []})
    governor.components = MagicMock()
    governor.components.opa.evaluate_policy = AsyncMock(return_value=opa_decision)
    governor.components.opa.verify_authz_immutable = AsyncMock()
    return governor


# ---------------------------------------------------------------------------
# Tests: _check_rate_limit (pure async logic — no app server required)
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestCheckRateLimit:
    """Tests for the sliding-window rate limiter."""

    @pytest.mark.asyncio
    async def test_first_call_always_allowed(self):
        """First call from a new IP address is always allowed."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod._rate_limit_buckets = {}

            result = await mod._check_rate_limit("192.168.1.1")

        assert result is True

    @pytest.mark.asyncio
    async def test_calls_within_limit_are_allowed(self):
        """Calls within the configured window+max are all allowed."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod._rate_limit_buckets = {}
            # Set low limit for test
            original_max = mod._RATE_LIMIT_MAX_CALLS
            mod._RATE_LIMIT_MAX_CALLS = 5

            results = []
            for _ in range(5):
                r = await mod._check_rate_limit("10.0.0.1")
                results.append(r)

            mod._RATE_LIMIT_MAX_CALLS = original_max

        assert all(results), f"Expected all True, got: {results}"

    @pytest.mark.asyncio
    async def test_call_exceeding_limit_is_rejected(self):
        """The (max+1)-th call within the window is rejected."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod._rate_limit_buckets = {}
            original_max = mod._RATE_LIMIT_MAX_CALLS
            mod._RATE_LIMIT_MAX_CALLS = 3

            for _ in range(3):
                await mod._check_rate_limit("10.0.0.2")

            over_limit = await mod._check_rate_limit("10.0.0.2")
            mod._RATE_LIMIT_MAX_CALLS = original_max

        assert over_limit is False

    @pytest.mark.asyncio
    async def test_different_ips_are_isolated(self):
        """Rate limit buckets are per-IP — different clients don't share quotas."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod._rate_limit_buckets = {}
            original_max = mod._RATE_LIMIT_MAX_CALLS
            mod._RATE_LIMIT_MAX_CALLS = 1

            r1 = await mod._check_rate_limit("1.1.1.1")  # first for this IP → allowed
            r2 = await mod._check_rate_limit(
                "2.2.2.2"
            )  # first for different IP → allowed
            r3 = await mod._check_rate_limit("1.1.1.1")  # second for 1.1.1.1 → rejected

            mod._RATE_LIMIT_MAX_CALLS = original_max

        assert r1 is True
        assert r2 is True
        assert r3 is False

    @pytest.mark.asyncio
    async def test_expired_timestamps_evicted(self):
        """Past GCRA theoretical arrival times (TATs) in the past allow new requests."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod._rate_limit_buckets.clear()
            original_max = mod._RATE_LIMIT_MAX_CALLS
            original_window = mod._RATE_LIMIT_WINDOW_SECONDS

            mod._RATE_LIMIT_MAX_CALLS = 1
            mod._RATE_LIMIT_WINDOW_SECONDS = 1

            ip = "3.3.3.3"
            # Plant an expired TAT (10s in the past in ms)
            old_tat_ms = (time.monotonic() - 10.0) * 1000.0
            mod._rate_limit_buckets[f"rl:tools-execute:p:{ip}"] = old_tat_ms

            result = await mod._check_rate_limit(ip)

            mod._RATE_LIMIT_MAX_CALLS = original_max
            mod._RATE_LIMIT_WINDOW_SECONDS = original_window
            mod._rate_limit_buckets.clear()

        assert result is True  # expired TAT allows next cell


# ---------------------------------------------------------------------------
# Tests: module-level constants
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestModuleConstants:
    """Tests that rate-limit env-var overrides are respected."""

    def test_default_rate_limit_max_calls(self):
        """Default MCP_RATE_LIMIT_MAX_CALLS is 60."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            # Test the default (no env override)
            assert mod._RATE_LIMIT_MAX_CALLS == 60

    def test_env_override_rate_limit_max_calls(self):
        """MCP_RATE_LIMIT_MAX_CALLS env var overrides the default."""
        import os
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            with patch.dict(os.environ, {"MCP_RATE_LIMIT_MAX_CALLS": "120"}):
                sys.modules.pop("src.gateway.server.mcp_tool_server", None)
                import src.gateway.server.mcp_tool_server as mod

                assert mod._RATE_LIMIT_MAX_CALLS == 120

    def test_default_rate_limit_window(self):
        """Default MCP_RATE_LIMIT_WINDOW_SECONDS is 60."""
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            assert mod._RATE_LIMIT_WINDOW_SECONDS == 60


@pytest.mark.local
class TestMCPToolServerFunctions:
    """Tests for MCP tools defined in mcp_tool_server.py."""

    @pytest.mark.asyncio
    async def test_simulate_governance_check(self):
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.governor = _mock_governor()
            res = await mod.simulate_governance_check("buy", {"amount": 100})
            assert res["verdict"] == "ALLOW"
            assert "status" not in res
            assert res["message"] == "No violations detected."

    @pytest.mark.asyncio
    async def test_simulate_governance_check_reports_rejection(self):
        """verify() returns Violation objects; the tool must serialize, not crash."""
        import json
        import sys

        from src.gateway.governance.contracts import Violation, ViolationKind

        stubs = _mcp_import_stubs()
        refusal = Violation(
            tier="cbf",
            code="CBF_BARRIER_VIOLATED",
            message="UNSAFE: bankruptcy",
            kind=ViolationKind.HARD,
        )
        with patch.dict("sys.modules", stubs):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.governor = _mock_governor(
                verify_result={"violations": [refusal]}
            )

            res = await mod.simulate_governance_check("execute_trade", {"amount": 100})
            # verify() reported no classified decision: fail closed to DENY.
            assert res["verdict"] == "DENY"
            assert res["message"] == "[CBF_BARRIER_VIOLATED] UNSAFE: bankruptcy"
            assert res["violations"][0]["kind"] == "hard"
            json.dumps(res)  # MCP responses must be JSON-serializable

    @pytest.mark.asyncio
    async def test_simulate_governance_check_reports_classified_verdict(self):
        """With violations, the verdict is verify()'s classified decision."""
        import sys

        from src.gateway.governance.contracts import Violation, ViolationKind

        hitl = Violation(
            tier="opa",
            code="OPA_MANUAL_REVIEW",
            message="needs review",
            kind=ViolationKind.HITL,
        )
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.governor = _mock_governor(
                verify_result={"violations": [hitl], "decision": "REQUIRE_APPROVAL"}
            )
            res = await mod.simulate_governance_check("execute_trade", {"amount": 100})
            assert res["verdict"] == "REQUIRE_APPROVAL"

    @pytest.mark.asyncio
    async def test_evaluate_policy_internal_allow(self):
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.governor = _mock_governor(opa_decision="ALLOW")

            res = await mod._evaluate_policy_internal("execute_trade", 500)
            assert "APPROVED" in res

    @pytest.mark.asyncio
    async def test_evaluate_policy_internal_manual_review(self):
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.governor = _mock_governor(opa_decision="MANUAL_REVIEW")

            res = await mod._evaluate_policy_internal("execute_trade", 500)
            assert "MANUAL_REVIEW" in res

    @pytest.mark.asyncio
    async def test_evaluate_policy_internal_denied(self):
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.governor = _mock_governor(opa_decision="DENY")

            res = await mod._evaluate_policy_internal("execute_trade", 500)
            assert "DENIED" in res

    @pytest.mark.asyncio
    async def test_trigger_safety_intervention(self):
        import sys

        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            res = await mod.trigger_safety_intervention("Test intervention")
            assert "INTERVENTION_ACK" in res

    @pytest.mark.asyncio
    async def test_trigger_safety_intervention_fails_closed_without_redis(self):
        import sys

        stubs = _mcp_import_stubs()
        stubs["src.gateway.infrastructure.redis_client"] = MagicMock(redis_client=None)
        with patch.dict("sys.modules", stubs):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            with pytest.raises(RuntimeError, match="FAIL-CLOSED"):
                await mod.trigger_safety_intervention("Emergency stop")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_reason", ["", "   ", "\t\n"])
    async def test_trigger_safety_intervention_rejects_blank_reason(
        self, bad_reason: str
    ) -> None:
        """Blank/whitespace reasons fail closed before touching Redis (GHSA-4632-wrcr-rfcr)."""
        import sys

        redis_stub = MagicMock(set=AsyncMock(), setex=AsyncMock())
        stubs = _mcp_import_stubs()
        stubs["src.gateway.infrastructure.redis_client"] = MagicMock(
            redis_client=redis_stub
        )
        with patch.dict("sys.modules", stubs):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            with pytest.raises(ValueError, match="must be non-empty"):
                await mod.trigger_safety_intervention(bad_reason)
        redis_stub.set.assert_not_awaited()
        redis_stub.setex.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_trigger_safety_intervention_preserves_active_lock_and_stores_json(
        self,
    ) -> None:
        """SET NX EX writes structured JSON and never overwrites an active lock."""
        import json
        import sys

        import fakeredis.aioredis

        fake = fakeredis.aioredis.FakeRedis(decode_responses=True)
        stubs = _mcp_import_stubs()
        stubs["src.gateway.infrastructure.redis_client"] = MagicMock(redis_client=fake)
        with patch.dict("sys.modules", stubs):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            res1 = await mod.trigger_safety_intervention("Original incident")
            assert "INTERVENTION_ACK" in res1
            raw1 = await fake.get("safety_violation")
            data1 = json.loads(raw1)
            assert data1["reason"] == "Original incident"
            assert data1.get("caller")
            assert data1.get("triggered_at")
            ttl = await fake.ttl("safety_violation")
            assert ttl > 0

            # Repeat call must not overwrite existing active lock payload.
            res2 = await mod.trigger_safety_intervention("Attempted overwrite")
            assert "INTERVENTION_ACK" in res2
            assert await fake.get("safety_violation") == raw1
            assert json.loads(await fake.get("safety_violation"))["reason"] == (
                "Original incident"
            )
        await fake.aclose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("stored_value", ["", b""])
    async def test_check_safety_interrupt_fails_closed_on_empty_lock(
        self, stored_value: str | bytes
    ) -> None:
        """Pre-existing empty safety_violation keys still interrupt execution."""
        from src.cage_finance.tools import trade_executor as te

        with patch.object(te, "_redis_get", new=AsyncMock(return_value=stored_value)):
            with pytest.raises(
                te.PreWireRejectionError, match="SAFETY_INTERRUPT|empty"
            ):
                await te._check_safety_interrupt()

    @pytest.mark.asyncio
    async def test_check_market_status(self):
        # check_market_status was moved to cage_finance plugin as a tool registration;
        # this local test validates get_market_data() formatting without live HTTP.
        import src.governed_financial_advisor.tools.market_data_tool as md_mod

        class _FakeTable:
            def to_markdown(self) -> str:
                return "| Close | Volume |\n| 185.5 | 1000 |"

        class _FakeIloc:
            def __getitem__(self, idx: int) -> dict[str, float]:
                assert idx == -1
                return {"Close": 185.5}

        class _FakeHist:
            empty = False
            iloc = _FakeIloc()

            def __getitem__(self, cols: list[str]) -> _FakeTable:
                assert cols == ["Close", "Volume"]
                return _FakeTable()

        fake_stock = MagicMock()
        fake_stock.history.return_value = _FakeHist()
        fake_stock.news = [
            {
                "content": {
                    "title": "AAPL Earnings Beat",
                    "provider": {"displayName": "MarketWire"},
                    "clickThroughUrl": {"url": "https://example.invalid/aapl"},
                }
            }
        ]

        with patch.object(md_mod.yf, "Ticker", return_value=fake_stock) as mock_ticker:
            res = md_mod.get_market_data("AAPL")

        mock_ticker.assert_called_once_with("AAPL")
        assert "# Market Data Report for AAPL" in res
        assert "185.50" in res
        assert "AAPL Earnings Beat" in res

    @pytest.mark.asyncio
    async def test_verify_content_safety(self, monkeypatch):
        import sys

        # The rails-on path: CAGE_NEMO_ENABLED off returns RAILS_DISABLED
        # (tests/test_nemo_flag_binding.py).
        monkeypatch.setenv("CAGE_NEMO_ENABLED", "true")
        monkeypatch.delenv("CAGE_INFERENCE_BACKEND", raising=False)
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            mod.app.state.nemo_rails = MagicMock()
            res = await mod.verify_content_safety("Hello safe world")
            assert res == "SAFE"


# ---------------------------------------------------------------------------
# Tests: _activate_domain — OPA package/rule handshake (fail-closed)
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestActivateDomainOpaHandshake:
    """Startup refuses to install a domain whose OPA policy is not loaded."""

    def _run(self, verify):
        """Run _activate_domain; return (governor, tool_provider, app, result-or-exception)."""
        import sys

        from src.gateway.governance.contracts import DomainConfig, PluginContribution

        config = DomainConfig(
            ftra_registry_path=MagicMock(),
            opa_package="trade.governance",
            opa_required_rules=("allow",),
        )
        tool_provider = MagicMock()
        governor = _mock_governor()
        governor.components.opa.verify_domain_policy = verify
        governor.components.contributions = (
            PluginContribution(domain="finance", tool_provider=tool_provider),
        )
        governor.registered_tier_names = MagicMock(return_value=["finance"])
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            with (
                patch(
                    "src.gateway.governance.governor.bootstrap.bootstrap_governor",
                    return_value=governor,
                ),
                patch(
                    "src.gateway.governance.plugin_loader.active_domain_config",
                    return_value=config,
                ),
            ):
                try:
                    outcome = asyncio.run(mod._activate_domain())
                except Exception as exc:  # noqa: BLE001 — returned for assertion
                    outcome = exc
            return governor, tool_provider, mod, outcome

    def test_opa_mismatch_aborts_startup_before_install(self):
        from src.gateway.core.policy import OPAPolicyMismatchError

        verify = AsyncMock(
            side_effect=OPAPolicyMismatchError("OPA has no module declaring package")
        )
        _governor, tool_provider, mod, outcome = self._run(verify)
        assert isinstance(outcome, OPAPolicyMismatchError)
        tool_provider.register_tools.assert_not_called()
        assert getattr(mod.app.state, "governor", None) is None

    def test_authz_immutability_failure_aborts_startup_before_install(self):
        # Fail verify_authz_immutable (planted permissive OPA PUT=200)
        import sys

        from src.gateway.core.policy import OPAPolicyMismatchError
        from src.gateway.governance.contracts import DomainConfig, PluginContribution

        config = DomainConfig(
            ftra_registry_path=MagicMock(),
            opa_package="trade.governance",
            opa_required_rules=("allow",),
        )
        tp2 = MagicMock()
        gov2 = _mock_governor()
        gov2.components.opa.verify_domain_policy = AsyncMock()
        gov2.components.opa.verify_authz_immutable = AsyncMock(
            side_effect=OPAPolicyMismatchError(
                "OPA failed to refuse policy write (PUT /v1/policies returned HTTP 200)"
            )
        )
        gov2.components.contributions = (
            PluginContribution(domain="finance", tool_provider=tp2),
        )
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod2

            with (
                patch(
                    "src.gateway.governance.governor.bootstrap.bootstrap_governor",
                    return_value=gov2,
                ),
                patch(
                    "src.gateway.governance.plugin_loader.active_domain_config",
                    return_value=config,
                ),
            ):
                with pytest.raises(OPAPolicyMismatchError, match="HTTP 200"):
                    asyncio.run(mod2._activate_domain())
            tp2.register_tools.assert_not_called()
            assert getattr(mod2.app.state, "governor", None) is None

    def test_verified_domain_is_installed_with_declared_package(self):
        verify = AsyncMock(return_value=None)
        governor, tool_provider, mod, outcome = self._run(verify)
        verify.assert_awaited_once_with("trade.governance", ("allow",))
        tool_provider.register_tools.assert_called_once_with(mod.mcp, governor)
        assert outcome is governor
        assert mod.app.state.governor is governor


@pytest.mark.local
class TestExecuteToolEndpointWorkloadIdentity:
    """GHSA-4x3x-w2m3-8mfh: /tools/execute must enforce Linkerd workload identity even on standalone mcp_tool_server.app."""

    @pytest.mark.asyncio
    async def test_execute_tool_rejects_missing_workload_identity(self, monkeypatch):
        import sys

        from fastapi import HTTPException

        monkeypatch.setenv(
            "CAGE_TRUSTED_CLIENT_IDENTITIES",
            "governed-financial-advisor.governance-stack.serviceaccount.identity.linkerd.cluster.local",
        )
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import src.gateway.server.mcp_tool_server as mod

            req = MagicMock()
            req.scope = {"headers": []}
            req.client = MagicMock(host="127.0.0.1")
            body = mod.ToolExecutionRequest(
                tool_name="trigger_safety_intervention",
                params={"reason": "spoofed_lock"},
            )
            with pytest.raises(HTTPException) as exc_info:
                await mod.execute_tool_endpoint(body, req)
            assert exc_info.value.status_code == 403

    @pytest.mark.asyncio
    async def test_execute_tool_accepts_trusted_workload_identity(self, monkeypatch):
        import sys

        trusted_id = "governed-financial-advisor.governance-stack.serviceaccount.identity.linkerd.cluster.local"
        monkeypatch.setenv("CAGE_TRUSTED_CLIENT_IDENTITIES", trusted_id)
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import fakeredis.aioredis

            import src.gateway.server.mcp_tool_server as mod
            from tests.fixtures.enforcing_bootstrap import (
                install_hermetic_enforcing_bootstrap,
            )

            install_hermetic_enforcing_bootstrap(monkeypatch)
            fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
            mod.app.state.redis = fake_redis
            monkeypatch.setattr(
                "src.gateway.governance.quarantine_actuator._default_quarantine_redis",
                fake_redis,
            )
            mod._rate_limit_buckets = {}
            req = MagicMock()
            req.scope = {
                "headers": [(b"l5d-client-id", trusted_id.encode("latin-1"))],
                "client": ("10.112.0.43", 50000),  # through the pod's Linkerd proxy
                "server": ("10.112.0.43", 8080),
            }
            req.client = MagicMock(host="127.0.0.1")
            body = mod.ToolExecutionRequest(
                tool_name="trigger_safety_intervention",
                params={"reason": "verified_lock"},
            )
            res = await mod.execute_tool_endpoint(body, req)
            assert res["status"] == "SUCCESS"
            assert "INTERVENTION_ACK" in res["output"]

    @pytest.mark.covers(
        "src.gateway.server.mcp_tool_server:execute_tool_endpoint#except EvidenceChainUnavailableError as exc:",
    )
    @pytest.mark.asyncio
    async def test_execute_tool_maps_evidence_chain_unavailable_to_503(
        self, monkeypatch
    ):
        import json
        import sys

        from src.gateway.governance.evidence.stream import (
            EvidenceChainUnavailableError,
        )

        trusted_id = "governed-financial-advisor.governance-stack.serviceaccount.identity.linkerd.cluster.local"
        monkeypatch.setenv("CAGE_TRUSTED_CLIENT_IDENTITIES", trusted_id)
        with patch.dict("sys.modules", _mcp_import_stubs()):
            sys.modules.pop("src.gateway.server.mcp_tool_server", None)
            import fakeredis.aioredis

            import src.gateway.server.mcp_tool_server as mod
            from tests.fixtures.enforcing_bootstrap import (
                install_hermetic_enforcing_bootstrap,
            )

            install_hermetic_enforcing_bootstrap(monkeypatch)
            fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
            mod.app.state.redis = fake_redis
            monkeypatch.setattr(
                "src.gateway.governance.quarantine_actuator._default_quarantine_redis",
                fake_redis,
            )
            mod._rate_limit_buckets = {}
            gov = _mock_governor()
            gov.verify = AsyncMock(
                side_effect=EvidenceChainUnavailableError("Redis stream down")
            )
            mod.app.state.governor = gov

            req = MagicMock()
            req.scope = {
                "headers": [(b"l5d-client-id", trusted_id.encode("latin-1"))],
                "client": ("10.112.0.43", 50000),
                "server": ("10.112.0.43", 8080),
            }
            req.client = MagicMock(host="127.0.0.1")
            body = mod.ToolExecutionRequest(
                tool_name="simulate_governance_check",
                params={"target_tool": "execute_trade", "target_params": {}},
            )
            res = await mod.execute_tool_endpoint(body, req)
            assert res.status_code == 503
            payload = json.loads(bytes(res.body))
            assert payload["status"] == "ERROR"
            assert payload["error"] == "evidence_chain_unavailable"
            assert (
                "EvidenceChainUnavailableError: Redis stream down" in payload["detail"]
            )


class TestStandaloneMcpLifespanBackgroundTasks:
    """POAM-2026-232: standalone mcp_tool_server lifespan runs plugin background tasks."""

    @pytest.mark.asyncio
    async def test_lifespan_starts_and_cancels_plugin_tasks_without_double_audit(
        self, monkeypatch
    ):
        from src.gateway.governance.background_tasks import (
            _STARTUP_TASKS,
            register_background_task,
        )

        saved_tasks = list(_STARTUP_TASKS)
        _STARTUP_TASKS.clear()
        audit_starts = 0
        reconciler_starts = 0
        cancelled_events: list[str] = []

        async def plugin_audit_worker() -> None:
            nonlocal audit_starts
            audit_starts += 1
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled_events.append("audit")
                raise

        async def plugin_reconciler() -> None:
            nonlocal reconciler_starts
            reconciler_starts += 1
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled_events.append("reconciler")
                raise

        async def fake_activate_domain():
            register_background_task("consensus_audit_worker", plugin_audit_worker)
            register_background_task("unknown_actuation_reconciler", plugin_reconciler)
            gov = MagicMock()
            gov.components.opa.close = AsyncMock()
            return gov

        stubs = _mcp_import_stubs()
        fallback_audit = AsyncMock(side_effect=AssertionError("double-started"))
        stubs["src.cage_finance.consensus.consensus"] = MagicMock(
            _background_audit_worker=fallback_audit
        )
        monkeypatch.setenv("CAGE_INFERENCE_BACKEND", "none")

        try:
            with (
                patch.dict("sys.modules", stubs),
                patch(
                    "src.gateway.governance.consensus._background_audit_worker",
                    fallback_audit,
                ),
            ):
                sys.modules.pop("src.gateway.server.mcp_tool_server", None)
                import src.gateway.server.mcp_tool_server as mod

                monkeypatch.setattr(mod, "setup_tracing", MagicMock())
                monkeypatch.setattr(mod, "load_and_validate_thresholds", MagicMock())
                monkeypatch.setattr(mod, "_activate_domain", fake_activate_domain)
                monkeypatch.setattr(
                    mod, "build_rate_limit_redis_from_env", MagicMock(return_value=None)
                )
                monkeypatch.setattr(mod, "mcp", MagicMock(session_manager=None))

                async with mod.lifespan(mod.app):
                    await asyncio.sleep(0.02)
                    assert reconciler_starts == 1
                    assert audit_starts == 1
                    assert mod.app.state.audit_task is None
                    assert len(mod.app.state.background_tasks) == 2

                assert mod.app.state.background_tasks == []
                assert set(cancelled_events) == {"audit", "reconciler"}
                fallback_audit.assert_not_called()
        finally:
            _STARTUP_TASKS[:] = saved_tasks

    @pytest.mark.asyncio
    async def test_lifespan_falls_back_to_audit_worker_when_not_registered(
        self, monkeypatch
    ):
        from src.gateway.governance.background_tasks import _STARTUP_TASKS

        saved_tasks = list(_STARTUP_TASKS)
        _STARTUP_TASKS.clear()
        fallback_starts = 0
        fallback_cancelled = False

        async def fallback_worker() -> None:
            nonlocal fallback_starts, fallback_cancelled
            fallback_starts += 1
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                fallback_cancelled = True
                raise

        async def fake_activate_domain():
            gov = MagicMock()
            gov.components.opa.close = AsyncMock()
            return gov

        monkeypatch.setenv("CAGE_INFERENCE_BACKEND", "none")

        try:
            with (
                patch.dict("sys.modules", _mcp_import_stubs()),
                patch(
                    "src.gateway.governance.consensus._background_audit_worker",
                    fallback_worker,
                ),
            ):
                sys.modules.pop("src.gateway.server.mcp_tool_server", None)
                import src.gateway.server.mcp_tool_server as mod

                monkeypatch.setattr(mod, "setup_tracing", MagicMock())
                monkeypatch.setattr(mod, "load_and_validate_thresholds", MagicMock())
                monkeypatch.setattr(mod, "_activate_domain", fake_activate_domain)
                monkeypatch.setattr(
                    mod, "build_rate_limit_redis_from_env", MagicMock(return_value=None)
                )
                monkeypatch.setattr(mod, "mcp", MagicMock(session_manager=None))

                async with mod.lifespan(mod.app):
                    await asyncio.sleep(0.02)
                    assert fallback_starts == 1
                    assert mod.app.state.audit_task is not None

                assert fallback_cancelled is True
                assert mod.app.state.audit_task is None
        finally:
            _STARTUP_TASKS[:] = saved_tasks

    @pytest.mark.asyncio
    async def test_lifespan_activation_failure_does_not_start_background_tasks(
        self, monkeypatch
    ):
        from src.gateway.governance.background_tasks import _STARTUP_TASKS

        saved_tasks = list(_STARTUP_TASKS)
        _STARTUP_TASKS.clear()
        start_all_spy = MagicMock(return_value=[])
        audit_spy = MagicMock()
        monkeypatch.setenv("CAGE_INFERENCE_BACKEND", "none")

        try:
            with (
                patch.dict("sys.modules", _mcp_import_stubs()),
                patch(
                    "src.gateway.governance.background_tasks.start_all",
                    start_all_spy,
                ),
                patch(
                    "src.gateway.governance.consensus._background_audit_worker",
                    audit_spy,
                ),
            ):
                sys.modules.pop("src.gateway.server.mcp_tool_server", None)
                import src.gateway.server.mcp_tool_server as mod

                monkeypatch.setattr(mod, "setup_tracing", MagicMock())
                monkeypatch.setattr(mod, "load_and_validate_thresholds", MagicMock())
                monkeypatch.setattr(
                    mod,
                    "_activate_domain",
                    AsyncMock(side_effect=RuntimeError("OPA handshake failed")),
                )

                with pytest.raises(RuntimeError, match="OPA handshake failed"):
                    async with mod.lifespan(mod.app):
                        pass

                start_all_spy.assert_not_called()
                audit_spy.assert_not_called()
        finally:
            _STARTUP_TASKS[:] = saved_tasks
