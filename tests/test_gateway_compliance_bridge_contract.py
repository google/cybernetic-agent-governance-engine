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
tests/test_gateway_compliance_bridge_contract.py
=================================================
Contract tests for the gateway ↔ compliance-bridge API boundary.

These tests pin the *shape* of every response that the gateway (and any
other consumer) depends on.  They do NOT test business logic — that lives
in the per-module unit tests.  If you change a key name or remove a field
from a response, one of these tests will fail, giving you an explicit
contract-break signal before the gateway is broken at runtime.

Test plan
---------
1. ``TestHealthEndpointSchema``     — ``GET /health`` returns required keys.
2. ``TestControlsEndpointSchema``   — ``GET /v1/controls`` response shape.
3. ``TestAuditIngestAsyncSchema``   — ``POST /v1/audit/ingest?background=true`` shape.
4. ``TestSafetyFilterProtocol``     — ``SafetyFilter`` Protocol: a conforming class is accepted.
5. ``TestConsensusProviderProtocol``— ``ConsensusProvider`` Protocol: a conforming class is accepted.

All tests are marked ``local`` (no live services needed).

Heavy startup tasks (Langfuse, Redis, Lula scheduler, SLA monitor) are
bypassed by:
  * Not entering the FastAPI lifespan context manager — ``TestClient(app)``
    without ``with`` skips startup/shutdown events.
  * Setting ``CAGE_ENV=dev`` so ``require_internal_token`` passes without a
    real bearer token.
  * Patching ``run_audit_workflow`` on the background-mode ingest test.
"""

from __future__ import annotations

import sys
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

# ---------------------------------------------------------------------------
# Stub heavy optional dependencies so ``compliance_bridge.main`` can be
# imported in a bare Python environment without Redis, Langfuse, etc.
# ---------------------------------------------------------------------------


_SENTINEL = object()
_STUB_MOD_KEYS = (
    "sse_starlette",
    "sse_starlette.sse",
    "langfuse",
    "cachetools",
    "opentelemetry",
    "opentelemetry.trace",
    "opentelemetry.metrics",
    "opentelemetry.context",
)


def _install_temp_stubs() -> dict[str, object]:
    """Temporarily stub optional imports while importing compliance_bridge.main."""
    saved: dict[str, object] = {
        k: sys.modules.get(k, _SENTINEL) for k in _STUB_MOD_KEYS
    }
    if "sse_starlette" not in sys.modules:
        from starlette.responses import Response as _Response  # noqa: PLC0415

        class _FakeEventSourceResponse(_Response):
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

        sse_sse_stub = MagicMock()
        sse_sse_stub.EventSourceResponse = _FakeEventSourceResponse
        sse_stub = MagicMock()
        sse_stub.sse = sse_sse_stub
        sys.modules["sse_starlette"] = sse_stub
        sys.modules["sse_starlette.sse"] = sse_sse_stub

    if "langfuse" not in sys.modules:
        lf_stub = MagicMock()
        lf_stub.Langfuse = MagicMock
        sys.modules["langfuse"] = lf_stub

    if "cachetools" not in sys.modules:
        ct_stub = MagicMock()

        class _TTLCache(dict):
            def __init__(self, maxsize: int = 128, ttl: int = 300) -> None:
                super().__init__()

        ct_stub.TTLCache = _TTLCache
        sys.modules["cachetools"] = ct_stub

    for mod in (
        "opentelemetry",
        "opentelemetry.trace",
        "opentelemetry.metrics",
        "opentelemetry.context",
    ):
        if mod not in sys.modules:
            sys.modules[mod] = MagicMock()
    return saved


def _restore_temp_stubs(saved: dict[str, object]) -> None:
    for mod, orig in saved.items():
        if orig is _SENTINEL:
            sys.modules.pop(mod, None)
        else:
            sys.modules[mod] = orig  # type: ignore[assignment]


import os  # noqa: E402

from starlette.testclient import TestClient  # noqa: E402

_saved_sys_modules = _install_temp_stubs()
try:
    with patch("src.compliance_bridge.sla_monitor.run_sla_monitor", new=AsyncMock()):
        from src.compliance_bridge.main import app  # noqa: E402
finally:
    _restore_temp_stubs(_saved_sys_modules)


@pytest.fixture(scope="module")
def client() -> TestClient:
    """Module-scoped TestClient — constructed once, shared across all tests.

    ``CAGE_ENV=dev`` is set for the lifetime of the module so that
    ``require_internal_token`` passes without a real bearer token, and so that
    startup/lifespan events are not required for the health/controls endpoints.
    """
    with patch.dict(
        os.environ,
        {"CAGE_ENV": "dev", "CAGE_ALLOW_DEV_UNAUTHENTICATED": "true"},
        clear=False,
    ):
        # Plain constructor (no ``with``) skips startup/shutdown lifespan events.
        yield TestClient(app, raise_server_exceptions=True)


# ---------------------------------------------------------------------------
# 1. Health endpoint schema
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestHealthEndpointSchema:
    """``GET /health`` must return the required keys in the documented shape."""

    _REQUIRED_KEYS = {
        "status",
        "service",
        "version",
        "langfuse_compliance_configured",
        "langfuse_app_configured",
        "oscal_storage_configured",
        "environment",
    }

    def test_health_returns_200(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.status_code == 200

    def test_health_contains_required_keys(self, client: TestClient) -> None:
        response = client.get("/health")
        body = response.json()
        missing = self._REQUIRED_KEYS - set(body.keys())
        assert not missing, f"Health response missing keys: {missing}"

    def test_health_status_is_ok(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.json()["status"] == "ok"

    def test_health_service_name(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.json()["service"] == "compliance-bridge"

    def test_health_version_is_string(self, client: TestClient) -> None:
        response = client.get("/health")
        assert isinstance(response.json()["version"], str)

    def test_health_bool_fields_are_bool(self, client: TestClient) -> None:
        """Dependency-configured flags must be booleans, not strings."""
        response = client.get("/health")
        body = response.json()
        for key in (
            "langfuse_compliance_configured",
            "langfuse_app_configured",
            "oscal_storage_configured",
        ):
            assert isinstance(body[key], bool), (
                f"{key!r} must be bool, got {type(body[key])}"
            )


# ---------------------------------------------------------------------------
# 2. Controls endpoint schema
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestControlsEndpointSchema:
    """``GET /v1/controls`` must return the documented response shape."""

    _TOP_LEVEL_KEYS = {"controls", "total", "framework_filter", "deployment_region"}
    _CONTROL_ITEM_KEYS = {
        "control_id",
        "name",
        "iso_clause",
        "score_name",
        "critical",
        "frameworks",
    }

    def test_controls_returns_200(self, client: TestClient) -> None:
        response = client.get("/v1/controls")
        assert response.status_code == 200

    def test_controls_top_level_keys_present(self, client: TestClient) -> None:
        response = client.get("/v1/controls")
        body = response.json()
        missing = self._TOP_LEVEL_KEYS - set(body.keys())
        assert not missing, f"/v1/controls response missing keys: {missing}"

    def test_controls_total_matches_list_length(self, client: TestClient) -> None:
        response = client.get("/v1/controls")
        body = response.json()
        assert body["total"] == len(body["controls"])

    def test_controls_list_is_list(self, client: TestClient) -> None:
        response = client.get("/v1/controls")
        assert isinstance(response.json()["controls"], list)

    def test_each_control_item_has_required_keys(self, client: TestClient) -> None:
        """Every item in ``controls`` must expose the documented fields."""
        response = client.get("/v1/controls")
        controls = response.json()["controls"]
        for item in controls:
            missing = self._CONTROL_ITEM_KEYS - set(item.keys())
            assert not missing, f"Control item missing keys: {missing}  item={item}"

    def test_critical_field_is_bool(self, client: TestClient) -> None:
        response = client.get("/v1/controls")
        for item in response.json()["controls"]:
            assert isinstance(item["critical"], bool), (
                f"control_id={item['control_id']!r}: 'critical' must be bool"
            )

    def test_deployment_region_header_present(self, client: TestClient) -> None:
        """Response must include the ``X-CAGE-Deployment-Region`` header."""
        response = client.get("/v1/controls")
        assert "x-cage-deployment-region" in {k.lower() for k in response.headers}

    def test_framework_filter_null_when_unfiltered(self, client: TestClient) -> None:
        response = client.get("/v1/controls")
        assert response.json()["framework_filter"] is None


# ---------------------------------------------------------------------------
# 3. Audit ingest (background mode) schema
# ---------------------------------------------------------------------------


@pytest.mark.local
class TestAuditIngestAsyncSchema:
    """``POST /v1/audit/ingest?background=true`` must return the documented shape.

    The endpoint is protected by ``require_internal_token``.  In tests we
    override that dependency via ``app.dependency_overrides`` so we can test
    the response contract independently of the auth layer.  The auth layer
    itself is tested in the auth unit tests.
    """

    _REQUIRED_KEYS = {
        "phase",
        "status",
        "audit_id",
        "findings_count",
        "alerted",
        "remediation_sent",
        "advisor_error",
        "remediation_per_control",
    }

    _MINIMAL_OSCAL = "component-definition:\n  uuid: test-uuid\n"

    def setup_method(self) -> None:
        """Override the mesh producer auth dependency to isolate response schema checks."""
        from src.compliance_bridge.auth import (  # noqa: PLC0415
            ProducerPrincipal,
            require_audit_ingest_producer,
        )

        async def _stub_producer() -> ProducerPrincipal:
            return ProducerPrincipal(
                linkerd_id="lula-auditor.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                spiffe_id="spiffe://cluster.local/ns/governance-stack/sa/lula-auditor",
                service_account="lula-auditor",
                namespace="governance-stack",
                trust_domain="cluster.local",
                channel_provenance="LINKERD_MTLS",
                auth_principal_hash="0" * 64,
            )

        app.dependency_overrides[require_audit_ingest_producer] = _stub_producer

    def teardown_method(self) -> None:
        """Restore original dependency overrides after each test."""
        from src.compliance_bridge.auth import (  # noqa: PLC0415
            require_audit_ingest_producer,
        )

        app.dependency_overrides.pop(require_audit_ingest_producer, None)

    def test_background_ingest_returns_200(self, client: TestClient) -> None:
        response = client.post(
            "/v1/audit/ingest?background=true",
            json={"oscal_yaml": self._MINIMAL_OSCAL},
        )
        # 200 is the success status; 422 would indicate a schema mismatch
        assert response.status_code == 200, response.text

    def test_background_ingest_required_keys_present(self, client: TestClient) -> None:
        response = client.post(
            "/v1/audit/ingest?background=true",
            json={"oscal_yaml": self._MINIMAL_OSCAL},
        )
        body = response.json()
        missing = self._REQUIRED_KEYS - set(body.keys())
        assert not missing, f"Audit ingest response missing keys: {missing}"

    def test_background_ingest_phase_is_running(self, client: TestClient) -> None:
        response = client.post(
            "/v1/audit/ingest?background=true",
            json={"oscal_yaml": self._MINIMAL_OSCAL},
        )
        assert response.json()["phase"] == "running"

    def test_background_ingest_status_is_ok(self, client: TestClient) -> None:
        response = client.post(
            "/v1/audit/ingest?background=true",
            json={"oscal_yaml": self._MINIMAL_OSCAL},
        )
        assert response.json()["status"] == "ok"

    def test_background_ingest_audit_id_is_string(self, client: TestClient) -> None:
        response = client.post(
            "/v1/audit/ingest?background=true",
            json={"oscal_yaml": self._MINIMAL_OSCAL},
        )
        assert isinstance(response.json()["audit_id"], str)

    def test_background_ingest_explicit_audit_id_echoed(
        self, client: TestClient
    ) -> None:
        """When the caller provides an audit_id it must appear verbatim in the response."""
        response = client.post(
            "/v1/audit/ingest?background=true",
            json={"oscal_yaml": self._MINIMAL_OSCAL, "audit_id": "test-audit-123"},
        )
        assert response.json()["audit_id"] == "test-audit-123"

    def test_empty_oscal_returns_400(self, client: TestClient) -> None:
        """Empty ``oscal_yaml`` must be rejected with 400, not 500."""
        response = client.post(
            "/v1/audit/ingest",
            json={"oscal_yaml": "   "},
        )
        assert response.status_code == 400
        assert response.json()["detail"]["error"] == "MISSING_OSCAL_YAML"


# ---------------------------------------------------------------------------
# 4. SafetyFilter Protocol conformance
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.local
class TestSafetyFilterProtocol:
    """Real ``ControlBarrierFunction`` must implement and satisfy ``SafetyFilter``."""

    def _make_real(self) -> Any:
        from src.cage_finance.invariants import CashBarrier, finance_cost_resolver
        from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction

        return ControlBarrierFunction(
            invariant=CashBarrier(gamma=0.5),
            cost_resolver=finance_cost_resolver,
            skip_epoch_seed=True,
        )

    @pytest.mark.asyncio
    async def test_verify_action_returns_safe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import asyncio

        import fakeredis
        import fakeredis.aioredis

        from tests.fixtures.enforcing_bootstrap import (
            install_hermetic_enforcing_bootstrap,
            seed_signed_cash_snapshot,
        )

        server = fakeredis.FakeServer()
        boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=server)
        await asyncio.to_thread(seed_signed_cash_snapshot, boot, cash_balance=10000.0)
        fake_redis = fakeredis.aioredis.FakeRedis(server=server, decode_responses=False)
        await fake_redis.set("safety:current_cash", "10000.0")
        await fake_redis.set("safety:fence_epoch", "1")
        sf = self._make_real()
        with (
            patch("src.gateway.governance.safety.cbf_engine.redis_client", fake_redis),
            patch(
                "src.gateway.governance.safety.cbf_engine.sync_redis_client",
                boot.sync_redis,
            ),
        ):
            result = await sf.verify_action("execute_trade", {"amount": 100.0})
        assert result == "SAFE"

    @pytest.mark.asyncio
    async def test_verify_action_returns_unsafe_string_when_over_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import asyncio

        import fakeredis
        import fakeredis.aioredis

        from tests.fixtures.enforcing_bootstrap import (
            install_hermetic_enforcing_bootstrap,
            seed_signed_cash_snapshot,
        )

        server = fakeredis.FakeServer()
        boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=server)
        await asyncio.to_thread(seed_signed_cash_snapshot, boot, cash_balance=50.0)
        fake_redis = fakeredis.aioredis.FakeRedis(server=server, decode_responses=False)
        await fake_redis.set("safety:current_cash", "50.0")
        await fake_redis.set("safety:fence_epoch", "1")
        sf = self._make_real()
        with (
            patch("src.gateway.governance.safety.cbf_engine.redis_client", fake_redis),
            patch(
                "src.gateway.governance.safety.cbf_engine.sync_redis_client",
                boot.sync_redis,
            ),
        ):
            result = await sf.verify_action("execute_trade", {"amount": 5000.0})
        assert isinstance(result, str)
        assert result != "SAFE"
        assert "Safety Violation" in result and "h(next)=" in result

    @pytest.mark.asyncio
    async def test_atomic_verify_and_commit_and_rollback(self) -> None:
        import fakeredis.aioredis

        fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=False)
        await fake_redis.set("safety:current_cash", "10000.0")
        await fake_redis.set("safety:fence_epoch", "1")
        sf = self._make_real()
        sf._lua_sha = await fake_redis.script_load(sf.LUA_ATOMIC_CBF)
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
            ok, reason, magnitude = await sf.atomic_verify_and_commit(
                "execute_trade", {"amount": 100.0}
            )
            assert ok is True
            assert reason == "COMMITTED"
            assert magnitude == 100.0
            await sf.rollback_state(100.0)
            assert float(await fake_redis.get("safety:current_cash")) == 10000.0

    def test_required_methods_present(self) -> None:
        sf = self._make_real()
        for method_name in (
            "verify_action",
            "atomic_verify_and_commit",
            "rollback_state",
        ):
            assert hasattr(sf, method_name), (
                f"ControlBarrierFunction missing method: {method_name!r}"
            )


@pytest.mark.unit
@pytest.mark.local
class TestConsensusProviderProtocol:
    """Real ``ConsensusGate`` must implement and satisfy ``ConsensusProvider``."""

    def _make_real(self) -> Any:
        from src.gateway.governance.consensus.engine import ConsensusGate

        return ConsensusGate(threshold=10_000.0, critics_enabled=False)

    @pytest.mark.asyncio
    async def test_check_consensus_contract_shapes(self) -> None:
        cp = self._make_real()
        below = await cp.check_consensus(
            "execute_trade",
            context={"amount": 100.0, "symbol": "AAPL"},
            magnitude=100.0,
        )
        assert isinstance(below, dict)
        assert below["status"] == "SKIPPED"
        assert isinstance(below["reason"], str)

        above = await cp.check_consensus(
            "execute_trade",
            context={"amount": 25_000.0, "symbol": "AAPL"},
            magnitude=25_000.0,
        )
        assert above["status"] == "ESCALATE"
        assert isinstance(above["reason"], str)

    def test_check_consensus_method_present(self) -> None:
        cp = self._make_real()
        assert hasattr(cp, "check_consensus"), (
            "ConsensusGate must expose 'check_consensus'"
        )
