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

import contextlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from src.gateway.governance.constants import ControlRegistry
from src.gateway.governance.governor.governor import GovernanceError, SymbolicGovernor
from src.gateway.server.governance_middleware import governance_app
from tests.fixtures.governor import make_governor

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.fixture
def registry():
    """Returns the ControlRegistry singleton."""
    return ControlRegistry()


@pytest.fixture
def mock_dependencies():
    """Mock SymbolicGovernor dependencies for testing."""
    opa_client = AsyncMock()
    opa_client.evaluate_policy.return_value = "ALLOW"

    safety_filter = AsyncMock()
    safety_filter.verify_action.return_value = "SAFE"

    consensus_engine = AsyncMock()
    consensus_engine.check_consensus.return_value = {"status": "APPROVE"}

    return opa_client, safety_filter, consensus_engine


@pytest.mark.asyncio
async def test_symbolic_governor_version_matching(
    registry, mock_dependencies, classification_engine
):
    """SymbolicGovernor validate_action should succeed when policy_version_id matches active_hash."""
    from src.gateway.governance.ftra.models import FtraBoundaryResult

    opa_client, safety_filter, consensus_engine = mock_dependencies
    from src.cage_finance.tiers.cbf_tier import CBFTierPlugin
    from src.cage_finance.tiers.consensus_tier import ConsensusTierPlugin

    gov = make_governor(
        opa=opa_client,
        safety_filter=safety_filter,
        consensus=consensus_engine,
        classifier=classification_engine,
        domain_tiers=(
            CBFTierPlugin(safety_filter),
            ConsensusTierPlugin(consensus_engine),
        ),
    )

    # Mock FTRA boundary check to return a safe result
    safe_ftra_result = FtraBoundaryResult(
        requires_hitl=False,
        irreversibility_score=0.0,
        classification="READ_ONLY",
        terminal_match=None,
        violations=[],
        bypassed_ftra_node=False,
    )
    from src.gateway.governance.governor.stages.ftra import FtraStage

    for stage in gov.stages:
        if isinstance(stage, FtraStage):
            stage._ftra_boundary_check = AsyncMock(return_value=safe_ftra_result)

    ControlRegistry.reconfigure("US_FED")
    active_hash = registry.active_hash
    assert active_hash != ""  # Should be populated from baseline loading

    # Stub the pipeline to return no violations, and generate_seal_with_evidence to avoid Redis
    with (
        _stub_pipeline({"violations": []}),
        patch(
            "src.gateway.governance.routing_seal.generate_seal_with_evidence",
            new=AsyncMock(return_value="mock-seal-token"),
        ),
    ):
        # 1. Matching version
        res = await gov.validate_action(
            action="execute_trade",
            params={"confidence": 0.99, "amount": 100},
            policy_version_id=active_hash,
        )
        assert res["verdict"] == "ALLOW"

        # 2. Omitted version should also pass (default)
        res = await gov.validate_action(
            action="execute_trade",
            params={"confidence": 0.99, "amount": 100},
            policy_version_id=None,
        )
        assert res["verdict"] == "ALLOW"


@pytest.mark.asyncio
async def test_symbolic_governor_version_mismatch_raises_governance_error(
    registry, mock_dependencies, classification_engine
):
    """SymbolicGovernor validate_action should raise GovernanceError on mismatched policy_version_id."""
    opa_client, safety_filter, consensus_engine = mock_dependencies
    from src.cage_finance.tiers.cbf_tier import CBFTierPlugin
    from src.cage_finance.tiers.consensus_tier import ConsensusTierPlugin

    gov = make_governor(
        opa=opa_client,
        safety_filter=safety_filter,
        consensus=consensus_engine,
        classifier=classification_engine,
        domain_tiers=(
            CBFTierPlugin(safety_filter),
            ConsensusTierPlugin(consensus_engine),
        ),
    )

    with pytest.raises(GovernanceError) as exc_info:
        await gov.validate_action(
            action="execute_trade",
            params={"confidence": 0.99, "amount": 100},
            policy_version_id="mismatched-stale-hash-value-12345",
        )

    assert "Substrate Policy Drift Detected" in str(exc_info.value)
    assert "mismatched-stale-hash-value-12345" in str(exc_info.value)


@contextlib.contextmanager
def _installed_governor():
    """Put a governor with a mocked ``validate_action`` on ``governance_app.state``."""
    governor = MagicMock(spec=SymbolicGovernor)
    governor.validate_action = AsyncMock()
    governance_app.state.governor = governor
    try:
        yield governor.validate_action
    finally:
        del governance_app.state.governor


@pytest.fixture(autouse=True)
def _hermetic_enforcing_middleware(monkeypatch: pytest.MonkeyPatch):
    import fakeredis.aioredis

    from tests.fixtures.enforcing_bootstrap import install_hermetic_enforcing_bootstrap

    install_hermetic_enforcing_bootstrap(monkeypatch)
    quarantine_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    prev_redis = getattr(governance_app.state, "redis", None)
    governance_app.state.redis = quarantine_redis
    monkeypatch.setattr(
        "src.gateway.governance.quarantine_actuator._default_quarantine_redis",
        quarantine_redis,
    )
    yield
    governance_app.state.redis = prev_redis


def test_middleware_validate_action_version_matching(registry):
    """FastAPI validate-action endpoint should pass when correct version_id is provided."""
    client = TestClient(governance_app, raise_server_exceptions=False)
    active_hash = registry.active_hash

    mock_gov_result = {
        "verdict": "ALLOW",
        "violations": [],
        "latency_ms": 12.5,
    }

    # Install a governor whose validate_action is mocked on the app
    with _installed_governor() as mock_validate:
        mock_validate.return_value = mock_gov_result

        # Request with matching version
        resp = client.post(
            "/validate-action",
            json={
                "action": "execute_trade",
                "params": {"amount": 100},
                "policy_version_id": active_hash,
            },
        )
        assert resp.status_code == 200

        # ADR-008 Phase 3: APPROVED verdicts now return canonical envelope
        data = resp.json()
        assert data.get("envelope_version") == "3.0"
        assert data["payload"]["verdict"] == "ALLOW"

        mock_validate.assert_awaited_once_with(
            action="execute_trade",
            params={"amount": 100},
            policy_version_id=active_hash,
        )


def test_middleware_validate_action_version_mismatch_returns_403(registry):
    """FastAPI validate-action endpoint should return 403 when a version mismatch occurs."""
    client = TestClient(governance_app, raise_server_exceptions=False)

    # Install a governor whose validate_action raises GovernanceError
    with _installed_governor() as mock_validate:
        mock_validate.side_effect = GovernanceError(
            "Substrate Policy Drift Detected. Session pinned to version..."
        )

        with patch(
            "src.gateway.server.governance_middleware._emit_refusal_receipt",
            new_callable=AsyncMock,
        ) as mock_emit:
            resp = client.post(
                "/validate-action",
                json={
                    "action": "execute_trade",
                    "params": {"amount": 100},
                    "policy_version_id": "stale-policy-hash",
                },
            )
            assert resp.status_code == 403
            envelope = resp.json()
            assert envelope["envelope_version"] == "3.0"
            assert envelope["payload"]["verdict"] == "DENIED"
            assert "Substrate Policy Drift" in envelope["payload"]["violations"][0]
            mock_emit.assert_awaited_once()


def test_serialization_float_coercion_consistency():
    """Verify float coercion prevents signature variance between 1.0 and 1."""
    # Test values with float vs int variations
    data_a = {"alert_threshold": 1.0, "risk_coefficient": 0.75, "nested": [1.0, 2.0]}
    data_b = {"alert_threshold": 1, "risk_coefficient": 0.75, "nested": [1, 2]}

    coerced_a = ControlRegistry._coerce_floats(data_a)
    coerced_b = ControlRegistry._coerce_floats(data_b)

    import json

    hash_a = json.dumps(coerced_a, sort_keys=True, separators=(",", ":"))
    hash_b = json.dumps(coerced_b, sort_keys=True, separators=(",", ":"))

    assert hash_a == hash_b


def test_policy_version_get_endpoint(registry):
    """GET /policy-version should return the active hash."""
    client = TestClient(governance_app, raise_server_exceptions=False)
    resp = client.get("/policy-version")
    assert resp.status_code == 200
    assert resp.json()["active_hash"] == registry.active_hash


@pytest.mark.asyncio
async def test_gateway_client_recovery_loop_on_policy_drift():
    """preview_trade_with_drift_revalidation should fetch active version and retry once on verified 403 Substrate drift."""
    import json

    import httpx
    from cage_client import GovernanceDecision

    from src.governed_financial_advisor.graph.governance.tool_guard import (
        preview_trade_with_drift_revalidation,
    )
    from src.governed_financial_advisor.infrastructure.gateway_client import (
        GatewayClient,
    )
    from tests.fixtures.signed_gateway import SignedGatewayStub

    calls: list[tuple[str, str]] = []
    pins: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/governance/policy-version":
            return httpx.Response(200, json={"active_hash": "fresh-hash-12345"})
        pins.append(json.loads(request.content).get("policy_version_id"))
        if len(pins) == 1:
            return httpx.Response(
                status_code=403,
                json={
                    "schema_version": "2.0.0",
                    "verdict": "DENIED",
                    "violations": [
                        "Substrate Policy Drift Detected. Session pinned to version signature 'stale'"
                    ],
                    "proof_hash": "sha256:test-policy-drift-refusal",
                },
            )
        return httpx.Response(
            status_code=200,
            json={"verdict": "ALLOW", "violations": [], "latency_ms": 10.0},
        )

    GatewayClient._instance = None
    client = GatewayClient()
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(SignedGatewayStub().transport_handler(handler)),
        base_url="http://localhost:8080",
    )
    try:
        sdk = await client.sdk_client()
        res = await preview_trade_with_drift_revalidation(
            sdk,
            "execute_trade",
            {"amount": 100},
            "governed-financial-advisor",
            {"policy_version_id": "stale-hash"},
        )

        assert res.decision is GovernanceDecision.ALLOWED
        # Two previews around one discovery GET; the replay carries the fresh pin.
        assert calls == [
            ("POST", "/governance/validate-action"),
            ("GET", "/governance/policy-version"),
            ("POST", "/governance/validate-action"),
        ]
        assert pins == ["stale-hash", "fresh-hash-12345"]
    finally:
        await client.close()
        GatewayClient._instance = None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case_id",
    [
        "missing-proof-hash-and-audit-id",
        "blank-proof-hash-and-audit-id",
        "plain-text-drift-403",
    ],
)
async def test_gateway_client_does_not_replay_unevidenced_policy_drift_403(
    case_id: str,
):
    """POAM-2026-228: Un-evidenced 403s mentioning policy drift must NEVER refresh pins or replay."""
    import json

    import httpx
    from cage_client import CageGatewayError, GovernanceDecision

    from src.governed_financial_advisor.graph.governance.tool_guard import (
        preview_trade_with_drift_revalidation,
    )
    from src.governed_financial_advisor.infrastructure.gateway_client import (
        GatewayClient,
    )
    from tests.fixtures.signed_gateway import SignedGatewayStub

    responses = {
        "missing-proof-hash-and-audit-id": httpx.Response(
            status_code=403,
            json={
                "schema_version": "2.0.0",
                "verdict": "DENIED",
                "violations": [
                    "Substrate Policy Drift Detected. Session pinned to version signature 'stale'"
                ],
            },
        ),
        "blank-proof-hash-and-audit-id": httpx.Response(
            status_code=403,
            content=json.dumps(
                {
                    "schema_version": "2.0.0",
                    "verdict": "DENIED",
                    "violations": ["Substrate Policy Drift Detected"],
                    "proof_hash": "   ",
                    "audit_id": "",
                    "refusal_receipt": {"proof_hash": ""},
                }
            ).encode("utf-8"),
            headers={"content-type": "application/json"},
        ),
        "plain-text-drift-403": httpx.Response(
            status_code=403,
            content=b"Substrate Policy Drift Detected",
            headers={"content-type": "text/plain"},
        ),
    }

    calls: list[tuple[str, str]] = []
    pins: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/governance/policy-version":
            return httpx.Response(200, json={"active_hash": "attacker-pin"})
        pins.append(json.loads(request.content).get("policy_version_id"))
        return responses[case_id]

    GatewayClient._instance = None
    client = GatewayClient()
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(SignedGatewayStub().transport_handler(handler)),
        base_url="http://localhost:8080",
    )
    try:
        sdk = await client.sdk_client()
        res = await preview_trade_with_drift_revalidation(
            sdk,
            "execute_trade",
            {"amount": 100},
            "governed-financial-advisor",
            {"policy_version_id": "stale-hash"},
        )
        assert res.decision is GovernanceDecision.UNAVAILABLE
        assert calls == [("POST", "/governance/validate-action")]
        assert pins == ["stale-hash"]
        with pytest.raises(CageGatewayError):
            await sdk.validate_action(
                "execute_trade",
                {"amount": 100},
                "governed-financial-advisor",
                policy_version_id="stale-hash",
            )
    finally:
        await client.close()
        GatewayClient._instance = None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "attack", ["unsigned-with-proof-hash", "rogue-signed-envelope"]
)
async def test_gateway_client_does_not_replay_unsigned_or_rogue_signed_policy_drift_403(
    attack: str,
):
    """Unsigned or rogue-signed 403s carrying proof_hash + drift text NEVER replay."""
    import json

    import httpx
    from cage_client import GovernanceDecision

    from src.governed_financial_advisor.graph.governance.tool_guard import (
        preview_trade_with_drift_revalidation,
    )
    from src.governed_financial_advisor.infrastructure.gateway_client import (
        GatewayClient,
    )
    from tests.fixtures.signed_gateway import SignedGatewayStub

    trusted = SignedGatewayStub(kid="trusted-key")
    rogue = SignedGatewayStub(kid="rogue-key")
    calls: list[tuple[str, str]] = []
    pins: list[str | None] = []

    drift_payload = {
        "schema_version": "2.0.0",
        "verdict": "DENIED",
        "violations": [
            "Substrate Policy Drift Detected. Session pinned to version signature 'stale'"
        ],
        "proof_hash": "sha256:forged-proof-hash",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/governance/.well-known/jwks.json":
            return httpx.Response(200, json=trusted.jwks)
        calls.append((request.method, request.url.path))
        if request.url.path == "/governance/policy-version":
            return httpx.Response(200, json={"active_hash": "attacker-pin"})
        sent = json.loads(request.content)
        pins.append(sent.get("policy_version_id"))
        if attack == "unsigned-with-proof-hash":
            return httpx.Response(status_code=403, json=drift_payload)
        return httpx.Response(
            status_code=403,
            json=rogue.envelope(sent["action"], sent["params"], drift_payload),
        )

    GatewayClient._instance = None
    client = GatewayClient()
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="http://localhost:8080",
    )
    try:
        sdk = await client.sdk_client()
        res = await preview_trade_with_drift_revalidation(
            sdk,
            "execute_trade",
            {"amount": 100},
            "governed-financial-advisor",
            {"policy_version_id": "stale-hash"},
        )
        assert res.decision is GovernanceDecision.UNAVAILABLE
        assert calls == [("POST", "/governance/validate-action")]
        assert pins == ["stale-hash"]
    finally:
        await client.close()
        GatewayClient._instance = None


def _stub_pipeline(mock_result):
    """Patch run_pipeline where validate_action (DRY_RUN) calls it with a canned result."""
    from unittest.mock import AsyncMock, patch

    from src.gateway.governance.contracts import Violation, ViolationKind
    from src.gateway.governance.governor.pipeline import PipelineResult

    violations = tuple(
        v
        if isinstance(v, Violation)
        else Violation(
            tier="test", code="TEST", message=str(v), kind=ViolationKind.HARD
        )
        for v in mock_result.get("violations", [])
    )
    result = PipelineResult(
        violations=violations,
        tier_failures=(),
        opa_verdict=None,
        ftra=None,
        committed_stages=(),
    )
    return patch(
        "src.gateway.governance.governor.governor.run_pipeline",
        new=AsyncMock(return_value=result),
    )


@pytest.mark.asyncio
async def test_check_policy_pin_rejects_blank_pins_and_uninitialized_active_hash(
    mock_dependencies,
    classification_engine,
    monkeypatch: pytest.MonkeyPatch,
):
    """_check_policy_pin rejects blank policy_version_id even when active_hash is empty."""
    from src.cage_finance.tiers.cbf_tier import CBFTierPlugin
    from src.cage_finance.tiers.consensus_tier import ConsensusTierPlugin
    from src.gateway.governance.governor.governor import _check_policy_pin

    opa_client, safety_filter, consensus_engine = mock_dependencies
    with monkeypatch.context() as mp:
        mp.setattr(ControlRegistry, "active_hash", property(lambda _self: ""))
        assert ControlRegistry().active_hash == ""

        # Explicit None opts out of pinning
        _check_policy_pin(None)

        # Empty or whitespace pin must NEVER match empty active_hash == ""
        for bad_pin in ("", "   "):
            with pytest.raises(GovernanceError, match="Substrate Policy Drift"):
                _check_policy_pin(bad_pin)

        # Any pin while active_hash is uninitialized must fail closed
        with pytest.raises(GovernanceError, match="Substrate Policy Drift"):
            _check_policy_pin("sha256:valid-pin")

        # HTTP POST /validate-action with empty pin and empty active_hash returns signed 403
        gov = make_governor(
            opa=opa_client,
            safety_filter=safety_filter,
            consensus=consensus_engine,
            classifier=classification_engine,
            domain_tiers=(
                CBFTierPlugin(safety_filter),
                ConsensusTierPlugin(consensus_engine),
            ),
        )
        # Keep active_hash == "" after make_governor initialization
        mp.setattr(ControlRegistry, "active_hash", property(lambda _self: ""))
        monkeypatch.setattr(governance_app.state, "governor", gov, raising=False)

        client = TestClient(governance_app, raise_server_exceptions=False)
        with patch(
            "src.gateway.server.governance_middleware._emit_refusal_receipt",
            new_callable=AsyncMock,
        ) as mock_emit:
            resp = client.post(
                "/validate-action",
                json={
                    "action": "execute_trade",
                    "params": {"amount": 100},
                    "policy_version_id": "",
                },
            )
            assert resp.status_code == 403
            envelope = resp.json()
            assert envelope["envelope_version"] == "3.0"
            assert envelope["payload"]["verdict"] == "DENIED"
            assert "Substrate Policy Drift" in envelope["payload"]["violations"][0]
            mock_emit.assert_awaited_once()
