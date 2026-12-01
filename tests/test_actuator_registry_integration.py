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
Integration tests for ActuatorRegistry → BrokerActuator → execute_trade pipeline.

Verifies the full Two-Stage Execution Boundary (ADR-008 Phases 1 & 2):
  execute_trade_action → ExecutionClearance → ActuatorRegistry → BrokerActuator → ActuationReceipt
"""

import hashlib
import json
import time
import uuid
from unittest.mock import AsyncMock, patch

import pytest

from src.cage_finance.actuators.broker_actuator import BrokerActuator
from src.gateway.governance.execution_actuator import (
    ActuatorRegistry,
    get_actuator_registry,
)
from src.gateway.governance.seams.actuation import (
    ActuationReceipt,
    ActuatorCapability,
    ExecutionClearance,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


def test_broker_actuator_properties():
    """Verify BrokerActuator basic properties."""
    actuator = BrokerActuator()

    assert actuator.actuator_id == "cage_finance_broker"
    assert ActuatorCapability.REPLAY_PROTECTED in actuator.get_capabilities()


@pytest.mark.asyncio
async def test_broker_actuator_health_check_mock_mode(monkeypatch):
    """Health check returns True in mock broker mode."""
    monkeypatch.setenv("USE_MOCK_BROKER", "true")

    actuator = BrokerActuator()
    health = await actuator.health_check()

    assert health is True


@pytest.mark.asyncio
async def test_broker_actuator_clearance_validation():
    """BrokerActuator validates clearance pre-conditions."""
    actuator = BrokerActuator()

    # Test 1: Non-ALLOW decision rejected
    clearance_deny = ExecutionClearance(
        thread_id="test-thread",
        decision="DENY",
        decision_path="DIRECT",
        action="execute_trade",
        target="AAPL",
        operator_urn="agent_001",
        issued_at=int(time.time()),
        issued_at_provenance="CONSTRUCTION_TIME",
        correlation_id=str(uuid.uuid4()),
        correlation_id_source="THREAD_DERIVED",
        governance_decision_digest="a" * 64,
        opa_input_digest="b" * 64,
        nonce="c" * 32,
        executor_id="cage_finance_broker",
    )

    receipt = await actuator.actuate(clearance_deny)

    assert receipt.accepted is False
    assert any(f["code"] == "CLEARANCE_NOT_ALLOW" for f in receipt.findings)


@pytest.mark.asyncio
async def test_broker_actuator_quorum_validation():
    """BrokerActuator validates quorum threshold."""
    actuator = BrokerActuator()

    clearance = ExecutionClearance(
        thread_id="test-thread",
        decision="ALLOW",
        decision_path="DIRECT",
        action="execute_trade",
        target="AAPL",
        operator_urn="agent_001",
        issued_at=int(time.time()),
        issued_at_provenance="CONSTRUCTION_TIME",
        correlation_id=str(uuid.uuid4()),
        correlation_id_source="THREAD_DERIVED",
        governance_decision_digest="a" * 64,
        opa_input_digest="b" * 64,
        nonce="c" * 32,
        approvals=[],  # Empty approvals
        required_quorum=2,  # Requires 2
        executor_id="cage_finance_broker",
    )

    receipt = await actuator.actuate(clearance)

    assert receipt.accepted is False
    assert any(f["code"] == "QUORUM_NOT_MET" for f in receipt.findings)


@pytest.mark.asyncio
async def test_broker_actuator_requires_the_routing_seal():
    """BrokerActuator refuses a clearance whose out-of-band seal is missing.

    A valid digest is not a seal: the digest is evidence, the seal is the
    bearer credential ``execute_trade`` re-checks (POAM-2026-149).
    """
    actuator = BrokerActuator()

    clearance = ExecutionClearance(
        thread_id="test-thread",
        decision="ALLOW",
        decision_path="DIRECT",
        action="execute_trade",
        target="AAPL",
        operator_urn="agent_001",
        issued_at=int(time.time()),
        issued_at_provenance="CONSTRUCTION_TIME",
        correlation_id=str(uuid.uuid4()),
        correlation_id_source="THREAD_DERIVED",
        governance_decision_digest=hashlib.sha256(b"test_seal").hexdigest(),
        opa_input_digest="b" * 64,
        nonce="c" * 32,
        required_quorum=0,
        executor_id="cage_finance_broker",
    )

    receipt = await actuator.actuate(clearance)

    assert receipt.accepted is False
    assert any(f["code"] == "MISSING_ROUTING_SEAL" for f in receipt.findings)


@pytest.mark.asyncio
async def test_broker_actuator_success_path(monkeypatch):
    """BrokerActuator executes trade and returns success receipt."""
    import src.gateway.governance.jwks as jwks_mod
    import src.gateway.governance.kms_signer as ks
    from src.gateway.governance.routing_seal import generate_seal, seal_digest

    monkeypatch.setenv("USE_MOCK_BROKER", "true")
    provider = ks.SoftwareEd25519Provider(key_id="actuator-reg-test-k1")
    monkeypatch.setattr(ks, "_signer", ks.KMSGovernanceSigner(provider=provider))
    monkeypatch.setattr(jwks_mod, "_global_jwks", None)

    actuator = BrokerActuator()

    trade_params = {
        "symbol": "AAPL",
        "amount": 100.0,
        "currency": "USD",
        "confidence": 0.99,
        "idempotency_key": str(uuid.uuid4()),
        "trader_id": "agent_001",
        "trader_role": "junior",
        "side": "buy",  # Required by TradeOrder validation
    }
    minted_seal = await generate_seal(
        "execute_trade", trade_params, record_hash="e" * 64
    )

    clearance = ExecutionClearance(
        thread_id=trade_params["idempotency_key"],
        decision="ALLOW",
        decision_path="DIRECT",
        action="execute_trade",
        target=trade_params["symbol"],
        operator_urn=trade_params["trader_id"],
        issued_at=int(time.time()),
        issued_at_provenance="CONSTRUCTION_TIME",
        correlation_id=trade_params["idempotency_key"],
        correlation_id_source="THREAD_DERIVED",
        governance_decision_digest=seal_digest(minted_seal),
        opa_input_digest=hashlib.sha256(
            json.dumps(trade_params, sort_keys=True).encode()
        ).hexdigest(),
        nonce=str(uuid.uuid4()).replace("-", "")[:32],
        params=trade_params,
        required_quorum=0,
        executor_id="cage_finance_broker",
        routing_seal=minted_seal,
    )

    with patch(
        "src.cage_finance.actuators.broker_actuator.execute_trade",
        new_callable=AsyncMock,
        return_value="EXECUTED: AAPL x 100.0 (Order ID: mock-123)",
    ) as execute_trade:
        receipt = await actuator.actuate(clearance)

    assert receipt.accepted is True
    # The broker re-checks the seal itself, never its digest (POAM-2026-149).
    assert execute_trade.await_args.kwargs["routing_seal"] == minted_seal
    assert (
        receipt.raw_receipt["governance_digest"] == clearance.governance_decision_digest
    )
    assert receipt.receipt_id == clearance.nonce
    assert receipt.session_uuid == clearance.thread_id
    assert receipt.raw_receipt is not None
    assert "execution_result" in receipt.raw_receipt
    assert receipt.envelope_digest is not None
    assert len(receipt.envelope_digest) == 64  # SHA-256 hex digest


def test_actuator_registry_registration():
    """ActuatorRegistry registers and retrieves actuators by action."""
    registry = ActuatorRegistry()
    actuator = BrokerActuator()

    registry.register(actuator, claims={"execute_trade"})

    assert "cage_finance_broker" in registry.list_actuators()
    retrieved = registry.get_actuator("execute_trade")
    assert retrieved is not None
    assert retrieved.actuator_id == "cage_finance_broker"


def test_actuator_registry_duplicate_registration():
    """ActuatorRegistry rejects duplicate actuator IDs."""
    registry = ActuatorRegistry()
    actuator1 = BrokerActuator()
    actuator2 = BrokerActuator()

    registry.register(actuator1, claims={"execute_trade"})

    with pytest.raises(ValueError, match="already registered"):
        registry.register(actuator2, claims={"execute_trade"})


def test_actuator_registry_no_match():
    """ActuatorRegistry returns None for unclaimed actions."""
    registry = ActuatorRegistry()
    actuator = BrokerActuator()

    registry.register(actuator, claims={"execute_trade"})

    assert registry.get_actuator("unknown_action") is None


def test_get_actuator_registry_singleton():
    """get_actuator_registry returns singleton instance."""
    registry1 = get_actuator_registry()
    registry2 = get_actuator_registry()

    assert registry1 is registry2


class TestBrokerActuatorV3SecurityGates:
    """Test v3.0 executor_id and target_route security gates for BrokerActuator."""

    @pytest.mark.asyncio
    async def test_broker_actuator_rejects_executor_id_mismatch(self):
        """BrokerActuator rejects clearance with mismatched executor_id."""
        actuator = BrokerActuator()

        clearance = ExecutionClearance(
            thread_id="test-thread",
            decision="ALLOW",
            decision_path="DIRECT",
            action="execute_trade",
            target="AAPL",
            operator_urn="agent_001",
            issued_at=int(time.time()),
            issued_at_provenance="CONSTRUCTION_TIME",
            correlation_id=str(uuid.uuid4()),
            correlation_id_source="THREAD_DERIVED",
            governance_decision_digest="a" * 64,
            opa_input_digest="b" * 64,
            nonce="c" * 32,
            executor_id="wrong_executor",  # Mismatch
            required_quorum=0,
        )

        receipt = await actuator.actuate(clearance)

        assert receipt.accepted is False
        assert any(f["code"] == "EXECUTOR_ID_MISMATCH" for f in receipt.findings)
        assert any(f["severity"] == "TERMINAL" for f in receipt.findings)
        assert not receipt.retryable

    @pytest.mark.asyncio
    async def test_broker_actuator_rejects_non_local_route(self):
        """BrokerActuator rejects clearance with non-local target route."""
        actuator = BrokerActuator()

        clearance = ExecutionClearance(
            thread_id="test-thread",
            decision="ALLOW",
            decision_path="DIRECT",
            action="execute_trade",
            target="AAPL",
            operator_urn="agent_001",
            issued_at=int(time.time()),
            issued_at_provenance="CONSTRUCTION_TIME",
            correlation_id=str(uuid.uuid4()),
            correlation_id_source="THREAD_DERIVED",
            governance_decision_digest="a" * 64,
            opa_input_digest="b" * 64,
            nonce="c" * 32,
            executor_id="cage_finance_broker",  # Correct
            target_route="https://external.broker.example.com",  # Non-local
            required_quorum=0,
        )

        receipt = await actuator.actuate(clearance)

        assert receipt.accepted is False
        assert any(f["code"] == "TARGET_ROUTE_MISMATCH" for f in receipt.findings)
        assert any(f["severity"] == "TERMINAL" for f in receipt.findings)
        assert not receipt.retryable

    @pytest.mark.asyncio
    async def test_broker_actuator_accepts_local_default_route(self, monkeypatch):
        """BrokerActuator accepts clearance with 'local://default' route."""
        import src.gateway.governance.jwks as jwks_mod
        import src.gateway.governance.kms_signer as ks
        from src.gateway.governance.routing_seal import generate_seal, seal_digest

        monkeypatch.setenv("USE_MOCK_BROKER", "true")
        provider = ks.SoftwareEd25519Provider(key_id="actuator-route-k1")
        monkeypatch.setattr(ks, "_signer", ks.KMSGovernanceSigner(provider=provider))
        monkeypatch.setattr(jwks_mod, "_global_jwks", None)
        actuator = BrokerActuator()

        trade_params = {
            "symbol": "AAPL",
            "amount": 100.0,
            "currency": "USD",
            "confidence": 0.99,
            "idempotency_key": str(uuid.uuid4()),
            "trader_id": "agent_001",
            "trader_role": "junior",
            "side": "buy",
        }
        minted_seal = await generate_seal(
            "execute_trade", trade_params, record_hash="e" * 64
        )

        clearance = ExecutionClearance(
            thread_id=trade_params["idempotency_key"],
            decision="ALLOW",
            decision_path="DIRECT",
            action="execute_trade",
            target=trade_params["symbol"],
            operator_urn=trade_params["trader_id"],
            issued_at=int(time.time()),
            issued_at_provenance="CONSTRUCTION_TIME",
            correlation_id=trade_params["idempotency_key"],
            correlation_id_source="THREAD_DERIVED",
            governance_decision_digest=seal_digest(minted_seal),
            opa_input_digest=hashlib.sha256(
                json.dumps(trade_params, sort_keys=True).encode()
            ).hexdigest(),
            nonce=str(uuid.uuid4()).replace("-", "")[:32],
            params=trade_params,
            executor_id="cage_finance_broker",
            target_route="local://default",  # Valid local route
            required_quorum=0,
            routing_seal=minted_seal,
        )

        with patch(
            "src.cage_finance.actuators.broker_actuator.execute_trade",
            new_callable=AsyncMock,
            return_value="EXECUTED: AAPL x 100.0 (Order ID: mock-123)",
        ):
            receipt = await actuator.actuate(clearance)

        assert receipt.accepted is True

    @pytest.mark.asyncio
    async def test_broker_actuator_accepts_wildcard_route(self, monkeypatch):
        """BrokerActuator accepts clearance with wildcard '*' route."""
        import src.gateway.governance.jwks as jwks_mod
        import src.gateway.governance.kms_signer as ks
        from src.gateway.governance.routing_seal import generate_seal, seal_digest

        monkeypatch.setenv("USE_MOCK_BROKER", "true")
        provider = ks.SoftwareEd25519Provider(key_id="actuator-wildcard-k1")
        monkeypatch.setattr(ks, "_signer", ks.KMSGovernanceSigner(provider=provider))
        monkeypatch.setattr(jwks_mod, "_global_jwks", None)
        actuator = BrokerActuator()

        trade_params = {
            "symbol": "AAPL",
            "amount": 100.0,
            "currency": "USD",
            "confidence": 0.99,
            "idempotency_key": str(uuid.uuid4()),
            "trader_id": "agent_001",
            "trader_role": "junior",
            "side": "buy",
        }
        minted_seal = await generate_seal(
            "execute_trade", trade_params, record_hash="e" * 64
        )

        clearance = ExecutionClearance(
            thread_id=trade_params["idempotency_key"],
            decision="ALLOW",
            decision_path="DIRECT",
            action="execute_trade",
            target=trade_params["symbol"],
            operator_urn=trade_params["trader_id"],
            issued_at=int(time.time()),
            issued_at_provenance="CONSTRUCTION_TIME",
            correlation_id=trade_params["idempotency_key"],
            correlation_id_source="THREAD_DERIVED",
            governance_decision_digest=seal_digest(minted_seal),
            opa_input_digest=hashlib.sha256(
                json.dumps(trade_params, sort_keys=True).encode()
            ).hexdigest(),
            nonce=str(uuid.uuid4()).replace("-", "")[:32],
            params=trade_params,
            executor_id="cage_finance_broker",
            target_route="*",  # Wildcard route
            required_quorum=0,
            routing_seal=minted_seal,
        )

        with patch(
            "src.cage_finance.actuators.broker_actuator.execute_trade",
            new_callable=AsyncMock,
            return_value="EXECUTED: AAPL x 100.0 (Order ID: mock-123)",
        ):
            receipt = await actuator.actuate(clearance)

        assert receipt.accepted is True

    @pytest.mark.asyncio
    async def test_broker_actuator_normalizes_trailing_slash(self):
        """BrokerActuator normalizes trailing slashes for valid and mismatched routes."""
        actuator = BrokerActuator()

        valid_clearance = ExecutionClearance(
            thread_id="test-thread",
            decision="ALLOW",
            decision_path="DIRECT",
            action="execute_trade",
            target="AAPL",
            operator_urn="agent_001",
            issued_at=int(time.time()),
            issued_at_provenance="CONSTRUCTION_TIME",
            correlation_id=str(uuid.uuid4()),
            correlation_id_source="THREAD_DERIVED",
            governance_decision_digest="a" * 64,
            opa_input_digest="b" * 64,
            nonce="c" * 32,
            executor_id="cage_finance_broker",
            target_route="local://default/",
            required_quorum=0,
        )
        ok_receipt = await actuator.actuate(valid_clearance)
        assert not any(
            f["code"] == "TARGET_ROUTE_MISMATCH" for f in ok_receipt.findings
        )

        mismatched = ExecutionClearance(
            thread_id="test-thread",
            decision="ALLOW",
            decision_path="DIRECT",
            action="execute_trade",
            target="AAPL",
            operator_urn="agent_001",
            issued_at=int(time.time()),
            issued_at_provenance="CONSTRUCTION_TIME",
            correlation_id=str(uuid.uuid4()),
            correlation_id_source="THREAD_DERIVED",
            governance_decision_digest="a" * 64,
            opa_input_digest="b" * 64,
            nonce="c" * 32,
            executor_id="cage_finance_broker",
            target_route="https://external.broker.example.com/",
            required_quorum=0,
        )
        bad_receipt = await actuator.actuate(mismatched)
        assert bad_receipt.accepted is False
        assert any(f["code"] == "TARGET_ROUTE_MISMATCH" for f in bad_receipt.findings)
