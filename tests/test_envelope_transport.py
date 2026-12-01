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
# Closure regression guard for: POAM-2026-112

"""
Tests for canonical RFC 8785 envelope transport (ADR-008 Phase 3).

Validates that POST /validate-action returns signed GovernanceEnvelope structures
on APPROVED verdicts and complete refusal contracts on DENIED verdicts.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.fixture(autouse=True)
def _envelope_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide hermetic environment settings scoped cleanly per test."""
    monkeypatch.setenv("CAGE_ENV", "test")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("GOVERNANCE_SALT", "CYBERNETIC_GOVERNANCE_TEST_SALT_32C!")


def _mock_governor() -> MagicMock:
    """A governor mock that passes ``governor_of``'s ``SymbolicGovernor`` check."""
    from src.gateway.governance.governor.governor import SymbolicGovernor

    return MagicMock(spec=SymbolicGovernor)


@contextmanager
def _installed_governor(gov: Any):
    """Temporarily set ``governance_app.state.governor`` (where the lifespan puts it)."""
    from src.gateway.server.governance_middleware import governance_app

    previous = getattr(governance_app.state, "governor", None)
    governance_app.state.governor = gov
    try:
        yield gov
    finally:
        governance_app.state.governor = previous


@pytest.fixture()
def mock_symbolic_governor():
    """Install a mock governor on ``governance_app.state``."""
    gov = _mock_governor()
    gov.validate_action = AsyncMock(
        return_value={
            "verdict": "ALLOW",
            "violations": [],
            "latency_ms": 1.5,
            "tiers_passed": ["stpa", "cbf", "opa"],
            "agent_id": "advisor-test",
        }
    )
    with _installed_governor(gov):
        yield gov


@pytest.fixture()
def mock_kms_signer():
    """Patch get_governance_signer to return a mock."""
    signer = MagicMock()
    signer.is_kms_active = True
    signer.sign_precomputed_digest = MagicMock(return_value="deadbeef" * 16)
    signer.sign_precomputed_digest_async = AsyncMock(return_value="deadbeef" * 16)
    signer.get_public_key_pem = MagicMock(
        return_value=b"-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----"
    )
    # Envelope signing reads kid/alg from the signer's cached public JWK.
    signer.public_jwk = {"kid": "test-key-001", "alg": "ES256"}

    with patch(
        "src.gateway.governance.kms_signer.get_governance_signer",
        return_value=signer,
    ):
        yield signer


@pytest.fixture()
def client(mock_symbolic_governor, mock_kms_signer):
    """TestClient on governance_app with a mock governor installed."""
    from src.gateway.server.governance_middleware import governance_app

    return TestClient(governance_app, raise_server_exceptions=False)


class TestEnvelopeTransportApproved:
    """Tests for canonical envelope structure on APPROVED verdicts."""

    def test_approved_verdict_returns_canonical_envelope(
        self, client, mock_symbolic_governor
    ):
        """APPROVED verdict returns a signed GovernanceEnvelope (ADR-008 Phase 3)."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        assert resp.status_code == 200
        data = resp.json()

        # Assert top-level envelope structure
        assert data["envelope_version"] == "3.0"
        assert data["envelope_type"] == "cage_governance_decision"
        assert "envelope_id" in data
        assert data["envelope_id"].startswith("cage-")
        assert "issued_at" in data
        assert "expires_at" in data

    def test_approved_envelope_contains_issuer_metadata(
        self, client, mock_symbolic_governor
    ):
        """Envelope contains issuer metadata (service, instance_id, region)."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()
        issuer = data["issuer"]

        assert "service" in issuer
        assert "instance_id" in issuer
        assert "region" in issuer

    def test_approved_envelope_contains_subject_metadata(
        self, client, mock_symbolic_governor
    ):
        """Envelope contains subject metadata (action, action_hash, agent_id) and omits record_hash."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()
        subject = data["subject"]

        assert subject["action"] == "execute_trade"
        assert "action_hash" in subject
        assert subject["action_hash"].startswith("sha256:")
        assert "record_hash" not in subject
        assert subject.get("agent_id") == "advisor-test"

    def test_approved_envelope_contains_governance_context(
        self, client, mock_symbolic_governor
    ):
        """Envelope contains governance context (policy_version, tiers, region) and omits controls_satisfied."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()
        context = data["governance_context"]

        assert "policy_version" in context
        assert context["policy_version"].startswith("sha256:")
        assert context["tiers_passed"] == ["stpa", "cbf", "opa"]
        assert "controls_satisfied" not in context
        assert "deployment_region" in context

    def test_preview_envelope_drops_unpopulated_fields_even_on_stray_governor_keys(
        self, client, mock_symbolic_governor
    ):
        """EP-1 negative assertion: subject.record_hash and governance_context.controls_satisfied never appear."""
        mock_symbolic_governor.validate_action = AsyncMock(
            return_value={
                "verdict": "ALLOW",
                "violations": [],
                "latency_ms": 1.5,
                "tiers_passed": ["stpa", "cbf", "opa"],
                "record_hash": "sha256:stray",
                "controls_satisfied": ["CTRL_STRAY_001"],
                "agent_id": "advisor-test",
            }
        )
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "record_hash" not in data["subject"]
        assert "controls_satisfied" not in data["governance_context"]

    def test_approved_envelope_contains_payload(self, client, mock_symbolic_governor):
        """Envelope payload contains the original governance result."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()
        payload = data["payload"]

        assert payload["verdict"] == "ALLOW"
        assert payload["violations"] == []
        assert "seal" not in payload
        assert "latency_ms" in payload

    def test_approved_envelope_contains_signature(
        self, client, mock_symbolic_governor, mock_kms_signer
    ):
        """Envelope contains a KMS signature block."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()
        signature = data.get("signature")
        assert signature is not None
        assert "algorithm" in signature
        assert "kid" in signature
        assert "value" in signature
        assert signature["algorithm"] in ["ES256", "RS256", "ES384"]

    def test_approved_envelope_no_legacy_flat_fields(
        self, client, mock_symbolic_governor
    ):
        """Approved envelopes do NOT contain legacy flat fields at top level."""
        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()

        # Top-level should NOT contain verdict, seal, violations
        # (those belong in payload)
        assert "verdict" not in data
        assert "schema_version" not in data


class TestEnvelopeTransportDenied:
    """Tests for refusal contract structure on DENIED verdicts."""

    @pytest.fixture()
    def client_for_denial(self, mock_kms_signer):
        """Client whose governor denies requests."""
        from src.gateway.governance.governor.governor import GovernanceError

        gov = _mock_governor()
        gov.validate_action = AsyncMock(
            side_effect=GovernanceError("CBF safety bound exceeded")
        )

        from src.gateway.server.governance_middleware import governance_app

        with (
            _installed_governor(gov),
            patch(
                "src.gateway.server.governance_middleware._emit_refusal_receipt",
                new=AsyncMock(return_value=None),
            ),
        ):
            test_client = TestClient(governance_app, raise_server_exceptions=False)
            yield test_client

    def test_denied_verdict_returns_http_403(self, client_for_denial):
        """DENIED verdict returns HTTP 403."""
        resp = client_for_denial.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 999999}},
        )

        assert resp.status_code == 403

    def test_denied_verdict_returns_refusal_contract(self, client_for_denial):
        """DENIED verdict returns signed v3.0 GovernanceEnvelope carrying v2.0.0 refusal payload."""
        resp = client_for_denial.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 999999}},
        )

        data = resp.json()

        assert data["envelope_version"] == "3.0"
        assert data["subject"]["action"] == "execute_trade"
        assert data["subject"]["action_hash"].startswith("sha256:")
        assert data["signature"] is not None
        assert data["signature"]["kid"] == "test-key-001"

        payload = data["payload"]
        assert payload["schema_version"] == "2.0.0"
        assert payload["verdict"] == "DENIED"
        assert "violations" in payload
        assert len(payload["violations"]) > 0

    def test_denied_verdict_may_contain_refusal_receipt(self, client_for_denial):
        """DENIED verdict envelope payload may contain refusal_receipt and proof_hash."""
        resp = client_for_denial.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 999999}},
        )

        data = resp.json()
        payload = data["payload"]

        assert isinstance(payload, dict)
        if "refusal_receipt" in payload:
            assert isinstance(payload["refusal_receipt"], dict)
        if "proof_hash" in payload:
            assert isinstance(payload["proof_hash"], str)


class TestEnvelopeTransportEdgeCases:
    """Edge case tests for envelope transport."""

    def test_defer_verdict_returns_canonical_envelope(
        self, client, mock_symbolic_governor
    ):
        """DEFER verdicts (non-EXTERNAL_HOLD) return a signed v3.0 GovernanceEnvelope."""
        mock_symbolic_governor.validate_action = AsyncMock(
            return_value={
                "verdict": "DEFER",
                "defer_reason": "CONFIDENCE_BELOW_THRESHOLD",
                "defer_token": "defer-001",
                "violations": ["low confidence"],
                "tiers_passed": ["ftra", "stpa", "opa"],
                "latency_ms": 2.0,
            }
        )

        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        assert resp.status_code == 200
        data = resp.json()

        assert data.get("envelope_version") == "3.0"
        assert data.get("envelope_type") == "cage_governance_decision"
        assert "schema_version" not in data
        assert data["payload"]["verdict"] == "DEFER"
        assert data["payload"]["defer_token"] == "defer-001"
        assert data["governance_context"]["tiers_passed"] == ["ftra", "stpa", "opa"]

    def test_require_approval_verdict_returns_canonical_envelope(
        self, client, mock_symbolic_governor
    ):
        """REQUIRE_APPROVAL verdicts return a signed v3.0 GovernanceEnvelope."""
        mock_symbolic_governor.validate_action = AsyncMock(
            return_value={
                "verdict": "REQUIRE_APPROVAL",
                "deferred_id": "defer-hitl-001",
                "violations": ["[CTRL_OPA_005] Trade requires human approval"],
                "tiers_passed": ["ftra", "stpa"],
                "latency_ms": 2.0,
            }
        )

        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        assert resp.status_code == 200
        data = resp.json()

        assert data.get("envelope_version") == "3.0"
        assert data["payload"]["verdict"] == "REQUIRE_APPROVAL"
        assert data["payload"]["deferred_id"] == "defer-hitl-001"
        assert data["governance_context"]["tiers_passed"] == ["ftra", "stpa"]

    def test_external_attestations_preserved_in_envelope(
        self, client, mock_symbolic_governor
    ):
        """External attestations are embedded at top-level without payload duplication."""
        mock_symbolic_governor.validate_action = AsyncMock(
            return_value={
                "verdict": "ALLOW",
                "violations": [],
                "latency_ms": 1.5,
                "tiers_passed": ["stpa", "cbf", "opa"],
                "external_attestations": [
                    {
                        "type": "EXTERNAL_PROVIDER_APPROVAL",
                        "status": "VERIFIED",
                        "receipt_id": "ext-001",
                        "attested_at": "2026-09-13T20:00:00Z",
                        "provider_name": "provider_01",
                    }
                ],
            }
        )

        resp = client.post(
            "/validate-action",
            json={"action": "execute_trade", "params": {"amount": 100}},
        )

        data = resp.json()

        # External attestations should be present at top level, not duplicated in payload
        attestations = data.get("external_attestations", [])
        assert len(attestations) > 0
        assert attestations[0]["type"] == "EXTERNAL_PROVIDER_APPROVAL"
        assert attestations[0]["status"] == "VERIFIED"
        assert "external_attestations" not in data["payload"]
