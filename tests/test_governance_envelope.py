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

"""Unit tests for CAGE Governance Envelope Builder (v2.0 wire format).

This test module covers the de-branded GovernanceEnvelope and
GovernanceEnvelopeBuilder classes with the v2.0 wire format:
- envelope_version: "2.0"
- envelope_type values: "cage_*" prefix
- envelope_id prefix: "cage-"

For backward compatibility tests with the deprecated AGW* aliases,
see test_agw_envelope.py.
"""

import base64
import hashlib
import json
import time
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

pytestmark = [pytest.mark.unit, pytest.mark.local]


# ---------------------------------------------------------------------------
# Test Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def ec_key_pair():
    """Generate an EC P-256 key pair for testing."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_key, public_pem


@pytest.fixture
def sample_governance_result():
    """Sample governance result payload."""
    return {
        "verdict": "APPROVED",
        "tiers": {
            "stpa": {"status": "pass"},
            "cbf": {"status": "pass"},
            "opa": {"status": "pass"},
        },
        "confidence": 0.95,
    }


@pytest.fixture
def sample_params():
    """Sample action parameters."""
    return {
        "symbol": "AAPL",
        "amount": 1000.0,
        "order_type": "market",
    }


# ---------------------------------------------------------------------------
# Tests for GovernanceEnvelope dataclass
# ---------------------------------------------------------------------------


class TestGovernanceEnvelope:
    """Tests for the GovernanceEnvelope dataclass."""

    def test_envelope_to_dict(self, sample_governance_result, sample_params):
        """Test envelope serialization to dictionary."""
        from src.gateway.governance.governance_envelope import (
            GovernanceContext,
            GovernanceEnvelope,
            IssuerMetadata,
            SubjectMetadata,
        )

        envelope = GovernanceEnvelope(
            envelope_version="2.0",
            envelope_type="cage_governance_decision",
            envelope_id="cage-test123",
            issued_at="2026-08-21T12:00:00.000Z",
            expires_at="2026-08-21T12:05:00.000Z",
            issuer=IssuerMetadata(
                service="test-gateway",
                instance_id="test-instance",
                region="us-central1",
            ),
            subject=SubjectMetadata(
                action="execute_trade",
                action_hash="sha256:abc123",
                agent_id="advisor-v1",
            ),
            governance_context=GovernanceContext(
                policy_version="sha256:policy123",
                tiers_passed=["stpa", "cbf", "opa"],
                deployment_region="US_FED",
            ),
            payload=sample_governance_result,
            signature=None,
        )

        result = envelope.to_dict()

        assert result["envelope_version"] == "2.0"
        assert result["envelope_type"] == "cage_governance_decision"
        assert result["envelope_id"] == "cage-test123"
        assert result["issuer"]["service"] == "test-gateway"
        assert result["subject"]["action"] == "execute_trade"
        assert "record_hash" not in result["subject"]
        assert result["governance_context"]["tiers_passed"] == ["stpa", "cbf", "opa"]
        assert "controls_satisfied" not in result["governance_context"]
        assert result["payload"] == sample_governance_result
        assert "signature" not in result  # No signature attached

    def test_envelope_canonical_bytes(self, sample_governance_result):
        """Test envelope serialization to RFC 8785 canonical bytes."""
        from src.gateway.governance.governance_envelope import (
            GovernanceContext,
            GovernanceEnvelope,
            IssuerMetadata,
            SubjectMetadata,
        )

        envelope = GovernanceEnvelope(
            envelope_version="2.0",
            envelope_type="cage_governance_decision",
            envelope_id="cage-test123",
            issued_at="2026-08-21T12:00:00.000Z",
            expires_at="2026-08-21T12:05:00.000Z",
            issuer=IssuerMetadata(),
            subject=SubjectMetadata(action="test", action_hash="sha256:test"),
            governance_context=GovernanceContext(policy_version="sha256:test"),
            payload=sample_governance_result,
        )

        canonical = envelope.to_canonical_bytes()

        assert isinstance(canonical, bytes)
        # Verify it's valid JSON
        parsed = json.loads(canonical)
        assert parsed["envelope_version"] == "2.0"

    def test_envelope_digest_is_deterministic(self, sample_governance_result):
        """Test that envelope digest is deterministic."""
        from src.gateway.governance.governance_envelope import (
            GovernanceContext,
            GovernanceEnvelope,
            IssuerMetadata,
            SubjectMetadata,
        )

        envelope1 = GovernanceEnvelope(
            envelope_version="2.0",
            envelope_type="cage_governance_decision",
            envelope_id="cage-test123",
            issued_at="2026-08-21T12:00:00.000Z",
            expires_at="2026-08-21T12:05:00.000Z",
            issuer=IssuerMetadata(service="test", instance_id="test", region="test"),
            subject=SubjectMetadata(action="test", action_hash="sha256:test"),
            governance_context=GovernanceContext(policy_version="sha256:test"),
            payload=sample_governance_result,
        )

        envelope2 = GovernanceEnvelope(
            envelope_version="2.0",
            envelope_type="cage_governance_decision",
            envelope_id="cage-test123",
            issued_at="2026-08-21T12:00:00.000Z",
            expires_at="2026-08-21T12:05:00.000Z",
            issuer=IssuerMetadata(service="test", instance_id="test", region="test"),
            subject=SubjectMetadata(action="test", action_hash="sha256:test"),
            governance_context=GovernanceContext(policy_version="sha256:test"),
            payload=sample_governance_result,
        )

        assert envelope1.compute_digest() == envelope2.compute_digest()
        assert envelope1.compute_digest_hex() == envelope2.compute_digest_hex()


# ---------------------------------------------------------------------------
# Tests for GovernanceEnvelopeBuilder
# ---------------------------------------------------------------------------


class TestGovernanceEnvelopeBuilder:
    """Tests for the GovernanceEnvelopeBuilder class."""

    def test_build_unsigned_envelope(self, sample_governance_result, sample_params):
        """Test building an unsigned envelope."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
            agent_id="advisor-v1",
            tiers_passed=["stpa", "cbf", "opa"],
        )

        assert envelope.envelope_version == "3.0"
        assert envelope.envelope_type == "cage_governance_decision"
        assert envelope.envelope_id.startswith("cage-")
        assert envelope.subject.action == "execute_trade"
        assert envelope.subject.action_hash.startswith("sha256:")
        assert not hasattr(envelope.subject, "record_hash")
        assert envelope.subject.agent_id == "advisor-v1"
        assert envelope.governance_context.tiers_passed == ["stpa", "cbf", "opa"]
        assert not hasattr(envelope.governance_context, "controls_satisfied")
        assert envelope.governance_context.jurisdiction_disclosure is not None
        assert (
            envelope.governance_context.jurisdiction_disclosure["endorsement"][
                "legal_warranty"
            ]
            is False
        )
        assert envelope.payload == sample_governance_result
        assert envelope.signature is None

        # Wire deserialization without jurisdiction_disclosure must preserve absence (JCS parity).
        roundtrip_dict = envelope.to_dict()
        roundtrip_dict["governance_context"].pop("jurisdiction_disclosure", None)
        restored = builder._envelope_from_dict(roundtrip_dict)
        assert restored.governance_context.jurisdiction_disclosure is None
        assert "jurisdiction_disclosure" not in restored.to_dict()["governance_context"]

    def test_retired_preview_fields_rejected_at_construction(
        self, sample_governance_result, sample_params
    ):
        """EP-1: SubjectMetadata.record_hash and GovernanceContext.controls_satisfied are rejected."""
        from src.gateway.governance.governance_envelope import (
            GovernanceContext,
            GovernanceEnvelopeBuilder,
            SubjectMetadata,
        )

        with pytest.raises(TypeError, match="record_hash"):
            SubjectMetadata(
                action="execute_trade",
                action_hash="sha256:abc",
                record_hash="sha256:dead",  # type: ignore[call-arg]
            )

        with pytest.raises(TypeError, match="controls_satisfied"):
            GovernanceContext(
                policy_version="sha256:pol",
                controls_satisfied=["AU-10"],  # type: ignore[call-arg]
            )

        builder = GovernanceEnvelopeBuilder()
        with pytest.raises(TypeError, match="record_hash"):
            builder.build_unsigned(
                action="execute_trade",
                params=sample_params,
                governance_result=sample_governance_result,
                record_hash="sha256:dead",  # type: ignore[call-arg]
            )
        with pytest.raises(TypeError, match="controls_satisfied"):
            builder.build_unsigned(
                action="execute_trade",
                params=sample_params,
                governance_result=sample_governance_result,
                controls_satisfied=["AU-10"],  # type: ignore[call-arg]
            )

    def test_action_hash_is_deterministic(
        self, sample_governance_result, sample_params
    ):
        """Test that action hash is deterministic for same inputs."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()

        envelope1 = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        envelope2 = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        assert envelope1.subject.action_hash == envelope2.subject.action_hash

    def test_action_hash_changes_with_params(
        self, sample_governance_result, sample_params
    ):
        """Test that action hash changes when params change."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()

        envelope1 = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        modified_params = {**sample_params, "amount": 2000.0}
        envelope2 = builder.build_unsigned(
            action="execute_trade",
            params=modified_params,
            governance_result=sample_governance_result,
        )

        assert envelope1.subject.action_hash != envelope2.subject.action_hash

    def test_attach_signature(self, sample_governance_result, sample_params):
        """Test attaching a signature to an envelope."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        # Mock signature bytes
        signature_bytes = b"mock_signature_bytes_here"
        kid = "test-key-id"
        algorithm = "ES256"

        signed = builder.attach_signature(envelope, signature_bytes, kid, algorithm)

        assert signed.signature is not None
        assert signed.signature.kid == kid
        assert signed.signature.algorithm == algorithm
        # Signature should be base64url encoded
        decoded = base64.urlsafe_b64decode(signed.signature.value + "==")
        assert decoded == signature_bytes

    def test_envelope_ttl(self, sample_governance_result, sample_params):
        """Test that envelope TTL is applied correctly."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder(ttl_s=60)  # 60 seconds
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        # Parse timestamps
        issued = datetime.fromisoformat(envelope.issued_at.replace("Z", "+00:00"))
        expires = datetime.fromisoformat(envelope.expires_at.replace("Z", "+00:00"))

        # TTL should be approximately 60 seconds
        delta = (expires - issued).total_seconds()
        assert 59 <= delta <= 61  # Allow 1 second tolerance

    def test_envelope_from_dict(self, sample_governance_result, sample_params):
        """Test reconstructing envelope from dictionary."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        original = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        # Convert to dict and back
        original_dict = original.to_dict()
        reconstructed = builder._envelope_from_dict(original_dict)

        assert reconstructed.envelope_version == original.envelope_version
        assert reconstructed.envelope_id == original.envelope_id
        assert reconstructed.subject.action == original.subject.action
        assert reconstructed.subject.action_hash == original.subject.action_hash


# ---------------------------------------------------------------------------
# Tests for envelope signing and verification
# ---------------------------------------------------------------------------


class TestEnvelopeSigningVerification:
    """Tests for envelope signing and verification with real keys."""

    def test_sign_and_verify_ec_key(
        self, ec_key_pair, sample_governance_result, sample_params
    ):
        """Test signing and verifying with EC key."""
        from cryptography.hazmat.primitives.asymmetric import utils

        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder
        from src.gateway.governance.jwks import JWKSet, pem_to_jwk

        private_key, _, public_pem = ec_key_pair

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        # Sign the envelope manually - use Prehashed since digest is already SHA256
        digest = envelope.compute_digest()
        signature_der = private_key.sign(
            digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )

        # Get kid from JWK
        jwk = pem_to_jwk(public_pem)
        kid = jwk["kid"]

        signed = builder.attach_signature(envelope, signature_der, kid, "ES256")

        # Create a JWKSet with the public key
        jwks = JWKSet()
        jwks.add_key(public_pem)

        # Verify - patch at the source module where get_jwks is defined
        with patch("src.gateway.governance.jwks.get_jwks", return_value=jwks):
            result = builder.verify(signed)

        assert result is True

    def test_verify_fails_with_wrong_key(
        self, ec_key_pair, sample_governance_result, sample_params
    ):
        """Test verification fails with wrong key."""
        from cryptography.hazmat.primitives.asymmetric import utils

        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder
        from src.gateway.governance.jwks import JWKSet, pem_to_jwk

        private_key, _, public_pem = ec_key_pair

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        # Sign with the correct key - use Prehashed since digest is already SHA256
        digest = envelope.compute_digest()
        signature_der = private_key.sign(
            digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )

        jwk = pem_to_jwk(public_pem)
        kid = jwk["kid"]

        signed = builder.attach_signature(envelope, signature_der, kid, "ES256")

        # Create a JWKSet with a DIFFERENT key
        different_private = ec.generate_private_key(ec.SECP256R1())
        different_pem = different_private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        jwks = JWKSet()
        jwks.add_key(different_pem, kid=kid)  # Same kid, different key

        # Verification should fail - patch at the source module
        with patch("src.gateway.governance.jwks.get_jwks", return_value=jwks):
            result = builder.verify(signed)

        assert result is False

    def test_verify_fails_with_tampered_payload(
        self, ec_key_pair, sample_governance_result, sample_params
    ):
        """Test verification fails when payload is tampered."""
        from cryptography.hazmat.primitives.asymmetric import utils

        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder
        from src.gateway.governance.jwks import JWKSet, pem_to_jwk

        private_key, _, public_pem = ec_key_pair

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        # Sign the envelope - use Prehashed since digest is already SHA256
        digest = envelope.compute_digest()
        signature_der = private_key.sign(
            digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )

        jwk = pem_to_jwk(public_pem)
        kid = jwk["kid"]

        signed = builder.attach_signature(envelope, signature_der, kid, "ES256")

        # Tamper with the payload
        signed.payload["verdict"] = "DENIED"

        # Create a JWKSet with the public key
        jwks = JWKSet()
        jwks.add_key(public_pem)

        # Verification should fail - patch at the source module
        with patch("src.gateway.governance.jwks.get_jwks", return_value=jwks):
            result = builder.verify(signed)

        assert result is False

    def test_verify_unsigned_envelope(self, sample_governance_result, sample_params):
        """Test verification of unsigned envelope fails."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        result = builder.verify(envelope)

        assert result is False


# ---------------------------------------------------------------------------
# Tests for convenience functions
# ---------------------------------------------------------------------------


class TestConvenienceFunctions:
    """Tests for module-level convenience functions."""

    def test_create_envelope_builder(self):
        """Test create_envelope_builder factory function."""
        from src.gateway.governance.governance_envelope import (
            IssuerMetadata,
            create_envelope_builder,
        )

        # Default builder
        builder1 = create_envelope_builder()
        assert builder1._ttl_s == 300  # Default TTL

        # Custom builder
        custom_issuer = IssuerMetadata(
            service="custom-gateway",
            instance_id="custom-instance",
            region="eu-west-1",
        )
        builder2 = create_envelope_builder(issuer=custom_issuer, ttl_s=600)
        assert builder2._issuer.service == "custom-gateway"
        assert builder2._ttl_s == 600

    @pytest.mark.asyncio
    async def test_build_governance_envelope_no_kms(
        self, sample_governance_result, sample_params
    ):
        """Test build_governance_envelope without KMS."""
        from src.gateway.governance.governance_envelope import build_governance_envelope

        # Mock KMS signer as inactive - patch at the source module
        mock_signer = MagicMock()
        mock_signer.kms_active = False

        with patch(
            "src.gateway.governance.kms_signer.get_governance_signer",
            return_value=mock_signer,
        ):
            envelope = await build_governance_envelope(
                action="execute_trade",
                params=sample_params,
                governance_result=sample_governance_result,
            )

        assert envelope.envelope_type == "cage_governance_decision"
        assert envelope.subject.action == "execute_trade"
        assert envelope.signature is None  # No signature without KMS


# ---------------------------------------------------------------------------
# Tests for envelope types
# ---------------------------------------------------------------------------


class TestEnvelopeTypes:
    """Tests for different envelope types."""

    def test_evidence_record_type(self, sample_governance_result, sample_params):
        """Test creating an evidence record envelope."""
        from src.gateway.governance.governance_envelope import (
            EnvelopeType,
            GovernanceEnvelopeBuilder,
        )

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="store_evidence",
            params=sample_params,
            governance_result=sample_governance_result,
            envelope_type=EnvelopeType.EVIDENCE_RECORD,
        )

        assert envelope.envelope_type == "cage_evidence_record"

    def test_policy_attestation_type(self, sample_governance_result, sample_params):
        """Test creating a policy attestation envelope."""
        from src.gateway.governance.governance_envelope import (
            EnvelopeType,
            GovernanceEnvelopeBuilder,
        )

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="attest_policy",
            params=sample_params,
            governance_result=sample_governance_result,
            envelope_type=EnvelopeType.POLICY_ATTESTATION,
        )

        assert envelope.envelope_type == "cage_policy_attestation"

    def test_audit_checkpoint_type(self, sample_governance_result, sample_params):
        """Test creating an audit checkpoint envelope."""
        from src.gateway.governance.governance_envelope import (
            EnvelopeType,
            GovernanceEnvelopeBuilder,
        )

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="checkpoint",
            params=sample_params,
            governance_result=sample_governance_result,
            envelope_type=EnvelopeType.AUDIT_CHECKPOINT,
        )

        assert envelope.envelope_type == "cage_audit_checkpoint"


# ---------------------------------------------------------------------------
# Tests for v2.0 wire format changes
# ---------------------------------------------------------------------------


class TestWireFormatV2:
    """Tests verifying the v2.0 wire format changes."""

    def test_envelope_version_is_3_0(self, sample_governance_result, sample_params):
        """Verify envelope_version is now 3.0."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        assert envelope.envelope_version == "3.0"

    def test_envelope_type_uses_cage_prefix(
        self, sample_governance_result, sample_params
    ):
        """Verify envelope_type uses 'cage_' prefix instead of 'agw_'."""
        from src.gateway.governance.governance_envelope import (
            EnvelopeType,
            GovernanceEnvelopeBuilder,
        )

        builder = GovernanceEnvelopeBuilder()

        # Test all envelope types have cage_ prefix
        for etype in EnvelopeType:
            envelope = builder.build_unsigned(
                action="test",
                params=sample_params,
                governance_result=sample_governance_result,
                envelope_type=etype,
            )
            assert envelope.envelope_type.startswith("cage_"), (
                f"Expected cage_ prefix for {etype}"
            )
            assert not envelope.envelope_type.startswith("agw_"), (
                f"Should not have agw_ prefix for {etype}"
            )

    def test_envelope_id_uses_cage_prefix(
        self, sample_governance_result, sample_params
    ):
        """Verify envelope_id uses 'cage-' prefix instead of 'agw-'."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        assert envelope.envelope_id.startswith("cage-"), (
            f"Expected cage- prefix, got {envelope.envelope_id}"
        )
        assert not envelope.envelope_id.startswith("agw-"), (
            "Should not have agw- prefix"
        )

    def test_enum_values_use_cage_prefix(self):
        """Verify EnvelopeType enum values use 'cage_' prefix."""
        from src.gateway.governance.governance_envelope import EnvelopeType

        assert EnvelopeType.GOVERNANCE_DECISION.value == "cage_governance_decision"
        assert EnvelopeType.EVIDENCE_RECORD.value == "cage_evidence_record"
        assert EnvelopeType.POLICY_ATTESTATION.value == "cage_policy_attestation"
        assert EnvelopeType.AUDIT_CHECKPOINT.value == "cage_audit_checkpoint"


# ---------------------------------------------------------------------------
# Tests for External Attestations (v2.1)
# ---------------------------------------------------------------------------


class TestExternalAttestations:
    """Tests verifying the external_attestations[] envelope extension."""

    def test_attestation_status_enum(self):
        """Verify AttestationStatus enum values."""
        from src.gateway.governance.governance_envelope import AttestationStatus

        assert AttestationStatus.VERIFIED.value == "VERIFIED"
        assert AttestationStatus.DENIED.value == "DENIED"
        assert AttestationStatus.STALE.value == "STALE"
        assert AttestationStatus.DRIFT_DETECTED.value == "DRIFT_DETECTED"
        assert AttestationStatus.ERROR.value == "ERROR"

    def test_external_attestation_to_dict(self):
        """Verify ExternalAttestation serializes properly with flattened metadata."""
        from src.gateway.governance.governance_envelope import (
            AttestationStatus,
            ExternalAttestation,
        )

        att = ExternalAttestation(
            attestation_type="BLUEPRINT",
            status=AttestationStatus.VERIFIED.value,
            receipt_id="provider-05-receipt-001",
            attested_at="2026-08-21T12:00:00.000Z",
            provider_name="test-provider",
            metadata={
                "threshold_id": "THR-FIN-006",
                "ao_signature_hash": "sha256:fedcba",
            },
        )

        d = att.to_dict()
        assert d["type"] == "BLUEPRINT"
        assert d["status"] == "VERIFIED"
        assert d["receipt_id"] == "provider-05-receipt-001"
        assert d["attested_at"] == "2026-08-21T12:00:00.000Z"
        assert d["threshold_id"] == "THR-FIN-006"
        assert d["ao_signature_hash"] == "sha256:fedcba"

    def test_envelope_to_dict_omits_empty_attestations(
        self, sample_governance_result, sample_params
    ):
        """Verify to_dict() omits external_attestations key when list is empty (backward compat)."""
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        d = envelope.to_dict()
        assert "external_attestations" not in d

    def test_envelope_to_dict_includes_populated_attestations(
        self, sample_governance_result, sample_params
    ):
        """Verify to_dict() includes external_attestations when present."""
        from src.gateway.governance.governance_envelope import (
            AttestationStatus,
            ExternalAttestation,
            GovernanceEnvelopeBuilder,
        )

        att = ExternalAttestation(
            attestation_type="KEY",
            status=AttestationStatus.VERIFIED.value,
            receipt_id="provider-05-key-123",
            attested_at="2026-08-21T12:00:00.000Z",
            provider_name="test-provider",
            metadata={"ca_fingerprint": "sha256:abcd"},
        )

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
            external_attestations=[att],
        )

        d = envelope.to_dict()
        assert "external_attestations" in d
        assert len(d["external_attestations"]) == 1
        assert d["external_attestations"][0]["type"] == "KEY"
        assert d["external_attestations"][0]["ca_fingerprint"] == "sha256:abcd"

    def test_attestations_participate_in_digest_and_tamper_evidence(
        self, sample_governance_result, sample_params
    ):
        """Verify mutating an attestation field changes the computed digest."""
        from src.gateway.governance.governance_envelope import (
            AttestationStatus,
            ExternalAttestation,
            GovernanceEnvelopeBuilder,
        )

        builder = GovernanceEnvelopeBuilder()

        att1 = ExternalAttestation(
            attestation_type="BLUEPRINT",
            status=AttestationStatus.VERIFIED.value,
            receipt_id="receipt-1",
            attested_at="2026-08-21T12:00:00.000Z",
            provider_name="test-provider",
        )
        env1 = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
            external_attestations=[att1],
        )
        digest1 = env1.compute_digest()

        # Same envelope structure without attestations has different digest
        env_no_att = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
            external_attestations=[],
        )
        # Ensure identical IDs/timestamps for comparison
        env_no_att.envelope_id = env1.envelope_id
        env_no_att.issued_at = env1.issued_at
        env_no_att.expires_at = env1.expires_at
        assert env_no_att.compute_digest() != digest1

        # Mutated attestation receipt_id changes digest
        att2 = ExternalAttestation(
            attestation_type="BLUEPRINT",
            status=AttestationStatus.VERIFIED.value,
            receipt_id="receipt-TAMPERED",
            attested_at="2026-08-21T12:00:00.000Z",
            provider_name="test-provider",
        )
        env2 = builder.build_unsigned(
            action="test",
            params=sample_params,
            governance_result=sample_governance_result,
            external_attestations=[att2],
        )
        env2.envelope_id = env1.envelope_id
        env2.issued_at = env1.issued_at
        env2.expires_at = env1.expires_at
        assert env2.compute_digest() != digest1

    def test_envelope_from_dict_roundtrip_with_attestations(
        self, sample_governance_result, sample_params
    ):
        """Verify _envelope_from_dict deserializes external_attestations correctly."""
        from src.gateway.governance.governance_envelope import (
            AttestationStatus,
            ExternalAttestation,
            GovernanceEnvelopeBuilder,
        )

        att = ExternalAttestation(
            attestation_type="PHYSICS",
            status=AttestationStatus.VERIFIED.value,
            receipt_id="receipt-phys-99",
            attested_at="2026-08-21T12:00:00.000Z",
            provider_name="test-provider",
            metadata={"node_id": "gke-node-1", "freshness_seconds": 15},
        )

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_transfer",
            params=sample_params,
            governance_result=sample_governance_result,
            external_attestations=[att],
        )

        serialized = envelope.to_dict()
        reconstructed = builder._envelope_from_dict(serialized)

        assert reconstructed.envelope_version == "3.0"
        assert len(reconstructed.external_attestations) == 1
        recon_att = reconstructed.external_attestations[0]
        assert recon_att.attestation_type == "PHYSICS"
        assert recon_att.status == "VERIFIED"
        assert recon_att.receipt_id == "receipt-phys-99"
        assert recon_att.attested_at == "2026-08-21T12:00:00.000Z"
        assert recon_att.metadata["node_id"] == "gke-node-1"
        assert recon_att.metadata["freshness_seconds"] == 15
        assert reconstructed.compute_digest() == envelope.compute_digest()


class TestUnwrapGovernanceEnvelope:
    """Unit tests for the unwrap_governance_envelope client helper function."""

    def test_unwrap_v3_envelope(self, sample_governance_result, sample_params):
        """Test unwrapping a canonical v3.0 GovernanceEnvelope dictionary."""
        from src.gateway.governance.governance_envelope import (
            GovernanceEnvelopeBuilder,
            unwrap_governance_envelope,
        )

        builder = GovernanceEnvelopeBuilder()
        envelope = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        envelope_dict = envelope.to_dict(include_signature=True)
        unwrapped = unwrap_governance_envelope(envelope_dict)

        # Core payload attributes are unwrapped to top-level
        assert unwrapped["verdict"] == sample_governance_result["verdict"]
        assert unwrapped["confidence"] == sample_governance_result["confidence"]

        # Envelope provenance metadata is attached
        assert unwrapped["envelope_id"] == envelope.envelope_id
        assert unwrapped["envelope_version"] == "3.0"
        assert unwrapped["subject"]["action"] == "execute_trade"
        assert unwrapped["subject"]["consequence_ceiling"] == "LOW_INFORMATIONAL"

    def test_unwrap_legacy_flat_dict(self):
        """Test passing a flat legacy dictionary returns the dictionary unchanged."""
        from src.gateway.governance.governance_envelope import (
            unwrap_governance_envelope,
        )

        flat = {"verdict": "APPROVED", "seal": "test-seal"}
        unwrapped = unwrap_governance_envelope(flat)
        assert unwrapped == flat

    def test_nested_action_hash_parity_and_algorithm_expiry_binding(
        self, ec_key_pair, sample_governance_result
    ):
        """Nested list/dict params match routing_seal.compute_action_hash and verify binds alg + expiry."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import utils

        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder
        from src.gateway.governance.jwks import JWKSet, pem_to_jwk
        from src.gateway.governance.routing_seal import compute_action_hash

        builder = GovernanceEnvelopeBuilder()
        nested_params = {
            "legs": [{"symbol": "AAPL", "qty": 10}],
            "tags": ["urgent", "limit"],
        }
        env = builder.build_unsigned(
            action="execute_trade",
            params=nested_params,
            governance_result=sample_governance_result,
        )
        assert (
            env.subject.action_hash
            == f"sha256:{compute_action_hash('execute_trade', nested_params)}"
        )
        # Ensure structured list does not collide with stringified list representation
        stringified_env = builder.build_unsigned(
            action="execute_trade",
            params={
                "legs": str(nested_params["legs"]),
                "tags": str(nested_params["tags"]),
            },
            governance_result=sample_governance_result,
        )
        assert env.subject.action_hash != stringified_env.subject.action_hash

        private_key, _, public_pem = ec_key_pair
        digest = env.compute_digest()
        sig_der = private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        kid = pem_to_jwk(public_pem)["kid"]
        jwks = JWKSet()
        jwks.add_key(public_pem, kid=kid)

        # Algorithm mismatch (RS256 claimed on EC key) must fail closed
        wrong_alg_env = builder.attach_signature(env, sig_der, kid, "RS256")
        with patch("src.gateway.governance.jwks.get_jwks", return_value=jwks):
            assert builder.verify(wrong_alg_env) is False

        # Expired envelope must fail closed by default and pass when verify_expiry=False
        env.expires_at = "2020-01-01T00:00:00Z"
        exp_digest = env.compute_digest()
        exp_sig_der = private_key.sign(
            exp_digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
        valid_env = builder.attach_signature(env, exp_sig_der, kid, "ES256")
        with patch("src.gateway.governance.jwks.get_jwks", return_value=jwks):
            assert builder.verify(valid_env) is False
            assert builder.verify(valid_env, verify_expiry=False) is True


# ---------------------------------------------------------------------------
# subject.evaluated_action_hash (audit binding of the evaluated params)
# ---------------------------------------------------------------------------


class TestEvaluatedActionHash:
    """``subject.action_hash`` binds the request; ``evaluated_action_hash`` the evaluation."""

    def test_envelope_action_hash_is_the_seal_recipe_over_json_leaves(
        self, sample_governance_result
    ):
        from decimal import Decimal
        from types import MappingProxyType

        from src.gateway.governance.governance_envelope import (
            GovernanceEnvelopeBuilder,
            envelope_action_hash,
        )
        from src.gateway.governance.routing_seal import compute_action_hash

        params = {"symbol": "AAPL", "amount": 10.0, "legs": [{"qty": 1}]}
        expected = f"sha256:{compute_action_hash('execute_trade', params)}"

        assert envelope_action_hash("execute_trade", params) == expected
        assert envelope_action_hash("execute_trade", MappingProxyType(params)) == (
            expected
        )
        # Non-JSON-native leaves are stringified before hashing.
        assert envelope_action_hash(
            "execute_trade", {"amount": Decimal("10.5")}
        ) == envelope_action_hash("execute_trade", {"amount": "10.5"})
        # The request binding of a built envelope is the same recipe.
        env = GovernanceEnvelopeBuilder().build_unsigned(
            action="execute_trade",
            params=params,
            governance_result=sample_governance_result,
        )
        assert env.subject.action_hash == expected

    def test_subject_to_dict_omits_an_unset_evaluated_action_hash(self):
        from src.gateway.governance.governance_envelope import SubjectMetadata

        subject = SubjectMetadata(action="execute_trade", action_hash="sha256:req")

        assert subject.evaluated_action_hash is None
        assert "evaluated_action_hash" not in subject.to_dict()

    def test_subject_to_dict_emits_a_set_evaluated_action_hash(self):
        from src.gateway.governance.governance_envelope import SubjectMetadata

        subject = SubjectMetadata(
            action="execute_trade",
            action_hash="sha256:req",
            evaluated_action_hash="sha256:eval",
        )

        d = subject.to_dict()
        assert d["evaluated_action_hash"] == "sha256:eval"
        assert d["action_hash"] == "sha256:req"

    def test_builder_carries_the_evaluated_action_hash_beside_the_request_binding(
        self, sample_governance_result, sample_params
    ):
        from src.gateway.governance.governance_envelope import (
            GovernanceEnvelopeBuilder,
            envelope_action_hash,
        )

        builder = GovernanceEnvelopeBuilder()
        evaluated = envelope_action_hash(
            "execute_trade", {**sample_params, "trader_role": "junior"}
        )

        env = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
            evaluated_action_hash=evaluated,
        )
        plain = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        assert env.subject.evaluated_action_hash == evaluated
        assert env.subject.action_hash == envelope_action_hash(
            "execute_trade", sample_params
        )
        assert env.to_dict()["subject"]["evaluated_action_hash"] == evaluated
        assert "evaluated_action_hash" not in env.payload
        assert plain.subject.evaluated_action_hash is None
        assert "evaluated_action_hash" not in plain.to_dict()["subject"]

    def test_envelope_from_dict_round_trips_the_evaluated_action_hash(
        self, sample_governance_result, sample_params
    ):
        from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

        builder = GovernanceEnvelopeBuilder()
        evaluated = "sha256:" + "e" * 64
        env = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
            evaluated_action_hash=evaluated,
        )
        plain = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
        )

        reconstructed = builder._envelope_from_dict(env.to_dict())

        assert reconstructed.subject.evaluated_action_hash == evaluated
        assert reconstructed.subject.action_hash == env.subject.action_hash
        assert reconstructed.compute_digest() == env.compute_digest()
        assert (
            builder._envelope_from_dict(plain.to_dict()).subject.evaluated_action_hash
            is None
        )

    def test_signature_covers_the_evaluated_action_hash(
        self, ec_key_pair, sample_governance_result, sample_params
    ):
        """A wire envelope verifies with its evaluated hash, and only with it."""
        from cryptography.hazmat.primitives.asymmetric import utils

        from src.gateway.governance.governance_envelope import (
            GovernanceEnvelopeBuilder,
            envelope_action_hash,
        )
        from src.gateway.governance.jwks import JWKSet, pem_to_jwk

        private_key, _, public_pem = ec_key_pair
        builder = GovernanceEnvelopeBuilder()
        env = builder.build_unsigned(
            action="execute_trade",
            params=sample_params,
            governance_result=sample_governance_result,
            evaluated_action_hash=envelope_action_hash(
                "execute_trade", {**sample_params, "trader_role": "junior"}
            ),
        )
        signature_der = private_key.sign(
            env.compute_digest(), ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
        signed = builder.attach_signature(
            env, signature_der, pem_to_jwk(public_pem)["kid"], "ES256"
        )
        jwks = JWKSet()
        jwks.add_key(public_pem)

        wire = signed.to_dict(include_signature=True)
        tampered = json.loads(json.dumps(wire))
        tampered["subject"]["evaluated_action_hash"] = envelope_action_hash(
            "execute_trade", {**sample_params, "trader_role": "senior"}
        )
        stripped = json.loads(json.dumps(wire))
        del stripped["subject"]["evaluated_action_hash"]

        with patch("src.gateway.governance.jwks.get_jwks", return_value=jwks):
            assert builder.verify(wire) is True
            assert builder.verify(tampered) is False
            assert builder.verify(stripped) is False
