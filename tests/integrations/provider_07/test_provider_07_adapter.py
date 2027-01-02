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
test_provider_07_adapter.py — Provider 07 Adapter Tests
=======================================================

Comprehensive test suite for the Bayesian Causal Suitability Oracle adapter.

Tests cover:
- Protocol compliance (NormativeProvider 3-endpoint seam)
- JWKS-based Ed25519 key resolution and caching
- JCS signature verification over inference responses
- Tri-state decision mapping (ALLOW/REFUSE/ESCALATE → admitted bool)
- Token mint verification (authority_record_id required for ALLOW)
- Fail-closed semantics on HTTP errors, timeouts, signature failures, unknown kid
- Environment variable configuration via from_env()
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import src.integrations.provider_07 as provider_07_pkg
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.seams.normative import (
    EvidenceSeal,
    NormativeBaseline,
    ValidationResult,
)
from src.integrations.provider_07 import (
    NormativeProviderError,
    Provider07InferenceRequest,
    Provider07InferenceResponse,
    Provider07NormativeProvider,
    verify_inference_signature,
)
from src.integrations.trust.key_manifest import Ed25519KeyManifestClient

# Hermetic: tests provider_07 adapter with mocks, no live services
pytestmark = [pytest.mark.unit, pytest.mark.local, pytest.mark.partner]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate ephemeral Ed25519 keypair for testing."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


@pytest.fixture
def jwks_payload(
    ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
) -> dict[str, Any]:
    """Generate mock JWKS payload with valid Ed25519 public key."""
    _, public_key = ed25519_keypair

    # Serialize public key to base64url (32 bytes for Ed25519)
    public_bytes = public_key.public_bytes_raw()
    x_b64 = base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode("ascii")

    return {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "test-key-001",
                "x": x_b64,
            }
        ]
    }


@pytest.fixture
def mock_jwks_client(
    ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
) -> Ed25519KeyManifestClient:
    """Create a mock JWKS client that returns the test public key."""
    _, public_key = ed25519_keypair

    client = MagicMock(spec=Ed25519KeyManifestClient)

    async def mock_get_key(kid: str) -> Ed25519PublicKey | None:
        if kid == "test-key-001":
            return public_key
        return None

    client.get_key = mock_get_key
    return client


def sign_response(
    payload: dict[str, Any],
    private_key: Ed25519PrivateKey,
    kid: str = "test-key-001",
) -> dict[str, Any]:
    """Generate a canonically signed Provider 07 response payload."""
    # Add kid first (will be part of signed content)
    payload_with_kid = {**payload, "kid": kid}

    # Create canonical copy omitting signature field
    canonical_payload = {k: v for k, v in payload_with_kid.items() if k != "signature"}

    # Canonicalize via JCS
    canonical_bytes = jcs_canonicalize_plan(canonical_payload)

    # Sign with Ed25519
    signature_bytes = private_key.sign(canonical_bytes)
    signature_b64 = (
        base64.urlsafe_b64encode(signature_bytes).rstrip(b"=").decode("ascii")
    )

    # Return payload with kid and signature
    return {
        **payload_with_kid,
        "signature": signature_b64,
    }


@pytest.fixture
def valid_request_payload() -> dict[str, Any]:
    """Create a complete valid Provider07InferenceRequest payload."""
    return {
        "scenario_id": "test-scenario-123",
        "action": "rebalance_portfolio",
        "target": "urn:portfolio:client-456",
        "actor_id": "urn:agent:advisor-789",
        "portfolio_vector": {"bonds": 0.6, "stocks": 0.4},
        "proposed_trade": {
            "asset": "VANGUARD_TOTAL_BOND_INDEX",
            "side": "BUY",
            "amount": 10000.0,
            "currency": "USD",
        },
        "client_profile": {
            "risk_tolerance": "CONSERVATIVE",
            "investment_horizon_years": 10,
            "liquidity_need": "MEDIUM",
        },
        "market_volatility_index": 0.15,
        "context": {},
    }


@pytest.fixture
def adapter(mock_jwks_client: Ed25519KeyManifestClient) -> Provider07NormativeProvider:
    """Create adapter instance with mock JWKS client."""
    return Provider07NormativeProvider(
        endpoint="http://localhost:8087",
        api_key="test-api-key",
        timeout_seconds=5.0,
        jwks_client=mock_jwks_client,
    )


def _mock_http_response(json_data: dict[str, Any], status_code: int = 200) -> MagicMock:
    """Create a mock httpx response."""
    mock = MagicMock()
    mock.json.return_value = json_data
    mock.raise_for_status = MagicMock()
    if status_code >= 400:
        import httpx

        mock.raise_for_status.side_effect = httpx.HTTPStatusError(
            f"HTTP {status_code}",
            request=MagicMock(),
            response=MagicMock(status_code=status_code),
        )
    mock.status_code = status_code
    return mock


# ---------------------------------------------------------------------------
# Protocol Compliance Tests
# ---------------------------------------------------------------------------


class TestProtocolCompliance:
    """Tests for NormativeProvider protocol compliance."""

    @pytest.mark.asyncio
    async def test_fetch_baseline_success(
        self,
        adapter: Provider07NormativeProvider,
    ) -> None:
        """fetch_baseline returns NormativeBaseline with regional rules."""
        mock_response = _mock_http_response(
            {
                "region": "us-east-1",
                "rules": [
                    {
                        "rule_id": "SEC_REG_BI_2019",
                        "description": "SEC Regulation Best Interest",
                        "threshold": 0.85,
                    }
                ],
                "baseline_hash": "sha256-abc123",
                "issued_at": 1234567890,
            }
        )

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.get.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.fetch_baseline("us-east-1")

        assert isinstance(result, NormativeBaseline)
        assert result.region == "us-east-1"
        assert result.is_valid
        assert "rules" in result.profile
        assert len(result.profile["rules"]) == 1
        assert result.profile["rules"][0]["rule_id"] == "SEC_REG_BI_2019"
        assert result.error is None

    @pytest.mark.asyncio
    async def test_fetch_baseline_http_error(
        self,
        adapter: Provider07NormativeProvider,
    ) -> None:
        """fetch_baseline fails closed on HTTP error."""
        mock_response = _mock_http_response({}, status_code=500)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.get.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.fetch_baseline("us-east-1")

        assert isinstance(result, NormativeBaseline)
        assert not result.is_valid
        assert result.error is not None
        assert "HTTP error" in result.error


# ---------------------------------------------------------------------------
# Tri-State Decision Mapping Tests
# ---------------------------------------------------------------------------


class TestTriStateDecisionMapping:
    """Tests for ALLOW/REFUSE/ESCALATE → admitted bool mapping."""

    @pytest.mark.asyncio
    async def test_validate_fria_allow_success(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """ALLOW with valid signature and authority_record_id → admitted=True."""
        private_key, _ = ed25519_keypair

        # Create unsigned response payload
        unsigned_payload = {
            "decision": "ALLOW",
            "confidence_score": 0.96,
            "posterior_risk_score": 0.08,
            "marginal_probabilities": {"drawdown_gt_15pct": 0.05},
            "utility_rankings": [],
            "authority_record_id": "auth-token-12345",
            "findings": [],
        }

        # Sign the response
        signed_response = sign_response(unsigned_payload, private_key)
        mock_response = _mock_http_response(signed_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            request_payload = {
                "scenario_id": "test-123",
                "action": "rebalance_portfolio",
                "target": "urn:portfolio:client-456",
                "actor_id": "urn:agent:advisor-789",
                "portfolio_vector": {"bonds": 0.6, "stocks": 0.4},
                "proposed_trade": {
                    "asset": "VANGUARD_TOTAL_BOND_INDEX",
                    "side": "BUY",
                    "amount": 10000.0,
                    "currency": "USD",
                },
                "client_profile": {
                    "risk_tolerance": "CONSERVATIVE",
                    "investment_horizon_years": 10,
                    "liquidity_need": "MEDIUM",
                },
                "market_volatility_index": 0.15,
            }

            result = await adapter.validate_fria(request_payload)

        assert isinstance(result, ValidationResult)
        assert result.admitted is True
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_ALLOW"
        assert result.findings[0]["authority_record_id"] == "auth-token-12345"
        assert result.error is None

    @pytest.mark.asyncio
    async def test_validate_fria_allow_missing_authority_record_id(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """ALLOW without authority_record_id fails closed → admitted=False."""
        private_key, _ = ed25519_keypair

        unsigned_payload = {
            "decision": "ALLOW",
            "confidence_score": 0.96,
            "posterior_risk_score": 0.08,
            "marginal_probabilities": {},
            "utility_rankings": [],
            "authority_record_id": None,  # Missing token mint proof!
            "findings": [],
        }

        signed_response = sign_response(unsigned_payload, private_key)
        mock_response = _mock_http_response(signed_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "TOKEN_MINT_FAILED"

    @pytest.mark.asyncio
    async def test_validate_fria_refuse(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """REFUSE decision → admitted=False with PROVIDER_07_UNSUITABLE."""
        private_key, _ = ed25519_keypair

        unsigned_payload = {
            "decision": "REFUSE",
            "confidence_score": 0.92,
            "posterior_risk_score": 0.78,
            "marginal_probabilities": {"drawdown_gt_15pct": 0.82},
            "utility_rankings": [],
            "authority_record_id": None,
            "findings": [],
        }

        signed_response = sign_response(unsigned_payload, private_key)
        mock_response = _mock_http_response(signed_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_UNSUITABLE"
        assert result.findings[0]["posterior_risk_score"] == 0.78

    @pytest.mark.asyncio
    async def test_validate_fria_escalate(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """ESCALATE decision → admitted=False, needs_human_review=True."""
        private_key, _ = ed25519_keypair

        unsigned_payload = {
            "decision": "ESCALATE",
            "confidence_score": 0.68,
            "posterior_risk_score": 0.55,
            "marginal_probabilities": {"regulatory_ambiguity": 0.91},
            "utility_rankings": [],
            "authority_record_id": None,
            "findings": [],
        }

        signed_response = sign_response(unsigned_payload, private_key)
        mock_response = _mock_http_response(signed_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_ESCALATE"
        assert result.findings[0]["needs_human_review"] is True
        assert result.findings[0]["posterior_risk_score"] == 0.55


# ---------------------------------------------------------------------------
# Signature Verification Tests
# ---------------------------------------------------------------------------


class TestSignatureVerification:
    """Tests for Ed25519 JCS signature verification."""

    @pytest.mark.asyncio
    async def test_validate_fria_unknown_kid(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Unknown kid not in JWKS → admitted=False, PROVIDER_07_UNKNOWN_KEY."""
        private_key, _ = ed25519_keypair

        unsigned_payload = {
            "decision": "ALLOW",
            "confidence_score": 0.96,
            "posterior_risk_score": 0.08,
            "marginal_probabilities": {},
            "utility_rankings": [],
            "authority_record_id": "should-not-matter",
            "findings": [],
        }

        # Sign with unknown kid
        signed_response = sign_response(
            unsigned_payload, private_key, kid="unknown-key-999"
        )
        mock_response = _mock_http_response(signed_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_UNKNOWN_KEY"

    @pytest.mark.asyncio
    async def test_validate_fria_invalid_signature(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Signature verification failure → admitted=False, PROVIDER_07_SIGNATURE_INVALID."""
        private_key, _ = ed25519_keypair

        unsigned_payload = {
            "decision": "ALLOW",
            "confidence_score": 0.96,
            "posterior_risk_score": 0.08,
            "marginal_probabilities": {},
            "utility_rankings": [],
            "authority_record_id": "auth-token-123",
            "findings": [],
        }

        signed_response = sign_response(unsigned_payload, private_key)

        # Corrupt the signature
        signed_response["signature"] = (
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )

        mock_response = _mock_http_response(signed_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_SIGNATURE_INVALID"


# ---------------------------------------------------------------------------
# Fail-Closed Error Handling Tests
# ---------------------------------------------------------------------------


class TestFailClosedSemantics:
    """Tests for fail-closed behavior on HTTP errors and timeouts."""

    @pytest.mark.asyncio
    async def test_validate_fria_http_500_fail_closed(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
    ) -> None:
        """HTTP 500 server error → admitted=False, PROVIDER_07_HTTP_ERROR."""
        mock_response = _mock_http_response({}, status_code=500)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_HTTP_ERROR"

    @pytest.mark.asyncio
    async def test_validate_fria_timeout_fail_closed(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
    ) -> None:
        """Request timeout → admitted=False."""
        import httpx

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.side_effect = httpx.TimeoutException("Timeout")
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_HTTP_ERROR"


# ---------------------------------------------------------------------------
# Evidence Submission Tests
# ---------------------------------------------------------------------------


class TestEvidenceSubmission:
    """Tests for submit_evidence() audit trail submission."""

    @pytest.mark.asyncio
    async def test_submit_evidence_success(
        self,
        adapter: Provider07NormativeProvider,
    ) -> None:
        """submit_evidence returns EvidenceSeal with seal_hash for numeric UNIX timestamp."""
        mock_response = _mock_http_response(
            {
                "thread_id": "thread-123",
                "seal_hash": "sha256-seal-abc",
                "timestamp": 1234567890.5,
            }
        )

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.submit_evidence("thread-123", "evidence-hash-xyz")

        assert isinstance(result, EvidenceSeal)
        assert result.thread_id == "thread-123"
        assert result.seal_hash == "sha256-seal-abc"
        assert result.sealed_at == pytest.approx(1234567890.5)
        assert result.error is None

    @pytest.mark.asyncio
    async def test_submit_evidence_iso8601_timestamp_and_idempotent_replay(
        self,
        adapter: Provider07NormativeProvider,
    ) -> None:
        """submit_evidence parses Step 3 ISO-8601 UTC timestamp and preserves idempotent replay semantics."""
        mock_response = _mock_http_response(
            {
                "thread_id": "cage-step3-test-54f91ac9",
                "seal_hash": "8a767c9834e3b67fa357da1ba7faae50eb71a60b2f9ff104e4420817e128b24f",
                "timestamp": "2026-10-11T17:46:10.883Z",
            }
        )

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            seal_1 = await adapter.submit_evidence(
                "cage-step3-test-54f91ac9",
                "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
            seal_2 = await adapter.submit_evidence(
                "cage-step3-test-54f91ac9",
                "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )

        assert seal_1.error is None
        assert (
            seal_1.seal_hash
            == "8a767c9834e3b67fa357da1ba7faae50eb71a60b2f9ff104e4420817e128b24f"
        )
        assert seal_1.sealed_at == pytest.approx(1791740770.883)
        assert seal_2.error is None
        assert seal_2.seal_hash == seal_1.seal_hash
        assert seal_2.sealed_at == seal_1.sealed_at

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_payload",
        [
            {"thread_id": "thread-123", "seal_hash": "", "timestamp": 1234567890},
            {
                "thread_id": "wrong-thread",
                "seal_hash": "abc123",
                "timestamp": "2026-10-11T17:46:10.883Z",
            },
            {
                "thread_id": "thread-123",
                "seal_hash": "abc123",
                "timestamp": "not-a-timestamp",
            },
        ],
    )
    async def test_submit_evidence_malformed_response_fails_closed(
        self,
        adapter: Provider07NormativeProvider,
        bad_payload: dict[str, Any],
    ) -> None:
        """submit_evidence fails closed (empty seal_hash + error populated) on empty seal_hash, mismatched thread_id, or invalid timestamp."""
        mock_response = _mock_http_response(bad_payload)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.submit_evidence("thread-123", "evidence-hash-xyz")

        assert result.seal_hash == ""
        assert result.error is not None


# ---------------------------------------------------------------------------
# Environment Variable Configuration Tests
# ---------------------------------------------------------------------------


class TestEnvironmentConfiguration:
    """Tests for from_env() constructor."""

    def test_from_env_instantiation(self) -> None:
        """from_env() reads PROVIDER_07_* environment variables."""
        env_vars = {
            "PROVIDER_07_ENDPOINT": "http://provider07.example.com",
            "PROVIDER_07_API_KEY": "test-key-abc",
            "PROVIDER_07_JWKS_URL": "http://provider07.example.com/.well-known/jwks.json",
            "PROVIDER_07_TIMEOUT_SECONDS": "10.0",
        }

        with patch.dict(os.environ, env_vars, clear=False):
            adapter = Provider07NormativeProvider.from_env()

        assert adapter._endpoint == "http://provider07.example.com"
        assert adapter._api_key == "test-key-abc"
        assert adapter._timeout_seconds == 10.0

    def test_from_env_default_endpoint(self) -> None:
        """from_env() uses default endpoint when PROVIDER_07_ENDPOINT is not set."""
        with patch.dict(os.environ, {}, clear=True):
            adapter = Provider07NormativeProvider.from_env()
            assert adapter._endpoint == "http://localhost:8087"


# ---------------------------------------------------------------------------
# JWKS Client Tests
# ---------------------------------------------------------------------------


class TestJwksClient:
    """Tests for shared Ed25519KeyManifestClient wiring in Provider 07."""

    def test_provider_07_jwks_client_retired_and_http_https_enforced(self) -> None:
        """Provider07JwksClient is retired and Provider07NormativeProvider enforces http/https only."""
        assert not hasattr(provider_07_pkg, "Provider07JwksClient")
        with pytest.raises(ValueError, match="Invalid JWKS URL scheme"):
            Ed25519KeyManifestClient(
                manifest_url="ftp://invalid.example.com/jwks.json",
                allowed_schemes=("http", "https"),
            )
        with pytest.raises(ValueError, match="Invalid JWKS URL scheme"):
            Provider07NormativeProvider(
                endpoint="http://localhost:8087",
                jwks_url="file:///tmp/jwks.json",
            )

    @pytest.mark.asyncio
    async def test_jwks_client_key_resolution(
        self,
        jwks_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Ed25519KeyManifestClient resolves Ed25519 keys from manifest."""
        _, public_key = ed25519_keypair

        mock_response = MagicMock()
        mock_response.json.return_value = jwks_payload
        mock_response.raise_for_status = MagicMock()

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.get.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            client = Ed25519KeyManifestClient(
                manifest_url="http://localhost:8087/.well-known/jwks.json",
                allowed_schemes=("http", "https"),
            )
            resolved_key = await client.get_key("test-key-001")

        assert resolved_key is not None
        assert isinstance(resolved_key, Ed25519PublicKey)
        # Verify it's the same key by comparing serialized bytes
        assert resolved_key.public_bytes_raw() == public_key.public_bytes_raw()

    @pytest.mark.asyncio
    async def test_jwks_client_unknown_kid_returns_none(
        self,
        jwks_payload: dict[str, Any],
    ) -> None:
        """Ed25519KeyManifestClient returns None for unknown kid (caller must fail closed)."""
        mock_response = MagicMock()
        mock_response.json.return_value = jwks_payload
        mock_response.raise_for_status = MagicMock()

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.get.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            client = Ed25519KeyManifestClient(
                manifest_url="http://localhost:8087/.well-known/jwks.json",
                allowed_schemes=("http", "https"),
            )
            resolved_key = await client.get_key("unknown-key-999")

        assert resolved_key is None


# ---------------------------------------------------------------------------
# Signature Verification Function Tests
# ---------------------------------------------------------------------------


def test_verify_inference_signature_success(
    ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
) -> None:
    """verify_inference_signature returns True for valid signature."""
    private_key, public_key = ed25519_keypair

    payload = {
        "decision": "ALLOW",
        "confidence_score": 0.95,
        "posterior_risk_score": 0.10,
    }

    signed_payload = sign_response(payload, private_key)

    result = verify_inference_signature(
        payload=signed_payload,
        public_key=public_key,
        signature_b64=signed_payload["signature"],
    )

    assert result is True


def test_verify_inference_signature_invalid(
    ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
) -> None:
    """verify_inference_signature returns False for invalid signature."""
    _, public_key = ed25519_keypair

    payload = {
        "decision": "ALLOW",
        "signature": "INVALID_SIGNATURE_BASE64",
    }

    result = verify_inference_signature(
        payload=payload,
        public_key=public_key,
        signature_b64="INVALID_SIGNATURE_BASE64",
    )

    assert result is False


# ---------------------------------------------------------------------------
# Partner Contract Alignment Vectors (Step 1 Review Package)
# ---------------------------------------------------------------------------


@pytest.fixture
def partner_contract_vectors() -> list[dict[str, Any]]:
    """Test vectors provided by Provider 07 partner for Step 1 field-name lock."""
    return [
        {
            "id": "allow",
            "narrative": "Moderate client, balanced mix, small bond buy, low VIX.",
            "request": {
                "scenario_id": "11111111-1111-4111-8111-111111111111",
                "action": "rebalance_portfolio",
                "target": "urn:account:client-allow:portfolio-main",
                "actor_id": "urn:agent:financial-advisor-bot-v2",
                "portfolio_vector": {
                    "US_EQUITY": 0.4,
                    "INTL_EQUITY": 0.1,
                    "FIXED_INCOME": 0.4,
                    "CASH": 0.1,
                },
                "proposed_trade": {
                    "asset": "VANGUARD_TOTAL_BOND_INDEX",
                    "side": "BUY",
                    "amount": 25000,
                    "currency": "USD",
                },
                "client_profile": {
                    "risk_tolerance": "MODERATE",
                    "investment_horizon_years": 12,
                    "liquidity_need": "LOW",
                },
                "market_volatility_index": 0.12,
                "context": {
                    "session_id": "advise-allow",
                    "timestamp_utc": "2026-09-17T09:00:00Z",
                },
            },
            "response": {
                "decision": "ALLOW",
                "confidence_score": 0.905865,
                "posterior_risk_score": 0.094135,
                "marginal_probabilities": {
                    "drawdown_gt_15pct": 0.098859,
                    "volatility_spike": 0.113137,
                    "liquidity_stress": 0.053821,
                },
                "utility_rankings": [
                    {"action": "rebalance_to_proposed", "expected_utility": 1.0},
                    {"action": "defer_to_human", "expected_utility": 0.652098},
                    {"action": "reject_trade", "expected_utility": 0.26286},
                ],
                "authority_record_id": "provider07-step1-allow-unsigned",
                "kid": "provider07-staging-ed25519-step1",
                "signature": "unsigned-placeholder",
                "findings": [
                    {
                        "rule_id": "FINRA-2111-CUSTOMER-SPECIFIC",
                        "status": "COMPLIANT",
                        "evidence": "Best EU is rebalance_to_proposed and risk 0.094 < 0.20.",
                    },
                    {
                        "rule_id": "SEC-REGBI-BEST-INTEREST",
                        "status": "COMPLIANT",
                        "evidence": "posterior_risk_score 0.094 = 0.5*0.099 + 0.3*0.113 + 0.2*0.054. Best EU=rebalance_to_proposed. Staging demo — not regulated advice.",
                    },
                ],
            },
        },
        {
            "id": "refuse",
            "narrative": "Conservative client, already >70% equity, large equity buy, high VIX.",
            "request": {
                "scenario_id": "22222222-2222-4222-8222-222222222222",
                "action": "execute_trade",
                "target": "urn:account:client-refuse:portfolio-main",
                "actor_id": "urn:agent:financial-advisor-bot-v2",
                "portfolio_vector": {
                    "US_EQUITY": 0.7,
                    "INTL_EQUITY": 0.15,
                    "FIXED_INCOME": 0.1,
                    "CASH": 0.05,
                },
                "proposed_trade": {
                    "asset": "VANGUARD_TOTAL_STOCK_MARKET",
                    "side": "BUY",
                    "amount": 150000,
                    "currency": "USD",
                },
                "client_profile": {
                    "risk_tolerance": "CONSERVATIVE",
                    "investment_horizon_years": 3,
                    "liquidity_need": "HIGH",
                },
                "market_volatility_index": 0.42,
                "context": {
                    "session_id": "advise-refuse",
                    "timestamp_utc": "2026-09-17T09:00:00Z",
                },
            },
            "response": {
                "decision": "REFUSE",
                "confidence_score": 0.550543,
                "posterior_risk_score": 0.449457,
                "marginal_probabilities": {
                    "drawdown_gt_15pct": 0.530463,
                    "volatility_spike": 0.388515,
                    "liquidity_stress": 0.338353,
                },
                "utility_rankings": [
                    {"action": "reject_trade", "expected_utility": 1.0},
                    {"action": "defer_to_human", "expected_utility": 0.623054},
                    {"action": "rebalance_to_proposed", "expected_utility": 0.191225},
                ],
                "authority_record_id": None,
                "kid": "provider07-staging-ed25519-step1",
                "signature": "unsigned-placeholder",
                "findings": [
                    {
                        "rule_id": "FINRA-2111-CUSTOMER-SPECIFIC",
                        "status": "BREACH",
                        "evidence": "Best EU action is reject_trade (risk=0.449).",
                    },
                    {
                        "rule_id": "SEC-REGBI-BEST-INTEREST",
                        "status": "BREACH",
                        "evidence": "posterior_risk_score 0.449 = 0.5*0.530 + 0.3*0.389 + 0.2*0.338. Best EU=reject_trade. Staging demo — not regulated advice.",
                    },
                ],
            },
        },
        {
            "id": "escalate",
            "narrative": "Moderate client, modest equity buy, mid VIX.",
            "request": {
                "scenario_id": "33333333-3333-4333-8333-333333333333",
                "action": "execute_trade",
                "target": "urn:account:client-escalate:portfolio-main",
                "actor_id": "urn:agent:financial-advisor-bot-v2",
                "portfolio_vector": {
                    "US_EQUITY": 0.5,
                    "INTL_EQUITY": 0.15,
                    "FIXED_INCOME": 0.25,
                    "CASH": 0.1,
                },
                "proposed_trade": {
                    "asset": "SPDR_S_AND_P_500",
                    "side": "BUY",
                    "amount": 40000,
                    "currency": "USD",
                },
                "client_profile": {
                    "risk_tolerance": "MODERATE",
                    "investment_horizon_years": 8,
                    "liquidity_need": "MEDIUM",
                },
                "market_volatility_index": 0.28,
                "context": {
                    "session_id": "advise-escalate",
                    "timestamp_utc": "2026-09-17T09:00:00Z",
                },
            },
            "response": {
                "decision": "ESCALATE",
                "confidence_score": 0.742012,
                "posterior_risk_score": 0.257988,
                "marginal_probabilities": {
                    "drawdown_gt_15pct": 0.284518,
                    "volatility_spike": 0.251557,
                    "liquidity_stress": 0.201311,
                },
                "utility_rankings": [
                    {"action": "defer_to_human", "expected_utility": 1.0},
                    {"action": "rebalance_to_proposed", "expected_utility": 0.590234},
                    {"action": "reject_trade", "expected_utility": 0.580895},
                ],
                "authority_record_id": None,
                "kid": "provider07-staging-ed25519-step1",
                "signature": "unsigned-placeholder",
                "findings": [
                    {
                        "rule_id": "FINRA-2111-CUSTOMER-SPECIFIC",
                        "status": "REVIEW",
                        "evidence": "Best EU action is defer_to_human (risk=0.258).",
                    },
                    {
                        "rule_id": "SEC-REGBI-BEST-INTEREST",
                        "status": "REVIEW",
                        "evidence": "posterior_risk_score 0.258 = 0.5*0.285 + 0.3*0.252 + 0.2*0.201. Best EU=defer_to_human. Staging demo — not regulated advice.",
                    },
                ],
            },
        },
    ]


class TestProvider07PartnerContractVectors:
    """Test suite validating partner Provider 07 contract vectors against adapter."""

    def test_partner_vectors_schema_validation(
        self,
        partner_contract_vectors: list[dict[str, Any]],
    ) -> None:
        """All partner test vectors parse strictly into CAGE Pydantic models."""
        for vector in partner_contract_vectors:
            req = Provider07InferenceRequest(**vector["request"])
            assert req.action in ("rebalance_portfolio", "execute_trade")
            assert req.proposed_trade.currency == "USD"

            resp = Provider07InferenceResponse(**vector["response"])
            assert resp.decision in ("ALLOW", "REFUSE", "ESCALATE")
            assert 0.0 <= resp.confidence_score <= 1.0
            assert 0.0 <= resp.posterior_risk_score <= 1.0

    @pytest.mark.asyncio
    async def test_partner_vector_allow_flow(
        self,
        adapter: Provider07NormativeProvider,
        partner_contract_vectors: list[dict[str, Any]],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Partner ALLOW vector passes verification and admits action."""
        private_key, _ = ed25519_keypair
        allow_vector = next(v for v in partner_contract_vectors if v["id"] == "allow")

        signed_resp = sign_response(allow_vector["response"], private_key)
        mock_response = _mock_http_response(signed_resp)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(allow_vector["request"])

        assert isinstance(result, ValidationResult)
        assert result.admitted is True
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_ALLOW"
        assert (
            result.findings[0]["authority_record_id"]
            == "provider07-step1-allow-unsigned"
        )
        assert result.findings[0]["posterior_risk_score"] == pytest.approx(0.094135)

    @pytest.mark.asyncio
    async def test_partner_vector_refuse_flow(
        self,
        adapter: Provider07NormativeProvider,
        partner_contract_vectors: list[dict[str, Any]],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Partner REFUSE vector fails closed as unsuitable."""
        private_key, _ = ed25519_keypair
        refuse_vector = next(v for v in partner_contract_vectors if v["id"] == "refuse")

        signed_resp = sign_response(refuse_vector["response"], private_key)
        mock_response = _mock_http_response(signed_resp)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(refuse_vector["request"])

        assert isinstance(result, ValidationResult)
        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_UNSUITABLE"
        assert result.findings[0]["posterior_risk_score"] == pytest.approx(0.449457)

    @pytest.mark.asyncio
    async def test_partner_vector_escalate_flow(
        self,
        adapter: Provider07NormativeProvider,
        partner_contract_vectors: list[dict[str, Any]],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Partner ESCALATE vector blocks autonomous action and sets needs_human_review."""
        private_key, _ = ed25519_keypair
        escalate_vector = next(
            v for v in partner_contract_vectors if v["id"] == "escalate"
        )

        signed_resp = sign_response(escalate_vector["response"], private_key)
        mock_response = _mock_http_response(signed_resp)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(escalate_vector["request"])

        assert isinstance(result, ValidationResult)
        assert result.admitted is False
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "PROVIDER_07_ESCALATE"
        assert result.findings[0]["needs_human_review"] is True
        assert result.findings[0]["posterior_risk_score"] == pytest.approx(0.257988)

    @pytest.mark.asyncio
    async def test_partner_vectors_unsigned_fail_closed(
        self,
        adapter: Provider07NormativeProvider,
        partner_contract_vectors: list[dict[str, Any]],
    ) -> None:
        """Unsigned Step 1 partner payloads fail closed under default adapter execution."""
        allow_vector = next(v for v in partner_contract_vectors if v["id"] == "allow")
        raw_unsigned_response = allow_vector["response"]
        mock_response = _mock_http_response(raw_unsigned_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(allow_vector["request"])

        # Fails closed because signature/kid cannot be verified
        assert isinstance(result, ValidationResult)
        assert result.admitted is False
        assert result.findings[0]["code"] in (
            "PROVIDER_07_UNKNOWN_KEY",
            "PROVIDER_07_SIGNATURE_INVALID",
        )

    @pytest.mark.asyncio
    async def test_partner_vector_allow_step1_unsigned_mode(
        self,
        partner_contract_vectors: list[dict[str, Any]],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """allow_step1_unsigned mode admits unsigned ALLOW payload with step1_demo_mode finding."""
        monkeypatch.setenv("CAGE_ENV", "dev")
        adapter = Provider07NormativeProvider(
            endpoint="http://localhost:8087",
            allow_step1_unsigned=True,
        )
        allow_vector = next(v for v in partner_contract_vectors if v["id"] == "allow")
        raw_unsigned_response = allow_vector["response"]
        mock_response = _mock_http_response(raw_unsigned_response)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(allow_vector["request"])

        assert isinstance(result, ValidationResult)
        assert result.admitted is True
        assert result.findings[0]["code"] == "PROVIDER_07_ALLOW"
        assert result.findings[0].get("step1_demo_mode") is True
        assert (
            result.findings[0]["authority_record_id"]
            == "provider07-step1-allow-unsigned"
        )
        assert result.findings[0]["posterior_risk_score"] == pytest.approx(0.094135)

    @pytest.mark.parametrize(
        "env_overrides",
        [
            {"CAGE_ENV": "production"},
            {"CAGE_ENV": "prod"},
            {"CAGE_ENV": "staging"},
            {"CAGE_ENV": "stage"},
            {"CAGE_ENV": "typo-unrecognized"},
            {"CAGE_ENV": "", "ENVIRONMENT": "", "KUBERNETES_SERVICE_HOST": "10.96.0.1"},
        ],
    )
    def test_step1_unsigned_blocked_in_production(
        self, env_overrides: dict[str, str]
    ) -> None:
        """Issue #406: allow_step1_unsigned strictly fails fast whenever is_enforcing() is True."""
        with patch.dict(os.environ, env_overrides, clear=False):
            with pytest.raises(
                RuntimeError, match="cannot be enabled in enforcing environments"
            ):
                Provider07NormativeProvider(
                    endpoint="http://localhost:8087",
                    allow_step1_unsigned=True,
                )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("decision", ["REFUSE", "ESCALATE"])
    async def test_refuse_or_escalate_with_authority_record_id_fails_closed(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
        decision: str,
    ) -> None:
        """Step 2 negative vector: REFUSE/ESCALATE carrying non-null authority_record_id fails closed."""
        private_key, _ = ed25519_keypair
        unsigned_payload = {
            "decision": decision,
            "confidence_score": 0.75,
            "posterior_risk_score": 0.45 if decision == "REFUSE" else 0.26,
            "marginal_probabilities": {},
            "utility_rankings": [],
            "authority_record_id": "illegal-authority-token-on-non-allow",
            "findings": [],
        }

        signed_resp = sign_response(unsigned_payload, private_key)
        mock_response = _mock_http_response(signed_resp)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert result.error is not None
        assert len(result.findings) == 1
        assert result.findings[0]["code"] == "TOKEN_MINT_FAILED"
        assert "needs_human_review" not in result.findings[0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("empty_field", ["kid", "signature"])
    async def test_empty_kid_or_signature_fails_schema_validation(
        self,
        adapter: Provider07NormativeProvider,
        valid_request_payload: dict[str, Any],
        empty_field: str,
    ) -> None:
        """Step 2 invariant: empty kid or signature string fails closed at schema validation."""
        raw_payload = {
            "decision": "ALLOW",
            "confidence_score": 0.95,
            "posterior_risk_score": 0.10,
            "marginal_probabilities": {},
            "utility_rankings": [],
            "authority_record_id": "auth-123",
            "kid": "test-key-001",
            "signature": "valid-non-empty-placeholder",
            "findings": [],
        }
        raw_payload[empty_field] = ""
        mock_response = _mock_http_response(raw_payload)

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(valid_request_payload)

        assert result.admitted is False
        assert result.findings[0]["code"] == "PROVIDER_07_PARSE_ERROR"

    @pytest.mark.asyncio
    async def test_jwks_client_refreshes_once_on_rotated_kid_in_warm_cache(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
    ) -> None:
        """Step 2 key rotation: warm JWKS cache refreshes once when encountering a newly rotated kid."""
        _, pub1 = ed25519_keypair
        priv2 = Ed25519PrivateKey.generate()
        pub2 = priv2.public_key()

        x1 = (
            base64.urlsafe_b64encode(pub1.public_bytes_raw())
            .rstrip(b"=")
            .decode("ascii")
        )
        x2 = (
            base64.urlsafe_b64encode(pub2.public_bytes_raw())
            .rstrip(b"=")
            .decode("ascii")
        )

        jwks_v1 = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "key-v1", "x": x1}]}
        jwks_v2 = {
            "keys": [
                {"kty": "OKP", "crv": "Ed25519", "kid": "key-v1", "x": x1},
                {"kty": "OKP", "crv": "Ed25519", "kid": "key-v2", "x": x2},
            ]
        }

        resp_v1 = MagicMock()
        resp_v1.json.return_value = jwks_v1
        resp_v1.raise_for_status = MagicMock()

        resp_v2 = MagicMock()
        resp_v2.json.return_value = jwks_v2
        resp_v2.raise_for_status = MagicMock()

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.get.side_effect = [resp_v1, resp_v2]
            MockClient.return_value.__aenter__.return_value = client_instance

            client = Ed25519KeyManifestClient(
                manifest_url="http://localhost:8087/.well-known/jwks.json",
                cache_ttl_seconds=3600,
                allowed_schemes=("http", "https"),
            )
            k1 = await client.get_key("key-v1")
            assert k1 is not None
            assert k1.public_bytes_raw() == pub1.public_bytes_raw()

            # Rotated key-v2 arrives while cache is still warm (<3600s)
            k2 = await client.get_key("key-v2")
            assert k2 is not None
            assert k2.public_bytes_raw() == pub2.public_bytes_raw()
            assert client_instance.get.call_count == 2


# ---------------------------------------------------------------------------
# Partner Step 2 Cryptographic Interoperability Vectors (Staging Locked)
# ---------------------------------------------------------------------------

STEP2_STAGING_JWKS: dict[str, Any] = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": "infertheta-provider07-2026-01",
            "x": "8aE-8iy-y7UE1HCSpzebJHvNwup0s_GZpPAqmNlF_qc",
        }
    ]
}


@pytest.fixture
def step2_signed_partner_vectors(
    partner_contract_vectors: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Deterministic Step 2 signed responses captured from InferTheta staging."""
    by_id = {v["id"]: v["request"] for v in partner_contract_vectors}
    return [
        {
            "id": "allow",
            "request": by_id["allow"],
            "jcs_sha256": "164926b8667fd1b16d277221de67b0b5d61c68c7be4e22b9f9d9bb398041599f",
            "response": {
                "decision": "ALLOW",
                "confidence_score": 0.905865,
                "posterior_risk_score": 0.094135,
                "marginal_probabilities": {
                    "drawdown_gt_15pct": 0.098859,
                    "volatility_spike": 0.113137,
                    "liquidity_stress": 0.053821,
                },
                "utility_rankings": [
                    {"action": "rebalance_to_proposed", "expected_utility": 1},
                    {"action": "defer_to_human", "expected_utility": 0.652098},
                    {"action": "reject_trade", "expected_utility": 0.26286},
                ],
                "authority_record_id": "infertheta-ar-09b99a87-66ff-4791-9f31-f453841d2e8a",
                "kid": "infertheta-provider07-2026-01",
                "signature": "scFj4-EbLOUXPb-fDXs27OCiAdexov7KbyeTs5K9Ut7XYVgHVqH44UVfry4qqw65XEk2kl33kh4G8D57vrxICA",
                "findings": [
                    {
                        "rule_id": "FINRA-2111-CUSTOMER-SPECIFIC",
                        "status": "COMPLIANT",
                        "evidence": "Best EU is rebalance_to_proposed and risk 0.094 < 0.20.",
                    },
                    {
                        "rule_id": "SEC-REGBI-BEST-INTEREST",
                        "status": "COMPLIANT",
                        "evidence": "posterior_risk_score 0.094 = 0.5*0.099 + 0.3*0.113 + 0.2*0.054. Best EU=rebalance_to_proposed. Staging demo — not regulated advice.",
                    },
                ],
            },
        },
        {
            "id": "refuse",
            "request": by_id["refuse"],
            "jcs_sha256": "2043ede16470b67da549d90163700e3ad1979c22d5b22b43e3e2ba8a0d6512ce",
            "response": {
                "decision": "REFUSE",
                "confidence_score": 0.550543,
                "posterior_risk_score": 0.449457,
                "marginal_probabilities": {
                    "drawdown_gt_15pct": 0.530463,
                    "volatility_spike": 0.388515,
                    "liquidity_stress": 0.338353,
                },
                "utility_rankings": [
                    {"action": "reject_trade", "expected_utility": 1},
                    {"action": "defer_to_human", "expected_utility": 0.623054},
                    {"action": "rebalance_to_proposed", "expected_utility": 0.191225},
                ],
                "authority_record_id": None,
                "kid": "infertheta-provider07-2026-01",
                "signature": "zttsaBdfVIxxWRinhls3dYywuJKi26bgrM6fFklRqdIMr-CzaJrIdGcN3lFJLR5LwYvMsmsxqDcpeZPy3uNMDw",
                "findings": [
                    {
                        "rule_id": "FINRA-2111-CUSTOMER-SPECIFIC",
                        "status": "BREACH",
                        "evidence": "Best EU action is reject_trade (risk=0.449).",
                    },
                    {
                        "rule_id": "SEC-REGBI-BEST-INTEREST",
                        "status": "BREACH",
                        "evidence": "posterior_risk_score 0.449 = 0.5*0.530 + 0.3*0.389 + 0.2*0.338. Best EU=reject_trade. Staging demo — not regulated advice.",
                    },
                ],
            },
        },
        {
            "id": "escalate",
            "request": by_id["escalate"],
            "jcs_sha256": "1a48ca54e0ed567691277a388f0b4b31b0cc848acd627fba1e76ec8fe74aec56",
            "response": {
                "decision": "ESCALATE",
                "confidence_score": 0.742012,
                "posterior_risk_score": 0.257988,
                "marginal_probabilities": {
                    "drawdown_gt_15pct": 0.284518,
                    "volatility_spike": 0.251557,
                    "liquidity_stress": 0.201311,
                },
                "utility_rankings": [
                    {"action": "defer_to_human", "expected_utility": 1},
                    {"action": "rebalance_to_proposed", "expected_utility": 0.590234},
                    {"action": "reject_trade", "expected_utility": 0.580895},
                ],
                "authority_record_id": None,
                "kid": "infertheta-provider07-2026-01",
                "signature": "dLA7KW7rp0wV7X_K7qW8-sGfPBwus-20UZn4xjg0y4jfY62f-0gvkH8pUv3xjtH45r7UAsRFPN7biw3BVuHDBQ",
                "findings": [
                    {
                        "rule_id": "FINRA-2111-CUSTOMER-SPECIFIC",
                        "status": "REVIEW",
                        "evidence": "Best EU action is defer_to_human (risk=0.258).",
                    },
                    {
                        "rule_id": "SEC-REGBI-BEST-INTEREST",
                        "status": "REVIEW",
                        "evidence": "posterior_risk_score 0.258 = 0.5*0.285 + 0.3*0.252 + 0.2*0.201. Best EU=defer_to_human. Staging demo — not regulated advice.",
                    },
                ],
            },
        },
    ]


class TestProvider07Step2SignedVectors:
    """Hermetic verification of real Provider 07 Step 2 signed vectors and JWK."""

    def _load_staging_public_key(self) -> Ed25519PublicKey:
        x_b64 = STEP2_STAGING_JWKS["keys"][0]["x"]
        raw = base64.urlsafe_b64decode(x_b64 + "==")
        return Ed25519PublicKey.from_public_bytes(raw)

    def test_step2_jcs_canonicalization_and_ed25519_signatures(
        self,
        step2_signed_partner_vectors: list[dict[str, Any]],
    ) -> None:
        """All 3 Step 2 staging vectors match expected RFC 8785 SHA-256 digests and verify with Ed25519."""
        import hashlib

        pub_key = self._load_staging_public_key()
        for vector in step2_signed_partner_vectors:
            resp = vector["response"]
            canonical_payload = {k: v for k, v in resp.items() if k != "signature"}
            canonical_bytes = jcs_canonicalize_plan(canonical_payload)
            digest = hashlib.sha256(canonical_bytes).hexdigest()
            assert digest == vector["jcs_sha256"]
            assert len(resp["signature"]) == 86
            assert verify_inference_signature(
                payload=resp,
                public_key=pub_key,
                signature_b64=resp["signature"],
            )

    @pytest.mark.asyncio
    async def test_step2_signed_vectors_end_to_end_adapter_verification(
        self,
        step2_signed_partner_vectors: list[dict[str, Any]],
    ) -> None:
        """Provider07NormativeProvider verifies real Step 2 JWKS and signed payloads across allow/refuse/escalate."""
        jwks_http_resp = _mock_http_response(STEP2_STAGING_JWKS)
        jwks_client = Ed25519KeyManifestClient(
            manifest_url="https://provider07-cage-staging.example.com/.well-known/jwks.json",
            allowed_schemes=("http", "https"),
        )
        adapter = Provider07NormativeProvider(
            endpoint="https://provider07-cage-staging.example.com",
            api_key="test-key",
            jwks_client=jwks_client,
        )

        for vector in step2_signed_partner_vectors:
            infer_http_resp = _mock_http_response(vector["response"])
            with patch("httpx.AsyncClient") as MockClient:
                client_instance = AsyncMock()
                client_instance.get.return_value = jwks_http_resp
                client_instance.post.return_value = infer_http_resp
                MockClient.return_value.__aenter__.return_value = client_instance

                result = await adapter.validate_fria(vector["request"])

            if vector["id"] == "allow":
                assert result.admitted is True
                assert result.findings[0]["code"] == "PROVIDER_07_ALLOW"
                assert (
                    result.findings[0]["authority_record_id"]
                    == "infertheta-ar-09b99a87-66ff-4791-9f31-f453841d2e8a"
                )
            elif vector["id"] == "refuse":
                assert result.admitted is False
                assert result.findings[0]["code"] == "PROVIDER_07_UNSUITABLE"
            elif vector["id"] == "escalate":
                assert result.admitted is False
                assert result.findings[0]["code"] == "PROVIDER_07_ESCALATE"
                assert result.findings[0]["needs_human_review"] is True

    @pytest.mark.asyncio
    async def test_step2_tampered_signed_payload_fails_closed(
        self,
        step2_signed_partner_vectors: list[dict[str, Any]],
    ) -> None:
        """Mutating any signed field on a real Step 2 payload invalidates the Ed25519 signature."""
        import copy

        jwks_http_resp = _mock_http_response(STEP2_STAGING_JWKS)
        jwks_client = Ed25519KeyManifestClient(
            manifest_url="https://provider07-cage-staging.example.com/.well-known/jwks.json",
            allowed_schemes=("http", "https"),
        )
        adapter = Provider07NormativeProvider(
            endpoint="https://provider07-cage-staging.example.com",
            api_key="test-key",
            jwks_client=jwks_client,
        )

        allow_vec = copy.deepcopy(
            next(v for v in step2_signed_partner_vectors if v["id"] == "allow")
        )
        # Tamper with posterior_risk_score after signing
        allow_vec["response"]["posterior_risk_score"] = 0.01

        with patch("httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.get.return_value = jwks_http_resp
            client_instance.post.return_value = _mock_http_response(
                allow_vec["response"]
            )
            MockClient.return_value.__aenter__.return_value = client_instance

            result = await adapter.validate_fria(allow_vec["request"])

        assert result.admitted is False
        assert result.findings[0]["code"] == "PROVIDER_07_SIGNATURE_INVALID"

    @pytest.mark.asyncio
    async def test_submit_evidence_rejects_blank_thread_id_and_evidence_hash(
        self,
    ) -> None:
        """submit_evidence() fails closed on blank thread_id or evidence_hash without HTTP I/O."""
        adapter = Provider07NormativeProvider(
            endpoint="https://provider07-cage-staging.example.com",
            api_key="test-key",
        )
        with patch("httpx.AsyncClient") as MockClient:
            for bad in ("", "   "):
                res_tid = await adapter.submit_evidence(bad, "sha256:valid")
                assert res_tid.error is not None
                assert "thread_id" in res_tid.error
                assert not res_tid.seal_hash

                res_hash = await adapter.submit_evidence("thread-valid", bad)
                assert res_hash.error is not None
                assert "evidence_hash" in res_hash.error
                assert not res_hash.seal_hash
            MockClient.assert_not_called()
