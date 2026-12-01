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
Tests for GCP OIDC Credential Provider.

Test Coverage:
    1. Token minting success (mock metadata server returns JWT)
    2. Token caching (same URL = cached token, no second request)
    3. Audience scoping (different URLs = different tokens)
    4. Cache expiry (expired token triggers fresh mint)
    5. Metadata server unreachable (raises RuntimeError, fail-closed)
"""

from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from src.gateway.governance.seams.outbound_credential import BearerToken
from src.integrations.gcp.credential_provider import (
    DEFAULT_TOKEN_TTL_SECONDS,
    METADATA_SERVER_ENDPOINT,
    GcpOidcCredentialProvider,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.fixture
def mock_jwt_token() -> str:
    """Return a synthetic JWT token for testing."""
    # Realistic JWT structure (header.payload.signature)
    return (
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJhdWQiOiJodHRwczovL2Rvd25zdHJlYW0uZXhhbXBsZS5jb20iLCJleHAiOjE3MzAwMDAwMDAsImlzcyI6Imh0dHBzOi8vYWNjb3VudHMuZ29vZ2xlLmNvbSJ9."
        "signature-placeholder"
    )


@pytest.fixture
def provider() -> GcpOidcCredentialProvider:
    """Return a fresh GcpOidcCredentialProvider instance."""
    return GcpOidcCredentialProvider.from_env()


@pytest.mark.asyncio
async def test_token_minting_success(
    provider: GcpOidcCredentialProvider, mock_jwt_token: str
) -> None:
    """Test 1: Token minting succeeds when metadata server returns valid JWT."""
    target_url = "https://downstream.example.com"

    with respx.mock:
        # Mock metadata server response
        mock_route = respx.get(METADATA_SERVER_ENDPOINT).mock(
            return_value=httpx.Response(200, text=mock_jwt_token)
        )

        # Get token (should mint fresh)
        token = await provider.get_token(target_url)

        # Verify request was made with correct parameters
        assert mock_route.called
        request = mock_route.calls[0].request
        assert request.url.params["audience"] == target_url
        assert request.headers["Metadata-Flavor"] == "Google"

        # Verify token structure
        assert isinstance(token, BearerToken)
        assert token.token == mock_jwt_token
        assert token.audience == target_url
        assert not token.is_expired
        assert token.authorization_header == f"Bearer {mock_jwt_token}"

        # Verify expiry is ~55 minutes in the future
        expected_expiry = datetime.now(timezone.utc) + timedelta(
            seconds=DEFAULT_TOKEN_TTL_SECONDS
        )
        assert (
            abs((token.expires_at - expected_expiry).total_seconds()) < 5
        )  # Allow 5-second tolerance


@pytest.mark.asyncio
async def test_token_caching(
    provider: GcpOidcCredentialProvider, mock_jwt_token: str
) -> None:
    """Test 2: Same URL returns cached token without second metadata server request."""
    target_url = "https://downstream.example.com"

    with respx.mock:
        # Mock metadata server response (should only be called once)
        mock_route = respx.get(METADATA_SERVER_ENDPOINT).mock(
            return_value=httpx.Response(200, text=mock_jwt_token)
        )

        # First call: mints fresh token
        token1 = await provider.get_token(target_url)
        assert mock_route.call_count == 1

        # Second call: returns cached token (no second request)
        token2 = await provider.get_token(target_url)
        assert mock_route.call_count == 1  # Still 1, not 2

        # Verify both tokens are identical
        assert token1.token == token2.token
        assert token1.expires_at == token2.expires_at
        assert token1.audience == token2.audience


@pytest.mark.asyncio
async def test_concurrent_get_token_coalesces_without_deadlock(
    provider: GcpOidcCredentialProvider, mock_jwt_token: str
) -> None:
    """POAM-2026-272: Concurrent get_token() calls suspend cleanly across async mint I/O without deadlocking."""
    import asyncio

    target_url = "https://downstream.example.com"
    mint_calls = 0

    async def _slow_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal mint_calls
        mint_calls += 1
        await asyncio.sleep(0.02)
        return httpx.Response(200, text=mock_jwt_token)

    with respx.mock:
        respx.get(METADATA_SERVER_ENDPOINT).mock(side_effect=_slow_handler)
        results = await asyncio.wait_for(
            asyncio.gather(*(provider.get_token(target_url) for _ in range(10))),
            timeout=5.0,
        )

    assert mint_calls == 1
    assert all(tok.token == mock_jwt_token for tok in results)


@pytest.mark.asyncio
async def test_audience_scoping(
    provider: GcpOidcCredentialProvider, mock_jwt_token: str
) -> None:
    """Test 3: Different target URLs mint different tokens (audience-scoped)."""
    url1 = "https://service-a.example.com"
    url2 = "https://service-b.example.com"

    with respx.mock:
        # Mock metadata server to return different tokens for different audiences
        respx.get(METADATA_SERVER_ENDPOINT, params={"audience": url1}).mock(
            return_value=httpx.Response(200, text=f"{mock_jwt_token}-service-a")
        )
        respx.get(METADATA_SERVER_ENDPOINT, params={"audience": url2}).mock(
            return_value=httpx.Response(200, text=f"{mock_jwt_token}-service-b")
        )

        # Get tokens for both URLs
        token1 = await provider.get_token(url1)
        token2 = await provider.get_token(url2)

        # Verify tokens are different
        assert token1.token != token2.token
        assert token1.audience == url1
        assert token2.audience == url2
        assert token1.token.endswith("-service-a")
        assert token2.token.endswith("-service-b")


@pytest.mark.asyncio
async def test_cache_expiry_triggers_refresh(mock_jwt_token: str) -> None:
    """Test 4: Expired cached token triggers fresh mint from metadata server."""
    target_url = "https://downstream.example.com"

    # Use very short TTL (1 second) to test expiry behavior
    provider = GcpOidcCredentialProvider(token_ttl_seconds=1)

    with respx.mock:
        # First token mint
        mock_route = respx.get(METADATA_SERVER_ENDPOINT).mock(
            return_value=httpx.Response(200, text=f"{mock_jwt_token}-v1")
        )

        # Get initial token
        token1 = await provider.get_token(target_url)
        assert mock_route.call_count == 1
        assert token1.token.endswith("-v1")

        # Manually expire the token by updating cache entry
        expired_token = BearerToken(
            token=token1.token,
            expires_at=datetime.now(timezone.utc)
            - timedelta(seconds=10),  # 10 seconds ago
            audience=target_url,
        )
        provider._cache[target_url] = expired_token

        # Update mock to return different token
        mock_route.return_value = httpx.Response(200, text=f"{mock_jwt_token}-v2")

        # Get token again (should mint fresh because cached one is expired)
        token2 = await provider.get_token(target_url)
        assert mock_route.call_count == 2  # Second request made
        assert token2.token.endswith("-v2")
        assert not token2.is_expired


@pytest.mark.asyncio
async def test_metadata_server_unreachable(provider: GcpOidcCredentialProvider) -> None:
    """Test 5: Metadata server unreachable raises RuntimeError (fail-closed)."""
    target_url = "https://downstream.example.com"

    with respx.mock:
        # Simulate network error (connection refused)
        respx.get(METADATA_SERVER_ENDPOINT).mock(
            side_effect=httpx.ConnectError("Connection refused")
        )

        # Verify that get_token raises RuntimeError
        with pytest.raises(RuntimeError, match="Failed to reach GCP metadata server"):
            await provider.get_token(target_url)


@pytest.mark.asyncio
async def test_metadata_server_http_error(provider: GcpOidcCredentialProvider) -> None:
    """Test 5b: Metadata server HTTP error (4xx/5xx) raises RuntimeError."""
    target_url = "https://downstream.example.com"

    with respx.mock:
        # Simulate HTTP 500 error
        respx.get(METADATA_SERVER_ENDPOINT).mock(
            return_value=httpx.Response(500, text="Internal Server Error")
        )

        # Verify that get_token raises RuntimeError
        with pytest.raises(RuntimeError, match="Failed to mint OIDC token.*HTTP 500"):
            await provider.get_token(target_url)


@pytest.mark.asyncio
async def test_metadata_server_empty_response(
    provider: GcpOidcCredentialProvider,
) -> None:
    """Test 5c: Metadata server returns empty token raises RuntimeError."""
    target_url = "https://downstream.example.com"

    with respx.mock:
        # Simulate empty response
        respx.get(METADATA_SERVER_ENDPOINT).mock(
            return_value=httpx.Response(200, text="")
        )

        # Verify that get_token raises RuntimeError
        with pytest.raises(RuntimeError, match="returned empty token"):
            await provider.get_token(target_url)


@pytest.mark.asyncio
async def test_bearer_token_is_expired_property() -> None:
    """Test BearerToken.is_expired property correctly detects expiry."""
    # Non-expired token (1 hour in future)
    future_token = BearerToken(
        token="test-token",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        audience="https://example.com",
    )
    assert not future_token.is_expired

    # Expired token (1 hour in past)
    past_token = BearerToken(
        token="test-token",
        expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
        audience="https://example.com",
    )
    assert past_token.is_expired

    # Edge case: exactly now (should be considered expired)
    now_token = BearerToken(
        token="test-token",
        expires_at=datetime.now(timezone.utc),
        audience="https://example.com",
    )
    assert now_token.is_expired


@pytest.mark.asyncio
async def test_bearer_token_authorization_header_format() -> None:
    """Test BearerToken.authorization_header returns correct format."""
    token = BearerToken(
        token="my-secret-token-12345",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        audience="https://example.com",
    )
    assert token.authorization_header == "Bearer my-secret-token-12345"


def test_outbound_credential_factory_gke_detection_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GKE Workload Identity is detected as GCP, and PRODUCTION/STAGING fail closed when no platform is detected."""
    import src.gateway.governance.outbound_credential_factory as ocf
    from src.gateway.governance.outbound_credential_factory import (
        NullCredentialProvider,
        _detect_platform,
        get_outbound_credential_provider,
    )

    for var in (
        "CAGE_CLOUD_PROVIDER",
        "K_SERVICE",
        "GCP_PROJECT",
        "GOOGLE_CLOUD_PROJECT",
        "GCLOUD_PROJECT",
        "WORKLOAD_IDENTITY_POOL",
        "KUBERNETES_SERVICE_HOST",
        "ECS_CONTAINER_METADATA_URI_V4",
        "AWS_EXECUTION_ENV",
        "AWS_REGION",
        "IDENTITY_ENDPOINT",
        "IDENTITY_HEADER",
        "CAGE_ALLOW_NULL_OUTBOUND_CREDENTIALS",
    ):
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setattr(ocf, "_PROVIDER_INSTANCE", None)
    monkeypatch.setattr(ocf, "_DETECTED_PLATFORM", None)

    # GKE Workload Identity detection
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "my-gke-project")
    assert _detect_platform() == "gcp"

    # Unset GCP signals -> None platform
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    assert _detect_platform() is None

    # Development posture allows NullCredentialProvider
    monkeypatch.setenv("CAGE_ENV", "development")
    monkeypatch.setattr(ocf, "_PROVIDER_INSTANCE", None)
    assert isinstance(get_outbound_credential_provider(), NullCredentialProvider)

    # Production posture fails closed unless explicitly overridden
    monkeypatch.setenv("CAGE_ENV", "production")
    monkeypatch.setattr(ocf, "_PROVIDER_INSTANCE", None)
    with pytest.raises(
        RuntimeError, match="Refusing to fall back to NullCredentialProvider"
    ):
        get_outbound_credential_provider()

    monkeypatch.setenv("CAGE_ALLOW_NULL_OUTBOUND_CREDENTIALS", "true")
    monkeypatch.setattr(ocf, "_PROVIDER_INSTANCE", None)
    assert isinstance(get_outbound_credential_provider(), NullCredentialProvider)
