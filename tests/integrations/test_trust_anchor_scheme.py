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

"""Enforcing postures refuse a plaintext ``http://`` out-of-band trust anchor.

Every Layer 3 adapter that verifies a partner signature resolves the public key
from an operator-configured key manifest. Fetching that manifest over
``http://`` hands the choice of keys to whoever answers on the path, so forged
receipts and attestations verify. ``provider_06`` already refuses it
(``FileJWKSClient``); these cover the three fetchers that did not.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.integrations.provider_02.provider import Provider02AttestationProvider
from src.integrations.provider_05.client import Provider05Client
from src.integrations.provider_07.adapter import Provider07NormativeProvider
from src.integrations.trust.key_manifest import Ed25519KeyManifestClient

pytestmark = [pytest.mark.unit, pytest.mark.local]

_HTTP_MANIFEST = "http://partner.example.com/.well-known/jwks.json"
_HTTPS_MANIFEST = "https://partner.example.com/.well-known/jwks.json"


@pytest.fixture
def enforcing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin an enforcing deployment posture for the duration of a test."""
    monkeypatch.setenv("CAGE_ENV", "production")


# ---------------------------------------------------------------------------
# Shared client (actuator_01, actuator_02, actuator_03, provider_07)
# ---------------------------------------------------------------------------


def test_shared_manifest_client_refuses_http_in_enforcing_posture(
    enforcing: None,
) -> None:
    with pytest.raises(ValueError, match="enforcing posture"):
        Ed25519KeyManifestClient(_HTTP_MANIFEST)


def test_shared_manifest_client_accepts_https_and_file_in_enforcing_posture(
    enforcing: None, tmp_path: Path
) -> None:
    assert Ed25519KeyManifestClient(_HTTPS_MANIFEST) is not None
    assert Ed25519KeyManifestClient((tmp_path / "jwks.json").as_uri()) is not None


def test_shared_manifest_client_accepts_http_outside_enforcing_posture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAGE_ENV", "test")
    assert Ed25519KeyManifestClient(_HTTP_MANIFEST) is not None


def test_narrowed_allowed_schemes_still_refuses_http_when_enforcing(
    enforcing: None,
) -> None:
    """``allowed_schemes=("http", "https")`` does not opt out of the posture gate."""
    with pytest.raises(ValueError, match="enforcing posture"):
        Ed25519KeyManifestClient(_HTTP_MANIFEST, allowed_schemes=("http", "https"))


def test_provider_07_default_jwks_url_refused_in_enforcing_posture(
    enforcing: None,
) -> None:
    """An unset ``PROVIDER_07_ENDPOINT`` defaults the trust anchor to loopback http."""
    with pytest.raises(ValueError, match="enforcing posture"):
        Provider07NormativeProvider(endpoint="http://localhost:8087")


# ---------------------------------------------------------------------------
# provider_05 (/.well-known/veip/key-manifest-v0.3.json)
# ---------------------------------------------------------------------------


def test_provider_05_endpoint_refuses_http_in_enforcing_posture(
    enforcing: None,
) -> None:
    with pytest.raises(ValueError, match="enforcing posture"):
        Provider05Client(endpoint="http://attest.example.com")


def test_provider_05_endpoint_accepts_https_in_enforcing_posture(
    enforcing: None,
) -> None:
    client = Provider05Client(endpoint="https://attest.example.com")
    assert client._endpoint == "https://attest.example.com"


# ---------------------------------------------------------------------------
# provider_02 (relative PROVIDER_02_JWK_ENDPOINT inherits the API scheme)
# ---------------------------------------------------------------------------


def test_provider_02_relative_jwk_endpoint_refuses_http_api_when_enforcing(
    enforcing: None,
) -> None:
    with pytest.raises(ValueError, match="enforcing posture"):
        Provider02AttestationProvider(endpoint="http://api.provider02.example.com/v1")


def test_provider_02_absolute_jwk_endpoint_refuses_http_when_enforcing(
    enforcing: None,
) -> None:
    with pytest.raises(ValueError, match="enforcing posture"):
        Provider02AttestationProvider(
            endpoint="https://api.provider02.example.com",
            jwk_endpoint=_HTTP_MANIFEST,
        )


def test_provider_02_resolves_relative_jwk_endpoint_against_api_base(
    enforcing: None,
) -> None:
    provider = Provider02AttestationProvider(
        endpoint="https://api.provider02.example.com/v1"
    )
    assert provider._resolved_jwk_url() == (
        "https://api.provider02.example.com/.well-known/nexart-node.json"
    )
