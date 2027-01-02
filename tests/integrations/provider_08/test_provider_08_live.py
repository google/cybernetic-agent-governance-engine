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

"""Live integration tests for Verdict Systems (provider_08).

Executes live HTTP requests against the Verdict sandbox endpoint
(https://verdict.systems/api/cage) over the physical wire.

ConsequenceTokens are minted on CAGE's side of the boundary using a run-local
Ed25519 key (``SoftwareEd25519Provider``) so the live run does not depend on
the runner's Cloud KMS configuration (``ci-partner-integration.yml`` leaves
``KMS_GOVERNANCE_KEY`` unset for ``provider_08``). A token minted here verifies
the live integration flow and is never Cloud KMS evidence.

Markers:
    partner_integration: External partner integration tests
    live_external: Hits external partner APIs (requires network)
    partner: Partner adapter facet
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from unittest.mock import patch

import httpx
import pytest

from src.cage_finance import CONSEQUENCE_MAGNITUDES
from src.gateway.governance.consequence_magnitude import ConsequenceMagnitudes
from src.gateway.governance.consequence_token import ConsequenceToken
from src.gateway.governance.consequence_token_service import (
    FINDING_CODE_CONSEQUENCE_TOKEN,
    FINDING_CODE_CONSEQUENCE_TOKEN_MINT_FAILED,
)
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.kms_signer import (
    KMSGovernanceSigner,
    SoftwareEd25519Provider,
)
from src.gateway.governance.seams.normative import (
    NormativeBaseline,
    ValidationResult,
)
from src.integrations.provider_08.adapter import (
    FINDING_CODE_ENDPOINT_ERROR,
    FINDING_CODE_PARSE_ERROR,
    Provider08NormativeProvider,
)

pytestmark = [
    pytest.mark.partner_integration,
    pytest.mark.live_external,
    pytest.mark.partner,
]

_DEFAULT_LIVE_ENDPOINT = "https://verdict.systems/api/cage"
_MAGNITUDES = ConsequenceMagnitudes(CONSEQUENCE_MAGNITUDES)


def _get_live_config() -> tuple[str, str]:
    endpoint = (
        os.environ.get("PROVIDER_08_ENDPOINT")
        or os.environ.get("CAGE_NORMATIVE_ENDPOINT")
        or _DEFAULT_LIVE_ENDPOINT
    ).rstrip("/")
    api_key = (
        os.environ.get("PROVIDER_08_API_KEY")
        or os.environ.get("CAGE_NORMATIVE_API_KEY_SECRET", "")
    ).strip()
    return endpoint, api_key


def _build_live_provider() -> Provider08NormativeProvider:
    endpoint, api_key = _get_live_config()
    return Provider08NormativeProvider(
        endpoint=endpoint,
        api_key=api_key,
        timeout_seconds=10.0,
        consequence_magnitudes=_MAGNITUDES,
    )


@contextmanager
def _run_local_signer() -> Iterator[KMSGovernanceSigner]:
    run_signer = KMSGovernanceSigner(
        provider=SoftwareEd25519Provider(key_id="provider-08-live-run")
    )
    with patch(
        "src.gateway.governance.consequence_token_service.get_governance_signer",
        return_value=run_signer,
    ):
        yield run_signer


@pytest.fixture
def live_provider() -> Provider08NormativeProvider:
    return _build_live_provider()


@pytest.fixture
def signer() -> Iterator[KMSGovernanceSigner]:
    """Run-local Ed25519 signer CAGE mints ConsequenceTokens with."""
    with _run_local_signer() as run_signer:
        yield run_signer


@pytest.mark.asyncio
async def test_live_discovery_endpoint() -> None:
    """Verify live discovery document is reachable over the wire."""
    endpoint, _ = _get_live_config()
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(endpoint)
        assert resp.status_code == 200, (
            f"Discovery failed: {resp.status_code} {resp.text}"
        )
        data = resp.json()
        assert data.get("provider") == "verdict.systems"
        assert "regions" in data
        assert "EU_ECB" in data["regions"]


@pytest.mark.asyncio
async def test_live_fetch_baseline_eu_ecb(
    live_provider: Provider08NormativeProvider,
) -> None:
    """Verify live baseline retrieval from Verdict sandbox without auth."""
    baseline = await live_provider.fetch_baseline("EU_ECB")
    assert isinstance(baseline, NormativeBaseline)
    assert baseline.region == "EU_ECB"
    assert baseline.error is None, f"Baseline fetch failed: {baseline.error}"
    assert baseline.is_valid
    assert baseline.etag != ""
    assert isinstance(baseline.profile, dict)


@pytest.mark.asyncio
async def test_live_fetch_baseline_unknown_region(
    live_provider: Provider08NormativeProvider,
) -> None:
    """Verify live fail-closed behavior on non-existent region."""
    baseline = await live_provider.fetch_baseline("UNKNOWN_REGION_XYZ")
    assert isinstance(baseline, NormativeBaseline)
    assert baseline.is_valid is False
    assert baseline.error is not None
    assert "404" in baseline.error


@pytest.mark.asyncio
async def test_live_validate_fria_fail_closed_without_key() -> None:
    """Verify keyed validation endpoint fails closed (401/503 -> ENDPOINT_ERROR) without an API key."""
    endpoint, _ = _get_live_config()
    unkeyed_provider = Provider08NormativeProvider(
        endpoint=endpoint,
        api_key="",
        timeout_seconds=10.0,
        consequence_magnitudes=_MAGNITUDES,
    )
    payload = {
        "thread_id": "thread-cage-live-test-unkeyed-01",
        "action": "execute_trade",
        "params": {"amount": 2500.0},
        "action_hash": "a" * 64,
        "agent_id": "agent://test",
        "policy_version": "v1.0",
    }
    result = await unkeyed_provider.validate_fria(payload)
    assert isinstance(result, ValidationResult)
    assert result.admitted is False
    assert result.findings, "Expected ENDPOINT_ERROR finding on unkeyed call"
    assert result.findings[0]["code"] == FINDING_CODE_ENDPOINT_ERROR


@pytest.mark.asyncio
async def test_live_validate_fria_with_key(
    live_provider: Provider08NormativeProvider,
    signer: KMSGovernanceSigner,
) -> None:
    """Verify keyed FRIA ALLOW mints and verifies a bound ConsequenceToken."""
    _, api_key = _get_live_config()
    assert api_key, (
        "PROVIDER_08_API_KEY (or CAGE_NORMATIVE_API_KEY_SECRET) must be set "
        "for keyed Verdict live FRIA verification"
    )
    payload = {
        "thread_id": f"thread-cage-live-test-keyed-{uuid.uuid4().hex[:12]}",
        "action": "execute_trade",
        "params": {"amount": 2500.0},
        "action_hash": "a" * 64,
        "agent_id": "agent://test",
        "policy_version": "v1.0",
    }
    result = await live_provider.validate_fria(payload)
    assert isinstance(result, ValidationResult)
    assert result.findings, "Expected non-empty findings from live keyed FRIA response"
    codes = [f.get("code") for f in result.findings]
    assert FINDING_CODE_ENDPOINT_ERROR not in codes, (
        f"Keyed FRIA request failed over the wire: {result.findings}"
    )
    assert FINDING_CODE_PARSE_ERROR not in codes, (
        f"Keyed FRIA response failed schema validation: {result.findings}"
    )
    assert FINDING_CODE_CONSEQUENCE_TOKEN_MINT_FAILED not in codes, (
        f"Keyed FRIA ALLOW failed ConsequenceToken minting: {result.findings}"
    )
    assert result.admitted is True, (
        f"Expected ALLOW + minted ConsequenceToken on valid FRIA payload, got: {result.findings}"
    )
    token_finding = result.findings[0]
    assert token_finding["code"] == FINDING_CODE_CONSEQUENCE_TOKEN
    assert token_finding.get("authority_record_id")
    claims = ConsequenceToken.verify(token_finding["token"], signer=signer)
    assert claims.rec
    assert claims.rec == token_finding["authority_record_id"]
    assert claims.act == hashlib.sha256(jcs_canonicalize_plan(payload)).hexdigest()
    assert (claims.sub, claims.tid) == (payload["agent_id"], payload["thread_id"])
    assert any(f.get("provider") == "provider_08" for f in result.findings[1:])
