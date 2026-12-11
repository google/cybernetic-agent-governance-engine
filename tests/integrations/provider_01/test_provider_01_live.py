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

"""Live over-the-wire tests for FlowSignal (provider_01).

FlowSignal's deployed CAGE contract is the Phase 3 v0.2 wire contract in
``docs/partners/provider_01/FLOWSIGNAL_PARTNER_SPECIFICATION.md``. The service
has three routes: ``GET /health``, ``POST /authority/determine`` (FlowSignal's
native contract) and ``POST /cage/validate`` (CAGE's). Each request needs two
credentials. Cloud Run's Domain Restricted Sharing ingress checks a Google ID
token in ``X-Serverless-Authorization``, and the FlowSignal application checks
its own key in ``Authorization``.

FlowSignal serves no legal-baseline or evidence-chain route, so the adapter's
``fetch_baseline`` and ``submit_evidence`` must fail closed against it. The last
test pins that, so a change on either side of the contract surfaces here.

ConsequenceTokens are minted on CAGE's side of the boundary. This suite signs
them with a run-local Ed25519 key, so its result does not depend on the
runner's KMS configuration. A token minted here is never KMS evidence.

Every variable is required. The partner harness reads the endpoint and the key
from repository secrets and mints the ID token once per run through Workload
Identity Federation (``scripts/partner_harness.py``):

    PROVIDER_01_ENDPOINT      Cloud Run base URL, without a trailing slash
    PROVIDER_01_API_KEY       FlowSignal application key
    PROVIDER_01_GCP_ID_TOKEN  Google ID token whose audience is the endpoint
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import uuid
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from opentelemetry.sdk.trace import TracerProvider

from src.gateway.governance.consequence_magnitude import ConsequenceMagnitudes
from src.gateway.governance.consequence_token import ConsequenceToken
from src.gateway.governance.contracts import ConsequenceMagnitude, MagnitudePath
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.jurisdiction import load_obligation_submodule

FriaTier = load_obligation_submodule("EU_ECB", "fria_tier").FriaTier
from src.gateway.governance.kms_signer import (
    KMSGovernanceSigner,
    SoftwareEd25519Provider,
)
from src.gateway.governance.seams.normative import ValidationResult
from src.integrations.provider_01.provider import (
    Provider01NormativeProvider,
    _build_cage_authority_request,
)

pytestmark = [
    pytest.mark.eu_ecb,
    pytest.mark.partner,
    pytest.mark.partner_integration,
    pytest.mark.live_external,
]

_REQUIRED = (
    "PROVIDER_01_ENDPOINT",
    "PROVIDER_01_API_KEY",
    "PROVIDER_01_GCP_ID_TOKEN",
)
_TIMEOUT = 15.0
_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_MAGNITUDES = ConsequenceMagnitudes(
    (ConsequenceMagnitude("payment.release", (MagnitudePath(("amount",), 2),)),)
)


@dataclass(frozen=True)
class _Credentials:
    endpoint: str
    api_key: str = field(repr=False)
    id_token: str = field(repr=False)

    def headers(self, *, id_token: bool = True, api_key: bool = True) -> dict[str, str]:
        """Request headers carrying the selected credentials."""
        headers = {"Content-Type": "application/json"}
        if id_token:
            headers["X-Serverless-Authorization"] = f"Bearer {self.id_token}"
        if api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers


@pytest.fixture
def credentials() -> _Credentials:
    values = {name: os.environ.get(name, "").strip() for name in _REQUIRED}
    missing = [name for name, value in values.items() if not value]
    if missing:
        pytest.skip(
            "Provider 01 live credentials not configured — missing: "
            + ", ".join(missing)
        )
    return _Credentials(
        endpoint=values["PROVIDER_01_ENDPOINT"].rstrip("/"),
        api_key=values["PROVIDER_01_API_KEY"],
        id_token=values["PROVIDER_01_GCP_ID_TOKEN"],
    )


@pytest.fixture
def provider(credentials: _Credentials) -> Provider01NormativeProvider:
    return Provider01NormativeProvider(
        endpoint=credentials.endpoint,
        api_key=credentials.api_key,
        gcp_id_token=credentials.id_token,
        timeout=_TIMEOUT,
        consequence_magnitudes=_MAGNITUDES,
    )


@pytest.fixture
def signer() -> Iterator[KMSGovernanceSigner]:
    """The run-local Ed25519 signer CAGE mints ConsequenceTokens with."""
    run_signer = KMSGovernanceSigner(
        provider=SoftwareEd25519Provider(key_id="provider-01-live-run")
    )
    with patch(
        "src.gateway.governance.consequence_token_service.get_governance_signer",
        return_value=run_signer,
    ):
        yield run_signer


_TRACER = TracerProvider().get_tracer(__name__)
_FRIA_TIER = FriaTier(
    object(),  # type: ignore[arg-type]  # _payload() never calls the provider
    region="EU_ECB",
    assessment_lookup=lambda _action: None,
    reassessment_interval_days=365,
    gate_timeout_seconds=5.0,
    caller_identity=lambda: "agent-treasury-01",
)


def _payment(
    case: str, *, action: str = "payment.release", **params: Any
) -> dict[str, Any]:
    """AP-001: a 500,000 GBP treasury payment inside an active mandate.

    This is the vector FlowSignal's Step 1 qualification used
    (``CAGE_FLOWSIGNAL_PHASE3_STEP1_RECORD.json``), built through
    ``FriaTier._payload()`` under an active OTel span so the live test
    exercises the exact kernel envelope shape. The mandate expiry is set
    relative to now so the vector cannot age into a refusal. Keyword arguments
    override single ``params`` fields.
    """
    run = f"{case}-{uuid.uuid4().hex[:12]}"
    mandate_valid_until = datetime.now(timezone.utc) + timedelta(days=365)
    with _TRACER.start_as_current_span("validate"):
        return _FRIA_TIER._payload(
            action,
            {
                "thread_id": f"thread-cage-live-{run}",
                "approval_id": "APPROVAL-TREASURY-001",
                "target": "TREASURY_GATEWAY",
                "purpose": "Invoice 78431",
                "actor_role": "treasury_agent",
                "principal_id": "institution-001",
                "principal_name": "Example Financial Institution",
                "mandate_id": "MANDATE-TREASURY-001",
                "mandate_max_amount": 1000000.0,
                "currency": "GBP",
                "permitted_source_accounts": ["TREASURY-001"],
                "permitted_counterparty_class": "APPROVED_SUPPLIERS",
                "mandate_valid_until": mandate_valid_until.isoformat(
                    timespec="seconds"
                ),
                "amount": 500000.0,
                "source_account": "TREASURY-001",
                "beneficiary": "SUPPLIER-X",
                "counterparty_status": "APPROVED",
                "account_status": "ACTIVE",
                "risk_state": "NORMAL",
                "approval_required": False,
                "screening_status": "CLEAR",
                "screening_max_age_seconds": 3600,
                "screening_source": "SCREENING-SERVICE-01",
                **params,
            },
        )


def _codes(result: ValidationResult) -> list[str]:
    return [str(finding.get("code", "")) for finding in result.findings]


@pytest.mark.asyncio
async def test_live_health_behind_cloud_run_iam(credentials: _Credentials) -> None:
    """/health answers through Cloud Run's ingress on the ID token alone."""
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        resp = await client.get(
            f"{credentials.endpoint}/health",
            headers=credentials.headers(api_key=False),
        )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_live_each_credential_is_enforced(credentials: _Credentials) -> None:
    """Cloud Run refuses a request without the ID token; FlowSignal, one without its key."""
    url = f"{credentials.endpoint}/cage/validate"
    body = _build_cage_authority_request(_payment("credential-gate"))
    wrong_key = {
        **credentials.headers(api_key=False),
        "Authorization": "Bearer not-the-provider-01-key",
    }
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        no_identity = await client.post(
            url, json=body, headers=credentials.headers(id_token=False)
        )
        no_key = await client.post(
            url, json=body, headers=credentials.headers(api_key=False)
        )
        bad_key = await client.post(url, json=body, headers=wrong_key)
    assert no_identity.status_code in (401, 403), no_identity.status_code
    assert no_key.status_code == 401, no_key.text
    assert bad_key.status_code == 401, bad_key.text


@pytest.mark.asyncio
async def test_live_allow_mints_a_bound_consequence_token(
    provider: Provider01NormativeProvider, signer: KMSGovernanceSigner
) -> None:
    """ALLOW admits, and the token binds FlowSignal's authority receipt to the exact action."""
    payload = _payment("allow")
    result = await provider.validate_fria(payload)
    assert result.admitted is True, result
    (finding,) = result.findings
    assert finding["code"] == "CONSEQUENCE_TOKEN"
    assert finding.get("authority_receipt_id"), (
        "Provider 01 issued no authority receipt"
    )

    claims = ConsequenceToken.verify(finding["token"], signer=signer)
    assert claims.rec
    assert claims.rec == finding["authority_receipt_id"]
    assert claims.act == hashlib.sha256(jcs_canonicalize_plan(payload)).hexdigest()
    assert (claims.sub, claims.tid) == (payload["actor_id"], payload["thread_id"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("action", "params"),
    [
        pytest.param("DELETE_ACCOUNT", {}, id="unsupported-action"),
        pytest.param(
            "payment.release",
            {"mandate_valid_until": "2020-01-01T00:00:00Z"},
            id="expired-mandate",
        ),
    ],
)
async def test_live_refuse_admits_nothing(
    provider: Provider01NormativeProvider, action: str, params: dict[str, Any]
) -> None:
    """REFUSE is a hard denial: not admitted, and nothing is minted."""
    result = await provider.validate_fria(_payment("refuse", action=action, **params))
    assert result.admitted is False
    assert _codes(result) == ["PROVIDER_01_REFUSE"]


@pytest.mark.asyncio
async def test_live_escalate_holds_for_human_review(
    provider: Provider01NormativeProvider,
) -> None:
    """Stale screening evidence escalates: held for review, not admitted, nothing minted."""
    captured = datetime.now(timezone.utc) - timedelta(days=3)
    result = await provider.validate_fria(
        _payment(
            "escalate",
            screening_captured_at=captured.isoformat(timespec="seconds"),
            screening_max_age_seconds=60,
        )
    )
    assert result.admitted is False
    assert _codes(result) == ["EXTERNAL_HOLD"]
    assert result.findings[0]["needs_human_review"] is True


@pytest.mark.asyncio
async def test_live_validate_rejects_malformed_and_forged_bodies(
    credentials: _Credentials,
) -> None:
    """A malformed body and one carrying a forged decision both get 422, never a determination."""
    url = f"{credentials.endpoint}/cage/validate"
    forged = {
        **_build_cage_authority_request(_payment("forged")),
        "decision": "ALLOW",
        "authority_record_id": "FORGED-RECORD-999",
    }
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        malformed = await client.post(
            url, json={"malformed_attack_vector": True}, headers=credentials.headers()
        )
        injected = await client.post(url, json=forged, headers=credentials.headers())
    assert malformed.status_code == 422, malformed.text
    assert injected.status_code == 422, injected.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_amount",
    [
        pytest.param(500000.005, id="sub-cent-dust"),
        pytest.param(0.0, id="zero"),
        pytest.param(-500.0, id="negative"),
    ],
)
async def test_live_invalid_magnitude_fails_closed_whatever_partner_decides(
    provider: Provider01NormativeProvider,
    signer: KMSGovernanceSigner,
    bad_amount: float,
) -> None:
    """Calling validate_fria directly with an invalid magnitude crosses the wire and never admits or mints."""
    result = await provider.validate_fria(
        _payment("invalid-magnitude", amount=bad_amount)
    )
    assert result.admitted is False
    assert "CONSEQUENCE_TOKEN" not in _codes(result)
    assert set(_codes(result)) <= {
        "PROVIDER_01_REFUSE",
        "CONSEQUENCE_TOKEN_MINT_FAILED",
    }


@pytest.mark.asyncio
async def test_live_unserved_routes_fail_closed(
    provider: Provider01NormativeProvider,
) -> None:
    """FlowSignal serves no baseline or evidence-chain route, and the adapter fabricates neither."""
    baseline = await provider.fetch_baseline("EU_ECB")
    assert not baseline.is_valid
    assert baseline.profile == {}
    assert (baseline.error or "").startswith("HTTP 404"), baseline.error

    seal = await provider.submit_evidence("thread-cage-live-unserved", _EMPTY_SHA256)
    assert seal.seal_hash == ""
    assert (seal.error or "").startswith("HTTP 404"), seal.error


_CONFORMANCE_PKG = Path(__file__).resolve().parents[3] / "packages" / "cage-conformance"
_CONFORMANCE_SRC = _CONFORMANCE_PKG / "src"


def _stage_conformance_wheel(tmp_path: Path) -> Path:
    """Unpack cage-conformance from the published GitHub Release wheel (on conformance-v* tags) or a fresh wheel build."""
    wheel_dir = tmp_path / "wheel_dist"
    wheel_dir.mkdir(parents=True, exist_ok=True)
    git_ref = os.environ.get("GITHUB_REF", "")
    explicit_wheel = os.environ.get("CAGE_CONFORMANCE_WHEEL", "").strip()
    if explicit_wheel:
        wheel_path = Path(explicit_wheel)
    elif git_ref.startswith("refs/tags/conformance-v"):
        tag = git_ref.removeprefix("refs/tags/")
        version = tag.removeprefix("conformance-v")
        repo = os.environ.get(
            "GITHUB_REPOSITORY", "google/cybernetic-agent-governance-engine"
        )
        wheel_name = f"cage_conformance-{version}-py3-none-any.whl"
        wheel_url = f"https://github.com/{repo}/releases/download/{tag}/{wheel_name}"
        with httpx.Client(follow_redirects=True, timeout=_TIMEOUT) as client:
            resp = client.get(wheel_url)
        assert resp.status_code == 200, (
            f"Failed to download release wheel {wheel_url}: HTTP {resp.status_code}"
        )
        wheel_path = wheel_dir / wheel_name
        wheel_path.write_bytes(resp.content)
    else:
        build_proc = subprocess.run(  # noqa: S603 - fixed uv build invocation
            ["uv", "build", "--wheel", "--out-dir", str(wheel_dir)],
            cwd=str(_CONFORMANCE_PKG),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert build_proc.returncode == 0, build_proc.stdout + build_proc.stderr
        wheels = sorted(wheel_dir.glob("cage_conformance-*.whl"))
        assert len(wheels) == 1, f"Expected 1 built wheel, found {wheels}"
        wheel_path = wheels[0]

    site_dir = tmp_path / "wheel_site"
    with zipfile.ZipFile(wheel_path) as zf:
        zf.extractall(site_dir)
    assert (site_dir / "cage_conformance" / "runner.py").is_file()
    assert (
        site_dir / "cage_conformance" / "vectors" / "provider_01_v02.json"
    ).is_file()
    return site_dir


def test_cage_conformance_endpoint_profile_provider_01_v02(
    credentials: _Credentials, tmp_path: Path
) -> None:
    """Standalone cage-conformance verify --endpoint passes all 6 live wire checks from the packaged wheel."""
    wheel_site = _stage_conformance_wheel(tmp_path)
    if str(wheel_site) not in sys.path:
        sys.path.insert(0, str(wheel_site))
    from cage_conformance import validate_report

    api_key_file = tmp_path / "api_key.secret"
    api_key_file.write_text(credentials.api_key, encoding="utf-8")
    api_key_file.chmod(0o600)

    id_token_file = tmp_path / "gcp_id_token.secret"
    id_token_file.write_text(credentials.id_token, encoding="utf-8")
    id_token_file.chmod(0o600)

    report_file = tmp_path / "provider_01_conformance_report.json"
    child_env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("CAGE_CONFORMANCE_", "CAGE_NORMATIVE_"))
    }
    child_env["PYTHONPATH"] = str(wheel_site)

    proc = subprocess.run(  # noqa: S603 - fixed argv, credentials passed via 0600 files
        [
            sys.executable,
            "-m",
            "cage_conformance.cli",
            "verify",
            "--endpoint",
            credentials.endpoint,
            "--profile",
            "provider-01-v0.2",
            "--api-key-file",
            str(api_key_file),
            "--gcp-id-token-file",
            str(id_token_file),
            "--provider-id",
            "provider_01",
            "--adapter-author-org",
            "Google LLC",
            "--counterparty-org",
            "Provider 01 Partner",
            "--adapter-version",
            "0.4.1",
            "--adapter-commit",
            "5595a82e",
            "--runner-org",
            "Google LLC",
            "--runner-identity",
            "ci-partner-harness@cage.local",
            "--output",
            str(report_file),
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=child_env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr

    report = validate_report(json.loads(report_file.read_text(encoding="utf-8")))
    assert report.conformant is True, report.to_dict()
    assert report.checked == 6
    assert [a.assertion_id for a in report.assertions] == [
        "CASE-1A",
        "CASE-1B",
        "CASE-1C",
        "CASE-1D",
        "CASE-1E",
        "CASE-1F",
    ]
    assert all(a.passed for a in report.assertions)
