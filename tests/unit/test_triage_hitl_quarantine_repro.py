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

"""HITL WebAuthn step-up binding, NeMo approver allow-list, and quarantine reach.

Triage reproduction. Every test asserts the secure behaviour:

* Claim 1a (RESIDUAL): ``POST /v1/defer/{defer_id}/escalate`` stamps
  ``auth_method`` from ``OperatorPrincipal.channel_provenance`` (``"OIDC"``),
  and ``ApprovalRecord.verify_webauthn_challenge()`` requires ``signature``
  and ``authenticator_data`` only when ``auth_method == "WEBAUTHN"``. An
  enforcing posture therefore records an approval that carries a caller-minted
  ``clientDataJSON`` and no authenticator assertion at all.
* Claim 1b (FIXED): a static ``(client_data_json, challenge_binding)`` pair
  minted for one parked decision must not be accepted for another one.
* Claim 2a (FIXED): ``/v1/nemo/approve-refinement/*`` must fail closed when
  ``CAGE_NEMO_APPROVER_IDENTITIES`` is unset.
* Claims 2b and 2c (RESIDUAL): a workload quarantined by CAGE must be refused
  on ``POST /governance/state-commitments`` and on ``/v1/nemo/*``. Only the
  inference proxy consults ``is_workload_quarantined()`` today, and no
  middleware in front of these routes does.

Residual tests are ``xfail(strict=True, raises=AssertionError)``: XFAIL means
the gap reproduced. A fix turns them into XPASS, which strict mode reports as a
failure, so the marker is removed in the fixing change. Harness problems raise
``RuntimeError`` so they surface as errors instead of being absorbed by xfail.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import patch

import fakeredis.aioredis
import httpx
import pytest
from fastapi import FastAPI

pytestmark = [pytest.mark.unit, pytest.mark.local]

ADVISOR = (
    "cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
)
PEER = "peer-agent.governance-stack.serviceaccount.identity.linkerd.cluster.local"
POD_IP = "10.112.0.43"
ALICE = "alice@example.com"
BOB = "bob@example.com"
OIDC_ISSUER = "https://idp.cage.example"
OIDC_AUDIENCE = "cage-compliance-bridge"

_RESIDUAL: dict[str, Any] = {"strict": True, "raises": AssertionError}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _caller_minted_client_data(challenge_hex: str) -> str:
    """W3C CollectedClientData built by the caller; no authenticator is involved."""
    return _b64url(
        json.dumps(
            {
                "type": "webauthn.get",
                "challenge": _b64url(bytes.fromhex(challenge_hex)),
                "origin": "https://console.cage.example.org",
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )


def _caller_computable_binding(defer_id: str, approver_urn: str) -> str:
    """A binding the queue accepts that any caller can compute (no server secret)."""
    return hashlib.sha256(
        f"cage-hitl-v1:{defer_id}:{approver_urn}".encode()
    ).hexdigest()


def _oidc_approval_without_assertion(defer_id: str, approver_urn: str) -> Any:
    """The record ``defer_escalate()`` builds for an OIDC operator, with no assertion."""
    from src.gateway.governance.defer_queue import ApprovalRecord

    binding = _caller_computable_binding(defer_id, approver_urn)
    return ApprovalRecord(
        approver_urn=approver_urn,
        approved_at_utc="2026-11-17T00:00:00+00:00",
        auth_method="OIDC",
        auth_principal_hash=hashlib.sha256(approver_urn.encode()).hexdigest(),
        client_data_json=_caller_minted_client_data(binding),
        challenge_binding=binding,
    )


async def _queue_with_parked(*defer_ids: str) -> Any:
    from src.gateway.governance.defer_queue import (
        DeferQueue,
        DeferReason,
        DeferToken,
    )

    queue = DeferQueue(fakeredis.aioredis.FakeRedis(decode_responses=True))
    for defer_id in defer_ids:
        await queue.park(
            DeferToken(
                defer_id=defer_id,
                thread_id=f"thread-{defer_id}",
                defer_reason=DeferReason.HITL_REQUIRED,
                ttl_seconds=300,
                opa_input_snapshot={
                    "action": "execute_trade",
                    "params": {"symbol": "NVDA", "amount": 25000},
                },
            )
        )
    return queue


def _operator_jwt(sub: str, kid: str) -> tuple[str, str]:
    """Return ``(jwt, jwks_json)`` for a human operator signed by an out-of-band key."""
    import jwt as pyjwt
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "x": _b64url(numbers.x.to_bytes(32, "big")),
                "y": _b64url(numbers.y.to_bytes(32, "big")),
                "kid": kid,
                "use": "sig",
                "alg": "ES256",
            }
        ]
    }
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": OIDC_ISSUER,
            "aud": OIDC_AUDIENCE,
            "sub": sub,
            "iat": now,
            "exp": now + 300,
        },
        key,
        algorithm="ES256",
        headers={"kid": kid},
    )
    return token, json.dumps(jwks)


async def _mesh_post(
    app: FastAPI, path: str, body: dict[str, Any], identity: str
) -> httpx.Response:
    """POST as a meshed workload: the TCP peer is the pod IP, as the Linkerd proxy is."""
    transport = httpx.ASGITransport(app=app, client=(POD_IP, 50000))
    async with httpx.AsyncClient(
        transport=transport, base_url=f"http://{POD_IP}:8080"
    ) as client:
        return await client.post(path, json=body, headers={"l5d-client-id": identity})


def _identity_gated(app: FastAPI) -> FastAPI:
    from src.gateway.server.workload_identity import (
        IdentityPolicy,
        WorkloadIdentityMiddleware,
    )

    app.add_middleware(
        WorkloadIdentityMiddleware,
        policy=IdentityPolicy(trusted=frozenset({ADVISOR, PEER})),
    )
    return app


def _nemo_app(redis: Any) -> FastAPI:
    """The gateway's ``/v1/nemo/*`` handlers behind the production identity middleware."""
    import src.gateway.server.hybrid_server as gateway

    app = FastAPI()
    app.add_api_route(
        "/v1/nemo/propose-refinement",
        gateway.propose_nemo_refinement,
        methods=["POST"],
    )
    app.add_api_route(
        "/v1/nemo/apply-refinement",
        gateway.apply_nemo_refinement,
        methods=["POST"],
    )
    app.add_api_route(
        "/v1/nemo/approve-refinement/{proposal_id}",
        gateway.approve_nemo_refinement,
        methods=["POST"],
    )
    app.state.redis = redis
    return _identity_gated(app)


def _state_commitment_app(sink: Any) -> FastAPI:
    """``/governance/state-commitments`` mounted as in ``hybrid_server``."""
    from src.gateway.governance.evidence.state_commitment import (
        StateCommitmentService,
    )
    from src.gateway.server.state_commitment_api import router

    governance = FastAPI()
    governance.include_router(router)
    governance.state.state_commitments = StateCommitmentService(sink)
    root = FastAPI()
    root.mount("/governance", governance)
    return _identity_gated(root)


def _state_commitment_body() -> dict[str, Any]:
    from src.gateway.governance.seams.state_commitment import StateCommitmentLinkage

    return {
        "snapshot": {"loop_count": 1},
        "linkage": StateCommitmentLinkage(
            namespace="provider_02",
            bundle_id="b-1",
            step_id="s-1",
            thread_id="t-1",
            label="evaluator",
        ).to_dict(),
    }


@pytest.fixture
async def quarantined_advisor() -> AsyncIterator[Any]:
    """Quarantine ``ADVISOR`` through CAGE's own actuator and bind the shared predicate."""
    from src.gateway.governance.quarantine_actuator import (
        InferenceProxySvidQuarantineActuator,
        bind_quarantine_redis,
        get_quarantine_redis,
    )
    from src.gateway.governance.seams.quarantine import (
        QuarantineDirective,
        QuarantineTriggerReason,
    )

    previous = get_quarantine_redis()
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    receipt = await InferenceProxySvidQuarantineActuator(redis).quarantine_workload(
        QuarantineDirective(
            thread_id="thread-quarantined",
            agent_svid=ADVISOR,
            sandbox_id="sandbox-quarantined",
            reason=QuarantineTriggerReason.CRITICAL_CBF_BREACH,
            violation_codes=("CBF_BREACH",),
            issued_at=int(time.time()),
            correlation_id="corr-quarantined",
            nonce="nonce-quarantined",
            refusal_proof_hash="a" * 64,
        )
    )
    if not receipt.quarantined:
        raise RuntimeError(f"harness: quarantine was not applied: {receipt}")
    bind_quarantine_redis(redis)
    try:
        yield redis
    finally:
        bind_quarantine_redis(previous)


# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------


async def test_precondition_advisor_is_quarantined(quarantined_advisor: Any) -> None:
    from src.gateway.governance.quarantine_actuator import is_workload_quarantined

    assert await is_workload_quarantined(agent_svid=ADVISOR) is True
    assert await is_workload_quarantined(agent_svid=PEER) is False


# ---------------------------------------------------------------------------
# Claim 1: HITL WebAuthn step-up on /v1/defer/{defer_id}/escalate
# ---------------------------------------------------------------------------


async def test_claim_1b_static_pair_minted_for_one_decision_is_refused_for_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.gateway.governance.defer_queue import ApprovalStatus

    monkeypatch.setenv("CAGE_ENV", "production")
    queue = await _queue_with_parked("decision-a", "decision-b")
    minted_for_a = _oidc_approval_without_assertion("decision-a", ALICE)

    # Positive control: the pair is accepted for the decision it was minted for.
    # (This leans on claim 1a; once 1a is fixed, mint the pair with an assertion.)
    status, _ = await queue.approve("decision-a", minted_for_a)
    assert status is ApprovalStatus.PARTIAL_QUORUM

    # The same static pair, replayed against another parked decision, is refused.
    with pytest.raises(
        ValueError, match="WebAuthn challenge binding verification failed"
    ):
        await queue.approve("decision-b", minted_for_a)


@pytest.mark.xfail(
    reason=(
        "claim 1a residual: signature/authenticator_data are required only "
        "when auth_method == 'WEBAUTHN'"
    ),
    **_RESIDUAL,
)
async def test_claim_1a_queue_refuses_approval_without_authenticator_assertion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.gateway.governance.defer_queue import ApprovalStatus

    monkeypatch.setenv("CAGE_ENV", "production")
    queue = await _queue_with_parked("decision-a")
    try:
        record = _oidc_approval_without_assertion("decision-a", ALICE)
        status, _ = await queue.approve("decision-a", record)
    except ValueError:
        return  # refused at construction or at approval: the secure outcome
    if status is not ApprovalStatus.PARTIAL_QUORUM:
        raise RuntimeError(f"harness: unexpected approval status {status!r}")
    raise AssertionError(
        "enforcing posture recorded an approval with no WebAuthn signature or "
        "authenticatorData (auth_method='OIDC')"
    )


@pytest.mark.xfail(
    reason=(
        "claim 1a residual: /escalate stamps auth_method='OIDC', so the "
        "assertion-field check never runs on the HTTP path"
    ),
    **_RESIDUAL,
)
async def test_claim_1a_escalate_refuses_oidc_approval_without_authenticator_assertion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.compliance_bridge import oidc_verifier
    from src.compliance_bridge.main import app

    operator_jwt, jwks_json = _operator_jwt(ALICE, kid="kid-claim-1a")
    for name, value in {
        "CAGE_ENV": "production",
        "CAGE_OPERATOR_IDENTITY_ALLOW_OIDC": "true",
        "CAGE_OPERATOR_OIDC_ISSUER": OIDC_ISSUER,
        "CAGE_OPERATOR_OIDC_AUDIENCE": OIDC_AUDIENCE,
        "CAGE_OPERATOR_JWKS_JSON": jwks_json,
        "CAGE_TRUSTED_OPERATOR_IDENTITIES": f"{ALICE},{BOB}",
        "REDIS_URL": "redis://defer-queue.invalid:6379",
    }.items():
        monkeypatch.setenv(name, value)
    oidc_verifier.reset_oidc_verifier()

    queue = await _queue_with_parked("decision-a")
    binding = _caller_computable_binding("decision-a", ALICE)
    body = {
        "client_data_json": _caller_minted_client_data(binding),
        "challenge_binding": binding,
    }
    with patch(
        "src.gateway.governance.defer_queue.get_shared_defer_queue",
        return_value=queue,
    ):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://compliance-bridge.test",
        ) as client:
            response = await client.post(
                "/v1/defer/decision-a/escalate",
                json=body,
                headers={"Authorization": f"Bearer {operator_jwt}"},
            )

    if response.status_code not in (200, 400):
        raise RuntimeError(
            f"harness: unexpected {response.status_code}: {response.text}"
        )
    assert response.status_code == 400, (
        "escalate accepted an OIDC approval with no WebAuthn signature or "
        f"authenticatorData in an enforcing posture: {response.text}"
    )


# ---------------------------------------------------------------------------
# Claim 2: NeMo approver allow-list and quarantine reach
# ---------------------------------------------------------------------------


async def test_claim_2a_nemo_approval_fails_closed_without_approver_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CAGE_NEMO_APPROVER_IDENTITIES", raising=False)
    app = _nemo_app(fakeredis.aioredis.FakeRedis(decode_responses=True))

    staged = await _mesh_post(
        app,
        "/v1/nemo/propose-refinement",
        {"control_id": "A.5.2", "verdict": "FAIL"},
        ADVISOR,
    )
    assert staged.status_code == 200, staged.text
    proposal_id = staged.json()["proposal_id"]

    # A second admitted workload, not the proposer, decides the proposal. A
    # rejection needs no rails, so the outcome isolates the allow-list check.
    decided = await _mesh_post(
        app,
        f"/v1/nemo/approve-refinement/{proposal_id}",
        {
            "approved": False,
            "reviewer": "risk-officer@example.com",
            "rationale": "not justified",
        },
        PEER,
    )
    assert decided.status_code == 403, decided.text
    assert "CAGE_NEMO_APPROVER_IDENTITIES" in decided.text


@pytest.mark.xfail(
    reason="claim 2b residual: state-commitments does not consult quarantine",
    **_RESIDUAL,
)
async def test_claim_2b_quarantined_workload_cannot_commit_state(
    quarantined_advisor: Any,
) -> None:
    from tests.integrations.provider_02.state_commitment_support import (
        RecordingEvidenceSink,
    )

    sink = RecordingEvidenceSink()
    response = await _mesh_post(
        _state_commitment_app(sink),
        "/governance/state-commitments",
        _state_commitment_body(),
        ADVISOR,
    )
    if response.status_code not in (200, 403):
        raise RuntimeError(
            f"harness: unexpected {response.status_code}: {response.text}"
        )
    assert response.status_code == 403, (
        f"quarantined workload committed agent state: {response.text}"
    )
    assert sink.payloads == []


@pytest.mark.xfail(
    reason="claim 2c residual: /v1/nemo/* does not consult quarantine",
    **_RESIDUAL,
)
@pytest.mark.parametrize(
    "path", ["/v1/nemo/propose-refinement", "/v1/nemo/apply-refinement"]
)
async def test_claim_2c_quarantined_workload_cannot_stage_nemo_refinement(
    quarantined_advisor: Any, path: str
) -> None:
    response = await _mesh_post(
        _nemo_app(fakeredis.aioredis.FakeRedis(decode_responses=True)),
        path,
        {"control_id": "A.5.2", "verdict": "FAIL", "source": "quarantined-agent"},
        ADVISOR,
    )
    if response.status_code not in (200, 403):
        raise RuntimeError(
            f"harness: unexpected {response.status_code}: {response.text}"
        )
    assert response.status_code == 403, (
        f"quarantined workload staged a NeMo refinement via {path}: {response.text}"
    )
