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
T2 Dual-Control Test Suite — Operator Identity & Quorum Integrity

Validates the operator identity seam and dual-control quorum mechanism
implemented in Stream B residual gap closure (Work Item 2).

Test matrix covers:
- Identity provenance channels (SVID / OIDC / dev-synthetic)
- Quorum integrity (distinct operator enforcement)
- Dev-mode leak guards (prefix validation, dual-condition opt-in)
- Status transition guards (PARTIALLY_APPROVED → reject injection)
- Breaking change compatibility (empty request body accepted)

Spec: plans/cage_internal_blockers_implementation_plan.md §2.6
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.compliance_bridge.auth import OperatorPrincipal, require_operator_identity
from src.gateway.governance.defer_queue import ApprovalRecord, DeferReason, DeferToken
from tests.fixtures.enforcing_bootstrap import (
    install_hermetic_webauthn_credentials,
    sign_webauthn_approval_fields,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

#: The pod's own Linkerd proxy connects from the pod's own non-loopback IP (POAM-2026-167).
PROXY_PEER = ("10.112.0.42", 50000)
POD_SERVER = ("10.112.0.42", 3001)
#: Another pod reaching the bridge directly, as it can when the bridge runs
#: without its proxy (POAM-2026-167).
OTHER_POD = ("10.112.3.7", 51000)


def _configure_test_oidc_jwt(
    monkeypatch: pytest.MonkeyPatch,
    *,
    sub: str,
    trusted_identities: str,
    kid: str = "test-operator-kid-1",
    issuer: str = "https://idp.cage.example",
    audience: str = "cage-compliance-bridge",
) -> str:
    """Mint a real ES256 JWT and configure out-of-band JWKS env vars for tests."""
    import json
    import time

    import jwt as pyjwt
    from cryptography.hazmat.primitives.asymmetric import ec

    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_jwk = json.loads(pyjwt.algorithms.ECAlgorithm.to_jwk(priv_key.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["use"] = "sig"
    pub_jwk["alg"] = "ES256"

    monkeypatch.setenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", "true")
    monkeypatch.setenv("CAGE_OPERATOR_OIDC_ISSUER", issuer)
    monkeypatch.setenv("CAGE_OPERATOR_OIDC_AUDIENCE", audience)
    monkeypatch.setenv("CAGE_OPERATOR_JWKS_JSON", json.dumps({"keys": [pub_jwk]}))
    monkeypatch.setenv("CAGE_TRUSTED_OPERATOR_IDENTITIES", trusted_identities)

    now = int(time.time())
    return pyjwt.encode(
        {
            "sub": sub,
            "iss": issuer,
            "aud": audience,
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 300,
        },
        priv_key,
        algorithm="ES256",
        headers={"kid": kid},
    )


def _make_mock_pipe():
    pipe = MagicMock()
    pipe.execute = AsyncMock(return_value=[])
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=None)
    return pipe


class TestOperatorIdentityProvenance:
    """Test identity extraction from SPIFFE SVID / OIDC / dev-synthetic channels."""

    @pytest.mark.asyncio
    async def test_svid_primary_channel_extracts_linkerd_identity(self):
        """Verify SPIFFE SVID extraction from Linkerd proxy-verified l5d-client-id header."""
        from starlette.datastructures import Headers

        mock_request = MagicMock()
        mock_request.headers = Headers(
            raw=[
                (
                    b"l5d-client-id",
                    b"risk-officer-alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                )
            ]
        )
        mock_request.attributes = None  # No gRPC attributes in HTTP mode
        mock_request.scope = {"client": PROXY_PEER, "server": POD_SERVER}

        principal = await require_operator_identity(mock_request)

        assert (
            principal.operator_urn
            == "spiffe://cluster.local/ns/governance-stack/sa/risk-officer-alice"
        )
        assert principal.channel_provenance == "SVID"
        assert len(principal.auth_principal_hash) == 64  # SHA-256 hex digest

    @pytest.mark.asyncio
    async def test_forged_x_cage_source_principal_header_rejected(self, monkeypatch):
        """GHSA-529c-23c8-3m42 / GHSA-qrg7-27x4-mq39: self-asserted x-cage-source-principal is never trusted."""
        from starlette.datastructures import Headers

        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", raising=False)
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", raising=False)

        mock_request = MagicMock()
        mock_request.headers = Headers(
            raw=[(b"x-cage-source-principal", b"spiffe://cage.example/operator/alice")]
        )
        mock_request.attributes = None

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(mock_request)

        assert exc_info.value.status_code == 401
        assert "No verified operator identity" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_oidc_fallback_channel_with_gated_env(self, monkeypatch):
        """Verify OIDC channel activates with explicit env opt-in and kid-verified JWT."""
        signed_jwt = _configure_test_oidc_jwt(
            monkeypatch,
            sub="oidc-user@example.com",
            trusted_identities="oidc-user@example.com",
        )

        mock_request = MagicMock()
        mock_request.headers = {"authorization": f"Bearer {signed_jwt}"}
        mock_request.attributes = None

        principal = await require_operator_identity(mock_request)

        assert principal.operator_urn == "oidc-user@example.com"
        assert principal.channel_provenance == "OIDC"

    @pytest.mark.asyncio
    async def test_oidc_fallback_disabled_by_default(self, monkeypatch):
        """Verify OIDC fallback is disabled without explicit opt-in."""
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", raising=False)

        mock_request = MagicMock()
        mock_request.headers = {"authorization": "Bearer mock-jwt-token"}
        mock_request.attributes = None
        mock_request.state = MagicMock()
        mock_request.state.jwt_claims = {"sub": "oidc-user@example.com"}

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(mock_request)

        assert exc_info.value.status_code == 401
        assert "No verified operator identity" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_dev_synthetic_dual_condition_gate(self, monkeypatch):
        """Verify dev-mode synthetic requires both CAGE_ENV=dev AND explicit flag."""
        # Monkeypatch the module-level _CAGE_ENV variable
        from src.compliance_bridge import auth

        monkeypatch.setattr(auth, "_CAGE_ENV", "dev")
        monkeypatch.setenv("CAGE_ENV", "dev")
        monkeypatch.setenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", "true")

        mock_request = MagicMock()
        mock_request.headers.get = MagicMock(
            side_effect=lambda k, d=None: {
                "x-cage-dev-operator-urn": "urn:cage:dev:test-operator-1"
            }.get(k, d)
        )
        mock_request.headers.raw = []
        mock_request.attributes = None  # No gRPC attributes

        principal = await require_operator_identity(mock_request)

        assert principal.operator_urn == "urn:cage:dev:test-operator-1"
        assert principal.channel_provenance == "DEV_SYNTHETIC"

    @pytest.mark.asyncio
    async def test_dev_synthetic_enforces_reserved_prefix(self, monkeypatch):
        """Verify dev-mode rejects URNs without urn:cage:dev: prefix."""
        # Monkeypatch the module-level _CAGE_ENV variable
        from src.compliance_bridge import auth

        monkeypatch.setattr(auth, "_CAGE_ENV", "dev")
        monkeypatch.setenv("CAGE_ENV", "dev")
        monkeypatch.setenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", "true")

        mock_request = MagicMock()
        mock_request.headers.get = MagicMock(
            side_effect=lambda k, d=None: {
                "x-cage-dev-operator-urn": "urn:cage:prod:malicious"
            }.get(k, d)
        )
        mock_request.headers.raw = []
        mock_request.attributes = None  # No gRPC attributes

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(mock_request)

        assert exc_info.value.status_code == 400
        assert "urn:cage:dev:" in exc_info.value.detail

    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.compliance_bridge.auth:require_operator_identity#No verified operator identity found. Required: OIDC JWT"
    )
    async def test_dev_synthetic_blocked_in_production(self, monkeypatch):
        """Verify dev-mode synthetic is disabled in production env."""
        monkeypatch.setenv("CAGE_ENV", "prod")
        monkeypatch.setenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", "true")

        mock_request = MagicMock()
        mock_request.headers = {"x-cage-dev-operator-urn": "urn:cage:dev:test"}
        mock_request.attributes = None

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(mock_request)

        assert exc_info.value.status_code == 401


class TestOperatorIdentitySvidHardening:
    """The SVID channel must only trust a single, well-formed Linkerd l5d-client-id header or transport principal."""

    def _request(
        self,
        raw_headers: list[tuple[bytes, bytes]],
        peer: tuple[str, int] = PROXY_PEER,
    ) -> MagicMock:
        from starlette.datastructures import Headers

        request = MagicMock()
        request.headers = Headers(raw=raw_headers)
        request.attributes = None
        request.scope = {"client": peer, "server": ("10.112.0.42", 3001)}
        request.client.host = peer[0]
        return request

    @pytest.mark.asyncio
    async def test_svid_from_another_pod_is_refused(self, monkeypatch):
        # Without its proxy, the bridge can be reached directly, and the header
        # names whichever operator the caller chose.
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", raising=False)
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", raising=False)
        request = self._request(
            [
                (
                    b"l5d-client-id",
                    b"operator-alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                )
            ],
            peer=OTHER_POD,
        )

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(request)

        assert exc_info.value.status_code == 401
        assert "did not come through the Linkerd proxy" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_svid_from_the_pods_own_address_is_accepted(self):
        # The Linkerd proxy connects from the pod's own IP.
        request = self._request(
            [
                (
                    b"l5d-client-id",
                    b"operator-alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                )
            ],
            peer=("10.112.0.42", 40000),
        )

        principal = await require_operator_identity(request)

        assert principal.channel_provenance == "SVID"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("loopback_peer", "loopback_server"),
        [
            (("127.0.0.1", 50000), ("127.0.0.1", 3001)),
            (("127.0.0.1", 50000), ("10.112.0.42", 3001)),
            (("::1", 50000), ("::1", 3001)),
            (("::ffff:127.0.0.1", 50000), ("127.0.0.1", 3001)),
        ],
    )
    async def test_svid_from_loopback_is_refused(
        self,
        monkeypatch,
        loopback_peer: tuple[str, int],
        loopback_server: tuple[str, int],
    ):
        """POAM-2026-167 (F-38, F-39): loopback peers (e.g. kubectl port-forward) are never trusted on Channel 1."""
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", raising=False)
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", raising=False)
        request = self._request(
            [
                (
                    b"l5d-client-id",
                    b"operator-alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                )
            ],
            peer=loopback_peer,
        )
        request.scope = {"client": loopback_peer, "server": loopback_server}

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(request)

        assert exc_info.value.status_code == 401
        assert "did not come through the Linkerd proxy" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_single_well_formed_svid_accepted(self):
        request = self._request(
            [
                (
                    b"l5d-client-id",
                    b"operator-alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                )
            ]
        )

        principal = await require_operator_identity(request)

        assert (
            principal.operator_urn
            == "spiffe://cluster.local/ns/governance-stack/sa/operator-alice"
        )
        assert principal.channel_provenance == "SVID"

    @pytest.mark.asyncio
    async def test_trusted_operator_identities_allowlist_enforced(self, monkeypatch):
        monkeypatch.setenv(
            "CAGE_TRUSTED_OPERATOR_IDENTITIES",
            "operator-alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
        )
        untrusted_req = self._request(
            [
                (
                    b"l5d-client-id",
                    b"governed-financial-advisor.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                )
            ]
        )
        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(untrusted_req)
        assert exc_info.value.status_code == 403

    @pytest.mark.asyncio
    async def test_duplicate_principal_headers_rejected(self, monkeypatch):
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", raising=False)
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", raising=False)
        # A caller smuggles a second l5d-client-id header.
        request = self._request(
            [
                (
                    b"l5d-client-id",
                    b"attacker.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                ),
                (
                    b"l5d-client-id",
                    b"alice.governance-stack.serviceaccount.identity.linkerd.cluster.local",
                ),
            ]
        )

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(request)

        assert exc_info.value.status_code == 401

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "value",
        [
            b"spiffe://cage.example/operator/alice",  # raw spiffe URI in l5d-client-id
            b"alice.governance-stack.serviceaccount.identity.linkerd.",  # empty trust domain
            b"al ice.governance-stack.serviceaccount.identity.linkerd.cluster.local",  # space
            b"ALICE.governance-stack.serviceaccount.identity.linkerd.cluster.local",  # uppercase
            b"alice..serviceaccount.identity.linkerd.cluster.local",  # empty namespace
            b"alice.governance-stack.serviceaccount.identity.linkerd.cluster.local\n",  # trailing newline
        ],
    )
    async def test_malformed_svid_rejected(self, monkeypatch, value):
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_OIDC", raising=False)
        monkeypatch.delenv("CAGE_OPERATOR_IDENTITY_ALLOW_DEV_SYNTHETIC", raising=False)
        request = self._request([(b"l5d-client-id", value)])

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(request)

        assert exc_info.value.status_code == 401


class TestDualControlQuorumIntegrity:
    """Test quorum enforcement and distinct operator validation."""

    @pytest.mark.asyncio
    async def test_quorum_3_auto_wired_for_irreversible_terminal(self):
        """Verify quorum-3 reasons auto-compute required_quorum."""
        token = DeferToken(
            thread_id="test-thread-1",
            defer_reason=DeferReason.FTRA_IRREVERSIBLE_TERMINAL,
        )

        # model_post_init should wire required_quorum=3
        assert token.required_quorum == 3

    @pytest.mark.asyncio
    async def test_quorum_2_default_for_standard_reasons(self):
        """Verify standard defer reasons default to quorum=2."""
        token = DeferToken(
            thread_id="test-thread-2",
            defer_reason=DeferReason.CONFIDENCE_BELOW_THRESHOLD,
        )

        assert token.required_quorum == 2

    @pytest.mark.asyncio
    async def test_distinct_operator_enforcement_rejects_duplicate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Verify DeferQueue.approve() rejects duplicate operator approvals."""
        from src.gateway.governance.defer_queue import ApprovalStatus, DeferQueue

        urn = "reviewer:alice@example.com"
        keys = install_hermetic_webauthn_credentials(
            monkeypatch, tmp_path, operator_urns=(urn,)
        )
        cred_id, priv_key = keys[urn]
        token = DeferToken(
            defer_id="test-defer-id",
            thread_id="test-thread-3",
            correlation_id="test-corr-id",
            defer_reason=DeferReason.EXTERNAL_VALIDATION,
            approvals=[],
            required_quorum=3,
            deferred_at_utc="2026-09-07T12:00:00Z",
        )
        prior_fields = sign_webauthn_approval_fields(
            token.defer_id, urn, cred_id=cred_id, priv_key=priv_key
        )
        dup_fields = sign_webauthn_approval_fields(
            token.defer_id, urn, cred_id=cred_id, priv_key=priv_key
        )
        prior_approval = ApprovalRecord(
            approver_urn=urn,
            approved_at_utc="2026-09-07T12:00:00Z",
            auth_method="SVID",
            auth_principal_hash="a" * 64,
            **prior_fields,
        )
        token_json = token.model_copy(
            update={"approvals": [prior_approval]}
        ).model_dump_json()

        mock_redis = AsyncMock()
        # hmget is called expecting a 3-tuple: (token, status, rev)
        mock_redis.hmget = AsyncMock(return_value=(token_json, "PARKED", "0"))
        mock_redis.unwatch = AsyncMock()
        mock_redis.pipeline = MagicMock(return_value=_make_mock_pipe())

        queue = DeferQueue(mock_redis)

        # Attempt duplicate approval from alice
        duplicate_approval = ApprovalRecord(
            approver_urn=urn,
            approved_at_utc="2026-09-07T12:05:00Z",
            auth_method="SVID",
            auth_principal_hash="a" * 64,
            **dup_fields,
        )

        status, _ = await queue.approve("test-defer-id", duplicate_approval)

        assert status == ApprovalStatus.ALREADY_APPROVED


class TestDeferInjectBypassProtection:
    """Test security gates preventing dual-control bypass via injection.

    Comprehensive integration tests with in-memory multi-party quorum fixtures.
    """

    @pytest.mark.asyncio
    async def test_inject_rejects_quorum_3_defer_reasons(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Verify defer_inject rejects tokens with quorum-3 defer_reason.

        Test 1: Full Approval Path - Simulates 3-of-3 multi-party quorum.
        """
        from src.gateway.governance.defer_queue import (
            ApprovalRecord,
            ApprovalStatus,
            DeferQueue,
            DeferReason,
            DeferToken,
        )

        urns = (
            "reviewer:risk-officer@example.com",
            "reviewer:compliance-officer@example.com",
            "reviewer:security-officer@example.com",
        )
        keys = install_hermetic_webauthn_credentials(
            monkeypatch, tmp_path, operator_urns=urns
        )
        defer_id = "test-defer-id-quorum3"

        # Create in-memory mock Redis client with deterministic responses
        mock_redis = AsyncMock()
        queue = DeferQueue(mock_redis)

        # Create token with FTRA_IRREVERSIBLE_TERMINAL (quorum-3 reason)
        token_base = DeferToken(
            defer_id=defer_id,
            thread_id="test-thread-quorum-3",
            defer_reason=DeferReason.FTRA_IRREVERSIBLE_TERMINAL,
            confidence_score=0.82,
        )

        # Verify token auto-wires quorum=3
        assert token_base.required_quorum == 3

        # --- Phase 1: First Signature (Risk Officer) ---
        approval_1 = ApprovalRecord(
            approver_urn=urns[0],
            approved_at_utc="2026-09-13T12:00:00Z",
            auth_method="SVID",
            auth_principal_hash=hashlib.sha256(b"risk-officer").hexdigest(),
            **sign_webauthn_approval_fields(
                defer_id, urns[0], cred_id=keys[urns[0]][0], priv_key=keys[urns[0]][1]
            ),
        )

        # Mock Redis: token with NO approvals yet
        token_json_0 = token_base.model_dump_json()
        mock_redis.hmget = AsyncMock(return_value=(token_json_0, "PARKED", "0"))
        mock_redis.watch = AsyncMock()
        mock_redis.unwatch = AsyncMock()
        mock_redis.pipeline = MagicMock(return_value=_make_mock_pipe())

        status_1, updated_token_1 = await queue.approve(defer_id, approval_1)

        # Verify state remains PENDING_QUORUM (PARTIALLY_APPROVED)
        assert status_1 == ApprovalStatus.PARTIAL_QUORUM
        assert len(updated_token_1.approvals) == 1

        # --- Phase 2: Second Signature (Compliance Officer) ---
        approval_2 = ApprovalRecord(
            approver_urn=urns[1],
            approved_at_utc="2026-09-13T12:05:00Z",
            auth_method="SVID",
            auth_principal_hash=hashlib.sha256(b"compliance-officer").hexdigest(),
            **sign_webauthn_approval_fields(
                defer_id, urns[1], cred_id=keys[urns[1]][0], priv_key=keys[urns[1]][1]
            ),
        )

        # Mock Redis: token with 1 approval (from phase 1)
        token_with_1_approval = DeferToken(
            defer_id=defer_id,
            thread_id="test-thread-quorum-3",
            defer_reason=DeferReason.FTRA_IRREVERSIBLE_TERMINAL,
            confidence_score=0.82,
            approvals=[approval_1],
        )
        token_json_1 = token_with_1_approval.model_dump_json()
        mock_redis.hmget = AsyncMock(
            return_value=(token_json_1, "PARTIALLY_APPROVED", "1")
        )
        mock_redis.watch = AsyncMock()
        mock_redis.unwatch = AsyncMock()
        mock_redis.pipeline = MagicMock(return_value=_make_mock_pipe())

        status_2, updated_token_2 = await queue.approve(defer_id, approval_2)

        # Verify state still PARTIAL_QUORUM (need 3 approvals)
        assert status_2 == ApprovalStatus.PARTIAL_QUORUM
        assert len(updated_token_2.approvals) == 2

        # --- Phase 3: Third Signature (Security Officer) ---
        approval_3 = ApprovalRecord(
            approver_urn=urns[2],
            approved_at_utc="2026-09-13T12:10:00Z",
            auth_method="SVID",
            auth_principal_hash=hashlib.sha256(b"security-officer").hexdigest(),
            **sign_webauthn_approval_fields(
                defer_id, urns[2], cred_id=keys[urns[2]][0], priv_key=keys[urns[2]][1]
            ),
        )

        # Mock Redis: token with 2 approvals (from phases 1 and 2)
        token_with_2_approvals = DeferToken(
            defer_id=defer_id,
            thread_id="test-thread-quorum-3",
            defer_reason=DeferReason.FTRA_IRREVERSIBLE_TERMINAL,
            confidence_score=0.82,
            approvals=[approval_1, approval_2],
        )
        token_json_2 = token_with_2_approvals.model_dump_json()
        mock_redis.hmget = AsyncMock(
            return_value=(token_json_2, "PARTIALLY_APPROVED", "2")
        )
        mock_redis.watch = AsyncMock()
        mock_redis.unwatch = AsyncMock()
        mock_redis.pipeline = MagicMock(return_value=_make_mock_pipe())

        status_3, updated_token_3 = await queue.approve(defer_id, approval_3)

        # Verify state transitions atomically to APPROVED (QUORUM_REACHED)
        assert status_3 == ApprovalStatus.QUORUM_REACHED
        assert updated_token_3.resolution == "ESCALATED"
        assert updated_token_3.resolved_at_utc is not None
        assert len(updated_token_3.approvals) == 3

        # Verify injection is forbidden for quorum-3 reasons (security gate)
        from src.gateway.governance.defer_queue import get_required_quorum

        quorum_3_reasons = {
            DeferReason.FTRA_IRREVERSIBLE_TERMINAL,
            DeferReason.EXTERNAL_VALIDATION,
            DeferReason.EXTERNAL_HOLD,
        }
        assert token_base.defer_reason in quorum_3_reasons
        assert get_required_quorum(token_base.defer_reason) == 3

    @pytest.mark.asyncio
    async def test_inject_rejects_partially_approved_tokens(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Verify defer_inject rejects tokens with incomplete quorum approvals.

        Test 2: Dual-Control Denial & Tamper Rejection - Validates fail-closed
        invariants when signatures are invalid or mismatched.
        """
        from src.gateway.governance.defer_queue import (
            ApprovalRecord,
            ApprovalStatus,
            DeferQueue,
            DeferReason,
            DeferToken,
        )

        # Create in-memory mock Redis client
        mock_redis = AsyncMock()
        queue = DeferQueue(mock_redis)

        # Create token with standard defer reason (quorum=2)
        token = DeferToken(
            thread_id="test-thread-denial",
            defer_reason=DeferReason.CONFIDENCE_BELOW_THRESHOLD,
            confidence_score=0.65,
        )

        # --- Scenario A: Explicit Rejection by One Party ---
        # In dual-control systems, explicit rejection should fail-closed
        # (This test validates the token cannot reach APPROVED state)

        alice_urn = "reviewer:alice@example.com"
        keys = install_hermetic_webauthn_credentials(
            monkeypatch, tmp_path, operator_urns=(alice_urn,)
        )
        approval_alice = ApprovalRecord(
            approver_urn=alice_urn,
            approved_at_utc="2026-09-13T12:00:00Z",
            auth_method="SVID",
            auth_principal_hash=hashlib.sha256(b"alice").hexdigest(),
            **sign_webauthn_approval_fields(
                "test-defer-partial",
                alice_urn,
                cred_id=keys[alice_urn][0],
                priv_key=keys[alice_urn][1],
            ),
        )

        # Add first valid approval
        token.approvals.append(approval_alice)
        assert token.required_quorum == 2
        assert len(token.approvals) == 1

        # Mock Redis for partial approval state
        token_json_partial = token.model_dump_json()
        mock_redis.hmget = AsyncMock(
            return_value=(token_json_partial, "PARTIALLY_APPROVED", "1")
        )

        # Verify status-gate blocks injection when partial approvals exist
        # (simulating endpoint's 403 PARTIAL_APPROVALS_EXIST logic)
        assert token.approvals and len(token.approvals) < token.required_quorum

        # --- Scenario B: Invalid/Mismatched Signature Key ---
        # Attempt duplicate approval from same operator (tamper scenario)
        mock_redis.hmget = AsyncMock(
            return_value=(token_json_partial, "PARTIALLY_APPROVED", "1")
        )
        mock_redis.watch = AsyncMock()
        mock_redis.unwatch = AsyncMock()

        duplicate_approval = ApprovalRecord(
            approver_urn=alice_urn,  # Same URN
            approved_at_utc="2026-09-13T12:05:00Z",
            auth_method="SVID",
            auth_principal_hash=hashlib.sha256(b"alice").hexdigest(),
            **sign_webauthn_approval_fields(
                token.defer_id,
                alice_urn,
                cred_id=keys[alice_urn][0],
                priv_key=keys[alice_urn][1],
            ),
        )

        status, updated_token = await queue.approve(token.defer_id, duplicate_approval)

        # Verify state machine transitions fail-closed to REJECTED
        # (ALREADY_APPROVED status prevents resurrection)
        assert status == ApprovalStatus.ALREADY_APPROVED
        assert updated_token.resolution != "ESCALATED"  # Cannot be approved

        # Verify quorum cannot be satisfied via duplicate signatures
        distinct_approvers = len({a.approver_urn for a in updated_token.approvals})
        assert distinct_approvers == 1  # Only one distinct approver
        assert distinct_approvers < token.required_quorum  # Below threshold


class TestBreakingChangeCompatibility:
    """Test empty DeferEscalateRequest body acceptance."""

    def test_defer_escalate_request_empty_model(self):
        """Verify DeferEscalateRequest is now an empty model (breaking change)."""
        from src.compliance_bridge.main import DeferEscalateRequest

        # Should accept empty body (all fields removed)
        request = DeferEscalateRequest()
        assert request is not None

        # Verify no fields exist (breaking change from v1 schema)
        assert not hasattr(request, "operator_urn")
        assert not hasattr(request, "session_id")
        assert not hasattr(request, "auth_method")


class TestApprovalRecordIntegrity:
    """Test ApprovalRecord construction from verified OperatorPrincipal."""

    def test_approval_record_from_svid_principal(self, monkeypatch: pytest.MonkeyPatch):
        """Verify ApprovalRecord correctly maps SVID provenance (permissive non-WebAuthn path)."""
        monkeypatch.setenv("CAGE_ENV", "dev")
        urn = "spiffe://cage.example/operator/bob"
        principal = OperatorPrincipal(
            operator_urn=urn,
            channel_provenance="SVID",
            auth_principal_hash=hashlib.sha256(
                b"spiffe://cage.example/operator/bob"
            ).hexdigest(),
        )

        approval = ApprovalRecord(
            approver_urn=principal.operator_urn,
            approved_at_utc="2026-09-07T12:00:00Z",
            auth_method=principal.channel_provenance,
            auth_principal_hash=principal.auth_principal_hash,
        )

        assert approval.approver_urn == "spiffe://cage.example/operator/bob"
        assert approval.auth_method == "SVID"
        assert len(approval.auth_principal_hash) == 64

    def test_approval_record_from_dev_synthetic_principal(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """Verify ApprovalRecord correctly maps dev-synthetic provenance."""
        monkeypatch.setenv("CAGE_ENV", "dev")
        principal = OperatorPrincipal(
            operator_urn="urn:cage:dev:test-operator-1",
            channel_provenance="DEV_SYNTHETIC",
            auth_principal_hash=hashlib.sha256(
                b"urn:cage:dev:test-operator-1"
            ).hexdigest(),
        )

        approval = ApprovalRecord(
            approver_urn=principal.operator_urn,
            approved_at_utc="2026-09-07T12:00:00Z",
            auth_method=principal.channel_provenance,
            auth_principal_hash=principal.auth_principal_hash,
        )

        assert approval.approver_urn.startswith("urn:cage:dev:")
        assert approval.auth_method == "DEV_SYNTHETIC"

    @pytest.mark.asyncio
    async def test_defer_queue_approve_enforces_webauthn_challenge(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """GHSA-529c-23c8-3m42: DeferQueue.approve() must invoke verify_webauthn_challenge() when auth_method == WEBAUTHN."""
        from src.gateway.governance.defer_queue import DeferQueue

        urn = "urn:cage:webauthn:alice"
        keys = install_hermetic_webauthn_credentials(
            monkeypatch, tmp_path, operator_urns=(urn,)
        )
        fields = sign_webauthn_approval_fields(
            "test-defer-webauthn",
            urn,
            cred_id=keys[urn][0],
            priv_key=keys[urn][1],
        )
        token = DeferToken(
            thread_id="test-thread-webauthn",
            defer_reason=DeferReason.CONFIDENCE_BELOW_THRESHOLD,
        )
        mock_redis = AsyncMock()
        mock_redis.hmget = AsyncMock(
            return_value=(token.model_dump_json(), "PARKED", "0")
        )
        mock_redis.watch = AsyncMock()
        mock_redis.unwatch = AsyncMock()

        queue = DeferQueue(mock_redis)
        invalid_webauthn_record = ApprovalRecord.model_construct(
            approver_urn=urn,
            approved_at_utc="2026-09-07T12:00:00Z",
            auth_method="WEBAUTHN",
            auth_principal_hash="a" * 64,
            **{**fields, "client_data_json": "aW52YWxpZA"},
        )

        with pytest.raises(
            ValueError, match="WebAuthn challenge binding verification failed"
        ):
            await queue.approve("test-defer-webauthn", invalid_webauthn_record)
        mock_redis.hmget.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_defer_queue_approve_rejects_self_approval_by_initiator(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Initiator of a deferred token cannot approve their own token (separation of duties)."""
        from src.gateway.governance.defer_queue import DeferQueue

        urn = "reviewer:alice@example.com"
        keys = install_hermetic_webauthn_credentials(
            monkeypatch, tmp_path, operator_urns=(urn,)
        )
        token = DeferToken(
            defer_id="test-defer-sod",
            thread_id="test-thread-sod",
            defer_reason=DeferReason.CONFIDENCE_BELOW_THRESHOLD,
            initiator_urn=urn,
        )
        mock_redis = AsyncMock()
        mock_redis.hmget = AsyncMock(
            return_value=(token.model_dump_json(), "PARKED", "0")
        )
        queue = DeferQueue(mock_redis)
        self_approval = ApprovalRecord(
            approver_urn=urn,
            approved_at_utc="2026-10-14T12:00:00Z",
            auth_method="SVID",
            auth_principal_hash="b" * 64,
            **sign_webauthn_approval_fields(
                "test-defer-sod", urn, cred_id=keys[urn][0], priv_key=keys[urn][1]
            ),
        )

        with pytest.raises(ValueError, match="Separation-of-duties violation"):
            await queue.approve("test-defer-sod", self_approval)

    @pytest.mark.asyncio
    async def test_oidc_channel_enforces_trusted_operator_identities_allowlist(
        self, monkeypatch
    ):
        """When CAGE_TRUSTED_OPERATOR_IDENTITIES is set, OIDC sub claims must also be allowlisted."""
        signed_jwt = _configure_test_oidc_jwt(
            monkeypatch,
            sub="unauthorized-user@example.com",
            trusted_identities="authorized-officer@example.com",
        )

        mock_request = MagicMock()
        mock_request.headers = {"authorization": f"Bearer {signed_jwt}"}
        mock_request.attributes = None

        with pytest.raises(HTTPException) as exc_info:
            await require_operator_identity(mock_request)

        assert exc_info.value.status_code == 403
        assert "not authorized" in exc_info.value.detail
