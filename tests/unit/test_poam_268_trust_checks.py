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

"""Negative regression tests for POAM-2026-268 trust-verification fail-closed invariants.

Covers:
1. Reconciliation snapshot verification (`read_verified_balance` fails closed when
   `signer=None` under enforcing posture, even with fresh Redis payload).
2. Warrant actor scope & workload identity (`WarrantScope.contains` rejects
   `actor=None` unless `"*"` is explicitly present; `WarrantStage._standing()`
   derives actor from `current_client_identity()` / `CAGE_WARRANT_ACTOR_ID`
   instead of caller `params["actor"]`; `bind_server_inputs()` strips caller
   `"actor"` via `KERNEL_SERVER_INPUT_KEYS`).
3. Compliance Bridge WORM batch custody (`_read_cold_store_records_async()`
   verifies attestation signatures against out-of-band trust anchors and binds
   `data_key` in enforcing posture before caching; `GET /v1/oscal/assessment-results`
   and `GET /v1/aarm/conformance-report` require verified custody in enforcing
   posture and propagate custody integrity errors as HTTP 503).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from src.compliance_bridge.evidence_custodian import (
    EvidenceCustodyIntegrityError,
    NonEvidentiaryAttestationError,
)
from src.compliance_bridge.metrics import (
    _read_cold_store_records_async,
    invalidate_compliance_metrics_cache,
)
from src.compliance_bridge.types import ComplianceMetrics
from src.gateway.governance.contracts import NormBinding
from src.gateway.governance.governor.pipeline import Profile, StageContext
from src.gateway.governance.governor.server_inputs import bind_server_inputs
from src.gateway.governance.governor.stages.warrant import WarrantStage
from src.gateway.governance.kms_signer import (
    BaseKMSProvider,
    KMSGovernanceSigner,
)
from src.gateway.governance.reconciliation.daemon import (
    ReconciliationResult,
    read_verified_balance,
)
from src.gateway.governance.warrant import (
    RelianceStatus,
    WarrantCache,
    WarrantScope,
)
from tests.fixtures.governor import (
    WARRANT_TEST_GOVERNING_VERSION,
    WARRANT_TEST_NOW,
    StaticWarrantSource,
    issue_test_warrant,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

_RECONCILER_KID = (
    "projects/p/locations/l/keyRings/r/cryptoKeys/"
    "cage-reconciler-snapshot-signer/cryptoKeyVersions/1"
)
_EVIDENCE_KID = (
    "projects/p/locations/l/keyRings/r/cryptoKeys/"
    "cage-evidence-batch-signer/cryptoKeyVersions/1"
)


class _TestP256Provider(BaseKMSProvider):
    """Test-only ECDSA P-256 KMS provider double simulating EC_SIGN_P256_SHA256."""

    def __init__(self, key_id: str) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self._key_id = key_id
        self._public_key_pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @property
    def provider_name(self) -> str:
        return "EC_SIGN_P256_SHA256"

    @property
    def digest_algorithm(self) -> str:
        return "sha256"

    @property
    def expects_raw_message(self) -> bool:
        return False

    @property
    def jose_alg(self) -> str:
        return "ES256"

    @property
    def is_software_fallback(self) -> bool:
        return False

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_digest(self, digest: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        return self._private_key.sign(
            digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )

    def sign_raw(self, message: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        return self._private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    def get_public_key_pem(self) -> bytes:
        return self._public_key_pem

    def get_public_keys_pem(self) -> dict[str, bytes]:
        return {self._key_id: self._public_key_pem}


# ---------------------------------------------------------------------------
# 1. Reconciliation read_verified_balance() fails closed without signer
# ---------------------------------------------------------------------------


def test_read_verified_balance_rejects_omitted_signer_in_enforcing_posture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fakeredis = pytest.importorskip("fakeredis")
    r = fakeredis.FakeRedis(decode_responses=True)
    reconciler_signer = KMSGovernanceSigner(
        provider=_TestP256Provider(key_id=_RECONCILER_KID)
    )
    snap = ReconciliationResult(
        source="simulated:ground_truth",
        state_scalar=99_999.0,
        verified_at=time.time(),
        ttl_seconds=300,
        invariant_id="finance.cash_balance",
    )
    sig_rec = reconciler_signer.sign_decision(
        {
            "invariant_id": "finance.cash_balance",
            "source": snap.source,
            "state_scalar": float(snap.state_scalar),
            "verified_at": snap.verified_at,
            "sequence": snap.sequence,
            "settled_through": snap.settled_through,
        }
    )
    snap.signature = sig_rec.signature
    snap.kms_key_id = sig_rec.kid
    snap.signing_algorithm = sig_rec.algorithm
    r.setex("reconciliation:verified_balance", 300, snap.to_redis_payload())

    monkeypatch.setenv("CAGE_ENV", "production")
    assert read_verified_balance(r, signer=None) is None

    verifier = KMSGovernanceSigner(
        provider=None,
        trust_anchors={_RECONCILER_KID: reconciler_signer.get_public_key_pem()},
    )
    verified = read_verified_balance(r, signer=verifier)
    assert verified is not None
    assert verified.state_scalar == pytest.approx(99_999.0)


# ---------------------------------------------------------------------------
# 2. Warrant scope & actor workload-identity derivation
# ---------------------------------------------------------------------------


def test_warrant_scope_rejects_none_actor_without_wildcard() -> None:
    scoped = WarrantScope(
        actions=("execute_trade",),
        actors=("trusted-svc.prod.serviceaccount.identity.linkerd.cluster.local",),
        systems=("cage-gateway",),
        jurisdictions=("EU_ECB",),
    )
    assert (
        scoped.contains("execute_trade", "EU_ECB", actor=None, system="cage-gateway")
        is False
    )
    assert (
        scoped.contains(
            "execute_trade",
            "EU_ECB",
            actor="trusted-svc.prod.serviceaccount.identity.linkerd.cluster.local",
            system="cage-gateway",
        )
        is True
    )

    wildcard_actor = WarrantScope(
        actions=("execute_trade",),
        actors=("*",),
        systems=("cage-gateway",),
        jurisdictions=("EU_ECB",),
    )
    assert (
        wildcard_actor.contains(
            "execute_trade", "EU_ECB", actor=None, system="cage-gateway"
        )
        is True
    )


@pytest.mark.asyncio
async def test_bind_server_inputs_strips_caller_supplied_actor() -> None:
    bound = await bind_server_inputs(
        {},
        "execute_trade",
        {"actor": "spoofed-operator", "notional": 100.0},
    )
    assert "actor" not in bound
    assert bound["notional"] == 100.0


@pytest.mark.asyncio
async def test_warrant_stage_ignores_caller_actor_param_and_uses_workload_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted_actor = "advisor.prod.serviceaccount.identity.linkerd.cluster.local"
    warrant = issue_test_warrant(
        scope={
            "actions": ["execute_trade"],
            "actors": [trusted_actor],
            "systems": ["cage-gateway"],
            "jurisdictions": ["EU_ECB"],
        }
    )
    source = StaticWarrantSource({warrant.norm_id: warrant})
    cache = WarrantCache(source, max_age_seconds=60.0)
    binding = NormBinding(
        norm_id=warrant.norm_id,
        value=0.97,
        requires_warrant=True,
        governing_version=WARRANT_TEST_GOVERNING_VERSION,
        actions=frozenset({"execute_trade"}),
    )
    stage = WarrantStage(
        (binding,),
        cache,
        jurisdiction="EU_ECB",
        clock=lambda: WARRANT_TEST_NOW,
    )
    monkeypatch.delenv("CAGE_WARRANT_ACTOR_ID", raising=False)

    # Spoofing params["actor"] without verified workload identity must NOT gain standing
    spoof_ctx = StageContext(
        action="execute_trade",
        params={"actor": trusted_actor, "model_confidence": 0.99},
        profile=Profile.FULL,
    )
    with patch(
        "src.gateway.server.workload_identity.current_client_identity",
        return_value=None,
    ):
        spoof_out = await stage.run(spoof_ctx)
    assert spoof_out.reliance[0].standing.eligible is False
    assert (
        spoof_out.reliance[0].standing.reliance_status
        == RelianceStatus.INELIGIBLE_OUT_OF_SCOPE
    )

    # Authenticated Linkerd mTLS workload identity succeeds even when params lack actor
    authed_ctx = StageContext(
        action="execute_trade",
        params={"model_confidence": 0.99},
        profile=Profile.FULL,
    )
    with patch(
        "src.gateway.server.workload_identity.current_client_identity",
        return_value=trusted_actor,
    ):
        authed_out = await stage.run(authed_ctx)
    assert authed_out.reliance[0].standing.eligible is True
    assert authed_out.reliance[0].standing.reliance_status == RelianceStatus.ELIGIBLE


# ---------------------------------------------------------------------------
# 3. Cold-store signature verification & OSCAL/AARM 503 propagation
# ---------------------------------------------------------------------------


class _FakeColdStore:
    def __init__(
        self, objects: dict[str, bytes], bucket: str = "poam-268-worm"
    ) -> None:
        self._objects = dict(objects)
        self._bucket_name = bucket
        self.get_calls: list[str] = []

    async def list_keys(self, prefix: str) -> list[str]:
        return sorted(k for k in self._objects if k.startswith(prefix))

    async def get(self, key: str) -> bytes:
        self.get_calls.append(key)
        return self._objects[key]


def _make_signed_batch(
    signer: KMSGovernanceSigner,
    *,
    now: datetime,
    data_key: str,
    att_data_key: str | None = None,
) -> tuple[bytes, bytes]:
    rec_bytes = json.dumps(
        {
            "event_type": "GOVERNANCE_DECISION",
            "control_id": "A.5.3",
            "timestamp": now.isoformat(),
            "payload": json.dumps(
                {
                    "type": "GOVERNANCE_DECISION",
                    "controlId": "A.5.3",
                    "decision": "ALLOW",
                }
            ),
        }
    ).encode("utf-8")
    body: dict[str, Any] = {
        "schema": "cage-evidence-batch/2",
        "signature_status": "SIGNED",
        "evidentiary": True,
        "deployment_posture": "staging",
        "data_key": att_data_key or data_key,
        "content_sha256": hashlib.sha256(rec_bytes).hexdigest(),
    }
    sig = signer.sign_decision(body)
    att = {
        **body,
        "signature": {
            "algorithm": sig.algorithm,
            "key_id": sig.kid,
            "value": sig.signature,
        },
    }
    return rec_bytes, json.dumps(att).encode("utf-8")


class TestColdStoreSignatureVerification:
    """Verify _read_cold_store_records_async validates KMS signatures in enforcing posture."""

    def teardown_method(self) -> None:
        invalidate_compliance_metrics_cache(None)

    def test_enforcing_forged_signature_rejected_and_never_cached(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        invalidate_compliance_metrics_cache(None)
        monkeypatch.setenv("CAGE_ENV", "staging")

        trusted_signer = KMSGovernanceSigner(
            provider=_TestP256Provider(key_id=_EVIDENCE_KID)
        )
        attacker_signer = KMSGovernanceSigner(
            provider=_TestP256Provider(key_id=_EVIDENCE_KID)
        )
        anchors = {_EVIDENCE_KID: trusted_signer.get_public_key_pem()}

        now = datetime.now(tz=timezone.utc)
        prefix = f"evidence-stream/{now.strftime('%Y/%m/%d')}/chain-forge"
        ndjson_key = f"{prefix}/000000000001-000000000001.ndjson"
        att_key = f"{prefix}/000000000001-000000000001.attestation.json"
        rec_bytes, forged_att_bytes = _make_signed_batch(
            attacker_signer, now=now, data_key=ndjson_key
        )
        store = _FakeColdStore({ndjson_key: rec_bytes, att_key: forged_att_bytes})

        with patch(
            "src.compliance_bridge.evidence_verifier.load_evidence_trust_anchors",
            return_value=anchors,
        ):
            with pytest.raises(
                EvidenceCustodyIntegrityError, match="signature invalid"
            ):
                asyncio.run(
                    _read_cold_store_records_async(
                        store,  # type: ignore[arg-type]
                        now - timedelta(hours=1),
                        now,
                    )
                )
            # Subsequent read must still fetch & fail closed (never poisoned cache)
            with pytest.raises(
                EvidenceCustodyIntegrityError, match="signature invalid"
            ):
                asyncio.run(
                    _read_cold_store_records_async(
                        store,  # type: ignore[arg-type]
                        now - timedelta(hours=1),
                        now,
                    )
                )
        assert len(store.get_calls) == 4

    def test_enforcing_missing_trust_anchors_raises_integrity_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        invalidate_compliance_metrics_cache(None)
        monkeypatch.setenv("CAGE_ENV", "staging")
        signer = KMSGovernanceSigner(provider=_TestP256Provider(key_id=_EVIDENCE_KID))
        now = datetime.now(tz=timezone.utc)
        prefix = f"evidence-stream/{now.strftime('%Y/%m/%d')}/chain-noanchor"
        ndjson_key = f"{prefix}/000000000001-000000000001.ndjson"
        att_key = f"{prefix}/000000000001-000000000001.attestation.json"
        rec_bytes, att_bytes = _make_signed_batch(signer, now=now, data_key=ndjson_key)
        store = _FakeColdStore({ndjson_key: rec_bytes, att_key: att_bytes})

        with patch(
            "src.compliance_bridge.evidence_verifier.load_evidence_trust_anchors",
            return_value={},
        ):
            with pytest.raises(EvidenceCustodyIntegrityError, match="trust anchor"):
                asyncio.run(
                    _read_cold_store_records_async(
                        store,  # type: ignore[arg-type]
                        now - timedelta(hours=1),
                        now,
                    )
                )

    def test_enforcing_valid_signature_verifies_and_caches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        invalidate_compliance_metrics_cache(None)
        monkeypatch.setenv("CAGE_ENV", "staging")
        signer = KMSGovernanceSigner(provider=_TestP256Provider(key_id=_EVIDENCE_KID))
        anchors = {_EVIDENCE_KID: signer.get_public_key_pem()}

        now = datetime.now(tz=timezone.utc)
        prefix = f"evidence-stream/{now.strftime('%Y/%m/%d')}/chain-valid"
        ndjson_key = f"{prefix}/000000000001-000000000001.ndjson"
        att_key = f"{prefix}/000000000001-000000000001.attestation.json"
        rec_bytes, att_bytes = _make_signed_batch(signer, now=now, data_key=ndjson_key)
        store = _FakeColdStore({ndjson_key: rec_bytes, att_key: att_bytes})

        with patch(
            "src.compliance_bridge.evidence_verifier.load_evidence_trust_anchors",
            return_value=anchors,
        ):
            r1 = asyncio.run(
                _read_cold_store_records_async(
                    store,  # type: ignore[arg-type]
                    now - timedelta(hours=1),
                    now,
                )
            )
            first_gets = len(store.get_calls)
            r2 = asyncio.run(
                _read_cold_store_records_async(
                    store,  # type: ignore[arg-type]
                    now - timedelta(hours=1),
                    now,
                )
            )
        assert len(r1) == 1
        assert len(r2) == 1
        assert first_gets == 2
        assert len(store.get_calls) == first_gets


@pytest.fixture
def bridge_client() -> Any:
    with patch("src.compliance_bridge.main.Langfuse") as mock_lf:
        mock_lf.return_value = MagicMock()
        from src.compliance_bridge.auth import require_internal_token
        from src.compliance_bridge.main import app

        app.dependency_overrides[require_internal_token] = lambda: "test-token"
        try:
            with TestClient(app, raise_server_exceptions=False) as client:
                yield client
        finally:
            app.dependency_overrides.pop(require_internal_token, None)


class TestOscalAndAarmReportCustodyEnforcement:
    """Verify /v1/oscal/assessment-results & /v1/aarm/conformance-report fail closed."""

    @pytest.mark.parametrize(
        "path",
        [
            "/v1/oscal/assessment-results?window_hours=24",
            "/v1/aarm/conformance-report?window_hours=24",
        ],
    )
    def test_enforcing_posture_requires_verified_custody_by_default(
        self,
        bridge_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        path: str,
    ) -> None:
        from src.compliance_bridge.evidence_verifier import EvidenceVerificationError

        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.delenv("OSCAL_REQUIRE_VERIFIED_CUSTODY", raising=False)

        fake_verifier = MagicMock()
        fake_verifier.verify_for_citation = AsyncMock(
            side_effect=EvidenceVerificationError("no signed custody batches")
        )
        with patch(
            "src.compliance_bridge.main._resolve_evidence_verifier",
            return_value=fake_verifier,
        ):
            resp = bridge_client.get(path)

        assert resp.status_code == 409
        assert resp.json()["detail"]["error"] == "EVIDENCE_CUSTODY_UNVERIFIED"
        fake_verifier.verify_for_citation.assert_awaited_once()

    def _assert_custody_integrity_503(
        self,
        bridge_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        path: str,
        exc_cls: type[Exception],
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "test")
        monkeypatch.delenv("CAGE_DEPLOYMENT_POSTURE", raising=False)

        async def _broken_metrics(
            control_id: str, window_hours: int = 24
        ) -> ComplianceMetrics:
            if control_id == "A.5.3":
                raise exc_cls("attestation signature invalid")
            return ComplianceMetrics(
                control_id=control_id,
                safety_rate=1.0,
                total_traces=5,
                blocked_traces=0,
                passed_traces=5,
                window_hours=float(window_hours),
                last_event_utc=datetime.now(tz=timezone.utc).isoformat(),
                evidence_age_seconds=5.0,
                startup_grace_active=False,
                startup_grace_remaining_hours=0.0,
            )

        with patch(
            "src.compliance_bridge.main.get_compliance_metrics",
            new=AsyncMock(side_effect=_broken_metrics),
        ):
            resp = bridge_client.get(path)

        assert resp.status_code == 503
        assert resp.json()["detail"]["error"] == "custody_integrity_error"

    @pytest.mark.covers(
        "src.compliance_bridge.main:export_oscal_assessment_results#custody_integrity_error",
    )
    @pytest.mark.parametrize(
        "exc_cls",
        [EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError],
    )
    def test_oscal_export_custody_integrity_error_propagates_as_503_not_200(
        self,
        bridge_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        exc_cls: type[Exception],
    ) -> None:
        self._assert_custody_integrity_503(
            bridge_client,
            monkeypatch,
            "/v1/oscal/assessment-results?window_hours=24",
            exc_cls,
        )

    @pytest.mark.covers(
        "src.compliance_bridge.main:get_aarm_conformance_report#custody_integrity_error",
    )
    @pytest.mark.parametrize(
        "exc_cls",
        [EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError],
    )
    def test_aarm_report_custody_integrity_error_propagates_as_503_not_200(
        self,
        bridge_client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
        exc_cls: type[Exception],
    ) -> None:
        self._assert_custody_integrity_503(
            bridge_client,
            monkeypatch,
            "/v1/aarm/conformance-report?window_hours=24",
            exc_cls,
        )
