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

"""G8: ground-truth snapshots are verified by kid against reconciler-only anchors.

Uses real asymmetric keys (hermetic Ed25519 / P-384) so every fail-closed
path is observed failing on actual signature verification, not on mocks.
"""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytest.importorskip("fakeredis", reason="fakeredis required for CBF tests")

import fakeredis  # type: ignore[import]
import fakeredis.aioredis  # type: ignore[import]

from src.gateway.governance.kms_signer import (
    KMSGovernanceSigner,
    SoftwareEd25519Provider,
)
from src.gateway.governance.reconciliation import daemon, trust
from src.gateway.governance.reconciliation.daemon import (
    GroundTruthReconciler,
    ReconciliationResult,
    read_verified_balance,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

RECONCILER_KID = (
    "projects/p/locations/l/keyRings/r/cryptoKeys/"
    "cage-reconciler-snapshot-signer/cryptoKeyVersions/1"
)
GATEWAY_KID = (
    "projects/p/locations/l/keyRings/r/cryptoKeys/"
    "cage-gateway-seal-signer/cryptoKeyVersions/1"
)
_TRUST_VERIFIER = "src.gateway.governance.reconciliation.trust.get_reconciler_verifier"


def _signer(kid: str) -> KMSGovernanceSigner:
    return KMSGovernanceSigner(provider=SoftwareEd25519Provider(key_id=kid))


def _signed_snapshot(signer: KMSGovernanceSigner, **overrides) -> ReconciliationResult:
    snap = ReconciliationResult(
        source="simulated:ground_truth",
        state_scalar=75_000.0,
        verified_at=time.time(),
        sequence=3,
        invariant_id="finance.cash_balance",
    )
    record = signer.sign_decision(trust.snapshot_signing_payload(snap))
    snap.signature = record.signature
    snap.kms_key_id = record.kid
    snap.signing_algorithm = record.algorithm
    for key, value in overrides.items():
        setattr(snap, key, value)
    return snap


def _verifier_for(signer: KMSGovernanceSigner, kid: str) -> KMSGovernanceSigner:
    return trust.build_reconciler_verifier({kid: signer.get_public_key_pem()})


@pytest.fixture(autouse=True)
def _isolate(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(trust.RECONCILER_KMS_KEY_ENV, raising=False)
    monkeypatch.delenv(trust.GATEWAY_KMS_KEY_ENV, raising=False)
    trust.reset_reconciler_trust()
    yield
    trust.reset_reconciler_trust()


# ---------------------------------------------------------------------------
# verify_snapshot_signature — positive control and fail-closed paths
# ---------------------------------------------------------------------------


def test_reconciler_signed_snapshot_verifies() -> None:
    reconciler = _signer(RECONCILER_KID)
    snap = _signed_snapshot(reconciler)
    assert snap.kms_key_id == RECONCILER_KID
    assert trust.verify_snapshot_signature(
        snap, _verifier_for(reconciler, RECONCILER_KID)
    )


def test_unknown_kid_fails_closed() -> None:
    reconciler = _signer(RECONCILER_KID)
    rogue = _signer("projects/p/cryptoKeys/rogue/cryptoKeyVersions/1")
    snap = _signed_snapshot(rogue)
    assert not trust.verify_snapshot_signature(
        snap, _verifier_for(reconciler, RECONCILER_KID)
    )


def test_gateway_kid_on_reconciler_snapshot_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even a trusted, cryptographically valid gateway signature is refused."""
    monkeypatch.setenv(trust.GATEWAY_KMS_KEY_ENV, GATEWAY_KID)
    gateway = _signer(GATEWAY_KID)
    snap = _signed_snapshot(gateway)
    # The verifier deliberately (mis)trusts the gateway key: the explicit
    # gateway-kid rejection must still fail closed.
    assert not trust.verify_snapshot_signature(
        snap, _verifier_for(gateway, GATEWAY_KID)
    )


def test_gateway_key_other_version_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(trust.GATEWAY_KMS_KEY_ENV, GATEWAY_KID)
    other_version = GATEWAY_KID.replace("/cryptoKeyVersions/1", "/cryptoKeyVersions/7")
    assert trust.is_gateway_kid(other_version)


def test_gateway_signer_cannot_verify_via_default_anchor() -> None:
    """The reconciler verifier has no own key and no 'default' anchor."""
    reconciler = _signer(RECONCILER_KID)
    gateway = _signer(GATEWAY_KID)
    snap = _signed_snapshot(gateway, kms_key_id="default")
    assert not trust.verify_snapshot_signature(
        snap, _verifier_for(reconciler, RECONCILER_KID)
    )


@pytest.mark.parametrize("field", ["kms_key_id", "signing_algorithm", "signature"])
def test_missing_signature_metadata_fails_closed(field: str) -> None:
    reconciler = _signer(RECONCILER_KID)
    snap = _signed_snapshot(reconciler, **{field: ""})
    assert not trust.verify_snapshot_signature(
        snap, _verifier_for(reconciler, RECONCILER_KID)
    )


def test_tampered_scalar_fails_closed() -> None:
    reconciler = _signer(RECONCILER_KID)
    snap = _signed_snapshot(reconciler)
    snap.state_scalar = 9_999_999.0
    assert not trust.verify_snapshot_signature(
        snap, _verifier_for(reconciler, RECONCILER_KID)
    )


def test_software_algorithm_rejected_in_enforcing_posture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reconciler = _signer(RECONCILER_KID)
    snap = _signed_snapshot(reconciler)
    verifier = _verifier_for(reconciler, RECONCILER_KID)
    monkeypatch.setenv("CAGE_ENV", "production")
    assert not trust.verify_snapshot_signature(snap, verifier)


def test_no_reconciler_key_means_no_anchors() -> None:
    reconciler = _signer(RECONCILER_KID)
    snap = _signed_snapshot(reconciler)
    assert trust.load_reconciler_trust_anchors() == {}
    assert not trust.verify_snapshot_signature(snap)


def test_reconciler_key_equal_to_gateway_key_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(trust.GATEWAY_KMS_KEY_ENV, GATEWAY_KID)
    monkeypatch.setenv(trust.RECONCILER_KMS_KEY_ENV, GATEWAY_KID)
    with pytest.raises(RuntimeError, match="must not reference the gateway key"):
        trust.load_reconciler_trust_anchors()
    with pytest.raises(RuntimeError, match="must not reference the gateway key"):
        trust.build_reconciler_signer()


def test_verify_only_instance_handles_p384_digest() -> None:
    """A provider-less verifier must derive SHA-384 from a P-384 key."""
    import hashlib

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

    from src.gateway.governance.kms_signer import _canonicalise_plan

    key = ec.generate_private_key(ec.SECP384R1())
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    snap = ReconciliationResult(
        source="s", state_scalar=1.0, verified_at=time.time(), sequence=1
    )
    digest = hashlib.sha384(
        _canonicalise_plan(trust.snapshot_signing_payload(snap))
    ).digest()
    snap.signature = key.sign(
        digest, ec.ECDSA(asym_utils.Prehashed(hashes.SHA384()))
    ).hex()
    snap.kms_key_id = RECONCILER_KID
    snap.signing_algorithm = "gcp_kms"
    assert trust.verify_snapshot_signature(
        snap, trust.build_reconciler_verifier({RECONCILER_KID: pem})
    )


# ---------------------------------------------------------------------------
# Daemon write path records kid/algorithm; read path enforces anchors
# ---------------------------------------------------------------------------


class _FixedSource:
    initial_scalar = 60_000.0

    def fetch_balance(self, account_id: str) -> ReconciliationResult:
        return ReconciliationResult(
            source="simulated:ground_truth",
            state_scalar=60_000.0,
            invariant_id="test.invariant",
        )


def test_daemon_records_kid_and_roundtrips_through_redis() -> None:
    reconciler_signer = _signer(RECONCILER_KID)
    r = fakeredis.FakeRedis(decode_responses=True)
    worker = GroundTruthReconciler(
        provider=_FixedSource(),
        redis_client=r,
        account_id="acct",
        signer=reconciler_signer,
    )
    result = worker.reconcile("test.invariant")
    assert result.is_valid, result.error
    assert result.kms_key_id == RECONCILER_KID
    assert result.signing_algorithm == "SOFTWARE_ED25519"

    verifier = _verifier_for(reconciler_signer, RECONCILER_KID)
    snap = read_verified_balance(r, "test.invariant", signer=verifier)
    assert snap is not None
    assert snap.kms_key_id == RECONCILER_KID

    other = _verifier_for(_signer(RECONCILER_KID), RECONCILER_KID)
    assert read_verified_balance(r, "test.invariant", signer=other) is None


# ---------------------------------------------------------------------------
# CBF: unknown kid / gateway kid → BLOCK in strict mode
# ---------------------------------------------------------------------------


async def _resolve_strict(make_cbf, verified, verifier):
    from src.gateway.governance.governor.governor import GovernanceError

    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    cbf, _ = make_cbf()
    await fake_redis.set(cbf.redis_key, "50000.0")
    with (
        patch(
            "src.gateway.governance.safety.cbf_engine.redis_client",
            MagicMock(get_raw_client=MagicMock(return_value=fake_redis)),
        ),
        patch(
            "src.gateway.governance.safety.cbf_engine.asyncio.to_thread",
            AsyncMock(return_value=verified),
        ),
        patch("src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", True),
        patch(
            "src.gateway.governance.safety.cbf_engine._REPLAY_DEFENSE_ENABLED", False
        ),
        patch(_TRUST_VERIFIER, return_value=verifier),
    ):
        try:
            balance, meta = await cbf._resolve_ground_truth_balance()
        except GovernanceError as exc:
            return exc
    return balance, meta


@pytest.mark.asyncio
async def test_cbf_accepts_reconciler_signed_snapshot_in_strict_mode(make_cbf):
    reconciler = _signer(RECONCILER_KID)
    out = await _resolve_strict(
        make_cbf,
        _signed_snapshot(reconciler),
        _verifier_for(reconciler, RECONCILER_KID),
    )
    assert isinstance(out, tuple), out
    assert out[0] == 75_000.0
    assert out[1]["source"] == "reconciliation"


@pytest.mark.asyncio
async def test_cbf_unknown_kid_blocks_in_strict_mode(make_cbf):
    reconciler = _signer(RECONCILER_KID)
    rogue = _signer("projects/p/cryptoKeys/rogue/cryptoKeyVersions/1")
    out = await _resolve_strict(
        make_cbf,
        _signed_snapshot(rogue),
        _verifier_for(reconciler, RECONCILER_KID),
    )
    assert not isinstance(out, tuple), "unknown kid must BLOCK"
    assert out.payload["audit_code"] == "CBF_STRICT_RECONCILIATION_UNAVAILABLE"


@pytest.mark.asyncio
async def test_cbf_gateway_kid_on_reconciler_snapshot_blocks_in_strict_mode(
    make_cbf, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv(trust.GATEWAY_KMS_KEY_ENV, GATEWAY_KID)
    gateway = _signer(GATEWAY_KID)
    out = await _resolve_strict(
        make_cbf,
        _signed_snapshot(gateway),
        _verifier_for(gateway, GATEWAY_KID),
    )
    assert not isinstance(out, tuple), "gateway-signed ground truth must BLOCK"
    assert out.payload["audit_code"] == "CBF_STRICT_RECONCILIATION_UNAVAILABLE"


# ---------------------------------------------------------------------------
# RECONCILIATION_SINGLE_SHOT entry point
# ---------------------------------------------------------------------------


def _patch_from_env(results: dict[str, ReconciliationResult]):
    fake = MagicMock()
    fake.reconcile_all.return_value = results
    return patch.object(GroundTruthReconciler, "from_env", return_value=fake), fake


def test_single_shot_success_exits_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECONCILIATION_SINGLE_SHOT", "true")
    ctx, fake = _patch_from_env(
        {"a": ReconciliationResult(source="s", state_scalar=1.0)}
    )
    with ctx:
        assert daemon.main() == 0
    fake.run_loop.assert_not_called()


def test_single_shot_failure_exits_nonzero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECONCILIATION_SINGLE_SHOT", "true")
    ctx, fake = _patch_from_env(
        {"a": ReconciliationResult(source="s", state_scalar=1.0, error="KMS down")}
    )
    with ctx:
        assert daemon.main() == 1
    fake.run_loop.assert_not_called()


def test_single_shot_with_no_results_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RECONCILIATION_SINGLE_SHOT", "true")
    ctx, _ = _patch_from_env({})
    with ctx:
        assert daemon.main() == 1


def test_loop_mode_when_single_shot_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RECONCILIATION_SINGLE_SHOT", raising=False)
    ctx, fake = _patch_from_env({})
    with ctx:
        assert daemon.main() == 0
    fake.run_loop.assert_called_once()


# ---------------------------------------------------------------------------
# POAM-2026-290: Enforcing-posture _read_cbf_state_atomic() commissioning
# ---------------------------------------------------------------------------


class _P256KmsProvider:
    """In-memory ECDSA P-256 asymmetric KMS provider double for enforcing tests."""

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


class _BalanceSource:
    def __init__(self, balance: float) -> None:
        self.balance = balance

    def fetch_balance(self, account_id: str) -> ReconciliationResult:
        return ReconciliationResult(
            source="simulated:ground_truth",
            state_scalar=self.balance,
            invariant_id="finance.cash_balance",
            sequence=1,
        )


def _wire_real_cbf(server: fakeredis.FakeServer, monkeypatch: pytest.MonkeyPatch):
    from src.cage_finance.invariants import CashBarrier, finance_cost_resolver
    from src.gateway.governance.safety import cbf_engine

    sync_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
    async_redis = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
    sync_redis.set("safety:fence_epoch", "1")
    sync_redis.set("safety:fence_epoch_hwm", "1")

    redis_mod = MagicMock()
    redis_mod.get_raw_client = MagicMock(return_value=async_redis)
    redis_mod.get = async_redis.get

    monkeypatch.setattr(cbf_engine, "redis_client", redis_mod)
    monkeypatch.setattr(cbf_engine, "sync_redis_client", sync_redis)
    cbf = cbf_engine.ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5, requires_external_ground_truth=True),
        cost_resolver=finance_cost_resolver,
        skip_epoch_seed=True,
    )
    return cbf, sync_redis, async_redis


@pytest.mark.asyncio
async def test_enforcing_cbf_read_state_atomic_accepts_reconciler_signed_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POAM-2026-290: enforcing posture passes reconciler verifier into read_verified_snapshot()."""
    trust.reset_reconciler_trust()
    monkeypatch.setenv("CAGE_ENV", "staging")
    monkeypatch.delenv(trust.RECONCILER_KMS_KEY_ENV, raising=False)
    monkeypatch.delenv(trust.GATEWAY_KMS_KEY_ENV, raising=False)

    reconciler_signer = KMSGovernanceSigner(
        provider=_P256KmsProvider(key_id=RECONCILER_KID)  # type: ignore[arg-type]
    )
    verifier = trust.build_reconciler_verifier(
        {RECONCILER_KID: reconciler_signer.get_public_key_pem()}
    )
    server = fakeredis.FakeServer()
    cbf, sync_redis, async_redis = _wire_real_cbf(server, monkeypatch)
    cbf._lua_sha = await async_redis.script_load(cbf.LUA_ATOMIC_CBF)

    import asyncio

    worker = GroundTruthReconciler(
        provider=_BalanceSource(80_000.0),
        redis_client=sync_redis,
        account_id="acct",
        signer=reconciler_signer,
    )
    snap = await asyncio.to_thread(worker.reconcile, "finance.cash_balance")
    assert snap.is_valid, snap.error

    with patch(_TRUST_VERIFIER, return_value=verifier):
        state = await cbf._read_cbf_state_atomic()
        balance, meta = await cbf._resolve_ground_truth_balance()
        committed, msg, cost = await cbf.atomic_verify_and_commit(
            "execute_trade", {"amount": 500.0}
        )

    assert state["source"] == "reconciled"
    assert state["current_cash"] == pytest.approx(80_000.0)
    assert balance == pytest.approx(80_000.0)
    assert meta["source"] == "reconciliation"
    assert meta["strict_mode"] is True
    assert committed is True, msg
    assert cost == pytest.approx(500.0)


@pytest.mark.asyncio
async def test_enforcing_cbf_read_state_atomic_rejects_gateway_signed_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforcing posture fails closed when snapshot carries the gateway's own kid."""
    import asyncio

    from src.gateway.governance.safety.cbf_engine import GroundTruthRejectedError

    trust.reset_reconciler_trust()
    monkeypatch.setenv("CAGE_ENV", "staging")
    monkeypatch.setenv(trust.GATEWAY_KMS_KEY_ENV, GATEWAY_KID)

    gateway_signer = KMSGovernanceSigner(
        provider=_P256KmsProvider(key_id=GATEWAY_KID)  # type: ignore[arg-type]
    )
    reconciler_signer = KMSGovernanceSigner(
        provider=_P256KmsProvider(key_id=RECONCILER_KID)  # type: ignore[arg-type]
    )
    verifier = trust.build_reconciler_verifier(
        {RECONCILER_KID: reconciler_signer.get_public_key_pem()}
    )
    server = fakeredis.FakeServer()
    cbf, sync_redis, _ = _wire_real_cbf(server, monkeypatch)

    worker = GroundTruthReconciler(
        provider=_BalanceSource(80_000.0),
        redis_client=sync_redis,
        account_id="acct",
        signer=gateway_signer,
    )
    snap = await asyncio.to_thread(worker.reconcile, "finance.cash_balance")
    assert snap.is_valid, snap.error

    with (
        patch(_TRUST_VERIFIER, return_value=verifier),
        pytest.raises(GroundTruthRejectedError) as exc_info,
    ):
        await cbf._resolve_ground_truth_balance()
    assert (
        exc_info.value.payload["audit_code"] == "CBF_STRICT_RECONCILIATION_UNAVAILABLE"
    )


@pytest.mark.asyncio
async def test_enforcing_cbf_read_state_atomic_rejects_unconfigured_reconciler_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforcing posture fails closed when RECONCILER_KMS_KEY is unset (empty trust anchors)."""
    import asyncio

    from src.gateway.governance.safety.cbf_engine import GroundTruthRejectedError

    trust.reset_reconciler_trust()
    monkeypatch.setenv("CAGE_ENV", "staging")
    monkeypatch.delenv(trust.RECONCILER_KMS_KEY_ENV, raising=False)

    reconciler_signer = KMSGovernanceSigner(
        provider=_P256KmsProvider(key_id=RECONCILER_KID)  # type: ignore[arg-type]
    )
    server = fakeredis.FakeServer()
    cbf, sync_redis, _ = _wire_real_cbf(server, monkeypatch)

    worker = GroundTruthReconciler(
        provider=_BalanceSource(80_000.0),
        redis_client=sync_redis,
        account_id="acct",
        signer=reconciler_signer,
    )
    snap = await asyncio.to_thread(worker.reconcile, "finance.cash_balance")
    assert snap.is_valid, snap.error

    try:
        with pytest.raises(GroundTruthRejectedError) as exc_info:
            await cbf._resolve_ground_truth_balance()
        assert (
            exc_info.value.payload["audit_code"]
            == "CBF_STRICT_RECONCILIATION_UNAVAILABLE"
        )
    finally:
        trust.reset_reconciler_trust()


def test_read_verified_balance_rejects_cross_invariant_substitution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid snapshot signed for another invariant must not verify under finance.cash_balance."""
    from src.gateway.governance.reconciliation.daemon import reconciled_state_key

    monkeypatch.setenv("CAGE_ENV", "staging")
    reconciler_signer = KMSGovernanceSigner(
        provider=_P256KmsProvider(key_id=RECONCILER_KID)  # type: ignore[arg-type]
    )
    verifier = trust.build_reconciler_verifier(
        {RECONCILER_KID: reconciler_signer.get_public_key_pem()}
    )
    r = fakeredis.FakeRedis(decode_responses=True)
    snap = ReconciliationResult(
        source="simulated:ground_truth",
        state_scalar=99_999.0,
        verified_at=time.time(),
        sequence=1,
        invariant_id="other.invariant",
    )
    sig = reconciler_signer.sign_decision(trust.snapshot_signing_payload(snap))
    snap.signature = sig.signature
    snap.kms_key_id = sig.kid
    snap.signing_algorithm = sig.algorithm
    r.setex(reconciled_state_key("finance.cash_balance"), 300, snap.to_redis_payload())

    assert read_verified_balance(r, "finance.cash_balance", signer=verifier) is None
