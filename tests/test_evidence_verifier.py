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

"""Tests for src/compliance_bridge/evidence_verifier.py.

Hermetic end to end: the real ``EvidenceStreamSink`` produces into fakeredis,
the real ``EvidenceCustodian`` signs with a real asymmetric key
(``SoftwareEd25519Provider``, permitted only in test posture) and writes to
the real ``NullColdStore``. The verifier then reads the archive back. Most
tests tamper with the archive and observe the verifier refusing it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json

import fakeredis
import pytest

from src.compliance_bridge import evidence_verifier as ev
from src.compliance_bridge.evidence_custodian import EvidenceCustodian
from src.compliance_bridge.evidence_verifier import (
    CustodyVerificationReport,
    CustodyVerifier,
    VerificationFailure,
    build_attestation_verifier,
    load_evidence_trust_anchors,
)
from src.gateway.governance.evidence.cold_store import ColdStoreError
from src.gateway.governance.evidence.null_cold_store import NullColdStore
from src.gateway.governance.evidence.stream import EvidenceStreamSink
from src.gateway.governance.kms_signer import (
    KMSGovernanceSigner,
    SoftwareEd25519Provider,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

STREAM_KEY = "cage:evidence:verifier-test"
KID = "projects/p/locations/l/keyRings/r/cryptoKeys/compliance-evidence/cryptoKeyVersions/1"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_key_env(monkeypatch):
    for var in (
        "EVIDENCE_KMS_KEY",
        "KMS_GOVERNANCE_KEY",
        "RECONCILER_KMS_KEY",
        "EVIDENCE_TRUST_ANCHORS_FILE",
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def server():
    return fakeredis.FakeServer()


@pytest.fixture
def provider():
    return SoftwareEd25519Provider(key_id=KID)


@pytest.fixture
def signer(provider):
    return KMSGovernanceSigner(provider=provider)


@pytest.fixture
def store():
    return NullColdStore()


def _redis(server):
    return fakeredis.FakeAsyncRedis(server=server, decode_responses=True)


async def _sink(server, *, max_len: int = 10_000) -> EvidenceStreamSink:
    sink = EvidenceStreamSink(stream_key=STREAM_KEY, max_len=max_len)
    sink._redis = _redis(server)
    return sink


async def _ingest(sink, n: int, start: int = 0) -> None:
    for i in range(n):
        await sink.ingest(
            {"type": "GOVERNANCE_DECISION", "controlId": "AU-9", "n": start + i}
        )


def _custodian(
    server,
    store,
    signer,
    *,
    require_signature=True,
    deployment_posture: str | None = None,
):
    resolved_posture = (
        ("staging" if require_signature else None)
        if deployment_posture is None
        else deployment_posture
    )
    return EvidenceCustodian(
        _redis(server),
        store,
        signer,
        stream_key=STREAM_KEY,
        batch_size=100,
        require_signature=require_signature,
        interval_s=0.01,
        deployment_posture=resolved_posture,
    )


async def _custody_batches(
    server,
    store,
    signer,
    sizes: list[int],
    *,
    deployment_posture: str = "staging",
):
    """Produce and custody one batch per entry in ``sizes``; return outcomes."""
    sink = await _sink(server)
    custodian = _custodian(server, store, signer, deployment_posture=deployment_posture)
    outcomes, produced = [], 0
    for size in sizes:
        await _ingest(sink, size, start=produced)
        produced += size
        outcomes.append(await custodian.flush_once())
    return outcomes


def _verifier(store, provider, anchors=None):
    anchors = {KID: provider.get_public_key_pem()} if anchors is None else anchors
    return CustodyVerifier(store, build_attestation_verifier(anchors))


def _reasons(report: CustodyVerificationReport) -> str:
    return " | ".join(f.reason for f in report.failures)


async def _resign(store, signer, att_key: str, att: dict) -> None:
    body = {k: v for k, v in att.items() if k != "signature"}
    att = {
        **body,
        "signature": {
            "algorithm": signer.signing_algorithm,
            "key_id": signer.key_id,
            "value": await signer.sign_async(body),
        },
    }
    store._entries[att_key] = json.dumps(
        att, sort_keys=True, separators=(",", ":")
    ).encode()


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


class TestVerifiesCustodiedArchive:
    @pytest.mark.asyncio
    async def test_signed_chain_verifies(self, server, store, signer, provider):
        outcomes = await _custody_batches(server, store, signer, [3, 2, 4])
        report = await _verifier(store, provider).verify_all()

        assert report.ok, _reasons(report)
        assert [b.attestation_key for b in report.verified] == sorted(
            o.attestation_key for o in outcomes
        )
        assert [(b.first_sequence, b.last_sequence) for b in report.verified] == [
            (0, 2),
            (3, 4),
            (5, 8),
        ]
        assert all(b.key_id == KID for b in report.verified)
        assert report.declared_gaps == [] and report.non_evidentiary == []

    @pytest.mark.asyncio
    async def test_declared_trim_gap_is_reported_not_failed(
        self, server, store, signer, provider
    ):
        sink = await _sink(server, max_len=3)
        custodian = _custodian(server, store, signer)
        await _ingest(sink, 2)
        await custodian.flush_once()  # 0..1
        await _ingest(sink, 5, start=2)  # stream keeps 4..6 only
        await custodian.flush_once()

        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)
        assert len(report.verified) == 2
        [gap] = report.declared_gaps
        assert (gap.missing_from, gap.missing_to) == (2, 3)

    @pytest.mark.asyncio
    async def test_declared_chain_rotation_is_reported_not_failed(
        self, server, store, signer, provider
    ):
        """#511: a rotation attestation verifies; the old chain's tail is a gap."""
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 2)
        await custodian.flush_once()
        await _redis(server).delete(STREAM_KEY)
        await asyncio.sleep(0.002)  # new stream IDs must sort after the cursor
        new = await _sink(server)
        await _ingest(new, 1)
        await custodian.flush_once()

        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)
        assert len(report.verified) == 2
        [gap] = report.declared_gaps
        assert (gap.chain_id, gap.missing_from, gap.missing_to, gap.kind) == (
            old.chain_id,
            2,
            None,
            "CHAIN_ROTATION",
        )
        assert not report.citable
        with pytest.raises(
            ev.EvidenceVerificationError, match=rf"{old.chain_id}\[2\.\.\?\]"
        ):
            report.assert_citable()
        assert len(report.assert_citable(allow_declared_gaps=True)) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("field", "value", "reason"),
        [
            ("previous_chain_id", None, "invalid previous_chain_id"),
            ("previous_last_sequence", -1, "invalid previous_last_sequence"),
            (
                "previous_last_record_hash",
                "not-a-hash",
                "invalid previous_last_record_hash",
            ),
        ],
    )
    async def test_malformed_chain_rotation_fails(
        self, server, store, signer, provider, field, value, reason
    ):
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 1)
        await custodian.flush_once()
        await _redis(server).delete(STREAM_KEY)
        await asyncio.sleep(0.002)  # new stream IDs must sort after the cursor
        new = await _sink(server)
        await _ingest(new, 1)
        outcome = await custodian.flush_once()
        att = json.loads(store._entries[outcome.attestation_key])
        # None stands for "the new chain itself": a chain cannot replace itself.
        att["gap"][field] = new.chain_id if value is None else value
        await _resign(store, signer, outcome.attestation_key, att)

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert reason in _reasons(report)

    @pytest.mark.asyncio
    async def test_unsigned_attestations_are_never_verified(
        self, server, store, provider
    ):
        sink = await _sink(server)
        await _ingest(sink, 3)
        await _custodian(server, store, None, require_signature=False).flush_once()

        report = await _verifier(store, provider).verify_all()
        assert report.verified == []
        assert len(report.non_evidentiary) == 1
        assert report.non_evidentiary[0].endswith(".attestation.unsigned.json")


# ---------------------------------------------------------------------------
# Signature and trust anchors (fail closed)
# ---------------------------------------------------------------------------


class TestSignatureFailsClosed:
    @pytest.mark.asyncio
    async def test_unknown_kid_fails(self, server, store, signer, provider):
        await _custody_batches(server, store, signer, [2])
        report = await _verifier(store, provider, anchors={}).verify_all()
        assert not report.ok
        assert "does not verify" in _reasons(report)

    @pytest.mark.asyncio
    async def test_wrong_public_key_for_kid_fails(
        self, server, store, signer, provider
    ):
        await _custody_batches(server, store, signer, [2])
        other = SoftwareEd25519Provider(key_id=KID).get_public_key_pem()
        report = await _verifier(store, provider, anchors={KID: other}).verify_all()
        assert not report.ok
        assert "does not verify" in _reasons(report)

    @pytest.mark.asyncio
    async def test_gateway_seal_kid_is_rejected(
        self, server, store, signer, provider, monkeypatch
    ):
        await _custody_batches(server, store, signer, [2])
        monkeypatch.setenv("KMS_GOVERNANCE_KEY", KID)
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "non-evidence key" in _reasons(report)

    @pytest.mark.asyncio
    async def test_tampered_attestation_body_fails(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [3])
        att = json.loads(store._entries[outcome.attestation_key])
        att["last_record_hash"] = "0" * 64
        store._entries[outcome.attestation_key] = json.dumps(att).encode()

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "does not verify" in _reasons(report)

    @pytest.mark.asyncio
    async def test_signed_body_replayed_under_payload_key_fails(
        self, server, store, signer, provider
    ):
        """The signature covers the attestation body itself. A genuine signed
        body nested under ``payload`` must not vouch for the fields around it."""
        [outcome] = await _custody_batches(
            server, store, signer, [2], deployment_posture="staging"
        )
        genuine = json.loads(store._entries[outcome.attestation_key])
        forged = {
            **genuine,
            "deployment_posture": "production",
            "payload": {k: v for k, v in genuine.items() if k != "signature"},
        }
        store._entries[outcome.attestation_key] = json.dumps(forged).encode()

        report = await _verifier(store, provider).verify_all()
        assert report.ok is False
        assert report.citable is False
        assert "signature does not verify" in _reasons(report)

    @pytest.mark.asyncio
    async def test_unsigned_body_under_signed_key_fails(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [2])
        att = json.loads(store._entries[outcome.attestation_key])
        att["signature_status"] = "UNSIGNED"
        store._entries[outcome.attestation_key] = json.dumps(att).encode()

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "UNSIGNED" in _reasons(report)


# ---------------------------------------------------------------------------
# Data object and records (fail closed)
# ---------------------------------------------------------------------------


class TestDataFailsClosed:
    @pytest.mark.asyncio
    async def test_tampered_data_object_fails(self, server, store, signer, provider):
        [outcome] = await _custody_batches(server, store, signer, [3])
        store._entries[outcome.data_key] = store._entries[outcome.data_key].replace(
            b"AU-9", b"AU-8", 1
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "SHA-256" in _reasons(report)

    @pytest.mark.asyncio
    async def test_missing_data_object_fails(self, server, store, signer, provider):
        [outcome] = await _custody_batches(server, store, signer, [2])
        del store._entries[outcome.data_key]
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "data object is missing" in _reasons(report)

    @pytest.mark.asyncio
    async def test_signed_but_forged_record_fails(
        self, server, store, signer, provider
    ):
        """Even a validly signed attestation cannot vouch for a broken record."""
        [outcome] = await _custody_batches(server, store, signer, [3])
        lines = store._entries[outcome.data_key].decode().splitlines()
        forged = json.loads(lines[1])
        forged["payload_json"] = forged["payload_json"].replace("AU-9", "AU-8")
        lines[1] = json.dumps(forged, sort_keys=True, separators=(",", ":"))
        content = ("\n".join(lines) + "\n").encode()
        store._entries[outcome.data_key] = content

        att = json.loads(store._entries[outcome.attestation_key])
        att["content_sha256"] = hashlib.sha256(content).hexdigest()
        await _resign(store, signer, outcome.attestation_key, att)

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "sequence 1" in _reasons(report)

    @pytest.mark.asyncio
    async def test_attestation_moved_to_another_key_fails(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [2])
        moved = outcome.attestation_key.replace("000000000001", "000000000009")
        store._entries[moved] = store._entries.pop(outcome.attestation_key)

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        reasons = _reasons(report)
        assert "does not belong to data_key" in reasons
        assert "data object has no attestation" in reasons

    @pytest.mark.asyncio
    async def test_orphan_data_object_fails(self, server, store, signer, provider):
        [outcome] = await _custody_batches(server, store, signer, [2])
        del store._entries[outcome.attestation_key]
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert report.failures == [
            VerificationFailure(outcome.data_key, "data object has no attestation")
        ]

    @pytest.mark.asyncio
    async def test_unexpected_object_fails(self, server, store, signer, provider):
        await _custody_batches(server, store, signer, [2])
        await store.put_batch("evidence-stream/notes.txt", b"hello")
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "unexpected object" in _reasons(report)


# ---------------------------------------------------------------------------
# Cross-batch continuity (fail closed)
# ---------------------------------------------------------------------------


class TestContinuityFailsClosed:
    @pytest.mark.asyncio
    async def test_deleted_middle_batch_fails(self, server, store, signer, provider):
        outcomes = await _custody_batches(server, store, signer, [2, 2, 2])
        del store._entries[outcomes[1].data_key]
        del store._entries[outcomes[1].attestation_key]

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "missing sequences 2..3" in _reasons(report)
        assert report.declared_gaps == []

    @pytest.mark.asyncio
    async def test_deleted_chain_head_fails(self, server, store, signer, provider):
        outcomes = await _custody_batches(server, store, signer, [2, 2])
        del store._entries[outcomes[0].data_key]
        del store._entries[outcomes[0].attestation_key]

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "missing sequences 0..1" in _reasons(report)

    @pytest.mark.asyncio
    async def test_unsigned_batch_inside_signed_chain_fails(
        self, server, store, signer, provider
    ):
        sink = await _sink(server)
        await _ingest(sink, 2)
        await _custodian(server, store, signer).flush_once()
        await _ingest(sink, 2, start=2)
        await _custodian(server, store, None, require_signature=False).flush_once()
        await _ingest(sink, 2, start=4)
        await _custodian(server, store, signer).flush_once()

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "missing sequences 2..3" in _reasons(report)
        assert len(report.non_evidentiary) == 1


# ---------------------------------------------------------------------------
# Stream-ID ordering
# ---------------------------------------------------------------------------

_DAY_MS = 86_400_000


def _shift_stream_id(stream_id: str, delta_ms: int) -> str:
    ms, seq = stream_id.split("-")
    return f"{int(ms) + delta_ms}-{seq}"


async def _rewrite_stream_ids(store, signer, outcome, rewrite) -> None:
    """Rewrite a custodied batch's stream IDs as a holder of the signing key would.

    ``rewrite(index, stream_id) -> str`` returns each record's new stream ID.
    Record hashes exclude ``stream_id``, so the hash chain stays intact; the
    data object's SHA-256 and the attestation (first/last stream ID, signature)
    are brought back in line so only the ordering checks can object.
    """
    lines = [
        json.loads(line)
        for line in store._entries[outcome.data_key].decode().splitlines()
    ]
    for index, record in enumerate(lines):
        record["stream_id"] = rewrite(index, record["stream_id"])
    content = (
        "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in lines)
        + "\n"
    ).encode()
    store._entries[outcome.data_key] = content
    att = json.loads(store._entries[outcome.attestation_key])
    att["content_sha256"] = hashlib.sha256(content).hexdigest()
    att["first_stream_id"] = lines[0]["stream_id"]
    att["last_stream_id"] = lines[-1]["stream_id"]
    await _resign(store, signer, outcome.attestation_key, att)


class TestStreamIdOrderingFailsClosed:
    """Stream IDs carry the only time the archive records, and no record hash
    covers them. The verifier must therefore refuse IDs that are malformed or
    out of order, even under a valid signature."""

    @pytest.mark.asyncio
    async def test_honest_consecutive_batches_verify(
        self, server, store, signer, provider
    ):
        await _custody_batches(server, store, signer, [3, 3, 2])
        report = await _verifier(store, provider).verify_all()
        assert report.ok and report.citable

    @pytest.mark.asyncio
    async def test_interior_id_that_is_not_a_stream_id_fails(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [5])
        await _rewrite_stream_ids(
            store, signer, outcome, lambda i, sid: "not-an-id" if i == 2 else sid
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "stream" in _reasons(report).lower()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_id", ["1-0", "99999999999999-0"], ids=["before_batch", "after_batch"]
    )
    async def test_interior_id_outside_the_batch_range_fails(
        self, server, store, signer, provider, bad_id
    ):
        [outcome] = await _custody_batches(server, store, signer, [5])
        await _rewrite_stream_ids(
            store, signer, outcome, lambda i, sid: bad_id if i == 2 else sid
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "stream" in _reasons(report).lower()

    @pytest.mark.asyncio
    async def test_ids_not_strictly_increasing_within_a_batch_fail(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [4])
        # Swap the two interior IDs: first and last still match the attestation.
        ids: list[str] = []

        def swap(i, sid):
            ids.append(sid)
            return sid

        await _rewrite_stream_ids(store, signer, outcome, swap)
        swapped = {1: ids[2], 2: ids[1]}
        await _rewrite_stream_ids(
            store, signer, outcome, lambda i, sid: swapped.get(i, sid)
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "stream" in _reasons(report).lower()

    @pytest.mark.asyncio
    async def test_backdating_one_batch_below_its_predecessor_fails(
        self, server, store, signer, provider
    ):
        _first, second = await _custody_batches(server, store, signer, [3, 3])
        await _rewrite_stream_ids(
            store,
            signer,
            second,
            lambda i, sid: _shift_stream_id(sid, -365 * _DAY_MS),
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "stream" in _reasons(report).lower()

    @pytest.mark.asyncio
    async def test_backdating_an_earlier_batch_leaves_a_later_batch_below_it(
        self, server, store, signer, provider
    ):
        first, _second = await _custody_batches(server, store, signer, [3, 3])
        await _rewrite_stream_ids(
            store,
            signer,
            first,
            lambda i, sid: _shift_stream_id(sid, +30 * _DAY_MS),
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "stream" in _reasons(report).lower()

    @pytest.mark.asyncio
    async def test_consistent_shift_of_the_whole_archive_is_out_of_scope(
        self, server, store, signer, provider
    ):
        """Documents the limit of an ordering check: shifting every batch by the
        same amount preserves order. Catching that needs a time from outside the
        operator (an anchor), not a check inside the archive."""
        outcomes = await _custody_batches(server, store, signer, [3, 3])
        for outcome in outcomes:
            await _rewrite_stream_ids(
                store,
                signer,
                outcome,
                lambda i, sid: _shift_stream_id(sid, -90 * _DAY_MS),
            )
        report = await _verifier(store, provider).verify_all()
        assert report.ok and report.citable


def _bump_stream_id(stream_id: str, by: int) -> str:
    ms, seq = stream_id.split("-")
    return f"{ms}-{int(seq) + by}"


async def _rotated_archive(server, store, signer, *, new_count: int = 1):
    """Custody a batch, rotate the chain, custody a batch on the new chain.

    Returns ``(old_chain_id, new_outcome, old_last_stream_id)``.
    """
    old = await _sink(server)
    custodian = _custodian(server, store, signer)
    await _ingest(old, 2)
    old_outcome = await custodian.flush_once()
    await _redis(server).delete(STREAM_KEY)
    await asyncio.sleep(0.002)  # new stream IDs must sort after the cursor
    new = await _sink(server)
    await _ingest(new, new_count)
    new_outcome = await custodian.flush_once()
    old_att = json.loads(store._entries[old_outcome.attestation_key])
    return old.chain_id, new_outcome, old_att["last_stream_id"]


class TestStreamIdIsAsciiOnly:
    """``\\d`` and ``int()`` accept non-ASCII Unicode digits; a stream ID is ASCII."""

    @pytest.mark.parametrize(
        "value",
        [
            "\u0661\u0662\u0663-\u0664",
            "123-\u0664",
            "\u0661\u0662\u0663-4",
            "\uff11\uff12-\uff13",
        ],
    )
    def test_non_ascii_digits_are_not_a_stream_id(self, value):
        assert ev._stream_id_tuple(value) is None

    def test_ascii_digits_still_parse(self):
        assert ev._stream_id_tuple("1700000000000-3") == (1700000000000, 3)

    @pytest.mark.asyncio
    async def test_unicode_digit_interior_id_fails_under_a_valid_signature(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [5])
        await _rewrite_stream_ids(
            store,
            signer,
            outcome,
            lambda i, sid: "\u0661\u0662\u0663-\u0664" if i == 2 else sid,
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok


class TestRotationStreamIdTie:
    """The tie rule at a chain rotation (``ev.ROTATION_EQUAL_ALLOWED``).

    Whether a rotated chain's first stream ID may equal the replaced chain's
    last is the rotation owner's decision. Both rules are written as separate
    cases so adopting either is a one-line change of the switch. Neither rule
    relaxes ordering within a chain.
    """

    @pytest.mark.asyncio
    async def test_a_real_rotation_verifies_under_the_strict_rule(
        self, server, store, signer, provider, monkeypatch
    ):
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", False)
        await _rotated_archive(server, store, signer)
        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)
        assert len(report.verified) == 2

    @pytest.mark.asyncio
    async def test_equal_id_at_rotation_fails_under_the_strict_rule(
        self, server, store, signer, provider, monkeypatch
    ):
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", False)
        _old, new, old_last = await _rotated_archive(server, store, signer)
        await _rewrite_stream_ids(store, signer, new, lambda i, sid: old_last)
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "rotated from" in _reasons(report)

    @pytest.mark.asyncio
    async def test_equal_id_at_rotation_verifies_when_equal_is_allowed(
        self, server, store, signer, provider, monkeypatch
    ):
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", True)
        _old, new, old_last = await _rotated_archive(server, store, signer)
        await _rewrite_stream_ids(store, signer, new, lambda i, sid: old_last)
        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("equal_allowed", [False, True])
    async def test_lower_id_at_rotation_fails_under_either_rule(
        self, server, store, signer, provider, monkeypatch, equal_allowed
    ):
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", equal_allowed)
        _old, new, old_last = await _rotated_archive(server, store, signer)
        await _rewrite_stream_ids(
            store, signer, new, lambda i, sid: _shift_stream_id(old_last, -_DAY_MS)
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "rotated from" in _reasons(report)

    @pytest.mark.asyncio
    async def test_allowing_a_tie_does_not_relax_ordering_within_the_new_chain(
        self, server, store, signer, provider, monkeypatch
    ):
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", True)
        _old, new, old_last = await _rotated_archive(server, store, signer, new_count=2)
        await _rewrite_stream_ids(store, signer, new, lambda i, sid: old_last)
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "stream" in _reasons(report).lower()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("equal_allowed", "ok"), [(False, False), (True, True)])
    async def test_a_tie_then_increasing_ids_depend_only_on_the_rotation_rule(
        self, server, store, signer, provider, monkeypatch, equal_allowed, ok
    ):
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", equal_allowed)
        _old, new, old_last = await _rotated_archive(server, store, signer, new_count=2)
        await _rewrite_stream_ids(
            store, signer, new, lambda i, sid: _bump_stream_id(old_last, i)
        )
        report = await _verifier(store, provider).verify_all()
        assert report.ok is ok, _reasons(report)

    @pytest.mark.asyncio
    async def test_replaced_chain_absent_from_the_archive_is_not_ordered(
        self, server, store, signer, provider
    ):
        """Documents a limit: with no verified batch of the replaced chain there is
        nothing to compare, so only ordering inside the surviving chain is checked."""
        old_chain, new, old_last = await _rotated_archive(server, store, signer)
        for key in [k for k in store._entries if f"/{old_chain}/" in k]:
            del store._entries[key]
        await _rewrite_stream_ids(
            store, signer, new, lambda i, sid: _shift_stream_id(old_last, -_DAY_MS)
        )
        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)
        assert len(report.verified) == 1


# ---------------------------------------------------------------------------
# Backend errors, trust-anchor loading, CLI
# ---------------------------------------------------------------------------


class _BrokenStore(NullColdStore):
    async def list_keys(self, prefix: str) -> list[str]:
        raise ColdStoreError("backend down", backend_id="null")


class TestBackendAndAnchors:
    @pytest.mark.asyncio
    async def test_backend_error_is_not_a_verdict(self, provider):
        with pytest.raises(ColdStoreError):
            await _verifier(_BrokenStore(), provider).verify_all()

    def test_no_configuration_loads_no_anchors(self):
        assert load_evidence_trust_anchors() == {}

    def test_manifest_anchors_are_loaded(self, tmp_path, monkeypatch, provider):
        manifest = tmp_path / "anchors.json"
        manifest.write_text(json.dumps({KID: provider.get_public_key_pem().decode()}))
        monkeypatch.setenv("EVIDENCE_TRUST_ANCHORS_FILE", str(manifest))
        assert load_evidence_trust_anchors() == {KID: provider.get_public_key_pem()}

    def test_manifest_with_gateway_kid_is_rejected(
        self, tmp_path, monkeypatch, provider
    ):
        manifest = tmp_path / "anchors.json"
        manifest.write_text(json.dumps({KID: provider.get_public_key_pem().decode()}))
        monkeypatch.setenv("EVIDENCE_TRUST_ANCHORS_FILE", str(manifest))
        monkeypatch.setenv("KMS_GOVERNANCE_KEY", KID)
        with pytest.raises(ValueError, match="gateway or reconciler"):
            load_evidence_trust_anchors()

    def test_manifest_with_other_crypto_key_is_rejected(
        self, tmp_path, monkeypatch, provider
    ):
        other_kid = KID.replace("compliance-evidence", "something-else")
        manifest = tmp_path / "anchors.json"
        manifest.write_text(
            json.dumps({other_kid: provider.get_public_key_pem().decode()})
        )
        monkeypatch.setenv("EVIDENCE_TRUST_ANCHORS_FILE", str(manifest))
        monkeypatch.setattr(
            "src.compliance_bridge.kms_batch_signer.build_evidence_signer",
            lambda: KMSGovernanceSigner(provider=provider),
        )
        monkeypatch.setenv("EVIDENCE_KMS_KEY", KID)
        with pytest.raises(ValueError, match="not a version of EVIDENCE_KMS_KEY"):
            load_evidence_trust_anchors()

    def test_malformed_manifest_is_rejected(self, tmp_path, monkeypatch):
        manifest = tmp_path / "anchors.json"
        manifest.write_text(json.dumps(["not", "a", "map"]))
        monkeypatch.setenv("EVIDENCE_TRUST_ANCHORS_FILE", str(manifest))
        with pytest.raises(ValueError, match="kid -> PEM"):
            load_evidence_trust_anchors()


class TestCli:
    def test_exit_status_reflects_failures(self, monkeypatch, capsys):
        failing = CustodyVerificationReport(
            prefix="evidence-stream/",
            failures=[VerificationFailure("k", "broken")],
        )

        async def fake_run(prefix):
            return failing

        monkeypatch.setattr(ev, "_run", fake_run)
        assert ev.main([]) == 1
        assert "FAIL k: broken" in capsys.readouterr().out

        async def fake_ok(prefix):
            return CustodyVerificationReport(prefix=prefix)

        monkeypatch.setattr(ev, "_run", fake_ok)
        assert ev.main(["--json"]) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

    def test_require_citable_rejects_empty_ok_report(self, monkeypatch, capsys):
        async def fake_empty(prefix):
            return CustodyVerificationReport(prefix=prefix)

        monkeypatch.setattr(ev, "_run", fake_empty)
        assert ev.main(["--require-citable"]) == 1
        assert "NOT CITABLE" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Citation gate & OSCAL export provenance
# ---------------------------------------------------------------------------


class TestCitabilityAndOscalExport:
    @pytest.mark.asyncio
    async def test_signed_chain_is_citable_and_populates_oscal_provenance(
        self, server, store, signer, provider
    ):
        from src.compliance_bridge.oscal_exporter import build_oscal_assessment_results
        from src.compliance_bridge.types import OscalFinding

        outcomes = await _custody_batches(server, store, signer, [2, 3])
        verifier = _verifier(store, provider)
        report = await verifier.verify_for_citation()

        assert report.ok is True
        assert report.citable is True
        assert report.to_dict()["citable"] is True
        assert len(report.assert_citable()) == 2

        finding = OscalFinding(
            control_id="AU-10",
            result="PASS",
            finding_id="finding-au10",
            safety_rate=1.0,
            evidence_age_s=10,
            remarks=None,
        )
        doc = build_oscal_assessment_results(
            findings=[finding],
            audit_id="audit-custody-1",
            custody_report=report,
        )
        result_entry = doc["assessment-results"]["results"][0]
        props = {p["name"]: p["value"] for p in result_entry["props"]}
        assert props["evidence-custody-verified-batches"] == "2"
        assert (
            props["evidence-custody-chain-head"] == report.verified[-1].last_record_hash
        )
        assert props["evidence-custody-key-id"] == KID
        links = result_entry["links"]
        assert [lnk["href"] for lnk in links] == [
            f"urn:cage:evidence-attestation:{o.attestation_key}" for o in outcomes
        ]
        assert all(lnk["rel"] == "evidence-attestation" for lnk in links)

    @pytest.mark.asyncio
    async def test_empty_archive_is_not_citable(self, store, provider):
        from src.compliance_bridge.evidence_verifier import EvidenceVerificationError
        from src.compliance_bridge.oscal_exporter import build_oscal_assessment_results

        verifier = _verifier(store, provider)
        report = await verifier.verify_all()
        assert report.ok is True
        assert report.citable is False
        with pytest.raises(
            EvidenceVerificationError,
            match="contains no signed, verified evidence batches",
        ):
            report.assert_citable()
        with pytest.raises(EvidenceVerificationError):
            await verifier.verify_for_citation()
        with pytest.raises(EvidenceVerificationError):
            build_oscal_assessment_results(
                findings=[],
                audit_id="audit-empty",
                custody_report=report,
            )

    @pytest.mark.asyncio
    async def test_unsigned_only_archive_is_not_citable(self, server, store, provider):
        from src.compliance_bridge.evidence_verifier import EvidenceVerificationError
        from src.compliance_bridge.oscal_exporter import build_oscal_assessment_results

        sink = await _sink(server)
        await _ingest(sink, 2)
        await _custodian(server, store, None, require_signature=False).flush_once()

        report = await _verifier(store, provider).verify_all()
        assert report.ok is True
        assert report.citable is False
        with pytest.raises(
            EvidenceVerificationError,
            match="unsigned non-evidentiary batch",
        ):
            report.assert_citable()
        with pytest.raises(EvidenceVerificationError):
            build_oscal_assessment_results(
                findings=[],
                audit_id="audit-unsigned",
                custody_report=report,
            )

    @pytest.mark.asyncio
    async def test_declared_gap_blocks_citation_unless_explicitly_allowed(
        self, server, store, signer, provider
    ):
        from src.compliance_bridge.evidence_verifier import EvidenceVerificationError

        sink = await _sink(server, max_len=2)
        await _ingest(sink, 5)
        await _custodian(server, store, signer).flush_once()

        report = await _verifier(store, provider).verify_all()
        assert report.ok is True
        assert report.citable is False
        with pytest.raises(
            EvidenceVerificationError,
            match="declared stream-trim gap",
        ):
            report.assert_citable()
        batches = report.assert_citable(allow_declared_gaps=True)
        assert len(batches) == 1

    @pytest.mark.asyncio
    async def test_tampered_archive_blocks_oscal_export(
        self, server, store, signer, provider
    ):
        from src.compliance_bridge.evidence_verifier import EvidenceVerificationError
        from src.compliance_bridge.oscal_exporter import build_oscal_assessment_results

        [outcome] = await _custody_batches(server, store, signer, [2])
        store._entries[outcome.data_key] = b'{"tampered": true}\n'
        report = await _verifier(store, provider).verify_all()
        assert report.ok is False
        assert report.citable is False
        with pytest.raises(EvidenceVerificationError, match="SHA-256"):
            build_oscal_assessment_results(
                findings=[],
                audit_id="audit-tampered",
                custody_report=report,
            )


# ---------------------------------------------------------------------------
# from_env, run_forever scheduler, and Prometheus metrics
# ---------------------------------------------------------------------------


class _NonNullStore(NullColdStore):
    def __init__(self) -> None:
        from collections import OrderedDict

        self._max_entries = 1000
        self._entries = OrderedDict()

    @property
    def backend_id(self) -> str:
        return "gcs"


class TestFromEnvAndScheduler:
    def test_enforcing_rejects_null_cold_store(self, monkeypatch):
        from src.compliance_bridge.evidence_custodian import EvidenceCustodyConfigError

        monkeypatch.setenv("CAGE_ENV", "production")
        monkeypatch.setenv("EVIDENCE_COLD_STORE", "null")
        with pytest.raises(EvidenceCustodyConfigError, match="null"):
            CustodyVerifier.from_env()

    def test_enforcing_rejects_empty_trust_anchors(self, monkeypatch):
        from src.compliance_bridge.evidence_custodian import EvidenceCustodyConfigError

        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setattr(
            "src.gateway.governance.evidence.factory.get_cold_store",
            _NonNullStore,
        )
        with pytest.raises(EvidenceCustodyConfigError, match="trust anchor"):
            CustodyVerifier.from_env()

    def test_enforcing_rejects_malformed_manifest(self, tmp_path, monkeypatch):
        from src.compliance_bridge.evidence_custodian import EvidenceCustodyConfigError

        manifest = tmp_path / "bad.json"
        manifest.write_text("not-json")
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("EVIDENCE_TRUST_ANCHORS_FILE", str(manifest))
        monkeypatch.setattr(
            "src.gateway.governance.evidence.factory.get_cold_store",
            _NonNullStore,
        )
        with pytest.raises(EvidenceCustodyConfigError):
            CustodyVerifier.from_env()

    def test_permissive_builds_from_env_and_respects_interval_and_prefix(
        self, tmp_path, monkeypatch, provider
    ):
        manifest = tmp_path / "anchors.json"
        manifest.write_text(json.dumps({KID: provider.get_public_key_pem().decode()}))
        monkeypatch.setenv("CAGE_ENV", "test")
        monkeypatch.setenv("EVIDENCE_COLD_STORE", "null")
        monkeypatch.setenv("EVIDENCE_TRUST_ANCHORS_FILE", str(manifest))
        monkeypatch.setenv("EVIDENCE_VERIFY_PREFIX", "custom-prefix/")
        monkeypatch.setenv("EVIDENCE_VERIFY_INTERVAL_S", "42.5")
        verifier = CustodyVerifier.from_env()
        assert verifier._prefix == "custom-prefix/"
        assert verifier._interval_s == 42.5

    def test_invalid_interval_raises_value_error(self, store, provider):
        with pytest.raises(ValueError, match="interval_s must be > 0"):
            CustodyVerifier(
                store,
                build_attestation_verifier({KID: provider.get_public_key_pem()}),
                interval_s=0,
            )

    @pytest.mark.asyncio
    async def test_run_forever_updates_last_report_and_prometheus_metrics(
        self, server, store, signer, provider
    ):
        import asyncio

        await _custody_batches(server, store, signer, [2, 1])
        verifier = CustodyVerifier(
            store,
            build_attestation_verifier({KID: provider.get_public_key_pem()}),
            interval_s=0.02,
        )
        before_ok = ev.VERIFICATION_RUNS_TOTAL.labels(outcome="ok")._value.get()
        task = asyncio.create_task(verifier.run_forever())
        try:
            for _ in range(50):
                if verifier.last_report is not None:
                    break
                await asyncio.sleep(0.01)
            assert verifier.last_report is not None
            assert verifier.last_report.citable is True
            assert (
                ev.VERIFICATION_RUNS_TOTAL.labels(outcome="ok")._value.get() > before_ok
            )
            assert ev.VERIFIED_BATCHES._value.get() == 2.0
            assert ev.VERIFICATION_FAILURES._value.get() == 0.0
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


# ---------------------------------------------------------------------------
# FastAPI endpoints (/v1/evidence/verify & /v1/oscal/assessment-results)
# ---------------------------------------------------------------------------


class TestComplianceBridgeEndpoints:
    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.compliance_bridge.main:verify_evidence_custody#if not report.ok:",
        'src.compliance_bridge.main:verify_evidence_custody#payload["citation_error"] = str(exc)',
        "src.compliance_bridge.main:verify_evidence_custody#EVIDENCE_STORE_UNAVAILABLE",
    )
    async def test_verify_endpoint_200_and_409_and_503(
        self, server, store, signer, provider, monkeypatch
    ):
        from unittest.mock import MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        [outcome] = await _custody_batches(server, store, signer, [2])
        verifier = _verifier(store, provider)

        with patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()):
            with TestClient(app) as client:
                monkeypatch.setenv(
                    "COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "test-verify-token"
                )
                verify_headers = {"Authorization": "Bearer test-verify-token"}
                app.state.evidence_verifier = verifier
                resp = client.get(
                    "/v1/evidence/verify?require_citable=true",
                    headers=verify_headers,
                )
                assert resp.status_code == 200
                body = resp.json()
                assert body["ok"] is True
                assert body["citable"] is True
                assert len(body["verified"]) == 1

                # Tamper with data object -> 409
                store._entries[outcome.data_key] = b'{"forged": 1}\n'
                resp_bad = client.get("/v1/evidence/verify", headers=verify_headers)
                assert resp_bad.status_code == 409
                assert resp_bad.json()["ok"] is False

                # Empty archive with require_citable=true -> 409
                empty_verifier = _verifier(NullColdStore(), provider)
                app.state.evidence_verifier = empty_verifier
                resp_empty = client.get(
                    "/v1/evidence/verify?require_citable=true",
                    headers=verify_headers,
                )
                assert resp_empty.status_code == 409
                assert resp_empty.json()["ok"] is True
                assert resp_empty.json()["citable"] is False
                assert (
                    "no signed, verified evidence"
                    in resp_empty.json()["citation_error"]
                )

                # ColdStoreError -> 503
                app.state.evidence_verifier = _verifier(_BrokenStore(), provider)
                resp_503 = client.get("/v1/evidence/verify", headers=verify_headers)
                assert resp_503.status_code == 503
                assert (
                    resp_503.json()["detail"]["error"] == "EVIDENCE_STORE_UNAVAILABLE"
                )

    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.compliance_bridge.main:_map_custody_verification_http_error#EVIDENCE_CUSTODY_UNVERIFIED",
        "src.compliance_bridge.main:_map_custody_verification_http_error#EVIDENCE_STORE_UNAVAILABLE",
    )
    async def test_oscal_endpoint_verify_custody_passes_and_fails_closed(
        self, server, store, signer, provider, monkeypatch
    ):
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        await _custody_batches(server, store, signer, [2])
        verifier = _verifier(store, provider)

        fake_metric = MagicMock()
        fake_metric.model_dump.return_value = {
            "safety_rate": 1.0,
            "evidence_age_seconds": 5,
        }

        with (
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.main.get_compliance_metrics",
                new=AsyncMock(return_value=fake_metric),
            ),
        ):
            with TestClient(app) as client:
                monkeypatch.setenv(
                    "COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "test-oscal-token"
                )
                oscal_headers = {"Authorization": "Bearer test-oscal-token"}
                # 1. Verified chain passes and attaches custody provenance
                app.state.evidence_verifier = verifier
                resp = client.get(
                    "/v1/oscal/assessment-results?verify_custody=true&audit_id=test-ok",
                    headers=oscal_headers,
                )
                assert resp.status_code == 200
                result_entry = resp.json()["document"]["assessment-results"]["results"][
                    0
                ]
                props = {p["name"]: p["value"] for p in result_entry["props"]}
                assert props["evidence-custody-verified-batches"] == "1"
                assert props["evidence-custody-key-id"] == KID
                assert result_entry["links"][0]["rel"] == "evidence-attestation"

                # 2. Empty archive fails closed with 409
                app.state.evidence_verifier = _verifier(NullColdStore(), provider)
                resp_empty = client.get(
                    "/v1/oscal/assessment-results?verify_custody=true",
                    headers=oscal_headers,
                )
                assert resp_empty.status_code == 409
                assert (
                    resp_empty.json()["detail"]["error"]
                    == "EVIDENCE_CUSTODY_UNVERIFIED"
                )

                # 3. OSCAL_REQUIRE_VERIFIED_CUSTODY=true enforces gate even without query param
                monkeypatch.setenv("OSCAL_REQUIRE_VERIFIED_CUSTODY", "true")
                resp_env = client.get(
                    "/v1/oscal/assessment-results",
                    headers=oscal_headers,
                )
                assert resp_env.status_code == 409
                assert (
                    resp_env.json()["detail"]["error"] == "EVIDENCE_CUSTODY_UNVERIFIED"
                )

                # 4. ColdStoreError fails closed with 503
                app.state.evidence_verifier = _verifier(_BrokenStore(), provider)
                resp_503 = client.get(
                    "/v1/oscal/assessment-results?verify_custody=true",
                    headers=oscal_headers,
                )
                assert resp_503.status_code == 503
                assert (
                    resp_503.json()["detail"]["error"] == "EVIDENCE_STORE_UNAVAILABLE"
                )

    @pytest.mark.covers(
        "src.compliance_bridge.evidence_verifier:CustodyVerifier.from_env#requires at least one trust anchor",
        "src.compliance_bridge.main:lifespan#STARTUP FAILURE: evidence custody",
    )
    def test_lifespan_enforcing_fails_closed_when_verifier_unconfigured(
        self, monkeypatch
    ):
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.audit_workflow import LANGFUSE_CREDENTIAL_ENV_VARS
        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("EVIDENCE_STREAM_ENABLED", "true")
        # Synthetic, non-secret values satisfying the POAM-018 & POAM-2026-230 lifespan pre-flights.
        monkeypatch.setenv("ALERT_CHANNEL", "pubsub")
        monkeypatch.setenv(
            "COMPLIANCE_ALERT_PUBSUB_TOPIC",
            "projects/cage-test-01/topics/cage-alerts",
        )
        for var in LANGFUSE_CREDENTIAL_ENV_VARS:
            monkeypatch.setenv(var, f"synthetic-{var.lower()}")
        monkeypatch.setattr(
            "src.gateway.governance.evidence.factory.get_cold_store",
            _NonNullStore,
        )
        custodian = MagicMock()
        custodian.run_forever = AsyncMock(return_value=None)
        custodian.aclose = AsyncMock(return_value=None)
        with (
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.evidence_custodian.EvidenceCustodian.from_env",
                return_value=custodian,
            ),
            pytest.raises(RuntimeError, match="trust anchor"),
        ):
            with TestClient(app):
                pass


class TestBoundGenesisRotation:
    """F-94 / R-10: Cryptographically bound genesis rotation across cluster rebuilds."""

    @pytest.mark.asyncio
    async def test_bound_genesis_rotation_across_cluster_rebuild_is_verified_and_citable(
        self, server, store, signer, provider
    ):
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 3)
        first_outcome = await custodian.flush_once()
        old_att_bytes = store._entries[first_outcome.attestation_key]
        old_att = json.loads(old_att_bytes)
        old_head_hash = old_att["last_record_hash"]
        old_att_digest = hashlib.sha256(old_att_bytes).hexdigest()

        # Simulate ephemeral workload cluster teardown & rebuild (Redis wiped, WORM persists).
        await _redis(server).flushdb()
        await asyncio.sleep(0.002)

        new = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash=old_head_hash,
            previous_batch_attestation_digest=old_att_digest,
        )
        new._redis = _redis(server)
        await _ingest(new, 2)
        second_outcome = await custodian.flush_once()
        assert second_outcome.gap is False

        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)
        assert report.citable is True
        assert report.declared_gaps == []
        assert len(report.bound_rotations) == 1
        rot = report.bound_rotations[0]
        assert rot.kind == "BOUND_CHAIN_ROTATION"
        assert rot.previous_chain_id == old.chain_id
        assert rot.new_chain_id == new.chain_id
        assert rot.previous_last_sequence == 2
        assert rot.previous_chain_head_hash == old_head_hash
        assert rot.previous_batch_attestation_digest == old_att_digest
        assert len(report.assert_citable()) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("equal_allowed", [False, True])
    async def test_backdated_bound_genesis_batch_fails_stream_id_ordering(
        self, server, store, signer, provider, monkeypatch, equal_allowed
    ):
        """The cross-rotation stream-ID ordering check covers BOUND_CHAIN_ROTATION,
        not only legacy CHAIN_ROTATION: a genesis batch whose IDs are backdated to
        before the replaced chain's last ID fails, whatever the tie rule."""
        monkeypatch.setattr(ev, "ROTATION_EQUAL_ALLOWED", equal_allowed)
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 3)
        first_outcome = await custodian.flush_once()
        old_att_bytes = store._entries[first_outcome.attestation_key]
        old_att = json.loads(old_att_bytes)
        old_head_hash = old_att["last_record_hash"]
        old_att_digest = hashlib.sha256(old_att_bytes).hexdigest()
        old_last = old_att["last_stream_id"]

        await _redis(server).flushdb()
        await asyncio.sleep(0.002)

        new = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash=old_head_hash,
            previous_batch_attestation_digest=old_att_digest,
        )
        new._redis = _redis(server)
        await _ingest(new, 2)
        second_outcome = await custodian.flush_once()
        assert second_outcome.gap is False

        # Sanity: the unmodified archive verifies and reports a bound rotation.
        ok_report = await _verifier(store, provider).verify_all()
        assert ok_report.ok, _reasons(ok_report)
        assert len(ok_report.bound_rotations) == 1

        # Backdate the whole genesis batch by a day, keeping IDs strictly
        # increasing inside it so only the cross-rotation check can object.
        old_ms = int(old_last.split("-")[0])
        await _rewrite_stream_ids(
            store,
            signer,
            second_outcome,
            lambda i, sid: f"{old_ms - _DAY_MS + i}-0",
        )
        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "rotated from" in _reasons(report)
        assert not report.citable

    @pytest.mark.asyncio
    async def test_mismatched_previous_chain_head_hash_fails_verification(
        self, server, store, signer, provider
    ):
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 2)
        first_outcome = await custodian.flush_once()
        old_att_digest = hashlib.sha256(
            store._entries[first_outcome.attestation_key]
        ).hexdigest()

        await _redis(server).delete(STREAM_KEY, f"{STREAM_KEY}:head")
        await asyncio.sleep(0.002)

        new = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash="f" * 64,
            previous_batch_attestation_digest=old_att_digest,
        )
        new._redis = _redis(server)
        await _ingest(new, 1)
        await custodian.flush_once()

        report = await _verifier(store, provider).verify_all()
        assert report.ok is False
        assert report.citable is False
        assert not report.citable
        with pytest.raises(ev.EvidenceVerificationError):
            report.assert_citable()

    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.compliance_bridge.evidence_verifier:CustodyVerifier.verify_batch#bound genesis rotation is missing",
        "src.compliance_bridge.evidence_verifier:CustodyVerifier._check_continuity#genesis previous_batch_attestation_digest does not match",
    )
    async def test_missing_or_mismatched_previous_batch_attestation_digest_fails_closed(
        self, server, store, signer, provider
    ):
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 2)
        first_outcome = await custodian.flush_once()
        old_att = json.loads(store._entries[first_outcome.attestation_key])
        old_head_hash = old_att["last_record_hash"]

        # 1) Missing previous_batch_attestation_digest when previous_chain_head_hash is set
        await _redis(server).flushdb()
        await asyncio.sleep(0.002)
        missing_att_sink = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash=old_head_hash,
        )
        missing_att_sink._redis = _redis(server)
        await _ingest(missing_att_sink, 1)
        await custodian.flush_once()

        report_missing = await _verifier(store, provider).verify_all()
        assert report_missing.ok is False
        assert report_missing.citable is False
        assert "missing previous_batch_attestation_digest" in _reasons(report_missing)

        # 2) Mismatched previous_batch_attestation_digest (wrong 64-hex digest)
        store._entries.clear()
        await _redis(server).flushdb()
        old2 = await _sink(server)
        custodian2 = _custodian(server, store, signer)
        await _ingest(old2, 2)
        first2 = await custodian2.flush_once()
        head2 = json.loads(store._entries[first2.attestation_key])["last_record_hash"]

        await _redis(server).flushdb()
        await asyncio.sleep(0.002)
        bad_att_sink = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash=head2,
            previous_batch_attestation_digest="e" * 64,
        )
        bad_att_sink._redis = _redis(server)
        await _ingest(bad_att_sink, 1)
        await custodian2.flush_once()

        report_bad = await _verifier(store, provider).verify_all()
        assert report_bad.ok is False
        assert report_bad.citable is False
        assert (
            "previous_batch_attestation_digest does not match prior chain tail attestation SHA-256"
            in _reasons(report_bad)
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tampered_field",
        ["previous_chain_head_hash", "previous_batch_attestation_digest"],
    )
    async def test_tampering_with_genesis_rotation_fields_breaks_record_hash_and_fails(
        self, server, store, signer, provider, tampered_field
    ):
        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 2)
        first_outcome = await custodian.flush_once()
        old_att_bytes = store._entries[first_outcome.attestation_key]
        old_head_hash = json.loads(old_att_bytes)["last_record_hash"]
        old_att_digest = hashlib.sha256(old_att_bytes).hexdigest()

        await _redis(server).flushdb()
        await asyncio.sleep(0.002)

        new = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash=old_head_hash,
            previous_batch_attestation_digest=old_att_digest,
        )
        new._redis = _redis(server)
        await _ingest(new, 1)

        await old.stop()
        await new.stop()

        # 1) Tamper in Redis BEFORE custodian signs: EvidenceCustodian.flush_once()
        # immediately halts custody with Hash mismatch because _link_hash binds both fields.
        entries = await _redis(server).xrange(STREAM_KEY)
        msg_id, fields = entries[0]
        original_fields = {
            (k.decode() if isinstance(k, bytes) else k): (
                v.decode() if isinstance(v, bytes) else v
            )
            for k, v in fields.items()
        }
        mutated = dict(original_fields)
        mutated[tampered_field] = "0" * 64
        await _redis(server).xdel(STREAM_KEY, msg_id)
        await _redis(server).xadd(STREAM_KEY, mutated, id=msg_id)

        from src.compliance_bridge.evidence_custodian import (
            EvidenceCustodyIntegrityError,
        )

        with pytest.raises(EvidenceCustodyIntegrityError, match="Hash mismatch"):
            await custodian.flush_once()

        # 2) Restore valid entry, flush to cold store, then tamper with the archived
        # .ndjson genesis record (even re-signing the attestation over the tampered bytes):
        # CustodyVerifier.verify_all() independently fails with Hash mismatch.
        await _redis(server).xdel(STREAM_KEY, msg_id)
        await _redis(server).xadd(STREAM_KEY, original_fields, id=msg_id)
        second_outcome = await custodian.flush_once()
        ndjson_lines = (
            store._entries[second_outcome.data_key].decode("utf-8").splitlines()
        )
        gen_rec = json.loads(ndjson_lines[0])
        gen_rec[tampered_field] = "0" * 64
        tampered_ndjson = (json.dumps(gen_rec) + "\n").encode("utf-8")
        store._entries[second_outcome.data_key] = tampered_ndjson
        att = json.loads(store._entries[second_outcome.attestation_key])
        att.pop("signature", None)
        att["content_sha256"] = hashlib.sha256(tampered_ndjson).hexdigest()
        att["byte_length"] = len(tampered_ndjson)
        att["signature"] = await custodian._sign(att)
        store._entries[second_outcome.attestation_key] = json.dumps(att).encode("utf-8")

        report = await _verifier(store, provider).verify_all()
        assert report.ok is False
        assert report.citable is False
        assert "Hash mismatch" in _reasons(report)

    @pytest.mark.asyncio
    async def test_malformed_previous_chain_head_hash_on_genesis_fails(
        self, server, store, signer, provider
    ):
        sink = EvidenceStreamSink(
            stream_key=STREAM_KEY,
            previous_chain_head_hash="not-a-64-char-hex-digest",
            previous_batch_attestation_digest="a" * 64,
        )
        sink._redis = _redis(server)
        await _ingest(sink, 1)
        await _custodian(server, store, signer).flush_once()

        report = await _verifier(store, provider).verify_all()
        assert not report.ok
        assert "invalid previous_chain_head_hash" in _reasons(report)


class TestPostureStampingAndV1Qualification:
    """Verify cage-evidence-batch/2 posture stamping, v1 structural qualification, and downgrade bounds."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("posture", ["production", "staging"])
    async def test_v2_stamped_archive_is_unqualified_citable(
        self, server, store, signer, provider, posture
    ):
        await _custody_batches(
            server, store, signer, [2, 3], deployment_posture=posture
        )
        report = await _verifier(store, provider).verify_all()

        assert report.ok, _reasons(report)
        assert report.citable is True
        assert report.citable_qualifications == []
        assert report.posture_status == posture
        assert all(
            b.attestation_schema == "cage-evidence-batch/2" for b in report.verified
        )
        assert all(b.deployment_posture == posture for b in report.verified)
        assert all(b.posture_status == posture for b in report.verified)
        assert len(report.assert_citable(allow_qualifications=False)) == 2

        as_dict = report.to_dict()
        assert as_dict["citable"] is True
        assert as_dict["citable_qualifications"] == []
        assert as_dict["posture_status"] == posture
        assert all(v["posture_status"] == posture for v in as_dict["verified"])

    @pytest.mark.asyncio
    async def test_pre_stamping_v1_archive_verifies_with_structural_qualification(
        self, server, store, signer, provider
    ):
        [outcome] = await _custody_batches(server, store, signer, [3])
        att = json.loads(store._entries[outcome.attestation_key])
        att["schema"] = "cage-evidence-batch/1"
        att.pop("deployment_posture", None)
        await _resign(store, signer, outcome.attestation_key, att)

        verifier = _verifier(store, provider)
        report = await verifier.verify_all()

        assert report.ok, _reasons(report)
        assert report.citable is True
        assert report.citable_qualifications == ["unstamped_v1_posture"]
        assert report.posture_status == "unstamped_v1"
        assert report.verified[0].attestation_schema == "cage-evidence-batch/1"
        assert report.verified[0].deployment_posture is None
        assert report.verified[0].posture_status == "unstamped_v1"

        # Default citation accepts valid pre-stamping v1 evidence without extra flags.
        assert len(report.assert_citable()) == 1
        assert (await verifier.verify_for_citation()).citable is True

        # Strict callers rejecting qualified archives fail closed with structured reason.
        with pytest.raises(
            ev.EvidenceVerificationError,
            match=r"archive has citation qualification\(s\) \(unstamped_v1_posture\)",
        ):
            report.assert_citable(allow_qualifications=False)
        with pytest.raises(
            ev.EvidenceVerificationError,
            match="unstamped_v1_posture",
        ):
            await verifier.verify_for_citation(allow_qualifications=False)

    @pytest.mark.asyncio
    async def test_upgrade_archive_mixing_v1_and_v2_staging_surfaces_unstamped_v1_qualification(
        self, server, store, signer, provider
    ):
        first, second = await _custody_batches(
            server, store, signer, [2, 2], deployment_posture="staging"
        )
        att_v1 = json.loads(store._entries[first.attestation_key])
        att_v1["schema"] = "cage-evidence-batch/1"
        att_v1.pop("deployment_posture", None)
        await _resign(store, signer, first.attestation_key, att_v1)

        att_v2 = json.loads(store._entries[second.attestation_key])
        assert att_v2["schema"] == "cage-evidence-batch/2"
        assert att_v2["deployment_posture"] == "staging"

        report = await _verifier(store, provider).verify_all()
        assert report.ok, _reasons(report)
        assert report.citable is True
        assert report.citable_qualifications == ["unstamped_v1_posture"]
        assert report.posture_status == "unstamped_v1"
        assert [b.posture_status for b in report.verified] == [
            "unstamped_v1",
            "staging",
        ]

    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.compliance_bridge.evidence_verifier:CustodyVerifier._check_posture_consistency#mixes incompatible deployment postures"
    )
    async def test_mixing_v2_staging_and_production_in_one_archive_fails_closed(
        self, server, store, signer, provider
    ):
        _first, second = await _custody_batches(
            server, store, signer, [2, 2], deployment_posture="staging"
        )
        att_prod = json.loads(store._entries[second.attestation_key])
        att_prod["deployment_posture"] = "production"
        await _resign(store, signer, second.attestation_key, att_prod)

        report = await _verifier(store, provider).verify_all()
        assert report.ok is False
        assert report.citable is False
        assert report.posture_status is None
        assert report.citable_qualifications == []
        assert "mixes incompatible deployment postures" in _reasons(report)
        assert report.prefix in [f.key for f in report.failures]

    @pytest.mark.asyncio
    async def test_downgrade_or_posture_mutation_without_signing_key_breaks_signature(
        self, server, store, signer, provider
    ):
        """Cryptographic downgrade bound: schema and deployment_posture sit inside the
        KMS-signed JCS payload, so relabelling v2 -> v1 or mutating staging -> production
        without EVIDENCE_KMS_KEY fails signature verification."""
        [outcome] = await _custody_batches(
            server, store, signer, [2], deployment_posture="staging"
        )
        original_bytes = store._entries[outcome.attestation_key]

        # Attack 1: Downgrade v2 -> v1 and strip deployment_posture without re-signing.
        downgraded = json.loads(original_bytes)
        downgraded["schema"] = "cage-evidence-batch/1"
        downgraded.pop("deployment_posture", None)
        store._entries[outcome.attestation_key] = json.dumps(
            downgraded, sort_keys=True, separators=(",", ":")
        ).encode()
        downgrade_report = await _verifier(store, provider).verify_all()
        assert downgrade_report.ok is False
        assert downgrade_report.citable is False
        assert downgrade_report.posture_status is None
        assert "signature does not verify" in _reasons(downgrade_report)

        # Attack 2: Relabel staging -> production on v2 without re-signing.
        escalated = json.loads(original_bytes)
        escalated["deployment_posture"] = "production"
        store._entries[outcome.attestation_key] = json.dumps(
            escalated, sort_keys=True, separators=(",", ":")
        ).encode()
        escalated_report = await _verifier(store, provider).verify_all()
        assert escalated_report.ok is False
        assert escalated_report.citable is False
        assert escalated_report.posture_status is None
        assert "signature does not verify" in _reasons(escalated_report)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("mutate", "expected_reason"),
        [
            (
                lambda a: a.update(
                    schema="cage-evidence-batch/1", deployment_posture="staging"
                ),
                "must not carry deployment_posture",
            ),
            (
                lambda a: a.pop("deployment_posture", None),
                "missing deployment_posture",
            ),
            (
                lambda a: a.update(deployment_posture="dev"),
                "not citable",
            ),
            (
                lambda a: a.update(deployment_posture="test"),
                "not citable",
            ),
            (
                lambda a: a.update(deployment_posture="local"),
                "not citable",
            ),
        ],
        ids=[
            "v1-with-posture",
            "v2-missing-posture",
            "v2-dev-posture",
            "v2-test-posture",
            "v2-local-posture",
        ],
    )
    async def test_malformed_posture_claims_fail_even_when_signed(
        self, server, store, signer, provider, mutate, expected_reason
    ):
        [outcome] = await _custody_batches(server, store, signer, [2])
        att = json.loads(store._entries[outcome.attestation_key])
        mutate(att)
        await _resign(store, signer, outcome.attestation_key, att)

        report = await _verifier(store, provider).verify_all()
        assert report.ok is False
        assert report.citable is False
        assert report.posture_status is None
        assert expected_reason in _reasons(report)

    def test_cli_and_http_require_unqualified_and_oscal_posture_props(
        self, server, store, signer, provider, monkeypatch, capsys
    ):
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        [outcome] = asyncio.run(
            _custody_batches(server, store, signer, [2], deployment_posture="staging")
        )
        verifier = _verifier(store, provider)
        monkeypatch.setattr(ev, "_run", lambda p: verifier.verify_all(p))

        # 1. v2 staging passes CLI --require-unqualified
        rc_v2 = ev.main(["--require-unqualified", "--json"])
        out_v2 = json.loads(capsys.readouterr().out)
        assert rc_v2 == 0
        assert out_v2["posture_status"] == "staging"
        assert out_v2["citable_qualifications"] == []

        # 2. Convert archive to signed v1 -> --require-citable exits 0, --require-unqualified exits 1
        att_v1 = json.loads(store._entries[outcome.attestation_key])
        att_v1["schema"] = "cage-evidence-batch/1"
        att_v1.pop("deployment_posture", None)
        asyncio.run(_resign(store, signer, outcome.attestation_key, att_v1))

        rc_citable = ev.main(["--require-citable", "--json"])
        out_citable = json.loads(capsys.readouterr().out)
        assert rc_citable == 0
        assert out_citable["citable"] is True
        assert out_citable["posture_status"] == "unstamped_v1"
        assert out_citable["citable_qualifications"] == ["unstamped_v1_posture"]

        rc_strict = ev.main(["--require-unqualified", "--json"])
        out_strict = json.loads(capsys.readouterr().out)
        assert rc_strict == 1
        assert "unstamped_v1_posture" in out_strict["citation_error"]

        # 3. HTTP /v1/evidence/verify and /v1/oscal/assessment-results surface posture & qualification
        fake_metric = MagicMock()
        fake_metric.model_dump.return_value = {
            "safety_rate": 1.0,
            "evidence_age_seconds": 5,
        }
        with (
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.main.get_compliance_metrics",
                new=AsyncMock(return_value=fake_metric),
            ),
        ):
            with TestClient(app) as client:
                monkeypatch.setenv(
                    "COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "test-oscal-token"
                )
                verify_headers = {"Authorization": "Bearer test-oscal-token"}
                app.state.evidence_verifier = verifier

                r_default = client.get(
                    "/v1/evidence/verify?require_citable=true",
                    headers=verify_headers,
                )
                assert r_default.status_code == 200
                assert r_default.json()["posture_status"] == "unstamped_v1"
                assert r_default.json()["citable_qualifications"] == [
                    "unstamped_v1_posture"
                ]

                r_unqual = client.get(
                    "/v1/evidence/verify?require_unqualified=true",
                    headers=verify_headers,
                )
                assert r_unqual.status_code == 409
                assert "unstamped_v1_posture" in r_unqual.json()["citation_error"]

                r_oscal = client.get(
                    "/v1/oscal/assessment-results?verify_custody=true&audit_id=v1-qual",
                    headers={"Authorization": "Bearer test-oscal-token"},
                )
                assert r_oscal.status_code == 200
                result_props = r_oscal.json()["document"]["assessment-results"][
                    "results"
                ][0]["props"]
                props_by_name = {p["name"]: p["value"] for p in result_props}
                assert (
                    props_by_name["evidence-custody-posture-status"] == "unstamped_v1"
                )
                assert (
                    props_by_name["evidence-custody-qualification"]
                    == "unstamped_v1_posture"
                )


class TestWindowedCustodyVerificationAndDisclosure:
    """POAM-2026-289: Bounded window verification + explicit out-of-window gap disclosure."""

    @pytest.mark.asyncio
    async def test_verify_window_scopes_prefixes_and_discloses_historical_rotation_gap(
        self, server, store, signer, provider
    ):
        from datetime import datetime, timedelta, timezone

        old = await _sink(server)
        custodian = _custodian(server, store, signer)
        await _ingest(old, 2)
        await custodian.flush_once()

        # Simulate a legacy pre-F94 CHAIN_ROTATION from last month moved into historical prefix.
        await _redis(server).delete(STREAM_KEY)
        await asyncio.sleep(0.002)
        current = await _sink(server)
        await _ingest(current, 1)
        await custodian.flush_once()
        await _ingest(current, 1, start=1)
        await custodian.flush_once()

        now = datetime.now(tz=timezone.utc)
        today_seg = now.strftime("%Y/%m/%d")
        old_day_seg = (now - timedelta(days=20)).strftime("%Y/%m/%d")

        # Relocate the old chain and the rotation genesis batch to 20 days ago so only
        # the clean continuation batch (first_sequence=1) sits in today's 24h window.
        relocated: dict[str, bytes] = {}
        for k, v in list(store._entries.items()):
            if f"/{old.chain_id}/" in k or "000000000000-000000000000" in k:
                new_k = k.replace(today_seg, old_day_seg, 1)
                if new_k.endswith(".attestation.json"):
                    att = json.loads(v)
                    att["data_key"] = att["data_key"].replace(today_seg, old_day_seg, 1)
                    relocated[new_k] = v
                    # Re-sign relocated attestation so verify_all validates historical custody cleanly.
                    del relocated[new_k]
                    store._entries.pop(k)
                    store._entries[new_k] = json.dumps(att).encode()
                else:
                    store._entries.pop(k)
                    store._entries[new_k] = v
            else:
                relocated[k] = v
        for k in list(store._entries.keys()):
            if old_day_seg in k and k.endswith(".attestation.json"):
                att = json.loads(store._entries[k])
                await _resign(store, signer, k, att)

        verifier = _verifier(store, provider)

        # Before full-archive run_forever() finishes, full_archive_scan_status is honest ("pending").
        pending_rep = await verifier.verify_for_citation(window_hours=24)
        pending_disc = pending_rep.custody_disclosure()
        assert pending_disc["custody_verified_window"] == "24h"
        assert pending_disc["declared_gaps_outside_window"] is None
        assert pending_disc["full_archive_scan_status"] == "pending"

        # Full archive has 1 historical CHAIN_ROTATION gap from 20 days ago.
        full = await verifier.verify_all(use_cache=True)
        assert full.ok is True
        assert len(full.declared_gaps) == 1

        list_calls: list[str] = []
        orig_list = store.list_keys

        async def _tracked_list(prefix: str) -> list[str]:
            list_calls.append(prefix)
            return await orig_list(prefix)

        store.list_keys = _tracked_list  # type: ignore[method-assign]
        cit_rep = await verifier.verify_for_citation(window_hours=24, fresh=True)
        assert cit_rep.ok is True
        assert cit_rep.citable is True
        assert len(cit_rep.verified) == 1
        assert cit_rep.verified[0].first_sequence == 1
        assert "evidence-stream/" not in list_calls
        assert any(today_seg in p for p in list_calls)

        disc = cit_rep.custody_disclosure()
        assert disc["custody_verified_window"] == "24h"
        assert disc["declared_gaps_outside_window"] == 1
        assert disc["full_archive_scan_status"] == "complete"
        assert "CHAIN_ROTATION" in disc["declared_gaps_outside_window_details"][0]
        assert "declared_gaps_outside_window: 1" in disc["summary"]

    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.compliance_bridge.evidence_verifier:CustodyVerifier.verify_for_citation#if self._last_report is not None and not self._last_report.ok:",
    )
    async def test_verify_window_still_fails_closed_on_in_window_gap_and_out_of_window_tamper(
        self, server, store, signer, provider
    ):
        from datetime import datetime, timedelta, timezone

        # 1. In-window declared stream-trim gap MUST still fail closed even with window_hours=24.
        sink = await _sink(server, max_len=2)
        await _ingest(sink, 5)
        await _custodian(server, store, signer).flush_once()

        verifier = _verifier(store, provider)
        with pytest.raises(
            ev.EvidenceVerificationError, match="declared stream-trim gap"
        ):
            await verifier.verify_for_citation(window_hours=24)

        # 2. Out-of-window tampering detected by full scan MUST invalidate any warm
        # window cache entry and fail closed even when window_hours=24 is requested.
        store2 = NullColdStore()
        srv2 = fakeredis.FakeServer()
        [b1, _b2] = await _custody_batches(srv2, store2, signer, [2, 2])
        now = datetime.now(tz=timezone.utc)
        today_seg = now.strftime("%Y/%m/%d")
        old_day_seg = (now - timedelta(days=20)).strftime("%Y/%m/%d")

        old_data_k = b1.data_key.replace(today_seg, old_day_seg, 1)
        old_att_k = b1.attestation_key.replace(today_seg, old_day_seg, 1)
        store2._entries[old_data_k] = b'{"tampered": true}\n'
        att = json.loads(store2._entries.pop(b1.attestation_key))
        store2._entries.pop(b1.data_key)
        att["data_key"] = old_data_k
        store2._entries[old_att_k] = json.dumps(att).encode()
        await _resign(store2, signer, old_att_k, att)

        ver2 = _verifier(store2, provider)
        warm_rep = await ver2.verify_for_citation(window_hours=24)
        assert warm_rep.ok is True
        assert ver2._window_report_cache

        full_bad = await ver2.verify_all(use_cache=True)
        assert full_bad.ok is False

        with pytest.raises(ev.EvidenceVerificationError, match="SHA-256"):
            await ver2.verify_for_citation(window_hours=24)
        assert not ver2._window_report_cache

    def test_aarm_and_oscal_endpoints_surface_window_custody_disclosure_under_staging(
        self, server, store, signer, provider, monkeypatch
    ):
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        asyncio.run(
            _custody_batches(server, store, signer, [2], deployment_posture="staging")
        )
        verifier = _verifier(store, provider)
        asyncio.run(verifier.verify_all(use_cache=True))

        fake_metric = MagicMock()
        fake_metric.model_dump.return_value = {
            "control_id": "A.5.3",
            "safety_rate": 1.0,
            "total_traces": 300,
            "min_sample_size": 150,
            "evidence_age_seconds": 5.0,
            "startup_grace_active": False,
        }
        with (
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.main.get_compliance_metrics",
                new=AsyncMock(return_value=fake_metric),
            ),
            patch(
                "src.compliance_bridge.main._resolve_evidence_verifier",
                return_value=verifier,
            ),
        ):
            with TestClient(app) as client:
                monkeypatch.setenv("CAGE_ENV", "staging")
                r_aarm = client.get("/v1/aarm/conformance-report?window_hours=24")
                assert r_aarm.status_code == 200
                disc = r_aarm.json()["report"]["custody_disclosure"]
                assert disc["custody_verified_window"] == "24h"
                assert disc["declared_gaps_outside_window"] == 0
                assert disc["full_archive_scan_status"] == "complete"

                monkeypatch.setenv(
                    "COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "test-oscal-token"
                )
                r_oscal = client.get(
                    "/v1/oscal/assessment-results?window_hours=24",
                    headers={"Authorization": "Bearer test-oscal-token"},
                )
                assert r_oscal.status_code == 200
                props = {
                    p["name"]: p["value"]
                    for p in r_oscal.json()["document"]["assessment-results"][
                        "results"
                    ][0]["props"]
                }
                assert props["evidence-custody-verified-window"] == "24h"
                assert props["evidence-custody-declared-gaps-outside-window"] == "0"
                assert props["evidence-custody-full-archive-scan-status"] == "complete"

    @pytest.mark.covers(
        "src.compliance_bridge.main:get_aarm_conformance_report",
        "src.compliance_bridge.main:export_oscal_assessment_results",
        "src.compliance_bridge.evidence_verifier:CustodyVerifier.verify_for_citation#if self._last_report is not None and not self._last_report.ok:",
    )
    def test_aarm_and_oscal_endpoints_return_409_and_clear_cache_on_out_of_window_tamper(
        self, server, store, signer, provider, monkeypatch
    ):
        from datetime import datetime, timedelta, timezone
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        [b1, _b2] = asyncio.run(
            _custody_batches(
                server, store, signer, [2, 2], deployment_posture="staging"
            )
        )
        now = datetime.now(tz=timezone.utc)
        today_seg = now.strftime("%Y/%m/%d")
        old_day_seg = (now - timedelta(days=20)).strftime("%Y/%m/%d")
        old_data_k = b1.data_key.replace(today_seg, old_day_seg, 1)
        old_att_k = b1.attestation_key.replace(today_seg, old_day_seg, 1)
        store._entries[old_data_k] = store._entries.pop(b1.data_key)
        att = json.loads(store._entries.pop(b1.attestation_key))
        att["data_key"] = old_data_k
        store._entries[old_att_k] = json.dumps(att).encode()
        asyncio.run(_resign(store, signer, old_att_k, att))

        verifier = _verifier(store, provider)

        fake_metric = MagicMock()
        fake_metric.model_dump.return_value = {
            "control_id": "A.5.3",
            "safety_rate": 1.0,
            "total_traces": 300,
            "min_sample_size": 150,
            "evidence_age_seconds": 5.0,
            "startup_grace_active": False,
        }
        with (
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.main.get_compliance_metrics",
                new=AsyncMock(return_value=fake_metric),
            ),
            patch(
                "src.compliance_bridge.main._resolve_evidence_verifier",
                return_value=verifier,
            ),
        ):
            with TestClient(app) as client:
                monkeypatch.setenv("OSCAL_REQUIRE_VERIFIED_CUSTODY", "true")
                # 1. Warm HTTP request cites 24h window and caches it cleanly.
                r_warm = client.get("/v1/aarm/conformance-report?window_hours=24")
                assert r_warm.status_code == 200
                assert verifier._window_report_cache

                # 2. Tamper an un-cached historical object out of window, simulating
                # Regime 1 (cold-boot / first-scan) background verification catching it.
                verifier._verified_batches.pop(old_att_k, None)
                store._entries[old_data_k] = b'{"tampered": true}\n'
                full_bad = asyncio.run(verifier.verify_all(use_cache=True))
                assert full_bad.ok is False

                # 3. Warm HTTP routes must invalidate the window cache and fail 409.
                r_aarm_409 = client.get("/v1/aarm/conformance-report?window_hours=24")
                assert r_aarm_409.status_code == 409
                assert (
                    r_aarm_409.json()["detail"]["error"]
                    == "EVIDENCE_CUSTODY_UNVERIFIED"
                )
                assert "SHA-256" in r_aarm_409.json()["detail"]["message"]
                assert not verifier._window_report_cache

                monkeypatch.setenv(
                    "COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "test-oscal-token"
                )
                r_oscal_409 = client.get(
                    "/v1/oscal/assessment-results?window_hours=24",
                    headers={"Authorization": "Bearer test-oscal-token"},
                )
                assert r_oscal_409.status_code == 409
                assert (
                    r_oscal_409.json()["detail"]["error"]
                    == "EVIDENCE_CUSTODY_UNVERIFIED"
                )

    @pytest.mark.asyncio
    async def test_verify_window_with_untrailed_evidence_prefix_matches_evidence_stream_keys(
        self, server, store, signer, provider
    ):
        """Terraform sets EVIDENCE_VERIFY_PREFIX='evidence' while custodian writes 'evidence-stream/YYYY/MM/DD/'."""
        await _custody_batches(server, store, signer, [2, 2])
        verifier = CustodyVerifier(
            store,
            build_attestation_verifier({KID: provider.get_public_key_pem()}),
            prefix="evidence",
        )

        # Full archive and 24h window share exact same prefix="evidence" contract.
        await verifier.verify_all(use_cache=True)
        rep = await verifier.verify_for_citation(window_hours=24, fresh=True)
        assert rep.ok is True
        assert rep.citable is True
        assert len(rep.verified) == 2
        disc = rep.custody_disclosure()
        assert disc["full_archive_scan_status"] == "complete"
        assert disc["declared_gaps_outside_window"] == 0

    @pytest.mark.asyncio
    async def test_inflight_batch_deduplication_shares_concurrent_reads(
        self, server, store, signer, provider
    ):
        await _custody_batches(server, store, signer, [2])
        verifier = _verifier(store, provider)

        get_calls = 0
        orig_get = store.get

        async def _slow_tracked_get(key: str) -> bytes:
            nonlocal get_calls
            get_calls += 1
            await asyncio.sleep(0.02)
            return await orig_get(key)

        store.get = _slow_tracked_get  # type: ignore[method-assign]
        rep1, rep2 = await asyncio.gather(
            verifier.verify_window(24, use_cache=True),
            verifier.verify_window(24, use_cache=True),
        )
        assert rep1.ok and rep2.ok
        assert (
            get_calls == 2
        )  # 1 attestation + 1 data object shared across both callers
        assert not verifier._inflight_batches

    # Regression coverage binding: POAM-2026-319
    @pytest.mark.asyncio
    async def test_poam_2026_319_non_canonical_prefix_does_not_clobber_last_report_or_zero_failures(
        self, server, store, signer, provider
    ):
        """POAM-2026-319: Off-prefix / empty sub-prefix verify_all calls must never overwrite _last_report or zero VERIFICATION_FAILURES."""
        from datetime import datetime, timedelta, timezone

        # 1. Clean archive establishes VERIFIED_BATCHES=1.0; nonexistent prefix must leave both intact.
        await _custody_batches(server, store, signer, [2])
        clean_verifier = _verifier(store, provider)
        rep_clean = await clean_verifier.verify_all(use_cache=True)
        assert rep_clean.ok is True
        assert ev.VERIFIED_BATCHES._value.get() == 1.0

        off_clean = await clean_verifier.verify_all(prefix="nonexistent")
        assert off_clean.ok is True
        assert off_clean.citable is False
        assert ev.VERIFIED_BATCHES._value.get() == 1.0
        assert clean_verifier.last_report is rep_clean

        # 2. Out-of-window tamper fails full scan and warms VERIFICATION_FAILURES (>= 1.0).
        store2 = NullColdStore()
        srv2 = fakeredis.FakeServer()
        [b1, _b2] = await _custody_batches(srv2, store2, signer, [2, 2])
        now = datetime.now(tz=timezone.utc)
        today_seg = now.strftime("%Y/%m/%d")
        old_day_seg = (now - timedelta(days=20)).strftime("%Y/%m/%d")
        old_data_k = b1.data_key.replace(today_seg, old_day_seg, 1)
        old_att_k = b1.attestation_key.replace(today_seg, old_day_seg, 1)
        store2._entries[old_data_k] = b'{"tampered": true}\n'
        att = json.loads(store2._entries.pop(b1.attestation_key))
        store2._entries.pop(b1.data_key)
        att["data_key"] = old_data_k
        store2._entries[old_att_k] = json.dumps(att).encode()
        await _resign(store2, signer, old_att_k, att)

        ver2 = _verifier(store2, provider)
        await ver2.verify_for_citation(window_hours=24)
        assert ver2._window_report_cache

        full_bad = await ver2.verify_all(use_cache=True)
        assert full_bad.ok is False
        expected_failures = float(len(full_bad.failures))
        assert expected_failures >= 1.0
        assert ev.VERIFICATION_FAILURES._value.get() == expected_failures

        # Empty/nonexistent or empty sub-prefix verify_all must NOT clear failures or reset gauge.
        for bad_prefix in ("nonexistent", "evidence-stream/2099/01/01/"):
            rep_off = await ver2.verify_all(prefix=bad_prefix)
            assert rep_off.ok is True
            assert rep_off.citable is False
            assert ver2.last_report is full_bad
            assert ver2.last_report.ok is False
            assert ev.VERIFICATION_FAILURES._value.get() == expected_failures
            with pytest.raises(ev.EvidenceVerificationError, match="SHA-256"):
                await ver2.verify_for_citation(window_hours=24)

    def test_poam_2026_319_http_verify_endpoint_rejects_off_prefix_and_preserves_oscal_failure_gate(
        self, server, store, signer, provider, monkeypatch
    ):
        """POAM-2026-319: GET /v1/evidence/verify refuses off-scope prefixes and sub-prefixes never poison /v1/oscal/assessment-results."""
        from datetime import datetime, timedelta, timezone
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        monkeypatch.setenv("EVIDENCE_STREAM_ENABLED", "false")
        [b1, _b2] = asyncio.run(
            _custody_batches(
                server, store, signer, [2, 2], deployment_posture="staging"
            )
        )
        now = datetime.now(tz=timezone.utc)
        today_seg = now.strftime("%Y/%m/%d")
        old_day_seg = (now - timedelta(days=20)).strftime("%Y/%m/%d")
        old_data_k = b1.data_key.replace(today_seg, old_day_seg, 1)
        old_att_k = b1.attestation_key.replace(today_seg, old_day_seg, 1)
        store._entries[old_data_k] = b'{"tampered": true}\n'
        att = json.loads(store._entries.pop(b1.attestation_key))
        store._entries.pop(b1.data_key)
        att["data_key"] = old_data_k
        store._entries[old_att_k] = json.dumps(att).encode()
        asyncio.run(_resign(store, signer, old_att_k, att))

        verifier = _verifier(store, provider)

        fake_metric = MagicMock()
        fake_metric.model_dump.return_value = {
            "control_id": "A.5.3",
            "safety_rate": 1.0,
            "total_traces": 300,
            "min_sample_size": 150,
            "evidence_age_seconds": 5.0,
            "startup_grace_active": False,
        }
        with (
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.main.get_compliance_metrics",
                new=AsyncMock(return_value=fake_metric),
            ),
            patch(
                "src.compliance_bridge.main._resolve_evidence_verifier",
                return_value=verifier,
            ),
        ):
            with TestClient(app) as client:
                monkeypatch.setenv("OSCAL_REQUIRE_VERIFIED_CUSTODY", "true")
                monkeypatch.setenv(
                    "COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "test-oscal-token"
                )
                auth_headers = {"Authorization": "Bearer test-oscal-token"}

                # Canonical scan records out-of-window tamper failure (409) and VERIFICATION_FAILURES.
                r_canon = client.get("/v1/evidence/verify", headers=auth_headers)
                assert r_canon.status_code == 409
                full_bad = verifier.last_report
                assert full_bad is not None and full_bad.ok is False
                expected_failures = float(len(full_bad.failures))
                assert expected_failures >= 1.0
                assert ev.VERIFICATION_FAILURES._value.get() == expected_failures

                # Off-scope, traversal, and control-char prefixes rejected cleanly with 400.
                for bad_query in (
                    "nonexistent",
                    "evidence-stream/../other",
                    "evidence-stream/%7f",
                ):
                    r_off = client.get(
                        f"/v1/evidence/verify?prefix={bad_query}",
                        headers=auth_headers,
                    )
                    assert r_off.status_code == 400
                    assert r_off.json()["detail"]["error"] == "INVALID_EVIDENCE_PREFIX"

                # Even an empty sub-prefix inside verifier.prefix leaves _last_report and VERIFICATION_FAILURES intact.
                r_sub = client.get(
                    "/v1/evidence/verify?prefix=evidence-stream/2099/01/01/",
                    headers=auth_headers,
                )
                assert r_sub.status_code == 200
                assert r_sub.json()["citable"] is False
                assert verifier.last_report is full_bad
                assert ev.VERIFICATION_FAILURES._value.get() == expected_failures

                # OSCAL export must still fail closed with 409.
                r_oscal = client.get(
                    "/v1/oscal/assessment-results?window_hours=24",
                    headers=auth_headers,
                )
                assert r_oscal.status_code == 409
                assert (
                    r_oscal.json()["detail"]["error"] == "EVIDENCE_CUSTODY_UNVERIFIED"
                )


class TestEvidenceVerifyAuth:
    """POAM-2026-320: Verify GET /v1/evidence/verify enforces require_internal_token."""

    @pytest.mark.parametrize(
        ("cage_env", "allow_unauth"),
        [
            ("production", "false"),
            ("staging", "false"),
            ("dev", "false"),
            ("development", "false"),
        ],
    )
    def test_unauthenticated_requests_rejected_401(
        self,
        monkeypatch: pytest.MonkeyPatch,
        cage_env: str,
        allow_unauth: str,
    ) -> None:
        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_ENV", cage_env)
        monkeypatch.setenv("CAGE_ALLOW_DEV_UNAUTHENTICATED", allow_unauth)
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "expected-secret-token")
        client = TestClient(app)
        resp = client.get("/v1/evidence/verify")
        assert resp.status_code == 401

    @pytest.mark.parametrize(
        "bad_prefix",
        ("nonexistent", "evidence-stream/../other", "evidence-stream/%7f"),
    )
    def test_unauthenticated_malformed_prefix_returns_401_before_validation(
        self,
        monkeypatch: pytest.MonkeyPatch,
        bad_prefix: str,
    ) -> None:
        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_ENV", "production")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "expected-secret-token")
        monkeypatch.delenv("CAGE_ALLOW_DEV_UNAUTHENTICATED", raising=False)
        client = TestClient(app)
        resp = client.get(f"/v1/evidence/verify?prefix={bad_prefix}")
        assert resp.status_code == 401

    def test_invalid_bearer_and_internal_token_rejected_401(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_ENV", "production")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "expected-secret-token")
        client = TestClient(app)
        r_bearer = client.get(
            "/v1/evidence/verify",
            headers={"Authorization": "Bearer wrong-token"},
        )
        r_header = client.get(
            "/v1/evidence/verify",
            headers={"X-Cage-Internal-Token": "wrong-token"},
        )
        assert r_bearer.status_code == 401
        assert r_header.status_code == 401

    @pytest.mark.covers(
        "src.compliance_bridge.auth:require_internal_token#CAGE_INTERNAL_TOKEN or COMPLIANCE_BRIDGE_INTERNAL_TOKEN not configured",
    )
    def test_missing_server_token_fails_closed_500(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        monkeypatch.setenv("CAGE_ENV", "production")
        monkeypatch.delenv("CAGE_INTERNAL_TOKEN", raising=False)
        monkeypatch.delenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", raising=False)
        client = TestClient(app)
        resp = client.get(
            "/v1/evidence/verify",
            headers={"X-Cage-Internal-Token": "caller-supplied"},
        )
        assert resp.status_code == 500

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "header_name,header_value",
        [
            ("Authorization", "Bearer expected-secret-token"),
            ("X-Cage-Internal-Token", "expected-secret-token"),
        ],
    )
    async def test_valid_internal_token_returns_200(
        self,
        monkeypatch: pytest.MonkeyPatch,
        header_name: str,
        header_value: str,
    ) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        report = MagicMock(
            ok=True,
            citable=True,
            citable_qualifications=[],
            to_dict=lambda: {"ok": True, "citable": True, "verified": []},
        )
        verifier = MagicMock(prefix="evidence-stream/")
        verifier.verify_all = AsyncMock(return_value=report)
        monkeypatch.setenv("CAGE_ENV", "production")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "expected-secret-token")
        monkeypatch.delenv("CAGE_ALLOW_DEV_UNAUTHENTICATED", raising=False)
        with patch(
            "src.compliance_bridge.main._resolve_evidence_verifier",
            return_value=verifier,
        ):
            client = TestClient(app)
            resp = client.get(
                "/v1/evidence/verify?require_citable=true",
                headers={header_name: header_value},
            )
        assert resp.status_code == 200
        assert resp.json()["ok"] is True

    @pytest.mark.asyncio
    async def test_dual_condition_dev_opt_out_allows_200(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch

        from fastapi.testclient import TestClient

        from src.compliance_bridge.main import app

        report = MagicMock(
            ok=True,
            citable=True,
            citable_qualifications=[],
            to_dict=lambda: {"ok": True, "citable": True, "verified": []},
        )
        verifier = MagicMock(prefix="evidence-stream/")
        verifier.verify_all = AsyncMock(return_value=report)
        monkeypatch.setenv("CAGE_ENV", "dev")
        monkeypatch.setenv("CAGE_ALLOW_DEV_UNAUTHENTICATED", "true")
        with patch(
            "src.compliance_bridge.main._resolve_evidence_verifier",
            return_value=verifier,
        ):
            client = TestClient(app)
            resp = client.get("/v1/evidence/verify?require_citable=true")
        assert resp.status_code == 200
        assert resp.json()["ok"] is True
