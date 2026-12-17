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

"""evidence_verifier.py — Independent verification of custodied evidence (Layer 3)

The :mod:`evidence_custodian` writes gateway evidence to the WORM cold store
as NDJSON batches, each with a ``cage-evidence-batch/2`` attestation (or
historical pre-stamping ``cage-evidence-batch/1`` attestation) signed by
``EVIDENCE_KMS_KEY``. ``cage-evidence-batch/2`` stamps ``deployment_posture``
(``"production"`` or ``"staging"``) inside the KMS-signed JCS payload;
pre-stamping ``cage-evidence-batch/1`` archives remain ``citable=True`` by
default without opt-in flags, surfaced structurally with
``posture_status="unstamped_v1"`` and
``citable_qualifications=["unstamped_v1_posture"]`` so strict consumers can
test ``report.citable and not report.citable_qualifications`` (or pass
``allow_qualifications=False`` / ``--require-unqualified``). Accepting ``v1``
is cryptographically bounded because ``schema`` and ``deployment_posture`` live
inside the signed body: relabelling a ``v2`` attestation as ``v1`` or mutating
its posture breaks signature verification without ``EVIDENCE_KMS_KEY``.
This module reads the archive back and trusts nothing it reads: every property
the custodian claims is recomputed.

Per batch (:meth:`CustodyVerifier.verify_batch`)
------------------------------------------------
1. Parse the attestation and pass it through
   :func:`~src.compliance_bridge.evidence_custodian.assert_citable`.
2. Reject a ``signature.key_id`` that belongs to the gateway seal key or the
   reconciler snapshot key.
3. Verify the signature over the attestation body (everything except
   ``signature``) against a public key resolved **by kid from an
   independently loaded trust-anchor set**, never from the document.
4. Bind the attestation to its data object: the attestation key, the
   ``data_key`` and the chain/sequence range in the object path must agree.
5. Read the data object and check its SHA-256 against ``content_sha256``.
6. Re-verify every record: hash, ``prev_hash`` link, contiguous sequence,
   ``chain_id``, first/last stream IDs, entry count and last record hash.

Across batches (:meth:`CustodyVerifier.verify_all`)
---------------------------------------------------
Signed batches are grouped by ``chain_id`` and ordered by sequence, and
checked for deployment-posture consistency (mixing ``"staging"`` and
``"production"`` ``v2`` batches in one archive fails closed). Each
batch must continue the previous one (next sequence, ``prev_hash`` equal to
the previous ``last_record_hash``). A jump is acceptable only when the later
attestation itself declares the gap (the custodian records trimming it
observed); an undeclared jump means a batch is missing and fails. A data
object with no attestation also fails. A chain rotation (a new chain whose
first batch starts at genesis after another chain was custodied) is declared
the same way, as a ``CHAIN_ROTATION`` gap, and reported as a declared gap at
the end of the previous chain, whose extent is unknown.

Unsigned attestations (``.attestation.unsigned.json``, dev/test/ci only) are
listed as non-evidentiary and never counted as verified. Their sequence
ranges are therefore absent from a signed chain, which fails continuity:
evidence that was never signed cannot be cited.

Trust anchors
-------------
:func:`load_evidence_trust_anchors` fetches the public key(s) of
``EVIDENCE_KMS_KEY`` from the KMS provider, plus an optional operator-mounted
manifest ``EVIDENCE_TRUST_ANCHORS_FILE`` (JSON ``{kid: pem}``) for retired key
versions. Manifest kids must belong to the same crypto key as
``EVIDENCE_KMS_KEY`` when it is set, and never to the gateway or reconciler
key. With no anchors every signed attestation fails closed on unknown kid.

Usage::

    uv run python -m src.compliance_bridge.evidence_verifier [--prefix P] [--require-citable] [--require-unqualified] [--json]

Exit status is 0 only when the report has no failures (or, with
``--require-citable`` / ``--require-unqualified``, when the archive verified
cleanly with at least one signed batch, no declared gaps, and—when
``--require-unqualified`` is set—empty ``citable_qualifications``).
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Final, Literal

from src.gateway.governance.env_posture import is_enforcing
from src.gateway.governance.evidence.cold_store import (
    ColdStoreNotFoundError,
    EvidenceColdStore,
)
from src.gateway.governance.evidence.stream import verify_record
from src.gateway.governance.kms_signer import KMSGovernanceSigner

from .evidence_custodian import (
    ATTESTATION_SCHEMA_V1,
    ATTESTATION_SCHEMA_V2,
    GAP_KIND_BOUND_CHAIN_ROTATION,
    GAP_KIND_CHAIN_ROTATION,
    EvidenceCustodyConfigError,
    NonEvidentiaryAttestationError,
    _extract_genesis_rotation_binding,
    assert_citable,
)
from .kms_batch_signer import (
    EVIDENCE_KMS_KEY_ENV,
    _crypto_key_of,
    is_foreign_signing_kid,
)

logger = logging.getLogger("cage.compliance_bridge.evidence_verifier")

DEFAULT_PREFIX = "evidence-stream/"
DEFAULT_INTERVAL_S = 300.0
TRUST_ANCHORS_FILE_ENV = "EVIDENCE_TRUST_ANCHORS_FILE"
VERIFY_INTERVAL_ENV = "EVIDENCE_VERIFY_INTERVAL_S"
VERIFY_PREFIX_ENV = "EVIDENCE_VERIFY_PREFIX"
_DEFAULT_VERIFY_CONCURRENCY = 32
_MAX_WINDOW_DATE_PREFIX_DAYS = 14
_WINDOW_CITATION_CACHE_TTL_S = 120.0


def _resolve_verify_concurrency() -> int:
    """Resolve bounded batch verification concurrency from environment."""
    raw = os.environ.get("EVIDENCE_COLD_STORE_READ_CONCURRENCY", "").strip()
    if not raw:
        return _DEFAULT_VERIFY_CONCURRENCY
    try:
        return max(1, min(64, int(raw)))
    except ValueError:
        return _DEFAULT_VERIFY_CONCURRENCY


def _date_prefixes_for_window(
    base_prefix: str, window_start: datetime, now: datetime
) -> list[str]:
    """Return UTC date-scoped object prefixes covering `[window_start, now]`."""
    normalized = base_prefix.rstrip("/")
    if not normalized:
        return [base_prefix]
    roots = [normalized]
    default_root = DEFAULT_PREFIX.rstrip("/")
    if (
        not base_prefix.endswith("/")
        and default_root.startswith(base_prefix)
        and default_root not in roots
    ):
        roots.append(default_root)

    start_day = window_start.astimezone(timezone.utc).date()
    end_day = now.astimezone(timezone.utc).date()
    span_days = (end_day - start_day).days
    if span_days < 0:
        return [f"{r}/{end_day.strftime('%Y/%m/%d')}/" for r in roots]
    if span_days > _MAX_WINDOW_DATE_PREFIX_DAYS:
        return [base_prefix]
    prefixes: list[str] = []
    cursor = start_day
    while cursor <= end_day:
        day_seg = cursor.strftime("%Y/%m/%d")
        for root in roots:
            prefixes.append(f"{root}/{day_seg}/")
        cursor += timedelta(days=1)
    return prefixes


# DeclaredGap.kind for entries trimmed before custody. The custodian's
# attestation records these with ``expected_sequence`` and no kind.
GAP_KIND_STREAM_TRIM = "STREAM_TRIM"

POSTURE_STATUS_PRODUCTION: Final = "production"
POSTURE_STATUS_STAGING: Final = "staging"
POSTURE_STATUS_UNSTAMPED_V1: Final = "unstamped_v1"
PostureStatus = Literal["production", "staging", "unstamped_v1"]
QUALIFICATION_UNSTAMPED_V1_POSTURE = "unstamped_v1_posture"

_DATA_SUFFIX = ".ndjson"
_SIGNED_SUFFIX = ".attestation.json"
_UNSIGNED_SUFFIX = ".attestation.unsigned.json"
_RANGE_RE = re.compile(r"/(?P<chain>[^/]+)/(?P<first>\d{12})-(?P<last>\d{12})\.ndjson$")
_STREAM_ID_RE = re.compile(r"(?P<ms>[0-9]+)-(?P<seq>[0-9]+)")

# Chain-rotation tie rule for stream-ID ordering. A rotated chain's first stream
# ID must come after the replaced chain's last verified stream ID. False: strictly
# after. True: an equal ID is also accepted, at a rotation boundary only; within a
# chain, IDs are always strictly increasing. The rotation owner decides this
# (Fail-closed and permanent per the maintainers: a legitimate restart advances
# wall-clock milliseconds, while allowing a tie would let a key-holder clamp a
# rewritten rotation batch to the prior chain's final timestamp.)
ROTATION_EQUAL_ALLOWED = False

_PROM_AVAILABLE = False
try:
    from prometheus_client import REGISTRY, Counter, Gauge

    def _counter(name: str, doc: str, labels: list[str] | None = None) -> Any:
        try:
            return Counter(name, doc, labels or [])
        except ValueError:
            return REGISTRY._names_to_collectors.get(name)

    def _gauge(name: str, doc: str) -> Any:
        try:
            return Gauge(name, doc)
        except ValueError:
            return REGISTRY._names_to_collectors.get(name)

    VERIFICATION_RUNS_TOTAL = _counter(
        "cage_evidence_verification_runs_total",
        "Custodied evidence verification runs by outcome",
        ["outcome"],
    )
    VERIFIED_BATCHES = _gauge(
        "cage_evidence_verified_batches",
        "Verified signed batches in the last completed verification run",
    )
    VERIFICATION_FAILURES = _gauge(
        "cage_evidence_verification_failures",
        "Verification failures in the last completed verification run",
    )
    DECLARED_GAPS = _gauge(
        "cage_evidence_declared_gaps",
        "Declared custody gaps (stream trims, chain rotations) in the last "
        "completed verification run",
    )
    NON_EVIDENTIARY_BATCHES = _gauge(
        "cage_evidence_non_evidentiary_batches",
        "Unsigned non-evidentiary batches in the last completed verification run",
    )
    _PROM_AVAILABLE = True
except ImportError:  # pragma: no cover - prometheus_client is a runtime dep
    pass


class EvidenceVerificationError(Exception):
    """A custodied batch failed verification and must not be cited."""


# ---------------------------------------------------------------------------
# Trust anchors
# ---------------------------------------------------------------------------


def _load_manifest(path: str) -> dict[str, bytes]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict) or not all(
        isinstance(k, str) and k and isinstance(v, str) and v for k, v in raw.items()
    ):
        raise ValueError(
            f"{TRUST_ANCHORS_FILE_ENV} must be a JSON object of kid -> PEM"
        )
    return {kid: pem.encode("utf-8") for kid, pem in raw.items()}


def load_evidence_trust_anchors() -> dict[str, bytes]:
    """Load ``kid -> PEM`` for the evidence key from out-of-band sources.

    Sources: the KMS provider for ``EVIDENCE_KMS_KEY`` and the optional
    ``EVIDENCE_TRUST_ANCHORS_FILE`` manifest. Foreign kids (gateway seal or
    reconciler snapshot keys) are always dropped, as are manifest kids from a
    different crypto key than ``EVIDENCE_KMS_KEY``.

    Returns an empty mapping when neither source is configured, so every
    signed attestation fails closed on an unknown kid.

    Raises:
        ValueError: The manifest is malformed or names a foreign kid.
    """
    anchors: dict[str, bytes] = {}
    key_name = os.environ.get(EVIDENCE_KMS_KEY_ENV, "").strip()

    if key_name:
        from .kms_batch_signer import build_evidence_signer

        provider = getattr(build_evidence_signer(), "_provider", None)
        if provider is not None:
            anchors.update(
                {kid: pem for kid, pem in provider.get_public_keys_pem().items() if pem}
            )

    manifest_path = os.environ.get(TRUST_ANCHORS_FILE_ENV, "").strip()
    if manifest_path:
        for kid, pem in _load_manifest(manifest_path).items():
            if is_foreign_signing_kid(kid):
                raise ValueError(
                    f"{TRUST_ANCHORS_FILE_ENV} lists kid {kid!r}, which belongs to "
                    "the gateway or reconciler signing key."
                )
            if key_name and _crypto_key_of(kid) != _crypto_key_of(key_name):
                raise ValueError(
                    f"{TRUST_ANCHORS_FILE_ENV} lists kid {kid!r}, which is not a "
                    f"version of {EVIDENCE_KMS_KEY_ENV}."
                )
            anchors[kid] = pem

    anchors = {
        kid: pem for kid, pem in anchors.items() if not is_foreign_signing_kid(kid)
    }
    if not anchors:
        logger.warning(
            "[EvidenceVerifier] No evidence trust anchors loaded; every signed "
            "attestation will fail verification."
        )
    return anchors


def build_attestation_verifier(
    trust_anchors: dict[str, bytes] | None = None,
) -> KMSGovernanceSigner:
    """Build a verify-only signer whose only trust anchors are the evidence key's.

    The instance has no provider and no own key, so it can only resolve the
    injected kids.
    """
    anchors = load_evidence_trust_anchors() if trust_anchors is None else trust_anchors
    return KMSGovernanceSigner(provider=None, trust_anchors=dict(anchors))


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedBatch:
    """A batch whose attestation, data object and records all verified."""

    attestation_key: str
    data_key: str
    chain_id: str
    first_sequence: int
    last_sequence: int
    entries: int
    first_prev_hash: str
    last_record_hash: str
    key_id: str
    gap_declared: bool
    gap_expected_sequence: int | None
    # Set when the batch declares a CHAIN_ROTATION or BOUND_CHAIN_ROTATION: the chain it replaced.
    rotated_from_chain_id: str | None = None
    rotated_from_last_sequence: int | None = None
    rotated_from_last_record_hash: str | None = None
    previous_chain_head_hash: str | None = None
    previous_batch_attestation_digest: str | None = None
    rotation_kind: str | None = None
    bound_chain_rotation: bool = False
    attestation_sha256: str = ""
    stream_key: str = ""
    # The attested first/last Redis stream IDs, which verify_batch has checked
    # against the data object and against strict ordering within the batch.
    first_stream_id: str = ""
    last_stream_id: str = ""
    attestation_schema: str = ATTESTATION_SCHEMA_V2
    deployment_posture: str | None = None

    @property
    def posture_status(self) -> PostureStatus:
        """Three-valued posture proven by this batch's KMS-signed attestation."""
        if self.attestation_schema == ATTESTATION_SCHEMA_V1:
            return POSTURE_STATUS_UNSTAMPED_V1
        if self.deployment_posture == POSTURE_STATUS_PRODUCTION:
            return POSTURE_STATUS_PRODUCTION
        if self.deployment_posture == POSTURE_STATUS_STAGING:
            return POSTURE_STATUS_STAGING
        raise ValueError(
            f"VerifiedBatch carries unexpected deployment_posture={self.deployment_posture!r}"
        )


@dataclass(frozen=True)
class BoundChainRotation:
    """A chain rotation whose genesis record cryptographically binds the prior chain's head and batch attestation (F-94)."""

    previous_chain_id: str
    new_chain_id: str
    previous_last_sequence: int
    previous_chain_head_hash: str
    previous_batch_attestation_digest: str
    attestation_key: str
    kind: str = GAP_KIND_BOUND_CHAIN_ROTATION


@dataclass(frozen=True)
class VerificationFailure:
    """One reason the archive (or part of it) cannot be cited."""

    key: str
    reason: str


@dataclass(frozen=True)
class DeclaredGap:
    """A sequence range the custodian recorded as lost before custody.

    ``kind`` is ``STREAM_TRIM`` (entries trimmed from the stream) or
    ``CHAIN_ROTATION`` (the stream started a new chain: the previous chain's
    records from ``missing_from`` on are gone, how many is unknown, so
    ``missing_to`` is None).
    """

    chain_id: str
    missing_from: int
    missing_to: int | None
    attestation_key: str
    kind: str = GAP_KIND_STREAM_TRIM


def _format_gap_descriptor(gap: DeclaredGap) -> str:
    parts = gap.attestation_key.split("/")
    date_part = ""
    for i in range(len(parts) - 2):
        y, m, d = parts[i], parts[i + 1], parts[i + 2]
        if (
            len(y) == 4
            and len(m) == 2
            and len(d) == 2
            and y.isdigit()
            and m.isdigit()
            and d.isdigit()
        ):
            date_part = f"{y}-{m}-{d} "
            break
    end_seq = "?" if gap.missing_to is None else str(gap.missing_to)
    return f"{date_part}{gap.kind} ({gap.chain_id}[{gap.missing_from}..{end_seq}])"


@dataclass
class CustodyVerificationReport:
    """Outcome of :meth:`CustodyVerifier.verify_all` or :meth:`CustodyVerifier.verify_window`.

    ``ok`` is true only when there are no failures. Declared gaps and
    non-evidentiary attestations do not fail the report, but neither is
    evidence: gaps are ranges that were never custodied, and unsigned
    batches are never counted in ``verified``.

    ``citable`` is accompanied by two structural fields so consumers never
    conflate pre-stamping ``v1`` archives or ``staging`` archives with
    unqualified ``production`` evidence:

    * ``citable_qualifications``: ``[]`` when ``citable`` is true over ``v2``
      posture-stamped batches (``citable and not citable_qualifications`` is
      the strict unqualified check), or ``["unstamped_v1_posture"]`` when any
      verified batch uses ``cage-evidence-batch/1``.
    * ``posture_status``: three-valued (``"production"``, ``"staging"``, or
      ``"unstamped_v1"``) whenever ``ok`` is true and ``verified`` is
      non-empty; ``None`` otherwise. Because ``"unstamped_v1"`` is neither
      ``"staging"`` nor ``"production"``, a consumer handling only the two
      stamped postures fails loudly instead of defaulting to ``"production"``.
    """

    prefix: str
    verified: list[VerifiedBatch] = field(default_factory=list)
    failures: list[VerificationFailure] = field(default_factory=list)
    declared_gaps: list[DeclaredGap] = field(default_factory=list)
    bound_rotations: list[BoundChainRotation] = field(default_factory=list)
    non_evidentiary: list[str] = field(default_factory=list)
    window_hours: int | None = None
    declared_gaps_outside_window: list[DeclaredGap] = field(default_factory=list)
    failures_outside_window: list[VerificationFailure] = field(default_factory=list)
    full_archive_scan_status: str = "not_run"

    @property
    def ok(self) -> bool:
        return not self.failures

    @property
    def citable(self) -> bool:
        """True when the archive verified cleanly with at least one signed batch and no gaps."""
        return self.ok and bool(self.verified) and not self.declared_gaps

    @property
    def posture_status(self) -> PostureStatus | None:
        """Three-valued archive posture (``production`` | ``staging`` | ``unstamped_v1``), or ``None``."""
        if not self.ok or not self.verified:
            return None
        if any(b.attestation_schema == ATTESTATION_SCHEMA_V1 for b in self.verified):
            return POSTURE_STATUS_UNSTAMPED_V1
        statuses = {b.posture_status for b in self.verified}
        if len(statuses) != 1:
            return None
        return next(iter(statuses))

    @property
    def citable_qualifications(self) -> list[str]:
        """Machine-readable caveats on a ``citable=True`` archive (empty when unqualified)."""
        if not self.citable:
            return []
        if self.posture_status == POSTURE_STATUS_UNSTAMPED_V1:
            return [QUALIFICATION_UNSTAMPED_V1_POSTURE]
        return []

    def assert_citable(
        self,
        *,
        allow_declared_gaps: bool = False,
        allow_qualifications: bool = True,
    ) -> list[VerifiedBatch]:
        """Fail closed unless this report's verified batches may be cited as evidence.

        Raises:
            EvidenceVerificationError: Any batch failed verification, the
                archive has no signed verified batches, (unless
                ``allow_declared_gaps`` is true) the chain has declared gaps,
                or (when ``allow_qualifications`` is false) the archive carries
                ``citable_qualifications``.
        """
        if self.failures:
            reasons = "; ".join(f"{f.key}: {f.reason}" for f in self.failures)
            raise EvidenceVerificationError(reasons)
        if not self.verified:
            if self.non_evidentiary:
                raise EvidenceVerificationError(
                    f"{self.prefix}: archive contains {len(self.non_evidentiary)} "
                    "unsigned non-evidentiary batch(es) and no signed verified evidence"
                )
            raise EvidenceVerificationError(
                f"{self.prefix}: archive contains no signed, verified evidence batches"
            )
        if self.declared_gaps and not allow_declared_gaps:
            gaps = ", ".join(
                f"{g.chain_id}[{g.missing_from}.."
                f"{'?' if g.missing_to is None else g.missing_to}]"
                for g in self.declared_gaps
            )
            raise EvidenceVerificationError(
                f"{self.prefix}: archive has declared stream-trim gap(s) ({gaps}); "
                "chain is incomplete"
            )
        if not allow_qualifications and self.citable_qualifications:
            quals = ", ".join(self.citable_qualifications)
            raise EvidenceVerificationError(
                f"{self.prefix}: archive has citation qualification(s) ({quals}); "
                "unqualified v2 posture-stamped evidence is required"
            )
        return list(self.verified)

    def custody_disclosure(self) -> dict[str, Any]:
        """Structured custody scope and out-of-window gap disclosure for reports."""
        window_label = (
            f"{self.window_hours}h" if self.window_hours is not None else "full_archive"
        )
        gap_details = [
            _format_gap_descriptor(g) for g in self.declared_gaps_outside_window
        ]
        gap_count = (
            len(self.declared_gaps_outside_window)
            if self.full_archive_scan_status == "complete"
            else None
        )
        failure_count = (
            len(self.failures_outside_window)
            if self.full_archive_scan_status == "complete"
            else None
        )
        summary_parts = [f"custody_verified_window: {window_label}"]
        if gap_count is not None:
            gap_suffix = f" ({'; '.join(gap_details)})" if gap_details else ""
            summary_parts.append(
                f"declared_gaps_outside_window: {gap_count}{gap_suffix}"
            )
        else:
            summary_parts.append(
                f"declared_gaps_outside_window: unknown (full_archive_scan={self.full_archive_scan_status})"
            )
        if failure_count:
            summary_parts.append(f"failures_outside_window: {failure_count}")
        return {
            "custody_verified_window": window_label,
            "verified_batches_in_window": len(self.verified),
            "declared_gaps_outside_window": gap_count,
            "declared_gaps_outside_window_details": gap_details,
            "failures_outside_window": failure_count,
            "full_archive_scan_status": self.full_archive_scan_status,
            "summary": "; ".join(summary_parts),
        }

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "prefix": self.prefix,
            "ok": self.ok,
            "citable": self.citable,
            "citable_qualifications": self.citable_qualifications,
            "posture_status": self.posture_status,
            "verified": [
                {**asdict(b), "posture_status": b.posture_status} for b in self.verified
            ],
            "failures": [asdict(f) for f in self.failures],
            "declared_gaps": [asdict(g) for g in self.declared_gaps],
            "bound_rotations": [asdict(r) for r in self.bound_rotations],
            "non_evidentiary": list(self.non_evidentiary),
        }
        if self.window_hours is not None:
            payload["custody_disclosure"] = self.custody_disclosure()
        return payload


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------


def _fail(key: str, reason: str) -> EvidenceVerificationError:
    logger.critical("[EvidenceVerifier] %s: %s", key, reason)
    return EvidenceVerificationError(f"{key}: {reason}")


def _stream_id_tuple(value: object) -> tuple[int, int] | None:
    """Parse a Redis stream ID ``<ms>-<seq>``; None if it is not one.

    Stream IDs are the only time the archive records and no record hash covers
    them, so the verifier orders them itself instead of trusting the writer.
    """
    if not isinstance(value, str):
        return None
    match = _STREAM_ID_RE.fullmatch(value)
    if match is None:
        return None
    return int(match["ms"]), int(match["seq"])


def _rotation_origin(
    gap: dict[str, Any], chain_id: str, first_seq: int, first_prev: str, key: str
) -> tuple[str, int]:
    """Validate a declared chain rotation; return the replaced chain and its last sequence."""
    if first_seq != 0 or first_prev != "":
        raise _fail(
            key, "chain rotation declared on a batch that does not start at genesis"
        )
    previous_chain = gap.get("previous_chain_id")
    if (
        not isinstance(previous_chain, str)
        or not previous_chain
        or previous_chain == chain_id
    ):
        raise _fail(key, "declared chain rotation has an invalid previous_chain_id")
    previous_seq = gap.get("previous_last_sequence")
    if (
        not isinstance(previous_seq, int)
        or isinstance(previous_seq, bool)
        or previous_seq < 0
    ):
        raise _fail(
            key, "declared chain rotation has an invalid previous_last_sequence"
        )
    previous_hash = gap.get("previous_last_record_hash")
    if (
        not isinstance(previous_hash, str)
        or len(previous_hash) != 64
        or any(c not in "0123456789abcdef" for c in previous_hash)
    ):
        raise _fail(
            key, "declared chain rotation has an invalid previous_last_record_hash"
        )
    return previous_chain, previous_seq


def _require_int(att: dict[str, Any], name: str, key: str) -> int:
    value = att.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise _fail(key, f"attestation field {name!r} is not a non-negative integer")
    return value


def _require_str(
    att: dict[str, Any], name: str, key: str, *, empty: bool = False
) -> str:
    value = att.get(name)
    if not isinstance(value, str) or (not empty and not value):
        raise _fail(key, f"attestation field {name!r} is missing or not a string")
    return value


class CustodyVerifier:
    """Verifies custodied evidence batches in a WORM cold store.

    Args:
        cold_store: Backend holding the custodied objects.
        verifier: Verify-only signer from :func:`build_attestation_verifier`.
        prefix: Default object key prefix for :meth:`verify_all` and
            :meth:`run_forever`.
        interval_s: Sleep between cycles in :meth:`run_forever`.
    """

    def __init__(
        self,
        cold_store: EvidenceColdStore,
        verifier: KMSGovernanceSigner,
        *,
        prefix: str = DEFAULT_PREFIX,
        interval_s: float = DEFAULT_INTERVAL_S,
        on_window_warmed: Any | None = None,
    ) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be > 0")
        self._cold_store = cold_store
        self._verifier = verifier
        self._prefix = prefix
        self._interval_s = interval_s
        self._on_window_warmed = on_window_warmed
        self._last_report: CustodyVerificationReport | None = None
        self._verified_batches: dict[str, VerifiedBatch] = {}
        self._inflight_batches: dict[str, asyncio.Task[VerifiedBatch]] = {}
        self._window_report_cache: dict[
            tuple[str, int, bool, bool], tuple[float, CustodyVerificationReport]
        ] = {}

    @property
    def prefix(self) -> str:
        """Configured canonical archive prefix monitored by this verifier."""
        return self._prefix

    @property
    def last_report(self) -> CustodyVerificationReport | None:
        """Report from the most recent completed :meth:`verify_all` call."""
        return self._last_report

    @classmethod
    def from_env(cls) -> CustodyVerifier:
        """Build a verifier from the environment, failing closed when enforcing.

        Raises:
            EvidenceCustodyConfigError: Enforcing posture with a ``null`` cold
                store, without trust anchors, or with a malformed/foreign
                trust-anchor manifest.
        """
        from src.gateway.governance.evidence.factory import get_cold_store

        enforcing = is_enforcing()
        try:
            cold_store = get_cold_store()
        except RuntimeError as exc:
            raise EvidenceCustodyConfigError(
                "EVIDENCE_COLD_STORE=null is forbidden under an enforcing posture; "
                f"evidence verification needs a WORM backend (gcs or s3): {exc}"
            ) from exc
        if enforcing and cold_store.backend_id == "null":
            raise EvidenceCustodyConfigError(
                "EVIDENCE_COLD_STORE=null is forbidden under an enforcing posture; "
                "evidence verification needs a WORM backend (gcs or s3)."
            )
        try:
            anchors = load_evidence_trust_anchors()
        except Exception as exc:
            raise EvidenceCustodyConfigError(str(exc)) from exc
        if enforcing and not anchors:
            raise EvidenceCustodyConfigError(
                "Evidence verification requires at least one trust anchor "
                f"({EVIDENCE_KMS_KEY_ENV} or {TRUST_ANCHORS_FILE_ENV}) under an "
                "enforcing posture."
            )
        return cls(
            cold_store,
            build_attestation_verifier(anchors),
            prefix=os.environ.get(VERIFY_PREFIX_ENV, DEFAULT_PREFIX),
            interval_s=float(
                os.environ.get(VERIFY_INTERVAL_ENV, str(DEFAULT_INTERVAL_S))
            ),
        )

    async def _read(self, key: str, *, what: str) -> bytes:
        try:
            return await self._cold_store.get(key)
        except ColdStoreNotFoundError as exc:
            raise _fail(key, f"{what} object is missing") from exc

    async def verify_batch(self, attestation_key: str) -> VerifiedBatch:
        """Verify one signed attestation and the batch it covers.

        Raises:
            NonEvidentiaryAttestationError: The attestation is unsigned or
                marked non-evidentiary.
            EvidenceVerificationError: Any other check failed.
            ColdStoreError: The backend could not be read (not a verdict).
        """
        key = attestation_key
        if not key.endswith(_SIGNED_SUFFIX):
            raise _fail(key, "not a signed attestation key")
        raw_att_bytes = await self._read(key, what="attestation")
        attestation_sha256 = hashlib.sha256(raw_att_bytes).hexdigest()
        try:
            att = json.loads(raw_att_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _fail(key, "attestation is not valid JSON") from exc
        if not isinstance(att, dict):
            raise _fail(key, "attestation is not a JSON object")

        assert_citable(att)
        signature = att["signature"]
        kid = signature["key_id"]
        if is_foreign_signing_kid(kid):
            raise _fail(key, f"signed by a non-evidence key (kid={kid!r})")
        body = {k: v for k, v in att.items() if k != "signature"}
        if not self._verifier.verify_decision(
            body, signature["value"], kid=kid, algorithm=signature["algorithm"]
        ):
            raise _fail(key, f"signature does not verify against trust anchor {kid!r}")

        # -- bind attestation <-> data object <-> claimed range ----------------
        chain_id = _require_str(att, "chain_id", key)
        first_seq = _require_int(att, "first_sequence", key)
        last_seq = _require_int(att, "last_sequence", key)
        entries = _require_int(att, "entries_count", key)
        data_key = _require_str(att, "data_key", key)
        first_prev = _require_str(att, "first_prev_hash", key, empty=True)
        last_hash = _require_str(att, "last_record_hash", key)
        content_sha256 = _require_str(att, "content_sha256", key)
        first_sid = _require_str(att, "first_stream_id", key)
        last_sid = _require_str(att, "last_stream_id", key)

        if not data_key.endswith(_DATA_SUFFIX) or (
            key != data_key[: -len(_DATA_SUFFIX)] + _SIGNED_SUFFIX
        ):
            raise _fail(key, f"attestation does not belong to data_key {data_key!r}")
        match = _RANGE_RE.search(data_key)
        if not match or (
            match["chain"] != chain_id
            or int(match["first"]) != first_seq
            or int(match["last"]) != last_seq
        ):
            raise _fail(key, "data_key path disagrees with the attested chain/range")
        if last_seq < first_seq or entries != last_seq - first_seq + 1:
            raise _fail(key, "entries_count does not match the attested range")

        gap = att.get("gap")
        if not isinstance(gap, dict) or not isinstance(gap.get("detected"), bool):
            raise _fail(key, "attestation gap field is malformed")
        gap_expected: int | None = None
        rotated_from: tuple[str, int] | None = None
        gap_kind = gap.get("kind")
        if gap_kind in (GAP_KIND_CHAIN_ROTATION, GAP_KIND_BOUND_CHAIN_ROTATION):
            rotated_from = _rotation_origin(gap, chain_id, first_seq, first_prev, key)
        elif gap["detected"]:
            gap_expected = gap.get("expected_sequence")
            if (
                not isinstance(gap_expected, int)
                or isinstance(gap_expected, bool)
                or not 0 <= gap_expected < first_seq
            ):
                raise _fail(key, "declared gap has an invalid expected_sequence")

        # -- data object -------------------------------------------------------
        content = await self._read(data_key, what="data")
        if hashlib.sha256(content).hexdigest() != content_sha256:
            raise _fail(data_key, "content SHA-256 does not match the attestation")
        try:
            lines = [json.loads(line) for line in content.decode("utf-8").splitlines()]
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _fail(data_key, "data object is not valid NDJSON") from exc
        if len(lines) != entries:
            raise _fail(data_key, f"{len(lines)} records, attestation says {entries}")

        prev_hash = first_prev
        prev_stream_id: tuple[int, int] | None = None
        for offset, record in enumerate(lines):
            if not isinstance(record, dict):
                raise _fail(data_key, f"line {offset} is not a JSON object")
            fields = dict(record)
            stream_id = fields.pop("stream_id", None)
            seq = first_seq + offset
            if fields.get("chain_id") != chain_id:
                raise _fail(data_key, f"line {offset} has a different chain_id")
            if fields.get("sequence") != str(seq):
                raise _fail(data_key, f"line {offset} is not sequence {seq}")
            if fields.get("prev_hash", "") != prev_hash:
                raise _fail(
                    data_key, f"sequence {seq} does not link to its predecessor"
                )
            result = verify_record(fields, prev_hash=prev_hash)
            if not result.valid:
                raise _fail(
                    data_key,
                    f"sequence {seq}: {result.error or 'record_hash mismatch'}",
                )
            parsed_stream_id = _stream_id_tuple(stream_id)
            if parsed_stream_id is None:
                raise _fail(data_key, f"line {offset} has a malformed stream ID")
            if prev_stream_id is not None and parsed_stream_id <= prev_stream_id:
                raise _fail(
                    data_key,
                    f"line {offset} stream ID is not strictly after the previous record's",
                )
            prev_stream_id = parsed_stream_id
            if offset == 0 and stream_id != first_sid:
                raise _fail(data_key, "first stream ID does not match the attestation")
            if offset == entries - 1 and stream_id != last_sid:
                raise _fail(data_key, "last stream ID does not match the attestation")
            prev_hash = fields["record_hash"]
        if prev_hash != last_hash:
            raise _fail(data_key, "last record hash does not match the attestation")

        genesis_prev_head = ""
        genesis_prev_att = ""
        if first_seq == 0 and lines:
            genesis_prev_head, genesis_prev_att = _extract_genesis_rotation_binding(
                lines[0]
            )
            if genesis_prev_head and (
                len(genesis_prev_head) != 64
                or any(c not in "0123456789abcdef" for c in genesis_prev_head)
            ):
                raise _fail(
                    data_key,
                    "genesis record has an invalid previous_chain_head_hash",
                )
            if genesis_prev_att and (
                len(genesis_prev_att) != 64
                or any(c not in "0123456789abcdef" for c in genesis_prev_att)
            ):
                raise _fail(
                    data_key,
                    "genesis record has an invalid previous_batch_attestation_digest",
                )
            if bool(genesis_prev_head) != bool(genesis_prev_att):
                missing_field = (
                    "previous_batch_attestation_digest"
                    if not genesis_prev_att
                    else "previous_chain_head_hash"
                )
                raise _fail(
                    data_key,
                    f"bound genesis rotation is missing {missing_field}",
                )
            if gap_kind == GAP_KIND_BOUND_CHAIN_ROTATION:
                if not genesis_prev_head or not genesis_prev_att:
                    raise _fail(
                        key,
                        "BOUND_CHAIN_ROTATION attestation lacks signed genesis rotation binding fields",
                    )
                if (
                    gap.get("previous_chain_head_hash") != genesis_prev_head
                    or gap.get("previous_batch_attestation_digest") != genesis_prev_att
                ):
                    raise _fail(
                        key,
                        "attestation rotation metadata disagrees with genesis record binding",
                    )

        raw_stream_key = att.get("stream_key")
        stream_key = raw_stream_key.strip() if isinstance(raw_stream_key, str) else ""
        att_schema = _require_str(att, "schema", key)
        att_posture = (
            _require_str(att, "deployment_posture", key)
            if att_schema == ATTESTATION_SCHEMA_V2
            else None
        )

        return VerifiedBatch(
            attestation_key=key,
            data_key=data_key,
            chain_id=chain_id,
            first_sequence=first_seq,
            last_sequence=last_seq,
            entries=entries,
            first_prev_hash=first_prev,
            last_record_hash=last_hash,
            key_id=kid,
            gap_declared=gap["detected"],
            gap_expected_sequence=gap_expected,
            rotated_from_chain_id=rotated_from[0] if rotated_from else None,
            rotated_from_last_sequence=rotated_from[1] if rotated_from else None,
            rotated_from_last_record_hash=(
                gap.get("previous_last_record_hash") if rotated_from else None
            ),
            previous_chain_head_hash=genesis_prev_head or None,
            previous_batch_attestation_digest=genesis_prev_att or None,
            rotation_kind=gap_kind if rotated_from else None,
            attestation_sha256=attestation_sha256,
            stream_key=stream_key,
            first_stream_id=first_sid,
            last_stream_id=last_sid,
            attestation_schema=att_schema,
            deployment_posture=att_posture,
        )

    async def _scan_keys(
        self,
        keys: list[str],
        report: CustodyVerificationReport,
        *,
        use_cache: bool,
    ) -> None:
        key_set = set(keys)
        signed_keys: list[str] = []
        for key in keys:
            if key.endswith(_DATA_SUFFIX):
                base = key[: -len(_DATA_SUFFIX)]
                if (
                    base + _SIGNED_SUFFIX not in key_set
                    and base + _UNSIGNED_SUFFIX not in key_set
                ):
                    report.failures.append(
                        VerificationFailure(key, "data object has no attestation")
                    )
            elif key.endswith(_UNSIGNED_SUFFIX):
                report.non_evidentiary.append(key)
            elif key.endswith(_SIGNED_SUFFIX):
                signed_keys.append(key)
            else:
                report.failures.append(
                    VerificationFailure(
                        key, "unexpected object in the evidence archive"
                    )
                )

        if not signed_keys:
            return

        slots: list[VerifiedBatch | VerificationFailure | None] = [None] * len(
            signed_keys
        )
        pending: list[tuple[int, str]] = []
        for idx, key in enumerate(signed_keys):
            cached = self._verified_batches.get(key) if use_cache else None
            if cached is not None:
                slots[idx] = cached
            else:
                pending.append((idx, key))

        if pending:
            sem = asyncio.Semaphore(_resolve_verify_concurrency())

            async def _fetch_or_join(att_key: str) -> VerifiedBatch:
                if not use_cache:
                    async with sem:
                        return await self.verify_batch(att_key)
                task = self._inflight_batches.get(att_key)
                if task is None:

                    async def _run_guarded() -> VerifiedBatch:
                        try:
                            async with sem:
                                return await self.verify_batch(att_key)
                        finally:
                            self._inflight_batches.pop(att_key, None)

                    task = asyncio.create_task(_run_guarded())
                    self._inflight_batches[att_key] = task
                return await asyncio.shield(task)

            async def _verify_one(slot: int, att_key: str) -> None:
                try:
                    batch = await _fetch_or_join(att_key)
                except (
                    EvidenceVerificationError,
                    NonEvidentiaryAttestationError,
                ) as exc:
                    slots[slot] = VerificationFailure(att_key, str(exc))
                    return
                if use_cache:
                    self._verified_batches[att_key] = batch
                slots[slot] = batch

            await asyncio.gather(
                *(_verify_one(slot, k) for slot, k in reversed(pending))
            )

        for entry in slots:
            if isinstance(entry, VerifiedBatch):
                report.verified.append(entry)
            elif isinstance(entry, VerificationFailure):
                report.failures.append(entry)

    async def verify_all(
        self, prefix: str | None = None, *, use_cache: bool = False
    ) -> CustodyVerificationReport:
        """Verify every custodied batch under ``prefix`` and chain continuity.

        Raises:
            ColdStoreError: The backend could not be listed or read. A backend
                outage is not a verdict about the evidence.
        """
        target_prefix = self._prefix if prefix is None else prefix
        is_canonical_prefix = target_prefix == self._prefix
        report = CustodyVerificationReport(
            prefix=target_prefix, full_archive_scan_status="complete"
        )
        try:
            keys = await self._cold_store.list_keys(target_prefix)
            await self._scan_keys(keys, report, use_cache=use_cache)
        except Exception:
            if _PROM_AVAILABLE and is_canonical_prefix:
                VERIFICATION_RUNS_TOTAL.labels(outcome="error").inc()
            raise

        self._check_continuity(report)
        self._check_posture_consistency(report)
        if is_canonical_prefix:
            self._last_report = report
            if not report.ok:
                self._window_report_cache.clear()
            if _PROM_AVAILABLE:
                VERIFICATION_RUNS_TOTAL.labels(
                    outcome="ok" if report.ok else "failed"
                ).inc()
                VERIFIED_BATCHES.set(len(report.verified))
                VERIFICATION_FAILURES.set(len(report.failures))
                DECLARED_GAPS.set(len(report.declared_gaps))
                NON_EVIDENTIARY_BATCHES.set(len(report.non_evidentiary))
        logger.info(
            "[EvidenceVerifier] prefix=%s verified=%d failures=%d gaps=%d unsigned=%d posture=%s",
            target_prefix,
            len(report.verified),
            len(report.failures),
            len(report.declared_gaps),
            len(report.non_evidentiary),
            report.posture_status,
        )
        return report

    async def verify_window(
        self,
        window_hours: int,
        prefix: str | None = None,
        *,
        use_cache: bool = True,
        now: datetime | None = None,
    ) -> CustodyVerificationReport:
        """Verify custodied batches spanning `[now - window_hours, now]`.

        Bounds verification work to the active reporting window instead of
        scanning the entire lifetime archive on every report request, while
        explicitly disclosing any out-of-window gaps from ``self.last_report``.
        """
        target_prefix = self._prefix if prefix is None else prefix
        current_now = now if now is not None else datetime.now(tz=timezone.utc)
        window_start = current_now - timedelta(hours=max(1, window_hours))
        window_prefixes = _date_prefixes_for_window(
            target_prefix, window_start, current_now
        )
        if window_prefixes == [target_prefix]:
            return await self.verify_all(target_prefix, use_cache=use_cache)

        report = CustodyVerificationReport(
            prefix=target_prefix,
            window_hours=window_hours,
        )
        prefix_batches = await asyncio.gather(
            *(self._cold_store.list_keys(p) for p in window_prefixes)
        )
        keys = sorted({k for batch in prefix_batches for k in batch})
        await self._scan_keys(keys, report, use_cache=use_cache)

        external_tails: dict[str, VerifiedBatch] | None = None
        last = self._last_report
        if last is not None and last.prefix == target_prefix:
            report.full_archive_scan_status = "complete"
            prefix_tuple = tuple(window_prefixes)
            report.declared_gaps_outside_window = [
                g
                for g in last.declared_gaps
                if not g.attestation_key.startswith(prefix_tuple)
            ]
            report.failures_outside_window = [
                f for f in last.failures if not f.key.startswith(prefix_tuple)
            ]
            external_tails = {}
            for batch in last.verified:
                if not batch.attestation_key.startswith(prefix_tuple):
                    prev = external_tails.get(batch.chain_id)
                    if prev is None or batch.first_sequence > prev.first_sequence:
                        external_tails[batch.chain_id] = batch
        else:
            report.full_archive_scan_status = "pending"

        self._check_continuity(
            report,
            anchored_chains=True,
            external_chain_tails=external_tails,
        )
        self._check_posture_consistency(report)
        return report

    async def verify_for_citation(
        self,
        prefix: str | None = None,
        *,
        allow_declared_gaps: bool = False,
        allow_qualifications: bool = True,
        window_hours: int | None = None,
        fresh: bool = False,
    ) -> CustodyVerificationReport:
        """Verify custody evidence (full archive or ``window_hours``) and fail closed unless citable.

        Raises:
            EvidenceVerificationError: Any batch failed verification, the
                target window/archive has no signed verified batches, (unless
                ``allow_declared_gaps`` is true) the window/chain has declared
                gaps, or (when ``allow_qualifications`` is false) it carries
                ``citable_qualifications``.
            ColdStoreError: The backend could not be listed or read.
        """
        target_prefix = self._prefix if prefix is None else prefix
        if window_hours is not None:
            cache_key = (
                target_prefix,
                window_hours,
                allow_declared_gaps,
                allow_qualifications,
            )
            if self._last_report is not None and not self._last_report.ok:
                self._window_report_cache.clear()
                reasons = "; ".join(
                    f"{f.key}: {f.reason}" for f in self._last_report.failures
                )
                raise EvidenceVerificationError(reasons)
            if not fresh:
                cached_entry = self._window_report_cache.get(cache_key)
                if cached_entry is not None:
                    ts, cached_report = cached_entry
                    if (time.monotonic() - ts) < _WINDOW_CITATION_CACHE_TTL_S:
                        cached_report.assert_citable(
                            allow_declared_gaps=allow_declared_gaps,
                            allow_qualifications=allow_qualifications,
                        )
                        return cached_report

            report = await self.verify_window(
                window_hours, prefix=prefix, use_cache=not fresh
            )
        else:
            report = await self.verify_all(prefix, use_cache=False)

        try:
            report.assert_citable(
                allow_declared_gaps=allow_declared_gaps,
                allow_qualifications=allow_qualifications,
            )
        except EvidenceVerificationError:
            self._window_report_cache.clear()
            raise
        if window_hours is not None:
            self._window_report_cache[cache_key] = (time.monotonic(), report)
        return report

    async def run_forever(self) -> None:
        """Run verification cycles on ``interval_s`` until cancelled."""
        try:
            await self.verify_for_citation(window_hours=24)
            if self._on_window_warmed is not None:
                await self._on_window_warmed()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.info(
                "[EvidenceVerifier] Startup 24h window warmup did not cite yet (%s); proceeding to full scan",
                exc,
            )
        while True:
            try:
                report = await self.verify_all(self._prefix, use_cache=True)
                if not report.ok:
                    logger.critical(
                        "[EvidenceVerifier] Archive verification FAILED "
                        "(prefix=%s failures=%d): %s",
                        self._prefix,
                        len(report.failures),
                        "; ".join(f"{f.key}: {f.reason}" for f in report.failures),
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error(
                    "[EvidenceVerifier] Verification cycle failed: %s",
                    exc,
                )
            await asyncio.sleep(self._interval_s)

    @staticmethod
    def _check_continuity(
        report: CustodyVerificationReport,
        *,
        anchored_chains: bool = False,
        external_chain_tails: dict[str, VerifiedBatch] | None = None,
    ) -> None:
        by_chain: dict[str, list[VerifiedBatch]] = {}
        for batch in report.verified:
            by_chain.setdefault(batch.chain_id, []).append(batch)

        chain_tail: dict[str, VerifiedBatch] = {
            cid: sorted(cbatches, key=lambda b: b.first_sequence)[-1]
            for cid, cbatches in by_chain.items()
            if cbatches
        }
        verified_index_by_key: dict[str, int] = {
            b.attestation_key: idx for idx, b in enumerate(report.verified)
        }

        for chain_id, batches in sorted(by_chain.items()):
            batches.sort(key=lambda b: b.first_sequence)
            expected_seq, expected_prev = 0, ""
            previous_last_sid: tuple[int, int] | None = None
            for batch_idx, batch in enumerate(batches):
                key = batch.attestation_key
                if (
                    anchored_chains
                    and batch_idx == 0
                    and batch.first_sequence > 0
                    and not batch.gap_declared
                ):
                    expected_seq = batch.first_sequence
                    expected_prev = batch.first_prev_hash
                first_sid = _stream_id_tuple(batch.first_stream_id)
                last_sid = _stream_id_tuple(batch.last_stream_id)
                has_rotation_metadata = (
                    batch.rotated_from_chain_id is not None
                    and batch.rotated_from_last_sequence is not None
                )
                claims_genesis_binding = (
                    batch.previous_chain_head_hash is not None
                    or batch.previous_batch_attestation_digest is not None
                    or batch.rotation_kind == GAP_KIND_BOUND_CHAIN_ROTATION
                )
                if batch.first_sequence == 0 and (
                    has_rotation_metadata or claims_genesis_binding
                ):
                    prior_tail: VerifiedBatch | None = None
                    if batch.rotated_from_chain_id is not None:
                        prior_tail = chain_tail.get(batch.rotated_from_chain_id) or (
                            external_chain_tails.get(batch.rotated_from_chain_id)
                            if external_chain_tails
                            else None
                        )
                    elif batch.previous_chain_head_hash is not None:
                        candidate_tails = list(chain_tail.items()) + (
                            list(external_chain_tails.items())
                            if external_chain_tails
                            else []
                        )
                        prior_tail = next(
                            (
                                tail
                                for cid, tail in candidate_tails
                                if cid != chain_id
                                and tail.last_record_hash
                                == batch.previous_chain_head_hash
                            ),
                            None,
                        )

                    # Stream-ID ordering across a rotation, for both the legacy
                    # CHAIN_ROTATION and the BOUND_CHAIN_ROTATION genesis: the
                    # rotated chain's first stream ID must come after the replaced
                    # chain's last verified stream ID (prior_tail is already
                    # resolved for both kinds above).
                    if first_sid is not None and prior_tail is not None:
                        prior_chain_batches = by_chain.get(prior_tail.chain_id, [])
                        replaced_last_sid = max(
                            (
                                sid
                                for b in (prior_chain_batches or [prior_tail])
                                if (sid := _stream_id_tuple(b.last_stream_id))
                                is not None
                            ),
                            default=None,
                        )
                        if replaced_last_sid is not None and not (
                            first_sid > replaced_last_sid
                            or (
                                ROTATION_EQUAL_ALLOWED
                                and first_sid == replaced_last_sid
                            )
                        ):
                            report.failures.append(
                                VerificationFailure(
                                    key,
                                    f"chain {chain_id} rotated from "
                                    f"{prior_tail.chain_id} but its first stream ID "
                                    "is not after the replaced chain's last verified "
                                    "stream ID",
                                )
                            )

                    if claims_genesis_binding:
                        if (
                            not batch.previous_chain_head_hash
                            or not batch.previous_batch_attestation_digest
                        ):
                            report.failures.append(
                                VerificationFailure(
                                    key,
                                    "bound genesis rotation is missing previous_chain_head_hash or previous_batch_attestation_digest",
                                )
                            )
                        elif prior_tail is None:
                            report.failures.append(
                                VerificationFailure(
                                    key,
                                    "bound genesis rotation references an unknown or unverified prior chain",
                                )
                            )
                        elif (
                            batch.previous_chain_head_hash
                            != prior_tail.last_record_hash
                        ):
                            report.failures.append(
                                VerificationFailure(
                                    key,
                                    "genesis previous_chain_head_hash does not match prior chain tail record_hash",
                                )
                            )
                        elif (
                            batch.rotated_from_last_sequence is not None
                            and prior_tail.last_sequence
                            != batch.rotated_from_last_sequence
                        ) or (
                            batch.rotated_from_last_record_hash is not None
                            and batch.previous_chain_head_hash
                            != batch.rotated_from_last_record_hash
                        ):
                            report.failures.append(
                                VerificationFailure(
                                    key,
                                    "genesis rotation metadata disagrees with prior chain tail",
                                )
                            )
                        elif (
                            batch.previous_batch_attestation_digest
                            != prior_tail.attestation_sha256
                        ):
                            report.failures.append(
                                VerificationFailure(
                                    key,
                                    "genesis previous_batch_attestation_digest does not match prior chain tail attestation SHA-256",
                                )
                            )
                        else:
                            report.bound_rotations.append(
                                BoundChainRotation(
                                    previous_chain_id=prior_tail.chain_id,
                                    new_chain_id=chain_id,
                                    previous_last_sequence=prior_tail.last_sequence,
                                    previous_chain_head_hash=batch.previous_chain_head_hash,
                                    previous_batch_attestation_digest=batch.previous_batch_attestation_digest,
                                    attestation_key=key,
                                )
                            )
                            idx = verified_index_by_key.get(key)
                            if idx is not None:
                                report.verified[idx] = replace(
                                    report.verified[idx],
                                    rotated_from_chain_id=prior_tail.chain_id,
                                    rotated_from_last_sequence=prior_tail.last_sequence,
                                    rotated_from_last_record_hash=prior_tail.last_record_hash,
                                    rotation_kind=GAP_KIND_BOUND_CHAIN_ROTATION,
                                    bound_chain_rotation=True,
                                )
                    elif has_rotation_metadata:
                        assert batch.rotated_from_chain_id is not None
                        assert batch.rotated_from_last_sequence is not None
                        report.declared_gaps.append(
                            DeclaredGap(
                                batch.rotated_from_chain_id,
                                batch.rotated_from_last_sequence + 1,
                                None,
                                key,
                                kind=GAP_KIND_CHAIN_ROTATION,
                            )
                        )
                if batch.first_sequence < expected_seq:
                    report.failures.append(
                        VerificationFailure(
                            key,
                            f"chain {chain_id} overlaps at sequence {batch.first_sequence}",
                        )
                    )
                elif batch.first_sequence == expected_seq:
                    if batch.first_prev_hash != expected_prev:
                        report.failures.append(
                            VerificationFailure(
                                key,
                                f"chain {chain_id} sequence {expected_seq} does not "
                                "link to the previous batch",
                            )
                        )
                elif batch.gap_declared and (
                    batch.gap_expected_sequence == expected_seq
                    or (
                        anchored_chains
                        and batch_idx == 0
                        and batch.gap_expected_sequence is not None
                    )
                ):
                    gap_start = (
                        batch.gap_expected_sequence
                        if (
                            anchored_chains
                            and batch_idx == 0
                            and batch.gap_expected_sequence is not None
                        )
                        else expected_seq
                    )
                    report.declared_gaps.append(
                        DeclaredGap(chain_id, gap_start, batch.first_sequence - 1, key)
                    )
                else:
                    report.failures.append(
                        VerificationFailure(
                            key,
                            f"chain {chain_id} is missing sequences {expected_seq}.."
                            f"{batch.first_sequence - 1} and the batch declares no gap",
                        )
                    )
                if (
                    first_sid is not None
                    and previous_last_sid is not None
                    and batch.first_sequence >= expected_seq
                    and first_sid <= previous_last_sid
                ):
                    report.failures.append(
                        VerificationFailure(
                            key,
                            f"chain {chain_id} batch at sequence {batch.first_sequence} "
                            "has a first stream ID that is not after the previous "
                            "batch's last stream ID",
                        )
                    )
                if last_sid is not None:
                    previous_last_sid = (
                        last_sid
                        if previous_last_sid is None
                        else max(previous_last_sid, last_sid)
                    )
                expected_seq = batch.last_sequence + 1
                expected_prev = batch.last_record_hash

    @staticmethod
    def _check_posture_consistency(report: CustodyVerificationReport) -> None:
        """Reject archives that mix incompatible v2 deployment postures (e.g. staging + production)."""
        stamped = sorted(
            {
                b.deployment_posture
                for b in report.verified
                if b.deployment_posture is not None
            }
        )
        if len(stamped) > 1:
            report.failures.append(
                VerificationFailure(
                    report.prefix,
                    f"archive mixes incompatible deployment postures ({', '.join(stamped)})",
                )
            )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


async def _run(prefix: str) -> CustodyVerificationReport:
    from src.gateway.governance.evidence.factory import get_cold_store

    cold_store = get_cold_store()
    if is_enforcing() and cold_store.backend_id == "null":
        raise SystemExit(
            "EVIDENCE_COLD_STORE=null under an enforcing posture: there is no "
            "archive to verify."
        )
    return await CustodyVerifier(cold_store, build_attestation_verifier()).verify_all(
        prefix
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify custodied CAGE evidence.")
    parser.add_argument("--prefix", default=DEFAULT_PREFIX, help="object key prefix")
    parser.add_argument(
        "--require-citable",
        action="store_true",
        help="exit non-zero unless the archive has >=1 signed verified batch and no declared gaps",
    )
    parser.add_argument(
        "--require-unqualified",
        action="store_true",
        help="exit non-zero unless the archive is citable with zero citable_qualifications",
    )
    parser.add_argument("--json", action="store_true", help="print the full report")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    report = asyncio.run(_run(args.prefix))
    require_citable = bool(args.require_citable or args.require_unqualified)
    if args.json:
        payload = report.to_dict()
        if require_citable and report.ok:
            try:
                report.assert_citable(allow_qualifications=not args.require_unqualified)
            except EvidenceVerificationError as exc:
                payload["citation_error"] = str(exc)
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        quals = ",".join(report.citable_qualifications) or "none"
        print(
            f"verified={len(report.verified)} failures={len(report.failures)} "
            f"declared_gaps={len(report.declared_gaps)} "
            f"non_evidentiary={len(report.non_evidentiary)} "
            f"posture_status={report.posture_status} "
            f"citable_qualifications={quals}"
        )
        for failure in report.failures:
            print(f"FAIL {failure.key}: {failure.reason}")
        if (
            require_citable
            and report.ok
            and (
                not report.citable
                or (args.require_unqualified and bool(report.citable_qualifications))
            )
        ):
            try:
                report.assert_citable(allow_qualifications=not args.require_unqualified)
            except EvidenceVerificationError as exc:
                print(f"NOT CITABLE {exc}")
    if args.require_unqualified:
        passed = report.citable and not report.citable_qualifications
    elif args.require_citable:
        passed = report.citable
    else:
        passed = report.ok
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
