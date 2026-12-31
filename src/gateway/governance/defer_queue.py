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
defer_queue.py — DEFER State Machine Primitive (CAGE v0.1.0)

AARM Conformance: Satisfies the "Deferral Service" mandate from the CSA AARM
specification — a formal state for situational ambiguity or data starvation that
avoids forcing a brittle binary allow/deny choice.

Architecture:
  CAGE's Layer 3 tri-state decision (ALLOW | DENY | MANUAL_REVIEW) is extended to
  four states by adding DEFER. DEFER activates when OPA would return MANUAL_REVIEW
  but the accompanying confidence score is below the "Confidence-Starvation Boundary"
  threshold (default: 0.70 — see UCA-7 in ontology.py).

  Confidence-Starvation Boundary (approved architectural decision, CAGE v0.1.0):
    ≥ 0.95  →  ALLOW/DENY (Autonomous Clearance via ConfidenceStage)
    0.70-0.95 -> MANUAL_REVIEW (human operator sign-off required)
    < 0.70  →  DEFER (context fundamentally corrupted or missing critical state;
                        forcing human review at this confidence creates operational
                        fatigue — route to automated data-hydration loop instead)

  The DeferToken is parked in Redis database index ``db=1`` with a ``noeviction``
  maxmemory policy (separate from the LangGraph checkpointer at db=0) to prevent
  eviction interference during high-throughput scaling events.

  Data structures:
    Redis Hash   DEFER:{defer_id}        — full DeferToken JSON
    Redis ZSet   DEFER:expiry_index      — member=defer_id, score=expiry_unix_ts

  Pending tokens are resolved by:
    (a) Human-in-the-loop step-up via POST /v1/defer/{id}/escalate
    (b) Automated data injection sweep via POST /v1/defer/{id}/inject

ISO 42001 mapping: A.8.4 (AI System Operation Controls) — formal pause is an
operation control that prevents unsafe execution under ambiguous context.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import time
import uuid
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Collection,
    Mapping,
    Sequence,
)
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from enum import Enum
from typing import Any, NamedTuple

from pydantic import BaseModel, Field, field_validator, model_validator

from src.gateway.governance.commit_outcome import ApprovalRedemptionRefusal
from src.gateway.governance.contracts import ViolationKind
from src.gateway.governance.env_posture import DeploymentPosture, is_enforcing
from src.gateway.governance.webauthn_verifier import (
    WebAuthnConfigError,
    WebAuthnVerificationError,
    verify_webauthn_assertion,
)
from src.gateway.infrastructure.redis_single_use import new_op_id

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Redis key prefixes — isolated in db=1 (noeviction)
# ---------------------------------------------------------------------------

_KEY_PREFIX = "DEFER:"
_EXPIRY_ZSET = "DEFER:expiry_index"
_DEFAULT_TTL = 3600 * 4  # 4-hour park window before stale escalation
_DEFAULT_HOLD_TTL = 300  # 5-minute default TTL for external hold escalations

#: Statuses each ``_resolve()`` resolution may leave. A ticket is resolved at
#: most once (``SingleUseDeferralTicket`` in proof/LangGraphHarness.tla): a
#: RESOLVED or CONSUMED token is never re-resolved, so an inject replay cannot
#: re-admit it and an expiry sweep cannot overwrite a quorum approval.
#: Injection is refused once any approval exists (PARTIALLY_APPROVED).
#:
#: The guard is checked on the snapshot ``_cas_update`` compares by revision.
#: Every write that moves a token out of these statuses (``approve``,
#: ``_resolve``) goes through ``_cas_update`` and bumps the revision;
#: ``_atomic_resolve`` writes only status (and ``op_id``) but only ever leaves
#: RESOLVED, which no entry below accepts.
_RESOLVABLE_FROM: dict[str, frozenset[str]] = {
    "INJECTED": frozenset({"PARKED"}),
    "EXPIRED": frozenset({"PARKED", "PARTIALLY_APPROVED"}),
    "ESCALATED": frozenset({"PARKED", "PARTIALLY_APPROVED"}),
}

# ---------------------------------------------------------------------------
# Lua CAS Script for Revision-Based Compare-and-Swap
# ---------------------------------------------------------------------------

#: Lua script for atomic compare-and-swap on revision-controlled token updates.
#: This script compares the current revision against the expected revision,
#: and only updates the token blob + status if they match, then increments
#: the revision counter. This prevents lost updates during concurrent dual-
#: control approvals.
#:
#: Arguments:
#:   KEYS[1] — Redis hash key (e.g., "DEFER:{defer_id}")
#:   ARGV[1] — Expected revision (integer as string)
#:   ARGV[2] — New token JSON blob (opaque string, no parsing in Lua)
#:   ARGV[3] — New status string
#:   ARGV[4] — Operation id: random, one per ``_cas_update`` call
#:
#: Returns:
#:   {1, new_rev}      — Success: updated token, status, and revision
#:   {0, actual_rev}   — Conflict: current revision != expected revision
#:
#: The ``op_id`` field holds the id of the last write to the hash (park,
#: ``_cas_update`` or ``_atomic_resolve``). If the revision has moved but
#: ``op_id`` is still this update's, the move was this update: the client
#: re-sent the script after a lost reply. The script then returns the success
#: it already had instead of a conflict.
#:
#: Slot-safety: Touches exactly one key (KEYS[1]) — safe for Redis Cluster.
_CAS_UPDATE_LUA = """
local current_rev = redis.call('HGET', KEYS[1], 'rev')
if current_rev == false then
    current_rev = '0'
end

local expected_rev = ARGV[1]
if current_rev ~= expected_rev then
    if redis.call('HGET', KEYS[1], 'op_id') == ARGV[4] then
        return {1, tonumber(current_rev)}
    end
    return {0, tonumber(current_rev)}
end

local new_rev = tonumber(current_rev) + 1
redis.call(
    'HSET', KEYS[1], 'token', ARGV[2], 'status', ARGV[3], 'rev', new_rev, 'op_id', ARGV[4]
)
return {1, new_rev}
"""

#: Lua script that parks a new token atomically.
#:
#: Writes token, status, revision, ``op_id`` and TTL in one step, so a key can
#: never hold a token without status or TTL (unapprovable, and never
#: expired). A re-send after a lost reply finds its own ``op_id`` and reports
#: the creation again instead of an existing key.
#:
#: Arguments:
#:   KEYS[1] — Redis hash key (e.g., "DEFER:{defer_id}")
#:   ARGV[1] — Token JSON blob
#:   ARGV[2] — TTL in seconds
#:   ARGV[3] — Operation id: random, one per ``park`` call
#:
#: Returns:
#:   1 — this call created the key
#:   0 — the key already existed (idempotent re-park)
#:
#: Slot-safety: Touches exactly one key (KEYS[1]) — safe for Redis Cluster.
_PARK_LUA = """
if redis.call('HSETNX', KEYS[1], 'token', ARGV[1]) == 1 then
    redis.call('HSET', KEYS[1], 'status', 'PARKED', 'rev', 0, 'op_id', ARGV[3])
    redis.call('EXPIRE', KEYS[1], ARGV[2])
    return 1
end
if redis.call('HGET', KEYS[1], 'op_id') == ARGV[3] then
    return 1
end
return 0
"""


# ---------------------------------------------------------------------------
# DeferReason — why the execution graph was halted
# ---------------------------------------------------------------------------


class DeferReason(str, Enum):
    """Enumeration of root causes for a DEFER decision.

    Maps to AARM threat vector annotations on OTel spans.
    """

    INSUFFICIENT_CONTEXT = "INSUFFICIENT_CONTEXT"
    """OPA input snapshot is missing required fields for a deterministic decision."""

    AMBIGUOUS_SEMANTIC_DISTANCE = "AMBIGUOUS_SEMANTIC_DISTANCE"
    """vLLM sidecar semantic similarity score is within the ambiguity band (0.40-0.60)."""

    DATA_STARVATION = "DATA_STARVATION"
    """Remote telemetry evidence window is empty or below minimum sample threshold."""

    CONFIDENCE_BELOW_THRESHOLD = "CONFIDENCE_BELOW_THRESHOLD"
    """model confidence_score < confidence.defer_floor (default 0.70)."""

    WARRANT_INELIGIBLE = "WARRANT_INELIGIBLE"
    """A norm the action relies on has a warrant that failed standing
    verification (missing, revoked, expired, out of scope, version mismatch,
    unresolved or unreachable); CAGE may not rely on that norm."""

    EXTERNAL_VALIDATION = "EXTERNAL_VALIDATION"
    """Awaiting an external normative provider's synchronous validation."""

    FTRA_IRREVERSIBLE_TERMINAL = "FTRA_IRREVERSIBLE_TERMINAL"
    """FTRA Tier 0.5 gate: an IRREVERSIBLE_TERMINAL node is reachable from step[0]
    of the ExecutionPlan and the Evaluator confidence score is >= confidence.defer_floor
    (0.70).  The plan is parked pending synchronous human-in-the-loop clearance.
    Control ID: CTRL_FTRA_001."""

    EXTERNAL_HOLD = "EXTERNAL_HOLD"
    """External normative provider returned an escalation decision requiring
    human-in-the-loop approval. Transaction is parked with provider-specified TTL
    (default: 300s). On expiry, routes to governance-hitl-dlq topic for operator review."""

    HITL_REQUIRED = "HITL_REQUIRED"
    """The governor classified the action REQUIRE_APPROVAL. The token is the
    gateway-owned record of the pending approval: operators approve it via
    ``DeferQueue.approve()`` and the single committing run consumes it exactly
    once via ``DeferQueue.consume_redemption()``."""


# ---------------------------------------------------------------------------
# ApprovalRecord — dual-control approval state (Phase 2, Stream B)
# ---------------------------------------------------------------------------


class ApprovalRecord(BaseModel):
    """A single operator's approval of a parked decision.

    Required fields land in Phase 2 (Stream B). The five WebAuthn fields are
    optional at rest and populated in Phase 5 once Q1/Q6 resolve; an ESCALATE
    clearance refuses locally if they are absent.

    Phase 2 dual-control implementation per
    docs/partners/actuator_01/IMPLEMENTATION_PLAN_v2.md §4.4.1.

    v3.0 WebAuthn Audit Fix (actuator_01 Vector 3):
        client_data_json replaces client_data_hash to preserve the raw W3C
        CollectedClientData for cryptographic verification. This remediates
        the audit finding where hashing before verification prevented
        challenge binding validation.
    """

    # --- Required from Phase 2 -------------------------------------------
    approver_urn: str
    """Durable operator URN — same identifier as the wire."""

    approved_at_utc: str
    """ISO-8601 UTC timestamp of approval."""

    auth_method: str
    """Authentication method: "OIDC" | "MTLS" | "WEBAUTHN"."""

    auth_principal_hash: str
    """SHA-256 of the authenticated principal; never the raw principal."""

    # --- Approval context binding (D-H) ------------------------------------
    approved_barrier_preview: str | None = None
    """The token's phase-2 ``barrier_preview`` (``PASS``/``FAIL``/``None``) this
    approval was given against. Stamped by :meth:`DeferQueue.approve` from the
    parked token — any client-supplied value is overwritten — and checked by
    :meth:`DeferQueue.consume_redemption`; the committing run refuses
    ``APPROVAL_CONTEXT_DRIFT`` if the barriers no longer match it."""

    # --- Optional until Phase 5 (WebAuthn) -------------------------------
    credential_id: str | None = None
    """base64url-encoded WebAuthn credential ID."""

    client_data_json: str | None = None
    """base64url-encoded W3C CollectedClientData raw JSON string (v3.0+)."""

    client_data_hash: str | None = None
    """hex SHA-256 of clientDataJSON (deprecated; use client_data_json)."""

    authenticator_data: str | None = None
    """base64url-encoded authenticator data."""

    signature: str | None = None
    """base64url-encoded WebAuthn signature."""

    challenge_binding: str | None = None
    """hex SHA-256 over the bound decision fields."""

    @field_validator("approver_urn", mode="before")
    @classmethod
    def _canonicalize_approver_urn(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise ValueError("approver_urn must be a non-empty string")
        cleaned = v.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError(
                "approver_urn must be a non-empty identifier without internal whitespace"
            )
        return cleaned

    def verify_webauthn_challenge(
        self, *, expected_bindings: Collection[str] | None = None
    ) -> bool:
        """Verify cryptographic W3C WebAuthn assertion and challenge binding (POAM-2026-210).

        Validates all five assertion fields (``credential_id``, ``client_data_json``,
        ``authenticator_data``, ``signature``, ``challenge_binding``) independently of
        caller-stamped ``auth_method``, resolves the registered asymmetric public key
        out-of-band for ``(approver_urn, credential_id)``, verifies RP-ID hash,
        ``UP``/``UV`` flags, allowed HTTPS ``origin``, and ``challenge_binding``
        (against ``expected_bindings`` when supplied), and verifies the cryptographic
        signature over ``authenticatorData || SHA-256(clientDataJSON)``.
        """
        try:
            verified = verify_webauthn_assertion(
                approver_urn=self.approver_urn,
                credential_id=self.credential_id,
                client_data_json=self.client_data_json,
                authenticator_data=self.authenticator_data,
                signature=self.signature,
                challenge_binding=self.challenge_binding,
                expected_bindings=expected_bindings,
            )
            if self.client_data_hash is None:
                object.__setattr__(self, "client_data_hash", verified.client_data_hash)
            object.__setattr__(self, "credential_id", verified.credential_id)
            return True
        except WebAuthnConfigError as exc:
            if is_enforcing():
                raise
            logger.warning("WebAuthn trust configuration unavailable: %s", exc)
            return False
        except WebAuthnVerificationError as exc:
            logger.warning("WebAuthn assertion verification failed: %s", exc)
            return False

    @model_validator(mode="after")
    def _validate_enforcing_webauthn_binding(self) -> ApprovalRecord:
        """Require cryptographically verified WebAuthn assertion in enforcing postures (POAM-2026-210)."""
        if DeploymentPosture.from_env().is_enforcing():
            if (
                not (self.credential_id and self.credential_id.strip())
                or not (self.client_data_json and self.client_data_json.strip())
                or not (self.authenticator_data and self.authenticator_data.strip())
                or not (self.signature and self.signature.strip())
                or not (self.challenge_binding and self.challenge_binding.strip())
            ):
                raise ValueError(
                    "WebAuthn credential_id, client_data_json, authenticator_data, "
                    "signature, and challenge_binding are mandatory in enforcing "
                    f"postures for {self.approver_urn!r} (POAM-2026-196 / POAM-2026-210)"
                )
            if not self.verify_webauthn_challenge():
                raise ValueError(
                    f"WebAuthn challenge binding verification failed for {self.approver_urn!r}"
                )
        return self


# ---------------------------------------------------------------------------
# DeferToken — the parked execution context
# ---------------------------------------------------------------------------


class DeferToken(BaseModel):
    """Immutable snapshot of an execution context parked in the DEFER queue.

    Schema v2 additions (Phase 2, Stream B):
        schema_version      — schema version (1 = legacy, 2 = dual-control).
        approvals           — list of operator approval records.
        required_quorum     — number of distinct approvals needed for resolution.
        correlation_id      — UUID minted at ingress, before the governance decision.

    Schema v3 additions (PRAXIS Phase 2):
        upstream_permit_id  — External upstream authority reference. If set, token
                              is authority-bound and cannot be resumed via quorum
                              approvals or context injection (zero-authority parking).

    Fields:
        defer_id            — stable UUID v4 assigned at park time.
        thread_id           — LangGraph thread (checkpoint) ID for the paused graph.
        defer_reason        — root cause from DeferReason enum.
        opa_input_snapshot  — sanitised copy of the OPA input dict at decision time
                              (PII fields stripped; fiscal amounts preserved).
        semantic_distance   — vLLM cosine distance score [0, 1] at decision time,
                              or None if the sidecar was unavailable.
        confidence_score    — model self-reported confidence [0, 1].
        deferred_at_utc     — ISO-8601 UTC timestamp when the token was parked.
        ttl_seconds         — how long before the token is considered stale and
                              auto-escalated to MANUAL_REVIEW.
        resolved_at_utc     — ISO-8601 UTC when the token was resolved, or None.
        resolution          — "ESCALATED" | "INJECTED" | "EXPIRED" | None.
        aarm_vector         — AARM threat vector tag for OTel span annotation.
    """

    defer_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    thread_id: str
    defer_reason: DeferReason
    opa_input_snapshot: dict[str, Any] = Field(default_factory=dict)
    semantic_distance: float | None = Field(default=None, ge=0.0, le=1.0)
    confidence_score: float | None = Field(default=None, ge=0.0, le=1.0)
    deferred_at_utc: str = Field(
        default_factory=lambda: datetime.now(tz=timezone.utc).isoformat()
    )
    ttl_seconds: int = Field(default=_DEFAULT_TTL)
    resolved_at_utc: str | None = None
    resolution: str | None = None
    aarm_vector: str = "AARM-V7"  # Context Window Overflow

    # --- v2 additions (Phase 2, Stream B) ---------------------------------
    schema_version: int = 2
    approvals: list[ApprovalRecord] = Field(default_factory=list)
    required_quorum: int = Field(default=2, ge=2, le=5)
    correlation_id: str | None = None

    # --- v3 additions (PRAXIS Phase 2) ------------------------------------
    upstream_permit_id: str | None = None
    initiator_urn: str | None = None

    def is_authority_bound(self) -> bool:
        """Return True if bound to external upstream authority.

        Authority-bound tokens cannot be resumed via quorum or injection;
        they must expire naturally, forcing zero-base re-adjudication.

        This implements the PRAXIS Alignment Phase 2 zero-authority parking
        principle: tokens holding external permit dependencies surrender all
        compute and signing authority upon parking.

        Returns:
            True if upstream_permit_id is set, False otherwise.
        """
        return self.upstream_permit_id is not None

    @property
    def barrier_preview(self) -> str | None:
        """The phase-2 preview the reviewer was shown when the token was parked.

        ``PASS``/``FAIL``, or ``None`` when no barrier was previewed. Every
        approval binds to it (``ApprovalRecord.approved_barrier_preview``).
        """
        value = self.opa_input_snapshot.get("barrier_preview")
        return None if value is None else str(value)

    @property
    def hitl_holds(self) -> frozenset[tuple[str, str]]:
        """The human-review holds the reviewer was shown when the token was parked.

        ``(tier, code)`` of every ``hitl`` finding in the parked decision
        (``opa_input_snapshot["violations"]``). A post-approval run answers
        exactly these (``PostHitlApproval.approved_holds``). A finding that
        cannot be read contributes nothing, so a hold missing here is never
        answered (fail closed).
        """
        holds: set[tuple[str, str]] = set()
        for finding in self.opa_input_snapshot.get("violations") or ():
            if not isinstance(finding, dict):
                continue
            tier, code = finding.get("tier"), finding.get("code")
            if (
                finding.get("kind") == ViolationKind.HITL.value
                and isinstance(tier, str)
                and isinstance(code, str)
            ):
                holds.add((tier, code))
        return frozenset(holds)

    @property
    def dependency_slice(self) -> dict[str, Any]:
        """Structural governance dependencies captured when this token was parked."""
        from src.gateway.governance.dependency_slice import (
            extract_snapshot_dependency_slice,
        )

        return extract_snapshot_dependency_slice(self.opa_input_snapshot)

    def compute_decision_challenge_binding(self) -> str:
        """Compute deterministic SHA-256 hex digest binding this parked decision."""
        from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan

        canonical_snapshot = json.loads(
            json.dumps(self.opa_input_snapshot, default=str)
        )
        preimage = jcs_canonicalize_plan(
            {
                "barrier_preview": self.barrier_preview,
                "correlation_id": self.correlation_id or "",
                "defer_id": self.defer_id,
                "defer_reason": self.defer_reason.value,
                "opa_input_snapshot": canonical_snapshot,
                "thread_id": self.thread_id,
            }
        )
        return hashlib.sha256(preimage).hexdigest()

    def expected_webauthn_bindings(
        self, approver_urn: str, *, slot: int | None = None
    ) -> frozenset[str]:
        """Return accepted server-derived 64-hex challenge digests for ``self``."""
        clean_urn = approver_urn.strip()
        sub_tail = clean_urn.rsplit(":", 1)[-1]
        candidates: set[str] = {
            self.compute_decision_challenge_binding(),
            hashlib.sha256(
                f"cage-hitl-v1:{self.defer_id}:{clean_urn}".encode()
            ).hexdigest(),
            hashlib.sha256(
                f"cage-hitl-v1:{self.defer_id}:{sub_tail}".encode()
            ).hexdigest(),
        }
        effective_slot = len(self.approvals) if slot is None else slot
        candidates.add(
            hashlib.sha256(f"{self.defer_id}:{effective_slot}".encode()).hexdigest()
        )
        return frozenset(candidates)

    def model_post_init(self, __context: Any) -> None:
        """Post-init: derive correlation_id and wire quorum threshold."""
        # B-2: Derive correlation_id from thread_id if absent (v1 token compatibility)
        if self.correlation_id is None:
            namespace_cage = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
            self.correlation_id = str(uuid.uuid5(namespace_cage, self.thread_id))

        # B-2.4: Wire required_quorum from defer_reason for quorum-3 reasons
        # (FTRA_IRREVERSIBLE_TERMINAL, EXTERNAL_VALIDATION, EXTERNAL_HOLD)
        if self.defer_reason and self.required_quorum == 2:  # default value check
            try:
                computed_quorum = get_required_quorum(self.defer_reason)
                if computed_quorum != 2:  # Only override if different from default
                    object.__setattr__(self, "required_quorum", computed_quorum)
            except (KeyError, ValueError):
                # Unknown defer_reason; leave required_quorum at default
                pass


# ---------------------------------------------------------------------------
# ApprovalStatus — result of DeferQueue.approve()
# ---------------------------------------------------------------------------


class ApprovalStatus(str, Enum):
    """Outcome of a DeferQueue.approve() call.

    PARTIAL_QUORUM:      Approval recorded; token remains PARTIALLY_APPROVED.
    QUORUM_REACHED:      Quorum threshold met; token transitions to RESOLVED.
    ALREADY_APPROVED:    This operator has already approved this token.
    NOT_FOUND:           Token does not exist or has already been resolved.
    CONTENTION_ABORTED:  CAS retry exhausted due to excessive concurrent modifications.
    """

    PARTIAL_QUORUM = "PARTIAL_QUORUM"
    QUORUM_REACHED = "QUORUM_REACHED"
    ALREADY_APPROVED = "ALREADY_APPROVED"
    NOT_FOUND = "NOT_FOUND"
    CONTENTION_ABORTED = "CONTENTION_ABORTED"


# ---------------------------------------------------------------------------
# Required quorum mapping (Phase 2, §4.5)
# ---------------------------------------------------------------------------

#: Total mapping from DeferReason to required_quorum threshold.
#: Implementation as a data table (not branching logic) so partner
#: objections require only a one-line change.
_DEFER_REASON_QUORUM: dict[DeferReason, int] = {
    DeferReason.FTRA_IRREVERSIBLE_TERMINAL: 3,
    DeferReason.EXTERNAL_VALIDATION: 3,
    DeferReason.EXTERNAL_HOLD: 3,
    DeferReason.WARRANT_INELIGIBLE: 3,
    DeferReason.HITL_REQUIRED: 2,
    DeferReason.CONFIDENCE_BELOW_THRESHOLD: 2,
    DeferReason.AMBIGUOUS_SEMANTIC_DISTANCE: 2,
    DeferReason.INSUFFICIENT_CONTEXT: 2,
    DeferReason.DATA_STARVATION: 2,
}


#: Grace window added to Redis Hash TTL beyond logical ZSet expiry so
#: ``expire_stale()`` can inspect ``EXTERNAL_HOLD`` tokens and route them to DLQ
#: before Redis evicts the hash key (KG-11).
_HASH_EXPIRY_GRACE_SECONDS: int = 3600

#: Deferral reasons eligible for automated context hydration via ``replay_evaluate()`` (KG-03).
#: Human-quorum, irreversible-terminal, external-hold, and warrant-ineligible holds
#: MUST NEVER be resolved via automated context injection.
_HYDRATION_ELIGIBLE_REASONS: frozenset[DeferReason] = frozenset(
    {
        DeferReason.CONFIDENCE_BELOW_THRESHOLD,
        DeferReason.AMBIGUOUS_SEMANTIC_DISTANCE,
        DeferReason.INSUFFICIENT_CONTEXT,
        DeferReason.DATA_STARVATION,
    }
)


def _is_duplicate_approval(
    existing: Sequence[ApprovalRecord], candidate: ApprovalRecord
) -> bool:
    """Return True if ``candidate`` collides on URN, principal hash, or credential.

    Note (F-45): ``challenge_binding`` binds the shared decision/token digest
    signed by every distinct approver in a multi-approver quorum and therefore
    MUST NOT be treated as a duplicate-approver collision.
    """
    cand_urn = candidate.approver_urn.strip()
    cand_hash = candidate.auth_principal_hash.strip().lower()
    cand_cred = (candidate.credential_id or "").strip().rstrip("=")

    for prev in existing:
        if prev.approver_urn.strip() == cand_urn:
            return True
        prev_hash = prev.auth_principal_hash.strip().lower()
        if cand_hash and prev_hash and hmac.compare_digest(cand_hash, prev_hash):
            return True
        prev_cred = (prev.credential_id or "").strip().rstrip("=")
        if cand_cred and prev_cred and hmac.compare_digest(cand_cred, prev_cred):
            return True
    return False


def _distinct_approver_count(approvals: Sequence[ApprovalRecord]) -> int:
    """Count distinct non-colliding approvals across URN, principal hash, and credential."""
    accepted: list[ApprovalRecord] = []
    for rec in approvals:
        if not _is_duplicate_approval(accepted, rec):
            accepted.append(rec)
    return len(accepted)


class Redemption(NamedTuple):
    """An approval check: the redeemable (or consumed) token, or why there is none.

    Exactly one of ``token`` / ``refusal`` is set.
    """

    token: DeferToken | None
    refusal: ApprovalRedemptionRefusal | None


#: Status of a ticket still collecting approvals, by how far it got.
_AWAITING_APPROVAL: dict[str, ApprovalRedemptionRefusal] = {
    "PARKED": ApprovalRedemptionRefusal.PENDING,
    "PARTIALLY_APPROVED": ApprovalRedemptionRefusal.QUORUM_INCOMPLETE,
}

#: Resolutions other than a quorum approval (``ESCALATED``).
_RESOLVED_WITHOUT_QUORUM: dict[str | None, ApprovalRedemptionRefusal] = {
    "EXPIRED": ApprovalRedemptionRefusal.EXPIRED,
    "INJECTED": ApprovalRedemptionRefusal.RESOLVED_WITHOUT_APPROVAL,
}


def _redemption_refusal(
    token: DeferToken, status: str | None, action: str
) -> ApprovalRedemptionRefusal | None:
    """The one refusal ``token`` (in ``status``) maps to for ``action``; ``None`` if redeemable.

    Checked in order: the ticket must be a human-approval deferral; it must
    have left the approval-collecting statuses (``PARKED`` → ``PENDING``,
    ``PARTIALLY_APPROVED`` → ``QUORUM_INCOMPLETE``, both retryable) and not
    been spent (``CONSUMED``); it must be ``RESOLVED`` by a quorum approval
    (``ESCALATED``; ``EXPIRED`` and ``INJECTED`` resolutions are terminal) of
    enough distinct approvers; and then parked for ``action``, approved
    against its current ``barrier_preview`` (D-H) and carrying approved
    params. A status or resolution the kernel does not know is
    ``UNRECOGNIZED_STATE``.
    """
    if token.defer_reason != DeferReason.HITL_REQUIRED:
        return ApprovalRedemptionRefusal.NOT_AN_APPROVAL
    if status in _AWAITING_APPROVAL:
        return _AWAITING_APPROVAL[status]
    if status == "CONSUMED":
        return ApprovalRedemptionRefusal.CONSUMED
    if status != "RESOLVED":
        return ApprovalRedemptionRefusal.UNRECOGNIZED_STATE
    if token.resolution != "ESCALATED":
        return _RESOLVED_WITHOUT_QUORUM.get(
            token.resolution, ApprovalRedemptionRefusal.UNRECOGNIZED_STATE
        )
    if _distinct_approver_count(token.approvals) < token.required_quorum:
        return ApprovalRedemptionRefusal.QUORUM_NOT_DISTINCT
    if token.opa_input_snapshot.get("action") != action:
        return ApprovalRedemptionRefusal.ACTION_MISMATCH
    if any(
        a.approved_barrier_preview != token.barrier_preview for a in token.approvals
    ):
        # Every approval must have been given against the snapshot the
        # committing run will be checked against (D-H).
        return ApprovalRedemptionRefusal.STALE_BARRIER_PREVIEW
    if not isinstance(token.opa_input_snapshot.get("params"), dict):
        return ApprovalRedemptionRefusal.NO_APPROVED_PARAMS
    return None


async def _is_logically_expired(redis_client: Any, defer_id: str) -> bool:
    """Return True if ``defer_id`` has a numeric ZSet expiry score <= current time."""
    if redis_client is None or not hasattr(redis_client, "zscore"):
        return False
    maybe_coro = redis_client.zscore(_EXPIRY_ZSET, defer_id)
    exp_score = await maybe_coro if isinstance(maybe_coro, Awaitable) else maybe_coro
    return (
        isinstance(exp_score, (int, float))
        and not isinstance(exp_score, bool)
        and exp_score <= time.time()
    )


def get_required_quorum(defer_reason: DeferReason) -> int:
    """Return the required quorum threshold for a given DeferReason.

    Per docs/partners/actuator_01/IMPLEMENTATION_PLAN_v2.md §4.5,
    this mapping is total over every DeferReason enum value.

    Irreversible terminal nodes, external validation escalations and
    warrant-ineligible deferrals (an external authority's warrant failed)
    require 3 distinct approvers; baseline dual control requires 2.

    Args:
        defer_reason: The DeferReason enum value.

    Returns:
        Required quorum threshold (2 or 3).
    """
    return _DEFER_REASON_QUORUM[defer_reason]


# ---------------------------------------------------------------------------
# DeferQueue — Redis-backed token registry
# ---------------------------------------------------------------------------


#: Type alias for the DLQ publisher callback.
#: The callback receives the expired DeferToken and is responsible for
#: publishing it to the governance-hitl-dlq Pub/Sub topic.
DLQPublisher = Callable[[DeferToken], Awaitable[None]]


class DeferQueue:
    """Redis-backed DEFER token queue with TTL-scored expiry.

    Mandatory deployment configuration:
        Redis database: ``db=1`` (isolated from LangGraph checkpointer at db=0)
        maxmemory-policy: ``noeviction``  (fail-safe — block on OOM rather than
                                           silently dropping execution contexts)

    Args:
        redis_client: An aioredis or redis-py async client connected to ``db=1``.
                      Callers are responsible for connection lifecycle.
        dlq_publisher: Optional async callback invoked when a
                       ``DeferReason.EXTERNAL_HOLD`` token expires.
                       The callback should publish the token to the
                       ``governance-hitl-dlq`` Pub/Sub topic. If ``None``
                       (default), expired tokens are logged but not published.
                       Errors raised by the callback are caught and logged —
                       they do not crash the expiry sweep for other tokens.
    """

    def __init__(
        self,
        redis_client: Any,
        dlq_publisher: DLQPublisher | None = None,
    ) -> None:
        self._redis = redis_client
        self._dlq_publisher = dlq_publisher
        self._cas_update_sha: str | None = None

    # ------------------------------------------------------------------
    # CAS Helper Methods — Revision-Based Atomicity Primitives
    # ------------------------------------------------------------------

    async def _read_token_with_rev(
        self, defer_id: str
    ) -> tuple[DeferToken | None, str | None, int]:
        """Atomically read token, status, and revision fields.

        This helper uses HMGET to atomically read all three fields in a
        single round-trip, ensuring snapshot consistency for CAS operations.

        Migration path: If the 'rev' field is absent (legacy tokens parked
        before revision tracking was added), it defaults to 0. This enables
        zero-downtime rollout of the CAS primitive.

        Args:
            defer_id: The token's defer_id.

        Returns:
            A tuple of (DeferToken | None, status | None, revision).
            - token: The parsed DeferToken, or None if not found.
            - status: The current status string ("PARKED", "PARTIALLY_APPROVED",
                      "RESOLVED"), or None if the key does not exist.
            - revision: The current revision number (integer), or 0 if absent.

        Example::

            token, status, rev = await queue._read_token_with_rev(defer_id)
            if token is None:
                return ApprovalStatus.NOT_FOUND

            # ... validate invariants ...

            # Atomically update via CAS
            success, new_rev = await queue._cas_update(
                defer_id, rev, updated_token, "RESOLVED"
            )
        """
        key = f"{_KEY_PREFIX}{defer_id}"
        raw_token, raw_status, raw_rev = await self._redis.hmget(
            key, "token", "status", "rev"
        )

        if raw_token is None:
            return (None, None, 0)

        token = DeferToken.model_validate_json(raw_token)
        status = raw_status

        # Migration path: absent rev field defaults to 0
        revision = int(raw_rev) if raw_rev is not None else 0

        return (token, status, revision)

    async def ensure_scripts_loaded(self) -> str:
        """Load the CAS Lua script once and cache its SHA on this DeferQueue instance."""
        if self._cas_update_sha is None:
            self._cas_update_sha = await self._redis.script_load(_CAS_UPDATE_LUA)
            logger.debug(
                "[defer_queue] Loaded CAS Lua script, SHA=%s", self._cas_update_sha
            )
        return self._cas_update_sha

    async def _cas_update(
        self,
        defer_id: str,
        expected_rev: int,
        updated_token: DeferToken,
        new_status: str,
    ) -> tuple[bool, int]:
        """Atomically update token + status via revision-based compare-and-swap.

        This method implements the core CAS primitive for concurrent-safe token
        mutations. It ensures that only one of multiple concurrent approve()
        calls can succeed, preventing the lost-update race condition that occurs
        when WATCH/MULTI/EXEC is executed on separate connections.

        CAS Semantics:
            - Compares the current revision in Redis against expected_rev.
            - If they match: updates token blob + status + increments revision.
            - If they conflict: returns failure + the actual current revision.
            - A re-send of this same update after a lost reply (same random
              ``op_id``) returns the success it already had, not a conflict.

        The Lua script (_CAS_UPDATE_LUA) is executed via EVALSHA for efficiency,
        with a fallback to EVAL + SCRIPT LOAD if the script is not yet cached.

        Args:
            defer_id:       The token's defer_id.
            expected_rev:   The revision number read by _read_token_with_rev().
            updated_token:  The new DeferToken to write (already mutated by caller).
            new_status:     The new status string ("PARTIALLY_APPROVED", "RESOLVED").

        Returns:
            A tuple of (success: bool, actual_or_new_rev: int).
            - If success is True: actual_or_new_rev is the incremented revision.
            - If success is False: actual_or_new_rev is the conflicting revision
              observed in Redis (caller should retry with fresh read).

        Raises:
            Exception: Redis connection errors are propagated to the caller.

        Example::

            # Read current state
            token, status, rev = await queue._read_token_with_rev(defer_id)

            # Mutate token in-memory
            token.approvals.append(new_approval)

            # Attempt CAS update
            success, new_rev = await queue._cas_update(
                defer_id, rev, token, "PARTIALLY_APPROVED"
            )
            if not success:
                # Conflict: another approval raced us. Retry from the top.
                raise TransactionAbortedError()
        """
        key = f"{_KEY_PREFIX}{defer_id}"
        token_json = updated_token.model_dump_json()
        op_id = new_op_id()

        cas_sha = await self.ensure_scripts_loaded()

        try:
            # Attempt EVALSHA (fast path: script already loaded)
            result = await self._redis.evalsha(
                cas_sha,
                1,  # number of keys
                key,
                str(expected_rev),
                token_json,
                new_status,
                op_id,
            )
        except Exception as exc:
            # NOSCRIPT error: script was evicted, reload and retry with EVAL
            if "NOSCRIPT" in str(exc):
                logger.debug(
                    "[defer_queue] NOSCRIPT error, falling back to EVAL for defer_id=%s",
                    defer_id,
                )
                result = await self._redis.eval(
                    _CAS_UPDATE_LUA,
                    1,
                    key,
                    str(expected_rev),
                    token_json,
                    new_status,
                    op_id,
                )
                # Re-cache the SHA for future calls
                self._cas_update_sha = await self._redis.script_load(_CAS_UPDATE_LUA)
            else:
                # Other errors: propagate
                raise

        # Parse result: [success_flag, revision]
        success_flag = int(result[0])
        actual_or_new_rev = int(result[1])

        if success_flag == 1:
            logger.debug(
                "[defer_queue] CAS SUCCESS: defer_id=%s rev %d → %d status=%s",
                defer_id,
                expected_rev,
                actual_or_new_rev,
                new_status,
            )
            return (True, actual_or_new_rev)
        else:
            logger.debug(
                "[defer_queue] CAS CONFLICT: defer_id=%s expected_rev=%d actual_rev=%d",
                defer_id,
                expected_rev,
                actual_or_new_rev,
            )
            return (False, actual_or_new_rev)

    # ------------------------------------------------------------------
    # park — add a deferred token to the queue
    # ------------------------------------------------------------------

    async def park(self, token: DeferToken, correlation_id: str | None = None) -> str:
        """Park a DeferToken in Redis.

        Creates the key atomically with ``_PARK_LUA`` (token, status, revision
        and TTL in one step); a re-send of that script after a lost reply still
        counts as this call's creation. If the key already exists (idempotent
        re-park), uses CAS retry loop to update only if current status is
        PARKED (does not overwrite RESOLVED tokens).

        Args:
            token: The fully constructed DeferToken.
            correlation_id: Optional correlation ID to associate with the token.

        Returns:
            The ``defer_id`` of the parked token.
        """
        if correlation_id is not None:
            token.correlation_id = correlation_id

        key = f"{_KEY_PREFIX}{token.defer_id}"
        expiry_ts = time.time() + token.ttl_seconds
        token_json = token.model_dump_json()

        grace = (
            _HASH_EXPIRY_GRACE_SECONDS
            if token.defer_reason == DeferReason.EXTERNAL_HOLD
            else 0
        )
        hash_ttl_seconds = max(0, int(token.ttl_seconds)) + grace
        # Atomic key creation: token, status, revision and hash TTL
        created = await self._redis.eval(
            _PARK_LUA, 1, key, token_json, hash_ttl_seconds, new_op_id()
        )

        if created:
            await self._redis.zadd(_EXPIRY_ZSET, {token.defer_id: expiry_ts})

            logger.info(
                "[defer_queue] Parked deferral defer_id=%s thread_id=%s correlation_id=%s reason=%s "
                "confidence=%.3f ttl=%ds",
                token.defer_id,
                token.thread_id,
                token.correlation_id,
                token.defer_reason.value,
                token.confidence_score or -1.0,
                token.ttl_seconds,
            )
        else:
            # Key exists — idempotent re-park via CAS (only update if status=PARKED)
            max_retries = 3
            base_jitter_ms = 5

            for attempt in range(max_retries):
                (
                    existing_token,
                    current_status,
                    revision,
                ) = await self._read_token_with_rev(token.defer_id)

                if existing_token is None:
                    # Race: key was deleted between HSETNX and now
                    logger.warning(
                        "[defer_queue] park() re-park race: key disappeared for defer_id=%s",
                        token.defer_id,
                    )
                    break

                # Only update if current status is PARKED
                if current_status != "PARKED":
                    logger.info(
                        "[defer_queue] park() idempotent: defer_id=%s already in status=%s, skipping",
                        token.defer_id,
                        current_status,
                    )
                    break

                # Attempt CAS update
                success, _new_rev = await self._cas_update(
                    token.defer_id, revision, token, "PARKED"
                )

                if success:
                    # Update expiry index (idempotent)
                    await self._redis.zadd(_EXPIRY_ZSET, {token.defer_id: expiry_ts})
                    logger.info(
                        "[defer_queue] park() idempotent re-park: defer_id=%s updated",
                        token.defer_id,
                    )
                    break

                # CAS conflict — retry with jitter
                jitter_ms = base_jitter_ms * (2**attempt)
                logger.debug(
                    "[defer_queue] park() CAS conflict on attempt %d/%d for defer_id=%s, "
                    "retrying after %dms",
                    attempt + 1,
                    max_retries,
                    token.defer_id,
                    jitter_ms,
                )
                await asyncio.sleep(jitter_ms / 1000.0)

        return token.defer_id

    # ------------------------------------------------------------------
    # _resolve — mark a parked token as resolved (internal only)
    # ------------------------------------------------------------------

    async def _resolve(
        self,
        defer_id: str,
        resolution: str,  # "ESCALATED" | "INJECTED" | "EXPIRED"
        injection_data: dict | None = None,
    ) -> DeferToken | None:
        """Resolve a parked DeferToken (internal only).

        External callers must use replay_evaluate() to enforce invariant-governed
        resolution. Direct resolution bypasses confidence threshold checks and
        violates ADR-008 Phase 5.

        Uses revision-based CAS with bounded retry (3 attempts) to prevent lost
        updates during concurrent resolution attempts. A token is resolved at
        most once: the CAS only proceeds from a status in
        ``_RESOLVABLE_FROM[resolution]``, so a RESOLVED or CONSUMED token
        (an earlier injection, a quorum approval, a spent approval) is refused.

        Args:
            defer_id:       The token's defer_id.
            resolution:     Resolution type string.
            injection_data: Optional data payload for INJECTED resolutions.

        Returns:
            The updated DeferToken, or None if the token was not found, is not
            in a status this resolution may leave, or CAS retry was exhausted.

        Raises:
            ValueError: ``resolution`` is not a known resolution kind.
        """
        if resolution not in _RESOLVABLE_FROM:
            raise ValueError(f"unknown DEFER resolution {resolution!r}")
        allowed = _RESOLVABLE_FROM[resolution]
        max_retries = 3
        base_jitter_ms = 5

        for attempt in range(max_retries):
            # Read current token state with revision
            token, current_status, revision = await self._read_token_with_rev(defer_id)

            if token is None:
                logger.warning(
                    "[defer_queue] _resolve() called for unknown defer_id=%s", defer_id
                )
                return None

            if current_status not in allowed:
                # Single-use: never re-resolve (replayed inject, or an expiry
                # sweep racing approve()'s zrem). A token in this status does
                # not belong in the expiry index.
                logger.warning(
                    "[defer_queue] _resolve(%s) refused for defer_id=%s: status=%s "
                    "is not one of %s (ticket already resolved)",
                    resolution,
                    defer_id,
                    current_status,
                    sorted(allowed),
                )
                await self._redis.zrem(_EXPIRY_ZSET, defer_id)
                return None

            # Mutate token in-memory
            token.resolved_at_utc = datetime.now(tz=timezone.utc).isoformat()
            token.resolution = resolution

            # Attempt CAS update
            success, _new_rev = await self._cas_update(
                defer_id, revision, token, "RESOLVED"
            )

            if success:
                # CAS succeeded — post-update cleanup
                await self._redis.zrem(_EXPIRY_ZSET, defer_id)

                # Store injection_data if provided (separate operation, idempotent)
                if injection_data:
                    key = f"{_KEY_PREFIX}{defer_id}"
                    await self._redis.hset(
                        key, "injection_data", json.dumps(injection_data)
                    )

                logger.info(
                    "[defer_queue] Resolved defer_id=%s resolution=%s thread_id=%s correlation_id=%s",
                    defer_id,
                    resolution,
                    token.thread_id,
                    token.correlation_id,
                )
                return token

            # CAS conflict — retry with exponential jitter
            jitter_ms = base_jitter_ms * (2**attempt)
            logger.debug(
                "[defer_queue] _resolve() CAS conflict on attempt %d/%d for defer_id=%s, "
                "retrying after %dms",
                attempt + 1,
                max_retries,
                defer_id,
                jitter_ms,
            )
            await asyncio.sleep(jitter_ms / 1000.0)

        # Retry exhaustion
        logger.warning(
            "[defer_queue] _resolve() CAS retry exhausted for defer_id=%s resolution=%s "
            "after %d attempts — returning None",
            defer_id,
            resolution,
            max_retries,
        )
        return None

    # ------------------------------------------------------------------
    # _atomic_resolve — private atomic CAS helper for consume_redemption
    # ------------------------------------------------------------------

    async def _atomic_resolve(
        self,
        ticket_id: str,
        expected_status: str = "PENDING",
        new_status: str = "RESOLVED",
        *,
        raise_on_error: bool = False,
    ) -> bool:
        """Private Lua compare-and-swap helper for single-use status transitions.

        Invoked internally by :meth:`consume_redemption` to atomically transition
        an approved ``HITL_REQUIRED`` token from ``RESOLVED`` to ``CONSUMED`` so
        that at most one concurrent caller can spend an approval. Not part of
        the public ``DeferQueue`` surface.

        Implementation:
            Executes a single-key Redis Lua script that updates ``status`` only
            when it matches ``expected_status``. A random per-attempt ``op_id``
            stored alongside ``status`` allows a pooled Redis client re-sending
            the command after a lost reply to recognise its own transition and
            return ``True`` while rejecting any distinct concurrent or replayed
            caller.

        Args:
            ticket_id:       The ``defer_id`` to transition.
            expected_status: Status value required for transition (default: "PENDING").
            new_status:      Target status value (default: "RESOLVED").
            raise_on_error:  When ``True``, re-raise storage exceptions so callers
                             distinguish Redis unavailability from a lost CAS race
                             (F-03, POAM-2026-233).

        Returns:
            True if the status was transitioned from ``expected_status`` to
            ``new_status`` (or matched this call's ``op_id`` on retry).
            False if the current status does not match ``expected_status`` (or on
            Redis error when ``raise_on_error=False``).
        """
        key = f"{_KEY_PREFIX}{ticket_id}"

        # Lua script for atomic compare-and-swap on status field
        lua_script = """
        local current = redis.call('HGET', KEYS[1], 'status')
        if current == ARGV[1] then
            redis.call('HSET', KEYS[1], 'status', ARGV[2], 'op_id', ARGV[3])
            return 1
        end
        if current == ARGV[2] and redis.call('HGET', KEYS[1], 'op_id') == ARGV[3] then
            return 1
        end
        return 0
        """

        try:
            result = await self._redis.eval(
                lua_script,
                1,  # number of keys
                key,
                expected_status,
                new_status,
                new_op_id(),
            )

            if result == 1:
                logger.info(
                    "[defer_queue] atomic_resolve SUCCESS: ticket_id=%s %s → %s",
                    ticket_id,
                    expected_status,
                    new_status,
                )
                return True
            else:
                # CAS failed — current status does not match expected
                current_status = await self._redis.hget(key, "status")
                logger.warning(
                    "[defer_queue] atomic_resolve FAILED: ticket_id=%s expected=%s "
                    "current=%s — ticket already resolved or expired",
                    ticket_id,
                    expected_status,
                    current_status,
                )
                return False

        except Exception as exc:
            logger.error(
                "[defer_queue] atomic_resolve raised exception for ticket_id=%s: %s",
                ticket_id,
                exc,
            )
            if raise_on_error:
                raise
            # Fail closed — treat errors as "already resolved" to prevent double-execution
            return False

    # ------------------------------------------------------------------
    # check_redemption / consume_redemption (and compatibility wrappers)
    # ------------------------------------------------------------------

    async def check_redemption(
        self,
        defer_id: str,
        *,
        action: str,
    ) -> Redemption:
        """Whether the ``HITL_REQUIRED`` token for ``action`` is redeemable, and if not, why.

        Read-only and state-only: nothing is consumed and no coverage is
        decided. The token must be a governor-parked approval
        (``HITL_REQUIRED``) that ``approve()`` resolved by reaching quorum
        (``resolution == "ESCALATED"``, status ``RESOLVED``), that was parked
        for ``action``, whose approvals were all given against the token's
        current ``barrier_preview`` (D-H), and whose approved params are a
        dict. A token whose key has expired is unknown.

        The gateway's pre-check (``enforce_approved_governance``) uses this
        to fetch the token. It cannot spend: the only spend is
        :meth:`consume_redemption`, which requires ``covers``. Coverage is
        decided against the committing run's evaluated params, before any
        stage runs (``PostHitlApproval.covers``) and again inside
        :meth:`consume_redemption`, which runs only once the run commits, so
        a run that defers (POAM-2026-104) leaves the approval redeemable.

        Returns:
            ``Redemption(token, None)`` when redeemable, else
            ``Redemption(None, refusal)`` naming the one
            :class:`ApprovalRedemptionRefusal` the token's state maps to
            (:func:`_redemption_refusal`). Every refusal blocks execution;
            only ``RETRYABLE_REDEMPTION_REFUSALS`` can later turn into a
            redeemable approval on the same ticket.
        """
        token, status, _rev = await self._read_token_with_rev(defer_id)
        refusal = (
            ApprovalRedemptionRefusal.UNKNOWN_OR_EXPIRED
            if token is None
            else _redemption_refusal(token, status, action)
        )
        if refusal is not None:
            logger.warning(
                "[defer_queue] approval refused defer_id=%s: %s",
                defer_id,
                refusal.value,
            )
            return Redemption(None, refusal)
        return Redemption(token, None)

    async def redeemable_token(
        self,
        defer_id: str,
        *,
        action: str,
    ) -> DeferToken | None:
        """The redeemable token of :meth:`check_redemption`, or ``None`` when refused."""
        return (await self.check_redemption(defer_id, action=action)).token

    async def consume_approval(
        self,
        defer_id: str,
        *,
        action: str,
        covers: Callable[[dict[str, Any]], bool],
    ) -> DeferToken | None:
        """The consumed token of :meth:`consume_redemption`, or ``None`` when refused."""
        return (
            await self.consume_redemption(defer_id, action=action, covers=covers)
        ).token

    async def consume_redemption(
        self,
        defer_id: str,
        *,
        action: str,
        covers: Callable[[dict[str, Any]], bool],
    ) -> Redemption:
        """Consume an approved ``HITL_REQUIRED`` token for ``action``, exactly once.

        Re-checks :meth:`check_redemption`, then ``covers(approved_params)``
        (mandatory: the committing run passes the coverage check of the exact
        evaluated params it is about to seal), so a mismatched request, or a
        token that expired since it was checked, does not burn the approval.
        Only then is it spent with the ``RESOLVED -> CONSUMED``
        compare-and-swap in :meth:`_atomic_resolve`: of any number of
        concurrent callers at most one receives the token. A ``RESOLVED``
        approval is immutable (neither ``approve()`` nor ``_resolve()`` leaves
        ``RESOLVED``), so the token checked is the token consumed.

        Returns:
            ``Redemption(token, None)`` for the consumed token, else
            ``Redemption(None, refusal)``: the :meth:`check_redemption`
            refusal, ``PARAMS_NOT_COVERED`` when the approved params do not
            satisfy ``covers``, or, when another caller won the
            compare-and-swap, the state the token was left in (``CONSUMED``,
            or ``UNKNOWN_OR_EXPIRED`` once its key is gone). Every refusal
            must block execution.
        """
        checked = await self.check_redemption(defer_id, action=action)
        token = checked.token
        if token is None:
            return checked
        approved_params = token.opa_input_snapshot.get("params")
        if not isinstance(approved_params, dict) or not covers(approved_params):
            logger.warning(
                "[defer_queue] approval refused defer_id=%s: %s",
                defer_id,
                ApprovalRedemptionRefusal.PARAMS_NOT_COVERED.value,
            )
            return Redemption(None, ApprovalRedemptionRefusal.PARAMS_NOT_COVERED)
        if not await self._atomic_resolve(
            defer_id,
            expected_status="RESOLVED",
            new_status="CONSUMED",
            raise_on_error=True,
        ):
            # Another caller consumed it first (replay), or its key expired.
            after = await self.check_redemption(defer_id, action=action)
            return Redemption(
                None,
                after.refusal or ApprovalRedemptionRefusal.UNRECOGNIZED_STATE,
            )
        return Redemption(token, None)

    # ------------------------------------------------------------------
    # approve — append an approval and check quorum (Phase 2, Stream B)
    # ------------------------------------------------------------------

    async def approve(
        self,
        defer_id: str,
        record: ApprovalRecord,
    ) -> tuple[ApprovalStatus, DeferToken | None]:
        """Append an approval; resolve only when the quorum threshold is met.

        Enforces invariants via revision-based CAS:
          - Token is in PARKED or PARTIALLY_APPROVED state
          - record.approver_urn is not already present in token.approvals
          - Status becomes PARTIALLY_APPROVED while len(approvals) < required_quorum
          - Status becomes RESOLVED only when distinct approver count >= required_quorum

        PRAXIS Phase 2 Zero-Authority Parking:
          - Authority-bound tokens (upstream_permit_id is set) REFUSE all approvals
          - Returns ApprovalStatus.NOT_FOUND to fail-closed for authority-bound tokens

        Approval binding (D-H): the stored record keeps ``approver_urn`` and
        is stamped with ``approved_barrier_preview`` = the token's
        ``barrier_preview`` — what the reviewer was told the approved request
        would hit. ``consume_redemption`` and the committing run check it.

        Concurrent approval safety: Uses revision-based CAS with bounded retry (3 attempts).
        On CAS conflict, retries with 5ms exponential jitter. On retry exhaustion, returns
        CONTENTION_ABORTED.

        Args:
            defer_id: The token's defer_id.
            record: The ApprovalRecord to append.

        Returns:
            Tuple of (ApprovalStatus, updated_token_or_None).
            Status indicates: PARTIAL_QUORUM, QUORUM_REACHED, ALREADY_APPROVED,
            NOT_FOUND, or CONTENTION_ABORTED (on CAS retry exhaustion).
        """
        max_retries = 3
        base_jitter_ms = 5

        enforcing = DeploymentPosture.from_env().is_enforcing()
        if enforcing and (
            not (record.credential_id and record.credential_id.strip())
            or not (record.client_data_json and record.client_data_json.strip())
            or not (record.authenticator_data and record.authenticator_data.strip())
            or not (record.signature and record.signature.strip())
            or not (record.challenge_binding and record.challenge_binding.strip())
        ):
            logger.warning(
                "[defer_queue] Missing mandatory WebAuthn assertion fields in enforcing posture: defer_id=%s approver=%s",
                defer_id,
                record.approver_urn,
            )
            raise ValueError(
                "WebAuthn credential_id, client_data_json, authenticator_data, "
                "signature, and challenge_binding are mandatory in enforcing "
                f"postures for {record.approver_urn!r} (POAM-2026-196 / POAM-2026-210)"
            )

        requires_webauthn = (
            enforcing
            or record.auth_method.strip().upper() == "WEBAUTHN"
            or any(
                val is not None
                for val in (
                    record.client_data_json,
                    record.authenticator_data,
                    record.signature,
                    record.challenge_binding,
                )
            )
        )
        if requires_webauthn:
            try:
                verified_pre = verify_webauthn_assertion(
                    approver_urn=record.approver_urn,
                    credential_id=record.credential_id,
                    client_data_json=record.client_data_json,
                    authenticator_data=record.authenticator_data,
                    signature=record.signature,
                    challenge_binding=record.challenge_binding,
                )
                if record.client_data_hash is None:
                    object.__setattr__(
                        record, "client_data_hash", verified_pre.client_data_hash
                    )
                object.__setattr__(record, "credential_id", verified_pre.credential_id)
            except WebAuthnConfigError:
                raise
            except (WebAuthnVerificationError, ValueError) as exc:
                logger.warning(
                    "[defer_queue] WebAuthn assertion verification failed: defer_id=%s approver=%s err=%s",
                    defer_id,
                    record.approver_urn,
                    exc,
                )
                raise ValueError(
                    f"WebAuthn challenge binding verification failed for {record.approver_urn!r}: {exc}"
                ) from exc

        for attempt in range(max_retries):
            # Read current token state with revision
            token, current_status, revision = await self._read_token_with_rev(defer_id)

            if token is None:
                logger.warning(
                    "[defer_queue] approve() called for unknown defer_id=%s", defer_id
                )
                return (ApprovalStatus.NOT_FOUND, None)

            # PRAXIS Phase 2: Refuse approval for authority-bound tokens
            if token.is_authority_bound():
                logger.warning(
                    "[defer_queue] Approval REFUSED for authority-bound token: "
                    "defer_id=%s upstream_permit_id=%s. Token must expire; "
                    "re-entry requires fresh query with fresh permit.",
                    defer_id,
                    token.upstream_permit_id,
                )
                return (ApprovalStatus.NOT_FOUND, None)

            # Only approve tokens in PARKED or PARTIALLY_APPROVED state
            if current_status not in ("PARKED", "PARTIALLY_APPROVED"):
                logger.warning(
                    "[defer_queue] approve() called for already-resolved defer_id=%s status=%s",
                    defer_id,
                    current_status,
                )
                return (ApprovalStatus.NOT_FOUND, None)

            # Reject tokens past logical ZSet deadline even during hash grace TTL
            if await _is_logically_expired(getattr(self, "_redis", None), defer_id):
                logger.warning(
                    "[defer_queue] approve() refused expired defer_id=%s",
                    defer_id,
                )
                return (ApprovalStatus.NOT_FOUND, None)

            if requires_webauthn:
                try:
                    verify_webauthn_assertion(
                        approver_urn=record.approver_urn,
                        credential_id=record.credential_id,
                        client_data_json=record.client_data_json,
                        authenticator_data=record.authenticator_data,
                        signature=record.signature,
                        challenge_binding=record.challenge_binding,
                        expected_bindings=token.expected_webauthn_bindings(
                            record.approver_urn, slot=len(token.approvals)
                        ),
                    )
                except WebAuthnConfigError:
                    raise
                except (WebAuthnVerificationError, ValueError) as exc:
                    logger.warning(
                        "[defer_queue] WebAuthn challenge_binding does not match parked decision: defer_id=%s approver=%s err=%s",
                        defer_id,
                        record.approver_urn,
                        exc,
                    )
                    raise ValueError(
                        f"WebAuthn challenge binding verification failed for {record.approver_urn!r}: {exc}"
                    ) from exc

            # Separation-of-duties (POAM-2026-196, F-42): the initiator who
            # triggered the deferred action cannot approve their own token.
            initiator_urns: set[str] = set()
            if isinstance(token.initiator_urn, str) and token.initiator_urn.strip():
                initiator_urns.add(token.initiator_urn.strip())
            snap = (
                token.opa_input_snapshot
                if isinstance(token.opa_input_snapshot, dict)
                else {}
            )
            snap_init = snap.get("initiator_urn")
            if isinstance(snap_init, str) and snap_init.strip():
                initiator_urns.add(snap_init.strip())
            for _sub_key in ("params", "metadata"):
                _sub = snap.get(_sub_key)
                if isinstance(_sub, dict):
                    for _field in (
                        "initiator_urn",
                        "_initiator_urn",
                        "id1_user",
                        "user_id",
                        "actor_urn",
                        "_caller_principal",
                    ):
                        _val = _sub.get(_field)
                        if (
                            isinstance(_val, str)
                            and _val.strip()
                            and _val.strip() != "anonymous"
                        ):
                            initiator_urns.add(_val.strip())
            if record.approver_urn.strip() in initiator_urns:
                logger.warning(
                    "[defer_queue] Separation-of-duties violation: initiator %s attempted to approve defer_id=%s",
                    record.approver_urn,
                    defer_id,
                )
                raise ValueError(
                    f"Separation-of-duties violation: initiator {record.approver_urn!r} cannot approve their own deferred token"
                )

            # Check for duplicate approver across URN, principal hash, credential_id, and challenge
            if _is_duplicate_approval(token.approvals, record):
                logger.warning(
                    "[defer_queue] Duplicate approval rejected: defer_id=%s approver=%s",
                    defer_id,
                    record.approver_urn,
                )
                return (ApprovalStatus.ALREADY_APPROVED, token)

            # Append approval (in-memory mutation), bound to the barrier
            # snapshot the reviewer was shown (D-H). Server-stamped: a
            # client-supplied value is overwritten, never trusted.
            token.approvals.append(
                record.model_copy(
                    update={"approved_barrier_preview": token.barrier_preview}
                )
            )
            distinct_approvers = _distinct_approver_count(token.approvals)

            # Determine new status
            if distinct_approvers >= token.required_quorum:
                new_status = "RESOLVED"
                token.resolved_at_utc = datetime.now(tz=timezone.utc).isoformat()
                token.resolution = "ESCALATED"
                approval_status = ApprovalStatus.QUORUM_REACHED
            else:
                new_status = "PARTIALLY_APPROVED"
                approval_status = ApprovalStatus.PARTIAL_QUORUM

            # Attempt CAS update
            success, _new_rev = await self._cas_update(
                defer_id, revision, token, new_status
            )

            if success:
                # CAS succeeded — post-update cleanup
                if new_status == "RESOLVED":
                    # Remove from expiry index (idempotent, separate operation)
                    await self._redis.zrem(_EXPIRY_ZSET, defer_id)

                logger.info(
                    "[defer_queue] Approval recorded: defer_id=%s approver=%s "
                    "distinct_approvers=%d/%d status=%s correlation_id=%s",
                    defer_id,
                    record.approver_urn,
                    distinct_approvers,
                    token.required_quorum,
                    new_status,
                    token.correlation_id,
                )
                return (approval_status, token)

            # CAS conflict — retry with exponential jitter
            jitter_ms = base_jitter_ms * (2**attempt)
            logger.debug(
                "[defer_queue] approve() CAS conflict on attempt %d/%d for defer_id=%s, "
                "retrying after %dms",
                attempt + 1,
                max_retries,
                defer_id,
                jitter_ms,
            )
            await asyncio.sleep(jitter_ms / 1000.0)

        # Retry exhaustion
        logger.warning(
            "[defer_queue] approve() CAS retry exhausted for defer_id=%s approver=%s "
            "after %d attempts — returning CONTENTION_ABORTED",
            defer_id,
            record.approver_urn,
            max_retries,
        )
        return (ApprovalStatus.CONTENTION_ABORTED, None)

    # ------------------------------------------------------------------
    # get — fetch a single token by ID
    # ------------------------------------------------------------------

    async def get(self, defer_id: str) -> DeferToken | None:
        """Fetch a single token by defer_id.

        Returns None if not found (expired or never parked).
        """
        key = f"{_KEY_PREFIX}{defer_id}"
        raw = await self._redis.hget(key, "token")
        if raw is None:
            return None
        return DeferToken.model_validate_json(raw)

    # ------------------------------------------------------------------
    # get_token — inspect token and status without consuming
    # ------------------------------------------------------------------

    async def get_token(self, defer_id: str) -> DeferToken | None:
        """Inspect a DEFER token by defer_id without mutating or consuming it.

        This method is used by the polling endpoint (GET /v1/defer/{defer_id})
        to allow clients to check the status of a parked decision.

        Args:
            defer_id: The unique defer_id of the parked token.

        Returns:
            The DeferToken instance if found, None if the token does not exist
            (never parked, or already expired and removed from Redis).

        Note:
            This method does NOT mutate the token or remove it from the queue.
            To resolve a token, use resolve() or approve().
        """
        key = f"{_KEY_PREFIX}{defer_id}"
        raw = await self._redis.hget(key, "token")
        if raw is None:
            return None
        return DeferToken.model_validate_json(raw)

    # ------------------------------------------------------------------
    # list_pending — return all unresolved tokens
    # ------------------------------------------------------------------

    async def list_pending(
        self,
        limit: int = 100,
        include_expired: bool = False,
    ) -> list[DeferToken]:
        """Return pending (PARKED) tokens, ordered by expiry deadline (soonest first).

        Args:
            limit:           Maximum number of tokens to return.
            include_expired: If True, include tokens past their TTL deadline.

        Returns:
            List of DeferToken objects, soonest-expiring first.
        """
        now = time.time()
        min_ts: str | float = "-inf" if include_expired else now
        members = await self._redis.zrangebyscore(
            _EXPIRY_ZSET, min_ts, "+inf", start=0, num=limit
        )

        tokens: list[DeferToken] = []
        for defer_id in members:
            key = f"{_KEY_PREFIX}{defer_id}"
            raw = await self._redis.hget(key, "token")
            if not raw:
                continue
            status_raw = await self._redis.hget(key, "status")
            if isinstance(status_raw, str) and status_raw not in (
                "PARKED",
                "PARTIALLY_APPROVED",
            ):
                continue
            tokens.append(DeferToken.model_validate_json(raw))

        return tokens

    # ------------------------------------------------------------------
    # expire_stale — sweep and escalate tokens past their TTL
    # ------------------------------------------------------------------

    async def expire_stale(self) -> int:
        """Sweep the expiry index for tokens past their TTL and mark them EXPIRED.

        Called periodically by the SLA monitor background task.

        For tokens with ``DeferReason.EXTERNAL_HOLD``, the optional
        ``dlq_publisher`` callback (set via constructor) is invoked to route
        the expired token to the ``governance-hitl-dlq`` Pub/Sub topic. Errors
        in the publisher callback are caught and logged but do not crash the
        expiry sweep — other tokens continue to be processed.

        Returns:
            Count of tokens that were expired and escalated.
        """
        now = time.time()
        members = await self._redis.zrangebyscore(_EXPIRY_ZSET, "-inf", now)

        count = 0
        dlq_count = 0
        for defer_id in members:
            # Fetch token BEFORE resolving — needed for DLQ routing decision
            token_before = await self.get(defer_id)
            if token_before is None:
                # Hash already evicted — clean orphaned ZSet entry so it never leaks
                await self._redis.zrem(_EXPIRY_ZSET, defer_id)
                continue
            resolved = await self._resolve(defer_id, "EXPIRED")
            if resolved:
                count += 1
                logger.warning(
                    "[defer_queue] Deferral expired and auto-escalated: defer_id=%s "
                    "thread_id=%s reason=%s",
                    defer_id,
                    resolved.thread_id,
                    resolved.defer_reason.value,
                )

                # Route EXTERNAL_HOLD tokens to DLQ if publisher is configured
                if (
                    token_before is not None
                    and token_before.defer_reason == DeferReason.EXTERNAL_HOLD
                    and self._dlq_publisher is not None
                ):
                    try:
                        await self._dlq_publisher(resolved)
                        dlq_count += 1
                        logger.info(
                            "[defer_queue] EXTERNAL_HOLD token routed to DLQ: "
                            "defer_id=%s thread_id=%s",
                            defer_id,
                            resolved.thread_id,
                        )
                    except Exception as dlq_exc:
                        # Log but don't crash — other tokens should still be processed
                        logger.warning(
                            "[defer_queue] DLQ publish failed for defer_id=%s: %s "
                            "(token still marked EXPIRED)",
                            defer_id,
                            dlq_exc,
                        )

        if count:
            logger.info(
                "[defer_queue] expire_stale() swept %d stale token(s), "
                "%d routed to DLQ.",
                count,
                dlq_count,
            )
        return count


# The "Confidence-Starvation Boundary" (CAGE v0.1.0 architectural decision) is
# ``confidence.defer_floor`` in config/governance_thresholds.json, read through
# ``schemas.thresholds.get_confidence_defer_floor()`` (single source of truth).
# Execution context with confidence below it routes to DEFER rather than
# MANUAL_REVIEW. See UCA-7 in src/gateway/governance/ontology.py.


_bound_defer_queue: DeferQueue | None = None
_shared_defer_queue: DeferQueue | None = None
_shared_defer_queue_key: tuple[str, Any, Any] | None = None


def bind_defer_queue(queue: DeferQueue | None) -> None:
    """Bind or clear an explicit process-wide DeferQueue instance."""
    global _bound_defer_queue
    _bound_defer_queue = queue


def reset_shared_defer_queue() -> None:
    """Reset the lazily constructed shared DeferQueue reference without awaiting network close."""
    global _bound_defer_queue, _shared_defer_queue, _shared_defer_queue_key
    _bound_defer_queue = None
    _shared_defer_queue = None
    _shared_defer_queue_key = None


async def close_shared_defer_queue() -> None:
    """Close and clear the process-scoped shared DeferQueue Redis pool on shutdown."""
    global _shared_defer_queue, _shared_defer_queue_key
    queue = _shared_defer_queue
    _shared_defer_queue = None
    _shared_defer_queue_key = None
    if queue is not None and hasattr(queue._redis, "aclose"):
        await queue._redis.aclose()


def get_shared_defer_queue(redis_url: str | None = None) -> DeferQueue:
    """Return the process-scoped DeferQueue backed by a pooled Redis db=1 client.

    Reuses a single DeferQueue (and its cached Lua script SHA and
    BlockingConnectionPool) across calls when the Redis URL, event loop, and
    builder function remain unchanged.
    """
    global _shared_defer_queue, _shared_defer_queue_key
    if _bound_defer_queue is not None:
        return _bound_defer_queue

    from src.gateway.infrastructure import redis_client as redis_client_mod

    effective_url = (
        redis_url
        if redis_url is not None
        else os.environ.get("REDIS_URL", "redis://localhost:6379")
    )
    try:
        current_loop: Any = asyncio.get_running_loop()
        loop_closed = current_loop.is_closed()
    except RuntimeError:
        current_loop = None
        loop_closed = False

    builder = redis_client_mod.build_async_redis
    key = (effective_url, current_loop, builder)

    if _shared_defer_queue is None or _shared_defer_queue_key != key or loop_closed:
        client = builder(effective_url, db=1, socket_timeout=3.0)
        _shared_defer_queue = DeferQueue(client)
        _shared_defer_queue_key = key

    return _shared_defer_queue


@asynccontextmanager
async def open_defer_queue() -> AsyncIterator[DeferQueue]:
    """Yield the process-scoped DeferQueue on Redis ``db=1`` without closing its pool.

    The single accessor shared by the governor (which parks tokens), FTRA
    commencement checks, and the committing run (which consumes approvals),
    reusing one pooled client and cached Lua script SHA across calls.
    """
    yield get_shared_defer_queue()


# ---------------------------------------------------------------------------
# replay_evaluate — Phase 3 of the confidence-score replay flow
# ---------------------------------------------------------------------------


class ReplayResult(str, Enum):
    """Outcome of a replay_evaluate() call.

    ADMITTED:  The enriched context raised effective confidence above
               confidence.defer_floor; the token has been resolved
               with resolution="INJECTED" and removed from the DEFER queue.
    PARKED:    Effective confidence is still below the threshold; the token
               remains in Redis db=1 awaiting further hydration or escalation.
    NOT_FOUND: No token with the given defer_id exists in the queue.
    ALREADY_RESOLVED: The token is not PARKED (already injected, expired,
               partially or fully approved, or consumed). A ticket is resolved
               at most once, so the replay is refused and nothing changes.
    """

    ADMITTED = "ADMITTED"
    PARKED = "PARKED"
    NOT_FOUND = "NOT_FOUND"
    ALREADY_RESOLVED = "ALREADY_RESOLVED"
    NOT_HYDRATION_ELIGIBLE = "NOT_HYDRATION_ELIGIBLE"
    DEFER_QUEUE_UNAVAILABLE = "DEFER_QUEUE_UNAVAILABLE"


async def replay_evaluate(
    queue: DeferQueue,
    defer_id: str,
    enriched_context: dict[str, Any],
) -> ReplayResult:
    """Phase 3 — Re-evaluate a parked token against the confidence threshold.

    This is the canonical re-evaluation entry point for the three-phase
    confidence-score replay flow (CAGE v0.1.0):

      Phase 1 — PARK:    Token with confidence < confidence.defer_floor
                         is parked in Redis db=1 via DeferQueue.park().
      Phase 2 — HYDRATE: Out-of-band context enrichment raises effective
                         confidence (caller responsibility).
      Phase 3 — REPLAY:  This function.  Reads the effective confidence from
                         ``enriched_context["confidence_score"]`` and compares
                         it against confidence.defer_floor (0.70).

    Decision logic:
      - If ``enriched_context["confidence_score"] >= confidence.defer_floor``:
          Calls ``queue._resolve(defer_id, "INJECTED", injection_data=enriched_context)``
          to remove the token from the DEFER queue and returns ``ReplayResult.ADMITTED``.
      - If the effective confidence is still below the threshold:
          The token remains PARKED; returns ``ReplayResult.PARKED``.
      - If the token is not found (expired or never parked):
          Returns ``ReplayResult.NOT_FOUND``.
      - If the token is not PARKED (already resolved, under approval, or
        consumed), or another resolution wins the race:
          Returns ``ReplayResult.ALREADY_RESOLVED`` without changing it.
      - If the token's ``defer_reason`` is not eligible for automated context
        hydration (e.g. ``HITL_REQUIRED``, ``IRREVERSIBLE_TERMINAL``,
        ``EXTERNAL_HOLD``, ``WARRANT_INELIGIBLE``):
          Returns ``ReplayResult.NOT_HYDRATION_ELIGIBLE`` without changing it.

    PRAXIS Phase 2 Zero-Authority Parking:
      - Authority-bound tokens (upstream_permit_id is set) REFUSE injection
      - Returns ``ReplayResult.NOT_FOUND`` to fail-closed for authority-bound tokens

    Args:
        queue:            A ``DeferQueue`` instance connected to Redis db=1.
        defer_id:         The ``defer_id`` of the parked token to re-evaluate.
        enriched_context: Dict produced by the hydration step.  Must contain
                          ``"confidence_score"`` (float in [0, 1]).  Any
                          additional fields are stored as injection_data on
                          the resolved token for audit purposes.

    Returns:
        A ``ReplayResult`` enum member indicating the outcome.

    ISO 42001 mapping: A.8.4 (AI System Operation Controls) — changed-condition
    replay is a formal re-entry point that prevents indefinite parking of tokens
    whose context has been enriched by automated data-hydration loops.
    """
    try:
        token, status, _rev = await queue._read_token_with_rev(defer_id)
    except Exception as exc:
        logger.error(
            "[replay_evaluate] DeferQueue read failed for defer_id=%s: %s",
            defer_id,
            exc,
        )
        return ReplayResult.DEFER_QUEUE_UNAVAILABLE
    if token is None:
        logger.warning(
            "[replay_evaluate] Deferral not found for defer_id=%s — returning NOT_FOUND.",
            defer_id,
        )
        return ReplayResult.NOT_FOUND

    if status not in _RESOLVABLE_FROM["INJECTED"]:
        logger.warning(
            "[replay_evaluate] Injection REFUSED for defer_id=%s: status=%s "
            "(a deferral ticket is resolved at most once).",
            defer_id,
            status,
        )
        return ReplayResult.ALREADY_RESOLVED

    # PRAXIS Phase 2: Refuse injection for authority-bound tokens
    if token.is_authority_bound():
        logger.warning(
            "[replay_evaluate] Context injection REFUSED for authority-bound token: "
            "defer_id=%s upstream_permit_id=%s. Authority-bound tokens are strictly "
            "immutable after parking and must expire naturally.",
            defer_id,
            token.upstream_permit_id,
        )
        return ReplayResult.NOT_FOUND

    # KG-11: Refuse injection for tokens past logical ZSet expiry
    if await _is_logically_expired(getattr(queue, "_redis", None), defer_id):
        logger.warning(
            "[replay_evaluate] Injection REFUSED for expired defer_id=%s",
            defer_id,
        )
        return ReplayResult.NOT_FOUND

    # KG-03 / F-39: Restrict automated hydration strictly to confidence/context-starvation reasons,
    # or EXTERNAL_VALIDATION accompanied by explicit ADMITTED normative validation.
    is_hydration_eligible = token.defer_reason in _HYDRATION_ELIGIBLE_REASONS or (
        token.defer_reason == DeferReason.EXTERNAL_VALIDATION
        and enriched_context.get("external_validation") == "ADMITTED"
    )
    if not is_hydration_eligible:
        logger.warning(
            "[replay_evaluate] Context injection REFUSED for non-hydration defer_reason=%s "
            "on defer_id=%s",
            token.defer_reason.value,
            defer_id,
        )
        return ReplayResult.NOT_HYDRATION_ELIGIBLE

    raw_confidence = (
        enriched_context["confidence_score"]
        if "confidence_score" in enriched_context
        else (token.confidence_score if token.confidence_score is not None else 0.0)
    )
    if isinstance(raw_confidence, bool) or not isinstance(raw_confidence, (int, float)):
        raise ValueError(
            f"Invalid confidence_score {raw_confidence!r}: expected finite float in [0.0, 1.0]"
        )
    effective_confidence: float = float(raw_confidence)
    if (
        not math.isfinite(effective_confidence)
        or effective_confidence < 0.0
        or effective_confidence > 1.0
    ):
        raise ValueError(
            f"Invalid confidence_score {raw_confidence!r}: expected finite float in [0.0, 1.0]"
        )

    from src.gateway.governance.schemas.thresholds import get_confidence_defer_floor

    defer_floor = get_confidence_defer_floor()
    if effective_confidence >= defer_floor:
        try:
            resolved = await queue._resolve(
                defer_id, "INJECTED", injection_data=enriched_context
            )
        except Exception as exc:
            logger.error(
                "[replay_evaluate] DeferQueue resolve failed for defer_id=%s: %s",
                defer_id,
                exc,
            )
            return ReplayResult.DEFER_QUEUE_UNAVAILABLE
        if resolved is None:
            # Lost the race to another resolution (or the token vanished).
            return ReplayResult.ALREADY_RESOLVED
        logger.info(
            "[replay_evaluate] Deferral ADMITTED: defer_id=%s effective_confidence=%.3f "
            "threshold=%.2f",
            defer_id,
            effective_confidence,
            defer_floor,
        )
        return ReplayResult.ADMITTED

    logger.info(
        "[replay_evaluate] Deferral remains PARKED: defer_id=%s effective_confidence=%.3f "
        "threshold=%.2f",
        defer_id,
        effective_confidence,
        defer_floor,
    )
    return ReplayResult.PARKED
