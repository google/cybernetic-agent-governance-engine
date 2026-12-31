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

import json
import logging
import os
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, NoReturn

from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

if TYPE_CHECKING:
    from src.gateway.governance.defer_queue import DeferReason, DeferToken

from src.gateway.governance import routing_seal
from src.gateway.governance.agent_confidence import reported_confidence
from src.gateway.governance.classification_engine import ClassificationResult
from src.gateway.governance.constants import ControlRegistry, GovernanceControl
from src.gateway.governance.contracts import (
    EvaluatedParamSpecMap,
    GovernanceTierFailure,
    RefusalReceipt,
    Violation,
    ViolationKind,
)
from src.gateway.governance.decisions import GovernanceDecision
from src.gateway.governance.dependency_slice import freeze_dependency_slice
from src.gateway.governance.governor.errors import GovernanceDeferred, GovernanceError
from src.gateway.governance.governor.metrics import governor_metrics
from src.gateway.governance.refusal_projection import (
    REFUSAL_ENVELOPE_EXCLUDED_KEYS,
    compute_refusal_params_hash,
    project_evaluated_params,
)
from src.gateway.governance.seams.quarantine import QuarantineTriggerReason
from src.gateway.governance.warrant.reliance import RelianceRecord, reliance_evidence
from src.gateway.server.workload_identity import current_client_identity

#: Explicit kernel violation codes that warrant out-of-band workload quarantine
#: when ``CAGE_ENABLE_AUTO_QUARANTINE=true`` (POAM-2026-233). Domain barrier
#: tiers declare ``Violation.quarantine_trigger`` structurally; unmapped HARD
#: refusals (e.g. OPA_DENY, parameter validation, or future FTRA/RECON codes)
#: never inherit quarantine via string prefixes or catch-all defaults.
_QUARANTINE_TRIGGER_BY_CODE: Mapping[str, QuarantineTriggerReason] = {
    "FTRA_UNCONTAINABLE_TERMINAL": QuarantineTriggerReason.FTRA_UNCONTAINABLE_TERMINAL,
    "RECONCILIATION_STATE_DRIFT": QuarantineTriggerReason.RECONCILIATION_STATE_DRIFT,
    "RECONCILIATION_DISCREPANCY_FENCE": QuarantineTriggerReason.RECONCILIATION_STATE_DRIFT,
    "SANDBOX_ESCAPE_ATTEMPT": QuarantineTriggerReason.SANDBOX_ESCAPE_ATTEMPT,
    "CBF_BARRIER_VIOLATED": QuarantineTriggerReason.CRITICAL_CBF_BREACH,
}

logger = logging.getLogger(__name__)
tracer = trace.get_tracer(__name__)
OBSERVATION_OUTPUT = "observation.output"


def resolve_thread_id(params: dict[str, Any]) -> str:
    """Resolve non-empty correlation thread_id from params (thread_id -> idempotency_key)."""
    raw_thread = params.get("thread_id")
    if raw_thread is not None and raw_thread != "":
        return str(raw_thread)
    raw_idem = params.get("idempotency_key")
    if raw_idem is not None and raw_idem != "":
        return str(raw_idem)
    return "unknown"


def build_refusal_receipt(
    action: str,
    params: dict[str, Any],
    violations: list[Violation],
    tier_failures: list[GovernanceTierFailure],
    *,
    violated_tier_default: str = "SYMBOLIC_GOVERNOR",
    reliance: Sequence[RelianceRecord] = (),
    evaluated_param_specs: EvaluatedParamSpecMap | None = None,
    evaluated_stages: Sequence[tuple[str, str]] = (),
    skipped_stages: Sequence[str] = (),
) -> RefusalReceipt:
    thread_id = resolve_thread_id(params)
    policy_violations = [
        v for v in violations if v.kind != ViolationKind.INFRASTRUCTURE
    ]
    effective_violations = policy_violations or violations
    infra_only_codes = {
        v.code for v in violations if v.kind == ViolationKind.INFRASTRUCTURE
    } - {v.code for v in policy_violations}
    policy_tier_failures = [
        tf for tf in tier_failures if tf.control_id not in infra_only_codes
    ]
    effective_tier_failures = (
        policy_tier_failures if policy_violations else tier_failures
    )
    _first_tf = effective_tier_failures[0] if effective_tier_failures else None

    violated_rule = (
        "Multiple violations"
        if len(effective_violations) > 1
        else (
            _error_message(effective_violations[0])
            if effective_violations
            else "Unknown violation"
        )
    )

    # Generate standing at refusal
    standing_at_refusal = {
        "is_compliant": False,
        "failures": [
            {
                "tier": tf.tier,
                "control_id": tf.control_id,
                "rule_description": tf.rule_description,
                "governing_state": tf.governing_state,
                "protected_consequence": tf.protected_consequence,
            }
            for tf in effective_tier_failures
        ],
    }

    stripped_params = {
        k: v for k, v in params.items() if k not in REFUSAL_ENVELOPE_EXCLUDED_KEYS
    }
    resolved_tier = (
        _first_tf.tier
        if _first_tf
        else (
            effective_violations[0].tier
            if effective_violations and effective_violations[0].tier
            else violated_tier_default
        )
    )
    return RefusalReceipt(
        thread_id=thread_id,
        action=action,
        violated_tier=resolved_tier,
        violated_rule=violated_rule,
        standing_at_refusal=standing_at_refusal,
        schema_version="v5",
        params_hash=compute_refusal_params_hash(action, stripped_params),
        evaluated_params=project_evaluated_params(
            evaluated_param_specs, action, stripped_params
        ),
        # Content-tier only: retained in-memory for offline DRY_RUN evaluation
        # and omitted by RefusalReceipt.to_worm_dict() on the WORM write path.
        attempted_params=stripped_params,
        standing_snapshot=_first_tf.governing_state if _first_tf else {},
        control_id=_first_tf.control_id if _first_tf else "",
        protected_consequence=_first_tf.protected_consequence if _first_tf else "",
        # Contract: a string naming the tiers that held the action back.
        non_formation_proof=",".join(tf.tier for tf in effective_tier_failures),
        tier_failures=tuple(effective_tier_failures),
        reliance=tuple(reliance_evidence(reliance)),
        evaluated_stages=tuple(
            (str(stage), str(outcome)) for stage, outcome in evaluated_stages
        ),
        skipped_stages=tuple(str(stage) for stage in skipped_stages),
    )


async def publish_refusal(receipt: RefusalReceipt) -> None:
    """Hash-chain the WORM retention-tier refusal projection into the evidence stream.

    When ``EVIDENCE_CHAIN_BLOCKING=true`` (the default), commits via
    ``ingest_sync()`` and raises :class:`EvidenceChainUnavailableError` after
    logging at ERROR and incrementing
    ``cage_governance_evidence_publish_failures_total{kind="refusal"}``, even
    when ``sink._redis is None``. When ``EVIDENCE_CHAIN_BLOCKING=false``, the
    failure is logged and counted without blocking the refusal.
    """
    from src.gateway.governance.evidence.stream import (
        commit_decision_evidence,
        get_evidence_sink,
        is_evidence_chain_blocking,
    )

    try:
        sink = get_evidence_sink()
        if hasattr(receipt, "to_worm_dict"):
            worm_receipt = receipt.to_worm_dict()
        elif hasattr(receipt, "to_dict"):
            worm_receipt = {
                k: v for k, v in receipt.to_dict().items() if k != "attempted_params"
            }
        else:
            worm_receipt = {
                k: v for k, v in vars(receipt).items() if k != "attempted_params"
            }
        event = {
            "type": "GOVERNANCE_REFUSAL",
            "controlId": receipt.control_id
            or GovernanceControl.AGENTIC_SCOPE_STATEMENT.value,
            "receipt": worm_receipt,
        }
        await commit_decision_evidence(
            event,
            label="GOVERNANCE_REFUSAL",
            sink=sink,
            sentinel_unset=False,
        )
    except Exception as exc:
        logger.error("Failed to publish refusal receipt: %s", exc)
        governor_metrics().evidence_publish_failure("refusal")
        if is_evidence_chain_blocking():
            raise


async def publish_settlement(
    *,
    seal: str,
    executed: bool,
    commits: Sequence[Any],
    failures: Sequence[Violation],
) -> None:
    """Publish a ``GOVERNANCE_SETTLEMENT`` record when phase-2 commits settle."""
    from src.gateway.governance.evidence.stream import get_evidence_sink

    try:
        sink = get_evidence_sink()
        has_redis = getattr(sink, "_redis", None) is not None
        if not has_redis and not getattr(sink, "is_running", False):
            return
        event: dict[str, Any] = {
            "type": "GOVERNANCE_SETTLEMENT",
            "schema_version": 1,
            "controlId": GovernanceControl.AGENTIC_SCOPE_STATEMENT.value,
            "seal_ref": routing_seal.seal_digest(seal),
            "executed": bool(executed),
            "commit_count": len(commits),
            "tiers": [c.stage.name for c in commits],
            "debit_ids": [
                str(c.receipt.token)
                for c in commits
                if getattr(c.receipt, "token", None)
            ],
            "status": "FAILED"
            if failures
            else ("CONFIRMED" if executed else "ROLLED_BACK"),
            "failures": [
                f.to_dict() if isinstance(f, Violation) else f for f in failures
            ],
            "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
        }
        msg_id = await sink.ingest(event)
        if has_redis and msg_id is None:
            governor_metrics().evidence_publish_failure("settlement")
    except Exception as exc:
        logger.error("Failed to publish settlement record: %s", exc)
        governor_metrics().evidence_publish_failure("settlement")


async def issue_seal(
    action: str,
    params: dict[str, Any],
    *,
    path: str,
    reliance: Sequence[RelianceRecord] = (),
    decision_context: Mapping[str, Any] | None = None,
) -> str:
    """Mint the routing seal, committing ``reliance`` and ``decision_context`` into its evidence record.

    The reliance records and stage coverage context are those of the clean run
    being sealed, so the evidence record cannot drift from what the stages saw.
    """
    with tracer.start_as_current_span("cage.routing_seal") as seal_span:
        seal = await routing_seal.generate_seal_with_evidence(
            action,
            params,
            reliance=reliance_evidence(reliance),
            decision_context=decision_context,
        )
        seal_span.set_attribute("cage.seal_issued", True)
        seal_span.set_attribute("cage.seal_path", path)
        return seal


def _reason_from_classification(classification_meta: dict[str, Any]) -> "DeferReason":
    """The ``DeferReason`` for a classifier DEFER, by exact reason match.

    Raises:
        ValueError: The classification reason is not one the classifier
            emits with DEFER; parking it under a guessed reason would
            misstate why the request was held.
    """
    from src.gateway.governance.classification_engine import (
        REASON_CONFIDENCE_BELOW_THRESHOLD,
        REASON_RELIANCE_INELIGIBLE,
    )
    from src.gateway.governance.defer_queue import DeferReason

    by_reason = {
        REASON_CONFIDENCE_BELOW_THRESHOLD: DeferReason.CONFIDENCE_BELOW_THRESHOLD,
        REASON_RELIANCE_INELIGIBLE: DeferReason.WARRANT_INELIGIBLE,
    }
    reason = classification_meta.get("classification_reason")
    if reason not in by_reason:
        raise ValueError(f"no DeferReason for classification reason {reason!r}")
    return by_reason[reason]


def _resolve_deferral_control_id(
    defer_reason: "DeferReason", violations: Sequence[Any] = ()
) -> str:
    """Resolve the canonical ``GovernanceControl`` ID for a deferral event."""
    from src.gateway.governance.defer_queue import DeferReason

    for v in violations:
        msg = (
            v.message
            if isinstance(v, Violation)
            else (v.get("message", "") if isinstance(v, dict) else str(v))
        )
        m = _CONTROL_ID_RE.match(msg)
        if m:
            return m.group(1)
    by_reason = {
        DeferReason.CONFIDENCE_BELOW_THRESHOLD: (
            GovernanceControl.AGENT_CONFIDENCE_THRESHOLD.value
        ),
        DeferReason.WARRANT_INELIGIBLE: (
            GovernanceControl.AGENT_CONFIDENCE_THRESHOLD.value
        ),
        DeferReason.HITL_REQUIRED: GovernanceControl.OPA_POLICY_ENFORCEMENT.value,
        DeferReason.FTRA_IRREVERSIBLE_TERMINAL: (
            GovernanceControl.FTRA_REACHABILITY_GATE.value
        ),
    }
    return by_reason.get(defer_reason, GovernanceControl.AGENTIC_SCOPE_STATEMENT.value)


async def _park_defer_context(
    action: str,
    params: dict[str, Any] | None,
    metadata: dict[str, Any] | None,
    thread_id: str | None,
    confidence: float,
    classification_meta: dict[str, Any],
    violations: list[Violation],
    *,
    defer_reason: "DeferReason | None" = None,
    reliance: Sequence[RelianceRecord] = (),
    dependency_slice: Mapping[str, Any] | None = None,
) -> tuple[str, bool]:
    """Park a DeferToken and return ``(defer_id, persisted)``.

    ``persisted`` is False when the queue was unreachable: the id then names
    no stored token, so nothing can approve or resume it.

    The token's snapshot carries the decision's warrant ``reliance`` records,
    and the token (parked or not) is published to the evidence chain as a
    ``GOVERNANCE_DEFERRAL`` event, so a deferral leaves the same trail as a
    sealed ALLOW (Refusals Are Primary Evidence).
    """
    from src.gateway.governance.defer_queue import DeferToken, open_defer_queue
    from src.gateway.server.workload_identity import current_client_identity

    effective_thread_id = thread_id or str(uuid.uuid4())
    # F-44 (POAM-2026-196): Resolve initiator_urn from verified transport mTLS
    # caller identity FIRST so caller-supplied params/metadata can never override
    # or spoof the authenticated workload identity. Fall back to params/metadata
    # only for direct in-process evaluations with no transport caller context.
    initiator_urn: str | None = None
    _caller = current_client_identity()
    if isinstance(_caller, str) and _caller.strip():
        initiator_urn = _caller.strip()
    if not initiator_urn:
        for _mapping in (params or {}, metadata or {}):
            if isinstance(_mapping, dict):
                for _key in (
                    "initiator_urn",
                    "_initiator_urn",
                    "id1_user",
                    "user_id",
                    "actor_urn",
                    "_caller_principal",
                ):
                    _val = _mapping.get(_key)
                    if (
                        isinstance(_val, str)
                        and _val.strip()
                        and _val.strip() != "anonymous"
                    ):
                        initiator_urn = _val.strip()
                        break
            if initiator_urn:
                break

    opa_input_snapshot = {
        "action": action,
        "params": params or {},
        "metadata": metadata or {},
        "initiator_urn": initiator_urn,
        "violations": [
            v.to_dict() if isinstance(v, Violation) else v for v in violations
        ],
        "classification_reason": classification_meta.get("classification_reason", ""),
        # What the reviewer was told the approved request would hit (Phase-2 preview).
        "barrier_preview": classification_meta.get("barrier_preview"),
        "barrier_preview_violations": classification_meta.get(
            "barrier_preview_violations", []
        ),
        # Re-verified clamped params that would leave only the approval to give.
        "narrow_hint": classification_meta.get("narrow_hint"),
    }
    if reliance:
        opa_input_snapshot["reliance"] = reliance_evidence(reliance)
    if dependency_slice:
        opa_input_snapshot["dependency_slice"] = freeze_dependency_slice(
            dependency_slice
        )

    token = DeferToken(
        thread_id=effective_thread_id,
        defer_reason=defer_reason or _reason_from_classification(classification_meta),
        opa_input_snapshot=opa_input_snapshot,
        confidence_score=min(max(confidence, 0.0), 1.0),
        aarm_vector="AARM-V7",
        initiator_urn=initiator_urn,
    )

    try:
        async with open_defer_queue() as queue:
            defer_id, persisted = await queue.park(token), True
    except Exception as exc:
        logger.error(
            "DeferQueue park failed (%s) — token NOT persisted; nothing can "
            "approve or resume it. action=%s thread_id=%s",
            exc,
            action,
            effective_thread_id,
        )
        defer_id, persisted = token.defer_id, False
    try:
        await publish_deferral(token, persisted=persisted)
    except Exception:
        if persisted:
            try:
                async with open_defer_queue() as queue:
                    await queue._redis.delete(f"DEFER:{defer_id}")
                    await queue._redis.zrem("DEFER:expiry_index", defer_id)
            except Exception:
                pass
        raise
    return defer_id, persisted


def deferral_event(token: "DeferToken", *, persisted: bool) -> dict[str, Any]:
    """The ``GOVERNANCE_DEFERRAL`` evidence event for a parked (or unparked) token.

    Carries what the reviewer is shown (the token's snapshot, including any
    warrant ``reliance`` records) so the hash-chained record is as complete as
    the evidence record a seal commits to. ``params_hash`` uses the seal's
    canonical recipe; it is ``None`` for params that recipe cannot represent.
    """
    snapshot = token.opa_input_snapshot
    action = str(snapshot.get("action", ""))
    params = snapshot.get("params")
    violations = list(snapshot.get("violations", []))
    try:
        params_hash: str | None = routing_seal.compute_action_hash(
            action, params if isinstance(params, dict) else {}
        )
    except routing_seal.SealCanonicalizationError:
        params_hash = None
    event: dict[str, Any] = {
        "type": "GOVERNANCE_DEFERRAL",
        "controlId": _resolve_deferral_control_id(token.defer_reason, violations),
        "defer_id": token.defer_id,
        "persisted": persisted,
        "defer_reason": token.defer_reason.value,
        "thread_id": token.thread_id,
        "action": action,
        "params_hash": params_hash,
        "classification_reason": str(snapshot.get("classification_reason", "")),
        "violations": violations,
        "barrier_preview": snapshot.get("barrier_preview"),
        "required_quorum": token.required_quorum,
        "deferred_at_utc": token.deferred_at_utc,
        "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
    }
    if token.initiator_urn:
        event["initiator_urn"] = token.initiator_urn
    reliance = snapshot.get("reliance")
    if reliance:
        event["reliance"] = reliance
    from src.gateway.governance.jurisdiction.catalog import (
        current_jurisdiction_disclosure,
    )

    disclosure = current_jurisdiction_disclosure()
    if disclosure is not None:
        event["jurisdiction_disclosure"] = disclosure
    return event


async def publish_deferral(token: "DeferToken", *, persisted: bool) -> None:
    """Hash-chain the deferral into the evidence stream.

    When ``EVIDENCE_CHAIN_BLOCKING=true`` (the default), commits via
    ``ingest_sync()`` and raises :class:`EvidenceChainUnavailableError` after
    logging at ERROR and incrementing
    ``cage_governance_evidence_publish_failures_total{kind="deferral"}``, so
    no un-chained deferral decision or token is returned. When
    ``EVIDENCE_CHAIN_BLOCKING=false``, the failure is logged and counted
    without blocking the deferral.
    """
    from src.gateway.governance.evidence.stream import (
        commit_decision_evidence,
        get_evidence_sink,
        is_evidence_chain_blocking,
    )

    try:
        sink = get_evidence_sink()
        await commit_decision_evidence(
            deferral_event(token, persisted=persisted),
            label="GOVERNANCE_DEFERRAL",
            sink=sink,
            sentinel_unset=False,
        )
    except Exception as exc:
        logger.error("Failed to publish deferral evidence: %s", exc)
        governor_metrics().evidence_publish_failure("deferral")
        if is_evidence_chain_blocking():
            raise


def post_hitl_deferral_event(
    action: str,
    params: dict[str, Any],
    violations: Sequence[Violation],
    *,
    approval_id: str,
    thread_id: str | None,
    defer_reason: "DeferReason",
    classification_reason: str,
    barrier_preview: str | None,
    reliance: Sequence[RelianceRecord],
) -> dict[str, Any]:
    """The ``GOVERNANCE_DEFERRAL`` event for a deferred post-approval run.

    Names the approval token (``defer_id``) as the record that stays
    resolvable: no new token is parked, because the deferral asks no human
    anything new. ``approval_retained`` records that the approval was not
    spent; ``reliance`` carries the warrant state the failed attempt saw.
    """
    try:
        params_hash: str | None = routing_seal.compute_action_hash(action, params)
    except routing_seal.SealCanonicalizationError:
        params_hash = None
    now = datetime.now(tz=timezone.utc).isoformat()
    event: dict[str, Any] = {
        "type": "GOVERNANCE_DEFERRAL",
        "controlId": _resolve_deferral_control_id(defer_reason, violations),
        "defer_id": approval_id,
        "persisted": True,
        "approval_retained": True,
        "profile": "POST_HITL",
        "defer_reason": defer_reason.value,
        "thread_id": thread_id,
        "action": action,
        "params_hash": params_hash,
        "classification_reason": classification_reason,
        "violations": [
            v.to_dict() if isinstance(v, Violation) else v for v in violations
        ],
        "barrier_preview": barrier_preview,
        "deferred_at_utc": now,
        "timestamp_utc": now,
    }
    if reliance:
        event["reliance"] = reliance_evidence(reliance)
    from src.gateway.governance.jurisdiction.catalog import (
        current_jurisdiction_disclosure,
    )

    disclosure = current_jurisdiction_disclosure()
    if disclosure is not None:
        event["jurisdiction_disclosure"] = disclosure
    return event


async def handle_post_hitl_defer(
    action: str,
    params: dict[str, Any],
    violations: list[Violation],
    classification_meta: dict[str, Any],
    *,
    approval_id: str,
    thread_id: str | None,
    barrier_preview: str | None,
    reliance: Sequence[RelianceRecord] = (),
) -> NoReturn:
    """DEFER a post-approval committing run, leaving its approval unspent.

    Nothing was sealed and every phase-2 commit was rolled back. Under
    ``EVIDENCE_CHAIN_BLOCKING=true`` (default), the deferral is committed
    synchronously via ``ingest_sync()`` before :class:`GovernanceDeferred` is
    raised naming the approval that stays redeemable.
    """
    from src.gateway.governance.evidence.stream import (
        commit_decision_evidence,
        get_evidence_sink,
        is_evidence_chain_blocking,
    )

    span = trace.get_current_span()
    defer_reason = _reason_from_classification(classification_meta)
    classification_reason = str(classification_meta.get("classification_reason", ""))
    try:
        sink = get_evidence_sink()
        await commit_decision_evidence(
            post_hitl_deferral_event(
                action,
                params,
                violations,
                approval_id=approval_id,
                thread_id=thread_id,
                defer_reason=defer_reason,
                classification_reason=classification_reason,
                barrier_preview=barrier_preview,
                reliance=reliance,
            ),
            label="GOVERNANCE_DEFERRAL",
            sink=sink,
            sentinel_unset=False,
        )
    except Exception as exc:
        logger.error("Failed to publish post-approval deferral evidence: %s", exc)
        governor_metrics().evidence_publish_failure("deferral")
        if is_evidence_chain_blocking():
            raise
    span.set_attribute("cage.verdict", GovernanceDecision.DEFER)
    span.set_attribute("cage.defer_token", approval_id)
    span.set_attribute("cage.approval_retained", True)
    span.set_attribute(OBSERVATION_OUTPUT, GovernanceDecision.DEFER)
    span.set_status(Status(StatusCode.OK))
    logger.info(
        "🕒 post-approval DEFER: action=%s reason=%s approval=%s retained",
        action,
        defer_reason.value,
        approval_id,
    )
    findings = [f"[{v.code}] {v.message}" for v in violations]
    raise GovernanceDeferred(
        f"[{defer_reason.value}] post-approval run deferred; approval "
        f"{approval_id!r} is retained and redeems once the deferral clears: "
        + "; ".join(findings),
        defer_reason=defer_reason.value,
        deferred_id=approval_id,
        reliance=reliance_evidence(reliance) if reliance else [],
        violations=findings,
    )


def _defer_ttl_fields() -> dict[str, Any]:
    """Return authoritative ``ttl_seconds`` and RFC 3339 ``defer_expires_at`` from ``DeferQueue``."""
    from src.gateway.governance.defer_queue import _DEFAULT_TTL

    ttl_s = int(_DEFAULT_TTL)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_s)
    return {
        "ttl_seconds": ttl_s,
        "defer_expires_at": expires_at.isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        ),
    }


async def handle_require_approval(
    action: str,
    params: dict[str, Any],
    violations: list[Violation],
    tier_failures: list[GovernanceTierFailure],
    classification_meta: dict[str, Any],
    latency_ms: float = 0.0,
    *,
    reliance: Sequence[RelianceRecord] = (),
    dependency_slice: Mapping[str, Any] | None = None,
    emit_side_effects: bool = True,
) -> dict[str, Any]:
    """Park the pending approval in the gateway's DeferQueue; mint no seal.

    The returned ``deferred_id`` names the ``HITL_REQUIRED`` token operators
    approve (``DeferQueue.approve``) and the committing run consumes. It is
    ``None`` when the token could not be persisted: such a request can never
    be approved, so the caller must treat it as refused.

    ``violations`` include what the phase-2 barriers reported when previewed
    (never committed) before approval, and ``classification_meta`` carries
    ``barrier_preview`` (``PASS``/``FAIL``) with ``barrier_preview_violations``
    so the reviewer sees, e.g., that the trade would breach the daily cap. A
    HARD preview never reaches here: it is classified DENY first.

    ``narrowed_params`` is the advisory clamp from ``classification_meta``'s
    ``narrow_hint`` (``None`` without one): params a DRY_RUN found to clear
    every barrier, leaving only the approval to give. An approval may cover
    them because an approved trade may shrink; the committing run
    re-verifies whatever is executed.
    """
    from src.gateway.governance.defer_queue import DeferReason

    span = trace.get_current_span()
    if emit_side_effects:
        defer_id, persisted = await _park_defer_context(
            action=action,
            params=params,
            metadata={"action": action, "params": params},
            thread_id=params.get("thread_id"),
            confidence=reported_confidence(params),
            classification_meta=classification_meta,
            violations=violations,
            defer_reason=DeferReason.HITL_REQUIRED,
            reliance=reliance,
            dependency_slice=dependency_slice,
        )
        deferred_id = defer_id if persisted else None
    else:
        deferred_id = None
    span.set_attribute("cage.verdict", GovernanceDecision.REQUIRE_APPROVAL)
    span.set_attribute("cage.deferred_id", deferred_id or "")
    span.set_attribute(OBSERVATION_OUTPUT, GovernanceDecision.REQUIRE_APPROVAL)
    span.set_status(Status(StatusCode.OK))
    logger.info(
        "🔶 handle_require_approval REQUIRE_APPROVAL: action=%s reason=%s deferred_id=%s (%.1fms)",
        action,
        classification_meta.get("classification_reason", ""),
        deferred_id,
        latency_ms,
    )
    return {
        "verdict": GovernanceDecision.REQUIRE_APPROVAL,
        "violations": violations,
        "deferred_id": deferred_id,
        "latency_ms": latency_ms,
        "classification_reason": classification_meta.get("classification_reason", ""),
        "classification_meta": classification_meta,
        "narrowed_params": (classification_meta.get("narrow_hint") or {}).get(
            "narrowed_params"
        ),
        **(_defer_ttl_fields() if deferred_id else {}),
        **_reliance_field(reliance),
    }


async def handle_defer(
    action: str,
    params: dict[str, Any],
    violations: list[Violation],
    tier_failures: list[GovernanceTierFailure],
    classification_meta: dict[str, Any],
    latency_ms: float = 0.0,
    *,
    reliance: Sequence[RelianceRecord] = (),
    dependency_slice: Mapping[str, Any] | None = None,
    emit_side_effects: bool = True,
) -> dict[str, Any]:
    span = trace.get_current_span()
    defer_reason = _reason_from_classification(classification_meta)
    defer_metadata = {
        "cbf_violation": any(
            isinstance(v, Violation) and v.tier.lower() == "cbf" for v in violations
        ),
        "opa_decision": classification_meta.get("opa_decision"),
        "policy_ambiguous": classification_meta.get("policy_ambiguous", False),
        "params": params,
        "action": action,
    }
    if emit_side_effects:
        defer_id, persisted = await _park_defer_context(
            action=action,
            params=params,
            metadata=defer_metadata,
            thread_id=params.get("thread_id"),
            confidence=reported_confidence(params),
            classification_meta=classification_meta,
            violations=violations,
            defer_reason=defer_reason,
            reliance=reliance,
            dependency_slice=dependency_slice,
        )
        defer_token: str | None = defer_id if persisted else None
    else:
        defer_token = f"preview-{uuid.uuid4()}"

    span.set_attribute("cage.verdict", GovernanceDecision.DEFER)
    span.set_attribute("cage.defer_token", defer_token or "")
    span.set_attribute(OBSERVATION_OUTPUT, GovernanceDecision.DEFER)
    span.set_status(Status(StatusCode.OK))
    logger.info(
        "🕒 handle_defer DEFER: action=%s reason=%s (%.1fms)",
        action,
        classification_meta.get("classification_reason", ""),
        latency_ms,
    )

    agent_id = current_client_identity() or ""
    return {
        "verdict": GovernanceDecision.DEFER,
        "violations": violations,
        "latency_ms": latency_ms,
        "classification_meta": classification_meta,
        "defer_reason": defer_reason.value,
        "defer_token": defer_token,
        "deferrable": classification_meta.get("deferrable", True),
        "retry_after_seconds": 300,
        "agent_id": agent_id,
        **(_defer_ttl_fields() if defer_token else {}),
        **_reliance_field(reliance),
    }


def _reliance_field(reliance: Sequence[RelianceRecord]) -> dict[str, Any]:
    """``{"reliance": [...]}`` for a verdict response, or ``{}`` without records."""
    return {"reliance": reliance_evidence(reliance)} if reliance else {}


def handle_narrow(
    action: str,
    original_params: dict[str, Any],
    narrowed_params: dict[str, Any],
    *,
    violations: list[Violation],
    classification_meta: dict[str, Any],
    latency_ms: float = 0.0,
) -> dict[str, Any]:
    """Build the NARROW-candidate response for params that were re-verified.

    ``SymbolicGovernor.validate_action`` re-runs the DRY_RUN profile (phase-2
    stages through ``preview()``) on the narrower's proposal before calling
    this; nothing is committed and no seal is minted. ``narrowed_params`` is
    echoed back as given (never re-read from ``classification_meta``) so the
    response names exactly the params that were re-verified. Executing them
    is a separate committing run that governs them again.
    """
    span = trace.get_current_span()
    narrowing_reason = classification_meta.get(
        "narrowing_reason", "Constraints applied"
    )
    constraints_applied = classification_meta.get("constraints_applied", {})

    span.set_attribute("cage.verdict", GovernanceDecision.NARROW)
    span.set_attribute("cage.governance.narrowed", True)
    span.set_attribute(
        "cage.governance.constraints_applied", json.dumps(constraints_applied)[:500]
    )
    span.set_attribute(OBSERVATION_OUTPUT, GovernanceDecision.NARROW)
    span.set_status(Status(StatusCode.OK))
    logger.info(
        "📐 handle_narrow NARROW: action=%s reason=%s constraints=%s (%.1fms)",
        action,
        narrowing_reason,
        constraints_applied,
        latency_ms,
    )
    agent_id = current_client_identity() or ""

    return {
        "verdict": GovernanceDecision.NARROW,
        "violations": violations,
        "latency_ms": latency_ms,
        "agent_id": agent_id,
        "classification_meta": {
            **classification_meta,
            "narrowed_params": narrowed_params,
        },
        "original_params": original_params,
        "narrowed_params": narrowed_params,
        "narrowing_reason": narrowing_reason,
        "constraints_applied": constraints_applied,
        "execution_allowed": True,
    }


async def handle_deny(
    action: str,
    params: dict[str, Any],
    violations: list[Violation],
    tier_failures: list[GovernanceTierFailure],
    classification_meta: dict[str, Any] | None = None,
    latency_ms: float = 0.0,
    *,
    reliance: Sequence[RelianceRecord] = (),
    redis_client: Any | None = None,
    emit_side_effects: bool = True,
    evaluated_param_specs: EvaluatedParamSpecMap | None = None,
    evaluated_stages: Sequence[tuple[str, str]] = (),
    skipped_stages: Sequence[str] = (),
) -> None:
    span = trace.get_current_span()
    span.set_attribute("cage.verdict", GovernanceDecision.DENY)
    span.set_attribute(OBSERVATION_OUTPUT, GovernanceDecision.DENY)
    span.set_status(Status(StatusCode.ERROR))
    policy_violations = [
        v for v in violations if v.kind != ViolationKind.INFRASTRUCTURE
    ]
    effective_violations = policy_violations or violations
    logger.warning(
        "🚫 handle_deny DENY: action=%s violations=%d",
        action,
        len(effective_violations),
    )

    receipt = build_refusal_receipt(
        action,
        params,
        violations,
        tier_failures,
        reliance=reliance,
        evaluated_param_specs=evaluated_param_specs,
        evaluated_stages=evaluated_stages,
        skipped_stages=skipped_stages,
    )
    span.set_attribute("cage.refusal_proof_hash", receipt.proof_hash)
    if emit_side_effects:
        governor_metrics().refusal_decided(receipt.violated_tier)
        await publish_refusal(receipt)
    # Lead with the violation that decided the refusal (a HARD one when
    # present), so a co-occurring HITL finding never masks the real cause, and
    # never include INFRASTRUCTURE codes in policy-refusal or quarantine records.
    ordered = sorted(effective_violations, key=lambda v: v.kind != ViolationKind.HARD)

    quarantine_meta: dict[str, Any] = {}
    verified_caller = (current_client_identity() or "").strip()
    auto_quarantine = (
        emit_side_effects
        and os.getenv("CAGE_ENABLE_AUTO_QUARANTINE", "false").strip().lower()
        in ("true", "1", "yes")
        and bool(verified_caller)
    )
    trigger_reason = (
        (
            ordered[0].quarantine_trigger
            or _QUARANTINE_TRIGGER_BY_CODE.get(ordered[0].code)
        )
        if auto_quarantine and ordered and ordered[0].kind == ViolationKind.HARD
        else None
    )
    if trigger_reason is not None:
        import time as _time

        from src.gateway.governance.quarantine_actuator import (
            dispatch_quarantine,
            get_quarantine_redis,
        )
        from src.gateway.governance.seams.quarantine import QuarantineDirective

        agent_svid = verified_caller
        thread_id = str(params.get("thread_id") or "default-thread")
        sandbox_id = str(params.get("sandbox_id") or "default-sandbox")
        try:
            # A DENY has no seal: the directive names the refusal receipt
            # that triggered it (POAM-2026-149). build_refusal_receipt()
            # never supplies proof_hash, so RefusalReceipt.__post_init__
            # computes it as a SHA-256 hex digest and the directive accepts
            # it. Should that ever change, the quarantine is refused, never
            # the DENY: no directive is dispatched or archived, and the
            # GovernanceError below is still raised.
            directive = QuarantineDirective(
                thread_id=thread_id,
                agent_svid=agent_svid,
                sandbox_id=sandbox_id,
                reason=trigger_reason,
                violation_codes=tuple(v.code for v in ordered),
                issued_at=int(_time.time()),
                correlation_id=str(params.get("correlation_id") or uuid.uuid4()),
                refusal_proof_hash=receipt.proof_hash,
                nonce=uuid.uuid4().hex,
            )
        except ValueError as exc:
            logger.error(
                "Quarantine refused for action=%s: the refusal receipt's proof_hash "
                "is not a SHA-256 digest (%s)",
                action,
                exc,
            )
            span.set_attribute("cage.quarantine.quarantined", False)
            quarantine_meta = {
                "quarantined": False,
                "quarantine_error": "QUARANTINE_DIRECTIVE_INVALID",
            }
        else:
            active_q_redis = (
                redis_client if redis_client is not None else get_quarantine_redis()
            )
            q_receipt = await dispatch_quarantine(
                directive, redis_client=active_q_redis
            )
            span.set_attribute("cage.quarantine.rule_id", q_receipt.rule_id or "")
            span.set_attribute("cage.quarantine.quarantined", q_receipt.quarantined)
            quarantine_meta = {
                "quarantine_rule_id": q_receipt.rule_id,
                "quarantined": q_receipt.quarantined,
                "quarantine_enforcement_plane": q_receipt.enforcement_plane,
            }

    raise GovernanceError(
        _error_message(ordered[0]),
        payload={
            **(classification_meta or {}),
            **_control_payload(ordered[0]),
            **quarantine_meta,
        },
        receipt=receipt,
        violations=[_error_message(v) for v in ordered],
    )


INFRASTRUCTURE_BLOCK_EVENT_TYPE = "GOVERNANCE_INFRASTRUCTURE_BLOCK"


_INFRA_DEPENDENCY_BY_CODE: Mapping[str, tuple[str, str]] = {
    "OPA_UNAVAILABLE": ("opa", "policy_engine_unavailable"),
    "OPA_ERROR": ("opa", "policy_engine_unavailable"),
    "OPA_UNKNOWN_VERDICT": ("opa", "policy_engine_unavailable"),
    "DEFER_QUEUE_UNAVAILABLE": ("defer_queue", "defer_queue_unavailable"),
    "EXECUTION_LEDGER_UNAVAILABLE": (
        "execution_ledger",
        "execution_ledger_unavailable",
    ),
    "SERVER_INPUT_UNAVAILABLE": ("server_inputs", "server_input_unavailable"),
    "CBF_RECONCILIATION_UNAVAILABLE": ("cbf", "governance_dependency_unavailable"),
    "FISCAL_STORE_UNAVAILABLE": ("fiscal", "governance_dependency_unavailable"),
    "FTRA_ERROR": ("ftra", "governance_dependency_unavailable"),
    "FTRA_REGISTRY_UNAVAILABLE": ("ftra", "governance_dependency_unavailable"),
    "TIER_EXCEPTION": ("governance", "governance_dependency_unavailable"),
    "ROLLBACK_FAILED": ("governance", "governance_dependency_unavailable"),
    "CONFIRM_FAILED": ("governance", "governance_dependency_unavailable"),
    "KMS_SIGNING_UNAVAILABLE": ("kms", "kms_signing_unavailable"),
    "NARROW_RECEIPT_UNAVAILABLE": ("evidence_stream", "narrow_receipt_unavailable"),
    "CAUSAL_TELEMETRY_UNAVAILABLE": (
        "causal_telemetry",
        "causal_telemetry_unavailable",
    ),
    "CONSENSUS_NO_INFERENCE_BACKEND": (
        "consensus",
        "consensus_backend_unavailable",
    ),
    "CONSENSUS_NO_CRITICS_CONFIGURED": (
        "consensus",
        "consensus_backend_unavailable",
    ),
    "CONSENSUS_UNAVAILABLE": ("consensus", "consensus_backend_unavailable"),
    "STPA_ERROR": ("stpa", "stpa_evaluation_error"),
    "BOUNDING_PROVIDER_UNAVAILABLE": (
        "bounding",
        "bounding_provider_unavailable",
    ),
}

INFRASTRUCTURE_FAILURE_CODES: frozenset[str] = frozenset(_INFRA_DEPENDENCY_BY_CODE)

_INFRA_DEPENDENCY_BY_TIER: Mapping[str, tuple[str, str]] = {
    "opa": ("opa", "policy_engine_unavailable"),
    "defer_queue": ("defer_queue", "defer_queue_unavailable"),
    "execution_ledger": ("execution_ledger", "execution_ledger_unavailable"),
    "server_inputs": ("server_inputs", "server_input_unavailable"),
    "causal": ("causal_telemetry", "causal_telemetry_unavailable"),
    "consensus": ("consensus", "consensus_backend_unavailable"),
    "stpa": ("stpa", "stpa_evaluation_error"),
    "bounding": ("bounding", "bounding_provider_unavailable"),
}


def _resolve_infra_dependency(
    violation: Violation,
    classification_meta: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    """Return ``(dependency, error_code)`` structurally for an infrastructure violation."""
    if violation.infra_dependency and violation.infra_error_code:
        return violation.infra_dependency, violation.infra_error_code
    code = (violation.code or "").upper()
    if code in _INFRA_DEPENDENCY_BY_CODE:
        return _INFRA_DEPENDENCY_BY_CODE[code]
    tier = (violation.tier or "").lower()
    if tier in _INFRA_DEPENDENCY_BY_TIER:
        return _INFRA_DEPENDENCY_BY_TIER[tier]
    explicit_error_code = (classification_meta or {}).get("infra_error_code")
    if isinstance(explicit_error_code, str) and explicit_error_code:
        return (
            violation.infra_dependency or violation.tier or "server_inputs"
        ), explicit_error_code
    return (violation.infra_dependency or violation.tier or "governance"), (
        violation.infra_error_code or "governance_dependency_unavailable"
    )


async def publish_infrastructure_block(
    *,
    action: str,
    params: dict[str, Any],
    dependency: str,
    failure_code: str,
    detail: str,
    control_id: str,
) -> None:
    """Hash-chain a ``GOVERNANCE_INFRASTRUCTURE_BLOCK`` record without KMS refusal signing.

    Carries only WORM-safe fields (``params_hash``, ``dependency``, ``failure_code``,
    ``detail``) — never raw ``attempted_params`` or a ``proof_hash`` (POAM-2026-233).
    """
    from src.gateway.governance.evidence.stream import (
        commit_decision_evidence,
        get_evidence_sink,
        is_evidence_chain_blocking,
    )

    stripped_params = {
        k: v for k, v in params.items() if k not in REFUSAL_ENVELOPE_EXCLUDED_KEYS
    }
    params_hash = compute_refusal_params_hash(action, stripped_params)
    thread_id = str(params.get("thread_id") or "default")

    try:
        sink = get_evidence_sink()
        event: dict[str, Any] = {
            "type": INFRASTRUCTURE_BLOCK_EVENT_TYPE,
            "schema_version": 1,
            "controlId": control_id or GovernanceControl.OPA_POLICY_ENFORCEMENT.value,
            "action": action,
            "thread_id": thread_id,
            "params_hash": params_hash,
            "dependency": dependency,
            "failure_code": failure_code,
            "detail": detail[:500],
            "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
        }
        await commit_decision_evidence(
            event,
            label=INFRASTRUCTURE_BLOCK_EVENT_TYPE,
            sink=sink,
            sentinel_unset=False,
        )
    except Exception as exc:
        logger.error("Failed to publish infrastructure block record: %s", exc)
        governor_metrics().evidence_publish_failure("infrastructure_block")
        if is_evidence_chain_blocking():
            raise


async def handle_infrastructure_block(
    action: str,
    params: dict[str, Any],
    violations: list[Violation],
    tier_failures: list[GovernanceTierFailure],
    classification_meta: dict[str, Any] | None = None,
    latency_ms: float = 0.0,
    *,
    reliance: Sequence[RelianceRecord] = (),
    emit_side_effects: bool = True,
) -> None:
    """Block fail-closed on dependency unavailability without signing a policy refusal."""
    from src.gateway.governance.governor.errors import GovernanceInfrastructureError

    del tier_failures, latency_ms, reliance
    ordered = sorted(violations, key=lambda v: v.kind != ViolationKind.INFRASTRUCTURE)
    lead = ordered[0]
    dependency, error_code = _resolve_infra_dependency(lead, classification_meta)
    public_meta = {
        k: v for k, v in (classification_meta or {}).items() if k != "infra_error_code"
    }
    ctrl_meta = _control_payload(lead)
    control_id = str(
        ctrl_meta.get("control_id")
        or (
            GovernanceControl.OPA_POLICY_ENFORCEMENT.value
            if dependency == "opa"
            else GovernanceControl.AGENTIC_SCOPE_STATEMENT.value
        )
    )

    span = trace.get_current_span()
    span.set_attribute("cage.verdict", "INFRASTRUCTURE_BLOCK")
    span.set_attribute("cage.infrastructure.dependency", dependency)
    span.set_attribute("cage.infrastructure.failure_code", lead.code)
    span.set_attribute(OBSERVATION_OUTPUT, "INFRASTRUCTURE_BLOCK")
    span.set_status(Status(StatusCode.ERROR))
    logger.error(
        "🚧 handle_infrastructure_block: action=%s dependency=%s code=%s",
        action,
        dependency,
        lead.code,
    )

    if emit_side_effects:
        governor_metrics().infrastructure_block_decided(dependency, lead.code)
        await publish_infrastructure_block(
            action=action,
            params=params,
            dependency=dependency,
            failure_code=lead.code,
            detail=_error_message(lead),
            control_id=control_id,
        )

    raise GovernanceInfrastructureError(
        _error_message(lead),
        dependency=dependency,
        failure_code=lead.code,
        error_code=error_code,
        payload={
            **public_meta,
            **ctrl_meta,
            "dependency": dependency,
            "failure_code": lead.code,
        },
        violations=[_error_message(v) for v in ordered],
    )


_CONTROL_ID_RE = re.compile(r"^\[(CTRL_[A-Z0-9_]+)\]")


def _control_payload(violation: Violation) -> dict[str, Any]:
    """Resolve control metadata (incl. ``legacy_citation``) for SIEM consumers.

    Control IDs are carried as a ``[CTRL_xxx]`` message prefix; unknown or
    absent IDs yield an empty dict rather than a guessed citation.
    """
    m = _CONTROL_ID_RE.match(violation.message)
    if not m:
        return {}
    try:
        control = GovernanceControl(m.group(1))
        meta = ControlRegistry().get_mapping(control)
    except (ValueError, KeyError):
        return {}
    return {
        "control_id": control.value,
        "primary_framework": meta.get("primary_framework", ""),
        "legacy_citation": meta.get("legacy_citation", ""),
    }


def _error_message(violation: Violation) -> str:
    """Human-readable denial text that always carries a machine-greppable tag.

    Messages that already lead with a ``[TAG]`` (control ID or UCA code) are
    kept verbatim; otherwise the violation code is prefixed.
    """
    msg = violation.message
    return msg if msg.startswith("[") else f"[{violation.code}] {msg}"
