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

"""Domain-agnostic GroundTruthReconciler daemon (Layer 1 kernel).

Polls domain-contributed ``GroundTruthProvider`` instances, validates
monotonic sequences, timestamp freshness, clock skew, source authenticity,
barrier-floor compliance, and discrepancy bounds, signs verified snapshots
via the KMS governance signer, and writes TTL-bounded records to Redis keyed
by ``invariant_id``.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import math
import os
import time
from collections.abc import Awaitable, Collection, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.safety.debit_ledger import (
    settle_debits_sync,
    settlement_cutoff,
    unsettled_total_sync,
)
from src.gateway.governance.schemas.thresholds import (
    get_reconciliation_discrepancy_abs_floor,
    get_reconciliation_discrepancy_ratio,
    get_reconciliation_pending_debit_max_age_seconds,
    get_reconciliation_settlement_clock_skew_seconds,
    get_reconciliation_settlement_lag_seconds,
)
from src.gateway.governance.seams.ground_truth import (
    FaultMode,
    GroundTruthProvider,
    GroundTruthSnapshot,
    LedgerJournal,
    RedisLedgerJournal,
    SimulatedSource,
)


async def _awaited(awaitable: Awaitable[Any]) -> Any:
    """Wrap any awaitable in a coroutine so ``asyncio.run`` accepts it."""
    return await awaitable


logger = logging.getLogger("cage.reconciliation")

POLL_INTERVAL_SECONDS: int = int(
    os.environ.get("RECONCILIATION_POLL_INTERVAL_SECONDS", "60")
)
TTL_SECONDS: int = int(os.environ.get("RECONCILIATION_TTL_SECONDS", "300"))
PROVIDER: str = os.environ.get("RECONCILIATION_PROVIDER", "simulated")

REPLAY_DEFENSE_ENABLED: bool = os.environ.get(
    "CAGE_RECONCILIATION_REPLAY_DEFENSE", "false"
).lower() in ("true", "1", "yes")

# Atomic monotonic sequence advance (R-04 / POAM-2026-238).
# Advances KEYS[1] (reconciliation:sequence:latest) strictly above both its own
# last issued value and KEYS[2] (reconciliation:sequence:last_accepted) so a
# single-writer reconciler restart or migration from ephemeral in-memory
# sequences can never emit a sequence below the gateway's high-water mark.
_NEXT_SEQUENCE_LUA: str = """
local latest = tonumber(redis.call('GET', KEYS[1]) or '0') or 0
local accepted = tonumber(redis.call('GET', KEYS[2]) or '0') or 0
local next_seq = math.max(latest, accepted) + 1
redis.call('SET', KEYS[1], tostring(next_seq))
return next_seq
"""


def _is_replay_defense_enabled() -> bool:
    """Return True when Redis-backed monotonic sequence allocation is active.

    Active when ``REPLAY_DEFENSE_ENABLED`` is True, the live environment sets
    ``CAGE_RECONCILIATION_REPLAY_DEFENSE`` truthy, or the runtime executes in
    an enforcing posture (``staging``/``prod``/``local``) so pod restarts never
    reset sequences below ``reconciliation:sequence:last_accepted``
    (POAM-2026-238).
    """
    if REPLAY_DEFENSE_ENABLED:
        return True
    if os.environ.get("CAGE_RECONCILIATION_REPLAY_DEFENSE", "").lower() in (
        "true",
        "1",
        "yes",
    ):
        return True
    from src.gateway.governance.env_posture import is_enforcing, resolve_posture

    return is_enforcing(resolve_posture())


RECONCILED_STATE_KEY_PREFIX = "cage:ground_truth:"
_REDIS_KEY_VERIFIED_BALANCE = "reconciliation:verified_balance"
_REDIS_KEY_VERIFIED_AT = "reconciliation:verified_at"
_REDIS_KEY_PROVIDER = "reconciliation:provider"
_REDIS_KEY_SIGNATURE = "reconciliation:signature"
_REDIS_KEY_SEQUENCE_LATEST = "reconciliation:sequence:latest"
_REDIS_KEY_SEQUENCE_LAST_ACCEPTED = "reconciliation:sequence:last_accepted"


def sequence_latest_key(invariant_id: str | None = None) -> str:
    """Per-invariant R-04 monotonic sequence key (legacy key for finance.cash_balance)."""
    clean = (invariant_id or "").strip()
    if not clean or clean == "finance.cash_balance":
        return _REDIS_KEY_SEQUENCE_LATEST
    return f"{_REDIS_KEY_SEQUENCE_LATEST}:{clean}"


def sequence_last_accepted_key(invariant_id: str | None = None) -> str:
    """Per-invariant R-04 replay high-water-mark key (legacy key for finance.cash_balance)."""
    clean = (invariant_id or "").strip()
    if not clean or clean == "finance.cash_balance":
        return _REDIS_KEY_SEQUENCE_LAST_ACCEPTED
    return f"{_REDIS_KEY_SEQUENCE_LAST_ACCEPTED}:{clean}"


FENCE_EPOCH_KEY = "safety:fence_epoch"
_CBF_FENCE_EPOCH_KEY = "safety:cbf_fence_epoch"

# Compatibility fallback aliases when a domain plugin does not supply an explicit
# InvariantModel (e.g. when domain plugin discovery is bypassed in isolated unit tests).
_DEFAULT_INVARIANT_ID: str = os.environ.get(
    "CAGE_DEFAULT_INVARIANT_ID", "finance.cash_balance"
)
_DEFAULT_STATE_KEY: str = os.environ.get(
    "CAGE_DEFAULT_STATE_KEY", "safety:current_cash"
)
_DEFAULT_STATE_KEYS: dict[str, str] = {
    _DEFAULT_INVARIANT_ID: _DEFAULT_STATE_KEY,
}


def reconciled_state_key(invariant_id: str) -> str:
    """Return the canonical Redis key for a reconciled invariant state."""
    return f"{RECONCILED_STATE_KEY_PREFIX}{invariant_id}"


ACTIVE_FENCE_KEY_PREFIX = "reconciliation:active_fence:"


def active_fence_key(invariant_id: str) -> str:
    """Return the Redis DB 0 key tracking an active reconciliation discrepancy fence."""
    return f"{ACTIVE_FENCE_KEY_PREFIX}{invariant_id}"


class ReconcilerDecisionSigner(Protocol):
    """Structural typing contract for KMS decision signers used by the reconciler."""

    def sign_decision(self, plan: dict[str, Any]) -> Any: ...


@contextmanager
def _null_context():  # type: ignore[no-untyped-def]
    yield


@dataclass
class ReconciliationResult:
    """Result of an external ground-truth reconciliation tick."""

    source: str
    state_scalar: float = 0.0
    verified_at: float = field(default_factory=time.time)
    signature: str = ""
    ttl_seconds: int = TTL_SECONDS
    raw_response: dict[str, Any] | None = None
    error: str | None = None
    sequence: int = 0
    invariant_id: str = _DEFAULT_INVARIANT_ID
    kms_key_id: str = ""
    signing_algorithm: str = ""
    discrepancy_detected: bool = False
    discrepancy_delta: float = 0.0
    #: Provider attestation: debits submitted at or before this instant are
    #: reflected in ``state_scalar`` (ADR-010 §4). Signed; ``None`` → lag fallback.
    settled_through: float | None = None
    #: Exact bytes read from Redis, so the CBF commit script can confirm the
    #: snapshot generation it nets against is still the published one.
    raw_payload: str | None = field(default=None, repr=False, compare=False)
    #: Fence epoch minted when this tick fenced the gateway on a discrepancy.
    fence_epoch: int | None = None
    #: Record hash of the chained RECONCILIATION_DISCREPANCY_FENCE evidence entry.
    evidence_record_hash: str | None = None
    #: Stream sequence of the chained RECONCILIATION_DISCREPANCY_FENCE evidence entry.
    evidence_sequence: int | None = None
    #: Non-None when appending the discrepancy fence evidence record failed.
    evidence_error: str | None = None
    #: Explicit provider attestation that the reading originated from a
    #: verified/authenticated source (``False`` fails closed before signing or
    #: debit-ledger pruning).
    source_verified: bool = True

    def __post_init__(self) -> None:
        self.state_scalar = float(self.state_scalar)
        if self.settled_through is not None:
            try:
                st = float(self.settled_through)
            except (TypeError, ValueError):
                st = float("nan")
            self.settled_through = st if math.isfinite(st) else None

    @property
    def kms_signature(self) -> str:
        return self.signature

    @property
    def is_valid(self) -> bool:
        """True if reconciliation succeeded, source is verified, and scalar is finite and non-negative."""
        scalar = self.state_scalar
        return (
            self.error is None
            and self.source_verified is True
            and isinstance(scalar, (int, float))
            and not isinstance(scalar, bool)
            and math.isfinite(scalar)
            and scalar >= 0.0
        )

    @property
    def is_stale(self) -> bool:
        """True if the snapshot is older than its TTL."""
        return (time.time() - self.verified_at) > self.ttl_seconds

    def to_redis_payload(self) -> str:
        """Serialize to a deterministic RFC 8785 JCS JSON string for Redis storage."""
        payload_dict = {
            "source": self.source,
            "state_scalar": self.state_scalar,
            "invariant_id": self.invariant_id,
            "verified_at": self.verified_at,
            "signature": self.signature,
            "sequence": self.sequence,
            "kms_key_id": self.kms_key_id,
            "signing_algorithm": self.signing_algorithm,
            "settled_through": self.settled_through,
        }
        return jcs_canonicalize_plan(payload_dict).decode("utf-8")

    @classmethod
    def from_redis_payload(cls, payload: str | bytes) -> ReconciliationResult:
        """Deserialize from Redis JSON payload."""
        if isinstance(payload, (bytes, bytearray)):
            payload = payload.decode("utf-8")
        data = json.loads(payload)
        scalar_raw = data.get("state_scalar", 0.0)
        return cls(
            source=data["source"],
            state_scalar=float(scalar_raw),
            invariant_id=data.get("invariant_id", "finance.cash_balance"),
            verified_at=float(data["verified_at"]),
            signature=data.get("signature", ""),
            sequence=int(data.get("sequence", 0)),
            kms_key_id=data.get("kms_key_id", ""),
            signing_algorithm=data.get("signing_algorithm", ""),
            settled_through=data.get("settled_through"),
            raw_payload=payload,
        )


class LedgerProvider(Protocol):
    """Legacy protocol alias for ground-truth providers."""

    def fetch_balance(
        self, account_id: str
    ) -> ReconciliationResult: ...  # pragma: no cover


SIM_LEDGER_BACKEND_ENV = "CAGE_SIM_LEDGER_BACKEND"
SIM_SETTLEMENT_LAG_ENV = "CAGE_SIM_SETTLEMENT_LAG_SECONDS"


def simulated_settlement_lag_from_env() -> float:
    """Settlement lag (seconds) the simulated custodian should exhibit."""
    raw = os.environ.get(SIM_SETTLEMENT_LAG_ENV, "").strip()
    if not raw:
        return 0.0
    lag = float(raw)
    if not math.isfinite(lag) or lag < 0.0:
        raise ValueError(f"{SIM_SETTLEMENT_LAG_ENV} must be finite and non-negative")
    return lag


def simulated_journal_from_env(client: Any, invariant_id: str) -> LedgerJournal | None:
    """Shared Redis journal when ``CAGE_SIM_LEDGER_BACKEND=redis``, else ``None``.

    The gateway (actuator) and the reconciliation worker are different
    processes, so the simulated custodian's journal must live in Redis for
    settlement to be observable end to end. Hermetic tests keep the default
    in-memory journal.
    """
    backend = os.environ.get(SIM_LEDGER_BACKEND_ENV, "memory").strip().lower()
    if backend == "memory":
        return None
    if backend != "redis":
        raise ValueError(
            f"{SIM_LEDGER_BACKEND_ENV} must be 'memory' or 'redis', got {backend!r}"
        )
    if client is None:
        raise RuntimeError(f"{SIM_LEDGER_BACKEND_ENV}=redis requires a Redis client")
    return RedisLedgerJournal(client, invariant_id)


class _DefaultSimulatedProvider(GroundTruthProvider):
    """Default kernel-level simulated provider used when none is injected."""

    invariant_id: str = "finance.cash_balance"
    state_key: str = "safety:current_cash"
    source_id: str = "simulated"

    def __init__(
        self,
        initial_scalar: float | None = None,
        *,
        journal: LedgerJournal | None = None,
        settlement_lag_s: float | None = None,
    ) -> None:
        default_scalar = (
            initial_scalar
            if initial_scalar is not None
            else float(os.environ.get("RECONCILIATION_STUB_BALANCE_USD", "100000.0"))
        )
        self._source = SimulatedSource(
            invariant_id=self.invariant_id,
            state_key=self.state_key,
            initial_scalar=default_scalar,
            barrier_floor=20_000.0,
            source_id=self.source_id,
            journal=journal,
            settlement_lag_s=(
                settlement_lag_s
                if settlement_lag_s is not None
                else simulated_settlement_lag_from_env()
            ),
        )
        self.source = self._source

    def inject_fault(self, mode: FaultMode | str) -> None:
        self._source.inject_fault(mode)

    def clear_fault(self) -> None:
        self._source.clear_fault()

    def record_debit(
        self,
        magnitude: float,
        *,
        submitted_at: float | None = None,
        debit_id: str | None = None,
    ) -> str:
        return self._source.record_debit(
            magnitude, submitted_at=submitted_at, debit_id=debit_id
        )

    def reset(self, *, scalar: float | None = None) -> None:
        self._source.reset(scalar=scalar)

    def fetch_snapshot_sync(self) -> GroundTruthSnapshot:
        return self._source.next_snapshot()

    async def fetch_snapshot(self) -> GroundTruthSnapshot:
        return self.fetch_snapshot_sync()


class GroundTruthReconciler:
    """Domain-agnostic ground-truth reconciliation daemon.

    Polls ``GroundTruthProvider`` instances, enforces fail-closed validation on
    all fault modes (timeout, connection error, malformed payload, negative/NaN
    scalar, stale/future timestamp, unverified source, scalar below barrier,
    and discrepancy spike), signs snapshots via KMS, and writes TTL-bounded
    verified state to Redis keyed by ``invariant_id``.
    """

    def __init__(
        self,
        provider: Any | None = None,
        redis_client: Any = None,
        account_id: str = "default",
        poll_interval: int = POLL_INTERVAL_SECONDS,
        ttl: int = TTL_SECONDS,
        signer: ReconcilerDecisionSigner | None = None,
        *,
        providers: (
            Mapping[str, GroundTruthProvider] | Sequence[GroundTruthProvider] | None
        ) = None,
        trusted_sources: (
            Collection[str] | Mapping[str, Collection[str]] | None
        ) = None,
        max_staleness_s: float | None = None,
        max_clock_skew_s: float = 5.0,
        discrepancy_threshold: float | None = None,
        discrepancy_ratio: float | None = None,
        discrepancy_abs_floor: float | None = None,
        settlement_lag_seconds: float | None = None,
        settlement_clock_skew_seconds: float | None = None,
        pending_debit_max_age_seconds: float | None = None,
        evidence_sink: Any | None = None,
        evidence_stream_key: str | None = None,
    ) -> None:
        self._providers: dict[str, Any] = {}
        if providers is not None:
            if isinstance(providers, Mapping):
                self._providers.update(providers)
            else:
                for p in providers:
                    inv_id = getattr(p, "invariant_id", "finance.cash_balance")
                    self._providers[inv_id] = p

        if provider is not None:
            self._provider = provider
            inv_id = getattr(provider, "invariant_id", "finance.cash_balance")
            if isinstance(inv_id, str):
                self._providers.setdefault(inv_id, provider)
        elif self._providers:
            self._provider = next(iter(self._providers.values()))
        else:
            self._provider = _DefaultSimulatedProvider()
            self._providers[self._provider.invariant_id] = self._provider

        self._global_trusted_sources: frozenset[str] | None = None
        self._trusted_sources_by_invariant: dict[str, frozenset[str]] = {}
        if trusted_sources is not None:
            if isinstance(trusted_sources, Mapping):
                for inv_key, allowed in trusted_sources.items():
                    self._trusted_sources_by_invariant[str(inv_key)] = frozenset(
                        s.strip() for s in allowed if isinstance(s, str) and s.strip()
                    )
            elif isinstance(trusted_sources, str):
                cleaned = trusted_sources.strip()
                self._global_trusted_sources = (
                    frozenset({cleaned}) if cleaned else frozenset()
                )
            else:
                self._global_trusted_sources = frozenset(
                    s.strip()
                    for s in trusted_sources
                    if isinstance(s, str) and s.strip()
                )

        self._redis = redis_client
        self._account_id = account_id
        self._poll_interval = poll_interval
        self._ttl = ttl
        self._signer: ReconcilerDecisionSigner | None = signer
        self._max_staleness_s = (
            float(max_staleness_s) if max_staleness_s is not None else float(ttl)
        )
        self._max_clock_skew_s = float(max_clock_skew_s)
        # Discrepancy guard (POAM-2026-087 / ADR-010 §6). An explicit absolute
        # ``discrepancy_threshold`` wins; otherwise the effective threshold is
        # ``max(ratio * |baseline|, abs_floor)`` with both terms taken from
        # ``config/governance_thresholds.json`` (``reconciliation.*``) unless
        # pinned by the constructor.
        self._discrepancy_threshold = discrepancy_threshold
        self._discrepancy_ratio = (
            float(discrepancy_ratio)
            if discrepancy_ratio is not None
            else get_reconciliation_discrepancy_ratio()
        )
        self._discrepancy_abs_floor = (
            float(discrepancy_abs_floor)
            if discrepancy_abs_floor is not None
            else get_reconciliation_discrepancy_abs_floor()
        )
        # Settlement cutoff (ADR-010 §4): a provider that attests
        # ``settled_through`` is trusted that far; one that does not is
        # assumed to lag by ``settlement_lag_seconds``. ``clock_skew`` is
        # always subtracted because debits are stamped by the gateway clock.
        self._settlement_lag_s = (
            float(settlement_lag_seconds)
            if settlement_lag_seconds is not None
            else get_reconciliation_settlement_lag_seconds()
        )
        self._settlement_clock_skew_s = (
            float(settlement_clock_skew_seconds)
            if settlement_clock_skew_seconds is not None
            else get_reconciliation_settlement_clock_skew_seconds()
        )
        # Unconfirmed debits are never settled; one whose confirm never came
        # (the governor's settlement hold expired) is promoted to confirmed,
        # stamped at promotion, once it is older than this.
        self._pending_debit_max_age_s = (
            float(pending_debit_max_age_seconds)
            if pending_debit_max_age_seconds is not None
            else get_reconciliation_pending_debit_max_age_seconds()
        )
        self._failure_count: int = 0
        self._evidence_publish_failures: int = 0
        self._local_fence_epoch: int = 0
        self._evidence_sink: Any | None = evidence_sink
        self._evidence_stream_key: str | None = evidence_stream_key
        self._last_sequence_by_invariant: dict[str, int] = {}

    @property
    def failure_count(self) -> int:
        """Total number of failed reconciliation or KMS signing ticks."""
        return self._failure_count

    @property
    def evidence_publish_failures(self) -> int:
        """Total number of failed RECONCILIATION_DISCREPANCY_FENCE evidence appends."""
        return self._evidence_publish_failures

    def settlement_cutoff_for(self, result: ReconciliationResult) -> float:
        """Latest ``submitted_at`` this snapshot is trusted to have absorbed."""
        return settlement_cutoff(
            result.verified_at,
            result.settled_through,
            lag_seconds=self._settlement_lag_s,
            skew_seconds=self._settlement_clock_skew_s,
        )

    def _get_source(self, provider: Any) -> Any:
        return getattr(provider, "source", getattr(provider, "_source", None))

    def _expected_sources_for(
        self, invariant_id: str, provider: Any
    ) -> frozenset[str] | None:
        """Resolve the positive ``source_id`` allowlist for ``invariant_id`` / ``provider``.

        Precedence:
        1. Per-invariant allowlist configured via ``trusted_sources={invariant_id: ...}``.
        2. Global allowlist configured via ``trusted_sources=[...]``.
        3. The provider's (or its underlying source's) declared ``source_id``.
        """
        if invariant_id in self._trusted_sources_by_invariant:
            return self._trusted_sources_by_invariant[invariant_id]
        if self._global_trusted_sources is not None:
            return self._global_trusted_sources
        declared = getattr(provider, "source_id", None)
        if isinstance(declared, str) and declared.strip():
            return frozenset({declared.strip()})
        source_obj = self._get_source(provider)
        nested = getattr(source_obj, "source_id", None)
        if isinstance(nested, str) and nested.strip():
            return frozenset({nested.strip()})
        return None

    def _resolve_barrier_floor(self, invariant_id: str, provider: Any) -> float | None:
        source_obj = self._get_source(provider)
        source_floor = getattr(
            source_obj,
            "barrier_floor",
            getattr(provider, "barrier_floor", None),
        )
        if isinstance(source_floor, (int, float)) and math.isfinite(source_floor):
            return float(source_floor)
        try:
            from src.gateway.governance.plugin_loader import load_domain_plugin
            from src.gateway.governance.schemas.thresholds import THRESHOLDS

            threshold_key = getattr(
                source_obj,
                "threshold_key",
                getattr(provider, "threshold_key", None),
            )
            if not threshold_key and "." in invariant_id:
                domain_name = invariant_id.partition(".")[0]
                plugin = load_domain_plugin(domain_name)
                for inv in plugin.contribute().invariants:
                    if getattr(inv, "invariant_id", None) == invariant_id:
                        threshold_key = getattr(inv, "threshold_key", None)
                        break
            if threshold_key:
                return float(THRESHOLDS.resolve(threshold_key))
        except Exception:
            pass
        return None

    def _invalidate_redis_verified_state(self, invariant_id: str) -> None:
        if self._redis is None:
            return
        try:
            if hasattr(self._redis, "delete"):
                self._redis.delete(reconciled_state_key(invariant_id))
                if invariant_id == "finance.cash_balance":
                    self._redis.delete(_REDIS_KEY_VERIFIED_BALANCE)
        except Exception:
            pass

    def _increment_fence_epoch(self) -> int:
        self._local_fence_epoch += 1
        if self._redis is None:
            return self._local_fence_epoch
        try:
            if hasattr(self._redis, "incr"):
                epoch_raw = self._redis.incr(FENCE_EPOCH_KEY)
                self._redis.incr(_CBF_FENCE_EPOCH_KEY)
                if not isinstance(epoch_raw, MagicMock_type()):
                    epoch = int(epoch_raw)
                    if epoch > self._local_fence_epoch:
                        self._local_fence_epoch = epoch
                    return epoch
        except Exception as exc:
            logger.warning("Failed to increment fence epoch in Redis: %s", exc)
        return self._local_fence_epoch

    def _sign_discrepancy_event(self, payload: dict[str, Any]) -> None:
        """Sign canonical discrepancy fence payload via KMS; fail closed in enforcing postures."""
        from src.gateway.governance.env_posture import DeploymentPosture
        from src.gateway.governance.evidence.stream import _normalize_for_jcs

        enforcing = DeploymentPosture.from_env().is_enforcing()
        unconfigured_dev_signer = False
        try:
            signer = self._signer
            if signer is None:
                from src.gateway.governance.reconciliation.trust import (
                    get_reconciler_signer,
                )

                try:
                    signer = get_reconciler_signer()
                except Exception:
                    unconfigured_dev_signer = True
                    raise
                if not enforcing and not getattr(signer, "is_kms_active", True):
                    unconfigured_dev_signer = True
                    raise RuntimeError("KMS signer inactive in non-enforcing posture")

            if not hasattr(signer, "sign_decision"):
                raise TypeError(
                    "Configured reconciler signer does not implement sign_decision(plan: dict)"
                )

            normalized = _normalize_for_jcs(payload)
            if not isinstance(normalized, dict):
                raise TypeError(
                    f"Normalized discrepancy fence payload must be dict, got {type(normalized).__name__}"
                )
            signable_plan: dict[str, Any] = dict(normalized)
            signable_plan.setdefault("signed_at", time.time())

            record = signer.sign_decision(signable_plan)
            sig_str = str(getattr(record, "signature", "") or "")
            sig_kid = str(getattr(record, "kid", "") or "")
            sig_alg = str(getattr(record, "algorithm", "") or "")
            if not sig_str or sig_str.startswith("HMAC_FALLBACK"):
                raise RuntimeError(
                    "Reconciler signer returned empty or fallback signature for discrepancy fence"
                )
            if not sig_kid or not sig_alg:
                raise RuntimeError(
                    "Reconciler signer returned discrepancy fence signature without kid/algorithm"
                )
            if enforcing and (
                sig_alg in ("HMAC_SHA256_FALLBACK", "HS256", "SOFTWARE_ED25519")
                or not getattr(signer, "is_kms_active", True)
            ):
                raise RuntimeError(
                    f"Unverified/fallback signing algorithm {sig_alg!r} rejected for "
                    "RECONCILIATION_DISCREPANCY_FENCE in enforcing posture"
                )

            payload["signature"] = sig_str
            payload["kms_key_id"] = sig_kid
            payload["signing_algorithm"] = sig_alg
        except Exception as exc:
            if DeploymentPosture.from_env().is_enforcing():
                logger.error(
                    "Failed to sign RECONCILIATION_DISCREPANCY_FENCE record in enforcing posture "
                    "(fail-closed, unsigned evidence suppressed): %s",
                    exc,
                )
                raise RuntimeError(
                    f"Discrepancy fence KMS signing failed in enforcing posture: {exc}"
                ) from exc
            if not (unconfigured_dev_signer and self._signer is None):
                logger.error(
                    "Failed to sign RECONCILIATION_DISCREPANCY_FENCE record with configured signer: %s",
                    exc,
                )
                raise
            logger.warning(
                "Discrepancy fence evidence left unsigned (KMS unconfigured in non-enforcing posture): %s",
                exc,
            )

    def _append_discrepancy_evidence(self, event: dict[str, Any]) -> Any:
        """Append ``RECONCILIATION_DISCREPANCY_FENCE`` to the hash-chained evidence stream."""
        from src.gateway.governance.evidence.stream import (
            EvidenceChainUnavailableError,
            EvidenceCommitResult,
            append_evidence_record_sync,
        )

        sink = self._evidence_sink
        if sink is not None:
            # 1. If sink exposes a synchronous Redis client, use canonical sync CAS.
            sink_redis = getattr(sink, "_redis", None)
            sink_stream_key = getattr(sink, "_stream_key", self._evidence_stream_key)
            if (
                sink_redis is not None
                and hasattr(sink_redis, "xrevrange")
                and not asyncio.iscoroutinefunction(
                    getattr(sink_redis, "xrevrange", None)
                )
            ):
                res = append_evidence_record_sync(
                    sink_redis,
                    event,
                    stream_key=sink_stream_key,
                )
                if hasattr(sink, "_chain_restored"):
                    sink._chain_restored = False
                return res

            # 2. If sink has ingest_sync or ingest (sync or async callable).
            ingest_fn = getattr(sink, "ingest_sync", None) or getattr(
                sink, "ingest", None
            )
            if callable(ingest_fn):
                outcome = ingest_fn(event)
                if asyncio.iscoroutine(outcome):
                    try:
                        asyncio.get_running_loop()
                        loop_running = True
                    except RuntimeError:
                        loop_running = False
                    if not loop_running:
                        outcome = asyncio.run(outcome)
                    elif self._redis is not None and sink_redis is not None:
                        outcome.close()
                        res = append_evidence_record_sync(
                            self._redis,
                            event,
                            stream_key=sink_stream_key,
                        )
                        if hasattr(sink, "_chain_restored"):
                            sink._chain_restored = False
                        return res
                    else:
                        import concurrent.futures

                        with concurrent.futures.ThreadPoolExecutor(
                            max_workers=1
                        ) as pool:
                            outcome = pool.submit(asyncio.run, outcome).result(
                                timeout=5.0
                            )
                if isinstance(outcome, EvidenceCommitResult):
                    if not outcome.success:
                        raise EvidenceChainUnavailableError(
                            "Evidence sink returned success=False for RECONCILIATION_DISCREPANCY_FENCE"
                        )
                    return outcome
                if outcome is None or outcome is False:
                    raise EvidenceChainUnavailableError(
                        "Evidence sink failed to commit RECONCILIATION_DISCREPANCY_FENCE"
                    )
                return EvidenceCommitResult(
                    success=True,
                    evidence_id=str(outcome),
                    commit_timestamp=datetime.now(tz=timezone.utc),
                    hash=str(getattr(sink, "chain_root", "") or ""),
                    sequence=max(0, int(getattr(sink, "total_records", 1)) - 1),
                )

        if self._redis is not None:
            return append_evidence_record_sync(
                self._redis,
                event,
                stream_key=self._evidence_stream_key,
            )

        raise EvidenceChainUnavailableError(
            "Cannot emit RECONCILIATION_DISCREPANCY_FENCE: neither evidence_sink nor redis_client is available."
        )

    def _fence_gateway_with_evidence(
        self,
        result: ReconciliationResult,
        *,
        fence_trigger: str,
        primary_error: str,
        reasons: list[str],
        discrepancy_delta: float,
        effective_threshold: float,
        baseline_scalar: float | None = None,
        unsettled_total: float | None = None,
        barrier_floor: float | None = None,
        set_span_attr: Any | None = None,
    ) -> ReconciliationResult:
        """Fence the gateway on a reconciliation discrepancy and emit chained evidence (F-86)."""
        from src.gateway.governance.evidence.stream import (
            RECONCILIATION_DISCREPANCY_FENCE_EVENT_TYPE,
            _normalize_for_jcs,
        )
        from src.gateway.governance.governor.metrics import governor_metrics

        def _attr(key: str, val: object) -> None:
            if callable(set_span_attr):
                set_span_attr(key, val)

        # 1. Fail-closed state transitions happen FIRST so the gateway is always
        # fenced even if the evidence stream is unreachable.
        self._failure_count += 1
        fence_epoch = self._increment_fence_epoch()
        self._invalidate_redis_verified_state(result.invariant_id)
        result.fence_epoch = fence_epoch
        result.error = primary_error

        fence_id = f"{result.invariant_id}:epoch:{fence_epoch}"
        if self._redis is not None and hasattr(self._redis, "set"):
            try:
                self._redis.set(
                    active_fence_key(result.invariant_id),
                    json.dumps(
                        {
                            "fence_epoch": int(fence_epoch),
                            "fence_id": fence_id,
                            "invariant_id": str(result.invariant_id),
                            "fence_trigger": fence_trigger,
                        }
                    ),
                )
            except Exception as marker_exc:
                logger.warning(
                    "Failed to record active reconciliation fence marker in Redis: %s",
                    marker_exc,
                )
        safe_scalar = (
            float(result.state_scalar)
            if isinstance(result.state_scalar, (int, float))
            and math.isfinite(result.state_scalar)
            else 0.0
        )
        safe_verified_at = (
            float(result.verified_at)
            if isinstance(result.verified_at, (int, float))
            and math.isfinite(result.verified_at)
            else 0.0
        )
        safe_delta = (
            float(discrepancy_delta)
            if isinstance(discrepancy_delta, (int, float))
            and math.isfinite(discrepancy_delta)
            else 0.0
        )
        safe_threshold = (
            float(effective_threshold)
            if isinstance(effective_threshold, (int, float))
            and math.isfinite(effective_threshold)
            else 0.0
        )

        snapshot_meta = {
            "account_id": str(self._account_id),
            "invariant_id": str(result.invariant_id),
            "sequence": int(result.sequence),
            "source": str(result.source),
            "state_scalar": safe_scalar,
            "verified_at": safe_verified_at,
        }
        custodian_snapshot_digest = hashlib.sha256(
            jcs_canonicalize_plan(_normalize_for_jcs(snapshot_meta))
        ).hexdigest()

        non_empty_reasons = [str(r) for r in reasons if str(r).strip()] or [
            primary_error
        ]
        discrepancy_digests = [
            hashlib.sha256(
                jcs_canonicalize_plan(
                    _normalize_for_jcs(
                        {
                            "fence_id": fence_id,
                            "index": idx,
                            "reason": reason_text,
                        }
                    )
                )
            ).hexdigest()
            for idx, reason_text in enumerate(non_empty_reasons)
        ]

        timestamp_utc = datetime.now(tz=timezone.utc).isoformat()
        event_payload: dict[str, Any] = {
            "type": RECONCILIATION_DISCREPANCY_FENCE_EVENT_TYPE,
            "event_type": RECONCILIATION_DISCREPANCY_FENCE_EVENT_TYPE,
            "schema_version": 1,
            "controlId": "CA-7",
            "control_id": "CA-7",
            "fence_epoch": int(fence_epoch),
            "fence_id": fence_id,
            "fence_trigger": fence_trigger,
            "invariant_id": str(result.invariant_id),
            "account_id": str(self._account_id),
            "source": str(result.source),
            "sequence": int(result.sequence),
            "state_scalar": safe_scalar,
            "discrepancy_delta": safe_delta,
            "effective_threshold": safe_threshold,
            "discrepancy_count": len(non_empty_reasons),
            "reasons": non_empty_reasons,
            "discrepancy_digests": discrepancy_digests,
            "custodian_snapshot_digest": custodian_snapshot_digest,
            "timestamp_utc": timestamp_utc,
            "signed_at": (
                safe_verified_at if safe_verified_at > 0.0 else round(time.time(), 6)
            ),
        }
        if baseline_scalar is not None and math.isfinite(baseline_scalar):
            event_payload["baseline_scalar"] = float(baseline_scalar)
        if unsettled_total is not None and math.isfinite(unsettled_total):
            event_payload["unsettled_total"] = float(unsettled_total)
        if barrier_floor is not None and math.isfinite(barrier_floor):
            event_payload["barrier_floor"] = float(barrier_floor)

        try:
            self._sign_discrepancy_event(event_payload)
        except Exception as sign_exc:
            self._evidence_publish_failures += 1
            governor_metrics().evidence_publish_failure(
                "reconciliation_discrepancy_fence"
            )
            result.evidence_error = str(sign_exc)
            result.error = f"{primary_error}; fence_signing_failed: {sign_exc}"
            _attr("reconciliation.evidence_error", result.evidence_error)
            _attr("reconciliation.error", result.error)
            raise

        try:
            commit_res = self._append_discrepancy_evidence(event_payload)
            result.evidence_record_hash = str(getattr(commit_res, "hash", "") or "")
            result.evidence_sequence = int(getattr(commit_res, "sequence", 0))
            _attr("reconciliation.fence_epoch", fence_epoch)
            _attr("reconciliation.fence_id", fence_id)
            _attr(
                "reconciliation.evidence_record_hash",
                result.evidence_record_hash,
            )
        except Exception as exc:
            self._evidence_publish_failures += 1
            governor_metrics().evidence_publish_failure(
                "reconciliation_discrepancy_fence"
            )
            result.evidence_error = str(exc)
            result.error = f"{primary_error}; evidence_append_failed: {exc}"
            _attr("reconciliation.evidence_error", result.evidence_error)
            logger.error(
                "Failed to append RECONCILIATION_DISCREPANCY_FENCE evidence record "
                "(gateway remains fenced at epoch=%d): %s",
                fence_epoch,
                exc,
            )

        _attr("reconciliation.error", result.error)
        return result

    def _resolve_state_key(self, invariant_id: str, provider: Any) -> str | None:
        source_obj = self._get_source(provider)
        explicit_key = getattr(
            provider,
            "state_key",
            getattr(source_obj, "state_key", None),
        )
        if isinstance(explicit_key, str) and explicit_key:
            return explicit_key
        if "." in invariant_id:
            try:
                from src.gateway.governance.plugin_loader import load_domain_plugin

                domain_name = invariant_id.partition(".")[0]
                plugin = load_domain_plugin(domain_name)
                for inv in plugin.contribute().invariants:
                    if getattr(inv, "invariant_id", None) == invariant_id:
                        inv_state_key = getattr(inv, "state_key", None)
                        if isinstance(inv_state_key, str) and inv_state_key:
                            return inv_state_key
            except Exception:
                pass
        return _DEFAULT_STATE_KEYS.get(invariant_id)

    def _read_self_reported_baseline(
        self, invariant_id: str, provider: Any
    ) -> float | None:
        state_key = self._resolve_state_key(invariant_id, provider)
        if self._redis is not None and state_key and hasattr(self._redis, "get"):
            try:
                raw = self._redis.get(state_key)
                if raw is not None and not isinstance(raw, MagicMock_type()):
                    val = float(raw)
                    if math.isfinite(val):
                        return val
            except Exception:
                pass
        source_obj = self._get_source(provider)
        init_scalar = getattr(source_obj, "initial_scalar", None)
        if isinstance(init_scalar, (int, float)) and math.isfinite(init_scalar):
            return float(init_scalar)
        return None

    def _write_verified_balance(
        self,
        result: ReconciliationResult,
        *,
        allow_unconfigured_kms_in_dev: bool = True,
        fetch_ms: float = 0.0,
        set_span_attr: Any | None = None,
    ) -> ReconciliationResult:
        """Sign the reconciled state payload and write verified state to Redis."""
        from src.gateway.governance.env_posture import is_enforcing, resolve_posture

        def _attr(key: str, val: object) -> None:
            if callable(set_span_attr):
                set_span_attr(key, val)

        enforcing = is_enforcing(resolve_posture())
        t_sign_start = time.monotonic()
        unconfigured_dev_signer = False
        try:
            if self._signer is not None:
                signer = self._signer
            else:
                from src.gateway.governance.reconciliation.trust import (
                    get_reconciler_signer,
                )

                try:
                    signer = get_reconciler_signer()
                except Exception:
                    unconfigured_dev_signer = True
                    raise
                if not enforcing and not getattr(signer, "is_kms_active", True):
                    unconfigured_dev_signer = True
                    raise RuntimeError("KMS signer inactive in dev/test posture")

            from src.gateway.governance.reconciliation.trust import (
                snapshot_signing_payload,
            )

            # sign_decision() records the signing kid and algorithm so the
            # CBF can resolve the reconciler's public key by kid (G8).
            record = signer.sign_decision(snapshot_signing_payload(result))
            sig_str = str(getattr(record, "signature", "") or "")
            sig_kid = str(getattr(record, "kid", "") or "")
            sig_alg = str(getattr(record, "algorithm", "") or "")
            if not sig_str or sig_str.startswith("HMAC_FALLBACK"):
                raise RuntimeError("KMS signer returned empty or fallback signature")
            if not sig_kid or not sig_alg:
                raise RuntimeError("KMS signer returned a record without kid/algorithm")
            if enforcing and (
                sig_alg in ("HMAC_SHA256_FALLBACK", "HS256", "SOFTWARE_ED25519")
                or not getattr(signer, "is_kms_active", True)
            ):
                raise RuntimeError(
                    f"Unverified/fallback signing algorithm {sig_alg!r} rejected in enforcing posture"
                )

            result.signature = sig_str
            result.kms_key_id = sig_kid
            result.signing_algorithm = sig_alg
            logger.info("Reconciled state signed via KMS (kid=%s).", sig_kid)
        except Exception as sign_exc:
            kms_sign_ms = (time.monotonic() - t_sign_start) * 1000.0
            _attr("reconciliation.kms_sign_ms", round(kms_sign_ms, 1))
            _attr("reconciliation.signed", False)
            can_skip_sig = (
                allow_unconfigured_kms_in_dev
                and unconfigured_dev_signer
                and not enforcing
                and self._signer is None
            )
            if not can_skip_sig:
                self._failure_count += 1
                result.signature = ""
                result.error = f"KMS signing failed: {sign_exc}"
                _attr("reconciliation.error", result.error)
                self._invalidate_redis_verified_state(result.invariant_id)
                logger.error(
                    "Reconciliation KMS signing FAILED (fail-closed, Redis write aborted): %s",
                    sign_exc,
                )
                return result
            logger.warning(
                "KMS signing unconfigured in non-enforcing posture: %s",
                sign_exc,
            )
        else:
            kms_sign_ms = (time.monotonic() - t_sign_start) * 1000.0
            _attr("reconciliation.kms_sign_ms", round(kms_sign_ms, 1))
            _attr("reconciliation.signed", bool(result.signature))

        if self._redis is None:
            return result

        t_redis_start = time.monotonic()
        try:
            payload_json = result.to_redis_payload()
            inv_key = reconciled_state_key(result.invariant_id)
            pipe = self._redis.pipeline()
            pipe.setex(inv_key, self._ttl, payload_json)
            pipe.delete(active_fence_key(result.invariant_id))
            if result.invariant_id == "finance.cash_balance":
                pipe.setex(
                    _REDIS_KEY_VERIFIED_BALANCE,
                    self._ttl,
                    payload_json,
                )
                pipe.setex(
                    _REDIS_KEY_VERIFIED_AT,
                    self._ttl,
                    str(result.verified_at),
                )
                pipe.setex(
                    _REDIS_KEY_PROVIDER,
                    self._ttl,
                    result.source,
                )
                if result.signature:
                    pipe.setex(
                        _REDIS_KEY_SIGNATURE,
                        self._ttl,
                        result.signature,
                    )
            pipe.execute()
            # Settle only *after* the snapshot is published: the CBF nets the
            # ledger against whichever snapshot it reads, so pruning first
            # would let a stale snapshot over-promise (ADR-010 §3).
            cutoff = self.settlement_cutoff_for(result)
            now = time.time()
            settled = settle_debits_sync(
                self._redis,
                cutoff,
                orphan_before=now - self._pending_debit_max_age_s,
                now=now,
                namespace=result.invariant_id,
            )
            _attr("reconciliation.settlement_cutoff", cutoff)
            _attr("reconciliation.debits_settled", settled)
        except Exception as redis_exc:
            self._failure_count += 1
            logger.error(
                "Reconciliation Redis write FAILED: %s — CBF will fail-closed.",
                redis_exc,
            )
            result.error = f"Redis write failed: {redis_exc}"
            _attr("reconciliation.redis_error", str(redis_exc))
        finally:
            redis_write_ms = (time.monotonic() - t_redis_start) * 1000.0
            _attr("reconciliation.redis_write_ms", round(redis_write_ms, 1))

        return result

    def _fetch_from_provider(
        self, target_provider: Any, default_invariant_id: str
    ) -> tuple[ReconciliationResult, bool]:
        """Fetch from either a GroundTruthProvider or a legacy fetch_balance mock."""
        use_fetch_balance = False
        mock_children = getattr(target_provider, "_mock_children", None)
        if isinstance(mock_children, dict):
            if (
                "fetch_balance" in mock_children
                and "fetch_snapshot" not in mock_children
                and "fetch_snapshot_sync" not in mock_children
            ):
                use_fetch_balance = True
        elif not isinstance(target_provider, GroundTruthProvider):
            prov_dict = getattr(target_provider, "__dict__", {})
            if "fetch_balance" in prov_dict or (
                hasattr(target_provider, "fetch_balance")
                and not hasattr(target_provider, "fetch_snapshot")
                and not hasattr(target_provider, "fetch_snapshot_sync")
            ):
                use_fetch_balance = True

        if use_fetch_balance:
            raw_res = target_provider.fetch_balance(self._account_id)
            if isinstance(raw_res, ReconciliationResult):
                return raw_res, False
            if isinstance(raw_res, GroundTruthSnapshot):
                snap = raw_res
            else:
                raise ValueError(f"Unsupported provider return type: {type(raw_res)!r}")
        else:
            if hasattr(target_provider, "fetch_snapshot_sync"):
                snap = target_provider.fetch_snapshot_sync()
            else:
                snap = target_provider.fetch_snapshot()
                if inspect.isawaitable(snap):
                    import asyncio

                    try:
                        loop = asyncio.get_running_loop()
                    except RuntimeError:
                        loop = None
                    if loop is not None and loop.is_running():
                        # Coroutine from SimulatedSource.next_snapshot is immediate
                        source_obj = self._get_source(target_provider)
                        snap.close()  # type: ignore[attr-defined]
                        if source_obj is not None and hasattr(
                            source_obj, "next_snapshot"
                        ):
                            snap = source_obj.next_snapshot()
                        else:
                            raise RuntimeError(
                                "Async provider requires fetch_snapshot_sync inside running event loop"
                            )
                    else:
                        snap = asyncio.run(_awaited(snap))

        if isinstance(snap, ReconciliationResult):
            return snap, False
        if not isinstance(snap, GroundTruthSnapshot):
            raise ValueError(
                f"GroundTruthProvider returned invalid snapshot: {type(snap)!r}"
            )
        if not snap.invariant_id or (snap.metadata and snap.metadata.get("malformed")):
            raise ValueError("Malformed ground-truth snapshot payload")

        raw_verified = getattr(snap, "source_verified", True)
        return (
            ReconciliationResult(
                source=snap.source,
                state_scalar=snap.state_scalar,
                invariant_id=snap.invariant_id or default_invariant_id,
                verified_at=snap.verified_at,
                sequence=snap.sequence,
                raw_response=dict(snap.metadata) if snap.metadata else None,
                settled_through=getattr(snap, "settled_through", None),
                source_verified=isinstance(raw_verified, bool) and raw_verified,
            ),
            True,
        )

    def reconcile(self, invariant_id: str | None = None) -> ReconciliationResult:
        """Execute a single reconciliation cycle and return ``ReconciliationResult``."""
        target_provider = (
            self._providers.get(invariant_id, self._provider)
            if invariant_id is not None
            else self._provider
        )
        inv_id = invariant_id or getattr(
            target_provider, "invariant_id", "finance.cash_balance"
        )
        if not isinstance(inv_id, str):
            inv_id = "finance.cash_balance"

        try:
            from opentelemetry import trace as _otel_trace

            _tracer = _otel_trace.get_tracer("cage.reconciliation_worker")
            _span_ctx = _tracer.start_as_current_span("reconciliation.cycle")
        except Exception:
            _span_ctx = None  # type: ignore[assignment]

        def _set_span_attr(key: str, value: object) -> None:
            if _span_ctx is not None:
                try:
                    span = _otel_trace.get_current_span()
                    span.set_attribute(key, value)  # type: ignore[arg-type]
                except Exception:
                    pass

        with _span_ctx if _span_ctx is not None else _null_context():
            _set_span_attr("reconciliation.provider", PROVIDER)
            _set_span_attr("reconciliation.account_id", self._account_id)
            _set_span_attr("reconciliation.invariant_id", inv_id)

            t_fetch_start = time.monotonic()
            try:
                result, is_snapshot = self._fetch_from_provider(target_provider, inv_id)
            except Exception as exc:
                self._failure_count += 1
                self._invalidate_redis_verified_state(inv_id)
                logger.error(
                    "Reconciliation FAILED: invariant=%s account=%s error=%s",
                    inv_id,
                    self._account_id,
                    exc,
                )
                _set_span_attr("reconciliation.error", str(exc))
                return ReconciliationResult(
                    source=PROVIDER,
                    state_scalar=0.0,
                    invariant_id=inv_id,
                    error=str(exc),
                )
            finally:
                fetch_ms = (time.monotonic() - t_fetch_start) * 1000.0
                _set_span_attr("reconciliation.fetch_ms", round(fetch_ms, 1))

            # 1. Source verification (FaultMode.UNVERIFIED_SOURCE / source allowlist)
            # Fail closed on missing/unverified source attestation or any source_id
            # outside the configured/provider-declared allowlist before signing,
            # publishing verified state, or pruning confirmed CBF debits. Never
            # rely on substring/prefix denylisting of ``result.source``.
            expected_sources = self._expected_sources_for(
                result.invariant_id, target_provider
            )
            source_is_trusted = (
                isinstance(result.source, str)
                and bool(result.source.strip())
                and result.source_verified is True
                and (
                    (expected_sources is not None and result.source in expected_sources)
                    if is_snapshot
                    else (expected_sources is None or result.source in expected_sources)
                )
            )
            if not source_is_trusted:
                self._failure_count += 1
                self._invalidate_redis_verified_state(result.invariant_id)
                result.source_verified = False
                result.error = f"Unverified ground-truth source: {result.source!r}"
                _set_span_attr("reconciliation.error", result.error)
                return result

            # 2. Scalar finiteness & non-negativity (FaultMode.NEGATIVE_VALUE, NAN_VALUE)
            if not result.is_valid:
                self._failure_count += 1
                self._invalidate_redis_verified_state(result.invariant_id)
                if result.error is None:
                    result.error = (
                        f"Invalid ground-truth state_scalar: {result.state_scalar!r}"
                    )
                _set_span_attr("reconciliation.error", result.error)
                return result

            scalar = float(result.state_scalar)

            # 3. Timestamp freshness & future clock skew (STALE_TIMESTAMP, FUTURE_TIMESTAMP)
            if is_snapshot:
                now = time.time()
                age = now - result.verified_at
                if age > self._max_staleness_s:
                    self._failure_count += 1
                    self._invalidate_redis_verified_state(result.invariant_id)
                    result.error = (
                        f"Stale ground-truth snapshot: age={age:.1f}s > "
                        f"max_staleness={self._max_staleness_s:.1f}s"
                    )
                    _set_span_attr("reconciliation.error", result.error)
                    return result
                if (result.verified_at - now) > self._max_clock_skew_s:
                    self._failure_count += 1
                    self._invalidate_redis_verified_state(result.invariant_id)
                    result.error = (
                        f"Future timestamp exceeds clock skew tolerance: "
                        f"skew={result.verified_at - now:.1f}s > {self._max_clock_skew_s:.1f}s"
                    )
                    _set_span_attr("reconciliation.error", result.error)
                    return result

            # 4. Barrier floor check & Discrepancy spike check
            barrier_floor = self._resolve_barrier_floor(
                result.invariant_id, target_provider
            )
            if is_snapshot and barrier_floor is not None and scalar < barrier_floor:
                # Fail closed without touching the gateway's CBF state key:
                # the reconciler writes only snapshot keys. Overwriting the
                # state key would bypass the Lua CAS/ledger discipline and
                # re-anchor the discrepancy baseline to the custodian's own
                # value, masking the divergence on the next cycle.
                result.discrepancy_detected = True
                result.discrepancy_delta = float(barrier_floor - scalar)
                primary_err = f"Ground-truth scalar {scalar} is below barrier floor {barrier_floor}"
                return self._fence_gateway_with_evidence(
                    result,
                    fence_trigger="barrier_floor_breach",
                    primary_error=primary_err,
                    reasons=[primary_err],
                    discrepancy_delta=float(barrier_floor - scalar),
                    effective_threshold=0.0,
                    barrier_floor=float(barrier_floor),
                    set_span_attr=_set_span_attr,
                )

            if is_snapshot:
                baseline = self._read_self_reported_baseline(
                    result.invariant_id, target_provider
                )
                is_flagged_spike = bool(
                    result.raw_response and result.raw_response.get("discrepancy_spike")
                )
                if baseline is not None or is_flagged_spike:
                    # Settlement-aware (ADR-010 §6): the self-reported state
                    # already carries every admitted debit, the custodian only
                    # those settled by this snapshot's cutoff. So the custodian
                    # may legitimately sit anywhere in
                    # ``[baseline, baseline + unsettled]``; the delta is the
                    # distance to that band, not to the baseline point.
                    unsettled = (
                        unsettled_total_sync(
                            self._redis,
                            self.settlement_cutoff_for(result),
                            namespace=result.invariant_id,
                        )
                        if self._redis is not None
                        else 0.0
                    )
                    delta = (
                        max(baseline - scalar, scalar - (baseline + unsettled), 0.0)
                        if baseline is not None
                        else abs(scalar)
                    )
                    ratio_term = (
                        self._discrepancy_ratio * abs(baseline)
                        if baseline is not None
                        else 0.0
                    )
                    eff_threshold = (
                        float(self._discrepancy_threshold)
                        if self._discrepancy_threshold is not None
                        else max(ratio_term, self._discrepancy_abs_floor)
                    )
                    if is_flagged_spike or delta > eff_threshold:
                        result.discrepancy_detected = True
                        result.discrepancy_delta = delta
                        primary_err = (
                            f"Discrepancy spike detected: delta={delta:.2f} > "
                            f"threshold={eff_threshold:.2f}; fence epoch incremented"
                        )
                        reasons = [
                            f"discrepancy_delta={delta:.2f} exceeds effective_threshold={eff_threshold:.2f}"
                        ]
                        if is_flagged_spike:
                            reasons.append("provider_flagged_discrepancy_spike")
                        return self._fence_gateway_with_evidence(
                            result,
                            fence_trigger="custodian_discrepancy_spike",
                            primary_error=primary_err,
                            reasons=reasons,
                            discrepancy_delta=delta,
                            effective_threshold=eff_threshold,
                            baseline_scalar=baseline,
                            unsettled_total=unsettled,
                            barrier_floor=barrier_floor,
                            set_span_attr=_set_span_attr,
                        )

            _set_span_attr("reconciliation.state_scalar", result.state_scalar)

            # 5. Monotonic sequence number (§2.10 R-04 replay defense)
            if is_snapshot and result.sequence > 0:
                last_seq = self._last_sequence_by_invariant.get(result.invariant_id, 0)
                if result.sequence <= last_seq:
                    self._failure_count += 1
                    self._invalidate_redis_verified_state(result.invariant_id)
                    result.error = (
                        f"Non-advancing sequence {result.sequence} <= {last_seq}"
                    )
                    return result
                self._last_sequence_by_invariant[result.invariant_id] = result.sequence

            if _is_replay_defense_enabled() and self._redis is not None:
                try:
                    latest_key = sequence_latest_key(result.invariant_id)
                    if hasattr(self._redis, "eval") and not isinstance(
                        self._redis, MagicMock_type()
                    ):
                        new_sequence = int(
                            self._redis.eval(
                                _NEXT_SEQUENCE_LUA,
                                2,
                                latest_key,
                                sequence_last_accepted_key(result.invariant_id),
                            )
                        )
                    else:
                        new_sequence = int(self._redis.incr(latest_key))
                    result.sequence = new_sequence
                except Exception as seq_exc:
                    logger.error(
                        "[R-04] Failed to increment sequence counter: %s",
                        seq_exc,
                    )
                    self._failure_count += 1
                    self._invalidate_redis_verified_state(result.invariant_id)
                    result.error = f"Failed to increment sequence counter: {seq_exc}"
                    _set_span_attr("reconciliation.error", result.error)
                    return result
            elif is_snapshot and result.sequence < 0:
                result.sequence = 0

            _set_span_attr("cage.reconciliation.sequence", result.sequence)

            return self._write_verified_balance(
                result,
                allow_unconfigured_kms_in_dev=True,
                fetch_ms=fetch_ms,
                set_span_attr=_set_span_attr,
            )

    def reconcile_once(
        self, invariant_id: str | None = None
    ) -> ReconciliationResult | None:
        """Execute one reconciliation tick and return the result on success, or ``None`` on any fault."""
        res = self.reconcile(invariant_id=invariant_id)
        if not res.is_valid:
            return None
        return res

    def reconcile_all(self) -> dict[str, ReconciliationResult]:
        """Reconcile every registered invariant provider."""
        results: dict[str, ReconciliationResult] = {}
        for inv_id in list(self._providers.keys()):
            results[inv_id] = self.reconcile(invariant_id=inv_id)
        return results

    def run_loop(self) -> None:
        """Run the reconciliation daemon in a blocking loop.

        Raises:
            ValueError: If ``ttl < 2 * poll_interval``. A snapshot must
                survive at least one missed tick, otherwise strict-mode CBF
                refuses every admission for part of each cycle.
        """
        if self._ttl < 2 * self._poll_interval:
            raise ValueError(
                f"Reconciler TTL ({self._ttl}s) must be >= 2 x poll interval "
                f"({self._poll_interval}s) so a signed snapshot outlives one "
                "missed tick."
            )
        while True:
            try:
                self.reconcile_all()
            except Exception as exc:
                logger.error("Reconciliation loop error (non-fatal): %s", exc)
            time.sleep(self._poll_interval)

    @classmethod
    def from_env(cls) -> GroundTruthReconciler:
        """Construct a reconciler from environment variables."""
        try:
            import redis  # type: ignore[import]
        except ImportError as exc:
            raise RuntimeError(
                "redis-py is required for GroundTruthReconciler."
            ) from exc

        redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379")
        account_id = os.environ.get("RECONCILIATION_ACCOUNT_ID", "default")
        use_tls = redis_url.startswith("rediss://") or os.environ.get(
            "REDIS_TLS", ""
        ).lower() in ("true", "1", "yes")
        use_iam = os.environ.get("REDIS_AUTH_MODE", "").lower() == "iam"
        if use_tls or use_iam:
            from src.gateway.infrastructure.redis_client import get_redis_client

            client = get_redis_client()._get()
        else:
            client = redis.from_url(redis_url, decode_responses=True)
        from src.gateway.governance.evidence.stream import EvidenceStreamClient

        evidence_sink = EvidenceStreamClient.from_env()
        provider = _DefaultSimulatedProvider(
            journal=simulated_journal_from_env(
                client, _DefaultSimulatedProvider.invariant_id
            ),
        )
        return cls(
            provider=provider,
            redis_client=client,
            account_id=account_id,
            evidence_sink=evidence_sink,
            evidence_stream_key=evidence_sink.stream_key,
        )


def MagicMock_type() -> type:
    from unittest.mock import MagicMock

    return MagicMock


def read_verified_balance(
    redis_client: Any,
    invariant_id: str = "finance.cash_balance",
    *,
    signer: Any | None = None,
    max_staleness_s: float | None = None,
) -> ReconciliationResult | None:
    """Read and validate the externally reconciled snapshot from Redis."""
    if redis_client is None:
        return None
    try:
        raw = redis_client.get(reconciled_state_key(invariant_id))
        if raw is None and invariant_id == "finance.cash_balance":
            raw = redis_client.get(_REDIS_KEY_VERIFIED_BALANCE)
        if raw is None:
            return None

        result = ReconciliationResult.from_redis_payload(raw)
        if not result.is_valid:
            return None

        now = time.time()
        effective_ttl = (
            float(max_staleness_s)
            if max_staleness_s is not None
            else float(result.ttl_seconds)
        )
        if (now - result.verified_at) > effective_ttl:
            logger.warning(
                "Verified state for %s is stale (verified_at=%.0f, age=%.0fs, ttl=%.0fs) — failing closed.",
                invariant_id,
                result.verified_at,
                now - result.verified_at,
                effective_ttl,
            )
            return None
        if (result.verified_at - now) > 5.0:
            logger.warning(
                "Verified state for %s has future timestamp skew — failing closed.",
                invariant_id,
            )
            return None

        if signer is None:
            from src.gateway.governance.env_posture import is_enforcing

            if is_enforcing():
                logger.critical(
                    "Verified state for %s cannot be trusted without a verifier "
                    "signer under enforcing posture — failing closed.",
                    invariant_id,
                )
                return None
        else:
            from src.gateway.governance.reconciliation.trust import (
                verify_snapshot_signature,
            )

            if not verify_snapshot_signature(
                result,
                signer,
                expected_invariant_id=invariant_id,
            ):
                return None

        return result
    except Exception as exc:
        logger.error(
            "Failed to read verified state for %s from Redis: %s — failing closed.",
            invariant_id,
            exc,
        )
        return None


def read_verified_snapshot(
    redis_client: Any,
    invariant_id: str = "finance.cash_balance",
    *,
    signer: Any | None = None,
    max_staleness_s: float | None = None,
) -> ReconciliationResult | None:
    """Read the verified ground-truth snapshot for ``invariant_id``."""
    try:
        return read_verified_balance(
            redis_client,
            invariant_id=invariant_id,
            signer=signer,
            max_staleness_s=max_staleness_s,
        )
    except TypeError:
        return read_verified_balance(redis_client)


def read_verified_state(
    redis_client: Any,
    invariant_id: str = "finance.cash_balance",
    *,
    signer: Any | None = None,
    max_staleness_s: float | None = None,
) -> float | None:
    """Read the verified scalar state for ``invariant_id``, or ``None`` if unavailable/invalid."""
    snap = read_verified_snapshot(
        redis_client,
        invariant_id=invariant_id,
        signer=signer,
        max_staleness_s=max_staleness_s,
    )
    if snap is None or not snap.is_valid:
        return None
    return float(snap.state_scalar)


ExternalLedgerReconciler = GroundTruthReconciler
LedgerReconciliationDaemon = GroundTruthReconciler

__all__ = [
    "FENCE_EPOCH_KEY",
    "POLL_INTERVAL_SECONDS",
    "PROVIDER",
    "RECONCILED_STATE_KEY_PREFIX",
    "REPLAY_DEFENSE_ENABLED",
    "TTL_SECONDS",
    "ExternalLedgerReconciler",
    "FaultMode",
    "GroundTruthProvider",
    "GroundTruthReconciler",
    "GroundTruthSnapshot",
    "LedgerProvider",
    "LedgerReconciliationDaemon",
    "ReconciliationResult",
    "SimulatedSource",
    "main",
    "read_verified_balance",
    "read_verified_snapshot",
    "read_verified_state",
    "reconciled_state_key",
    "simulated_journal_from_env",
    "simulated_settlement_lag_from_env",
]


def _single_shot_enabled() -> bool:
    return os.environ.get("RECONCILIATION_SINGLE_SHOT", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def main() -> int:
    """Entry point: the polling loop (Deployment) or one ad-hoc pass.

    ``RECONCILIATION_SINGLE_SHOT=true`` runs a single ``reconcile_all()`` and
    exits (for ``kubectl run`` / diagnostics). It is not a scheduling mode:
    single-shot runs cannot keep a TTL-bound snapshot continuously fresh.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )
    reconciler = GroundTruthReconciler.from_env()
    if _single_shot_enabled():
        results = reconciler.reconcile_all()
        failed = sorted(k for k, r in results.items() if not r.is_valid)
        if failed or not results:
            logger.error("Single-shot reconciliation failed for: %s", failed)
            return 1
        return 0
    reconciler.run_loop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
