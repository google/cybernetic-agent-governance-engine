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
Pydantic models for governance_thresholds.json.

Usage (startup validation):
    from src.gateway.governance.schemas.thresholds import load_and_validate_thresholds
    THRESHOLDS = load_and_validate_thresholds()   # aborts on schema failure

All governance modules import the module-level ``THRESHOLDS`` singleton
rather than reading inline literals.

``THRESHOLDS.domains`` holds the *effective* domain sections of the active
deployment region: the global ``domains.<section>`` blocks with the region's
``config/thresholds/{REGION}_BASELINE.json`` ``domains`` overlay applied
(see :mod:`src.gateway.governance.schemas.regional_overlay`).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeVar, cast

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

from src.gateway.governance.dependency_slice import (
    THRESHOLDS_PREFIX,
    is_capturing_dependencies,
    record_dependency,
    suspend_dependency_capture,
    wrap_threshold_member,
)
from src.gateway.governance.env_posture import resolve_deployment_region
from src.gateway.governance.schemas.regional_overlay import (
    RegionalOverlayError,
    load_global_domains,
    load_regional_domains,
    overlay_domains,
    strip_annotations,
)
from src.gateway.governance.vendor.jcs import canonicalize

logger = logging.getLogger("Gateway.Governance.Schemas")

_DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "../../../../config/governance_thresholds.json"
)
_ENV_CONFIG_PATH = os.environ.get("GOVERNANCE_THRESHOLDS_PATH", _DEFAULT_CONFIG_PATH)


# ---------------------------------------------------------------------------
# FINDING-07 (MEDIUM) — Jurisdictional PII audit retention map
#
# pii_audit_retention_days previously hardcoded 90 (FISMA AU-11) as the
# universal Pydantic default, regardless of CAGE_DEPLOYMENT_REGION. EU_ECB
# deployments are subject to GDPR Art. 5(1)(e) storage limitation; APAC_MAS
# to MAS Notice 655 §4.3. This resolves both the retention period and the
# applicable regulatory citation from CAGE_DEPLOYMENT_REGION at load time.
# An explicit value for either field in governance_thresholds.json always
# takes precedence over this region-derived default.
#
# The citation strings themselves live in constants.py (the ControlRegistry
# module, which is intentionally excluded from the "no hardcoded regulatory
# strings" architecture guardrail — see test_governance_architecture.py) so
# that this schema module stays free of volatile citation literals.
# ---------------------------------------------------------------------------
_PII_RETENTION_DAYS_DEFAULT: int = 90


def _resolve_pii_retention() -> tuple[int, str]:
    """Return (retention_days, regulatory_authority) for the active region.

    Reads CAGE_DEPLOYMENT_REGION at call time (not import time) so tests can
    monkeypatch the env var and observe the correct resolution. The citation
    map is sourced from constants.py (PII_RETENTION_AUTHORITY) to keep this
    module free of hardcoded regulatory strings, and fails closed if absent.
    """
    from src.gateway.governance.constants import PII_RETENTION_AUTHORITY

    region = resolve_deployment_region()
    if region not in PII_RETENTION_AUTHORITY:
        logger.error(
            "PII_RETENTION_AUTHORITY has no loaded entry for supported region %r",
            region,
        )
        raise RuntimeError(
            f"PII_RETENTION_AUTHORITY has no loaded entry for region {region!r}"
        )
    return _PII_RETENTION_DAYS_DEFAULT, PII_RETENTION_AUTHORITY[region]


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


class ConfidenceThresholds(BaseModel):
    """The universal confidence band, identical in every deployment region.

    ``score >= agent_threshold`` clears the confidence check;
    ``defer_floor <= score < agent_threshold`` needs human approval (HITL);
    ``score < defer_floor`` defers (data starvation). The band is a statement
    about the agent's output, not a jurisdiction's legal assessment.
    """

    # EV-2: Consolidated from AGENT_CONFIDENCE_THRESHOLD env var
    agent_threshold: float = Field(
        default=0.95,
        ge=0.0,
        le=1.0,
        description=(
            "[EV-2] ALLOW floor of the confidence band: below it a request "
            "needs approval or defers. Env override: AGENT_CONFIDENCE_THRESHOLD"
        ),
    )
    # EV-1: lower edge of the HITL zone
    defer_floor: float = Field(
        default=0.70,
        ge=0.0,
        le=1.0,
        description=(
            "[EV-1] Confidence below this floor defers (DEFERRABLE) instead of "
            "asking for approval (HITL). Env override: CONFIDENCE_DEFER_FLOOR"
        ),
    )
    # EV-5: Consolidated from CONFIDENCE_MIN_SCORE env var
    min_score: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description=(
            "[EV-5] Minimum confabulation score floor. Production deployments "
            "should set via secretKeyRef. Env override: CONFIDENCE_MIN_SCORE"
        ),
    )

    @model_validator(mode="after")
    def _band_is_ordered(self) -> ConfidenceThresholds:
        """An inverted band would send every sub-threshold score to DEFER."""
        if self.defer_floor > self.agent_threshold:
            raise ValueError(
                f"confidence.defer_floor ({self.defer_floor}) must not exceed "
                f"confidence.agent_threshold ({self.agent_threshold})"
            )
        return self


# ---------------------------------------------------------------------------
# EV-3, EV-4: Causal Lock Thresholds
# ---------------------------------------------------------------------------


class CausalThresholds(BaseModel):
    """Causal gatekeeper thresholds for DoWhy causal lock decisions.

    Env overrides: CAUSAL_LOCK_P_VALUE_THRESHOLD, CAUSAL_LOCK_PLACEBO_EFFECT_MAGNITUDE,
                   CAUSAL_LOCK_RISK_BOUNDARY, CAUSAL_MIN_SAMPLES
    """

    p_value_threshold: float = Field(
        default=0.05,
        gt=0.0,
        lt=1.0,
        description=(
            "Standard frequentist significance level for causal lock. "
            "Env override: CAUSAL_LOCK_P_VALUE_THRESHOLD"
        ),
    )
    placebo_effect_magnitude: float = Field(
        default=0.2,
        gt=0.0,
        le=1.0,
        description=(
            "Max placebo refuter effect magnitude before effect is unreliable. "
            "Env override: CAUSAL_LOCK_PLACEBO_EFFECT_MAGNITUDE"
        ),
    )
    risk_boundary: float = Field(
        default=0.45,
        gt=0.0,
        le=1.0,
        description=(
            "Maximum permitted marginal causal risk contribution (beta * treatment / scale). "
            "Env override: CAUSAL_LOCK_RISK_BOUNDARY"
        ),
    )
    min_samples: int = Field(
        default=50,
        gt=0,
        description=(
            "[EV-4] Minimum telemetry samples for causal model training. "
            "Consolidated from CAUSAL_MIN_SAMPLES / CAUSAL_MIN_LIVE_SAMPLES"
        ),
    )


# ---------------------------------------------------------------------------
# EV-5: KMS Batch Signer Thresholds
# ---------------------------------------------------------------------------


class KmsBatchThresholds(BaseModel):
    """KMS batch signer configuration thresholds.

    The batch signer is disabled by default for safety; enable explicitly in
    production via env var or config.

    Env overrides: KMS_BATCH_MAX_SIZE, KMS_BATCH_ENABLED
    """

    max_size: int = Field(
        default=10,
        gt=0,
        description=(
            "[EV-5] Maximum records per KMS batch signing operation. "
            "Env override: KMS_BATCH_MAX_SIZE"
        ),
    )
    enabled: bool = Field(
        default=False,
        description=(
            "[EV-5] Whether KMS batch signing is enabled. Disabled by default "
            "for safety; production deployments must enable explicitly. "
            "Env override: KMS_BATCH_ENABLED"
        ),
    )


# ---------------------------------------------------------------------------
# EV-6: Telemetry Thresholds
# ---------------------------------------------------------------------------


class TelemetryThresholds(BaseModel):
    """Telemetry configuration thresholds for causal gatekeeper.

    Env overrides: TELEMETRY_MAX_STALENESS_SECONDS, CAUSAL_CACHE_TTL_SECONDS
    """

    max_staleness_seconds: int = Field(
        default=300,
        gt=0,
        description=(
            "[EV-6] Maximum age of telemetry observation before data is "
            "treated as stale and gatekeeper fails closed. Default: 300s (5 min). "
            "Env override: TELEMETRY_MAX_STALENESS_SECONDS"
        ),
    )
    cache_ttl_seconds: int = Field(
        default=60,
        ge=0,
        description=(
            "[EV-6] TTL for the Redis-backed causal world-model verdict cache "
            "(params-independent; the risk boundary is evaluated per request). "
            "Set to 0 to disable caching (Redis is then not consulted). "
            "Default: 60s. Env override: CAUSAL_CACHE_TTL_SECONDS"
        ),
    )


# ---------------------------------------------------------------------------
# EV-7: Reconciliation Thresholds (discrepancy guard + settlement window)
# ---------------------------------------------------------------------------


class ReconciliationThresholds(BaseModel):
    """Ground-truth reconciliation thresholds (POAM-2026-087, ADR-010).

    The discrepancy guard rejects a custodian snapshot whose delta from the
    self-reported baseline exceeds ``max(discrepancy_ratio * |baseline|,
    discrepancy_abs_floor)``. The ratio alone refuses legitimate movements on
    small balances and cannot see a double-spend on large ones; the absolute
    floor fixes the first, the settlement-aware ledger (WS-A) the second.

    Env overrides: RECONCILIATION_DISCREPANCY_RATIO,
                   RECONCILIATION_DISCREPANCY_ABS_FLOOR,
                   RECONCILIATION_SETTLEMENT_LAG_SECONDS,
                   RECONCILIATION_SETTLEMENT_CLOCK_SKEW_SECONDS
    """

    discrepancy_ratio: float = Field(
        default=0.5,
        gt=0.0,
        le=1.0,
        description=(
            "[EV-7] Relative discrepancy guard: a snapshot that moves more than "
            "this fraction of the self-reported baseline is rejected and the "
            "fence epoch is incremented. Env override: "
            "RECONCILIATION_DISCREPANCY_RATIO"
        ),
    )
    discrepancy_abs_floor: float = Field(
        default=100.0,
        ge=0.0,
        description=(
            "[EV-7] Absolute floor (in invariant units) below which a delta is "
            "never treated as a discrepancy, so small balances are not refused "
            "for ordinary movements. Env override: "
            "RECONCILIATION_DISCREPANCY_ABS_FLOOR"
        ),
    )
    settlement_lag_seconds: float = Field(
        default=120.0,
        ge=0.0,
        description=(
            "[EV-7] Fallback settlement window used when the custodian does "
            "not attest `settled_through`: local debits submitted later than "
            "`verified_at - settlement_lag_seconds` are kept outstanding. "
            "Env override: RECONCILIATION_SETTLEMENT_LAG_SECONDS"
        ),
    )
    settlement_clock_skew_seconds: float = Field(
        default=5.0,
        ge=0.0,
        description=(
            "[EV-7] Clock-skew margin subtracted from every settlement cutoff "
            "(attested or lag-derived) before local debits are settled. "
            "Confirmed debits are stamped after the action executed, so the "
            "margin covers clock skew between gateway and custodian only. "
            "Env override: RECONCILIATION_SETTLEMENT_CLOCK_SKEW_SECONDS"
        ),
    )
    pending_debit_max_age_seconds: float = Field(
        default=600.0,
        gt=0.0,
        description=(
            "[EV-7] Age after which an admitted debit that was never confirmed "
            "or rolled back is promoted to confirmed (stamped at promotion), "
            "because it may have executed. Must be at least the governor's "
            "settlement hold (governor/settlement.py DEFAULT_HOLD_SECONDS), "
            "after which no confirm or rollback can arrive. Env override: "
            "RECONCILIATION_PENDING_DEBIT_MAX_AGE_SECONDS"
        ),
    )


# ---------------------------------------------------------------------------
# EV-8: Warrant freshness (Warrant Contract v0.1, Q2)
# ---------------------------------------------------------------------------

#: The frozen Warrant Contract v0.1 freshness window (Q2). Mirrors
#: ``warrant.cache.CONTRACT_MAX_AGE_SECONDS``; a parity test pins the two.
WARRANT_CONTRACT_MAX_AGE_SECONDS: float = 60.0


class WarrantThresholds(BaseModel):
    """Kernel warrant freshness window (``warrant.cache.WarrantCache``).

    CAGE may rely on a warrant state for at most ``max_age_seconds`` after it
    received it; the contract caps the window at 60 s, so larger values are
    rejected at load. A re-fetch that fails or exceeds
    ``fetch_timeout_seconds`` makes the state STALE (DEFER).

    Env overrides: WARRANT_MAX_AGE_SECONDS, WARRANT_FETCH_TIMEOUT_SECONDS
    """

    max_age_seconds: float = Field(
        default=WARRANT_CONTRACT_MAX_AGE_SECONDS,
        gt=0.0,
        le=WARRANT_CONTRACT_MAX_AGE_SECONDS,
        allow_inf_nan=False,
        description=(
            "[EV-8] Longest time (seconds, from CAGE's receipt) a warrant state "
            "may be relied on before it must be re-fetched. 0 < value <= 60 "
            "(Warrant Contract v0.1 Q2). Env override: WARRANT_MAX_AGE_SECONDS"
        ),
    )
    fetch_timeout_seconds: float = Field(
        default=2.0,
        gt=0.0,
        allow_inf_nan=False,
        description=(
            "[EV-8] Upper bound on one warrant fetch; an unanswered fetch is "
            "ineligible. Must be shorter than max_age_seconds. Env override: "
            "WARRANT_FETCH_TIMEOUT_SECONDS"
        ),
    )

    @model_validator(mode="after")
    def _timeout_fits_window(self) -> WarrantThresholds:
        if self.fetch_timeout_seconds >= self.max_age_seconds:
            raise ValueError(
                f"warrant.fetch_timeout_seconds ({self.fetch_timeout_seconds}) must "
                f"be shorter than warrant.max_age_seconds ({self.max_age_seconds})"
            )
        return self


# ---------------------------------------------------------------------------
# Root model
# ---------------------------------------------------------------------------


class GovernanceThresholds(BaseModel):
    """Root schema for config/governance_thresholds.json.

    Schema Version 3.0.0: Domain-specific threshold blocks live under
    ``domains.<domain>`` and are validated by each domain's
    ``CagePlugin.contribute().threshold_sections`` during governor assembly.
    A deployment region tightens them through the ``domains`` object of
    ``config/thresholds/{REGION}_BASELINE.json`` (regional overlay).
    """

    # EV-1, EV-2, EV-5: the universal confidence band (+ confabulation floor)
    confidence: ConfidenceThresholds = Field(default_factory=ConfidenceThresholds)

    # EV-3, EV-4: Causal gatekeeper thresholds
    causal: CausalThresholds = Field(default_factory=CausalThresholds)

    # EV-5: KMS batch signer settings
    kms_batch: KmsBatchThresholds = Field(default_factory=KmsBatchThresholds)

    # EV-6: Telemetry thresholds (max_staleness_seconds, cache_ttl_seconds)
    telemetry: TelemetryThresholds = Field(default_factory=TelemetryThresholds)

    # EV-7: Reconciliation thresholds (discrepancy guard, settlement window)
    reconciliation: ReconciliationThresholds = Field(
        default_factory=ReconciliationThresholds
    )

    # EV-8: Warrant freshness window (Warrant Contract v0.1 Q2)
    warrant: WarrantThresholds = Field(default_factory=WarrantThresholds)

    # Open domain threshold namespaces (e.g. domains.finance, domains.healthcare,
    # domains.physical_ai), validated at assembly time by domain plugins. The
    # loader stores the region's effective sections here (regional overlay
    # applied, ``_``-prefixed annotation keys removed).
    domains: dict[str, dict[str, Any]] = Field(default_factory=dict)

    # The deployment region whose overlay produced ``domains`` (empty when the
    # model is built directly rather than by load_and_validate_thresholds).
    region: str = ""

    # Pre-overlay clean global ``domains`` captured when loaded (excluded from
    # model_dump() / thresholds_digest(), preserved across model_copy()).
    _global_domains: dict[str, dict[str, Any]] | None = PrivateAttr(default=None)

    tier1_keywords: list[str] = Field(default_factory=list)

    # AI 600-1 §2.1 CBRN keyword list (universal runtime control across all regions per DEP-22 Option C)
    tier1_keywords_cbrn: list[str] = Field(default_factory=list)
    tier1_keywords_cbrn_enabled: bool = False

    # AI 600-1 §2.4 PII audit log settings.
    #
    # FINDING-07 (MEDIUM): retention_days and retention_authority are resolved
    # from CAGE_DEPLOYMENT_REGION via _resolve_pii_retention() rather than
    # hardcoding the US federal FISMA AU-11 value as a universal default. An
    # explicit value in governance_thresholds.json always overrides the
    # region-derived default.
    pii_audit_log_enabled: bool = True
    pii_audit_retention_days: int = Field(
        default_factory=lambda: _resolve_pii_retention()[0]
    )
    pii_audit_retention_authority: str = Field(
        default_factory=lambda: _resolve_pii_retention()[1]
    )

    @field_validator("tier1_keywords")
    @classmethod
    def keywords_nonempty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("tier1_keywords must contain at least one entry.")
        return [kw.upper() for kw in v if kw.strip()]

    @field_validator("tier1_keywords_cbrn")
    @classmethod
    def cbrn_keywords_uppercase(cls, v: list[str]) -> list[str]:
        """Normalise CBRN keywords to uppercase for case-insensitive matching."""
        return [kw.upper() for kw in v if kw.strip()]

    def __getattribute__(self, name: str) -> Any:
        val = super().__getattribute__(name)
        if name.startswith("_") or callable(val) or not is_capturing_dependencies():
            return val
        if name not in type(self).model_fields:
            return val
        return wrap_threshold_member(f"{THRESHOLDS_PREFIX}{name}", val)

    def resolve(self, dot_path: str) -> Any:
        """Resolve a dot-separated threshold path across models and domain dicts.

        Walks nested ``BaseModel`` attributes and ``Mapping`` keys by ``.``-separated
        segments (e.g. ``"domains.example.min_resource_floor"`` or
        ``"confidence.defer_floor"``), raising ``KeyError`` if any segment does not exist.
        """
        if not dot_path or not isinstance(dot_path, str):
            raise KeyError(f"Invalid threshold dot_path: {dot_path!r}")
        parts = dot_path.split(".")
        if any(not part for part in parts):
            raise KeyError(f"Invalid threshold dot_path: {dot_path!r}")
        with suspend_dependency_capture():
            current: Any = self
            for part in parts:
                if isinstance(current, BaseModel):
                    if part not in type(current).model_fields:
                        raise KeyError(
                            f"Threshold segment '{part}' not found while resolving '{dot_path}'"
                        )
                    current = getattr(current, part)
                elif isinstance(current, Mapping):
                    if part not in current:
                        raise KeyError(
                            f"Threshold segment '{part}' not found while resolving '{dot_path}'"
                        )
                    current = current[part]
                else:
                    raise KeyError(
                        f"Threshold segment '{part}' cannot traverse non-mapping while resolving '{dot_path}'"
                    )
        record_dependency(f"{THRESHOLDS_PREFIX}{dot_path}", current)
        return current


# ---------------------------------------------------------------------------
# Environment Variable Override Map (EV-1 through EV-8)
#
# These mappings allow runtime tuning of thresholds via environment variables
# while keeping config/governance_thresholds.json as the single source of truth
# for default values. Env vars take precedence when set.
# ---------------------------------------------------------------------------


def _parse_bool(value: str) -> bool:
    """Parse a string to boolean, handling common truthy/falsy values."""
    return value.lower() in ("true", "1", "yes", "on")


_ENV_OVERRIDES: dict[str, tuple[str, type]] = {
    # EV-1: Lower edge of the HITL zone of the confidence band
    "CONFIDENCE_DEFER_FLOOR": ("confidence.defer_floor", float),
    # EV-2: Agent confidence threshold (ALLOW floor of the band)
    "AGENT_CONFIDENCE_THRESHOLD": ("confidence.agent_threshold", float),
    # EV-3: Causal lock thresholds
    "CAUSAL_LOCK_P_VALUE_THRESHOLD": ("causal.p_value_threshold", float),
    "CAUSAL_LOCK_PLACEBO_EFFECT_MAGNITUDE": ("causal.placebo_effect_magnitude", float),
    "CAUSAL_LOCK_RISK_BOUNDARY": ("causal.risk_boundary", float),
    # EV-4: Causal min samples (consolidated)
    "CAUSAL_MIN_SAMPLES": ("causal.min_samples", int),
    "CAUSAL_MIN_LIVE_SAMPLES": ("causal.min_samples", int),  # Alias for compatibility
    # EV-5: Confidence min score
    "CONFIDENCE_MIN_SCORE": ("confidence.min_score", float),
    # EV-5: KMS batch signer settings
    "KMS_BATCH_MAX_SIZE": ("kms_batch.max_size", int),
    "KMS_BATCH_ENABLED": ("kms_batch.enabled", _parse_bool),
    # EV-6: Telemetry thresholds
    "TELEMETRY_MAX_STALENESS_SECONDS": ("telemetry.max_staleness_seconds", int),
    "CAUSAL_CACHE_TTL_SECONDS": ("telemetry.cache_ttl_seconds", int),
    # EV-7: Reconciliation thresholds (discrepancy guard + settlement window)
    "RECONCILIATION_DISCREPANCY_RATIO": ("reconciliation.discrepancy_ratio", float),
    "RECONCILIATION_DISCREPANCY_ABS_FLOOR": (
        "reconciliation.discrepancy_abs_floor",
        float,
    ),
    "RECONCILIATION_SETTLEMENT_LAG_SECONDS": (
        "reconciliation.settlement_lag_seconds",
        float,
    ),
    "RECONCILIATION_SETTLEMENT_CLOCK_SKEW_SECONDS": (
        "reconciliation.settlement_clock_skew_seconds",
        float,
    ),
    "RECONCILIATION_PENDING_DEBIT_MAX_AGE_SECONDS": (
        "reconciliation.pending_debit_max_age_seconds",
        float,
    ),
    # EV-8: Warrant freshness window
    "WARRANT_MAX_AGE_SECONDS": ("warrant.max_age_seconds", float),
    "WARRANT_FETCH_TIMEOUT_SECONDS": ("warrant.fetch_timeout_seconds", float),
}


def _apply_env_overrides(raw: dict) -> dict:
    """Apply environment variable overrides to the raw config dict.

    This function mutates the input dict by applying any env var overrides
    found in _ENV_OVERRIDES. The env var value takes precedence over the
    config file value when set.

    Args:
        raw: The raw config dict loaded from JSON.

    Returns:
        The mutated dict with env var overrides applied.
    """
    overrides_applied = []

    for env_var, (path, type_fn) in _ENV_OVERRIDES.items():
        env_value = os.environ.get(env_var)
        if env_value is not None:
            try:
                parsed_value = type_fn(env_value)
                # Navigate the nested dict path (e.g., "confidence.defer_floor")
                parts = path.split(".")
                target = raw
                for part in parts[:-1]:
                    if part not in target:
                        target[part] = {}
                    target = target[part]
                target[parts[-1]] = parsed_value
                overrides_applied.append(f"{env_var}={parsed_value}")
            except (ValueError, TypeError) as exc:
                logger.warning(
                    "Invalid env var override %s=%r: %s — using config default",
                    env_var,
                    env_value,
                    exc,
                )

    if overrides_applied:
        logger.info("Applied env var overrides: %s", ", ".join(overrides_applied))

    return raw


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------


def _active_region() -> str:
    """The deployment region, from the same reader as every regional control.

    ``ControlRegistry`` loads the region ``resolve_deployment_region()``
    returns, which refuses an unknown value rather than falling back; governor
    assembly resolves the jurisdiction contribution from the same source.
    """
    from src.gateway.governance.constants import ControlRegistry

    return ControlRegistry().active_region


class ThresholdsConfigurationError(RuntimeError):
    """Raised when governance_thresholds.json or regional overlays fail validation."""


@lru_cache(maxsize=8)
def load_and_validate_thresholds(
    path: str | None = None, region: str | None = None
) -> GovernanceThresholds:
    """Load and validate governance_thresholds.json for a deployment region.

    Loads the base configuration from the JSON file, overlays the region's
    ``domains`` sections from ``config/thresholds/{REGION}_BASELINE.json``
    (``region`` defaults to the active deployment region), then applies any
    environment variable overrides from _ENV_OVERRIDES. This allows runtime
    tuning while keeping the config files as the single source of truth for
    default values.

    Aborts the Python process immediately (``sys.exit(1)``) if the JSON is
    missing, malformed, cannot take the regional overlay, or fails Pydantic
    validation. This guarantees fail-fast semantics: no threshold drift can
    reach production. Domain sections are validated by their plugin's schema
    at governor assembly.

    Returns:
        A fully-validated ``GovernanceThresholds`` singleton.
    """
    effective_path = (
        path
        if path is not None
        else os.environ.get("GOVERNANCE_THRESHOLDS_PATH", _DEFAULT_CONFIG_PATH)
    )
    resolved = os.path.abspath(effective_path)
    logger.info("Loading governance thresholds from %s", resolved)

    if not os.path.exists(resolved):
        msg = f"governance_thresholds.json not found at {resolved}"
        logger.critical("❌ %s — aborting startup.", msg)
        raise ThresholdsConfigurationError(msg)

    try:
        with open(resolved) as fh:
            raw = json.load(fh)
    except json.JSONDecodeError as exc:
        msg = f"governance_thresholds.json is not valid JSON: {exc}"
        logger.critical("❌ %s", msg)
        raise ThresholdsConfigurationError(msg) from exc

    raw_global_domains = raw.get("domains", {})
    clean_global_domains = (
        {
            str(k): strip_annotations(v)
            for k, v in raw_global_domains.items()
            if not str(k).startswith("_") and isinstance(v, Mapping)
        }
        if isinstance(raw_global_domains, Mapping)
        else {}
    )

    resolved_region = (region if region is not None else _active_region()).upper()
    try:
        raw["domains"] = overlay_domains(
            raw.get("domains", {}), load_regional_domains(resolved_region)
        )
    except RegionalOverlayError as exc:
        msg = f"regional threshold overlay for {resolved_region} failed: {exc}"
        logger.critical("❌ %s — aborting startup.", msg)
        raise ThresholdsConfigurationError(msg) from exc
    raw["region"] = resolved_region

    # Apply environment variable overrides (EV-1 through EV-6)
    raw = _apply_env_overrides(raw)

    try:
        thresholds = GovernanceThresholds(**raw)
    except Exception as exc:  # pydantic.ValidationError
        msg = f"governance_thresholds.json failed schema validation: {exc}"
        logger.critical("❌ %s — aborting startup.", msg)
        raise ThresholdsConfigurationError(msg) from exc
    thresholds._global_domains = clean_global_domains

    logger.info(
        "✅ Governance thresholds validated: region=%s, confidence=%.2f, "
        "defer_floor=%.2f, causal_min_samples=%d, domains=%s",
        thresholds.region,
        thresholds.confidence.agent_threshold,
        thresholds.confidence.defer_floor,
        thresholds.causal.min_samples,
        sorted(thresholds.domains.keys()),
    )
    return thresholds


# ---------------------------------------------------------------------------
# Accessor Functions for Consuming Modules
#
# These functions provide a clean API for modules to access thresholds with
# built-in environment variable override support. They should be used instead
# of directly accessing os.environ.get() for the threshold values.
# ---------------------------------------------------------------------------


_T = TypeVar("_T")


def _record_threshold(dot_path: str, value: _T) -> _T:
    record_dependency(f"{THRESHOLDS_PREFIX}{dot_path}", value)
    return value


def get_agent_confidence_threshold() -> float:
    """ALLOW floor of the confidence band (config default with env override).

    Returns:
        Confidence at or above this value clears the confidence check.
    """
    return _record_threshold(
        "confidence.agent_threshold", THRESHOLDS.confidence.agent_threshold
    )


def get_confidence_defer_floor() -> float:
    """Lower edge of the HITL zone of the confidence band.

    Returns:
        Confidence below this value defers (DEFERRABLE) rather than asking
        for approval (HITL).
    """
    return _record_threshold(
        "confidence.defer_floor", THRESHOLDS.confidence.defer_floor
    )


def get_confidence_min_score() -> float:
    """Get confidence minimum score (config default with env override).

    Returns:
        The minimum confabulation score floor.
    """
    return _record_threshold("confidence.min_score", THRESHOLDS.confidence.min_score)


def get_causal_p_value_threshold() -> float:
    """Get causal lock p-value threshold (config default with env override).

    Returns:
        The p-value significance level for causal lock decisions.
    """
    return _record_threshold(
        "causal.p_value_threshold", THRESHOLDS.causal.p_value_threshold
    )


def get_causal_placebo_effect_magnitude() -> float:
    """Get causal lock placebo effect magnitude (config default with env override).

    Returns:
        The maximum placebo refuter effect magnitude.
    """
    return _record_threshold(
        "causal.placebo_effect_magnitude", THRESHOLDS.causal.placebo_effect_magnitude
    )


def get_causal_risk_boundary() -> float:
    """Get causal lock risk boundary (config default with env override).

    Returns:
        The risk score ceiling with safety margin.
    """
    return _record_threshold("causal.risk_boundary", THRESHOLDS.causal.risk_boundary)


def get_causal_min_samples() -> int:
    """Get causal minimum samples (config default with env override).

    This consolidates CAUSAL_MIN_SAMPLES and CAUSAL_MIN_LIVE_SAMPLES into
    a single source of truth.

    Returns:
        The minimum telemetry samples required for causal model training.
    """
    return _record_threshold("causal.min_samples", THRESHOLDS.causal.min_samples)


def get_kms_batch_max_size() -> int:
    """Get KMS batch max size (config default with env override).

    Returns:
        The maximum number of records per KMS batch signing operation.
    """
    return _record_threshold("kms_batch.max_size", THRESHOLDS.kms_batch.max_size)


def get_kms_batch_enabled() -> bool:
    """Get KMS batch enabled flag (config default with env override).

    Disabled by default for safety; production deployments must enable explicitly.

    Returns:
        True if KMS batch signing is enabled, False otherwise.
    """
    return _record_threshold("kms_batch.enabled", THRESHOLDS.kms_batch.enabled)


def get_telemetry_max_staleness_seconds() -> int:
    """Get telemetry max staleness seconds (config default with env override).

    Returns:
        Maximum age of telemetry observation (seconds) before data is treated
        as stale and the causal gatekeeper fails closed.
    """
    return _record_threshold(
        "telemetry.max_staleness_seconds",
        THRESHOLDS.telemetry.max_staleness_seconds,
    )


def get_causal_cache_ttl_seconds() -> int:
    """Get causal cache TTL seconds (config default with env override).

    Returns:
        TTL for Redis-backed causal result cache. Set to 0 to disable caching.
    """
    return _record_threshold(
        "telemetry.cache_ttl_seconds", THRESHOLDS.telemetry.cache_ttl_seconds
    )


def get_reconciliation_discrepancy_ratio() -> float:
    """Relative discrepancy guard (config default with env override)."""
    return _record_threshold(
        "reconciliation.discrepancy_ratio",
        THRESHOLDS.reconciliation.discrepancy_ratio,
    )


def get_reconciliation_discrepancy_abs_floor() -> float:
    """Absolute discrepancy floor (config default with env override)."""
    return _record_threshold(
        "reconciliation.discrepancy_abs_floor",
        THRESHOLDS.reconciliation.discrepancy_abs_floor,
    )


def get_reconciliation_settlement_lag_seconds() -> float:
    """Fallback settlement window when `settled_through` is not attested."""
    return _record_threshold(
        "reconciliation.settlement_lag_seconds",
        THRESHOLDS.reconciliation.settlement_lag_seconds,
    )


def get_reconciliation_settlement_clock_skew_seconds() -> float:
    """Clock-skew margin subtracted from every settlement cutoff."""
    return _record_threshold(
        "reconciliation.settlement_clock_skew_seconds",
        THRESHOLDS.reconciliation.settlement_clock_skew_seconds,
    )


def get_reconciliation_pending_debit_max_age_seconds() -> float:
    """Age after which an unconfirmed debit is promoted to confirmed."""
    return _record_threshold(
        "reconciliation.pending_debit_max_age_seconds",
        THRESHOLDS.reconciliation.pending_debit_max_age_seconds,
    )


# ---------------------------------------------------------------------------
# Module-level lazy proxy — import this in governance modules without
# performing disk I/O, region resolution, or sys.exit(1) at import time.
# ---------------------------------------------------------------------------


def global_domains_for(thresholds: GovernanceThresholds) -> dict[str, dict[str, Any]]:
    """Return the pre-overlay global ``domains`` sections corresponding to ``thresholds``."""
    captured = getattr(thresholds, "_global_domains", None)
    if isinstance(captured, dict):
        return captured
    return load_global_domains(
        Path(os.environ.get("GOVERNANCE_THRESHOLDS_PATH", _DEFAULT_CONFIG_PATH))
    )


class _LazyThresholdsProxy:
    """Lazy proxy delegating attribute access to the effective GovernanceThresholds."""

    def _resolve(self) -> GovernanceThresholds:
        current = globals().get("THRESHOLDS")
        if current is not None and current is not self:
            return cast(GovernanceThresholds, current)
        return load_and_validate_thresholds()

    def resolve_target(self) -> GovernanceThresholds:
        """Return the concrete GovernanceThresholds instance behind the lazy proxy."""
        return self._resolve()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._resolve(), name)

    def __repr__(self) -> str:
        return repr(self._resolve())

    def __eq__(self, other: object) -> bool:
        return bool(self._resolve() == other)


THRESHOLDS: GovernanceThresholds = cast(GovernanceThresholds, _LazyThresholdsProxy())


def resolve_current_thresholds() -> GovernanceThresholds:
    """Return the active concrete GovernanceThresholds instance without proxy wrapping."""
    current: Any = THRESHOLDS
    if isinstance(current, _LazyThresholdsProxy):
        return current.resolve_target()
    return cast(GovernanceThresholds, current)


def thresholds_digest(thresholds: GovernanceThresholds | None = None) -> str:
    """Return the RFC 8785 JCS SHA-256 hex digest of the effective thresholds.

    Computed over ``target.model_dump(mode="json")`` so the digest reflects
    both ``config/governance_thresholds.json`` and any regional overlay applied
    at load time (NIST SP 800-53 CM-6 / POAM-2026-151 Option 2).
    """
    target = thresholds if thresholds is not None else THRESHOLDS
    canonical_bytes = canonicalize(target.model_dump(mode="json"))
    return hashlib.sha256(canonical_bytes).hexdigest()


def thresholds_loaded_event(
    thresholds: GovernanceThresholds | None = None,
) -> dict[str, Any]:
    """Build the ``GOVERNANCE_THRESHOLDS_LOADED`` evidence-stream payload."""
    target = thresholds if thresholds is not None else THRESHOLDS
    return {
        "type": "GOVERNANCE_THRESHOLDS_LOADED",
        "schema_version": 1,
        "controlId": "CM-6",
        "thresholds_digest": thresholds_digest(target),
        "region": target.region or _active_region(),
        "domain_sections": sorted(target.domains.keys()),
        "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
    }


async def publish_thresholds_loaded(
    sink: Any = None,
    thresholds: GovernanceThresholds | None = None,
) -> str | None:
    """Publish ``GOVERNANCE_THRESHOLDS_LOADED`` to the evidence stream.

    Emitted at gateway startup and periodically via
    :func:`run_thresholds_attestation_loop` so long-lived instances keep an
    in-window CM-6 baseline attestation. No-ops cleanly when the evidence sink
    has no Redis client attached (e.g. hermetic local tests). Under
    ``EVIDENCE_CHAIN_BLOCKING=true``, commits synchronously via
    ``sink.ingest_sync`` so startup fails closed if the evidence chain cannot
    record the active threshold baseline.
    """
    from src.gateway.governance.evidence.stream import (
        get_evidence_sink,
        is_evidence_chain_blocking,
    )

    target_sink = sink if sink is not None else get_evidence_sink()
    if getattr(target_sink, "_redis", None) is None and not getattr(
        target_sink, "is_running", False
    ):
        return None
    event = thresholds_loaded_event(thresholds)
    if is_evidence_chain_blocking():
        commit = await target_sink.ingest_sync(event)
        return str(commit.evidence_id)
    result = await target_sink.ingest(event)
    return str(result) if result is not None else None


THRESHOLDS_ATTESTATION_INTERVAL_ENV = "CAGE_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS"
DEFAULT_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS = 86400
MAX_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS = 86400


def resolve_thresholds_attestation_interval_seconds() -> float:
    """Resolve and validate ``CAGE_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS``.

    Defaults to ``86400`` seconds (24 hours) so long-lived gateway pods
    re-emit ``GOVERNANCE_THRESHOLDS_LOADED`` well inside the 168-hour compliance
    evidence window. Fails closed with ``ValueError`` when configured to an
    empty, non-numeric, non-finite, non-positive, or ``> 86400`` value.
    """
    raw = os.environ.get(THRESHOLDS_ATTESTATION_INTERVAL_ENV)
    if raw is None:
        return float(DEFAULT_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS)
    stripped = raw.strip()
    if not stripped:
        raise ValueError(
            f"{THRESHOLDS_ATTESTATION_INTERVAL_ENV} must not be empty when set"
        )
    try:
        interval = float(stripped)
    except ValueError as exc:
        raise ValueError(
            f"{THRESHOLDS_ATTESTATION_INTERVAL_ENV} must be a positive finite "
            f"number <= {MAX_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS}, got {raw!r}"
        ) from exc
    if (
        not math.isfinite(interval)
        or interval <= 0
        or interval > MAX_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS
    ):
        raise ValueError(
            f"{THRESHOLDS_ATTESTATION_INTERVAL_ENV} must be in "
            f"(0, {MAX_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS}], got {raw!r}"
        )
    return interval


async def run_thresholds_attestation_loop(
    sink: Any = None,
    *,
    thresholds: GovernanceThresholds | None = None,
    interval_seconds: float | None = None,
    max_iterations: int | None = None,
) -> None:
    """Periodically re-emit ``GOVERNANCE_THRESHOLDS_LOADED`` (CM-6) while serving.

    Assumes startup has already published the initial baseline event, so each
    cycle sleeps ``interval_seconds`` first before emitting a refresh event.
    Transient publish exceptions are logged and retried on subsequent cycles so
    periodic compliance attestation does not die silently, while
    ``asyncio.CancelledError`` propagates promptly on shutdown.
    """
    interval = (
        resolve_thresholds_attestation_interval_seconds()
        if interval_seconds is None
        else float(interval_seconds)
    )
    if (
        not math.isfinite(interval)
        or interval <= 0
        or interval > MAX_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS
    ):
        raise ValueError(
            f"interval_seconds must be in "
            f"(0, {MAX_THRESHOLDS_ATTESTATION_INTERVAL_SECONDS}], got {interval_seconds!r}"
        )

    iteration = 0
    while max_iterations is None or iteration < max_iterations:
        await asyncio.sleep(interval)
        try:
            await publish_thresholds_loaded(sink=sink, thresholds=thresholds)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — keep periodic attestation running
            logger.warning(
                "Periodic GOVERNANCE_THRESHOLDS_LOADED emission failed: %s",
                exc,
                exc_info=True,
            )
        iteration += 1
