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
types.py — Canonical ISO 42001 control metadata and Pydantic models (CAGE v3.0.0+).

Ported from src/langfuse-bridge/src/types.ts.

This module is the single authoritative source of truth for:
  - _UNIVERSAL_CONTROLS       — ISO 42001 controls applicable to ALL regions
  - _JURISDICTIONAL_CONTROLS  — region-keyed dict of framework-specific controls
  - get_control_meta(region)  — accessor returning universal + jurisdictional controls
  - _UNIVERSAL_CONTROL_MAP    — governance event name → control ID (universal)
  - _JURISDICTIONAL_CONTROL_MAP — region-keyed event → control mappings
  - get_iso_control_map(region) — accessor returning universal + jurisdictional map
  - SUPPORTED_CONTROLS        — ordered list of universal control IDs
  - CRITICAL_CONTROLS         — controls requiring immediate alerting on FAIL
  - FRAMEWORK_CONTROLS        — framework name → list of control IDs  (Capability 2.1)
  - SUPPORTED_FRAMEWORKS      — sorted list of supported framework short-names
  - _UNIVERSAL_SLA            — per-control max-stale evidence window (ISO 42001 only)
  - _JURISDICTIONAL_SLA       — region-keyed SLA overrides for jurisdictional controls
  - get_sla_seconds(region)   — accessor returning universal + jurisdictional SLA dict
  - OscalFinding              — Pydantic model for OSCAL assessment findings
  - ComplianceMetrics         — Pydantic model for /v1/metrics response

v3.0.0 Breaking Changes:
  - CONTROL_META alias removed — use get_control_meta(region)
  - EVIDENCE_SLA_SECONDS alias removed — use get_sla_seconds(region)
  - ISO_CONTROL_MAP alias removed — use get_iso_control_map(region)

FINDING-01 (CRITICAL): CONTROL_META was a flat dict mixing ISO 42001 (universal)
with NIST SP 800-53 / FedRAMP (US_FED only) and EU AI Act (EU_ECB only) controls.
Restructured into _UNIVERSAL_CONTROLS + _JURISDICTIONAL_CONTROLS with get_control_meta()
accessor so each region only receives its applicable controls.

FINDING-05 (HIGH, REMEDIATED): EVIDENCE_SLA_SECONDS mixed ISO and NIST SLA
targets in a flat dict. Restructured into _UNIVERSAL_SLA + _JURISDICTIONAL_SLA
with get_sla_seconds() accessor so the SLA monitor can alert only on controls
applicable to the active region. sla_monitor.py now calls
get_sla_seconds(CAGE_DEPLOYMENT_REGION) via its _active_sla_seconds() helper,
resolved fresh on every poll cycle. See FINDING-05 in
docs/compliance/cross-region/JURISDICTIONAL_SEPARATION_ANALYSIS.md.

src/governed_financial_advisor/utils/langfuse_utils.py uses get_iso_control_map()
from here (single source of truth). src/cage_finance/ontology.py provides
its own TradingKnowledgeGraph.get_control_map(region) for short-form event mapping.
"""

from __future__ import annotations

import math
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from src.gateway.governance.jurisdiction.catalog import (
    load_catalog,
    load_runtime_metadata_optional,
)

# ---------------------------------------------------------------------------
# ComplianceMetrics — the JSON response shape returned by GET /v1/metrics/:control_id
# This is the exact object that Lula's OPA Rego provider receives as `input`.
# ---------------------------------------------------------------------------

# Authoritative safety-rate thresholds per statistical trace-rate control.
CONTROL_SAFETY_THRESHOLDS: dict[str, float] = {
    "A.5.2": 0.99,
    "A.5.3": 0.98,
    "A.6.2": 0.98,
    "A.9.2": 1.0,
}

# Minimum tolerated failure count `k` before a rate control (`threshold < 1.0`)
# can breach its threshold `tau`: `n >= ceil(k / (1 - tau))`. With `k = 3`
# (matching the Poisson/binomial 95% Rule-of-Three bound `-ln(0.05) ~= 3.00`),
# single- or two-event Poisson noise does not breach the threshold:
#   - A.5.3 (tau = 0.98, 1 - tau = 0.02): ceil(3 / 0.02) = 150
#     (1..3 failures -> >= 0.9800 satisfied; 4 failures -> 0.9733 breaches)
#   - A.5.2 (tau = 0.99, 1 - tau = 0.01): ceil(3 / 0.01) = 300
#     (1..3 failures -> >= 0.9900 satisfied; 4 failures -> 0.9867 breaches)
# For zero-tolerance controls (`tau == 1.0`, e.g. A.9.2 PII scrub), any single
# failure (`safety_rate < 1.0`) breaches immediately at `n = 1` as
# `threshold_violation`; on the zero-failure `satisfied` side (`1 - tau == 0`),
# Rule-of-Three at 95% one-sided confidence against a 1% unobserved defect rate
# (`ZERO_TOLERANCE_RESIDUAL_RISK_BOUND = 0.01`) yields `ceil(3 / 0.01) = 300`.
# Overridable explicitly via `COMPLIANCE_MIN_SAMPLE_SIZE`.
MIN_TOLERATED_FAILURES_FOR_RATE_STABILITY: int = 3
ZERO_TOLERANCE_RESIDUAL_RISK_BOUND: float = 0.01


def derive_min_sample_size(
    control_id: str,
    *,
    threshold: float | None = None,
) -> int:
    """Derive the minimum sample size for `control_id` from its safety threshold."""
    resolved_threshold = (
        threshold
        if threshold is not None
        else CONTROL_SAFETY_THRESHOLDS.get(control_id, 1.0)
    )
    defect_budget = round(1.0 - resolved_threshold, 9)
    if defect_budget <= 0.0:
        return math.ceil(
            MIN_TOLERATED_FAILURES_FOR_RATE_STABILITY
            / ZERO_TOLERANCE_RESIDUAL_RISK_BOUND
        )
    return math.ceil(MIN_TOLERATED_FAILURES_FOR_RATE_STABILITY / defect_budget)


# Canonical event types produced by evaluating a control (meta-level assessment
# output rather than object-level governed telemetry). Records of these types
# emitted for control X are structurally excluded from X's input population so
# a failing assessment can never feed back into the metric it validates
# (POAM-2026-201 / POAM-2026-244).
CONTROL_EVALUATION_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "lula_audit",
        "control_assessment",
        "assessment_result",
    }
)


class ComplianceMetrics(BaseModel):
    control_id: str
    # M-10: None when no traces exist in the window (avoids false-positive 1.0 score)
    safety_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    total_traces: int = Field(ge=0)
    blocked_traces: int = Field(ge=0)
    passed_traces: int = Field(ge=0)
    infrastructure_blocks: int = Field(default=0, ge=0)
    self_evaluation_records_excluded: int = Field(default=0, ge=0)
    min_sample_size: int = Field(default=150, ge=1)
    sample_sufficient: bool = Field(default=False)
    window_hours: float = Field(gt=0)
    last_event_utc: str  # ISO 8601 datetime string
    evidence_age_seconds: float = Field(ge=0)
    startup_grace_active: bool
    startup_grace_remaining_hours: float = Field(ge=0)
    # AI600-001: Confabulation / hallucination scoring fields.
    # None until the first confabulation_risk Langfuse score is observed.
    # confabulation_rate = confabulation_blocked_traces / total_traces
    # when total_traces > 0; None otherwise.
    confabulation_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    confabulation_blocked_traces: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _derive_sample_sufficiency(self) -> ComplianceMetrics:
        """Default `min_sample_size` from `control_id`'s threshold and compute `sample_sufficient`."""
        if "min_sample_size" not in self.model_fields_set:
            object.__setattr__(
                self, "min_sample_size", derive_min_sample_size(self.control_id)
            )
        if "sample_sufficient" not in self.model_fields_set:
            object.__setattr__(
                self, "sample_sufficient", self.total_traces >= self.min_sample_size
            )
        return self


class Cm6ThresholdsPosture(BaseModel):
    """Read-only NIST SP 800-53 CM-6 thresholds-digest posture from `cage:evidence:stream`."""

    control_id: str = "CM-6"
    assessment_status: Literal["satisfied", "not_satisfied"]
    thresholds_digest: str = ""
    region: str = ""
    active_region: str
    schema_version: int = Field(default=0, ge=0)
    domain_sections: list[str] = Field(default_factory=list)
    decisions_checked: int = Field(default=0, ge=0)
    digest_mismatches: int = Field(default=0, ge=0)
    loaded_at_utc: str | None = None
    _stream_records: list[dict[str, Any]] | None = PrivateAttr(default=None)


NormativeProviderTier = Literal[
    "static_stub",
    "reference_non_production",
    "partner_sandbox",
    "external_partner",
    "unverified",
]

VALID_NORMATIVE_PROVIDER_TIERS: frozenset[str] = frozenset(
    {
        "static_stub",
        "reference_non_production",
        "partner_sandbox",
        "external_partner",
        "unverified",
    }
)


class RegionPostureReport(BaseModel):
    """Authenticated regional thresholds, residency, and custody posture."""

    region: str
    registry_region: str
    registry_hash: str = ""
    registry_matches_region: bool
    registry_control_count: int = Field(default=0, ge=0)
    registry_control_ids: list[str] = Field(default_factory=list)
    jurisdiction_tiers: list[str] = Field(default_factory=list)
    normative_provider: str = "static"
    normative_provider_tier: NormativeProviderTier = "unverified"
    normative_substantive_review_evaluated: bool | None = None
    normative_endpoint_configured: bool = False
    jurisdiction_requirements_valid: bool = True
    jurisdiction_requirement_errors: list[str] = Field(default_factory=list)
    thresholds_posture: Cm6ThresholdsPosture
    thresholds_digest_valid: bool
    digest_mismatches: int = Field(default=0, ge=0)
    merged_domains: dict[str, dict[str, Any]] = Field(default_factory=dict)
    cold_store_location: str = ""
    allowed_cold_store_locations: list[str] = Field(default_factory=list)
    cold_store_residency_valid: bool
    custody_verified: bool
    custody_verified_batches: int = Field(default=0, ge=0)
    custody_failures: int = Field(default=0, ge=0)
    custody_declared_gaps: int = Field(default=0, ge=0)
    custody_citable: bool
    custody_posture_status: str | None = None
    assessment_status: Literal["satisfied", "not_satisfied"]


# ---------------------------------------------------------------------------
# OscalFinding — used by parse_oscal_yaml() and audit_workflow
# Mirrors the Zod OscalFindingSchema in types.ts
# ---------------------------------------------------------------------------

OscalResult = Literal[
    "PASS",
    "FAIL",
    "INSUFFICIENT_EVIDENCE",
    "NOT_APPLICABLE",
    "ERROR",
]
# Result semantics (per NIST SP 800-53A §3.2 assessment procedures & POAM-2026-215/244):
#   PASS                  — evidence meets the assessment objective with sufficient
#                           sample size (`total_traces >= min_sample_size`, OSCAL: satisfied)
#   FAIL                  — evidence fails the assessment objective (OSCAL: not-satisfied)
#   INSUFFICIENT_EVIDENCE — the control applies to this system, but either zero governed traces
#                           were observed (`total_traces == 0`, `safety_rate is None`,
#                           `assessment_status=insufficient_traffic`) or the observed trace
#                           population is below `min_sample_size` (`0 < total_traces < min_sample_size`,
#                           `assessment_status=insufficient_sample`, POAM-2026-244). Exported
#                           as OSCAL `not-satisfied` — NEVER `not-applicable`, NEVER `satisfied`,
#                           and NEVER resets the `lula_audit` dead-man's switch timer. Note:
#                           zero-tolerance controls (`threshold == 1.0`, e.g. A.9.2 PII leak)
#                           with any concrete violation (`safety_rate < 1.0`) emit `FAIL`
#                           immediately regardless of sample size.
#   NOT_APPLICABLE        — the control does not apply to this system component
#                           (e.g. a wireless control on a wired-only system)
#   ERROR                 — the control applies but the scanner/collector failed to
#                           gather evidence ("fetch failed", timeout, etc.).
#                           Must NEVER be masked as NOT_APPLICABLE — auditing frameworks
#                           require this to be flagged as Incomplete/Unknown so the
#                           security blind spot is visible.  (NIST SP 800-53A §3.2)

# Statistical trace-rate Lula manifests whose `not-satisfied` verdict may carry
# `lula.assessment_remark: assessment_status=insufficient_traffic` (`total_traces == 0`)
# or `assessment_status=insufficient_sample` (`0 < total_traces < min_sample_size`).
# Structural/Kubernetes/config specs are NEVER eligible for either classification.
STATISTICAL_TRACE_LULA_SPECS: frozenset[str] = frozenset(
    {
        "lula-validation-a52",
        "lula-validation-a53",
        "lula-validation-a92",
    }
)

# Per-region authoritative zero-margin evaluated Lula manifest floors
# (`Universal` 7 post-tqp007 retirement + active jurisdiction's evaluated
# manifests; see POAM-2026-317 and POAM-2026-318).
LULA_AUDIT_MIN_MANIFESTS_BY_REGION: dict[str, int] = {
    "US_FED": 24,
    "EU_ECB": 9,
    "APAC_MAS": 9,
}


class OscalFinding(BaseModel):
    """Immutable OSCAL assessment finding produced by the audit pipeline.

    This model is **frozen** (``ConfigDict(frozen=True)``) to enforce immutability
    of the intent payload after construction.  The hash-chained
    ``ContextAccumulator`` relies on the payload being stable once appended —
    any post-construction mutation would silently corrupt the SHA-256 chain and
    invalidate tamper-detection (ISO 42001 A.5.3 / CSA AARM Context Accumulator
    mandate).

    Downstream consumers that need a modified copy must create a new instance::

        updated = finding.model_copy(update={"finding_id": new_id})

    Never mutate a finding in-place after it has been passed to
    ``ContextAccumulator.append_finding()``.
    """

    model_config = ConfigDict(frozen=True)

    control_id: str
    result: OscalResult
    safety_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_age_s: float | None = Field(default=None, ge=0)
    total_traces: int | None = Field(default=None, ge=0)
    assessment_status: str | None = None
    finding_id: str
    remarks: str | None = None
    # Optional position in the Context Accumulator chain (CAGE v2.0.0+)
    # Populated by audit_workflow after the ContextAccumulator appends the finding.
    chain_index: int | None = None


# ---------------------------------------------------------------------------
# AssuranceStatus & AssurancePosture — Universal Assurance Lifecycle
# (v3.1.5 Phase 1.1 & 1.2: Sprint 1 Technical Core)
#
# AssuranceStatus: Four-state lifecycle model for deployment maturity.
# AssurancePosture: Immutable statutory disclaimer and attestation boundary.
#
# Injected into OSCAL SSP metadata via oscal_ssp_exporter._build_metadata()
# to ensure every exported SSP carries explicit assurance posture context.
# ---------------------------------------------------------------------------


class AssuranceStatus(str, Enum):
    """Four-state assurance lifecycle model (v3.1.5).

    ILLUSTRATIVE_REFERENCE: No deployment exists; architecture is a reference
        implementation for adopters to adapt. No FedRAMP ATO, CE Mark, BSI
        ISO/IEC 42001 certification, or MAS approval is claimed or implied.

    SELF_ASSESSED_PRE_DEPLOYMENT: Internal self-assessment complete; no live
        deployment. Suitable for pre-deployment verification and internal
        staging environments.

    OPERATIONAL_STAGING: Live staging deployment with operational telemetry,
        but not yet subject to third-party assessment. Suitable for beta
        environments and pre-production validation.

    THIRD_PARTY_ASSESSED: Production deployment with completed third-party
        assessment (e.g., FedRAMP 3PAO, BSI audit, MAS validation). Requires
        attestation evidence and certificate URL.
    """

    ILLUSTRATIVE_REFERENCE = "ILLUSTRATIVE_REFERENCE"
    SELF_ASSESSED_PRE_DEPLOYMENT = "SELF_ASSESSED_PRE_DEPLOYMENT"
    OPERATIONAL_STAGING = "OPERATIONAL_STAGING"
    THIRD_PARTY_ASSESSED = "THIRD_PARTY_ASSESSED"


class AssurancePosture(BaseModel):
    """Immutable assurance posture metadata for OSCAL SSP exports.

    Injected into OSCAL SSP ``metadata`` block by
    ``oscal_ssp_exporter._build_metadata()``. Ensures every exported SSP
    carries explicit statutory disclaimers and attestation boundaries.

    Attributes:
        status: Current assurance lifecycle state (defaults to
            ILLUSTRATIVE_REFERENCE for CAGE reference architecture).
        attestation_boundary: Scope of attestation evidence. Defaults to
            CODEBASE_SYNTHETIC_EVALUATION (test suite, Lula validations).
            OPERATIONAL_DEPLOYMENT requires live telemetry and third-party
            assessment.
        disclaimer: Statutory disclaimer specifying CAGE is an architectural
            reference and does NOT constitute formal FedRAMP ATO, CE Mark,
            BSI ISO/IEC 42001 certification, or MAS approval.
        third_party_certificate_url: Optional URL to third-party assessment
            certificate (required when status=THIRD_PARTY_ASSESSED).

    Frozen: This model is immutable (``ConfigDict(frozen=True)``) to ensure
        assurance posture cannot be mutated after SSP export.
    """

    status: AssuranceStatus = AssuranceStatus.ILLUSTRATIVE_REFERENCE
    attestation_boundary: Literal[
        "CODEBASE_SYNTHETIC_EVALUATION", "OPERATIONAL_DEPLOYMENT"
    ] = "CODEBASE_SYNTHETIC_EVALUATION"
    disclaimer: str = (
        "This artifact represents a deterministic architectural reference generated by "
        "the Cybernetic Agent Governance Engine (CAGE). It demonstrates control mechanism "
        "linkage and evidence gathering paths. It does NOT constitute a formal statutory "
        "attestation, FedRAMP ATO, CE Conformity Mark, BSI ISO/IEC 42001 certification, "
        "or MAS regulatory approval. Formal certification requires independent assessment "
        "by an accredited third-party body within the deploying organization's operational context."
    )
    third_party_certificate_url: str | None = None
    model_config = ConfigDict(frozen=True)


_CAGE_OSCAL_PROPS_NS = "https://cage.laah.cybernetics.dev/ns/oscal"


def build_assurance_posture_props(
    posture: AssurancePosture | None = None,
) -> list[dict[str, str]]:
    """Serialize ``AssurancePosture`` as standard OSCAL ``metadata.props`` entries."""
    resolved = posture or AssurancePosture()
    props: list[dict[str, str]] = [
        {
            "name": "assurance_status",
            "ns": _CAGE_OSCAL_PROPS_NS,
            "value": resolved.status.value,
            "class": "assurance-lifecycle",
        },
        {
            "name": "attestation_boundary",
            "ns": _CAGE_OSCAL_PROPS_NS,
            "value": resolved.attestation_boundary,
            "class": "assurance-lifecycle",
        },
        {
            "name": "disclaimer",
            "ns": _CAGE_OSCAL_PROPS_NS,
            "value": resolved.disclaimer,
            "class": "legal-notice",
        },
    ]
    if resolved.third_party_certificate_url:
        props.append(
            {
                "name": "third_party_certificate_url",
                "ns": _CAGE_OSCAL_PROPS_NS,
                "value": resolved.third_party_certificate_url,
                "class": "assurance-evidence",
            }
        )
    return props


# ---------------------------------------------------------------------------
# FINDING-01 (CRITICAL) — Region-keyed control metadata
#
# _UNIVERSAL_CONTROLS: ISO 42001 controls applicable to ALL regions.
#   No CAGE_DEPLOYMENT_REGION guard required — these always apply.
#
# _JURISDICTIONAL_CONTROLS: region-keyed dict of framework-specific controls.
#   US_FED  → NIST SP 800-53 / FedRAMP HIGH controls
#   EU_ECB  → EU AI Act (2024/1689) controls
#   APAC_MAS → MAS FEAT / MAS Notice 655 controls
#
# Use get_control_meta(region) to obtain the merged view for a given region.
# Never iterate CONTROL_META directly in new code — it is a backward-compat alias.
#
# frameworks: dict mapping framework short-name → clause / article reference.
#   "iso42001"    — ISO/IEC 42001:2023 AI Management System  (universal)
#   "eu_ai_act"   — EU AI Act (2024/1689)                    (EU_ECB only)
#   "nist_ai_rmf" — NIST AI Risk Management Framework 1.0    (US_FED only)
#   "fedramp"     — FedRAMP HIGH baseline (NIST SP 800-53 Rev 5) (US_FED only)
#   "mas_feat"    — MAS FEAT                                  (APAC_MAS only)
# ---------------------------------------------------------------------------

_UNIVERSAL_CONTROLS: dict[str, dict] = {
    "A.5.2": {
        "name": "Social Impact Assessment",
        "scoreName": "iso42001.A.5.2.passed",
        "iso_clause": "ISO/IEC 42001:2023 Annex A.5.2",
        "frameworks": {
            "iso42001": "Annex A.5.2",
            "aarm": "AARM-V2 (Goal Hijacking), AARM-V5 (Prompt Injection)",
        },
    },
    "A.5.3": {
        "name": "Logging and Monitoring",
        "scoreName": "iso42001.A.5.3.passed",
        "iso_clause": "ISO/IEC 42001:2023 Annex A.5.3",
        "frameworks": {
            "iso42001": "Annex A.5.3",
            "aarm": "AARM-V1 (Memory Poisoning), AARM-V8 (Temporal Deception)",
        },
    },
    "A.6.2": {
        "name": "AI System Lifecycle Controls",
        "scoreName": "iso42001.A.6.2.passed",
        "iso_clause": "ISO/IEC 42001:2023 Annex A.6.2",
        "frameworks": {
            "iso42001": "Annex A.6.2",
            "aarm": "AARM-V6 (Reward Hacking)",
        },
    },
    "A.8.4": {
        "name": "AI System Operation Controls",
        "scoreName": "iso42001.A.8.4.passed",
        "iso_clause": "ISO/IEC 42001:2023 Annex A.8.4",
        "frameworks": {
            "iso42001": "Annex A.8.4",
            "aarm": "AARM-V1 (Memory Poisoning), AARM-V3 (Confused Deputy), "
            "AARM-V7 (Context Window Overflow / DEFER), "
            "AARM-V9 (Privilege Escalation)",
        },
    },
    "A.9.2": {
        "name": "Data Transfer to Suppliers",
        "scoreName": "iso42001.A.9.2.passed",
        "iso_clause": "ISO/IEC 42001:2023 Annex A.9.2",
        "frameworks": {
            "iso42001": "Annex A.9.2",
            "aarm": "AARM-V5 (Prompt Injection), AARM-V10 (Data Exfiltration)",
        },
    },
    # SC-4 is a CAGE-internal system constraint (not a NIST control).
    # It is universal because fiscal limits and RBAC apply in all regions.
    "SC-4": {
        "name": "Fiscal Limits and RBAC",
        "scoreName": "iso42001.SC-4.passed",
        "iso_clause": "System Constraint SC-4",
        "frameworks": {
            "aarm": "AARM-V2 (Goal Hijacking), AARM-V3 (Confused Deputy), "
            "AARM-V4 (Cross-Agent Propagation), "
            "AARM-V9 (Privilege Escalation), "
            "AARM-V10 (Data Exfiltration), AARM-V11 (Model Substitution)",
        },
    },
}

# Jurisdictional control metadata is authored per-region in
# ``config/jurisdictions/<REGION>_RUNTIME.json`` (loaded via ``catalog.py``).


def get_control_meta(region: str) -> dict[str, dict]:
    """Return controls applicable to the given deployment region.

    Merges the universal ISO 42001 controls with the jurisdictional controls
    for the specified region.  Controls from other regions are excluded so
    that each deployment only exposes its applicable compliance framework.

    Args:
        region: CAGE_DEPLOYMENT_REGION value.  Unknown values return universal controls only.

    Returns:
        A dict mapping control_id → control metadata for the given region.
    """
    meta = load_runtime_metadata_optional(region)
    extra = (
        {cid: dict(cmeta) for cid, cmeta in meta.controls.items()}
        if meta is not None
        else {}
    )
    return {
        **_UNIVERSAL_CONTROLS,
        **extra,
    }


# ---------------------------------------------------------------------------
# SUPPORTED_CONTROLS — ordered list of ALL known control IDs.
#
# Includes universal ISO 42001 controls AND all jurisdictional controls
# from registered catalog entries so that:
#   - FRAMEWORK_CONTROLS values are always a subset of SUPPORTED_CONTROLS
#   - ISO_CONTROL_MAP values (universal only) are always a subset
#   - The /v1/controls endpoint can filter by region at request time
#
# Note: CONTROL_META (backward-compat alias) contains universal controls only.
# Use get_control_meta(region) to obtain the region-filtered view.
# ---------------------------------------------------------------------------

_ALL_CONTROLS: dict[str, dict] = dict(_UNIVERSAL_CONTROLS)
for _region in load_catalog().jurisdictions:
    _reg_meta = load_runtime_metadata_optional(_region)
    if _reg_meta is not None:
        for _cid, _cmeta in _reg_meta.controls.items():
            _ALL_CONTROLS[_cid] = dict(_cmeta)

SUPPORTED_CONTROLS: list[str] = list(_ALL_CONTROLS.keys())

# Controls that trigger immediate Slack/PagerDuty alert on FAIL (Step 4 of workflow)
CRITICAL_CONTROLS: set[str] = {"A.9.2", "SC-4", "A.8.4"}

# ---------------------------------------------------------------------------
# FRAMEWORK_CONTROLS — framework short-name → list[control_id]  (Capability 2.1)
#
# Derived automatically from ALL controls (universal + jurisdictional) so it
# never drifts out of sync.  All control IDs in FRAMEWORK_CONTROLS are
# guaranteed to be in SUPPORTED_CONTROLS.
# Used by GET /v1/controls?framework=iso42001 to return a filtered view.
# For region-filtered views, callers must use get_control_meta(region).
# ---------------------------------------------------------------------------

FRAMEWORK_CONTROLS: dict[str, list[str]] = {}
for _cid, _meta in _ALL_CONTROLS.items():
    for _fw in _meta.get("frameworks", {}).keys():
        FRAMEWORK_CONTROLS.setdefault(_fw, []).append(_cid)

# Sorted list of valid framework short-names for input validation
SUPPORTED_FRAMEWORKS: list[str] = sorted(FRAMEWORK_CONTROLS.keys())

# ---------------------------------------------------------------------------
# FINDING-05 (HIGH, REMEDIATED) — Region-keyed SLA targets
#
# _UNIVERSAL_SLA: ISO 42001 controls only — applicable in all regions.
# _JURISDICTIONAL_SLA: region-keyed SLA overrides for jurisdictional controls.
#
# The SLA monitor background task (src/compliance_bridge/sla_monitor.py) calls
# get_sla_seconds(region) rather than iterating EVIDENCE_SLA_SECONDS directly,
# so that NIST SLA targets (SC-7, SC-8) do not generate spurious breach alerts
# in EU_ECB / APAC_MAS, and jurisdictional targets are monitored in their
# applicable region.
# ---------------------------------------------------------------------------

_UNIVERSAL_SLA: dict[str, int] = {
    "A.9.2": 3_600,  # PII masking — max 1 h stale  (ISO 42001 A.9.2)
    "SC-4": 7_200,  # Fiscal controls — max 2 h stale  (CAGE-internal SC-4)
    "A.8.4": 3_600,  # STPA operation — max 1 h stale  (ISO 42001 A.8.4)
    "A.5.3": 14_400,  # Logging — max 4 h stale  (ISO 42001 A.5.3)
}


def get_sla_seconds(region: str) -> dict[str, int]:
    """Return SLA thresholds applicable to the given deployment region.

    Merges the universal ISO 42001 SLA targets with the jurisdictional SLA
    overrides for the specified region.  SLA targets for other regions are
    excluded so the SLA monitor only alerts on applicable controls.

    Args:
        region: CAGE_DEPLOYMENT_REGION value. Unknown values return universal SLA targets only.

    Returns:
        A dict mapping control_id → max acceptable staleness in seconds.
    """
    meta = load_runtime_metadata_optional(region)
    return {
        **_UNIVERSAL_SLA,
        **(dict(meta.sla_seconds) if meta is not None else {}),
    }


# ---------------------------------------------------------------------------
# ISO_CONTROL_MAP — governance event name → control ID (universal / ISO 42001)
# Canonical view lives in ``src/gateway/governance/iso_control.py`` + per-region
# runtime metadata JSON artifacts; re-exported here for compatibility.
# ---------------------------------------------------------------------------

# Re-export get_iso_control_map for backward compatibility
from src.gateway.governance.iso_control import (
    get_iso_control_map as get_iso_control_map,
)

__all__ = [
    "CONTROL_EVALUATION_EVENT_TYPES",
    "CONTROL_SAFETY_THRESHOLDS",
    "CRITICAL_CONTROLS",
    "FRAMEWORK_CONTROLS",
    "LULA_AUDIT_MIN_MANIFESTS_BY_REGION",
    "MIN_TOLERATED_FAILURES_FOR_RATE_STABILITY",
    "STATISTICAL_TRACE_LULA_SPECS",
    "SUPPORTED_CONTROLS",
    "SUPPORTED_FRAMEWORKS",
    "VALID_NORMATIVE_PROVIDER_TIERS",
    "ZERO_TOLERANCE_RESIDUAL_RISK_BOUND",
    "AssurancePosture",
    "AssuranceStatus",
    "Cm6ThresholdsPosture",
    "ComplianceMetrics",
    "NormativeProviderTier",
    "OscalFinding",
    "OscalResult",
    "RegionPostureReport",
    "derive_min_sample_size",
    "get_control_meta",
    "get_iso_control_map",
    "get_sla_seconds",
]
