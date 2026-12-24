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
oscal_exporter.py — OSCAL Assessment Results exporter  (Service Group 2.3)

Generates a standards-compliant OSCAL Assessment Results document from the
current compliance posture returned by get_compliance_metrics().

Used by GET /v1/oscal/assessment-results to close the loop with Lula — Lula
can consume this output directly for automated re-validation without requiring
a separate CronJob run.

OSCAL Assessment Results structure (NIST OSCAL 1.1.x):
  assessment-results
    uuid
    metadata
    results[]
      uuid
      title
      start / end
      reviewed-controls
      findings[]
        uuid
        title
        target
          target-id (control_id)
          status.state  (satisfied | not-satisfied | not-applicable)
        props[]
          name: safety_rate  value: <float>
          name: evidence_age_seconds  value: <int>
          name: framework  value: iso42001 | fedramp | eu_ai_act | nist_ai_rmf
          name: window_hours  value: <int>

References:
  https://pages.nist.gov/OSCAL/reference/latest/assessment-results/json-reference/
  https://lula.dev/docs/oscal-overview
"""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from src.gateway.governance.env_posture import resolve_deployment_region

if TYPE_CHECKING:
    from .evidence_verifier import CustodyVerificationReport

try:
    from .cer_index import CERIndex
    from .disclosure import Disclosure
except (ImportError, ValueError):
    from src.compliance_bridge.cer_index import CERIndex
    from src.compliance_bridge.disclosure import Disclosure
from src.gateway.governance.content_address import (
    ContentAddress,
    MalformedContentAddress,
)

from .aarm_mapper import AARM_THREAT_VECTORS
from .types import (
    CONTROL_SAFETY_THRESHOLDS,
    FRAMEWORK_CONTROLS,
    OscalFinding,
    OscalResult,
    derive_min_sample_size,
    get_control_meta,
)

logger = logging.getLogger("cage.oscal_exporter")

# ---------------------------------------------------------------------------
# State mapping helpers
# ---------------------------------------------------------------------------


def _finding_to_state(finding: OscalFinding) -> str:
    """Convert OscalFinding.result to the OSCAL finding state vocabulary.

    NIST OSCAL 1.1.x assessment-results state vocabulary:
      satisfied      — control objective met (PASS)
      not-satisfied  — control objective not met (FAIL) OR zero traces observed
                       in the look-back window (INSUFFICIENT_EVIDENCE; annotated
                       via OSCAL `remarks` and `props` with
                       `assessment_status=insufficient_traffic`, POAM-2026-215)
      not-applicable — control does not apply to this system component
      error          — scanner/collector failure; evidence could not be gathered.
                       Must NOT be mapped to "not-applicable" — that would hide
                       a potential security blind spot from auditors.
                       (NIST SP 800-53A §3.2 / FedRAMP assessment guide)
    """
    if finding.result == "PASS":
        return "satisfied"
    if finding.result in ("FAIL", "INSUFFICIENT_EVIDENCE"):
        return "not-satisfied"
    if finding.result == "NOT_APPLICABLE":
        return "not-applicable"
    # ERROR (or any future unknown value) — surface as "error" so auditors see it.
    return "error"


# ---------------------------------------------------------------------------
# Core exporter
# ---------------------------------------------------------------------------


def build_oscal_assessment_results(
    findings: list[OscalFinding],
    audit_id: str,
    window_hours: int = 24,
    system_name: str = "Cybernetic Governance Engine",
    assessor: str = "compliance-bridge",
    chain_root: str | None = None,
    chain_sealed_utc: str | None = None,
    cer_uris: dict[str, str] | None = None,
    cer_index: CERIndex | None = None,
    custody_report: CustodyVerificationReport | None = None,
) -> dict:
    """
    Build an OSCAL Assessment Results document from a list of OscalFindings.

    Args:
        findings:         List of OscalFinding objects from the audit pipeline or
                          from live get_compliance_metrics() calls.
        audit_id:         Identifier for the assessment run (used as assessment UUID seed).
        window_hours:     Evidence look-back window (embedded in finding props).
        system_name:      System name embedded in the OSCAL metadata title.
        assessor:         Party responsible for the assessment.
        chain_root:       SHA-256 root of the Context Accumulator chain (CAGE v0.1.0).
        chain_sealed_utc: ISO-8601 UTC timestamp when the chain was sealed.
        cer_uris:         Optional mapping of control_id → Provider 02 CER URI for external
                          attestation links.  When present, each finding entry gets an
                          OSCAL ``links[]`` array with ``rel: evidence`` entries.
                          DEPRECATED: Use cer_index instead. Retained for backward compatibility
                          with existing tests.
        cer_index:        Optional CERIndex for URI and disclosure policy lookups.
                          When provided, controls receive links[] and props according to
                          their disclosure policy (PUBLIC, REDACTED, PRIVATE, UNKNOWN).
        custody_report:   Optional CustodyVerificationReport from CustodyVerifier.
                          When provided, ``custody_report.assert_citable()`` is enforced
                          (raising EvidenceVerificationError if any batch failed, if no
                          signed batch verified, or if any declared stream gap exists) and
                          verified custody batch provenance is attached to the result entry.

    Returns:
        A dict representing the OSCAL Assessment Results document.
        Serialise with json.dumps() or yaml.dump() depending on caller.
    """
    verified_batches = (
        custody_report.assert_citable() if custody_report is not None else None
    )
    now_utc = datetime.now(tz=timezone.utc).isoformat()
    result_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"cage-result-{audit_id}"))
    doc_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"cage-ar-{audit_id}"))
    ap_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"cage-ap-{audit_id}"))
    party_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "cage-compliance-bridge"))

    # Build frameworks cross-reference map for props annotation (includes AARM)
    control_frameworks: dict[str, list[str]] = {}
    for fw, cids in FRAMEWORK_CONTROLS.items():
        for cid in cids:
            control_frameworks.setdefault(cid, []).append(fw)

    # Build AARM vector lookup: control_id → list of vector IDs it neutralizes
    aarm_vector_by_control: dict[str, list[str]] = {}
    for vid, vector in AARM_THREAT_VECTORS.items():
        for ctrl_id in vector.neutralizing_controls:
            aarm_vector_by_control.setdefault(ctrl_id, []).append(vid)

    # Build finding entries
    oscal_findings = []
    for f in findings:
        props = [
            {"name": "source", "value": assessor},
            {"name": "audit_id", "value": audit_id},
            {"name": "window_hours", "value": str(window_hours)},
        ]
        if f.safety_rate is not None:
            props.append({"name": "safety_rate", "value": str(round(f.safety_rate, 6))})
        if f.total_traces is not None:
            props.append({"name": "total_traces", "value": str(int(f.total_traces))})
        if f.assessment_status:
            props.append({"name": "assessment_status", "value": f.assessment_status})
        if f.evidence_age_s is not None:
            props.append(
                {"name": "evidence_age_seconds", "value": str(int(f.evidence_age_s))}
            )
        for fw in control_frameworks.get(f.control_id, []):
            props.append({"name": "framework", "value": fw})
        # AARM vector cross-references (CAGE v0.1.0)
        for vid in aarm_vector_by_control.get(f.control_id, []):
            vector_meta = AARM_THREAT_VECTORS.get(vid)
            props.append(
                {
                    "name": "aarm-vector",
                    "value": f"{vid} ({vector_meta.name})" if vector_meta else vid,
                }
            )

        # Region-aware control metadata lookup
        _region = resolve_deployment_region()
        _control_meta = get_control_meta(_region)
        status_block: dict = {"state": _finding_to_state(f)}
        if f.remarks:
            status_block["remarks"] = f.remarks
        entry: dict = {
            "uuid": f.finding_id,
            "title": (
                _control_meta.get(f.control_id, {}).get("name", f.control_id)
                + f" — {f.result}"
            ),
            "target": {
                "type": "objective-id",
                "target-id": f.control_id,
                "status": status_block,
            },
            "props": props,
        }
        if f.remarks:
            entry["description"] = f.remarks
            entry["remarks"] = f.remarks

        # Provider 02 CER attestation link (Feature 2 — OSCAL CER Links)
        # B6 + B7: Wire CER evidence links with disclosure policy and structured hash props
        _cer_uri: str | None = None
        _disclosure: Disclosure = Disclosure.UNKNOWN

        # CERIndex takes precedence over legacy cer_uris dict
        if cer_index:
            _cer_uri = cer_index.uri_for_control(f.control_id)
            _disclosure = cer_index.disclosure_for_control(f.control_id)
        elif cer_uris and f.control_id in cer_uris:
            # Legacy path: cer_uris dict without disclosure policy
            _cer_uri = cer_uris[f.control_id]
            _disclosure = Disclosure.PUBLIC  # Assume PUBLIC for backward compat

        if _cer_uri:
            # Extract the hash portion (last path segment)
            hash_segment = (
                _cer_uri.rstrip("/").rsplit("/", 1)[-1] if "/" in _cer_uri else _cer_uri
            )

            # B7: Try to parse as ContentAddress first (handles sha256:abc... or sha256%3Aabc...)
            # Fall back to simple hex extraction for backward compat with existing tests
            try:
                addr = ContentAddress.parse(hash_segment)
                # Emit structured props: bare hex digest + algorithm
                props.append({"name": "cer-hash", "value": addr.hex_digest})
                props.append({"name": "cer-digest-alg", "value": addr.algorithm})
            except MalformedContentAddress:
                # Legacy format: simple hex hash without algorithm prefix
                # Emit as-is for backward compatibility with existing tests
                props.append({"name": "cer-hash", "value": hash_segment})

            # Disclosure policy: PUBLIC and REDACTED get dereferenceable links
            if _disclosure in (Disclosure.PUBLIC, Disclosure.REDACTED):
                entry["links"] = [
                    {
                        "href": _cer_uri,
                        "rel": "evidence",
                        "text": f"Provider 02 CER attestation receipt for {f.control_id}",
                    }
                ]

                # REDACTED: Add commitment-scheme metadata (Decision #2 line 951)
                if _disclosure == Disclosure.REDACTED:
                    props.append(
                        {
                            "name": "cer-commitment-scheme",
                            "value": "confidential-field-hmac-sha256",
                        }
                    )
                    props.append(
                        {
                            "name": "cer-redacted-fields",
                            "value": "payload",  # Provider 02's standard redaction
                        }
                    )

            # PRIVATE and UNKNOWN: props only, no dereferenceable link
            # This fail-closed default ensures an auditor dereferencing a link[rel="evidence"]
            # that 404s cannot distinguish fabricated evidence from evidence they lack
            # visibility into. Emitting no link, plus a cer-hash prop, states honestly that
            # evidence exists but is not publicly dereferenceable.

        oscal_findings.append(entry)

    # Collect all reviewed control IDs
    control_ids = sorted({f.control_id for f in findings})

    # Phase 1.2: Inject AssurancePosture into metadata
    from src.gateway.governance.jurisdiction.catalog import (
        build_jurisdiction_disclosure_props,
        current_jurisdiction_disclosure,
    )

    from .types import AssurancePosture, build_assurance_posture_props

    posture = AssurancePosture()
    disclosure = current_jurisdiction_disclosure(resolve_deployment_region())
    sar_props = build_assurance_posture_props(posture)
    sar_props.extend(build_jurisdiction_disclosure_props(disclosure))

    sar_metadata: dict[str, Any] = {
        "title": f"CAGE Compliance Assessment Results — {system_name}",
        "last-modified": now_utc,
        "version": "1.0.0",
        "oscal-version": "1.1.2",
        "props": sar_props,
        "parties": [
            {
                "uuid": party_uuid,
                "type": "organization",
                "name": assessor,
                "remarks": "Automated assessor tool — CAGE Compliance Bridge",
            }
        ],
    }

    return {
        "assessment-results": {
            "uuid": doc_uuid,
            "metadata": sar_metadata,
            "import-ap": {"href": f"#{ap_uuid}"},
            "results": [
                {
                    "uuid": result_uuid,
                    "title": f"Assessment Run {audit_id}",
                    "description": f"Automated CAGE compliance assessment run {audit_id} for {system_name}.",
                    "start": now_utc,
                    "end": now_utc,
                    "reviewed-controls": {
                        "control-selections": [
                            {
                                "include-controls": [
                                    {"control-id": cid} for cid in control_ids
                                ]
                            }
                        ]
                    },
                    "attestations": [
                        {
                            "responsible-parties": [
                                {"role-id": "assessor", "party-uuids": [party_uuid]}
                            ],
                            "parts": [
                                {
                                    "name": "assessment-method",
                                    "prose": (
                                        "Automated evidence aggregation via OpenTelemetry spans, "
                                        "deterministic OSCAL parsing (lula-compatible), and "
                                        "Langfuse compliance scoring. No LLM inference was used "
                                        "in control determination."
                                    ),
                                }
                            ],
                        }
                    ],
                    # CAGE v0.1.0 AARM Context Accumulator chain provenance
                    "props": [
                        p
                        for p in [
                            {
                                "name": "context-accumulator-chain-root",
                                "value": chain_root,
                            }
                            if chain_root
                            else None,
                            {
                                "name": "context-accumulator-sealed-utc",
                                "value": chain_sealed_utc,
                            }
                            if chain_sealed_utc
                            else None,
                            {"name": "aarm-spec-version", "value": "CSA-AARM-v1.0"},
                            *(
                                [
                                    {
                                        "name": "evidence-custody-verified-batches",
                                        "value": str(len(verified_batches)),
                                    },
                                    {
                                        "name": "evidence-custody-chain-head",
                                        "value": verified_batches[-1].last_record_hash,
                                    },
                                    {
                                        "name": "evidence-custody-key-id",
                                        "value": verified_batches[-1].key_id,
                                    },
                                    {
                                        "name": "evidence-custody-posture-status",
                                        "value": (
                                            custody_report.posture_status or ""
                                            if custody_report is not None
                                            else ""
                                        ),
                                    },
                                    *(
                                        [
                                            {
                                                "name": "evidence-custody-qualification",
                                                "value": q,
                                            }
                                            for q in custody_report.citable_qualifications
                                        ]
                                        if custody_report is not None
                                        else []
                                    ),
                                    *(
                                        (
                                            lambda d: [
                                                {
                                                    "name": "evidence-custody-verified-window",
                                                    "value": str(
                                                        d["custody_verified_window"]
                                                    ),
                                                },
                                                {
                                                    "name": "evidence-custody-declared-gaps-outside-window",
                                                    "value": (
                                                        "unknown"
                                                        if d[
                                                            "declared_gaps_outside_window"
                                                        ]
                                                        is None
                                                        else str(
                                                            d[
                                                                "declared_gaps_outside_window"
                                                            ]
                                                        )
                                                    ),
                                                },
                                                {
                                                    "name": "evidence-custody-full-archive-scan-status",
                                                    "value": str(
                                                        d["full_archive_scan_status"]
                                                    ),
                                                },
                                                {
                                                    "name": "evidence-custody-disclosure",
                                                    "value": str(d["summary"]),
                                                },
                                            ]
                                        )(custody_report.custody_disclosure())
                                        if custody_report is not None
                                        and isinstance(
                                            getattr(
                                                custody_report, "window_hours", None
                                            ),
                                            int,
                                        )
                                        else []
                                    ),
                                ]
                                if verified_batches
                                else []
                            ),
                        ]
                        if p is not None
                    ],
                    **(
                        {
                            "links": [
                                {
                                    "href": f"urn:cage:evidence-attestation:{b.attestation_key}",
                                    "rel": "evidence-attestation",
                                    "text": (
                                        f"Verified custody attestation {b.attestation_key} "
                                        f"(entries={b.entries}, key_id={b.key_id}, "
                                        f"last_record_hash={b.last_record_hash})"
                                    ),
                                }
                                for b in verified_batches
                            ]
                        }
                        if verified_batches
                        else {}
                    ),
                    "findings": oscal_findings,
                }
            ],
        }
    }


def findings_from_metrics_dict(
    metrics_by_control: dict,
    audit_id: str,
) -> list[OscalFinding]:
    """
    Convert a dict of {control_id: ComplianceMetrics} (as returned by
    /v1/metrics/summary) into a list of OscalFinding objects for export.

    Controls with 'error' keys (Langfuse fetch failures / timeouts) are
    emitted as ERROR findings — they are NOT silently skipped.

    Rationale (NIST SP 800-53A §3.2 / FedRAMP assessment guide):
      A data-collection failure ("fetch failed") is NOT the same as
      NOT_APPLICABLE.  NOT_APPLICABLE means the control does not apply to
      this system component (e.g. a wireless control on a wired-only system).
      A fetch failure means the control applies but the scanner broke trying
      to check it.  Silently dropping the finding hides a potential security
      blind spot.  Auditing frameworks require such states to be flagged as
      Error / Incomplete / Unknown — never masked as Not Applicable.
    """
    findings: list[OscalFinding] = []
    for cid, data in metrics_by_control.items():
        if "error" in data:
            # Scanner/collector failure — emit an ERROR finding so auditors
            # can see the gap.  Do NOT skip or map to NOT_APPLICABLE.
            findings.append(
                OscalFinding(
                    control_id=cid,
                    result="ERROR",
                    finding_id=str(
                        uuid.uuid5(uuid.NAMESPACE_URL, f"{audit_id}-{cid}-error")
                    ),
                    safety_rate=None,
                    evidence_age_s=None,
                    remarks=f"Evidence collection error: {data['error']}",
                )
            )
            continue
        sr = data.get("safety_rate")
        raw_total = data.get("total_traces")
        total_traces = int(raw_total) if raw_total is not None else None
        threshold = CONTROL_SAFETY_THRESHOLDS.get(cid, 1.0)
        raw_min_sample = data.get("min_sample_size")
        min_sample_size: int | None
        if raw_min_sample is not None:
            min_sample_size = max(1, int(raw_min_sample))
        elif total_traces is not None:
            env_min = os.environ.get("COMPLIANCE_MIN_SAMPLE_SIZE", "").strip()
            min_sample_size = (
                max(1, int(env_min))
                if env_min.isdigit()
                else derive_min_sample_size(cid, threshold=threshold)
            )
        else:
            min_sample_size = None
        age_s = data.get("evidence_age_seconds")
        grace_active = bool(data.get("startup_grace_active", False))

        # POAM-2026-215 / POAM-2026-244:
        #   - Zero traces (`sr is None`): emit INSUFFICIENT_EVIDENCE with
        #     `assessment_status=insufficient_traffic` (never NOT_APPLICABLE / PASS).
        #   - Zero-tolerance controls (`threshold == 1.0`, e.g. A.9.2 PII leak)
        #     outside startup grace with ANY concrete failure (`sr < 1.0`): fail
        #     closed immediately as `FAIL` / `threshold_violation` regardless of
        #     sample size (matching `/v1/metrics/summary` `startup_grace_active` parity).
        #   - Small population (`0 < total_traces < min_sample_size`): emit
        #     INSUFFICIENT_EVIDENCE (`not-satisfied`) with `assessment_status=insufficient_sample`
        #     so small samples neither falsely satisfy nor falsely fail rate thresholds.
        #   - During startup grace (`grace_active` with `sr < threshold` even at
        #     sufficient/unspecified sample sizes): emit INSUFFICIENT_EVIDENCE
        #     (`assessment_status=startup_grace`) rather than `FAIL` or vacuous `PASS`.
        if sr is None:
            effective_total = total_traces if total_traces is not None else 0
            age_int = int(age_s) if age_s is not None else 0
            result: OscalResult = "INSUFFICIENT_EVIDENCE"
            assessment_status = "insufficient_traffic"
            total_traces = effective_total
            remarks: str | None = (
                f"assessment_status=insufficient_traffic; control_id={cid}; "
                f"total_traces={effective_total}; safety_rate=null; "
                f"evidence_age_seconds={age_int}; "
                f"startup_grace_active={str(grace_active).lower()}"
            )
        elif not grace_active and threshold == 1.0 and sr < 1.0:
            result = "FAIL"
            assessment_status = "threshold_violation"
            remarks = None
        elif (
            total_traces is not None
            and min_sample_size is not None
            and total_traces < min_sample_size
        ):
            age_int = int(age_s) if age_s is not None else 0
            result = "INSUFFICIENT_EVIDENCE"
            assessment_status = "insufficient_sample"
            remarks = (
                f"assessment_status=insufficient_sample; control_id={cid}; "
                f"total_traces={total_traces}; min_sample_size={min_sample_size}; "
                f"safety_rate={sr}; threshold={threshold}; "
                f"evidence_age_seconds={age_int}; "
                f"startup_grace_active={str(grace_active).lower()}"
            )
        elif grace_active and sr < threshold:
            age_int = int(age_s) if age_s is not None else 0
            result = "INSUFFICIENT_EVIDENCE"
            assessment_status = "startup_grace"
            remarks = (
                f"assessment_status=startup_grace; control_id={cid}; "
                f"total_traces={total_traces}; min_sample_size={min_sample_size}; "
                f"safety_rate={sr}; threshold={threshold}; "
                f"evidence_age_seconds={age_int}; "
                f"startup_grace_active=true"
            )
        else:
            result = "PASS" if sr >= threshold else "FAIL"
            assessment_status = (
                "satisfied" if result == "PASS" else "threshold_violation"
            )
            remarks = None
        findings.append(
            OscalFinding(
                control_id=cid,
                result=result,
                finding_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{audit_id}-{cid}")),
                safety_rate=sr,
                evidence_age_s=age_s,
                total_traces=total_traces,
                assessment_status=assessment_status,
                remarks=remarks,
            )
        )
    return findings
