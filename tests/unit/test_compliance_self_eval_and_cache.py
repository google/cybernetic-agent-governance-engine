# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Focused unit tests for POAM-2026-201 / POAM-2026-244 / cold-store hardening.

Verifies:
1. Generalized anti-latch rule (POAM-2026-201): no control's own evaluation
   output (`lula_audit`, `control_assessment`, `assessment_result`,
   `record_role="control_evaluation"`, or explicit `evaluated_control` match)
   may enter that control's own input denominator, across *every* control ID,
   while genuine governed-subject failures remain counted fail-closed.
2. Minimum sample size guard (POAM-2026-244): statistical assessments with
   `0 < total_traces < min_sample_size` report `assessment_status=insufficient_sample`
   (`not-satisfied` / `INSUFFICIENT_EVIDENCE`), except zero-tolerance
   `threshold == 1.0` controls (`A.9.2`) where any `safety_rate < 1.0` fails
   immediately as `threshold_violation`. Neither `insufficient_traffic` nor
   `insufficient_sample` resets the Lula dead-man timer (`POAM-2026-234` item 4).
3. Bounded cold-store scaling (`POAM-2026-244`): process-scoped cold-store client
   reuse, verified immutable WORM batch caching, fail-closed tamper refusal
   (never cached), and `GcsColdStore` keep-alive connection pool sizing.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import fakeredis
import pytest
from fastapi.testclient import TestClient

from src.compliance_bridge import main as bridge_main
from src.compliance_bridge.aarm_mapper import build_aarm_conformance_report
from src.compliance_bridge.evidence_custodian import EvidenceCustodyIntegrityError
from src.compliance_bridge.infra_custody import InfraEvidenceChain
from src.compliance_bridge.metrics import (
    _fetch_from_evidence_stream_sync,
    _is_self_evaluation_record,
    _read_cold_store_records_async,
    _resolve_metrics_cold_store,
    _resolve_min_sample_size,
    get_last_healthy_lula_audit_age_seconds,
    get_last_passing_lula_audit_age_seconds,
    invalidate_compliance_metrics_cache,
)
from src.compliance_bridge.oscal_exporter import (
    build_oscal_assessment_results,
    findings_from_metrics_dict,
)
from src.compliance_bridge.oscal_parser import parse_oscal_yaml
from src.compliance_bridge.types import (
    CONTROL_SAFETY_THRESHOLDS,
    ComplianceMetrics,
    derive_min_sample_size,
)
from src.gateway.governance.env_posture import DeploymentPosture
from src.integrations.storage_gcs.cold_store import GcsColdStore

pytestmark = [pytest.mark.unit, pytest.mark.local]

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "scripts"))

from verify_lula_assessment_results import verify_assessment_results_data  # noqa: E402


def _iso_ago(seconds: float) -> str:
    return (
        (datetime.now(tz=timezone.utc) - timedelta(seconds=seconds))
        .isoformat()
        .replace("+00:00", "Z")
    )


def _gov_pass_record(
    control_id: str,
    *,
    seq: int,
    age_s: float = 30.0,
    event_type: str = "GOVERNANCE_DECISION",
    verdict: str = "ALLOW",
) -> dict[str, Any]:
    return {
        "chain_id": "test-chain-201",
        "sequence": str(seq),
        "timestamp": _iso_ago(age_s),
        "control_id": control_id,
        "event_type": event_type,
        "record_hash": hashlib.sha256(
            f"{control_id}:{seq}:{verdict}".encode()
        ).hexdigest(),
        "payload": json.dumps(
            {
                "control_id": control_id,
                "verdict": verdict,
                "outcome": verdict,
                "action": "market_analysis",
            }
        ),
    }


def _lula_audit_record(
    summary: str,
    *,
    seq: int,
    age_s: float = 30.0,
    evaluated_count: int = 26,
    satisfied_count: int = 26,
    failed_controls: list[str] | None = None,
    insufficient_traffic_controls: list[str] | None = None,
    insufficient_sample_controls: list[str] | None = None,
) -> dict[str, Any]:
    failed = list(failed_controls or [])
    insuff_traffic = list(insufficient_traffic_controls or [])
    insuff_sample = list(insufficient_sample_controls or [])
    return {
        "chain_id": "test-infra-chain",
        "sequence": str(seq),
        "timestamp": _iso_ago(age_s),
        "event_type": "lula_audit",
        "control_id": "A.5.3",
        "record_hash": hashlib.sha256(f"lula:{seq}:{summary}".encode()).hexdigest(),
        "payload": json.dumps(
            {
                "event_type": "lula_audit",
                "summary": summary,
                "evaluated_count": evaluated_count,
                "satisfied_count": satisfied_count,
                "failed_count": len(failed),
                "failed_controls": failed,
                "insufficient_traffic_count": len(insuff_traffic),
                "insufficient_traffic_controls": insuff_traffic,
                "insufficient_sample_count": len(insuff_sample),
                "insufficient_sample_controls": insuff_sample,
            }
        ),
    }


# ---------------------------------------------------------------------------
# 1. Generalized Anti-Latch Rule (POAM-2026-201)
# ---------------------------------------------------------------------------


class TestGeneralizedAntiLatchRule:
    """No control evaluation output for control X may enter X's own input."""

    @pytest.mark.parametrize(
        ("control_id", "event_type"),
        [
            ("A.5.3", "lula_audit"),
            ("A.5.2", "control_assessment"),
            ("A.9.2", "assessment_result"),
            ("SC-4", "lula_validation"),
            ("SC-7", "lula_audit"),
            ("CM-6", "control_assessment"),
        ],
    )
    def test_evaluation_output_targeting_same_control_is_excluded(
        self, control_id: str, event_type: str
    ) -> None:
        rec = {
            "event_type": event_type,
            "control_id": control_id,
            "timestamp": _iso_ago(10),
            "payload": json.dumps(
                {
                    "event_type": event_type,
                    "evaluated_control_id": control_id,
                    "outcome": "FAIL",
                }
            ),
        }
        assert _is_self_evaluation_record(rec, control_id) is True

    def test_evaluation_output_for_different_control_is_not_excluded(self) -> None:
        """An assessment output targeting A.9.2 does not self-evaluate A.5.2."""
        rec = {
            "event_type": "control_assessment",
            "control_id": "A.9.2",
            "payload": json.dumps({"evaluated_control_id": "A.9.2", "outcome": "FAIL"}),
        }
        assert _is_self_evaluation_record(rec, "A.5.2") is False
        assert _is_self_evaluation_record(rec, "A.9.2") is True

    def test_record_role_control_evaluation_excluded_for_explicit_target_list(
        self,
    ) -> None:
        rec = {
            "event_type": "custom_audit_check",
            "payload": json.dumps(
                {
                    "record_role": "control_evaluation",
                    "evaluated_controls": ["A.5.2", "SC-4"],
                    "outcome": "FAIL",
                }
            ),
        }
        assert _is_self_evaluation_record(rec, "A.5.2") is True
        assert _is_self_evaluation_record(rec, "SC-4") is True
        assert _is_self_evaluation_record(rec, "A.5.3") is False

    def test_genuine_runtime_failures_are_never_excluded(self) -> None:
        """Real governed-subject failures must continue lowering safety_rate."""
        for ev in (
            "CBF_ROLLBACK",
            "GOVERNANCE_VIOLATION",
            "cilium_flow_denied",
            "ACTUATION_REFUSAL_RECEIPT",
        ):
            rec = {
                "event_type": ev,
                "control_id": "A.5.3",
                "payload": json.dumps({"event_type": ev, "outcome": "FAIL"}),
            }
            assert _is_self_evaluation_record(rec, "A.5.3") is False

    def test_a53_recovers_immediately_after_lula_audit_fail_burst_without_24h_wait(
        self,
    ) -> None:
        """Simulates the live 2026-11-22 staging failure (5 lula_audit FAILs + 30 healthy traces)."""
        fail_burst = [
            _lula_audit_record(
                "lula_audit FAIL: 23/26 satisfied (3 failed: lula-validation-a53)",
                seq=734 + i,
                age_s=60.0 + i * 3600,
                satisfied_count=23,
                failed_controls=["lula-validation-a53"],
            )
            for i in range(5)
        ]
        healthy_traces = [
            _gov_pass_record("A.5.3", seq=100 + i, age_s=30.0 + i) for i in range(30)
        ]
        with patch(
            "src.compliance_bridge.metrics._query_cage_evidence_records",
            return_value=fail_burst + healthy_traces,
        ):
            metrics = _fetch_from_evidence_stream_sync("A.5.3", 24)

        assert metrics.total_traces == 30
        assert metrics.passed_traces == 30
        assert metrics.blocked_traces == 0
        assert metrics.safety_rate == 1.0
        assert metrics.self_evaluation_records_excluded == 5

    def test_non_a53_control_also_excludes_its_own_control_assessment_output(
        self,
    ) -> None:
        self_eval_fail = {
            "chain_id": "test-infra",
            "sequence": "900",
            "timestamp": _iso_ago(20),
            "control_id": "A.5.2",
            "event_type": "control_assessment",
            "payload": json.dumps(
                {
                    "event_type": "control_assessment",
                    "evaluated_control": "A.5.2",
                    "outcome": "FAIL",
                }
            ),
        }
        healthy_traces = [
            _gov_pass_record("A.5.2", seq=i, age_s=10 + i) for i in range(32)
        ]
        with patch(
            "src.compliance_bridge.metrics._query_cage_evidence_records",
            return_value=[self_eval_fail, *healthy_traces],
        ):
            metrics = _fetch_from_evidence_stream_sync("A.5.2", 24)

        assert metrics.total_traces == 32
        assert metrics.safety_rate == 1.0
        assert metrics.self_evaluation_records_excluded == 1

    def test_genuine_cbf_rollback_still_lowers_a53_safety_rate(self) -> None:
        healthy_traces = [
            _gov_pass_record("A.5.3", seq=i, age_s=30 + i) for i in range(29)
        ]
        failure = {
            "chain_id": "test-chain-201",
            "sequence": "999",
            "timestamp": _iso_ago(15),
            "control_id": "A.5.3",
            "event_type": "CBF_ROLLBACK",
            "payload": json.dumps({"event_type": "CBF_ROLLBACK", "outcome": "FAIL"}),
        }
        with patch(
            "src.compliance_bridge.metrics._query_cage_evidence_records",
            return_value=[*healthy_traces, failure],
        ):
            metrics = _fetch_from_evidence_stream_sync("A.5.3", 24)

        assert metrics.total_traces == 30
        assert metrics.passed_traces == 29
        assert metrics.blocked_traces == 1
        assert metrics.self_evaluation_records_excluded == 0
        assert metrics.safety_rate == pytest.approx(29 / 30, rel=1e-4)

    def test_poam_2026_327_compensatory_and_wait_rollback_buckets_for_ctrl_mrm_004(
        self,
    ) -> None:
        """POAM-2026-327: compensatory ROLLED_BACK never depresses A.5.3/A.6.2, WAIT excludes, UNLEDGERED penalizes."""
        healthy_traces = [
            _gov_pass_record("CTRL_MRM_004", seq=i, age_s=30 + i) for i in range(14)
        ]
        compensatory_rb = {
            "chain_id": "test-chain-327",
            "sequence": "900",
            "timestamp": _iso_ago(20),
            "control_id": "CTRL_MRM_004",
            "event_type": "CBF_ROLLBACK",
            "payload": json.dumps(
                {
                    "type": "CBF_ROLLBACK",
                    "controlId": "CTRL_MRM_004",
                    "status": "ROLLED_BACK",
                    "debit_id": "deb-comp",
                }
            ),
        }
        wait_infra_rb = {
            "chain_id": "test-chain-327",
            "sequence": "901",
            "timestamp": _iso_ago(15),
            "control_id": "CTRL_MRM_004",
            "event_type": "CBF_ROLLBACK",
            "payload": json.dumps(
                {
                    "type": "CBF_ROLLBACK",
                    "controlId": "CTRL_MRM_004",
                    "status": "ROLLED_BACK",
                    "failure_kind": "STATE_UNAVAILABLE",
                    "debit_id": "deb-wait",
                }
            ),
        }
        unledgered_rb = {
            "chain_id": "test-chain-327",
            "sequence": "902",
            "timestamp": _iso_ago(10),
            "control_id": "CTRL_MRM_004",
            "event_type": "CBF_ROLLBACK",
            "payload": json.dumps(
                {
                    "type": "CBF_ROLLBACK",
                    "controlId": "CTRL_MRM_004",
                    "status": "ROLLED_BACK_UNLEDGERED",
                    "debit_id": "deb-unledgered",
                }
            ),
        }
        for cid in ("A.5.3", "A.6.2"):
            with patch(
                "src.compliance_bridge.metrics._query_cage_evidence_records",
                return_value=[*healthy_traces, compensatory_rb, wait_infra_rb],
            ):
                clean = _fetch_from_evidence_stream_sync(cid, 24)
            assert clean.total_traces == 15
            assert clean.passed_traces == 15
            assert clean.blocked_traces == 0
            assert clean.infrastructure_blocks == 1
            assert clean.safety_rate == 1.0

            with patch(
                "src.compliance_bridge.metrics._query_cage_evidence_records",
                return_value=[
                    *healthy_traces,
                    compensatory_rb,
                    wait_infra_rb,
                    unledgered_rb,
                ],
            ):
                penalized = _fetch_from_evidence_stream_sync(cid, 24)
            assert penalized.total_traces == 16
            assert penalized.passed_traces == 15
            assert penalized.blocked_traces == 1
            assert penalized.infrastructure_blocks == 1
            assert penalized.safety_rate == pytest.approx(15 / 16, rel=1e-4)


# ---------------------------------------------------------------------------
# 2. Minimum Sample Size & `insufficient_sample` (POAM-2026-244 / 234 #4)
# ---------------------------------------------------------------------------


class TestMinimumSampleSizeFloor:
    """Verify minimum population floor across metrics, OSCAL, verifier, and bridge."""

    def test_derive_and_resolve_min_sample_size_from_threshold(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # ceil(3 / (1 - 0.98)) == 150 (1..3 failures stay >= 0.9800; 4 breaches)
        assert derive_min_sample_size("A.5.3") == 150
        assert (150 - 1) / 150 >= 0.98
        assert (150 - 3) / 150 >= 0.98
        assert (150 - 4) / 150 < 0.98

        # ceil(3 / (1 - 0.99)) == 300 (1..3 failures stay >= 0.9900; 4 breaches)
        assert derive_min_sample_size("A.5.2") == 300
        assert (300 - 3) / 300 >= 0.99
        assert (300 - 4) / 300 < 0.99

        # Zero-tolerance A.9.2 (threshold=1.0): Rule-of-Three at alpha=0.01 -> 300
        # A.6.2 (threshold=0.98, shared CTRL_MRM_004 scope with A.5.3): -> 150
        assert derive_min_sample_size("A.9.2") == 300
        assert derive_min_sample_size("A.6.2") == 150

        monkeypatch.delenv("COMPLIANCE_MIN_SAMPLE_SIZE", raising=False)
        assert _resolve_min_sample_size("A.5.3") == 150
        assert _resolve_min_sample_size("A.6.2") == 150
        assert _resolve_min_sample_size("A.5.2") == 300
        assert _resolve_min_sample_size("A.9.2") == 300
        monkeypatch.setenv("COMPLIANCE_MIN_SAMPLE_SIZE", "50")
        assert _resolve_min_sample_size("A.5.3") == 50
        assert _resolve_min_sample_size("A.5.2") == 50
        monkeypatch.setenv("COMPLIANCE_MIN_SAMPLE_SIZE", "0")
        assert _resolve_min_sample_size("A.5.3") == 1
        monkeypatch.setenv("COMPLIANCE_MIN_SAMPLE_SIZE", "not-a-number")
        assert _resolve_min_sample_size("A.5.3") == 150
        assert _resolve_min_sample_size("A.5.2") == 300

    def test_oscal_exporter_and_parser_insufficient_sample_vs_zero_tolerance(
        self,
    ) -> None:
        now_iso = _iso_ago(60)
        # Crucial statistical property: 1 failure in 30 on A.5.3 gives 29/30 = 0.9667 < 0.98,
        # which is below the derived floor of 150 and MUST emit insufficient_sample
        # rather than falsely breaching 0.98 on single-event noise!
        m_a53_one_in_thirty = ComplianceMetrics(
            control_id="A.5.3",
            safety_rate=round(29 / 30, 4),
            total_traces=30,
            passed_traces=29,
            blocked_traces=1,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=False,
            startup_grace_remaining_hours=0.0,
        )
        assert m_a53_one_in_thirty.min_sample_size == 150
        assert m_a53_one_in_thirty.sample_sufficient is False
        m_a52_low_rate = ComplianceMetrics(
            control_id="A.5.2",
            safety_rate=0.75,
            total_traces=20,
            passed_traces=15,
            blocked_traces=5,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=False,
            startup_grace_remaining_hours=0.0,
        )
        assert m_a52_low_rate.min_sample_size == 300
        # Zero-tolerance A.9.2 (threshold == 1.0): a single violation MUST fail
        # immediately as threshold_violation even when total_traces < min_sample_size!
        m_a92_single_violation = ComplianceMetrics(
            control_id="A.9.2",
            safety_rate=0.5,
            total_traces=2,
            passed_traces=1,
            blocked_traces=1,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=False,
            startup_grace_remaining_hours=0.0,
        )
        findings_in = findings_from_metrics_dict(
            {
                "A.5.3": m_a53_one_in_thirty.model_dump(),
                "A.5.2": m_a52_low_rate.model_dump(),
                "A.9.2": m_a92_single_violation.model_dump(),
            },
            "poam-244-sample-floor",
        )
        doc = build_oscal_assessment_results(
            findings=findings_in,
            audit_id="poam-244-sample-floor",
        )
        findings = {
            f["target"]["target-id"]: f
            for f in doc["assessment-results"]["results"][0]["findings"]
        }
        assert findings["A.5.3"]["target"]["status"]["state"] == "not-satisfied"
        assert "assessment_status=insufficient_sample" in findings["A.5.3"]["remarks"]
        assert findings["A.5.2"]["target"]["status"]["state"] == "not-satisfied"
        assert "assessment_status=insufficient_sample" in findings["A.5.2"]["remarks"]
        assert findings["A.9.2"]["target"]["status"]["state"] == "not-satisfied"
        a92_props = {p["name"]: p["value"] for p in findings["A.9.2"]["props"]}
        assert a92_props["assessment_status"] == "threshold_violation"

        # Round-trip through OSCAL YAML parser
        import yaml

        parsed = {f.control_id: f for f in parse_oscal_yaml(yaml.safe_dump(doc))}
        assert parsed["A.5.3"].result == "INSUFFICIENT_EVIDENCE"
        assert parsed["A.5.2"].result == "INSUFFICIENT_EVIDENCE"
        assert parsed["A.9.2"].result == "FAIL"

        # Zero-tolerance A.9.2 with 1.0 rate but < 30 traces stays insufficient_sample
        m_a92_small_clean = ComplianceMetrics(
            control_id="A.9.2",
            safety_rate=1.0,
            total_traces=10,
            passed_traces=10,
            blocked_traces=0,
            min_sample_size=30,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=False,
            startup_grace_remaining_hours=0.0,
        )
        doc_clean = build_oscal_assessment_results(
            findings=findings_from_metrics_dict(
                {"A.9.2": m_a92_small_clean.model_dump()},
                "poam-244-a92-small-clean",
            ),
            audit_id="poam-244-a92-small-clean",
        )
        f_a92 = doc_clean["assessment-results"]["results"][0]["findings"][0]
        assert f_a92["target"]["status"]["state"] == "not-satisfied"
        assert "assessment_status=insufficient_sample" in f_a92["remarks"]

    def test_a62_threshold_and_startup_grace_parity_with_metrics_summary(
        self,
    ) -> None:
        """A.6.2 uses 0.98 threshold and findings_from_metrics_dict matches /v1/metrics/summary on startup_grace."""
        assert CONTROL_SAFETY_THRESHOLDS["A.6.2"] == pytest.approx(0.98)
        now_iso = _iso_ago(60)

        # 1. A.6.2 small population (14/15 = 0.9333, e.g. single CBF_ROLLBACK):
        # must stay insufficient_sample regardless of startup grace -> AARM-V6 UNKNOWN (not EXPOSED).
        for grace_active in (True, False):
            m_a62 = ComplianceMetrics(
                control_id="A.6.2",
                safety_rate=0.9333,
                total_traces=15,
                passed_traces=14,
                blocked_traces=1,
                min_sample_size=150,
                window_hours=24.0,
                evidence_age_seconds=60.0,
                last_event_utc=now_iso,
                startup_grace_active=grace_active,
                startup_grace_remaining_hours=5.5 if grace_active else 0.0,
            )
            findings_a62 = findings_from_metrics_dict(
                {"A.6.2": m_a62.model_dump()},
                f"a62-grace-{grace_active}",
            )
            assert findings_a62[0].result == "INSUFFICIENT_EVIDENCE"
            assert findings_a62[0].assessment_status == "insufficient_sample"
            report_a62 = build_aarm_conformance_report(
                findings_a62, audit_id=f"aarm-a62-{grace_active}"
            )
            v6 = next(v for v in report_a62.vectors if v.vector_id == "AARM-V6")
            assert v6.status == "UNKNOWN"
            assert report_a62.exposed == 0

        # 2. Zero-tolerance control (threshold=1.0) during startup_grace_active=True:
        # matches /v1/metrics/summary by suppressing threshold_violation until grace ends.
        m_a92_grace = ComplianceMetrics(
            control_id="A.9.2",
            safety_rate=0.9,
            total_traces=10,
            passed_traces=9,
            blocked_traces=1,
            min_sample_size=300,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=True,
            startup_grace_remaining_hours=5.0,
        )
        m_unmapped_grace = ComplianceMetrics(
            control_id="SC-4",
            safety_rate=0.95,
            total_traces=20,
            passed_traces=19,
            blocked_traces=1,
            min_sample_size=300,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=True,
            startup_grace_remaining_hours=5.0,
        )
        findings_grace = findings_from_metrics_dict(
            {
                "A.9.2": m_a92_grace.model_dump(),
                "SC-4": m_unmapped_grace.model_dump(),
            },
            "grace-zero-tol-parity",
        )
        assert {f.control_id: f.result for f in findings_grace} == {
            "A.9.2": "INSUFFICIENT_EVIDENCE",
            "SC-4": "INSUFFICIENT_EVIDENCE",
        }
        assert all(f.assessment_status == "insufficient_sample" for f in findings_grace)
        assert build_aarm_conformance_report(findings_grace, "aarm-grace").exposed == 0

        # 3. Sufficient sample during startup grace suppresses FAIL as `startup_grace`
        # without emitting vacuous PASS; ending grace flips to FAIL.
        m_a62_suff_grace = ComplianceMetrics(
            control_id="A.6.2",
            safety_rate=0.95,
            total_traces=200,
            passed_traces=190,
            blocked_traces=10,
            min_sample_size=150,
            window_hours=24.0,
            evidence_age_seconds=60.0,
            last_event_utc=now_iso,
            startup_grace_active=True,
            startup_grace_remaining_hours=4.0,
        )
        f_suff_grace = findings_from_metrics_dict(
            {"A.6.2": m_a62_suff_grace.model_dump()}, "suff-grace"
        )[0]
        assert f_suff_grace.result == "INSUFFICIENT_EVIDENCE"
        assert f_suff_grace.assessment_status == "startup_grace"

        m_a62_suff_live = m_a62_suff_grace.model_copy(
            update={"startup_grace_active": False, "startup_grace_remaining_hours": 0.0}
        )
        f_suff_live = findings_from_metrics_dict(
            {"A.6.2": m_a62_suff_live.model_dump()}, "suff-live"
        )[0]
        assert f_suff_live.result == "FAIL"
        assert f_suff_live.assessment_status == "threshold_violation"

        # 4. End-to-end endpoint parity between /v1/metrics/summary and /v1/aarm/conformance-report
        sample_metrics = {
            "A.6.2": m_a62.model_copy(update={"startup_grace_active": True}),
            "A.9.2": m_a92_grace,
        }

        async def _fake_get_metrics(
            cid: str, window_hours: int = 24
        ) -> ComplianceMetrics:
            if cid in sample_metrics:
                return sample_metrics[cid]
            return ComplianceMetrics(
                control_id=cid,
                safety_rate=None,
                total_traces=0,
                passed_traces=0,
                blocked_traces=0,
                window_hours=float(window_hours),
                evidence_age_seconds=0.0,
                last_event_utc=now_iso,
                startup_grace_active=True,
                startup_grace_remaining_hours=5.0,
            )

        with (
            patch.object(
                bridge_main, "get_compliance_metrics", side_effect=_fake_get_metrics
            ),
            patch.object(
                bridge_main,
                "_verify_report_custody_if_required",
                new=AsyncMock(return_value=None),
            ),
        ):
            client = TestClient(bridge_main.app)
            summary = client.get("/v1/metrics/summary?window_hours=24").json()
            aarm = client.get(
                "/v1/aarm/conformance-report?window_hours=24&verify_custody=false"
            ).json()["report"]
            assert summary["failing_controls"] == []
            assert aarm["exposed"] == 0

    def test_verify_lula_assessment_results_fails_closed_on_insufficient_sample(
        self,
    ) -> None:
        doc = {
            "assessment-results": {
                "results": [
                    {
                        "title": "a53",
                        "observations": [
                            {
                                "uuid": "obs-1",
                                "description": "A.5.3",
                                "relevant-evidence": [
                                    {
                                        "remarks": (
                                            "lula.assessment_remark: "
                                            "assessment_status=insufficient_sample; "
                                            "control_id=A.5.3; total_traces=15; "
                                            "min_sample_size=30"
                                        )
                                    }
                                ],
                            }
                        ],
                        "findings": [
                            {
                                "uuid": "f-1",
                                "target": {
                                    "target-id": "A.5.3",
                                    "status": {"state": "not-satisfied"},
                                },
                                "remarks": (
                                    "assessment_status=insufficient_sample; "
                                    "total_traces=15; min_sample_size=30"
                                ),
                            }
                        ],
                    }
                ]
            }
        }
        ok, errors = verify_assessment_results_data(doc)
        assert ok is False
        assert any("not-satisfied" in e for e in errors)

    def test_deadman_rejects_both_insufficient_traffic_and_insufficient_sample(
        self,
    ) -> None:
        """POAM-2026-234 item 4: dead-man resets strictly on clean PASS runs."""
        older_pass = _lula_audit_record(
            "lula_audit PASS: 26/26 active validations satisfied",
            seq=1,
            age_s=10_000.0,
        )
        newer_insuff_traffic = _lula_audit_record(
            "lula_audit INSUFFICIENT_TRAFFIC: 23/26 satisfied (3 insufficient_traffic, 0 failed)",
            seq=2,
            age_s=60.0,
            satisfied_count=23,
            insufficient_traffic_controls=[
                "lula-validation-a52",
                "lula-validation-a53",
                "lula-validation-a92",
            ],
        )
        newer_insuff_sample = _lula_audit_record(
            "lula_audit INSUFFICIENT_SAMPLE: 25/26 satisfied (1 insufficient_sample, 0 failed)",
            seq=3,
            age_s=10.0,
            satisfied_count=25,
            insufficient_sample_controls=["lula-validation-a53"],
        )

        # Question 2 (statistical pass): without a clean 26/26 PASS, returns (None, None)
        # Question 1 (auditor liveness): advances on healthy INSUFFICIENT_SAMPLE / INSUFFICIENT_TRAFFIC
        with patch(
            "src.compliance_bridge.metrics._query_cage_evidence_records",
            return_value=[newer_insuff_sample, newer_insuff_traffic],
        ):
            age_s, ts = get_last_passing_lula_audit_age_seconds(window_hours=24)
            healthy_age_s, healthy_ts = get_last_healthy_lula_audit_age_seconds(
                window_hours=24
            )
        assert age_s is None and ts is None
        assert healthy_age_s is not None and healthy_age_s < 60.0
        assert healthy_ts is not None

        # Non-statistical control claiming insufficient_sample NEVER advances healthy age
        spoofed_ac3 = _lula_audit_record(
            "lula_audit INSUFFICIENT_SAMPLE: 25/26 satisfied (1 insufficient_sample, 0 failed)",
            seq=4,
            age_s=5.0,
            satisfied_count=25,
            insufficient_sample_controls=["lula-validation-ac3"],
        )
        with patch(
            "src.compliance_bridge.metrics._query_cage_evidence_records",
            return_value=[spoofed_ac3],
        ):
            bad_age_s, bad_ts = get_last_healthy_lula_audit_age_seconds(window_hours=24)
        assert bad_age_s is None and bad_ts is None

        # With an older clean PASS, neither newer record advances statistical pass age,
        # while healthy run age reflects the newer 10s run
        with patch(
            "src.compliance_bridge.metrics._query_cage_evidence_records",
            return_value=[newer_insuff_sample, newer_insuff_traffic, older_pass],
        ):
            age_s, ts = get_last_passing_lula_audit_age_seconds(window_hours=24)
            healthy_age_s, _ = get_last_healthy_lula_audit_age_seconds(window_hours=24)
        assert age_s is not None and age_s >= 9900.0
        assert ts is not None
        assert healthy_age_s is not None and healthy_age_s < 60.0

    def test_infra_events_records_insufficient_sample_and_fails_closed_on_non_statistical(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_server = fakeredis.FakeServer()
        chain = InfraEvidenceChain(
            fakeredis.FakeAsyncRedis(server=fake_server, decode_responses=True),
            stream_key="cage:test:infra:sample-floor",
        )
        bridge_main.app.state.infra_evidence_chain = chain
        mock_notifier = MagicMock()
        mock_notifier.send_critical_alert = AsyncMock()
        mock_custodian = MagicMock()
        mock_custodian.run_forever = AsyncMock()
        mock_custodian.aclose = AsyncMock()
        mock_custodian.flush_once = AsyncMock(return_value=MagicMock(entries=1))
        mock_verifier = MagicMock()
        mock_verifier.run_forever = AsyncMock()
        mock_verifier.aclose = AsyncMock()
        monkeypatch.setenv("EVIDENCE_STREAM_ENABLED", "true")
        monkeypatch.setenv(
            "CAGE_TRUSTED_OPERATOR_IDENTITIES", "reviewer:compliance@example.com"
        )
        monkeypatch.delenv("REDIS_URL", raising=False)
        monkeypatch.delenv("EVIDENCE_STREAM_REDIS_URL", raising=False)
        l5d_client = "cage-lula-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
        pod_ip = "10.0.0.42"
        client_ctx = TestClient(
            bridge_main.app,
            client=(pod_ip, 50000),
            base_url=f"http://{pod_ip}:3001",
            raise_server_exceptions=False,
        )

        with (
            patch("src.compliance_bridge.main.validate_langfuse_credentials"),
            patch("src.compliance_bridge.main.validate_notifier_config"),
            patch(
                "src.compliance_bridge.evidence_custodian.EvidenceCustodian.from_env",
                return_value=mock_custodian,
            ),
            patch(
                "src.compliance_bridge.evidence_verifier.CustodyVerifier.from_env",
                return_value=mock_verifier,
            ),
            patch("src.compliance_bridge.main.Langfuse", return_value=MagicMock()),
            patch(
                "src.compliance_bridge.main.create_notifier",
                return_value=mock_notifier,
            ),
            client_ctx as client,
        ):
            ok_resp = client.post(
                "/v1/infra/events",
                headers={
                    "l5d-client-id": l5d_client,
                    "Idempotency-Key": "sample-floor-ok",
                },
                json={
                    "event_type": "lula_audit",
                    "timestamp_utc": "2026-11-22T10:00:00Z",
                    "control_hint": "A.5.3",
                    "summary": (
                        "lula_audit INSUFFICIENT_SAMPLE: 25/26 satisfied "
                        "(1 not-satisfied [insufficient_sample]: lula-validation-a53)"
                    ),
                    "evaluated_count": 26,
                    "satisfied_count": 25,
                    "failed_controls": [],
                    "insufficient_traffic_controls": [],
                    "insufficient_sample_controls": ["lula-validation-a53"],
                },
            )
            assert ok_resp.status_code == 200, ok_resp.text
            mock_notifier.send_critical_alert.assert_not_called()
            assert (
                bridge_main.LULA_AUDIT_INSUFFICIENT_SAMPLE_CONTROLS._value.get() == 1.0
            )

            # Non-statistical spec claiming insufficient_sample MUST fail closed and page
            bad_resp = client.post(
                "/v1/infra/events",
                headers={
                    "l5d-client-id": l5d_client,
                    "Idempotency-Key": "sample-floor-spoofed",
                },
                json={
                    "event_type": "lula_audit",
                    "timestamp_utc": "2026-11-22T10:05:00Z",
                    "control_hint": "A.5.3",
                    "summary": (
                        "lula_audit INSUFFICIENT_SAMPLE: 25/26 satisfied "
                        "(1 not-satisfied [insufficient_sample]: lula-validation-sc7)"
                    ),
                    "evaluated_count": 26,
                    "satisfied_count": 25,
                    "failed_controls": [],
                    "insufficient_sample_controls": ["lula-validation-sc7"],
                },
            )
            assert bad_resp.status_code == 200, bad_resp.text
            mock_notifier.send_critical_alert.assert_called_once()


# ---------------------------------------------------------------------------
# 3. Cold-Store Caching, Process Reuse, & Pool Sizing (POAM-2026-244)
# ---------------------------------------------------------------------------


class _FakeWormColdStore:
    """In-memory cold store recording `get()` calls for batch-cache verification."""

    def __init__(self, objects: dict[str, bytes], bucket: str = "unit-worm") -> None:
        self._objects = dict(objects)
        self._bucket_name = bucket
        self.list_calls = 0
        self.get_calls: list[str] = []

    async def list_keys(self, prefix: str) -> list[str]:
        self.list_calls += 1
        return sorted(k for k in self._objects if k.startswith(prefix))

    async def get(self, key: str) -> bytes:
        self.get_calls.append(key)
        return self._objects[key]


def _signed_v2_attestation(content_sha256: str) -> bytes:
    return json.dumps(
        {
            "schema": "cage-evidence-batch/2",
            "signature_status": "SIGNED",
            "evidentiary": True,
            "deployment_posture": "staging",
            "content_sha256": content_sha256,
            "signature": {
                "algorithm": "EC_SIGN_P256_SHA256",
                "key_id": "projects/test/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
                "value": "dGVzdC1zaWduYXR1cmU=",
            },
        }
    ).encode("utf-8")


class TestColdStoreReadCachingAndPooling:
    """Verify verified-batch caching, fail-closed tamper refusal, and client reuse."""

    def teardown_method(self) -> None:
        invalidate_compliance_metrics_cache(None)

    def test_verified_batch_cache_avoids_re_downloading_immutable_signed_batches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        invalidate_compliance_metrics_cache(None)
        monkeypatch.setenv("CAGE_DEPLOYMENT_POSTURE", "enforcing_staging")
        now = datetime.now(tz=timezone.utc)
        day_prefix = f"evidence-stream/{now.strftime('%Y/%m/%d')}/chain-1"
        rec_line = json.dumps(_gov_pass_record("A.5.3", seq=1, age_s=120.0)).encode(
            "utf-8"
        )
        ndjson_key = f"{day_prefix}/000000000001-000000000001.ndjson"
        att_key = f"{day_prefix}/000000000001-000000000001.attestation.json"
        att_bytes = _signed_v2_attestation(hashlib.sha256(rec_line).hexdigest())
        store = _FakeWormColdStore({ndjson_key: rec_line, att_key: att_bytes})

        with patch(
            "src.compliance_bridge.metrics.resolve_posture",
            return_value=DeploymentPosture.DEV,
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
        assert first_gets == 2  # ndjson + attestation fetched once
        assert len(store.get_calls) == first_gets  # 0 extra GETs on warm batch cache

    def test_tampered_batch_raises_integrity_error_and_is_never_cached(self) -> None:
        from src.gateway.governance.kms_signer import KMSGovernanceSigner
        from tests.fixtures.enforcing_bootstrap import HermeticECDSAP256KMSProvider

        invalidate_compliance_metrics_cache(None)
        now = datetime.now(tz=timezone.utc)
        day_prefix = f"evidence-stream/{now.strftime('%Y/%m/%d')}/chain-tamper"
        rec_line = json.dumps(_gov_pass_record("A.5.3", seq=2)).encode("utf-8")
        ndjson_key = f"{day_prefix}/000000000002-000000000002.ndjson"
        att_key = f"{day_prefix}/000000000002-000000000002.attestation.json"
        ev_kid = "projects/test/locations/global/keyRings/r/cryptoKeys/evidence-seal/cryptoKeyVersions/1"
        ev_provider = HermeticECDSAP256KMSProvider(ev_kid)
        ev_signer = KMSGovernanceSigner(
            provider=ev_provider,
            key_version_name=ev_kid,
            public_key_pem=ev_provider.get_public_key_pem(),
        )
        body = {
            "schema": "cage-evidence-batch/2",
            "signature_status": "SIGNED",
            "evidentiary": True,
            "deployment_posture": "staging",
            "data_key": ndjson_key,
            "content_sha256": "0" * 64,
        }
        signed = ev_signer.sign_decision(body)
        bad_att = json.dumps(
            {
                **body,
                "signature": {
                    "algorithm": signed.algorithm,
                    "key_id": signed.kid,
                    "value": signed.signature,
                },
            }
        ).encode("utf-8")
        store = _FakeWormColdStore({ndjson_key: rec_line, att_key: bad_att})

        with patch(
            "src.compliance_bridge.evidence_verifier.load_evidence_trust_anchors",
            return_value={ev_kid: ev_provider.get_public_key_pem()},
        ):
            with pytest.raises(EvidenceCustodyIntegrityError):
                asyncio.run(
                    _read_cold_store_records_async(
                        store,  # type: ignore[arg-type]
                        now - timedelta(hours=1),
                        now,
                    )
                )
            # Re-read MUST still fail closed (never poisoned cache entry)
            with pytest.raises(EvidenceCustodyIntegrityError):
                asyncio.run(
                    _read_cold_store_records_async(
                        store,  # type: ignore[arg-type]
                        now - timedelta(hours=1),
                        now,
                    )
                )
        assert len(store.get_calls) == 4

    def test_resolve_metrics_cold_store_reuses_client_and_updates_on_bucket_change(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        invalidate_compliance_metrics_cache(None)
        created: list[tuple[str | None, str | None]] = []

        def _fake_factory(
            *, backend: str | None = None, bucket: str | None = None
        ) -> object:
            created.append((backend, bucket))
            return object()

        monkeypatch.setenv("EVIDENCE_COLD_STORE", "gcs")
        monkeypatch.setenv("EVIDENCE_ARCHIVE_BUCKET", "bucket-a")
        with patch(
            "src.compliance_bridge.metrics.get_cold_store",
            side_effect=_fake_factory,
        ):
            # Replace module attr on fake so it behaves like production factory
            pass

        with patch.object(
            sys.modules["src.compliance_bridge.metrics"],
            "get_cold_store",
            _fake_factory,
        ):
            s1 = _resolve_metrics_cold_store()
            s2 = _resolve_metrics_cold_store()
            assert s1 is s2
            assert created == [("gcs", "bucket-a")]

            monkeypatch.setenv("EVIDENCE_ARCHIVE_BUCKET", "bucket-b")
            s3 = _resolve_metrics_cold_store()
            assert s3 is not s1
            assert created == [("gcs", "bucket-a"), ("gcs", "bucket-b")]

    def test_gcs_cold_store_mounts_keepalive_http_adapter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mounted: list[tuple[str, Any]] = []

        class _FakeSession:
            def mount(self, prefix: str, adapter: Any) -> None:
                mounted.append((prefix, adapter))

        class _FakeClient:
            def __init__(self, project: str | None = None) -> None:
                self._http = _FakeSession()

            def bucket(self, name: str) -> str:
                return f"bucket:{name}"

        fake_storage = MagicMock()
        fake_storage.Client = _FakeClient
        monkeypatch.setenv("EVIDENCE_COLD_STORE_POOL_SIZE", "48")

        store = GcsColdStore(bucket_name="test-worm-bucket")
        fake_google_cloud = MagicMock(storage=fake_storage)
        with patch.dict(
            sys.modules,
            {
                "google.cloud": fake_google_cloud,
                "google.cloud.storage": fake_storage,
            },
        ):
            client = store._get_client()

        assert isinstance(client, _FakeClient)
        prefixes = {p for p, _ in mounted}
        assert "https://" in prefixes
        adapter = dict(mounted)["https://"]
        assert adapter._pool_maxsize == 48
        assert adapter._pool_connections == 48

    def test_verified_batch_cache_ttl_covers_cm6_seven_day_window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import src.compliance_bridge.metrics as cb_metrics

        monkeypatch.delenv("EVIDENCE_BATCH_CACHE_TTL_SECONDS", raising=False)
        monkeypatch.delenv("EVIDENCE_BATCH_CACHE_MAX_ENTRIES", raising=False)
        assert cb_metrics._resolve_batch_cache_ttl() == 7 * 24 * 3600
        assert cb_metrics._resolve_batch_cache_maxsize() == 32768

    def test_run_lula_audit_script_declares_bounded_preloop_cache_warmup(self) -> None:
        script_path = Path("infra/modules/lula_cron/run_lula_audit.sh")
        text = script_path.read_text(encoding="utf-8")
        warm_idx = text.index("/v1/compliance/cm6")
        aarm_idx = text.index("/v1/aarm/conformance-report")
        loop_idx = text.index('for spec in "${SPEC_DIR}"/lula-validation-*.yaml')
        assert warm_idx < loop_idx
        assert aarm_idx < loop_idx
        assert "/v1/metrics/A.5.3" in text[:loop_idx]

    def test_cold_store_custody_cache_survives_raw_cache_expiry_and_surfaces_live_redis(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import src.compliance_bridge.metrics as cb_metrics

        invalidate_compliance_metrics_cache(None)
        monkeypatch.setenv("CAGE_ENV", "test")
        monkeypatch.setenv("EVIDENCE_STREAM_REDIS_URL", "redis://localhost:6379/1")

        archived = [_gov_pass_record("A.5.3", seq=1, age_s=120.0)]
        hot_batches = [
            [],
            [_gov_pass_record("A.5.2", seq=2, age_s=10.0)],
        ]
        cold_store = _FakeWormColdStore({})
        cold_calls = 0

        async def _fake_cold_read(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            nonlocal cold_calls
            cold_calls += 1
            return list(archived)

        with (
            patch(
                "src.compliance_bridge.metrics._resolve_metrics_cold_store",
                return_value=cold_store,
            ),
            patch(
                "src.compliance_bridge.metrics._read_cold_store_records_async",
                new=_fake_cold_read,
            ),
            patch(
                "src.compliance_bridge.metrics._read_redis_stream_records",
                side_effect=hot_batches,
            ) as mock_redis,
        ):
            r_a53 = cb_metrics._query_cage_evidence_records("A.5.3", 24)
            assert len(r_a53) == 1
            assert cold_calls == 1
            assert mock_redis.call_count == 1

            # Simulate 30s _raw_custody_cache expiration while 300s cold-store cache stays warm.
            cb_metrics._raw_custody_cache.clear()
            r_a52 = cb_metrics._query_cage_evidence_records("A.5.2", 24)
            assert len(r_a52) == 1
            assert cold_calls == 1
            assert mock_redis.call_count == 2

        invalidate_compliance_metrics_cache(None)
        assert len(cb_metrics._cold_store_custody_cache) == 0
        assert cb_metrics._metrics_cache.maxsize >= 128

    @pytest.mark.asyncio
    async def test_concurrent_cold_get_compliance_metrics_uses_single_worker_thread(
        self,
    ) -> None:
        import asyncio
        import threading
        import time

        import src.compliance_bridge.metrics as cb_metrics
        from src.compliance_bridge.metrics import get_compliance_metrics

        invalidate_compliance_metrics_cache(None)
        active = 0
        peak = 0
        guard = threading.Lock()

        def _slow_fetch(control_id: str, window_hours: int) -> ComplianceMetrics:
            nonlocal active, peak
            with guard:
                active += 1
                peak = max(peak, active)
            try:
                time.sleep(0.01)
                return ComplianceMetrics(
                    control_id=control_id,
                    window_hours=window_hours,
                    total_traces=10,
                    passed_traces=10,
                    failed_traces=0,
                    blocked_traces=0,
                    safety_rate=1.0,
                    min_sample_size=5,
                    evidence_age_seconds=1.0,
                    last_event_utc="2026-12-02T00:00:00Z",
                    data_source="evidence_stream_worm",
                    startup_grace_active=False,
                    startup_grace_remaining_hours=0.0,
                )
            finally:
                with guard:
                    active -= 1

        with patch(
            "src.compliance_bridge.metrics._fetch_from_evidence_stream_sync",
            side_effect=_slow_fetch,
        ):
            res = await asyncio.gather(
                get_compliance_metrics("A.5.2", 24),
                get_compliance_metrics("A.5.2", 24),
                get_compliance_metrics("A.5.3", 24),
                get_compliance_metrics("SC-4", 24),
            )
        assert len(res) == 4
        assert peak == 1
        assert cb_metrics._DEFAULT_COLD_STORE_READ_CONCURRENCY >= 32
        assert cb_metrics._cold_store_custody_cache.ttl >= 600
