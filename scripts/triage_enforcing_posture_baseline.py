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

"""Mechanical failure classifier & baseline diff tool for POAM-2026-291.

Parses a pytest ``--junitxml`` report produced under ``--run-enforcing-posture``
into deterministic JSON with exception types and normalized originating frames,
clusters failures into the three POAM-2026-291 Criterion 3 buckets:

1. ``non_enforcing_dev_fallback`` — tests intentionally asserting dev/HMAC/
   software/stub/mock/disabled fallback behavior (permanent exclusion candidates).
2. ``harness_setup_and_fixture_env`` — fixture setup/teardown errors or
   hermetic harness omissions (``redis=None``, unmocked GCP KMS network calls,
   incomplete ``ApprovalRecord`` test factories, dry-run webhook URLs).
3. ``enforcing_posture_gap`` — runtime / startup enforcing-posture gaps
   (``PostureViolation``, missing reconciler ground truth, middleware/auth/proxy
   failures) plus any unrecognized failure (fail-closed catch-all).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

BUCKET_DEV_FALLBACK = "non_enforcing_dev_fallback"
BUCKET_HARNESS = "harness_setup_and_fixture_env"
BUCKET_GAP = "enforcing_posture_gap"

ALL_BUCKETS: tuple[str, ...] = (
    BUCKET_DEV_FALLBACK,
    BUCKET_HARNESS,
    BUCKET_GAP,
)

_FRAME_RE = re.compile(r"^([^\s:]+\.py):(\d+): (?:in (\S+)|(\S+))$", re.M)
_REPO_PREFIX_MARKERS: tuple[str, ...] = ("src/", "tests/", "scripts/", "packages/")


@dataclass(frozen=True)
class FailureRecord:
    """Single normalized failure or error extracted from pytest JUnit XML."""

    nodeid: str
    kind: str
    phase: str
    exception_type: str
    origin_file: str
    origin_line: int | None
    origin_func: str
    message: str
    bucket: str = ""
    rule: str = ""


def _normalize_repo_path(raw_path: str) -> str:
    """Strip host/snapshot temp prefixes so paths are repo-relative."""
    normalized = raw_path.replace("\\", "/")
    for marker in _REPO_PREFIX_MARKERS:
        idx = normalized.find(marker)
        if idx != -1:
            return normalized[idx:]
    return normalized


_SNAPSHOT_PATH_RE = re.compile(
    r"(?:/[A-Za-z0-9_.-]+)+/(?=(?:src|tests|scripts|packages)/)"
)


def _sanitize_message(raw_msg: str) -> str:
    """Redact host filesystem prefixes from serialized failure messages."""
    return _SNAPSHOT_PATH_RE.sub("", raw_msg)


def _extract_exception_type(msg: str, text: str) -> str:
    m_setup = re.search(r'failed on (?:setup|teardown) with "([^"]+)"', msg)
    if m_setup:
        return m_setup.group(1).split(":", 1)[0].strip()
    e_lines = [
        ln[4:].strip()
        for ln in text.splitlines()
        if ln.startswith("E   ") and not ln.startswith("E    ")
    ]
    if e_lines:
        return e_lines[-1].split(":", 1)[0].strip()
    first_line = msg.splitlines()[0].strip() if msg else ""
    if ":" in first_line:
        return first_line.split(":", 1)[0].strip()
    return first_line[:80] or "UnknownError"


def _extract_origin_frame(text: str) -> tuple[str, int | None, str]:
    frames = list(_FRAME_RE.finditer(text))
    repo_frames: list[tuple[str, int | None, str]] = []
    fallback_frames: list[tuple[str, int | None, str]] = []
    for match in frames:
        raw_fp, raw_ln, fn1, fn2 = match.groups()
        ln = int(raw_ln) if raw_ln.isdigit() else None
        fn = fn1 or fn2 or ""
        norm = _normalize_repo_path(raw_fp)
        entry = (norm, ln, fn)
        fallback_frames.append(entry)
        if norm.startswith(_REPO_PREFIX_MARKERS):
            repo_frames.append(entry)
    if repo_frames:
        return repo_frames[-1]
    if fallback_frames:
        return fallback_frames[-1]
    return ("", None, "")


def _classify_fields(
    *,
    nodeid: str,
    phase: str,
    exception_type: str,
    origin_file: str,
    origin_func: str,
    text: str,
) -> tuple[str, str]:
    combined = f"{exception_type}\n{origin_file}\n{origin_func}\n{nodeid}\n{text}"

    # ── Bucket 1: Intentional non-enforcing / dev / HMAC / stub / mock tests ──
    if (
        "Software provider 'SOFTWARE_" in combined
        or "Software provider 'KMS_ASYMMETRIC'" in combined
    ):
        return (BUCKET_DEV_FALLBACK, "dev_software_kms_provider")
    if (
        "refusing stub HMAC signing" in combined
        or "hmac_fallback" in nodeid.lower()
        or "GOVERNANCE_SALT / GOVERNANCE_SIGNING_SECRET not allowed" in combined
        or "Cannot emit unsigned CommitOutcome" in combined
        or "_no_kms" in nodeid.lower()
    ):
        return (BUCKET_DEV_FALLBACK, "dev_hmac_fallback")
    if "NullColdStore" in combined or "[null_store]" in nodeid:
        return (BUCKET_DEV_FALLBACK, "dev_null_cold_store")
    if "MockTelemetryProvider" in combined:
        return (BUCKET_DEV_FALLBACK, "dev_mock_telemetry")
    if "StubNormativeProvider" in combined or "StubMarketDataProvider" in combined:
        return (BUCKET_DEV_FALLBACK, "dev_stub_provider")
    if (
        "Non-blocking evidence mode is forbidden" in combined
        or "EVIDENCE_SLA_DISABLED=1 is forbidden" in combined
        or "CAGE_METRICS_PORT=0" in combined
        or "TestM15DevModeGuard" in nodeid
        or "TestFenceEpochDisabledByDefault" in nodeid
        or "skips_sequence_when_disabled" in nodeid
    ):
        return (BUCKET_DEV_FALLBACK, "dev_disabled_mode_guard")

    # ── Bucket 2 & 3 boundary: Startup PostureViolation is a genuine app startup gap ──
    if (
        "PostureViolation" in combined
        or "GovernorPostureError" in combined
        or origin_func == "assert_production_posture"
    ) and phase == "call":
        return (BUCKET_GAP, "gap_startup_posture")

    # ── Bucket 2: Fixture setup/teardown & hermetic harness env omissions ──
    if phase in ("setup", "teardown", "collection"):
        return (BUCKET_HARNESS, f"harness_{phase}_failure")
    if (
        "Failed to fetch public key from KMS" in combined
        or "KMS client init failed" in combined
        or "KMS asymmetricSign failed" in combined
        or "Set KMS_GOVERNANCE_PUBLIC_PEM to a local PEM file path" in combined
        or "Your default credentials were not found" in combined
    ):
        return (BUCKET_HARNESS, "harness_unmocked_kms_api")
    if (
        "ExecutionLedgerUnavailable" in combined
        or "execution_ledger_unavailable" in combined
        or "assert 'execution_ledger' ==" in combined
        or "EvidenceChainUnavailableError: Evidence chain unavailable: Redis"
        in combined
        or '"dependency":"redis"' in combined
        or "assert 'GATEWAY_ERROR' ==" in combined
    ):
        return (BUCKET_HARNESS, "harness_missing_fake_redis")
    if "ApprovalRecord" in combined and "ValidationError" in combined:
        return (BUCKET_HARNESS, "harness_approval_record_fixture")
    if (
        "test_hangup_restores_the_original_count" in nodeid
        and "assert 0 == 129" in combined
    ):
        return (BUCKET_HARNESS, "harness_inherited_sighup")
    if (
        "WebhookRegistry: endpoint URL" in combined
        or "CheckpointDurabilityError" in combined
        or "MissingBucketConfigError" in combined
    ):
        return (BUCKET_HARNESS, "harness_fixture_config")

    # ── Bucket 3: Real enforcing-posture / startup / runtime gaps (catch-all) ──
    if (
        "GroundTruthUnavailableError" in combined
        or "GroundTruthIntegrityError" in combined
    ):
        return (BUCKET_GAP, "gap_cbf_ground_truth")
    if "401: Verified end-user principal required" in combined:
        return (BUCKET_GAP, "gap_advisor_auth")
    return (BUCKET_GAP, "gap_runtime_uncategorized")


def classify_failure(record: FailureRecord, raw_text: str = "") -> FailureRecord:
    """Assign deterministic ``(bucket, rule)`` to a ``FailureRecord``."""
    bucket, rule = _classify_fields(
        nodeid=record.nodeid,
        phase=record.phase,
        exception_type=record.exception_type,
        origin_file=record.origin_file,
        origin_func=record.origin_func,
        text=f"{record.message}\n{raw_text}",
    )
    return FailureRecord(
        nodeid=record.nodeid,
        kind=record.kind,
        phase=record.phase,
        exception_type=record.exception_type,
        origin_file=record.origin_file,
        origin_line=record.origin_line,
        origin_func=record.origin_func,
        message=record.message,
        bucket=bucket,
        rule=rule,
    )


def parse_junit_xml(xml_path: Path) -> tuple[dict[str, Any], list[FailureRecord]]:
    """Parse pytest JUnit XML into session counts and categorized FailureRecords."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    suite_attrs = suite.attrib if suite is not None else {}

    records: list[FailureRecord] = []
    seen_records: dict[tuple[str, str, str, str, str], int] = {}
    raw_failures_and_errors = 0
    duplicate_collapsed_counts: Counter[tuple[str, str, str]] = Counter()

    for tc in root.findall(".//testcase"):
        classname = tc.attrib.get("classname", "").strip()
        name = tc.attrib.get("name", "").strip()
        nodeid = f"{classname}::{name}" if classname else name
        for kind in ("failure", "error"):
            for el in tc.findall(kind):
                raw_failures_and_errors += 1
                msg = el.attrib.get("message", "")
                text = el.text or ""
                if "collection failure" in msg:
                    phase = "collection"
                elif "failed on setup with" in msg:
                    phase = "setup"
                elif "failed on teardown with" in msg:
                    phase = "teardown"
                else:
                    phase = "call"

                exc = _extract_exception_type(msg, text)
                origin_file, origin_line, origin_func = _extract_origin_frame(text)
                raw_first = (
                    msg.splitlines()[0].strip()
                    if msg
                    else (text.splitlines()[-1].strip() if text else "")
                )
                first_msg = _sanitize_message(raw_first)[:200]
                dedupe_key = (nodeid, kind, phase, exc, first_msg)
                if dedupe_key in seen_records:
                    duplicate_collapsed_counts[(nodeid, kind, phase)] += 1
                    continue
                seen_records[dedupe_key] = 1
                rec = classify_failure(
                    FailureRecord(
                        nodeid=nodeid,
                        kind=kind,
                        phase=phase,
                        exception_type=exc,
                        origin_file=origin_file,
                        origin_line=origin_line,
                        origin_func=origin_func,
                        message=first_msg,
                    ),
                    raw_text=text,
                )
                records.append(rec)

    suite_failures = int(suite_attrs.get("failures", 0))
    suite_errors = int(suite_attrs.get("errors", 0))
    collapsed_total = sum(duplicate_collapsed_counts.values())
    if suite is not None and raw_failures_and_errors != suite_failures + suite_errors:
        raise ValueError(
            "JUnit XML arithmetic mismatch: "
            f"raw elements={raw_failures_and_errors} != failures ({suite_failures}) + errors ({suite_errors})"
        )
    if raw_failures_and_errors != len(records) + collapsed_total:
        raise ValueError(
            "Baseline reconciliation mismatch: "
            f"raw={raw_failures_and_errors} != records ({len(records)}) + collapsed ({collapsed_total})"
        )

    records.sort(key=lambda r: (r.bucket, r.rule, r.nodeid, r.kind, r.phase))
    totals: dict[str, Any] = {
        "tests": int(suite_attrs.get("tests", 0)),
        "failures": suite_failures,
        "errors": suite_errors,
        "skipped": int(suite_attrs.get("skipped", 0)),
        "raw_failures_and_errors": raw_failures_and_errors,
        "duplicate_worker_reports_collapsed": collapsed_total,
        "failure_and_error_records": len(records),
        "reconciliation": {
            "formula": "failures + errors == failure_and_error_records + duplicate_worker_reports_collapsed",
            "reconciled": True,
            "collapsed_duplicates": [
                {
                    "nodeid": nodeid,
                    "kind": kind,
                    "phase": phase,
                    "extra_worker_reports": cnt,
                }
                for (nodeid, kind, phase), cnt in sorted(
                    duplicate_collapsed_counts.items()
                )
            ],
        },
    }
    return totals, records


def build_baseline_artifact(
    *,
    totals: dict[str, Any],
    records: Iterable[FailureRecord],
    command: str,
) -> dict[str, Any]:
    """Assemble structured JSON baseline report for repo check-in & future diffs."""
    items = list(records)
    bucket_counts = Counter(r.bucket for r in items)
    rule_counts = Counter((r.bucket, r.rule) for r in items)
    cluster_counts = Counter(
        (r.bucket, r.rule, r.phase, r.origin_file, r.origin_func) for r in items
    )

    if sum(bucket_counts.values()) != totals["failure_and_error_records"]:
        raise ValueError(
            f"Bucket sum {sum(bucket_counts.values())} != failure_and_error_records {totals['failure_and_error_records']}"
        )

    clusters = []
    for (
        bucket,
        rule,
        phase,
        origin_file,
        origin_func,
    ), count in cluster_counts.most_common():
        sample = next(
            r
            for r in items
            if (r.bucket, r.rule, r.phase, r.origin_file, r.origin_func)
            == (bucket, rule, phase, origin_file, origin_func)
        )
        clusters.append(
            {
                "count": count,
                "bucket": bucket,
                "rule": rule,
                "phase": phase,
                "origin_file": origin_file,
                "origin_func": origin_func,
                "sample_nodeid": sample.nodeid,
                "sample_message": sample.message,
            }
        )

    return {
        "schema_version": 1,
        "poam_id": "POAM-2026-291",
        "command": command,
        "summary": {
            **totals,
            "buckets": {b: bucket_counts.get(b, 0) for b in ALL_BUCKETS},
            "rules": {
                f"{b}:{rule}": cnt for (b, rule), cnt in sorted(rule_counts.items())
            },
        },
        "clusters": clusters,
        "items": [asdict(r) for r in items],
    }


def diff_against_baseline(
    *,
    baseline: dict[str, Any],
    current_records: Sequence[FailureRecord],
) -> dict[str, Any]:
    """Compare current run records against a committed baseline artifact."""
    prev_gaps = {
        (it["nodeid"], it["kind"], it.get("phase", "call")): it
        for it in baseline.get("items", [])
        if it.get("bucket") == BUCKET_GAP
    }
    curr_gaps = {
        (r.nodeid, r.kind, r.phase): r
        for r in current_records
        if r.bucket == BUCKET_GAP
    }

    prev_all = {
        (it["nodeid"], it["kind"], it.get("phase", "call")): it
        for it in baseline.get("items", [])
    }
    curr_all = {(r.nodeid, r.kind, r.phase): r for r in current_records}

    return {
        "previous_total": len(prev_all),
        "current_total": len(curr_all),
        "previous_gaps": len(prev_gaps),
        "current_gaps": len(curr_gaps),
        "resolved_gaps": sorted(k[0] for k in set(prev_gaps) - set(curr_gaps)),
        "new_gaps": sorted(k[0] for k in set(curr_gaps) - set(prev_gaps)),
        "resolved_all": sorted(k[0] for k in set(prev_all) - set(curr_all)),
        "new_all": sorted(k[0] for k in set(curr_all) - set(prev_all)),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cluster & diff POAM-2026-291 enforcing-posture pytest JUnit XML."
    )
    parser.add_argument("--junitxml", required=True, type=Path, help="Input JUnit XML.")
    parser.add_argument(
        "--output", type=Path, default=None, help="Output categorized JSON artifact."
    )
    parser.add_argument(
        "--diff",
        type=Path,
        default=None,
        help="Committed baseline JSON to diff against.",
    )
    parser.add_argument(
        "--command",
        default="pytest tests/ -m 'local or unit' --run-enforcing-posture",
        help="Reproducible command string recorded in artifact.",
    )
    parser.add_argument(
        "--allow-new-gaps",
        action="store_true",
        default=False,
        help="Return 0 even if --diff discovers new enforcing_posture_gap items.",
    )
    args = parser.parse_args(argv)

    totals, records = parse_junit_xml(args.junitxml)
    artifact = build_baseline_artifact(
        totals=totals, records=records, command=args.command
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(artifact["summary"], indent=2))

    if args.diff is not None:
        baseline = json.loads(args.diff.read_text(encoding="utf-8"))
        delta = diff_against_baseline(baseline=baseline, current_records=records)
        print("DIFF:", json.dumps(delta, indent=2))
        if delta["new_gaps"] and not args.allow_new_gaps:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
