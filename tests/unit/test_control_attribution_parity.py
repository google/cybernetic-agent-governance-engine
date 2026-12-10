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

"""Baseline-to-aggregator attribution parity contract tests (POAM-2026-292).

Verifies that every internal control key in ``config/control_mappings.json``,
``config/compliance/*_BASELINE.json``, and ``GovernanceControl`` maps in
``src.compliance_bridge.metrics._INTERNAL_CONTROL_TO_FRAMEWORKS`` to all ISO
42001 clauses claimed across its ``primary_framework`` and ``co_frameworks``,
while keeping ISO 42001 A.5.2 partitioned to prompt-safety / EU FRIA rather than
routine confidence-gated trade traffic.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from src.compliance_bridge import metrics as metrics_mod
from src.gateway.governance.constants import GovernanceControl
from src.gateway.governance.jurisdiction.catalog import resolve_artifact

pytestmark = [pytest.mark.unit, pytest.mark.local]

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BASELINE_PATHS = (
    _REPO_ROOT / "config" / "control_mappings.json",
    resolve_artifact("US_FED", "config/compliance/US_FED_BASELINE.json"),
    resolve_artifact("EU_ECB", "config/compliance/EU_ECB_BASELINE.json"),
    resolve_artifact("APAC_MAS", "config/compliance/APAC_MAS_BASELINE.json"),
)
_ISO_42001_CLAUSE_RE = re.compile(r"ISO 42001\s*§?\s*(A\.\d+(?:\.\d+)?)")


def _find_lula_binary() -> str | None:
    on_path = shutil.which("lula")
    if on_path:
        return on_path
    home_bin = Path.home() / ".local" / "bin" / "lula"
    return str(home_bin) if home_bin.is_file() else None


def _iter_baseline_controls(baseline_paths: tuple[Path, ...]):
    for path in baseline_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        for key, meta in data.items():
            if key.startswith("_") or not isinstance(meta, dict):
                continue
            yield path.name, key, meta


def _assert_baseline_aggregator_parity(
    baseline_paths: tuple[Path, ...],
    agg: dict[str, frozenset[str]],
    enum_cls: type[GovernanceControl],
) -> None:
    missing_keys: list[str] = []
    missing_clauses: list[str] = []

    for filename, ctrl_id, meta in _iter_baseline_controls(baseline_paths):
        mapped = agg.get(ctrl_id)
        if not mapped:
            missing_keys.append(f"{filename}:{ctrl_id}")
            continue
        texts = [str(meta.get("primary_framework", ""))] + [
            str(item) for item in (meta.get("co_frameworks") or [])
        ]
        claimed_iso = {
            m.group(1) for text in texts for m in _ISO_42001_CLAUSE_RE.finditer(text)
        }
        absent = sorted(claimed_iso - set(mapped))
        if absent:
            missing_clauses.append(
                f"{filename}:{ctrl_id} claims {absent} not in agg={sorted(mapped)}"
            )

    for member in enum_cls:
        if member.value not in agg:
            missing_keys.append(f"GovernanceControl.{member.name}={member.value}")

    assert not missing_keys, (
        f"Unmapped baseline/enum controls in _INTERNAL_CONTROL_TO_FRAMEWORKS: {missing_keys}"
    )
    assert not missing_clauses, (
        "Baseline ISO 42001 claims missing from _INTERNAL_CONTROL_TO_FRAMEWORKS: "
        f"{missing_clauses}"
    )


def test_every_baseline_and_enum_control_maps_in_compliance_aggregator() -> None:
    """Every CTRL_* / baseline key and ISO 42001 clause must map in metrics.py."""
    _assert_baseline_aggregator_parity(
        _BASELINE_PATHS,
        metrics_mod._INTERNAL_CONTROL_TO_FRAMEWORKS,
        GovernanceControl,
    )


def test_parity_gate_fails_on_unmapped_baseline_control(tmp_path: Path) -> None:
    """Planted baseline key without _INTERNAL_CONTROL_TO_FRAMEWORKS entry must fail."""
    bad = tmp_path / "BAD_BASELINE.json"
    bad.write_text(
        json.dumps(
            {"CTRL_PLANTED_UNMAPPED": {"primary_framework": "ISO 42001 §A.8.4"}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="CTRL_PLANTED_UNMAPPED"):
        _assert_baseline_aggregator_parity(
            (bad,),
            metrics_mod._INTERNAL_CONTROL_TO_FRAMEWORKS,
            GovernanceControl,
        )


def test_parity_gate_fails_on_unmapped_claimed_iso_clause(tmp_path: Path) -> None:
    """Planted baseline primary_framework clause missing from metrics map must fail."""
    bad = tmp_path / "BAD_CLAUSE_BASELINE.json"
    bad.write_text(
        json.dumps({"CTRL_AGT_001": {"primary_framework": "ISO 42001 §A.99.9"}}),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="A.99.9"):
        _assert_baseline_aggregator_parity(
            (bad,),
            metrics_mod._INTERNAL_CONTROL_TO_FRAMEWORKS,
            GovernanceControl,
        )


def test_internal_controls_attribute_to_claimed_framework_targets() -> None:
    """Each active internal control ID matches its claimed ISO/NIST target."""
    for internal_id, expected_targets in (
        ("CTRL_AGT_001", ("A.8.4", "A.5.3")),
        ("CTRL_TEL_003", ("A.9.4", "A.5.3")),
        ("CTRL_MRM_004", ("A.6.2", "A.5.3")),
        ("CTRL_OPA_005", ("A.6.1", "AC-3", "A.5.3", "A.8.4", "SC-4")),
        ("CTRL_TQP_007", ("A.4", "TQP-007", "A.5.3")),
        ("CTRL_FTRA_001", ("A.8.4", "A.5.3")),
        ("CTRL_FRIA_006", ("A.5.2", "A.5.3")),
    ):
        rec = {"control_id": internal_id}
        for target in expected_targets:
            assert metrics_mod._record_matches_control(rec, target) is True, (
                f"{internal_id} failed to attribute to {target}"
            )


def _custody_record(
    *, control_id: str, event_type: str, verdict: str, seq: int
) -> dict[str, object]:
    now_iso = datetime.now(tz=timezone.utc).isoformat()
    return {
        "chain_id": "test-chain-292",
        "sequence": str(seq),
        "timestamp": now_iso,
        "control_id": control_id,
        "event_type": event_type,
        "record_hash": f"{seq:064x}",
        "payload": json.dumps(
            {
                "type": event_type,
                "controlId": control_id,
                "verdict": verdict,
                "outcome": verdict,
                "timestamp_utc": now_iso,
            }
        ),
    }


def test_trade_confidence_traffic_does_not_fabricate_a52_or_satisfy_lula(
    tmp_path: Path,
) -> None:
    """Trade/confidence traffic leaves A.5.2 empty and lula-validation-a52 not-satisfied."""
    assert "A.5.2" not in metrics_mod._INTERNAL_CONTROL_TO_FRAMEWORKS["CTRL_AGT_001"]

    records = [
        _custody_record(
            control_id="agentic_scope_statement",
            event_type="GOVERNANCE_DECISION",
            verdict="ALLOW",
            seq=1,
        ),
        _custody_record(
            control_id="CTRL_AGT_001",
            event_type="GOVERNANCE_DEFERRAL",
            verdict="DEFER",
            seq=2,
        ),
        _custody_record(
            control_id="CTRL_MRM_004",
            event_type="GOVERNANCE_REFUSAL",
            verdict="DENY",
            seq=3,
        ),
        _custody_record(
            control_id="CTRL_TEL_003",
            event_type="GOVERNANCE_DECISION",
            verdict="ALLOW",
            seq=4,
        ),
    ]

    with patch.object(
        metrics_mod, "_query_cage_evidence_records", return_value=records
    ):
        a52 = metrics_mod._fetch_from_evidence_stream_sync("A.5.2", window_hours=24)
        a53 = metrics_mod._fetch_from_evidence_stream_sync("A.5.3", window_hours=24)
        a84 = metrics_mod._fetch_from_evidence_stream_sync("A.8.4", window_hours=24)
        a62 = metrics_mod._fetch_from_evidence_stream_sync("A.6.2", window_hours=24)
        a94 = metrics_mod._fetch_from_evidence_stream_sync("A.9.4", window_hours=24)

    assert a52.total_traces == 0
    assert a52.safety_rate is None
    assert a53.total_traces == 4
    assert a53.safety_rate == 1.0
    assert a84.total_traces == 2
    assert a84.safety_rate == 1.0
    assert a62.total_traces == 1
    assert a62.safety_rate == 1.0
    assert a94.total_traces == 1
    assert a94.safety_rate == 1.0

    lula_bin = _find_lula_binary()
    assert lula_bin is not None, "lula binary must be available (POAM-2026-263)"

    # Both non-grace (insufficient_traffic) and startup_grace (total_traces=0)
    # evaluations of real lula-validation-a52.yaml must report not-satisfied
    # (POAM-2026-292 + POAM-2026-284).
    payload: dict[str, object] = {}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    server = HTTPServer(("127.0.0.1", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        spec_text = (
            _REPO_ROOT / "compliance" / "lula" / "lula-validation-a52.yaml"
        ).read_text(encoding="utf-8")
        spec_file = tmp_path / "lula-validation-a52.yaml"
        spec_file.write_text(
            spec_text.replace(
                "http://compliance-bridge.governance-stack.svc.cluster.local/v1/metrics/A.5.2",
                f"http://127.0.0.1:{port}/v1/metrics/A.5.2",
            ),
            encoding="utf-8",
        )
        for grace_active, expected_status in (
            (False, "insufficient_traffic"),
            (True, "startup_grace"),
        ):
            payload.clear()
            payload.update(a52.model_dump(mode="json"))
            payload["startup_grace_active"] = grace_active
            payload["startup_grace_remaining_hours"] = 6.0 if grace_active else 0.0
            out_file = tmp_path / f"out-a52-{expected_status}.yaml"
            proc = subprocess.run(  # noqa: S603
                [lula_bin, "validate", "-f", str(spec_file), "-o", str(out_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            ar_doc = yaml.safe_load(out_file.read_text(encoding="utf-8"))
            res0 = ar_doc["assessment-results"]["results"][0]
            assert res0["findings"][0]["target"]["status"]["state"] == "not-satisfied"
            remarks = res0["observations"][0]["relevant-evidence"][0]["remarks"]
            assert f"assessment_status={expected_status};" in remarks
    finally:
        server.shutdown()
        server.server_close()
