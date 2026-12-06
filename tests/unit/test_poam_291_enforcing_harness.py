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

"""Tests for POAM-2026-291 Criterion 2: conditional enforcing-posture pytest harness.

Verifies all four constraints on the fixture & marker design:
1. Signer singleton reset runs unconditionally before and after every test; only
   the test-posture downgrade is conditional on ``--run-enforcing-posture``.
2. Enforcing preservation is gated by explicit CLI flag ``--run-enforcing-posture``
   (never inferred from ``-m`` expressions), failing closed when paired with
   permissive ``CAGE_ENV`` or missing ``KMS_GOVERNANCE_KEY``.
3. Companion guard (``verify_enforcing_posture_contract`` / ``require_enforcing_posture``)
   asserts ``is_enforcing()`` at test start and fails loudly if False.
4. ``enforcing_posture`` is a facet marker in ``pytest.ini`` and stays outside
   ``SELECTION_MARKERS`` in ``tests/conftest.py``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.triage_enforcing_posture_baseline import (
    ALL_BUCKETS,
    BUCKET_DEV_FALLBACK,
    BUCKET_GAP,
    BUCKET_HARNESS,
    parse_junit_xml,
)
from scripts.triage_enforcing_posture_baseline import (
    main as triage_main,
)
from src.gateway.governance.env_posture import is_enforcing
from tests.conftest import SELECTION_MARKERS
from tests.fixtures.enforcing_posture import (
    ENFORCING_POSTURE_FLAG,
    ENFORCING_POSTURE_MARKER,
    EnforcingPostureContractError,
    assert_enforcing_posture_active,
    manage_signer_posture,
    validate_enforcing_posture_configure,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
_DUMMY_KMS_KEY = (
    "projects/test-project/locations/us-central1/keyRings/test-ring/"
    "cryptoKeys/gateway-seal/cryptoKeyVersions/1"
)


def _cfg(**flags: bool) -> SimpleNamespace:
    return SimpleNamespace(getoption=lambda opt, default=False: flags.get(opt, default))


def test_enforcing_posture_marker_is_not_a_selection_marker() -> None:
    """Constraint 4: posture is orthogonal to CI selection axes."""
    assert ENFORCING_POSTURE_MARKER not in SELECTION_MARKERS
    ini_text = (REPO_ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert "enforcing_posture:" in ini_text


def test_manage_signer_posture_resets_unconditionally_in_both_modes() -> None:
    """Constraint 1: signer singleton resets before & after in BOTH modes, even on error."""
    resets: list[str] = []

    def _reset() -> None:
        resets.append(f"reset:{env['CAGE_ENV']}")

    # Non-enforcing default: forces CAGE_ENV="test" and strips KMS keys, then restores cleanly.
    env: dict[str, str] = {
        "CAGE_ENV": "staging",
        "KMS_GOVERNANCE_KEY": _DUMMY_KMS_KEY,
        "KMS_GOVERNANCE_PUBLIC_PEM": "pem-data",
    }
    with manage_signer_posture(
        preserve_enforcing=False, environ=env, reset_signer=_reset
    ):
        assert env["CAGE_ENV"] == "test"
        assert "KMS_GOVERNANCE_KEY" not in env
        assert "KMS_GOVERNANCE_PUBLIC_PEM" not in env
    assert env == {
        "CAGE_ENV": "staging",
        "KMS_GOVERNANCE_KEY": _DUMMY_KMS_KEY,
        "KMS_GOVERNANCE_PUBLIC_PEM": "pem-data",
    }
    assert resets == ["reset:test", "reset:staging"]

    # Enforcing mode (--run-enforcing-posture): preserves posture/KMS AND still resets twice!
    resets.clear()
    with pytest.raises(RuntimeError, match="boom"):
        with manage_signer_posture(
            preserve_enforcing=True, environ=env, reset_signer=_reset
        ):
            assert env["CAGE_ENV"] == "staging"
            assert env["KMS_GOVERNANCE_KEY"] == _DUMMY_KMS_KEY
            assert env["KMS_GOVERNANCE_PUBLIC_PEM"] == "pem-data"
            env["CAGE_ENV"] = "test"
            raise RuntimeError("boom")
    assert env["CAGE_ENV"] == "staging"
    assert env["KMS_GOVERNANCE_KEY"] == _DUMMY_KMS_KEY
    assert resets == ["reset:staging", "reset:staging"]


def test_manage_signer_posture_pops_keys_added_when_absent_originally() -> None:
    """Teardown removes KMS env vars that were not set before the test."""
    env: dict[str, str] = {"CAGE_ENV": "test"}
    with manage_signer_posture(
        preserve_enforcing=False, environ=env, reset_signer=lambda: None
    ):
        env["KMS_GOVERNANCE_KEY"] = _DUMMY_KMS_KEY
        env["KMS_GOVERNANCE_PUBLIC_PEM"] = "leaked"
    assert env == {"CAGE_ENV": "test"}


def test_validate_enforcing_posture_configure_fails_closed() -> None:
    """Constraint 2: explicit --run-enforcing-posture validation fails closed."""
    cfg_enforcing = _cfg(**{ENFORCING_POSTURE_FLAG: True})
    cfg_default = _cfg()

    for bad_env in ("test", "dev", "development", "ci"):
        with pytest.raises(pytest.UsageError, match="requires an enforcing CAGE_ENV"):
            validate_enforcing_posture_configure(
                cfg_enforcing, environ={"CAGE_ENV": bad_env}
            )

    with pytest.raises(pytest.UsageError, match="requires KMS_GOVERNANCE_KEY"):
        validate_enforcing_posture_configure(
            cfg_enforcing, environ={"CAGE_ENV": "staging"}
        )

    assert (
        validate_enforcing_posture_configure(
            cfg_enforcing,
            environ={"CAGE_ENV": "staging", "KMS_GOVERNANCE_KEY": _DUMMY_KMS_KEY},
        )
        is True
    )
    assert (
        validate_enforcing_posture_configure(
            cfg_default,
            environ={"CAGE_ENV": "staging", "KMS_GOVERNANCE_KEY": _DUMMY_KMS_KEY},
        )
        is False
    )


def test_assert_enforcing_posture_active_fails_loudly_when_downgraded() -> None:
    """Constraint 3: unmarked permissive tests pass; marked/explicit checks fail loudly."""
    assert_enforcing_posture_active(
        nodeid="tests/unit/test_x.py::test_normal",
        markers={"unit", "local"},
        environ={"CAGE_ENV": "test"},
    )

    with pytest.raises(
        EnforcingPostureContractError, match="is_enforcing\\(\\) == True"
    ):
        assert_enforcing_posture_active(
            nodeid="tests/unit/test_x.py::test_marked",
            markers={"unit", "local", ENFORCING_POSTURE_MARKER},
            environ={"CAGE_ENV": "test"},
        )

    with pytest.raises(
        EnforcingPostureContractError, match="is_enforcing\\(\\) == True"
    ):
        assert_enforcing_posture_active(
            nodeid="tests/unit/test_x.py::test_fixture",
            markers={"unit", "local"},
            environ={"CAGE_ENV": "test"},
            require_always=True,
        )

    assert_enforcing_posture_active(
        nodeid="tests/unit/test_x.py::test_marked",
        markers={"unit", "local", ENFORCING_POSTURE_MARKER},
        environ={"CAGE_ENV": "staging"},
    )


def test_cli_flag_with_permissive_env_aborts_usage_error() -> None:
    """Subprocess smoke check: pytest --run-enforcing-posture refuses CAGE_ENV=test."""
    env = dict(os.environ)
    env["CAGE_ENV"] = "test"
    env.pop("KMS_GOVERNANCE_KEY", None)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-n0",
            "--run-enforcing-posture",
            "tests/unit/test_poam_291_enforcing_harness.py",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 4  # pytest ExitCode.USAGE_ERROR
    assert "requires an enforcing CAGE_ENV" in (proc.stdout + proc.stderr)


@pytest.mark.enforcing_posture
def test_enforcing_posture_canary_preserves_staging_and_kms() -> None:
    """Canary executed under --run-enforcing-posture proving end-to-end posture hold."""
    assert is_enforcing() is True
    assert os.environ.get("KMS_GOVERNANCE_KEY")


def test_require_enforcing_posture_fixture_fails_loudly_without_flag(
    tmp_path: Path,
) -> None:
    """Constraint 3 end-to-end: executing without --run-enforcing-posture fails loudly."""
    probe_file = tmp_path / "test_probe_contract.py"
    probe_file.write_text(
        "import pytest\n"
        "pytestmark = [pytest.mark.unit, pytest.mark.local]\n"
        "def test_needs_enforcing(require_enforcing_posture):\n"
        "    assert True\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["CAGE_ENV"] = "test"
    env.pop("KMS_GOVERNANCE_KEY", None)
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-n0",
            "--no-cov",
            "-p",
            "no:langsmith",
            "-p",
            "tests.conftest",
            str(probe_file),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "requires enforcing posture (is_enforcing() == True)" in (
        proc.stdout + proc.stderr
    )


def test_triage_classifier_separates_buckets_and_preserves_gap_precedence(
    tmp_path: Path,
) -> None:
    """Mechanical JUnit classifier isolates dev fallbacks, harness setup/env, and startup/runtime gaps."""
    junit_xml = tmp_path / "sample.xml"
    junit_xml.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="4" failures="2" errors="2" skipped="0">
  <testcase classname="tests.test_cold_store_conformance" name="test_a[null_store]">
    <error message="failed on setup with &quot;RuntimeError: [NullColdStore] CAGE_ENV=prod&quot;">/tmp/run-abc/tests/conftest.py:10: in fix
    NullColdStore()
src/gateway/governance/evidence/null_cold_store.py:20: in __init__
    raise RuntimeError("[NullColdStore] CAGE_ENV=prod requires durable cold storage")</error>
  </testcase>
  <testcase classname="tests.test_compliance_bridge_tier2" name="test_summary">
    <error message="failed on setup with &quot;RuntimeError: [POAM-018] Langfuse&quot;">/tmp/run-abc/src/compliance_bridge/audit_workflow.py:42: in validate_langfuse_credentials
    raise RuntimeError("[POAM-018] Langfuse compliance credentials not configured")</error>
  </testcase>
  <testcase classname="tests.governor.test_warrant_reliance_e2e" name="test_boot">
    <failure message="PostureViolation: startup posture 'staging' refused: kms_signer: Set KMS_GOVERNANCE_PUBLIC_PEM to a local PEM file path">tests/governor/test_warrant_reliance_e2e.py:90: in test_boot
    assert_production_posture()
src/gateway/governance/governor/posture.py:55: in assert_production_posture
    raise PostureViolation("kms_signer: Set KMS_GOVERNANCE_PUBLIC_PEM to a local PEM file path")</failure>
  </testcase>
  <testcase classname="tests.unit.test_unknown" name="test_novel_failure">
    <failure message="AssertionError: assert 500 == 200">tests/unit/test_unknown.py:12: in test_novel_failure
    assert 500 == 200</failure>
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )

    totals, records = parse_junit_xml(junit_xml)
    assert totals["failure_and_error_records"] == 4
    by_name = {r.nodeid.split("::")[-1]: r for r in records}

    assert by_name["test_a[null_store]"].bucket == BUCKET_DEV_FALLBACK
    assert (
        by_name["test_a[null_store]"].origin_file
        == "src/gateway/governance/evidence/null_cold_store.py"
    )
    assert by_name["test_summary"].bucket == BUCKET_HARNESS
    assert by_name["test_summary"].phase == "setup"
    assert by_name["test_boot"].bucket == BUCKET_GAP
    assert by_name["test_boot"].rule == "gap_startup_posture"
    assert by_name["test_novel_failure"].bucket == BUCKET_GAP
    assert by_name["test_novel_failure"].rule == "gap_runtime_uncategorized"


def test_committed_enforcing_baseline_artifact_and_diff_contract(
    tmp_path: Path,
) -> None:
    """Baseline artifact parses cleanly with full arithmetic reconciliation and diff gating."""
    baseline_path = REPO_ROOT / "tests/fixtures/poam_291_enforcing_baseline.json"
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert data["poam_id"] == "POAM-2026-291"
    summary = data["summary"]
    assert (
        summary["failures"] + summary["errors"]
        == summary["raw_failures_and_errors"]
        == summary["failure_and_error_records"]
        + summary["duplicate_worker_reports_collapsed"]
    )
    assert summary["reconciliation"]["reconciled"] is True
    assert (
        sum(
            entry["extra_worker_reports"]
            for entry in summary["reconciliation"]["collapsed_duplicates"]
        )
        == summary["duplicate_worker_reports_collapsed"]
    )
    bucket_sum = sum(summary["buckets"][b] for b in ALL_BUCKETS)
    assert bucket_sum == summary["failure_and_error_records"]
    assert len(data["items"]) == summary["failure_and_error_records"]
    assert all("/Users/" not in item["origin_file"] for item in data["items"])
    assert all("/home/" not in item["origin_file"] for item in data["items"])

    dup_xml = tmp_path / "xdist_dups.xml"
    dup_xml.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="2" failures="0" errors="4" skipped="0">
  <testcase classname="" name="tests.unit.test_dup_mod">
    <error message="collection failure">tests/unit/test_dup_mod.py:1: in &lt;module&gt;
    raise RuntimeError("boom")</error>
    <error message="collection failure">tests/unit/test_dup_mod.py:1: in &lt;module&gt;
    raise RuntimeError("boom")</error>
    <error message="collection failure">tests/unit/test_dup_mod.py:1: in &lt;module&gt;
    raise RuntimeError("boom")</error>
    <error message="collection failure">tests/unit/test_dup_mod.py:1: in &lt;module&gt;
    raise RuntimeError("boom")</error>
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )
    dup_totals, dup_records = parse_junit_xml(dup_xml)
    assert dup_totals["raw_failures_and_errors"] == 4
    assert dup_totals["duplicate_worker_reports_collapsed"] == 3
    assert dup_totals["failure_and_error_records"] == 1
    assert len(dup_records) == 1

    regression_xml = tmp_path / "regression.xml"
    regression_xml.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="1" failures="1" errors="0" skipped="0">
  <testcase classname="tests.unit.test_brand_new_gap" name="test_regression">
    <failure message="AssertionError: new gap">tests/unit/test_brand_new_gap.py:1: in test_regression
    assert False</failure>
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )
    assert (
        triage_main(["--junitxml", str(regression_xml), "--diff", str(baseline_path)])
        == 1
    )

    kms_init_xml = tmp_path / "kms_init.xml"
    kms_init_xml.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="1" failures="1" errors="0" skipped="0">
  <testcase classname="tests.test_routing_seal.TestRoutingSeal" name="test_happy_path">
    <failure message="RuntimeError: [KMSSigner] KMS client init failed: [Errno 2] No such file or directory">src/gateway/governance/kms_signer.py:90: in _build_kms_client
    raise RuntimeError("KMS client init failed")</failure>
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )
    _, kms_records = parse_junit_xml(kms_init_xml)
    assert len(kms_records) == 1
    assert kms_records[0].bucket == BUCKET_HARNESS
    assert kms_records[0].rule == "harness_unmocked_kms_api"

    sighup_xml = tmp_path / "sighup.xml"
    sighup_xml.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="1" failures="1" errors="0" skipped="0">
  <testcase classname="tests.infrastructure.test_gke_load_test_script" name="test_hangup_restores_the_original_count">
    <failure message="assert 0 == 129">tests/infrastructure/test_gke_load_test_script.py:527: in test_hangup_restores_the_original_count
    assert returncode == 129</failure>
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )
    _, sighup_records = parse_junit_xml(sighup_xml)
    assert len(sighup_records) == 1
    assert sighup_records[0].bucket == BUCKET_HARNESS
    assert sighup_records[0].rule == "harness_inherited_sighup"

    planted_290_xml = tmp_path / "planted_290.xml"
    planted_290_xml.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="1" failures="1" errors="0" skipped="0">
  <testcase classname="tests.test_advisor_trade_preview_e2e" name="test_normal_buy_clears_both_previews_and_executes_once[US_FED]">
    <failure message="AssertionError: {'safety_status': 'GATEWAY_ERROR'}&#10;assert 'GATEWAY_ERROR' == 'APPROVED'">tests/test_advisor_trade_preview_e2e.py:239: in test_normal_buy_clears_both_previews_and_executes_once
    assert safety["safety_status"] == "APPROVED", safety
E   AssertionError: {'safety_status': 'GATEWAY_ERROR'}
E   assert 'GATEWAY_ERROR' == 'APPROVED'
ERROR CBF_RECONCILIATION_UNAVAILABLE: Ground truth verification failed (self_reported)</failure>
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )
    _, planted_records = parse_junit_xml(planted_290_xml)
    assert len(planted_records) == 1
    assert planted_records[0].bucket == BUCKET_GAP
    assert planted_records[0].rule == "gap_runtime_uncategorized"
