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

"""CI workflow dependency-sync & non-vacuous SBOM regression suite (POAM-2026-221).

Prevents recurrence of vacuous GitHub Actions gates caused by running repository
Python gates or Python SBOM generators inside unsynced runner environments that
only `pip install` a hand-listed subset of packages.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.generate_sbom import (
    expected_uv_lock_component_floor,
    generate_python_sbom,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
SCRIPT_CALL_RE = re.compile(r"\bscripts/([A-Za-z0-9_]+\.py)\b")

# Pure-stdlib scripts explicitly allowed to run before/without `uv sync`
# (mechanically verified below to import zero third-party packages).
STDLIB_ONLY_WORKFLOW_SCRIPTS = frozenset(
    {
        "check_advisory_traces.py",
        "check_client_sdk_sync.py",
        "check_conformance_sync.py",
        "check_fail_closed_coverage.py",
        "check_locked_yanks.py",
        "check_repo_rules.py",
        "partner_harness.py",
        "reconcile_client_release.py",
        "reconcile_conformance_release.py",
        # Runs in jobs that can mint a signing or GCP WIF identity, which
        # therefore install nothing (POAM-2026-115 / POAM-2026-171 / POAM-2026-230).
        "reconcile_main_check_results.py",
        "review_bypass_attestation.py",
        "verify_alert_delivery.py",
    }
)


def _job_has_uv_sync(job: dict[str, object]) -> bool:
    steps = job.get("steps", [])
    if not isinstance(steps, list):
        return False
    for step in steps:
        if not isinstance(step, dict):
            continue
        run_cmd = str(step.get("run", ""))
        if "uv sync" in run_cmd:
            return True
    return False


def test_stdlib_allowlisted_workflow_scripts_import_only_stdlib() -> None:
    """Every script in STDLIB_ONLY_WORKFLOW_SCRIPTS must have zero third-party imports."""
    stdlib_names = sys.stdlib_module_names
    for script_name in sorted(STDLIB_ONLY_WORKFLOW_SCRIPTS):
        path = REPO_ROOT / "scripts" / script_name
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib_names, (
                        f"{script_name} imports non-stdlib module {top!r}; "
                        "either keep it stdlib-only or require `uv sync` in its workflow job"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".")[0]
                assert top in stdlib_names, (
                    f"{script_name} imports non-stdlib module {top!r}; "
                    "either keep it stdlib-only or require `uv sync` in its workflow job"
                )


def test_every_workflow_job_running_repo_scripts_syncs_uv_environment() -> None:
    """Any GitHub Actions job invoking `scripts/*.py` (except verified stdlib-only scripts) must run `uv sync`."""
    violations: list[str] = []
    for wf_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        jobs = data.get("jobs", {}) if isinstance(data, dict) else {}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                continue
            invoked_scripts: set[str] = set()
            for step in steps:
                if isinstance(step, dict) and isinstance(step.get("run"), str):
                    invoked_scripts.update(SCRIPT_CALL_RE.findall(step["run"]))
            non_stdlib_scripts = invoked_scripts - STDLIB_ONLY_WORKFLOW_SCRIPTS
            if non_stdlib_scripts and not _job_has_uv_sync(job):
                violations.append(
                    f"{wf_path.name}::{job_id} invokes {sorted(non_stdlib_scripts)} without `uv sync`"
                )

    assert not violations, (
        "GitHub Actions jobs invoking repository Python scripts without `uv sync`:\n  "
        + "\n  ".join(violations)
    )


def test_stpa_freshness_workflow_enforces_red_before_green_canary() -> None:
    """`ci.yml::stpa-freshness-check` must sync uv and verify planted STPA + OSCAL drift fails before checking clean HEAD."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    stpa_job = ci_yaml["jobs"]["stpa-freshness-check"]
    assert _job_has_uv_sync(stpa_job), "ci.yml::stpa-freshness-check must run `uv sync`"
    runs = "\n".join(
        str(s.get("run", "")) for s in stpa_job["steps"] if isinstance(s, dict)
    )
    assert "generated_stpa_rails.co" in runs
    assert "system-security-plan.yaml" in runs


def test_python_sbom_workflow_jobs_sync_uv_and_assert_uv_lock_floor() -> None:
    """Both `ci.yml::sbom-generate` and `security-scan.yml::sbom-generation` must sync locked deps and enforce uv.lock floor."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    sbom_job = ci_yaml["jobs"]["sbom-generate"]
    assert _job_has_uv_sync(sbom_job), "ci.yml::sbom-generate must run `uv sync`"
    ci_runs = "\n".join(
        str(s.get("run", "")) for s in sbom_job["steps"] if isinstance(s, dict)
    )
    assert "expected_uv_lock_component_floor" in ci_runs, (
        "ci.yml::sbom-generate must assert component count against expected_uv_lock_component_floor()"
    )
    assert "len(comps) >= floor" in ci_runs

    sec_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "security-scan.yml").read_text(encoding="utf-8")
    )
    sec_sbom_job = sec_yaml["jobs"]["sbom-generation"]
    assert _job_has_uv_sync(sec_sbom_job), (
        "security-scan.yml::sbom-generation must run `uv sync`"
    )


def test_generate_python_sbom_rejects_empty_and_partial_environments(
    tmp_path: Path,
) -> None:
    """`generate_python_sbom` fails closed on both empty (1-pkg) and partial/half-rendered (150-pkg) SBOMs against `uv.lock`."""
    floor = expected_uv_lock_component_floor()
    assert floor >= 250, f"Expected uv.lock floor >= 250, got {floor}"

    for bad_count in (1, 150, floor - 1):
        partial_cdx = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"name": f"pkg-{idx}", "version": "1.0.0"}
                    for idx in range(bad_count)
                ],
            }
        )
        bad_proc = subprocess.CompletedProcess(
            args=["python", "-m", "cyclonedx_py", "environment"],
            returncode=0,
            stdout=partial_cdx,
            stderr="",
        )
        with (
            patch("scripts.generate_sbom.subprocess.run", return_value=bad_proc),
            pytest.raises(
                RuntimeError, match="Vacuous or partial Python SBOM rejected"
            ),
        ):
            generate_python_sbom(tmp_path, dry_run=True)

    populated_cdx = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"name": f"pkg-{idx}", "version": "1.0.0"} for idx in range(floor)
            ],
        }
    )
    populated_proc = subprocess.CompletedProcess(
        args=["python", "-m", "cyclonedx_py", "environment"],
        returncode=0,
        stdout=populated_cdx,
        stderr="",
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=populated_proc):
        sbom = generate_python_sbom(tmp_path, dry_run=True)
    assert len(sbom["components"]) == floor


def test_generate_summary_report_supports_cyclonedx_16_tools_object(
    tmp_path: Path,
) -> None:
    """`generate_summary_report` handles CycloneDX 1.6 `metadata.tools = {'components': [...]}` without `KeyError: 0`."""
    from scripts.generate_sbom import generate_summary_report

    cdx_16 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {"name": "cybernetic-agent-governance-engine"},
            "tools": {
                "components": [
                    {"type": "application", "name": "cyclonedx-py", "version": "7.2.1"}
                ]
            },
            "timestamp": "2026-11-15T23:27:41Z",
        },
        "components": [{"name": "fastapi", "version": "0.115.0", "type": "library"}],
    }
    summary = generate_summary_report(
        sbom=cdx_16,
        vulnerabilities=[],
        license_violations=[],
        output_dir=tmp_path,
        sbom_filename="python-deps-2026-11-15.cdx.json",
        dry_run=False,
    )
    rendered = summary.read_text(encoding="utf-8")
    assert "| **Tool** | cyclonedx-py |" in rendered
    assert "| **Format** | CycloneDX 1.6 |" in rendered


def test_run_grype_scan_suppresses_only_unfixed_bounded_orjson_cves(
    tmp_path: Path,
) -> None:
    """POAM-2026-311: unfixed pinned orjson CVEs suppress before expiry, fail closed otherwise."""
    from datetime import date

    from scripts.check_orjson_closure import DEFAULT_SUPPRESSION_EXPIRY
    from scripts.generate_sbom import run_grype_scan

    sbom_file = tmp_path / "python-deps.cdx.json"
    sbom_file.write_text(
        '{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8"
    )

    unfixed_orjson = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-120506",
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "unknown", "versions": []},
                },
                "artifact": {"name": "orjson", "version": "3.11.9"},
            },
            {
                "vulnerability": {
                    "id": "CVE-2026-111182",
                    "severity": "High",
                    "cvss": [{"metrics": {"baseScore": 8.2}}],
                    "fix": {"state": "unknown", "versions": []},
                },
                "artifact": {"name": "orjson", "version": "3.11.9"},
            },
            {
                "vulnerability": {
                    "id": "CVE-2026-111189",
                    "severity": "Medium",
                    "cvss": [{"metrics": {"baseScore": 6.8}}],
                    "fix": {"state": "unknown", "versions": []},
                },
                "artifact": {"name": "orjson", "version": "3.11.9"},
            },
        ]
    }
    proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(unfixed_orjson), stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=proc):
        matches, has_critical = run_grype_scan(
            sbom_file, as_of=DEFAULT_SUPPRESSION_EXPIRY
        )
        assert len(matches) == 3
        assert has_critical is False

        # One day after 2027-01-15 fails closed.
        _, has_critical_expired = run_grype_scan(sbom_file, as_of=date(2027, 1, 16))
        assert has_critical_expired is True

    # Once a patched release appears in fix_versions, fail closed even before expiry.
    fixed_orjson = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-120506",
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "fixed", "versions": ["3.14.0"]},
                },
                "artifact": {"name": "orjson", "version": "3.11.9"},
            }
        ]
    }
    fixed_proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(fixed_orjson), stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=fixed_proc):
        _, has_critical_fixed = run_grype_scan(
            sbom_file, as_of=DEFAULT_SUPPRESSION_EXPIRY
        )
        assert has_critical_fixed is True

    # Unpinned orjson version (3.13.0) or non-orjson CRITICAL fails closed.
    other_ver = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-120506",
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "unknown", "versions": []},
                },
                "artifact": {"name": "orjson", "version": "3.13.0"},
            }
        ]
    }
    other_proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(other_ver), stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=other_proc):
        _, has_critical_ver = run_grype_scan(
            sbom_file, as_of=DEFAULT_SUPPRESSION_EXPIRY
        )
        assert has_critical_ver is True

    # GHSA alias emitted alongside CVE-2026-120506 by Grype DB follows the same
    # unfixed + version + expiry boundary.
    unfixed_ghsa = {
        "matches": [
            {
                "vulnerability": {
                    "id": "GHSA-x24x-6cph-g679",
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "not-fixed", "versions": []},
                },
                "artifact": {"name": "orjson", "version": "3.11.9"},
            }
        ]
    }
    ghsa_proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(unfixed_ghsa), stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=ghsa_proc):
        _, has_critical_ghsa = run_grype_scan(
            sbom_file, as_of=DEFAULT_SUPPRESSION_EXPIRY
        )
        assert has_critical_ghsa is False

        _, has_critical_ghsa_expired = run_grype_scan(
            sbom_file, as_of=date(2027, 1, 16)
        )
        assert has_critical_ghsa_expired is True


def test_run_grype_scan_logs_matched_cve_package_and_fix_details(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """`run_grype_scan` logs matched CVE/package/fix details and handles empty CVSS lists."""
    import logging

    from scripts.generate_sbom import run_grype_scan

    sbom_file = tmp_path / "python-deps.cdx.json"
    sbom_file.write_text(
        '{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8"
    )

    grype_payload = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-99999",
                    "severity": "Critical",
                    "cvss": [],
                    "fix": {"state": "fixed", "versions": ["2.0.1"]},
                },
                "artifact": {"name": "example-pkg", "version": "1.2.3"},
            },
            {
                "vulnerability": {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "severity": "High",
                    "cvss": [{"metrics": {"baseScore": 7.5}}],
                    "fix": {"state": "not-fixed", "versions": []},
                },
                "artifact": {"name": "other-pkg", "version": "0.9.0"},
            },
        ]
    }
    proc = subprocess.CompletedProcess(
        args=["grype"],
        returncode=1,
        stdout=json.dumps(grype_payload),
        stderr="",
    )
    with (
        caplog.at_level(logging.INFO, logger="CAGE.SBOM"),
        patch("scripts.generate_sbom.subprocess.run", return_value=proc),
    ):
        matches, has_critical = run_grype_scan(sbom_file)

    assert len(matches) == 2
    assert has_critical is True
    assert "CVE-2026-99999" in caplog.text
    assert "example-pkg==1.2.3" in caplog.text
    assert "fix_state=fixed fix_versions=[2.0.1]" in caplog.text
    assert "GHSA-xxxx-yyyy-zzzz" in caplog.text
    assert "other-pkg==0.9.0" in caplog.text
    assert "fix_state=not-fixed fix_versions=[none]" in caplog.text


def test_generate_summary_report_lists_matched_vulnerabilities(tmp_path: Path) -> None:
    """`generate_summary_report` renders matched CVEs, packages, and fix state in Markdown."""
    from scripts.generate_sbom import generate_summary_report

    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {"name": "cage"},
            "timestamp": "2026-12-18T15:00:00Z",
        },
        "components": [{"name": "example-pkg", "version": "1.2.3", "type": "library"}],
    }
    vulns = [
        {
            "vulnerability": {
                "id": "CVE-2026-99999",
                "severity": "Critical",
                "cvss": [{"metrics": {"baseScore": 9.8}}],
                "fix": {"state": "fixed", "versions": ["2.0.1"]},
            },
            "artifact": {"name": "example-pkg", "version": "1.2.3"},
        }
    ]
    summary = generate_summary_report(
        sbom=cdx,
        vulnerabilities=vulns,
        license_violations=[],
        output_dir=tmp_path,
        sbom_filename="python-deps-2026-12-18.cdx.json",
        dry_run=False,
    )
    rendered = summary.read_text(encoding="utf-8")
    assert "### Matched Vulnerabilities" in rendered
    assert "`CVE-2026-99999`" in rendered
    assert "`example-pkg`" in rendered
    assert "9.8" in rendered
    assert "`2.0.1`" in rendered


def test_client_sdk_uv_lock_is_scanned_across_security_and_dependency_workflows() -> (
    None
):
    """POAM-2026-321: packages/cage-client/uv.lock is lock-checked, yank-checked, pip-audited, and SBOM-scanned."""
    dep_rev = yaml.safe_load(
        (WORKFLOWS_DIR / "dependency-review.yml").read_text(encoding="utf-8")
    )
    on_block = dep_rev.get("on", dep_rev.get(True))
    pr_paths = set(on_block["pull_request"]["paths"])
    assert {"packages/cage-client/pyproject.toml", "packages/cage-client/uv.lock"} <= (
        pr_paths
    )
    dep_runs = "\n".join(
        str(s.get("run", ""))
        for s in dep_rev["jobs"]["dependency-review"]["steps"]
        if isinstance(s, dict)
    )
    assert "uv lock --project packages/cage-client --check" in dep_runs
    assert "check_locked_yanks.py packages/cage-client/uv.lock" in dep_runs
    assert "pip_audit" in dep_runs
    client_dep_step = next(
        str(s.get("run", ""))
        for s in dep_rev["jobs"]["dependency-review"]["steps"]
        if isinstance(s, dict) and "packages/cage-client" in str(s.get("run", ""))
    )
    assert "--ignore-vuln" not in client_dep_step

    sec_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "security-scan.yml").read_text(encoding="utf-8")
    )
    sec_audit_runs = "\n".join(
        str(s.get("run", ""))
        for s in sec_yaml["jobs"]["python-dependency-audit"]["steps"]
        if isinstance(s, dict)
    )
    assert "--project packages/cage-client" in sec_audit_runs
    assert "pip_audit" in sec_audit_runs
    client_sec_step = next(
        str(s.get("run", ""))
        for s in sec_yaml["jobs"]["python-dependency-audit"]["steps"]
        if isinstance(s, dict)
        and "--project packages/cage-client" in str(s.get("run", ""))
    )
    assert "--ignore-vuln" not in client_sec_step
    sec_sbom_runs = "\n".join(
        str(s.get("run", ""))
        for s in sec_yaml["jobs"]["sbom-generation"]["steps"]
        if isinstance(s, dict)
    )
    assert "--uv-lock packages/cage-client/uv.lock" in sec_sbom_runs
    assert "--summary-name CLIENT_SDK_SBOM_SUMMARY.md" in sec_sbom_runs
    assert "head -5" not in sec_sbom_runs
    sec_lock_runs = "\n".join(
        str(s.get("run", ""))
        for s in sec_yaml["jobs"]["dependency-lockfile-check"]["steps"]
        if isinstance(s, dict)
    )
    assert "uv lock --project packages/cage-client --check" in sec_lock_runs
    assert "check_locked_yanks.py packages/cage-client/uv.lock" in sec_lock_runs

    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    ci_sbom_runs = "\n".join(
        str(s.get("run", ""))
        for s in ci_yaml["jobs"]["sbom-generate"]["steps"]
        if isinstance(s, dict)
    )
    assert "packages/cage-client/uv.lock" in ci_sbom_runs
    assert "client-sdk-sbom.json" in ci_sbom_runs

    assert "client-sdk-wheel-smoke" not in ci_yaml["jobs"]
    smoke_bare = ci_yaml["jobs"]["client-sdk-wheel-smoke-bare"]
    assert smoke_bare["name"] == "Client SDK Built-Wheel Smoke (Bare + [http2])"
    smoke_bare_runs = "\n".join(
        str(s.get("run", "")) for s in smoke_bare["steps"] if isinstance(s, dict)
    )
    assert "scripts/smoke_test_client_wheel.sh" in smoke_bare_runs
    assert "--mode" not in smoke_bare_runs


def test_generate_python_sbom_and_grype_handle_client_lock_and_cve_2026_120505(
    tmp_path: Path,
) -> None:
    """Client lockfloor, custom interpreter/summary support, and CVE-2026-120505 expiry boundary."""
    from datetime import date

    from scripts.check_orjson_closure import DEFAULT_SUPPRESSION_EXPIRY
    from scripts.generate_sbom import generate_summary_report, run_grype_scan

    client_lock = REPO_ROOT / "packages" / "cage-client" / "uv.lock"
    client_floor = expected_uv_lock_component_floor(client_lock)
    assert 15 <= client_floor <= 25, client_floor

    custom_py = tmp_path / "client-venv" / "bin" / "python"
    populated_cdx = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"name": f"pkg-{idx}", "version": "1.0.0"}
                for idx in range(client_floor)
            ],
        }
    )
    proc = subprocess.CompletedProcess(
        args=[str(custom_py)], returncode=0, stdout=populated_cdx, stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=proc) as run_mock:
        sbom = generate_python_sbom(
            tmp_path,
            dry_run=True,
            uv_lock_path=client_lock,
            python_bin=custom_py,
            project_name="cage-client",
        )
    assert len(sbom["components"]) == client_floor
    assert run_mock.call_args.args[0][0] == str(custom_py)

    custom_summary = generate_summary_report(
        sbom=sbom,
        vulnerabilities=[],
        license_violations=[],
        output_dir=tmp_path,
        sbom_filename="client-sdk-python-deps-2026-12-18.cdx.json",
        summary_filename="CLIENT_SDK_SBOM_SUMMARY.md",
    )
    assert custom_summary.name == "CLIENT_SDK_SBOM_SUMMARY.md"
    assert custom_summary.is_file()

    sbom_file = tmp_path / "client-sdk-python-deps.cdx.json"
    sbom_file.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
    orjson_120505 = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-120505",
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "unknown", "versions": []},
                },
                "artifact": {"name": "orjson", "version": "3.11.9"},
            }
        ]
    }
    orjson_120505_client_312 = {
        "matches": [
            {
                **orjson_120505["matches"][0],
                "artifact": {"name": "orjson", "version": "3.12.0"},
            }
        ]
    }
    grype_proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(orjson_120505), stderr=""
    )
    grype_312_proc = subprocess.CompletedProcess(
        args=["grype"],
        returncode=1,
        stdout=json.dumps(orjson_120505_client_312),
        stderr="",
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=grype_proc):
        _, critical_before = run_grype_scan(sbom_file, as_of=DEFAULT_SUPPRESSION_EXPIRY)
        _, critical_after = run_grype_scan(sbom_file, as_of=date(2027, 1, 16))
    assert critical_before is False
    assert critical_after is True
    with patch("scripts.generate_sbom.subprocess.run", return_value=grype_312_proc):
        _, critical_312_before = run_grype_scan(
            sbom_file, as_of=DEFAULT_SUPPRESSION_EXPIRY
        )
    assert critical_312_before is True


# Regression coverage binding: POAM-2026-221, POAM-2026-321
