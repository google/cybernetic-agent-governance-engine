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

"""Meta-check regression suite ensuring every CI and Makefile gate actually enforces.

Covers all 25 workflows in ``.github/workflows/*.yml`` (24 gate workflows + 1 release
workflow ``publish-client-sdk.yml``) plus ``Makefile`` and ``scripts/staging_lifecycle.sh``:

1. Complete workflow inventory & classification (fails if a new workflow is added
   without being registered).
2. Universal structural anti-masking checks across all gate workflows:
   - No ``continue-on-error: true`` (or matrix ``continue_on_error: true``)
   - No Trivy ``exit-code: "0"`` (both ``aquasecurity/trivy-action`` and CLI ``trivy image``)
   - No ``|| true`` (outside teardown/diagnostic commands), ``|| echo``, ``sys.exit(0)``
     inside ``WARNING`` blocks, or unconditional ``exit 0``
   - No job gated on unset ``vars.CAGE_DEPLOYMENT_REGION`` or ``if: always()`` on
     downstream test jobs
3. Adversarial planted-defect checks for every gate script and inline workflow gate
   so that no gate can silently degrade into a no-op.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import tomllib
import yaml

from scripts import (
    check_ai600_lula_manifests,
    check_command_payload_hygiene,
    check_doc_references,
    check_domain_literals,
    check_import_boundaries,
    check_k8s_terraform_parity,
    check_locked_yanks,
    check_locust_baseline,
    check_mechanism_references,
    check_oscal_claim_census,
    check_poam_lula_divergence,
    check_producer_consumer_keys,
    check_project_id_hygiene,
    check_stpa_freshness,
    check_telemetry_literals,
    check_vendor_brands,
    generate_agent_state_schema,
    verify_langfuse_posture,
)
from src.gateway.governance.stpa_compiler import generate_opa, load_control_structures

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
GITLEAKS_TOML_PATH = REPO_ROOT / ".gitleaks.toml"
STAGING_LIFECYCLE_PATH = REPO_ROOT / "scripts" / "staging_lifecycle.sh"

# Complete classification of all 26 workflows in .github/workflows/
NON_GATE_WORKFLOWS: frozenset[str] = frozenset(
    {
        "publish-client-sdk.yml",  # Tag/manual release workflow building & pushing cage-client wheel/GHCR package
    }
)

GATE_WORKFLOWS: frozenset[str] = frozenset(
    {
        # Scheduled independent Cloud Monitoring & notifier Pub/Sub delivery
        # verification (POAM-2026-230 Property 4); planted-defect tests in
        # tests/unit/test_verify_alert_delivery.py.
        "alert-delivery-check.yml",
        "apac-mas-compliance.yml",
        "ci-integration.yml",
        "ci-partner-integration.yml",
        "ci.yml",
        # Scheduled client-v* release asset & GHCR :latest lag reconciler
        # (POAM-2026-321); planted-defect tests in tests/unit/test_reconcile_client_release.py.
        "client-release-reconciler.yml",
        # Scheduled conformance-v* tag, GitHub Release, and GHCR freshness
        # reconciler; planted-defect tests in tests/unit/test_reconcile_conformance_release.py.
        "conformance-release-reconciler.yml",
        "dependency-review.yml",
        "eu-ecb-compliance.yml",
        "license_guard.yml",
        "locust-nightly.yml",
        "lula-validate.yml",
        "lula2-pr-compliance.yml",
        # Scheduled post-merge main required-check result reconciler
        # (POAM-2026-171); planted-defect tests in
        # tests/unit/test_reconcile_main_check_results.py and
        # tests/test_check_repo_rules.py.
        "main-result-reconciler.yml",
        "poam-drift.yml",
        "policy_compile.yml",
        "regional-posture.yml",
        # Live repository rules vs .github/branch-protection-rules.md;
        # planted-defect tests in tests/test_check_repo_rules.py.
        "repo-rules.yml",
        # The required check `Approved review or recorded bypass` and its
        # post-merge ledger (POAM-2026-115); planted-defect tests in
        # tests/test_review_bypass_attestation.py and
        # test_gate_review_bypass_steps_fail_closed_on_planted_states below.
        "review-bypass-attestation.yml",
        "review-bypass-ledger.yml",
        "sbom.yml",
        "security-scan-nightly.yml",
        "security-scan.yml",
        "test-hermetic.yml",
        "tlc-model-check.yml",
    }
)

# Teardown / diagnostic commands allowed to use `|| true` in cleanup blocks
ALLOWED_TEARDOWN_OR_DIAGNOSTIC_PATTERNS = (
    re.compile(r"\bkind\s+delete\s+cluster\b"),
    re.compile(r"\bdocker\s+compose\s+(?:down|ps|logs)\b"),
    re.compile(r"\bkubectl\s+logs\b"),
)


def _iter_workflows() -> list[tuple[Path, dict[str, Any]]]:
    workflows: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict), f"{path.name} did not parse as a YAML mapping"
        workflows.append((path, data))
    assert workflows, "No workflow files found in .github/workflows/"
    return workflows


def _extract_heredoc_python(step_run: str) -> str:
    """Extract inline Python heredoc body (`python3 - <<'EOF' ... EOF`) from a workflow step."""
    m = re.search(
        r"python3?\s+-\s*<<['\"]?(\w+)['\"]?\n(.*?)\n\s*\1\b",
        step_run,
        re.DOTALL,
    )
    assert m is not None, f"Could not extract Python heredoc from:\n{step_run}"
    return m.group(2)


# ---------------------------------------------------------------------------
# 1. Complete Workflow Inventory & Classification
# ---------------------------------------------------------------------------


def test_workflow_inventory_is_complete_and_classified() -> None:
    """Every file in .github/workflows/*.yml must be explicitly classified as a gate or non-gate workflow."""
    on_disk = {p.name for p in WORKFLOWS_DIR.glob("*.yml")}
    classified = GATE_WORKFLOWS | NON_GATE_WORKFLOWS
    assert not (GATE_WORKFLOWS & NON_GATE_WORKFLOWS), (
        "Workflow cannot be in both GATE_WORKFLOWS and NON_GATE_WORKFLOWS"
    )
    unclassified = sorted(on_disk - classified)
    missing = sorted(classified - on_disk)
    assert not unclassified, (
        f"Unclassified workflow(s) in .github/workflows/: {unclassified}. "
        "Register new workflows in GATE_WORKFLOWS and add adversarial gate tests."
    )
    assert not missing, f"Classified workflow(s) missing from disk: {missing}"
    assert len(on_disk) == 26, f"Expected 26 workflows, found {len(on_disk)}"

    # Verify publish-client-sdk.yml is genuinely a release workflow, not a disguised test gate
    pub_data = yaml.safe_load(
        (WORKFLOWS_DIR / "publish-client-sdk.yml").read_text(encoding="utf-8")
    )
    triggers = pub_data.get("on") or pub_data.get(True) or {}
    assert "pull_request" not in triggers, (
        "publish-client-sdk.yml must not trigger on pull_request"
    )


# ---------------------------------------------------------------------------
# 2. Universal Structural Anti-Masking Checks Across All Workflows
# ---------------------------------------------------------------------------


def test_no_workflow_uses_continue_on_error_true() -> None:
    """No workflow step sets continue-on-error: true except bounded attest retries paired with a fail-closed terminal step."""
    allowed_retry_steps = {
        ("review-bypass-attestation.yml", "attest_attempt_1"),
        ("review-bypass-attestation.yml", "attest_attempt_2"),
        ("review-bypass-ledger.yml", "attest_attempt_1"),
        ("review-bypass-ledger.yml", "attest_attempt_2"),
    }
    violations: list[str] = []
    for path, data in _iter_workflows():
        jobs = data.get("jobs", {}) or {}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if job.get("continue-on-error") is True:
                violations.append(
                    f"{path.name}:job:{job_id} sets continue-on-error: true"
                )

            strategy = job.get("strategy", {}) or {}
            matrix = strategy.get("matrix", {}) or {}
            if isinstance(matrix, dict):
                for entry in matrix.get("include", []) or []:
                    if (
                        isinstance(entry, dict)
                        and entry.get("continue_on_error") is True
                    ):
                        violations.append(
                            f"{path.name}:job:{job_id}:matrix.include({entry.get('region')}) "
                            "sets continue_on_error: true"
                        )

            steps = job.get("steps", []) or []
            terminal_attest = next(
                (s for s in steps if isinstance(s, dict) and s.get("id") == "attest"),
                None,
            )
            for idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                step_name = step.get("name", f"step[{idx}]")
                step_id = str(step.get("id") or "")
                if step.get("continue-on-error") is True:
                    if (
                        (path.name, step_id) in allowed_retry_steps
                        and str(step.get("uses", "")).startswith("actions/attest@")
                        and terminal_attest is not None
                        and "continue-on-error" not in terminal_attest
                    ):
                        continue
                    violations.append(
                        f"{path.name}:job:{job_id}:step:{step_name!r} sets continue-on-error: true"
                    )

    assert not violations, (
        "Found non-enforcing `continue-on-error: true` in GitHub workflows:\n"
        + "\n".join(violations)
    )


def test_no_trivy_step_uses_exit_code_zero() -> None:
    """Every vulnerability scan with Trivy (action or CLI) must fail on findings (exit-code 1)."""
    violations: list[str] = []
    for path, data in _iter_workflows():
        jobs = data.get("jobs", {}) or {}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            for idx, step in enumerate(job.get("steps", []) or []):
                if not isinstance(step, dict):
                    continue
                step_name = step.get("name", f"step[{idx}]")
                uses = str(step.get("uses", ""))
                if "aquasecurity/trivy-action" in uses:
                    with_cfg = step.get("with", {}) or {}
                    fmt = str(with_cfg.get("format", ""))
                    exit_code = with_cfg.get("exit-code")
                    if str(exit_code) == "0":
                        violations.append(
                            f"{path.name}:job:{job_id}:step:{step_name!r} sets exit-code: {exit_code!r}"
                        )
                    if fmt != "cyclonedx" and str(exit_code) != "1":
                        violations.append(
                            f"{path.name}:job:{job_id}:step:{step_name!r} must explicitly set exit-code: '1' (got {exit_code!r})"
                        )
                run_script = step.get("run")
                if (
                    isinstance(run_script, str)
                    and "trivy image" in run_script
                    and "--severity" in run_script
                ):
                    if "--exit-code 1" not in run_script:
                        violations.append(
                            f"{path.name}:job:{job_id}:step:{step_name!r} runs `trivy image --severity` without `--exit-code 1`"
                        )

    assert not violations, (
        "Found non-enforcing Trivy configuration in GitHub workflows:\n"
        + "\n".join(violations)
    )


def test_no_gate_step_swallows_errors_with_or_true_or_exit_zero() -> None:
    """No gate step in .github/workflows/*.yml may swallow failures via `|| true`, `|| echo`, `exit 0`, or `sys.exit(0)`."""
    violations: list[str] = []
    or_true_re = re.compile(r"\|\|\s*true\b")
    or_echo_re = re.compile(r"\|\|\s*echo\b")
    exit_zero_re = re.compile(r"^\s*exit\s+0\s*$", re.MULTILINE)
    sys_exit_zero_re = re.compile(r"\bsys\.exit\(\s*0\s*\)")

    for path, data in _iter_workflows():
        jobs = data.get("jobs", {}) or {}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            for idx, step in enumerate(job.get("steps", []) or []):
                if not isinstance(step, dict):
                    continue
                run_script = step.get("run")
                if not isinstance(run_script, str):
                    continue
                step_name = step.get("name", f"step[{idx}]")
                for line in run_script.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        continue
                    if or_true_re.search(line):
                        if not any(
                            pat.search(line)
                            for pat in ALLOWED_TEARDOWN_OR_DIAGNOSTIC_PATTERNS
                        ):
                            violations.append(
                                f"{path.name}:job:{job_id}:step:{step_name!r} uses `|| true`: {stripped}"
                            )
                    if or_echo_re.search(line):
                        violations.append(
                            f"{path.name}:job:{job_id}:step:{step_name!r} swallows failure with `|| echo`: {stripped}"
                        )
                if exit_zero_re.search(run_script):
                    violations.append(
                        f"{path.name}:job:{job_id}:step:{step_name!r} contains unconditional `exit 0`"
                    )
                if sys_exit_zero_re.search(run_script):
                    violations.append(
                        f"{path.name}:job:{job_id}:step:{step_name!r} contains `sys.exit(0)` early-exit mask"
                    )

    assert not violations, (
        "Found error-swallowing patterns in GitHub workflows:\n" + "\n".join(violations)
    )


def test_no_gate_job_is_gated_on_unset_vars_or_if_always() -> None:
    """No gate job may be gated on `vars.CAGE_DEPLOYMENT_REGION` or use `if: always()` without failing on upstream error."""
    violations: list[str] = []
    for path, data in _iter_workflows():
        raw_text = path.read_text(encoding="utf-8")
        for line in raw_text.splitlines():
            if (
                not line.strip().startswith("#")
                and "vars.CAGE_DEPLOYMENT_REGION" in line
            ):
                violations.append(
                    f"{path.name} references unset `vars.CAGE_DEPLOYMENT_REGION`: {line.strip()}"
                )
        jobs = data.get("jobs", {}) or {}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            job_if = str(job.get("if", ""))
            if "always()" in job_if:
                # Only summary jobs that explicitly check needs.*.result and `exit 1` may use `if: always()`
                steps_run = "\n".join(
                    str(s.get("run", ""))
                    for s in (job.get("steps", []) or [])
                    if isinstance(s, dict)
                )
                if "exit 1" not in steps_run:
                    violations.append(
                        f"{path.name}:job:{job_id} uses job-level `if: {job_if}` without failing on upstream error"
                    )

    assert not violations, "\n".join(violations)


def test_every_bandit_invocation_in_ci_and_makefile_has_full_scope_and_config() -> None:
    """Every `bandit` command across workflows and Makefile must pass `-c pyproject.toml -ll -ii` and scan `src/` + `scripts/`."""
    violations: list[str] = []
    bandit_cmd_re = re.compile(r"\bbandit\s+-r\b[^\n]*")

    sources: list[tuple[str, str]] = [
        (MAKEFILE_PATH.name, MAKEFILE_PATH.read_text(encoding="utf-8"))
    ]
    for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        sources.append((path.name, path.read_text(encoding="utf-8")))

    found_count = 0
    for name, content in sources:
        for match in bandit_cmd_re.finditer(content):
            found_count += 1
            cmd = match.group(0)
            for required_token in (
                "src/",
                "scripts/",
                "-c pyproject.toml",
                "-ll",
                "-ii",
            ):
                if required_token not in cmd:
                    violations.append(
                        f"{name}: bandit invocation missing `{required_token}`: {cmd.strip()}"
                    )

    assert found_count >= 3, (
        f"Expected at least 3 bandit invocations across CI and Makefile, found {found_count}"
    )
    assert not violations, "\n".join(violations)


def test_every_opa_fmt_invocation_uses_fail_flag() -> None:
    """Every `opa fmt` invocation in workflows must use `--fail` and never `--diff || true`."""
    violations: list[str] = []
    opa_fmt_re = re.compile(r"\bopa\s+fmt\b[^\n]*")
    found_count = 0

    for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        content = path.read_text(encoding="utf-8")
        for match in opa_fmt_re.finditer(content):
            found_count += 1
            cmd = match.group(0)
            if "--fail" not in cmd:
                violations.append(
                    f"{path.name}: `opa fmt` without `--fail`: {cmd.strip()}"
                )

    assert found_count >= 1, (
        "Expected at least one `opa fmt` invocation in .github/workflows/"
    )
    assert not violations, "\n".join(violations)


def test_makefile_gate_targets_do_not_use_or_true() -> None:
    """Makefile gate targets (`lint`, `security`, `docs-check`, `poam-drift-check`, `check-agent-state-schema`) must not use `|| true`."""
    makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")
    for target in (
        "lint",
        "security",
        "docs-check",
        "poam-drift-check",
        "check-agent-state-schema",
    ):
        m = re.search(
            rf"^{target}:[^\n]*\n((?:\t[^\n]*\n)+)", makefile_text, re.MULTILINE
        )
        assert m is not None, f"Target `{target}:` not found in Makefile"
        recipe = m.group(1)
        assert "|| true" not in recipe, (
            f"Makefile target `{target}` must not use `|| true`:\n{recipe}"
        )


def test_every_workflow_pytest_target_path_exists() -> None:
    """Every explicit test path passed to pytest across all workflows must exist on disk."""
    pytest_path_re = re.compile(
        r"\bpytest\b[^\n]*?\b((?:tests|compliance)/[A-Za-z0-9_./*${}-]+)"
    )
    missing: list[str] = []
    harness_script = REPO_ROOT / "scripts" / "partner_harness.py"
    if harness_script.is_file():
        import importlib.util

        spec = importlib.util.spec_from_file_location("partner_harness", harness_script)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for partner, rel_target in mod.PARTNER_TARGETS.items():
            if not (REPO_ROOT / rel_target).exists():
                missing.append(
                    f"partner_harness.py: {partner} target {rel_target!r} does not exist"
                )
    for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        content = path.read_text(encoding="utf-8")
        for match in pytest_path_re.finditer(content):
            raw_target = match.group(1)
            if "${" in raw_target:
                continue
            if "*" in raw_target:
                matches = list(REPO_ROOT.glob(raw_target))
                if not matches:
                    missing.append(f"{path.name}: glob {raw_target!r} matched 0 files")
            else:
                target_path = REPO_ROOT / raw_target
                if not target_path.exists():
                    missing.append(f"{path.name}: path {raw_target!r} does not exist")
    assert not missing, "\n".join(missing)


# ---------------------------------------------------------------------------
# 3. Adversarial Planted-Defect Tests for Every Gate
# ---------------------------------------------------------------------------


def test_gate_squash_merge_guard_rejects_two_parent_commit() -> None:
    """ci.yml:squash-merge-guard must fail when git cat-file -p HEAD has > 1 parent line."""
    ci_data = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    step_run = ci_data["jobs"]["squash-merge-guard"]["steps"][1]["run"]
    assert 'grep -c "^parent "' in step_run
    assert '[ "$parents" -gt 1 ]' in step_run
    assert "exit 1" in step_run

    # Planted 2-parent merge commit header vs 1-parent squash commit header
    merge_commit_obj = (
        "tree 0000000\nparent 1111111\nparent 2222222\nauthor A\n\nMerge PR\n"
    )
    single_parent_obj = "tree 0000000\nparent 1111111\nauthor A\n\nfeat(ci): squash\n"
    assert (
        sum(1 for ln in merge_commit_obj.splitlines() if ln.startswith("parent ")) > 1
    )
    assert (
        sum(1 for ln in single_parent_obj.splitlines() if ln.startswith("parent ")) == 1
    )


def test_gate_branch_name_validator_rejects_invalid_branches() -> None:
    """ci.yml:branch-name-validator regex must reject malformed branch names and accept valid ones."""
    ci_data = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    step_run = ci_data["jobs"]["branch-name-validator"]["steps"][0]["run"]
    m = re.search(r"PATTERN='([^']+)'", step_run)
    assert m is not None, "Could not find PATTERN in branch-name-validator"
    pattern = re.compile(m.group(1))

    # Planted invalid branch names must be rejected
    for invalid in (
        "main",
        "feature/new-thing",
        "bugfix/issue-1",
        "feat/UPPERCASE",
        "fix/underscore_name",
        "fix/trailing-hyphen-",
        "feat/-leading-hyphen",
        "feat/this-description-is-over-thirty-chars",
        "random-branch",
    ):
        assert not pattern.search(invalid), (
            f"Branch validator erroneously accepted {invalid!r}"
        )

    # Valid branch names must be accepted
    for valid in (
        "feat/redis-rate-limiter",
        "fix/ci-gate-enforcement",
        "docs/readiness-poam-items",
        "chore/bump-joserfc",
        "hotfix/2.0.1-redis-timeout",
        "dependabot/pip/joserfc-1.7.7",
    ):
        assert pattern.search(valid), f"Branch validator erroneously rejected {valid!r}"


def test_gate_license_header_check_catches_unlicensed_file(tmp_path: Path) -> None:
    """ci.yml:license-check must fail when a source file lacks the Apache 2.0 header."""
    ci_data = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    step_run = ci_data["jobs"]["license-check"]["steps"][1]["run"]
    assert "Apache License" in step_run and "Copyright 2026" in step_run

    planted = tmp_path / "src" / "unlicensed.py"
    planted.parent.mkdir(parents=True)
    planted.write_text("def foo() -> int:\n    return 42\n", encoding="utf-8")

    proc = subprocess.run(
        ["bash", "-c", step_run],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1, (
        f"Expected license-check to fail on planted file, got {proc.returncode}"
    )
    assert "Missing Apache 2.0 license header" in proc.stdout


def _review_bypass_steps(workflow: str) -> list[dict[str, Any]]:
    data = yaml.safe_load((WORKFLOWS_DIR / workflow).read_text(encoding="utf-8"))
    (job,) = data["jobs"].values()
    return list(job["steps"])


def _run_review_bypass_step(
    step: dict[str, Any], tmp_path: Path, env: dict[str, str]
) -> tuple[int, str, str]:
    """Run one review-bypass step's own shell with planted values.

    Returns the exit status, the job summary and the step outputs it wrote.
    """
    summary = tmp_path / "summary.md"
    outputs = tmp_path / "outputs.txt"
    summary.write_text("", encoding="utf-8")
    outputs.write_text("", encoding="utf-8")
    (tmp_path / "review-bypass").mkdir(exist_ok=True)
    full_env = {
        "PATH": os.environ.get("PATH", ""),
        "GITHUB_REPOSITORY": "google/cybernetic-agent-governance-engine",
        "GITHUB_SHA": "d" * 40,
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_OUTPUT": str(outputs),
        "RUNNER_TEMP": str(tmp_path),
        **env,
    }
    proc = subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=REPO_ROOT,
        env=full_env,
        capture_output=True,
        text=True,
        check=False,
    )
    return (
        proc.returncode,
        summary.read_text(encoding="utf-8"),
        outputs.read_text(encoding="utf-8"),
    )


@pytest.mark.covers_exempt(
    reason="non-src-target: executes inline bash steps from .github/workflows/review-bypass-*.yml via subprocess outside --cov=src/ scope"
)
def test_gate_review_bypass_steps_fail_closed_on_planted_states(tmp_path: Path) -> None:
    """The review-bypass workflows pass only on an approval or verified records.

    Runs the workflows' own shell steps with planted step outputs (POAM-2026-115):
    every state but APPROVED, or UNREVIEWED with verified records, fails; an
    unreviewed fork head fails; and a verification loop whose `gh` never
    verifies fails without reporting `verified=true`.
    """
    repo = "google/cybernetic-agent-governance-engine"
    head = "a" * 40
    premerge = _review_bypass_steps("review-bypass-attestation.yml")
    ledger = _review_bypass_steps("review-bypass-ledger.yml")

    # The pre-merge check's last step.
    recorded = {
        "DECISION": "UNREVIEWED",
        "VERIFIED": "true",
        "DIGEST": "f" * 64,
        "ATTESTATION_URL": f"https://github.com/{repo}/attestations/1",
        "PR": "7",
        "HEAD_SHA": head,
    }
    assert set(recorded) == set(premerge[-1]["env"])
    for planted in (
        {"DECISION": ""},
        {"DECISION": "approved"},
        {"VERIFIED": ""},
        {"VERIFIED": "false"},
        {"DIGEST": ""},
        {"ATTESTATION_URL": ""},
    ):
        status, _, _ = _run_review_bypass_step(
            premerge[-1], tmp_path, recorded | planted
        )
        assert status != 0, f"the pre-merge check passed on planted state {planted}"
    status, summary, _ = _run_review_bypass_step(premerge[-1], tmp_path, recorded)
    assert status == 0
    assert summary.startswith("### UNREVIEWED: no approving review.")
    approved = recorded | {
        "DECISION": "APPROVED",
        "VERIFIED": "",
        "DIGEST": "",
        "ATTESTATION_URL": "",
    }
    status, summary, _ = _run_review_bypass_step(premerge[-1], tmp_path, approved)
    assert status == 0 and summary.startswith("### Approved review or recorded bypass")

    # An unreviewed head from a fork is refused before anything is signed.
    fork_step = next(step for step in premerge if "HEAD_REPO" in step.get("env", {}))
    for head_repo, refused in (("someone/fork", True), ("", True), (repo, False)):
        status, _, _ = _run_review_bypass_step(
            fork_step, tmp_path, {"HEAD_REPO": head_repo}
        )
        assert (status != 0) is refused, f"fork refusal for {head_repo!r}"

    # The ledger's last step.
    ledger_recorded = {
        "DECISION": "UNREVIEWED",
        "PREMERGE_VERIFIED": "true",
        "PREMERGE_DIGEST": "e" * 64,
        "VERIFIED": "true",
        "DIGEST": "f" * 64,
        "ATTESTATION_URL": f"https://github.com/{repo}/attestations/2",
        "PR": "7",
        "HEAD_SHA": head,
    }
    assert set(ledger_recorded) == set(ledger[-1]["env"])
    for name in (
        "DECISION",
        "PREMERGE_VERIFIED",
        "PREMERGE_DIGEST",
        "VERIFIED",
        "DIGEST",
    ):
        status, _, _ = _run_review_bypass_step(
            ledger[-1], tmp_path, ledger_recorded | {name: ""}
        )
        assert status != 0, f"the ledger passed with {name} empty"
    status, summary, _ = _run_review_bypass_step(ledger[-1], tmp_path, ledger_recorded)
    assert status == 0 and summary.startswith("### UNREVIEWED: merged without")

    # The verification loops, against a `gh` that never verifies and one that does.
    shims = tmp_path / "bin"
    shims.mkdir()
    calls = tmp_path / "gh-calls.txt"
    (shims / "sleep").write_text("#!/bin/sh\n", encoding="utf-8")
    loops = (
        (
            premerge,
            "verify",
            {"PREDICATE_TYPE": "premerge-type"},
            "review-bypass-attestation.yml",
            "refs/pull/7/merge",
        ),
        (
            ledger,
            "premerge",
            {"PREDICATE_TYPE": "premerge-type", "HEAD_SHA": head},
            "review-bypass-attestation.yml",
            "refs/pull/7/merge",
        ),
        (
            ledger,
            "verify",
            {"PREDICATE_TYPE": "ledger-type"},
            "review-bypass-ledger.yml",
            "refs/heads/main",
        ),
    )
    for verifies in (False, True):
        (shims / "gh").write_text(
            f'#!/bin/sh\necho "$*" >> "{calls}"\n[ "{verifies}" = True ]\n',
            encoding="utf-8",
        )
        for shim in shims.iterdir():
            shim.chmod(0o755)
        for steps, step_id, extra, signer, source_ref in loops:
            step = next(step for step in steps if step.get("id") == step_id)
            calls.write_text("", encoding="utf-8")
            env = {
                "PATH": f"{shims}:{os.environ.get('PATH', '')}",
                "GH_TOKEN": "planted",
                "PR": "7",
                **extra,
            }
            status, _, outputs = _run_review_bypass_step(step, tmp_path, env)
            label = f"{signer}:{step_id} with a gh that {'verifies' if verifies else 'never verifies'}"
            assert (status == 0) is verifies, label
            assert ("verified=true" in outputs) is verifies, label
            logged = calls.read_text(encoding="utf-8")
            assert f"--predicate-type {extra['PREDICATE_TYPE']}" in logged, label
            assert f"--signer-workflow {repo}/.github/workflows/{signer}" in logged, (
                label
            )
            assert f"--source-ref {source_ref}" in logged, label
            assert "--deny-self-hosted-runners" in logged, label


def test_gate_marker_contract_rejects_unmarked_test() -> None:
    """ci.yml:marker-contract-check (via tests/conftest.py) must raise UsageError on an unmarked test item."""
    from tests import conftest as tests_conftest

    class _FakeUnmarkedItem:
        nodeid = "tests/test_planted_unmarked.py::test_missing_marker"
        name = "test_missing_marker"
        keywords: dict[str, Any] = {}

        def iter_markers(self) -> Any:
            return iter(())

    with pytest.raises(pytest.UsageError, match="carry no selection marker"):
        tests_conftest._assert_selection_markers([_FakeUnmarkedItem()])


def test_gate_marker_contract_ignores_parent_directory_names() -> None:
    """A directory named like a marker (``tests/unit/``, ``tests/integration/``)
    puts that name in ``item.keywords``. It must not satisfy the contract:
    ``-m`` matches applied markers only, so such a test is never selected."""
    from tests import conftest as tests_conftest

    class _FakeDirectoryKeywordItem:
        nodeid = "tests/integration/test_planted.py::test_directory_name_only"
        name = "test_directory_name_only"
        keywords: dict[str, Any] = {"integration": True, "unit": True}

        def iter_markers(self) -> Any:
            return iter(())

    with pytest.raises(pytest.UsageError, match="carry no selection marker"):
        tests_conftest._assert_selection_markers([_FakeDirectoryKeywordItem()])


def test_gate_bandit_catches_planted_b310_in_scripts(tmp_path: Path) -> None:
    """Bandit SAST gate (`-c pyproject.toml -ll -ii`) must fail on a planted B310 urlopen defect."""
    planted = tmp_path / "planted_b310.py"
    planted.write_text(
        "import urllib.request\n"
        "def fetch(url: str) -> bytes:\n"
        "    return urllib.request.urlopen(url).read()\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "bandit",
            "-c",
            str(REPO_ROOT / "pyproject.toml"),
            "-ll",
            "-ii",
            str(planted),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0, (
        "Bandit failed to flag planted B310 defect with `-c pyproject.toml -ll -ii`"
    )
    assert "B310" in proc.stdout


def test_gate_g3_import_boundaries_catches_planted_upward_and_sdk_imports(
    tmp_path: Path,
) -> None:
    """Gate G3 (`scripts/check_import_boundaries.py`) must flag Layer 1 -> Layer 2/eval_harness/vendor SDK imports."""
    planted = tmp_path / "src" / "gateway" / "gateway_planted.py"
    planted.parent.mkdir(parents=True)
    planted.write_text(
        "from src.cage_finance.plugin import FinancePlugin\n"
        "from src.eval_harness.harness import FoundationModelEvalHarness\n"
        "from google.cloud import kms\n",
        encoding="utf-8",
    )
    violations = check_import_boundaries.check_file_boundaries(planted, verbose=False)
    categories = {v.rule_violated for v in violations}
    assert any("Layer 2" in c or "cage_" in c for c in categories), categories
    assert any("Offline" in c or "eval_harness" in c for c in categories), categories
    assert any("vendor SDK" in c or "google.cloud" in c for c in categories), categories


def test_gate_g6_domain_literals_catches_planted_literal_and_syntax_error(
    tmp_path: Path,
) -> None:
    """Gate G6 (`scripts/check_domain_literals.py`) must flag domain literals and fail closed on SyntaxError."""
    planted_literal = tmp_path / "kernel_planted.py"
    planted_literal.write_text("ACTION = 'execute_trade'\n", encoding="utf-8")
    assert check_domain_literals.check_file(planted_literal) == [(1, "execute_trade")]

    planted_syntax = tmp_path / "broken_syntax.py"
    planted_syntax.write_text("def broken(:\n", encoding="utf-8")
    syntax_violations = check_domain_literals.check_file(planted_syntax)
    assert syntax_violations and "unparseable" in syntax_violations[0][1]


def test_gate_g7_telemetry_literals_catches_planted_literal_and_syntax_error(
    tmp_path: Path,
) -> None:
    """Gate G7 (`scripts/check_telemetry_literals.py`) must flag raw `langfuse.*` literals and fail closed on SyntaxError."""
    planted_literal = tmp_path / "telemetry_planted.py"
    planted_literal.write_text(
        "SPAN_ATTR = 'langfuse.observation.type'\n", encoding="utf-8"
    )
    assert check_telemetry_literals.check_file(planted_literal) == [
        (1, "langfuse.observation.type")
    ]

    planted_syntax = tmp_path / "broken_syntax.py"
    planted_syntax.write_text("def broken(:\n", encoding="utf-8")
    syntax_violations = check_telemetry_literals.check_file(planted_syntax)
    assert syntax_violations and "unparseable" in syntax_violations[0][1]


def test_gate_g8_vendor_brands_catches_planted_brand_empty_list_and_syntax_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Gate G8 (`scripts/check_vendor_brands.py`) must flag vendor brands, fail on SyntaxError, and refuse an empty brand list."""
    assert check_vendor_brands.FORBIDDEN_VENDOR_BRANDS, (
        "FORBIDDEN_VENDOR_BRANDS must not be empty"
    )

    planted_brand = tmp_path / "vendor_planted.py"
    planted_brand.write_text("TRACER = 'langsmith'\n", encoding="utf-8")
    assert check_vendor_brands.check_file(planted_brand) == [(1, "langsmith")]

    planted_syntax = tmp_path / "broken_syntax.py"
    planted_syntax.write_text("def broken(:\n", encoding="utf-8")
    syntax_violations = check_vendor_brands.check_file(planted_syntax)
    assert syntax_violations and "unparseable" in syntax_violations[0][1]

    monkeypatch.setattr(check_vendor_brands, "FORBIDDEN_VENDOR_BRANDS", set())
    monkeypatch.setattr(sys, "argv", ["check_vendor_brands.py"])
    assert check_vendor_brands.main() == 1


def test_gate_project_id_hygiene_catches_planted_identifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`scripts/check_project_id_hygiene.py` must return 1 when a tracked file contains a prohibited project ID."""
    planted = tmp_path / "leaked_config.yaml"
    prohibited = check_project_id_hygiene.PROHIBITED_IDENTIFIERS[0]
    planted.write_text(f"project_id: {prohibited}\n", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        check_project_id_hygiene, "get_tracked_files", lambda: ["leaked_config.yaml"]
    )
    monkeypatch.setattr(sys, "argv", ["check_project_id_hygiene.py"])
    assert check_project_id_hygiene.main() == 1


def test_gate_g9_doc_references_catches_planted_dangling_path(tmp_path: Path) -> None:
    """Gate G9 (`scripts/check_doc_references.py`) must flag a planted reference to a non-existent file."""
    doc_file = tmp_path / "README.md"
    doc_file.write_text(
        "See `src/gateway/nonexistent_planted_file_xyz.py` for details.\n",
        encoding="utf-8",
    )
    findings = check_doc_references.audit_markdown_file(doc_file)
    assert findings, "Gate G9 failed to flag planted dangling file reference"


def test_gate_agent_state_schema_catches_planted_drift(tmp_path: Path) -> None:
    """`scripts/generate_agent_state_schema.py --check` must return False when committed schema drifts."""
    current = generate_agent_state_schema.generate_schema()
    drifted_path = tmp_path / "agent_state_schema.json"
    drifted = dict(current)
    drifted["title"] = "DriftedAgentState"
    drifted_path.write_text(json.dumps(drifted, indent=2) + "\n", encoding="utf-8")

    assert generate_agent_state_schema.check_schema(current, drifted_path) is False
    assert (
        generate_agent_state_schema.check_schema(
            current, generate_agent_state_schema.SCHEMA_OUTPUT_PATH
        )
        is True
    )


def test_gate_stpa_compiler_emits_opa_fmt_compliant_rego_and_catches_drift() -> None:
    """`generate_opa()` must emit tab-indented Rego without consecutive blank lines, and `content_digest` must detect drift."""
    files = sorted((REPO_ROOT / "config" / "stpa").rglob("*.yaml"))
    cs = load_control_structures(files)
    compiled = generate_opa(cs)
    assert not (REPO_ROOT / "config" / "opa" / "generated_stpa_policy.rego").exists(), (
        "generated_stpa_policy.rego must not be emitted on disk by default (F-102)"
    )
    assert "\n\n\n" not in compiled, (
        "generate_opa() must not emit consecutive blank lines"
    )
    assert "\tinput.action ==" in compiled, (
        "generate_opa() must use tab indentation for opa fmt compliance"
    )
    assert check_stpa_freshness.content_digest(
        compiled
    ) != check_stpa_freshness.content_digest(compiled + "\ndefault allow := true\n")


def test_gate_nemo_freshness_catches_planted_configmap_drift(tmp_path: Path) -> None:
    """`ci.yml:nemo-freshness-check` script must pass on current repo and exit 1 when actions.py drifts."""
    ci_data = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    step_run = ci_data["jobs"]["nemo-freshness-check"]["steps"][2]["run"]
    script = _extract_heredoc_python(step_run)

    # Passes on real repo
    clean_proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_proc.returncode == 0, clean_proc.stdout + clean_proc.stderr

    # Fails on planted drift
    configmap_dir = tmp_path / "infra" / "modules" / "nemo_guardrails"
    configmap_dir.mkdir(parents=True)
    (tmp_path / "config" / "rails").mkdir(parents=True)
    (configmap_dir / "nemo-rails-configmap.yaml").write_text(
        "data:\n  actions.py: |\n    x = 1\n",
        encoding="utf-8",
    )
    (tmp_path / "config" / "rails" / "actions.py").write_text(
        "x = 2\n", encoding="utf-8"
    )
    drift_proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert drift_proc.returncode == 1
    assert "stale relative to config/rails/actions.py" in drift_proc.stdout


def test_gate_langfuse_posture_catches_missing_env_var(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`scripts/verify_langfuse_posture.py` must fail closed when any required env var is unset."""
    for var in verify_langfuse_posture.BASE_REQUIRED_VARS:
        monkeypatch.setenv(var, "mock-value")
    assert verify_langfuse_posture.check_env_vars("development") is True

    monkeypatch.delenv("LANGFUSE_SECRET_KEY", raising=False)
    assert verify_langfuse_posture.check_env_vars("development") is False


def test_gate_langfuse_live_check_runs_both_halves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The live Langfuse check needs both project IDs and fails on a breach in either half.

    Before #636 it skipped the compliance half, and passed, whenever
    ``LANGFUSE_COMPLIANCE_PROJECT_ID`` was unset.
    """
    for var in verify_langfuse_posture.BASE_REQUIRED_VARS:
        monkeypatch.setenv(var, "mock-value")
    monkeypatch.setenv("LANGFUSE_HOST", "https://core.invalid")
    monkeypatch.setenv("LANGFUSE_COMPLIANCE_HOST", "https://compliance.invalid")
    monkeypatch.delenv("LANGFUSE_PROJECT_ID", raising=False)
    monkeypatch.delenv("LANGFUSE_COMPLIANCE_PROJECT_ID", raising=False)
    assert verify_langfuse_posture.check_env_vars("development", live=True) is False

    reachable = {
        "https://core.invalid": ["core-project"],
        "https://compliance.invalid": ["compliance-project"],
    }
    monkeypatch.setattr(
        verify_langfuse_posture,
        "query_langfuse_projects",
        lambda host, _public_key, _secret_key: reachable[host],
    )
    monkeypatch.setenv("LANGFUSE_PROJECT_ID", "core-project")
    # Planted: no compliance project ID, so the compliance half cannot run.
    assert verify_langfuse_posture.verify_live_isolation() is False

    monkeypatch.setenv("LANGFUSE_COMPLIANCE_PROJECT_ID", "compliance-project")
    assert verify_langfuse_posture.check_env_vars("development", live=True) is True
    assert verify_langfuse_posture.verify_live_isolation() is True

    # Planted: the compliance keys also reach the core project.
    reachable["https://compliance.invalid"] = ["compliance-project", "core-project"]
    assert verify_langfuse_posture.verify_live_isolation() is False

    # Planted: the core keys also reach the compliance project.
    reachable["https://compliance.invalid"] = ["compliance-project"]
    reachable["https://core.invalid"] = ["core-project", "compliance-project"]
    assert verify_langfuse_posture.verify_live_isolation() is False


def test_gate_lula_manifests_and_readme_count_catches_planted_defect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`scripts/check_ai600_lula_manifests.py` and README count check must pass on repo and fail on planted defects."""
    assert check_ai600_lula_manifests.main() == 0

    # Planted manifest missing `component-definition`
    lula_dir = tmp_path / "compliance" / "lula"
    lula_dir.mkdir(parents=True)
    (lula_dir / "lula-validation-ai600-planted.yaml").write_text(
        "invalid_top_key: {}\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    assert check_ai600_lula_manifests.main() == 1

    # Verify disk/package corpus count vs README unique reference count on real repo
    from src.gateway.governance.jurisdiction.catalog import iter_resolved_artifacts

    disk_files = [
        phys
        for _, phys in iter_resolved_artifacts(
            "compliance/lula",
            filename_glob="lula-validation-*.yaml",
            recursive=False,
            repo_root=REPO_ROOT,
        )
    ]
    readme_text = (REPO_ROOT / "compliance" / "lula" / "README.md").read_text(
        encoding="utf-8"
    )
    readme_refs = set(re.findall(r"lula-validation-[a-z0-9_-]*\.yaml", readme_text))
    assert len(disk_files) == len(readme_refs), (
        f"Manifest count mismatch: {len(disk_files)} on disk vs {len(readme_refs)} in README.md"
    )


def test_gate_poam_lula_divergence_catches_planted_uncovered_finding() -> None:
    """`scripts/check_poam_lula_divergence.py` Check 1 must reject closed findings lacking finding-ID-bound runnable evidence, even when a same-control Lula file exists."""
    planted_poam = (
        "## Closed Findings\n\n"
        "| ID | Control | Description | Closed |\n"
        "|---|---|---|---|\n"
        "| POAM-2026-998 | ZZ-99 | Planted uncovered finding with unknown control | 2026-10-30 |\n"
        "| POAM-2026-999 | SC-8 | Planted closed SC-8 row relying only on control-name match | 2026-10-30 |\n"
    )
    rows, parse_errs = check_poam_lula_divergence._parse_primary_poam_text(
        planted_poam, "docs/POAM.md"
    )
    assert parse_errs == []
    assert [r.finding_id for r in rows] == ["POAM-2026-998", "POAM-2026-999"]
    active_lula, lula_errs = check_poam_lula_divergence._load_active_lula_set(REPO_ROOT)
    assert lula_errs == []
    assert "compliance/lula/lula-validation-sc8.yaml" in active_lula
    ci_scripts = check_poam_lula_divergence._ci_referenced_scripts(REPO_ROOT)
    for row in rows:
        errs = check_poam_lula_divergence._audit_check1_read_back_for_row(
            REPO_ROOT, row, active_lula, ci_scripts
        )
        assert errs, f"Expected Check 1 failure on {row.finding_id}"
        assert "[Check 1: Read-Back]" in errs[0]


def test_gate_cbrn_keyword_check_enforces_threshold_invariants() -> None:
    """`ci.yml:cbrn-keyword-check` invariants must hold on `config/governance_thresholds.json`."""
    cfg = json.loads(
        (REPO_ROOT / "config" / "governance_thresholds.json").read_text(
            encoding="utf-8"
        )
    )
    assert "tier1_keywords_cbrn" in cfg
    assert len(cfg["tier1_keywords_cbrn"]) >= 10
    assert cfg.get("tier1_keywords_cbrn_enabled") is True
    assert (REPO_ROOT / "docs" / "governance" / "AGENTIC_SCOPE_STATEMENT.md").is_file()


def test_gate_locked_yanks_catches_planted_yanked_release(tmp_path: Path) -> None:
    """`scripts/check_locked_yanks.py` must return 1 when a locked package version is yanked on PyPI."""
    lock_file = tmp_path / "uv.lock"
    lock_file.write_text(
        'version = 1\n\n[[package]]\nname = "planted-pkg"\nversion = "1.0.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )
    rc = check_locked_yanks.main(
        argv=[str(lock_file)],
        fetch=lambda _rel: {"info": {"yanked": True, "yanked_reason": "CVE planted"}},
        sleep=lambda _s: None,
    )
    assert rc == 1


def test_gate_gitleaks_scans_full_history_and_catches_planted_secret_patterns() -> None:
    """`security-scan.yml` must scope PR Gitleaks scans to `base.sha..head.sha` (never `HEAD~1..HEAD` and without raw expression interpolation in `run:`) while scanning full history on `main`, and `.gitleaks.toml` must never blind docs/tests/plans or suppress lines containing placeholder keywords (CIG-03)."""
    sec_scan_path = WORKFLOWS_DIR / "security-scan.yml"
    sec_scan = sec_scan_path.read_text(encoding="utf-8")
    assert "HEAD~1..HEAD" not in sec_scan, (
        "security-scan.yml must never truncate multi-commit PRs to `--log-opts HEAD~1..HEAD`"
    )
    assert "gitleaks detect" in sec_scan
    assert "--exit-code 1" in sec_scan

    sec_doc = yaml.safe_load(sec_scan)
    secret_steps = sec_doc["jobs"]["secret-scan"]["steps"]
    checkout_step = next(
        s
        for s in secret_steps
        if str(s.get("uses", "")).startswith("actions/checkout@")
    )
    assert checkout_step["with"].get("fetch-depth") == 0

    gitleaks_step = next(
        s for s in secret_steps if s.get("name") == "Run Gitleaks secret scan"
    )
    step_env = gitleaks_step.get("env") or {}
    assert step_env.get("EVENT_NAME") == "${{ github.event_name }}"
    assert step_env.get("PR_BASE_SHA") == "${{ github.event.pull_request.base.sha }}"
    assert step_env.get("PR_HEAD_SHA") == "${{ github.event.pull_request.head.sha }}"

    step_run = gitleaks_step.get("run") or ""
    assert '--log-opts="${PR_BASE_SHA}..${PR_HEAD_SHA}"' in step_run
    assert "${{ github.event.pull_request" not in step_run, (
        "Workflow expressions must pass through `env:`, not inline in `run:`"
    )
    assert "else" in step_run and step_run.count("gitleaks detect") >= 2, (
        "secret-scan must keep full-history `gitleaks detect` for non-PR main pushes"
    )

    cfg = tomllib.loads(GITLEAKS_TOML_PATH.read_text(encoding="utf-8"))
    rules = {r["id"]: re.compile(r["regex"]) for r in cfg.get("rules", [])}
    assert len(rules) >= 5, "Expected at least 5 custom rules in .gitleaks.toml"

    allowlist = cfg.get("allowlist", {})
    assert "regexTarget" not in allowlist, (
        ".gitleaks.toml must omit `regexTarget` so allowlist regexes match only the "
        "extracted `Secret` value, never `line` or `match` (CIG-03)"
    )
    assert allowlist.get("paths") == [r"^\.gitleaks\.toml$"], (
        ".gitleaks.toml `[allowlist].paths` must exclude only `.gitleaks.toml` itself; "
        "broad exclusions (`^docs/`, `^plans/`, `^tests/`, `\\.env\\.example$`) blind secret scanning"
    )
    compiled_paths = [re.compile(pat) for pat in allowlist.get("paths", [])]
    compiled_allow_regexes = []
    for pat in allowlist.get("regexes", []):
        assert pat.startswith("^") and pat.endswith("$"), (
            f".gitleaks.toml allowlist regex {pat!r} must be anchored with `^...$`"
        )
        compiled_allow_regexes.append(re.compile(pat))

    for must_scan_path in (
        "infra/targets/gcp-gke/main.tf",
        "docs/operations/GUIDE.md",
        "plans/rollout.md",
        "tests/test_secrets.py",
        "contrib/provider_01/tests/test_provider.py",
        ".env.example",
    ):
        assert not any(p.search(must_scan_path) for p in compiled_paths), (
            f".gitleaks.toml path allowlist must not exclude {must_scan_path!r}"
        )

    # Build synthetic secret strings dynamically so no literal secret is stored in source.
    # Place each sample on a line containing words/markers that previously suppressed
    # the entire line under `regexTarget = "line"` (`example`, `placeholder`, `changeme`, `${VAR}`, `{{tpl}}`).
    planted_samples = {
        "cage-langfuse-key": (
            "docs/README.md",
            "sk-lf-" + "a1b2c3d4e5f6g7h8i9j0k1",
        ),
        "cage-huggingface-token": (
            "plans/rollout.md",
            "hf_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
        ),
        "cage-google-credential": (
            "tests/test_auth.py",
            "GOOG" + "1234567890abcdefghij1234",
        ),
        "cage-aws-access-key-id": (
            "contrib/provider_01/tests/test_x.py",
            "AKIA" + "1234567890ABCDEF",
        ),
        "cage-private-key": (
            ".env.example",
            "-----BEGIN " + "RSA PRIVATE KEY-----",
        ),
    }
    for rule_id, (target_path, sample_secret) in planted_samples.items():
        assert rule_id in rules, f"Missing rule {rule_id} in .gitleaks.toml"
        adversarial_line = (
            f'SECRET="{sample_secret}" # example placeholder changeme '
            "${ENV_REF} {{jinja_var}}"
        )
        match = rules[rule_id].search(adversarial_line)
        assert match is not None, (
            f"Rule {rule_id} failed to match planted secret pattern on {adversarial_line!r}"
        )
        extracted_secret = match.group(0)
        assert not any(p.search(target_path) for p in compiled_paths), (
            f"Planted secret path {target_path!r} was suppressed by [allowlist].paths"
        )
        assert not any(rx.search(extracted_secret) for rx in compiled_allow_regexes), (
            f"Planted secret {extracted_secret!r} for {rule_id} was suppressed by [allowlist].regexes"
        )


def test_all_workflows_align_python_floor_with_pyproject_toml() -> None:
    """Root `requires-python` must target 3.12 (`>=3.12,<3.13`), SDKs stay >=3.10, and no workflow may pin Python 3.11."""
    root_cfg = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert root_cfg["project"]["requires-python"] == ">=3.12,<3.13"

    for pkg_name in ("cage-client", "cage-conformance"):
        pkg_cfg = tomllib.loads(
            (REPO_ROOT / "packages" / pkg_name / "pyproject.toml").read_text(
                encoding="utf-8"
            )
        )
        assert pkg_cfg["project"]["requires-python"] == ">=3.10"

    for wf_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        wf_doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        for job_id, job in (wf_doc.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                uses = str(step.get("uses") or "")
                if not uses.startswith("actions/setup-python@"):
                    continue
                with_cfg = step.get("with") or {}
                py_ver = str(with_cfg.get("python-version") or "").strip()
                assert not py_ver.startswith("3.11"), (
                    f"{wf_path.name}::{job_id} pins python-version={py_ver!r}; "
                    'use `python-version-file: "pyproject.toml"` to avoid 3.11/3.12 skew'
                )


def test_gate_license_guard_rejects_planted_gpl_dependency() -> None:
    """`license_guard.yml` must install `--locked --all-groups --all-extras`, enforce non-vacuity sentinels, and flag GPL/AGPL/LGPL packages."""
    import tomllib

    lg_data = yaml.safe_load(
        (WORKFLOWS_DIR / "license_guard.yml").read_text(encoding="utf-8")
    )
    steps = lg_data["jobs"]["license-check"]["steps"]
    steps_by_name = {s.get("name"): s for s in steps}

    install_run = steps_by_name["Install Dependencies"]["run"]
    assert "uv sync" in install_run
    assert "--locked" in install_run
    assert "--all-groups" in install_run
    assert "--all-extras" in install_run
    for s in steps:
        assert "uv pip install" not in (s.get("run") or ""), (
            "license_guard.yml must not mutate .venv with unpinned `uv pip install`"
        )

    step_run = steps_by_name["Run License Audit"]["run"]
    assert "uv run --no-sync pip-licenses" in step_run
    for sentinel in (
        "grpcio",
        "yfinance",
        "nemoguardrails",
        "openai",
        "langgraph",
        "google-cloud-storage",
        "boto3",
        "clickhouse-connect",
        "dowhy",
        "langfuse",
        "ruff",
    ):
        assert sentinel in step_run, (
            f"license_guard.yml non-vacuity check missing optional-extra sentinel {sentinel!r}"
        )

    pyproject = tomllib.loads(
        (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    for extra_name, specs in (
        pyproject.get("project", {}).get("optional-dependencies", {}).items()
    ):
        for spec in specs:
            assert not spec.lower().startswith("codespell"), (
                f"GPL-2.0-only codespell must not appear in optional extra {extra_name!r}"
            )

    m = re.search(r"grep -iE '([^']+)'", step_run)
    m_allow = re.search(r"grep -viE '([^']+)'", step_run)
    assert m is not None
    assert m_allow is not None
    forbidden_re = re.compile(m.group(1), re.IGNORECASE)
    permissive_dual_re = re.compile(m_allow.group(1), re.IGNORECASE)

    def _is_flagged(line: str) -> bool:
        return bool(forbidden_re.search(line)) and not bool(
            permissive_dual_re.search(line)
        )

    for forbidden in (
        '{"Name": "codespell", "License": "GPL-2.0-only"}',
        '{"Name": "bad", "License": "GPLv3"}',
        '{"Name": "bad", "License": "GPL-3.0-only"}',
        '{"Name": "bad", "License": "GNU Affero General Public License v3 (AGPL-3.0)"}',
        '{"Name": "bad", "License": "LGPL-2.1"}',
    ):
        assert _is_flagged(forbidden), f"license_guard.yml failed to flag {forbidden}"

    assert not _is_flagged('{"Name": "ok", "License": "Apache-2.0"}')
    assert not _is_flagged('{"Name": "ok", "License": "MIT"}')
    assert not _is_flagged(
        '{"Name": "forbiddenfruit", "License": "GNU General Public License v3 or later (GPLv3+); MIT License"}'
    )


def test_gate_apac_mas_and_eu_ecb_compliance_workflows_catch_planted_defects(
    tmp_path: Path,
) -> None:
    """`apac-mas-compliance.yml` and `eu-ecb-compliance.yml` must delegate to posture scripts with --skip-universal and catch planted defects."""
    for (
        wf_name,
        script_rel,
        manifest_name,
        region_prefix,
        jurisdiction,
        prod_tfvars_name,
        dev_tfvars_name,
        enable_flag,
        baseline_name,
    ) in (
        (
            "apac-mas-compliance.yml",
            "scripts/check_apac_mas_posture.py",
            "lula-validation-mas-feat.yaml",
            "asia-southeast1",
            "APAC_MAS",
            "apac-prod.tfvars",
            "apac-dev.tfvars",
            "enforce_in_dev",
            "APAC_MAS_BASELINE.json",
        ),
        (
            "eu-ecb-compliance.yml",
            "scripts/check_eu_ecb_posture.py",
            "lula-validation-eu-ai-act-art9.yaml",
            "europe-west1",
            "EU_ECB",
            "eu-prod.tfvars",
            "eu-dev.tfvars",
            "enforce_in_dev",
            "EU_ECB_BASELINE.json",
        ),
    ):
        wf_data = yaml.safe_load((WORKFLOWS_DIR / wf_name).read_text(encoding="utf-8"))
        job = next(iter(wf_data["jobs"].values()))
        inline_py = [
            s["name"]
            for s in job["steps"]
            if isinstance(s, dict) and "python3 - <<" in str(s.get("run", ""))
        ]
        assert not inline_py, (
            f"{wf_name} should invoke {script_rel} --skip-universal without inline heredocs: {inline_py}"
        )
        posture_runs = [
            str(s.get("run", ""))
            for s in job["steps"]
            if isinstance(s, dict) and script_rel in str(s.get("run", ""))
        ]
        assert len(posture_runs) == 1 and "--skip-universal" in posture_runs[0], (
            f"{wf_name} must invoke {script_rel} --skip-universal; found {posture_runs}"
        )

        # 1. Script must pass (exit 0) against the real repository
        script_path = REPO_ROOT / script_rel
        clean_proc = subprocess.run(
            [sys.executable, str(script_path), "--skip-universal"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert clean_proc.returncode == 0, (
            f"{script_rel} --skip-universal failed on clean repo:\n{clean_proc.stdout}\n{clean_proc.stderr}"
        )

        # 2. Script must fail (exit 1) when guarded files are missing in tmp_path
        sandbox = tmp_path / wf_name.replace(".yml", "")
        sandbox.mkdir(parents=True)
        missing_proc = subprocess.run(
            [sys.executable, str(script_path), "--skip-universal"],
            cwd=sandbox,
            capture_output=True,
            text=True,
            check=False,
        )
        assert missing_proc.returncode != 0, (
            f"{script_rel} silently exited 0 when files were missing!"
        )

        # Populate a clean minimal sandbox, then plant individual defects
        (sandbox / "compliance" / "lula").mkdir(parents=True)
        (sandbox / "compliance" / "lula" / manifest_name).write_text(
            "component-definition: {}\n", encoding="utf-8"
        )
        tfvars_dir = sandbox / "infra" / "targets" / "gcp-gke"
        tfvars_dir.mkdir(parents=True)
        (tfvars_dir / prod_tfvars_name).write_text(
            f'region = "{region_prefix}"\n'
            f'cage_deployment_region = "{jurisdiction}"\n'
            'environment = "prod"\n',
            encoding="utf-8",
        )
        dev_tfvars = tfvars_dir / dev_tfvars_name
        dev_tfvars.write_text(
            f"{enable_flag} = true\nenable_audit_logging = true\n", encoding="utf-8"
        )
        thresh_dir = sandbox / "config" / "thresholds"
        thresh_dir.mkdir(parents=True)
        valid_baseline = json.dumps(
            {
                "_documentation": {
                    "governance_controls": {
                        "SR_26_2_SENTINEL": {
                            "control_id": "SR_26_2_SENTINEL",
                            "sentinel_ref": "SR 26-2",
                            "status": "ACKNOWLEDGED",
                            "description": "SR 26-2 acknowledgment; carries no legal force.",
                        }
                    }
                }
            }
        )
        (thresh_dir / baseline_name).write_text(valid_baseline, encoding="utf-8")

        # 3. Planted dev.tfvars with enforce_in_dev or enable_audit_logging set to false must fail
        for bad_tfvars in (
            f"{enable_flag} = false\nenable_audit_logging = true\n",
            f"{enable_flag} = true\nenable_audit_logging = false\n",
        ):
            dev_tfvars.write_text(bad_tfvars, encoding="utf-8")
            proc_tfvars = subprocess.run(
                [sys.executable, str(script_path), "--skip-universal"],
                cwd=sandbox,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc_tfvars.returncode != 0, (
                f"{script_rel} exited 0 on {bad_tfvars!r}!"
            )
        dev_tfvars.write_text(
            f"{enable_flag} = true\nenable_audit_logging = true\n", encoding="utf-8"
        )

        # 4. Planted baseline without SR 26-2 sentinel or with comment-only phrases must fail
        for bad_baseline in (
            '{"thresholds": {}}\n',
            '{"_comment": "SR 26-2 has no legal force here"}\n',
        ):
            (thresh_dir / baseline_name).write_text(bad_baseline, encoding="utf-8")
            proc_sentinel = subprocess.run(
                [sys.executable, str(script_path), "--skip-universal"],
                cwd=sandbox,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc_sentinel.returncode != 0, (
                f"{script_rel} exited 0 on planted sentinel defect {bad_baseline!r}!"
            )


def test_gate_locust_baseline_catches_planted_p95_regression(tmp_path: Path) -> None:
    """`scripts/check_locust_baseline.py` must return 1 when Aggregated p95 exceeds ceiling."""
    csv_path = tmp_path / "locust_stats.csv"
    csv_path.write_text(
        "Type,Name,Request Count,95%\n,Aggregated,100,2500\n",
        encoding="utf-8",
    )
    assert (
        check_locust_baseline.main(
            ["--stats-csv", str(csv_path), "--p95-baseline-ms", "2000"]
        )
        == 1
    )
    assert (
        check_locust_baseline.main(
            ["--stats-csv", str(csv_path), "--p95-baseline-ms", "3000"]
        )
        == 0
    )


def test_locust_nightly_configures_opa_system_authz_and_dev_loopback() -> None:
    """`locust-nightly.yml` must boot OPA/stub, tighten CI thresholds, and state its non-staging scope."""
    wf_text = (WORKFLOWS_DIR / "locust-nightly.yml").read_text(encoding="utf-8")
    wf = yaml.safe_load(wf_text)
    steps = {
        s.get("name"): s
        for s in wf["jobs"]["locust-load-test"]["steps"]
        if isinstance(s, dict)
    }
    opa_run = str(steps["Start OPA with the finance domain policy"]["run"])
    assert "config/opa/system_authz.rego:/etc/opa/authz/system_authz.rego:ro" in opa_run
    assert "--authorization=basic" in opa_run
    assert "/etc/opa/authz/system_authz.rego" in opa_run

    stub_step = steps["Start deterministic inference stub (background)"]
    assert "src.integrations.inference_stub.server" in str(stub_step["run"])
    assert str(stub_step["env"]["INFERENCE_STUB_PORT"]) == "8081"

    gw_env = steps["Start gateway under test (background)"]["env"]
    assert gw_env["CAGE_ENV"] == "development"
    assert str(gw_env["CAGE_ALLOW_DEV_LOOPBACK_IDENTITY"]).lower() == "true"
    assert gw_env["CAGE_DEPLOYMENT_REGION"] == "US_FED"
    assert gw_env["CAGE_KMS_PROVIDER"] == "ed25519"
    assert str(gw_env["CAGE_REDIS_WAIT_REPLICAS"]) == "0"
    assert gw_env["CAGE_INFERENCE_BACKEND"] == "stub"

    gate_run = str(steps["Assert CI-local p95 latency regression gate"]["run"])
    assert "--p95-baseline-ms 250" in gate_run
    for ep in (
        "GET /health=",
        "POST /governance/validate-action=",
        "POST /tools/execute=",
        "POST /v1/chat/completions=",
    ):
        assert ep in gate_run

    assert "dry_run=True" in wf_text
    assert "POAM-2026-332" in wf_text
    assert "U+2800" in wf_text


def test_gate_hermetic_environment_script_catches_planted_ml_package() -> None:
    """`test-hermetic.yml` environment verification script must exit non-zero if an ML package is present."""
    herm_data = yaml.safe_load(
        (WORKFLOWS_DIR / "test-hermetic.yml").read_text(encoding="utf-8")
    )
    step_run = herm_data["jobs"]["hermetic-test"]["steps"][4]["run"]
    script = _extract_heredoc_python(step_run)

    # Execute the hermetic check in a subprocess where `torch` is mocked as installed via find_spec
    wrapper = (
        "import importlib.util, os, sys\n"
        "os.environ['UV_PROJECT_ENVIRONMENT'] = sys.prefix\n"
        "_orig = importlib.util.find_spec\n"
        "importlib.util.find_spec = lambda name: object() if name == 'torch' else _orig(name)\n"
        + script
    )
    proc = subprocess.run(
        [sys.executable, "-c", wrapper],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "ML packages installed in hermetic mode" in proc.stderr


def test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`compliance-matrix.yml` and `run_matrix_tests.sh` are retired into `staging_lifecycle.sh` Phases 3-5."""
    assert not (WORKFLOWS_DIR / "compliance-matrix.yml").exists(), (
        "compliance-matrix.yml stub was retired into scripts/staging_lifecycle.sh"
    )
    assert not (REPO_ROOT / "scripts" / "run_matrix_tests.sh").exists(), (
        "scripts/run_matrix_tests.sh was retired into scripts/staging_lifecycle.sh"
    )

    # Every Lula manifest targets a live-cluster domain (kubernetes or api), evaluated in Gate W Phase 3.
    from src.gateway.governance.jurisdiction.catalog import iter_resolved_artifacts

    domain_type = re.compile(r"domain:\s*\n\s*type:\s*([A-Za-z0-9_-]+)")
    manifests = [
        phys
        for _, phys in iter_resolved_artifacts(
            "compliance/lula",
            filename_glob="lula-validation-*.yaml",
            recursive=False,
            repo_root=REPO_ROOT,
        )
    ]
    # Decision 3 / D7-deferred floor (see RFC 0001 & scripts/check_lula_stub_count.py):
    # >= 30 assumes all three first-party jurisdiction wheels (18 US_FED + 4 EU_ECB
    # + 3 APAC_MAS) plus the 7 universal in-tree specs (32 total) are installed.
    # Omitting US_FED (14) or EU_ECB (28) under a future D7 single-region build
    # breaks this floor and requires parameterizing by installed region set.
    assert len(manifests) >= 30, (
        f"found only {len(manifests)} Lula manifests (floor 30 assumes all 3 "
        f"jurisdiction wheels US_FED/EU_ECB/APAC_MAS are installed per Decision 3 / D7 deferred)"
    )
    for manifest in manifests:
        types = set(domain_type.findall(manifest.read_text(encoding="utf-8")))
        assert types and types <= {"kubernetes", "api"}, (manifest.name, types)

    # No workflow may run verify_langfuse_posture.py in --dry-run mode.
    for workflow in sorted(WORKFLOWS_DIR.glob("*.yml")):
        wf_text = workflow.read_text(encoding="utf-8")
        assert "verify_langfuse_posture.py --dry-run" not in wf_text, workflow.name

    script_text = STAGING_LIFECYCLE_PATH.read_text(encoding="utf-8")
    assert "tests/core" not in script_text
    assert (
        "src/governed_financial_advisor/governance/policy/trade_governance.rego"
        not in script_text
    )
    assert 'verify_langfuse_posture.py" --posture "$CAGE_ENV_EFFECTIVE"' in script_text
    assert (
        'cage_env_eff = "staging" if (env == "dev" and enforce_dev) else env'
        in script_text
    )
    assert "--dry-run" not in script_text
    assert 'tests/infrastructure/test_data_residency.py"' in script_text
    assert 'tests/infrastructure/test_data_residency_apac_mas.py"' in script_text
    assert '"$_residency_test_file" --run-integration' in script_text
    assert "plan -detailed-exitcode" in script_text
    assert "--from=cronjob/lula-audit" in script_text
    assert "/v1/evidence/verify?require_citable=true" in script_text
    assert "prometheus.googleapis.com/cage_" in script_text

    # --posture staging must enforce PROD_EXTRA_VARS (LANGFUSE_COMPLIANCE_PROJECT_ID).
    for var in verify_langfuse_posture.BASE_REQUIRED_VARS:
        monkeypatch.setenv(var, f"val-{var}")
    for var in verify_langfuse_posture.LIVE_EXTRA_VARS:
        monkeypatch.setenv(var, f"val-{var}")
    monkeypatch.delenv("LANGFUSE_COMPLIANCE_PROJECT_ID", raising=False)
    assert verify_langfuse_posture.check_env_vars("staging", live=True) is False
    monkeypatch.setenv("LANGFUSE_COMPLIANCE_PROJECT_ID", "proj-compliance-01")
    assert verify_langfuse_posture.check_env_vars("staging", live=True) is True


def test_gate_tlc_model_check_rejects_unpinned_tlc_verdicts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """tlc-model-check (`scripts/verify_tla.py`) must fail on any TLC verdict no pin covers.

    TLC reports `SP4_FenceEpochMonotonic`, declared under PROPERTIES, as an
    action property, not an invariant. Until 2026-11-02 the runner read only
    invariant violations: with SP-4 planted false, TLC v1.7.4 printed 768
    `Action property` errors on DistributedCBF.cfg and the runner printed OK on
    all 8 cfgs. Under -continue TLC also exits 0 and prints its no-error line
    after reporting violations, so neither can stand in for its Error lines.
    The runner must also fail a cfg whose declared checks differ from its pin.
    """
    # The verdict lines below are recorded from TLC v1.7.4, the
    # TLA_TOOLS_VERSION pinned in tlc-model-check.yml. This test never runs
    # TLC, so a jar bump cannot fail it even if real TLC words its verdicts
    # differently. Whoever bumps the jar re-derives these strings from the new
    # tla2tools.jar's tlc2/output/MP.class and pushes a planted violation
    # through real TLC (POAM-2026-090 detail). verify_tla.py reads only
    # "Error: " lines, so a verdict printed without that prefix would pass the
    # gate silently, and no committed cfg produces an action-property
    # violation that would expose it.
    from proof.distributed_cbf_model import EXPECTED_STATE_COUNTS
    from proof.tla_pins import TLC_PINS, CfgChecks
    from scripts import verify_tla

    trace = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n"
    completed = "Model checking completed. No error has been found.\n"

    def tlc_output(states: int, violated: frozenset[str]) -> str:
        errors = "".join(
            f"Error: Invariant {inv} is violated.\n{trace}" for inv in sorted(violated)
        )
        return (
            f"{errors}{completed}{3 * states} states generated, "
            f"{states} distinct states found, 0 states left on queue.\n"
        )

    recorded = {
        name: tlc_output(
            states,
            frozenset(
                inv
                for inv, holds in (
                    ("SP1_NoDoubleSpend", sp1),
                    ("SP2_NoOvercommit", sp2),
                )
                if not holds
            ),
        )
        for (name, n), (states, sp1, sp2) in EXPECTED_STATE_COUNTS.items()
        if n == 2
    }
    recorded |= {
        name: tlc_output(pin.distinct_states, pin.violated)
        for name, pin in TLC_PINS.items()
    }
    outputs = dict(recorded)

    def fake_run_tlc(
        java: str, jar: str, cfg: Path, spec: Path
    ) -> tuple[int, set[str], str]:
        out = outputs[cfg.stem]
        states = int(verify_tla._DISTINCT.findall(out)[-1])
        return states, set(verify_tla._VIOLATED.findall(out)), out

    monkeypatch.setattr(verify_tla, "_tools", lambda: ("java", "tla2tools.jar"))
    monkeypatch.setattr(verify_tla, "run_tlc", fake_run_tlc)
    assert verify_tla.main() == 0, "the recorded results must pass as pinned"

    sp4 = f"Error: Action property SP4_FenceEpochMonotonic is violated.\n{trace}"
    plants = {
        "SP-4 violated, shipped cfg": ("DistributedCBF", sp4),
        "SP-4 violated, negative control": ("DistributedCBF_nosync", sp4),
        "liveness violated": (
            "FtraBoundary",
            "Error: Temporal properties were violated.\n",
        ),
        "deadlock": ("LangGraphHarness", "Error: Deadlock reached.\n"),
    }
    for label, (cfg, error) in plants.items():
        outputs.clear()
        outputs.update(recorded, **{cfg: error + recorded[cfg]})
        assert verify_tla.main() == 1, f"tlc-model-check passed a planted {label}"

    outputs.clear()
    outputs.update(recorded)
    outputs["FtraBoundary_nonetpol"] = recorded["FtraBoundary_nonetpol"].replace(
        completed, ""
    )
    assert verify_tla.main() == 1, (
        "tlc-model-check passed a search that never completed"
    )

    # A cfg that drops a pinned invariant: every TLC output is clean and pinned,
    # and the state counts are unchanged.
    outputs.clear()
    outputs.update(recorded)
    pin = verify_tla.DECLARED_CHECKS["DistributedCBF"]
    monkeypatch.setitem(
        verify_tla.DECLARED_CHECKS,
        "DistributedCBF",
        CfgChecks(pin.invariants | {"SP3_NotDeclared"}, pin.properties),
    )
    assert verify_tla.main() == 1, (
        "tlc-model-check passed a cfg missing a pinned invariant"
    )


@pytest.mark.no_cover
def test_gate_producer_consumer_keys_rejects_unproduced_keys_and_events(
    tmp_path: Path,
) -> None:
    """Gate 11 (check_producer_consumer_keys.py) must run in ci.yml lint and catch drift."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    lint_steps = ci_yaml["jobs"]["lint"]["steps"]
    assert any(
        "scripts/check_producer_consumer_keys.py" in step.get("run", "")
        for step in lint_steps
    ), "ci.yml lint job must run scripts/check_producer_consumer_keys.py"

    # Live repo passes with floors active
    assert check_producer_consumer_keys.main(["--repo-root", str(REPO_ROOT)]) == 0, (
        "Live repository must pass Gate 11 with zero baseline waivers"
    )

    # Planted unproduced event_type + payload key must fail closed (exit 1)
    producer = tmp_path / "src" / "gateway" / "governance" / "governor" / "verdicts.py"
    producer.parent.mkdir(parents=True, exist_ok=True)
    producer.write_text(
        "def emit(sink):\n"
        "    sink.ingest_sync({'type': 'GOVERNANCE_REFUSAL', 'violated_rule': 'r1'}, "
        "event_type='GOVERNANCE_REFUSAL')\n",
        encoding="utf-8",
    )
    consumer = tmp_path / "proof" / "stream_invariants.py"
    consumer.parent.mkdir(parents=True, exist_ok=True)
    consumer.write_text(
        "def check_stream(records):\n"
        "    for r in records:\n"
        "        event_type = r['event_type']\n"
        "        payload = r['payload']\n"
        "        if event_type == 'UNPRODUCED_GHOST_EVENT':\n"
        "            pass\n"
        "        if event_type == 'GOVERNANCE_REFUSAL':\n"
        "            _ = payload.get('ghost_key')\n",
        encoding="utf-8",
    )
    assert (
        check_producer_consumer_keys.main(["--repo-root", str(tmp_path), "--no-floors"])
        == 1
    ), "Gate 11 failed to reject planted unproduced event_type and payload key"


@pytest.mark.no_cover
def test_gate_doc_version_hygiene_rejects_stale_filename_and_major_drift(
    tmp_path: Path,
) -> None:
    """Gate G9 audit_version_hygiene must catch version-suffixed living docs and major-version drift."""
    assert check_doc_references.audit_version_hygiene(REPO_ROOT) == [], (
        "Live repository failed Gate G9 version hygiene"
    )

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "cage"\nversion = "5.0.0"\n',
        encoding="utf-8",
    )
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "BREAKING_CHANGES.md").write_text(
        "# CAGE Breaking Changes\n\n# v4.x\n\n# Unreleased (v5.x)\n",
        encoding="utf-8",
    )
    (docs_dir / "BREAKING_CHANGES_v4.md").write_text("# Stale\n", encoding="utf-8")

    issues = check_doc_references.audit_version_hygiene(tmp_path)
    targets = {issue.target for issue in issues}
    assert "# v5.x" in targets
    assert "# Unreleased (v5.x)" in targets
    assert "docs/BREAKING_CHANGES_v4.md" in targets


@pytest.mark.no_cover
def test_gate_oscal_claim_census_rejects_drifted_hash_and_stale_register(
    tmp_path: Path,
) -> None:
    """check_oscal_claim_census.py must run in ci.yml lint + poam-drift.yml and reject drift."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    lint_steps = ci_yaml["jobs"]["lint"]["steps"]
    assert any(
        "scripts/check_oscal_claim_census.py --verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md"
        in step.get("run", "")
        for step in lint_steps
    ), "ci.yml lint job must run scripts/check_oscal_claim_census.py --verify-rendered"

    poam_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "poam-drift.yml").read_text(encoding="utf-8")
    )
    poam_steps = poam_yaml["jobs"]["poam-drift"]["steps"]
    assert any(
        "scripts/check_oscal_claim_census.py --verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md"
        in step.get("run", "")
        for step in poam_steps
    ), "poam-drift.yml must run scripts/check_oscal_claim_census.py --verify-rendered"

    assert (
        check_oscal_claim_census.main(
            ["--verify-rendered", str(check_oscal_claim_census.DEFAULT_REGISTER_PATH)]
        )
        == 0
    ), "Live repository failed OSCAL claim census or rendered register parity"

    stale_reg = tmp_path / "OSCAL_EVIDENCE_CLAIM_REGISTER.md"
    stale_reg.write_text("# Stale Register\n", encoding="utf-8")
    assert check_oscal_claim_census.main(["--verify-rendered", str(stale_reg)]) == 1, (
        "OSCAL census gate failed to reject a stale rendered register"
    )

    drifted_census = tmp_path / "evidence_claim_census.jsonl"
    rows = check_oscal_claim_census.load_census()
    rows[0]["description_sha256"] = "0" * 64
    drifted_census.write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8"
    )
    assert check_oscal_claim_census.main(["--census", str(drifted_census)]) == 1, (
        "OSCAL census gate failed to reject planted description_sha256 drift"
    )


@pytest.mark.no_cover
def test_gate_k8s_terraform_parity_catches_shadow_manifests_and_orphan_selectors(
    tmp_path: Path,
) -> None:
    """check_k8s_terraform_parity.py must run in ci.yml lint and reject shadow manifests + orphan selectors."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    lint_steps = ci_yaml["jobs"]["lint"]["steps"]
    assert any(
        "scripts/check_k8s_terraform_parity.py" in step.get("run", "")
        for step in lint_steps
    ), "ci.yml lint job must run scripts/check_k8s_terraform_parity.py"

    assert check_k8s_terraform_parity.main([]) == 0, (
        "Live repository failed Kubernetes/Terraform selector parity gate"
    )

    # 1. Shadow deployment/k8s/ directory must fail with ShadowManifestError
    shadow_repo = tmp_path / "shadow_repo"
    (shadow_repo / "deployment" / "k8s").mkdir(parents=True)
    (shadow_repo / "deployment" / "k8s" / "shadow.yaml").write_text(
        "kind: Deployment\n", encoding="utf-8"
    )
    (shadow_repo / "infra").mkdir(parents=True)
    with pytest.raises(check_k8s_terraform_parity.ShadowManifestError):
        check_k8s_terraform_parity.verify_k8s_terraform_parity(
            shadow_repo, enforce_floors=False
        )
    assert (
        check_k8s_terraform_parity.main(
            ["--repo-root", str(shadow_repo), "--no-floors"]
        )
        == 1
    )

    # 2. Valid synthetic infra/ passes with --no-floors, but fails corpus-floor check without --no-floors
    synth_repo = tmp_path / "synth_repo"
    mod_dir = synth_repo / "infra" / "modules" / "gateway"
    mod_dir.mkdir(parents=True)
    base_tf = """
resource "kubernetes_deployment" "gateway" {
  metadata { name = "gateway" }
  spec {
    template {
      metadata {
        labels = {
          app  = "gateway"
          role = "governance-gateway"
        }
      }
    }
  }
}

resource "kubernetes_service" "gateway" {
  metadata { name = "gateway" }
  spec {
    selector = {
      app = "gateway"
    }
  }
}
"""
    (mod_dir / "main.tf").write_text(base_tf, encoding="utf-8")
    assert (
        check_k8s_terraform_parity.main(["--repo-root", str(synth_repo), "--no-floors"])
        == 0
    )
    with pytest.raises(
        check_k8s_terraform_parity.OrphanSelectorError, match="Corpus floor check"
    ):
        check_k8s_terraform_parity.verify_k8s_terraform_parity(
            synth_repo, enforce_floors=True
        )

    # 3. Planted orphan NetworkPolicy spec.pod_selector must raise OrphanSelectorError
    target_dir = synth_repo / "infra" / "targets" / "gcp-gke"
    target_dir.mkdir(parents=True)
    netpol_path = target_dir / "network_policy.tf"
    netpol_path.write_text(
        """
resource "kubernetes_network_policy_v1" "orphan_spec" {
  metadata { name = "orphan-spec" }
  spec {
    pod_selector {
      match_labels = {
        role = "sovereign-agent"
      }
    }
  }
}
""",
        encoding="utf-8",
    )
    with pytest.raises(
        check_k8s_terraform_parity.OrphanSelectorError, match="sovereign-agent"
    ):
        check_k8s_terraform_parity.verify_k8s_terraform_parity(
            synth_repo, enforce_floors=False
        )

    # 4. Planted orphan NetworkPolicy egress.to.pod_selector peer must raise OrphanSelectorError
    netpol_path.write_text(
        """
resource "kubernetes_network_policy_v1" "orphan_peer" {
  metadata { name = "orphan-peer" }
  spec {
    pod_selector {
      match_labels = {
        app = "gateway"
      }
    }
    egress {
      to {
        pod_selector {
          match_labels = {
            app = "vllm-service"
          }
        }
      }
    }
  }
}
""",
        encoding="utf-8",
    )
    with pytest.raises(
        check_k8s_terraform_parity.OrphanSelectorError, match="vllm-service"
    ):
        check_k8s_terraform_parity.verify_k8s_terraform_parity(
            synth_repo, enforce_floors=False
        )
    netpol_path.unlink()

    # 5. Planted orphan Helm PodMonitoring selector must raise OrphanSelectorError
    chart_dir = mod_dir / "metrics-monitors" / "templates"
    chart_dir.mkdir(parents=True)
    (mod_dir / "metrics-monitors" / "Chart.yaml").write_text(
        "apiVersion: v2\nname: metrics-monitors\nversion: 0.1.0\n",
        encoding="utf-8",
    )
    (chart_dir / "monitors.yaml").write_text(
        """
apiVersion: monitoring.googleapis.com/v1
kind: PodMonitoring
metadata:
  name: ghost-metrics
spec:
  selector:
    matchLabels:
      app: ghost-workload
""",
        encoding="utf-8",
    )
    with pytest.raises(
        check_k8s_terraform_parity.OrphanSelectorError, match="ghost-workload"
    ):
        check_k8s_terraform_parity.verify_k8s_terraform_parity(
            synth_repo, enforce_floors=False
        )


@pytest.mark.no_cover
def test_gate_mechanism_references_catches_phantom_metrics_fields_and_signing_hold(
    tmp_path: Path,
) -> None:
    """check_mechanism_references.py must run in ci.yml lint and fail closed on planted drift."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    lint_steps = ci_yaml["jobs"]["lint"]["steps"]
    assert any(
        "scripts/check_mechanism_references.py" in step.get("run", "")
        for step in lint_steps
    ), "ci.yml lint job must run scripts/check_mechanism_references.py"

    assert check_mechanism_references.main([]) == 0, (
        "Live repository failed mechanism-reference gate"
    )

    from tests.unit.test_check_mechanism_references import _build_valid_synth_repo

    synth = _build_valid_synth_repo(tmp_path / "synth_ok")
    assert (
        check_mechanism_references.main(["--repo-root", str(synth), "--no-floors"]) == 0
    )
    assert check_mechanism_references.main(["--repo-root", str(synth)]) == 1

    # Planted broken alert metric fails closed
    synth_alert = _build_valid_synth_repo(tmp_path / "synth_alert")
    tf_file = synth_alert / "infra" / "targets" / "gcp-gke" / "metrics_alerting.tf"
    tf_file.write_text(
        tf_file.read_text(encoding="utf-8").replace(
            "cage_gateway_gated_requests_total", "cage_phantom_requests_total"
        ),
        encoding="utf-8",
    )
    assert (
        check_mechanism_references.main(
            ["--repo-root", str(synth_alert), "--no-floors"]
        )
        == 1
    )

    # Planted premature RA-001 signature while POAM-2026-222 is Open fails closed
    synth_hold = _build_valid_synth_repo(tmp_path / "synth_hold")
    ttm_file = (
        synth_hold
        / "compliance"
        / "risk_acceptance"
        / "THRESHOLD_TRACEABILITY_MATRIX.md"
    )
    ttm_file.write_text(
        ttm_file.read_text(encoding="utf-8").replace(
            "[SIGNATURE PENDING]", "Signed by AO", 1
        ),
        encoding="utf-8",
    )
    assert (
        check_mechanism_references.main(["--repo-root", str(synth_hold), "--no-floors"])
        == 1
    )


def test_setup_git_hooks_precommit_matches_ci_deterministic_gates() -> None:
    """scripts/setup_git_hooks.sh must run ruff, mypy, and every deterministic gate script in ci.yml."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    hooks_installer = (REPO_ROOT / "scripts" / "setup_git_hooks.sh").read_text(
        encoding="utf-8"
    )

    deterministic_jobs = (
        "lint",
        "agent-state-schema-check",
        "stpa-freshness-check",
        "lula-ai600-validation",
    )
    script_re = re.compile(r"\bscripts/[A-Za-z0-9_]+\.py\b")
    ci_scripts: set[str] = set()
    for job_name in deterministic_jobs:
        job = ci_yaml["jobs"].get(job_name)
        assert isinstance(job, dict), f"Missing job {job_name!r} in ci.yml"
        for step in job.get("steps", []) or []:
            if isinstance(step, dict) and isinstance(step.get("run"), str):
                ci_scripts.update(script_re.findall(step["run"]))

    assert len(ci_scripts) >= 21, (
        f"Expected at least 21 deterministic scripts in ci.yml, found {len(ci_scripts)}: {sorted(ci_scripts)}"
    )
    missing_scripts = sorted(s for s in ci_scripts if s not in hooks_installer)
    assert not missing_scripts, (
        "scripts/setup_git_hooks.sh pre-commit hook is missing deterministic ci.yml gate script(s): "
        f"{missing_scripts}"
    )

    for required_token in (
        '"${repo_ruff}" check .',
        '"${repo_ruff}" format --check .',
        '"${repo_mypy}" src/',
        "--verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md",
        "generate_agent_state_schema.py --check",
        "Apache License",
        "selection_markers",
        "nemo-rails-configmap.yaml",
        "lula-validation-",
    ):
        assert required_token in hooks_installer, (
            f"scripts/setup_git_hooks.sh missing required pre-commit token: {required_token!r}"
        )


# Regression coverage binding: POAM-2026-150, POAM-2026-160


def test_publish_client_sdk_tag_version_guard_and_per_tag_scoping(
    tmp_path: Path,
) -> None:
    """`publish-client-sdk.yml` must verify tag==pyproject.version fail-closed and scope GHCR, PyPI, and Release assets by trigger."""
    pub_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "publish-client-sdk.yml").read_text(encoding="utf-8")
    )
    steps = pub_yaml["jobs"]["build-and-publish"]["steps"]
    by_name = {
        step["name"]: step
        for step in steps
        if isinstance(step, dict) and "name" in step
    }

    guard_step = by_name["Verify release tag matches package version"]
    assert guard_step["env"] == {
        "EVENT_NAME": "${{ github.event_name }}",
        "GIT_REF": "${{ github.ref }}",
    }
    guard_script = _extract_heredoc_python(guard_step["run"])

    def _run_guard(
        git_ref: str, event_name: str = "push", cwd: Path = REPO_ROOT
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-c", guard_script],
            cwd=cwd,
            env={**os.environ, "GIT_REF": git_ref, "EVENT_NAME": event_name},
            capture_output=True,
            text=True,
            check=False,
        )

    client_ver = tomllib.loads(
        (REPO_ROOT / "packages" / "cage-client" / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )["project"]["version"]
    conf_ver = tomllib.loads(
        (REPO_ROOT / "packages" / "cage-conformance" / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )["project"]["version"]

    # Matching tags and workflow_dispatch succeed
    assert _run_guard(f"refs/tags/client-v{client_ver}").returncode == 0
    assert _run_guard(f"refs/tags/conformance-v{conf_ver}").returncode == 0
    assert _run_guard("refs/heads/main", event_name="workflow_dispatch").returncode == 0

    # Planted tag-version mismatches, empty suffixes, and unexpected refs fail closed
    for bad_ref, bad_event in (
        ("refs/tags/client-v9.9.9", "push"),
        ("refs/tags/conformance-v0.4.0", "push"),
        ("refs/tags/client-v", "push"),
        ("refs/tags/conformance-v", "push"),
        ("refs/tags/v4.1.0", "push"),
        ("refs/heads/main", "push"),
    ):
        proc = _run_guard(bad_ref, event_name=bad_event)
        assert proc.returncode == 1, (
            f"Expected tag guard failure for ref={bad_ref!r} event={bad_event!r}, "
            f"got {proc.returncode}: {proc.stdout} {proc.stderr}"
        )

    # Build & GHCR push steps scoped per package + workflow_dispatch and suppressed during promote_client_latest runs
    build_client_if = str(
        by_name["Build CAGE Client SDK Wheel & Sdist (Two-Phase Smoke)"]["if"]
    )
    assert "refs/tags/client-v" in build_client_if
    assert "workflow_dispatch" in build_client_if
    assert "!inputs.promote_client_latest" in build_client_if

    ghcr_client = by_name["Publish CAGE Client SDK to GitHub Packages (GHCR)"]
    ghcr_client_if = str(ghcr_client["if"])
    assert "workflow_dispatch" in ghcr_client_if
    assert "refs/tags/client-v" in ghcr_client_if
    assert "refs/tags/conformance-v" not in ghcr_client_if
    assert "!inputs.promote_client_latest" in ghcr_client_if
    ghcr_client_run = str(ghcr_client["run"])
    assert "${{" not in ghcr_client_run
    assert 'docker push "${IMAGE}:${VERSION}"' in ghcr_client_run
    assert ":latest" not in ghcr_client_run, (
        "Publish CAGE Client SDK must not auto-push :latest on tag cut (SDK-06 safeguard)"
    )

    # Dedicated opt-in :latest promotion promotes an existing tagged manifest digest
    promote_client = by_name[
        "Promote CAGE Client SDK :latest on GitHub Packages (GHCR)"
    ]
    promote_if = str(promote_client["if"])
    assert "workflow_dispatch" in promote_if
    assert "inputs.promote_client_latest" in promote_if
    assert "refs/tags/" not in promote_if
    promote_run = str(promote_client["run"])
    assert "${{" not in promote_run
    assert "docker build " not in promote_run
    assert "git rev-parse --verify" in promote_run
    assert "docker buildx imagetools create" in promote_run
    assert '"${IMAGE}@${SOURCE_DIGEST}"' in promote_run
    assert 'LATEST_DIGEST" != "$SOURCE_DIGEST' in promote_run

    # POAM-2026-322: publish steps emit OIDC build-provenance attestations via
    # SHA-pinned actions/attest, and :latest promotion enforces `gh attestation verify`
    # unconditionally before moving the :latest tag.
    assert pub_yaml["permissions"] == {
        "contents": "write",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
        "artifact-metadata": "write",
    }
    attest_client = by_name["Attest CAGE Client SDK GHCR Provenance"]
    assert re.fullmatch(r"actions/attest@[0-9a-f]{40}", str(attest_client["uses"])), (
        attest_client["uses"]
    )
    assert attest_client["with"] == {
        "subject-name": "${{ steps.push-client-sdk.outputs.image }}",
        "subject-digest": "${{ steps.push-client-sdk.outputs.digest }}",
        "push-to-registry": True,
    }
    assert ghcr_client.get("id") == "push-client-sdk"
    assert "^sha256:[0-9a-f]{64}$" in ghcr_client_run
    assert 'echo "digest=${CLIENT_DIGEST}"' in ghcr_client_run

    assert promote_client["env"]["GH_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"
    assert promote_client["env"]["GITHUB_REPOSITORY"] == "${{ github.repository }}"
    assert "gh attestation verify" in promote_run
    assert (
        '--signer-workflow "${GITHUB_REPOSITORY}/.github/workflows/publish-client-sdk.yml"'
        in promote_run
    )
    assert "--deny-self-hosted-runners" in promote_run
    assert promote_run.index("gh attestation verify") < promote_run.index(
        "docker buildx imagetools create"
    )

    ver_proc = subprocess.run(
        [sys.executable, "-m", "cage_conformance.cli", "--version"],
        cwd=REPO_ROOT,
        env={
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "packages" / "cage-conformance" / "src"),
        },
        capture_output=True,
        text=True,
        check=True,
    )
    assert ver_proc.stdout.strip() == conf_ver

    # The tag-time build runs the same two-phase smoke script as the PR job, so a
    # conformance-v* tag cannot publish a wheel or sdist the smoke did not exercise.
    build_conf = by_name[
        "Build CAGE Conformance Verifier Wheel & Sdist (Two-Phase Smoke)"
    ]
    build_conf_if = str(build_conf["if"])
    assert "workflow_dispatch" in build_conf_if
    assert "refs/tags/conformance-v" in build_conf_if
    assert "refs/tags/client-v" not in build_conf_if
    assert (
        str(build_conf["run"]).strip() == "bash scripts/smoke_test_conformance_wheel.sh"
    )
    assert build_conf["env"] == {"COMMIT_SHA": "${{ github.sha }}"}
    conf_smoke_text = (
        REPO_ROOT / "scripts" / "smoke_test_conformance_wheel.sh"
    ).read_text(encoding="utf-8")
    for needle in (
        "set -euo pipefail",
        "uv build",
        'WHEEL_PATH="dist/cage_conformance-${CONF_VERSION}-py3-none-any.whl"',
        'SDIST_PATH="dist/cage_conformance-${CONF_VERSION}.tar.gz"',
        'grep -Fx "${CONF_VERSION}"',
        "=== Phase 1a: bare wheel smoke",
        "=== Phase 1b: sdist smoke",
        "=== Phase 2: [attest] extra smoke",
        "--trace src/cage_conformance/vectors/trace_v1.json",
    ):
        assert needle in conf_smoke_text, needle

    client_sync_step = by_name["Verify cage-client SDK sync"]
    client_sync_if = str(client_sync_step["if"])
    assert "workflow_dispatch" in client_sync_if
    assert "refs/tags/client-v" in client_sync_if
    assert "refs/tags/conformance-v" not in client_sync_if

    conf_sync_step = by_name["Verify cage-conformance proof sync"]
    conf_sync_if = str(conf_sync_step["if"])
    assert "workflow_dispatch" in conf_sync_if
    assert "refs/tags/conformance-v" in conf_sync_if
    assert "refs/tags/client-v" not in conf_sync_if
    conf_sync_run = str(conf_sync_step["run"])
    assert "refs/tags/conformance-v*" in conf_sync_run
    assert '--cutting-release-tag "$REF_NAME"' in conf_sync_run
    assert "${{" not in conf_sync_run

    ghcr_conf = by_name["Publish CAGE Conformance Verifier to GitHub Packages (GHCR)"]
    ghcr_conf_if = str(ghcr_conf["if"])
    assert "workflow_dispatch" in ghcr_conf_if
    assert "refs/tags/conformance-v" in ghcr_conf_if
    assert "refs/tags/client-v" not in ghcr_conf_if
    ghcr_conf_run = str(ghcr_conf["run"])
    dockerfile_text = (
        REPO_ROOT / "packages" / "cage-conformance" / "Dockerfile"
    ).read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" not in dockerfile_text
    assert "FROM scratch" not in dockerfile_text
    assert "cgr.dev/chainguard/wolfi-base@sha256:" in dockerfile_text
    assert 'ENTRYPOINT ["cage-conformance"]' in dockerfile_text
    assert "USER 65532:65532" in dockerfile_text
    assert 'org.opencontainers.image.revision="${COMMIT_SHA}"' in dockerfile_text
    assert 'org.opencontainers.image.version="${CONF_VERSION}"' in dockerfile_text
    assert "packages/cage-conformance/Dockerfile" in ghcr_conf_run
    assert "sha256sum -c -" in ghcr_conf_run
    assert "trivy image" in ghcr_conf_run
    assert "--severity CRITICAL,HIGH" in ghcr_conf_run
    assert "--exit-code 1" in ghcr_conf_run
    assert 'grep -Fx "${CONF_VERSION}"' in ghcr_conf_run
    assert "${{" not in ghcr_conf_run
    assert (
        ghcr_conf_run.index("docker run --rm")
        < ghcr_conf_run.index("trivy image")
        < ghcr_conf_run.index("docker push")
    )
    assert '-t "${CONF_IMAGE}:${CONF_VERSION}"' in ghcr_conf_run
    assert '-t "${CONF_IMAGE}:latest"' in ghcr_conf_run
    assert 'docker push "${CONF_IMAGE}:${CONF_VERSION}"' in ghcr_conf_run
    assert 'docker push "${CONF_IMAGE}:latest"' in ghcr_conf_run

    attest_conf = by_name["Attest CAGE Conformance Verifier GHCR Provenance"]
    assert re.fullmatch(r"actions/attest@[0-9a-f]{40}", str(attest_conf["uses"])), (
        attest_conf["uses"]
    )
    assert attest_conf["with"] == {
        "subject-name": "${{ steps.push-cage-conformance.outputs.image }}",
        "subject-digest": "${{ steps.push-cage-conformance.outputs.digest }}",
        "push-to-registry": True,
    }
    assert ghcr_conf.get("id") == "push-cage-conformance"
    assert "^sha256:[0-9a-f]{64}$" in ghcr_conf_run
    assert 'echo "digest=${CONF_DIGEST}"' in ghcr_conf_run

    # PyPI publish steps scoped strictly to tag push events (never cross-published or dispatched)
    pypi_client_if = str(
        by_name["Publish cage-client to PyPI (OIDC Trusted Publishing)"]["if"]
    )
    assert "vars.PYPI_TRUSTED_PUBLISHING_ENABLED == 'true'" in pypi_client_if
    assert "github.event_name == 'push'" in pypi_client_if
    assert "startsWith(github.ref, 'refs/tags/client-v')" in pypi_client_if
    assert "conformance-v" not in pypi_client_if
    assert "workflow_dispatch" not in pypi_client_if

    pypi_conf_if = str(
        by_name["Publish cage-conformance to PyPI (OIDC Trusted Publishing)"]["if"]
    )
    assert "vars.PYPI_TRUSTED_PUBLISHING_ENABLED == 'true'" in pypi_conf_if
    assert "github.event_name == 'push'" in pypi_conf_if
    assert "startsWith(github.ref, 'refs/tags/conformance-v')" in pypi_conf_if
    assert "client-v" not in pypi_conf_if
    assert "workflow_dispatch" not in pypi_conf_if

    # GitHub Release attachment scoped strictly to tag push events without `--clobber`
    # so workflow_dispatch (with promote_client_latest=true OR false) cannot clobber assets.
    rel_client = by_name["Attach cage-client Wheels to GitHub Release"]
    rel_client_if = str(rel_client["if"])
    assert "github.event_name == 'push'" in rel_client_if
    assert "startsWith(github.ref, 'refs/tags/client-v')" in rel_client_if
    assert "gh release " in rel_client["run"]
    assert "--clobber" not in rel_client["run"]
    assert "packages/cage-client/dist/*" in rel_client["run"]
    assert "cage-conformance" not in rel_client["run"]
    assert "${{" not in rel_client["run"]

    rel_conf = by_name["Attach cage-conformance Wheels to GitHub Release"]
    rel_conf_if = str(rel_conf["if"])
    assert "github.event_name == 'push'" in rel_conf_if
    assert "startsWith(github.ref, 'refs/tags/conformance-v')" in rel_conf_if
    assert "gh release " in rel_conf["run"]
    assert "--clobber" not in rel_conf["run"]
    assert "packages/cage-conformance/dist/*" in rel_conf["run"]
    assert "cage-client" not in rel_conf["run"]
    assert "${{" not in rel_conf["run"]

    # Behavioral check of the real `if:` expressions across push vs. tag-ref dispatch.
    # Forbid `== false` / `== 'false'` on `inputs.promote_client_latest` (where unset
    # push coercion differs from negation) and evaluate every gated step directly.
    import ast as _ast

    for step_name, step in by_name.items():
        if "if" not in step:
            continue
        cond_raw = str(step["if"])
        assert "promote_client_latest ==" not in cond_raw, (
            f"{step_name!r} compares promote_client_latest directly instead of negating: {cond_raw}"
        )

    def _eval_gha_if(
        expr: str,
        *,
        event_name: str,
        git_ref: str,
        promote: bool | None,
        pypi_enabled: str = "",
    ) -> bool:
        py_src = (
            expr.replace("&&", " and ")
            .replace("||", " or ")
            .replace("!startsWith(", "not startsWith(")
            .replace("!inputs.", "not inputs.")
            .replace("true", "True")
            .replace("false", "False")
        )
        tree = _ast.parse(py_src, mode="eval")
        ctx: dict[str, Any] = {
            "github": type("_GH", (), {"event_name": event_name, "ref": git_ref})(),
            "inputs": type("_IN", (), {"promote_client_latest": promote})(),
            "vars": type(
                "_VA", (), {"PYPI_TRUSTED_PUBLISHING_ENABLED": pypi_enabled}
            )(),
            "startsWith": lambda s, p: str(s).startswith(str(p)),
        }

        def _walk(node: _ast.AST) -> Any:
            if isinstance(node, _ast.Expression):
                return _walk(node.body)
            if isinstance(node, _ast.Constant):
                return node.value
            if isinstance(node, _ast.Name):
                return ctx[node.id]
            if isinstance(node, _ast.Attribute):
                return getattr(_walk(node.value), node.attr)
            if isinstance(node, _ast.Call):
                fn = _walk(node.func)
                return fn(*[_walk(a) for a in node.args])
            if isinstance(node, _ast.UnaryOp) and isinstance(node.op, _ast.Not):
                return not bool(_walk(node.operand))
            if isinstance(node, _ast.BoolOp):
                if isinstance(node.op, _ast.And):
                    return all(bool(_walk(v)) for v in node.values)
                if isinstance(node.op, _ast.Or):
                    return any(bool(_walk(v)) for v in node.values)
            if isinstance(node, _ast.Compare) and len(node.ops) == 1:
                left = _walk(node.left)
                right = _walk(node.comparators[0])
                if isinstance(node.ops[0], _ast.Eq):
                    return bool(left == right)
            raise AssertionError(f"Unsupported GHA AST node in {expr!r}: {node!r}")

        return bool(_walk(tree))

    client_tag_steps = (
        "Build CAGE Client SDK Wheel & Sdist (Two-Phase Smoke)",
        "Publish CAGE Client SDK to GitHub Packages (GHCR)",
        "Attest CAGE Client SDK GHCR Provenance",
        "Attach cage-client Wheels to GitHub Release",
    )
    conformance_tag_steps = (
        "Build CAGE Conformance Verifier Wheel & Sdist (Two-Phase Smoke)",
        "Publish CAGE Conformance Verifier to GitHub Packages (GHCR)",
        "Attest CAGE Conformance Verifier GHCR Provenance",
        "Upload cage-conformance SBOM artifact",
        "Attach cage-conformance Wheels to GitHub Release",
    )
    all_gated_build_release_steps = (
        *client_tag_steps,
        *conformance_tag_steps,
        "Publish cage-client to PyPI (OIDC Trusted Publishing)",
        "Publish cage-conformance to PyPI (OIDC Trusted Publishing)",
    )

    # 1. Tag push `client-v0.7.0` (inputs unset -> None): all client steps run, promote skipped
    for s in client_tag_steps:
        assert _eval_gha_if(
            str(by_name[s]["if"]),
            event_name="push",
            git_ref="refs/tags/client-v0.7.0",
            promote=None,
        ), s
    for s in conformance_tag_steps:
        assert not _eval_gha_if(
            str(by_name[s]["if"]),
            event_name="push",
            git_ref="refs/tags/client-v0.7.0",
            promote=None,
        ), s
    assert not _eval_gha_if(
        promote_if,
        event_name="push",
        git_ref="refs/tags/client-v0.7.0",
        promote=None,
    )

    # 2. Tag push `conformance-v0.5.0`: all conformance steps run, promote skipped
    for s in conformance_tag_steps:
        assert _eval_gha_if(
            str(by_name[s]["if"]),
            event_name="push",
            git_ref="refs/tags/conformance-v0.5.0",
            promote=None,
        ), s

    # 3. workflow_dispatch with promote_client_latest=True (branch or tag ref):
    # ONLY Promote runs; ALL build/push/SBOM/PyPI/Attach steps are skipped.
    for ref in (
        "refs/heads/main",
        "refs/tags/client-v0.7.0",
        "refs/tags/conformance-v0.5.0",
    ):
        for s in all_gated_build_release_steps:
            assert not _eval_gha_if(
                str(by_name[s]["if"]),
                event_name="workflow_dispatch",
                git_ref=ref,
                promote=True,
                pypi_enabled="true",
            ), f"{s} unexpectedly enabled on promote dispatch at {ref}"
        assert _eval_gha_if(
            promote_if,
            event_name="workflow_dispatch",
            git_ref=ref,
            promote=True,
        )

    # 4. workflow_dispatch on a tag ref with promote_client_latest=False:
    # NEVER rebuilds, re-pushes, or clobbers released assets (guaranteed no-op).
    for tag_ref in ("refs/tags/client-v0.7.0", "refs/tags/conformance-v0.5.0"):
        for s in all_gated_build_release_steps:
            assert not _eval_gha_if(
                str(by_name[s]["if"]),
                event_name="workflow_dispatch",
                git_ref=tag_ref,
                promote=False,
                pypi_enabled="true",
            ), f"{s} unexpectedly enabled on non-promote tag dispatch at {tag_ref}"
        assert not _eval_gha_if(
            promote_if,
            event_name="workflow_dispatch",
            git_ref=tag_ref,
            promote=False,
        )

    # 5. workflow_dispatch on main with promote_client_latest=False builds & pushes
    # GHCR `:${VERSION}` only, never touching Release Attach / PyPI / Promote `:latest`.
    for s in (
        "Build CAGE Client SDK Wheel & Sdist (Two-Phase Smoke)",
        "Publish CAGE Client SDK to GitHub Packages (GHCR)",
        "Attest CAGE Client SDK GHCR Provenance",
        "Build CAGE Conformance Verifier Wheel & Sdist (Two-Phase Smoke)",
        "Publish CAGE Conformance Verifier to GitHub Packages (GHCR)",
        "Attest CAGE Conformance Verifier GHCR Provenance",
        "Upload cage-conformance SBOM artifact",
    ):
        assert _eval_gha_if(
            str(by_name[s]["if"]),
            event_name="workflow_dispatch",
            git_ref="refs/heads/main",
            promote=False,
        ), s
    for s in (
        "Attach cage-client Wheels to GitHub Release",
        "Attach cage-conformance Wheels to GitHub Release",
        "Publish cage-client to PyPI (OIDC Trusted Publishing)",
        "Publish cage-conformance to PyPI (OIDC Trusted Publishing)",
    ):
        assert not _eval_gha_if(
            str(by_name[s]["if"]),
            event_name="workflow_dispatch",
            git_ref="refs/heads/main",
            promote=False,
            pypi_enabled="true",
        ), s


def test_ci_conformance_oidc_attest_smoke_job_is_enforcing_and_fork_safe() -> None:
    """`ci.yml:conformance-oidc-smoke` must mint a real GitHub OIDC token, attest, verify AUTHOR_SELF_TEST posture, and skip fork PRs cleanly."""
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    job = ci_yaml["jobs"]["conformance-oidc-smoke"]
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    job_if = str(job["if"])
    assert "github.event_name != 'pull_request'" in job_if
    assert (
        "github.event.pull_request.head.repo.full_name == github.repository" in job_if
    )

    steps = job["steps"]
    assert steps[0]["with"]["persist-credentials"] is False
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"], (
                f"Template interpolation forbidden in run block: {step['name']!r}"
            )

    smoke_run = steps[-1]["run"]
    for required_fragment in (
        "cage-conformance verify",
        "packages/cage-conformance/src/cage_conformance/vectors/trace_v1.json",
        "cage-conformance audience",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "cage-conformance attest",
        "cage-conformance verify-report",
        "posture=AUTHOR_SELF_TEST",
    ):
        assert required_fragment in smoke_run, (
            f"conformance-oidc-smoke missing {required_fragment!r}"
        )


def test_gate_ci_workflow_binary_pinning_and_least_privilege_posture() -> None:
    """Enforce CIG-01, CIG-04 & POAM-2026-243: built-image CVE scans, 6-image Wolfi sbom.yml matrix (including lula and inference-stub), SHA-256 verified CLI binaries, least-privilege tokens, and step-scoped S3 secrets."""
    sec_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "security-scan.yml").read_text(encoding="utf-8")
    )
    sbom_yaml = yaml.safe_load((WORKFLOWS_DIR / "sbom.yml").read_text(encoding="utf-8"))
    ci_yaml = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    dep_rev_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "dependency-review.yml").read_text(encoding="utf-8")
    )
    lula2_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "lula2-pr-compliance.yml").read_text(encoding="utf-8")
    )

    # 1. Root Dockerfile must verify en_core_web_lg wheel via --require-hashes (CIG-01)
    root_dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "en_core_web_lg-3.8.0-py3-none-any.whl" in root_dockerfile
    assert "--require-hashes" in root_dockerfile
    assert (
        "--hash=sha256:293e9547a655b25499198ab15a525b05b9407a75f10255e405e8c3854329ab63"
        in root_dockerfile
    )

    # 2. security-scan.yml: container-image-scan must scan built images, never fs "." (CIG-01)
    img_job = sec_yaml["jobs"]["container-image-scan"]
    trivy_steps = [
        s
        for s in img_job["steps"]
        if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
    ]
    assert len(trivy_steps) == 2
    for ts in trivy_steps:
        assert ts["with"].get("scan-type") == "image"
        assert ts["with"].get("image-ref") == "scan-target:${{ github.sha }}"
        assert "scan-ref" not in ts["with"]

    # 3. security-scan.yml: least privilege & SHA-256 verified OPA v0.70.0 / Syft / Grype / Gitleaks (CIG-04)
    assert sec_yaml["jobs"]["sbom-generation"]["permissions"] == {"contents": "read"}
    opa_run = next(
        s["run"]
        for s in sec_yaml["jobs"]["rego-policy-lint"]["steps"]
        if s.get("name") == "Install OPA"
    )
    assert 'OPA_VERSION="0.70.0"' in opa_run
    assert "sha256sum -c -" in opa_run

    for job_id, step_name in (
        ("sbom-generation", "Install Syft (SBOM generator — anchore/syft)"),
        ("sbom-generation", "Install Grype (vulnerability scanner — anchore/grype)"),
        ("secret-scan", "Install Gitleaks"),
    ):
        run_block = next(
            s["run"]
            for s in sec_yaml["jobs"][job_id]["steps"]
            if s.get("name") == step_name
        )
        assert "sha256sum -c -" in run_block, (
            f"{job_id}::{step_name} must verify SHA-256"
        )
        assert "install.sh" not in run_block
        assert re.search(r"\|\s*(?:ba)?sh\b", run_block) is None

    # 4. sbom.yml: all 6 Wolfi images, expanded trigger paths, SHA-256 Trivy, step-scoped S3 secrets (CIG-01 & CIG-04)
    sbom_on = sbom_yaml.get("on", sbom_yaml.get(True))
    expected_sbom_paths = {
        "src/**",
        "packages/**",
        "config/**",
        "compliance/**",
        "Dockerfile*",
        "deployment/docker/**",
        ".trivyignore",
        "pyproject.toml",
        "uv.lock",
        ".github/workflows/sbom.yml",
    }
    assert expected_sbom_paths <= set(sbom_on["push"]["paths"])
    assert expected_sbom_paths <= set(sbom_on["pull_request"]["paths"])

    sbom_job = sbom_yaml["jobs"]["sbom-scan"]
    matrix_names = {
        entry["name"] for entry in sbom_job["strategy"]["matrix"]["service"]
    }
    assert matrix_names == {
        "governed-financial-advisor",
        "gateway",
        "compliance-bridge",
        "nemo-guardrails",
        "lula",
        "inference-stub",
    }
    assert "env" not in sbom_job, (
        "sbom.yml must not expose SBOM_S3_* secrets in job-wide `env:`"
    )
    for s in sbom_job["steps"]:
        step_env = s.get("env") or {}
        if s.get("name") != "Upload SBOM to object storage (S3-compatible)":
            assert "AWS_ACCESS_KEY_ID" not in step_env
            assert "AWS_SECRET_ACCESS_KEY" not in step_env
            assert "SBOM_S3_ACCESS_KEY" not in step_env
            assert "SBOM_S3_SECRET_KEY" not in step_env
        if "run" in s:
            assert "${{" not in s["run"], (
                f"Template interpolation forbidden in sbom.yml step {s.get('name')!r}"
            )
    trivy_install_run = next(
        s["run"] for s in sbom_job["steps"] if s.get("name") == "Install Trivy"
    )
    assert "sha256sum -c -" in trivy_install_run
    assert "apt-get install -y trivy" not in trivy_install_run

    # 5. ci.yml::mesh-conformance: SHA-256 verified Linkerd CLI & Gateway API manifest (CIG-04)
    mesh_install_run = next(
        s["run"]
        for s in ci_yaml["jobs"]["mesh-conformance"]["steps"]
        if s.get("name", "").startswith("Create kind cluster")
    )
    assert "install-edge" not in mesh_install_run
    assert re.search(r"\|\s*(?:ba)?sh\b", mesh_install_run) is None
    assert mesh_install_run.count("sha256sum -c -") >= 2

    # 6. Least-privilege permissions & persist-credentials: false across audited PR workflows (CIG-04)
    assert dep_rev_yaml["permissions"] == {"contents": "read"}
    assert lula2_yaml["permissions"] == {"contents": "read"}
    for wf_name, wf_doc in (
        ("security-scan.yml", sec_yaml),
        ("sbom.yml", sbom_yaml),
        ("dependency-review.yml", dep_rev_yaml),
        ("lula2-pr-compliance.yml", lula2_yaml),
    ):
        for job_name, job_cfg in wf_doc["jobs"].items():
            for step in job_cfg.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    assert (step.get("with") or {}).get(
                        "persist-credentials"
                    ) is False, (
                        f"{wf_name}::{job_name} checkout must set `persist-credentials: false`"
                    )


@pytest.mark.parametrize(
    "flag_builder",
    [
        lambda p: f"gh pr create --title test --body-file {p}",
        lambda p: f"gh pr create --title test --body-file={p}",
        lambda p: f"gh api repos/o/r --input {p}",
        lambda p: f"gh api repos/o/r --input={p}",
        lambda p: f"gh api repos/o/r -F body=@{p}",
        lambda p: f"gh api repos/o/r --field=body=@{p}",
        lambda p: f"gh api repos/o/r -F@{p}",
    ],
    ids=[
        "body-file-space",
        "body-file-eq",
        "input-space",
        "input-eq",
        "field-short-at",
        "field-long-eq-at",
        "field-short-attached-at",
    ],
)
def test_poam_2026_214_resolved_payload_hygiene_and_zero_commit_push_guard(
    tmp_path: Path,
    flag_builder: Any,
) -> None:
    """POAM-2026-214: a clean payload at a path matching a denylist token must not be refused,
    while leaks inside referenced payloads/heredocs/inline args and 0-commit pushes fail closed.

    Contract direction (``POAM-2026-258``, lockstep with external Patches 1-3):
    ``SUPPORTED_FILE_PAYLOAD_OPTIONS`` mirrors the external reader's full set
    of public file options, subcommand-gated ``@file`` / plain-path ``-F`` and
    ``--field`` forms, ``pr`` ``-T``/``--template``, and ``secret``/``variable``
    ``-f``/``--env-file`` (routed to ``ask_findings`` in ``audit_command_payloads_outcome``).
    """
    assert set(check_command_payload_hygiene.SUPPORTED_FILE_PAYLOAD_OPTIONS) == {
        "--body-file",
        "--input",
        "--notes-file",
        "--from-file",
        "--template (pr)",
        "--env-file (secret/variable)",
        "-F",
        "--field @",
        "-f (secret/variable)",
        "-T (pr)",
    }

    token = "example-denied-token"
    path_with_token = tmp_path / token / "scratch" / "payload.md"
    path_with_token.parent.mkdir(parents=True, exist_ok=True)
    path_with_token.write_text(
        "Clean PR summary with public identifiers only.\n", encoding="utf-8"
    )

    # Property 1: clean payload referenced by a path containing a matched substring passes.
    cmd_clean_payload = flag_builder(path_with_token)
    assert (
        check_command_payload_hygiene.audit_command_payloads(
            cmd_clean_payload, prohibited_identifiers=[token]
        )
        == []
    )

    # Property 2: leaked token inside the referenced payload at a benign path is refused.
    benign_dirty = tmp_path / "benign" / "dirty.md"
    benign_dirty.parent.mkdir(parents=True, exist_ok=True)
    benign_dirty.write_text(f"Leaked {token} in body.\n", encoding="utf-8")
    assert check_command_payload_hygiene.audit_command_payloads(
        flag_builder(benign_dirty), prohibited_identifiers=[token]
    )

    # Property 3: missing referenced file fails closed.
    missing_path = tmp_path / "missing" / "absent.md"
    assert check_command_payload_hygiene.audit_command_payloads(
        flag_builder(missing_path), prohibited_identifiers=[token]
    )

    # Property 4: inline --body / heredoc body containing the token is still refused.
    assert check_command_payload_hygiene.audit_command_payloads(
        f"gh pr create --title test --body 'leaked {token}'",
        prohibited_identifiers=[token],
    )
    assert check_command_payload_hygiene.audit_command_payloads(
        f"gh pr create --body-file - <<'EOF'\nleaked {token}\nEOF",
        prohibited_identifiers=[token],
    )

    # Property 5: chained git commit && git push with 0 or >=1 prior commits fails closed;
    # standalone clean git push passes.
    assert check_command_payload_hygiene.audit_command_payloads(
        "git add README.md && git commit -m 'docs: update' && git push origin feat/x",
        prohibited_identifiers=[token],
        unpushed_commit_count=0,
    )
    assert check_command_payload_hygiene.audit_command_payloads(
        "git add README.md && git commit -m 'docs: update' && git push origin feat/x",
        prohibited_identifiers=[token],
        unpushed_commit_count=1,
    )
    assert (
        check_command_payload_hygiene.audit_command_payloads(
            "git push origin feat/x",
            prohibited_identifiers=[token],
            unpushed_commit_count=1,
        )
        == []
    )


def test_poam_2026_214_chained_commit_then_push_lockstep_scoping(
    tmp_path: Path,
) -> None:
    """POAM-2026-214 Criterion 2 lockstep: chained commit && push refuses per repo root,
    while standalone push, quoted '&&' in commit messages, and cross-repo -C chains pass."""
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    (repo_a / ".git").mkdir(parents=True)
    (repo_b / ".git").mkdir(parents=True)
    (repo_a / "sub").mkdir()

    # Same repo via subdirectory still maps to repo_a and fails closed.
    assert any(
        "chained git commit && git push" in v
        for v in check_command_payload_hygiene.audit_command_payloads(
            "git -C repo_a commit -m 'msg' && git -C repo_a/sub push origin main",
            cwd=tmp_path,
            prohibited_identifiers=[],
            unpushed_commit_count=2,
        )
    )
    # Quoted && inside commit message is not treated as a shell separator.
    assert (
        check_command_payload_hygiene.audit_command_payloads(
            'git -C repo_a commit -m "fix: a && b"',
            cwd=tmp_path,
            prohibited_identifiers=[],
            unpushed_commit_count=1,
        )
        == []
    )
    # Commit in repo_a does not taint a push in repo_b.
    assert (
        check_command_payload_hygiene.audit_command_payloads(
            "git -C repo_a commit -m 'msg' && git -C repo_b push origin main",
            cwd=tmp_path,
            prohibited_identifiers=[],
            unpushed_commit_count=1,
        )
        == []
    )
    # Standalone push in repo_a remains unaffected across invocations.
    assert (
        check_command_payload_hygiene.audit_command_payloads(
            "git -C repo_a push origin main",
            cwd=tmp_path,
            prohibited_identifiers=[],
            unpushed_commit_count=1,
        )
        == []
    )


def test_poam_2026_258_raw_field_at_syntax_stays_scanned_inline(
    tmp_path: Path,
) -> None:
    """POAM-2026-258: literal/format flags never read files, so denylist tokens stay
    scanned in inline command arguments rather than being excised as file paths."""
    token = "example-denied-token"
    clean_file = tmp_path / token
    clean_file.write_text("clean content on disk\n", encoding="utf-8")

    for cmd in (
        f"gh api repos/o/r -f body=@{token}",
        f"gh api repos/o/r --raw-field body=@{token}",
        f"gh api repos/o/r --raw-field=body=@{token}",
        f"gh api repos/o/r --template {{{{{token}}}}}",
        f"gh api repos/o/r -t {{{{{token}}}}}",
        f"gh workflow run deploy.yml -f env=@{token}",
        f"gh pr create --title test -f {token}",
        f"gh release create v1.0 --field body=@{token}",
    ):
        violations = check_command_payload_hygiene.audit_command_payloads(
            cmd, cwd=tmp_path, prohibited_identifiers=[token]
        )
        assert any("command arguments/data" in v for v in violations), (cmd, violations)
        assert not any("referenced payload" in v for v in violations), (cmd, violations)


@pytest.mark.parametrize(
    ("cmd_template", "expect_ask_only"),
    [
        ("gh release create v1.0 --notes-file {p}", False),
        ("gh release edit v1.0 --notes-file={p}", False),
        ("gh release create v1.0 -F {p}", False),
        ("gh agent-task create --from-file {p}", False),
        ("gh agent-task create --from-file={p}", False),
        ("gh agent-task create -F {p}", False),
        ("gh workflow run deploy.yml -F payload=@{p}", False),
        ("gh workflow run deploy.yml --field payload=@{p}", False),
        ("gh workflow run deploy.yml --field=payload=@{p}", False),
        ("gh workflow run deploy.yml -F@{p}", False),
        ("gh api repos/o/r --field body=@{p}", False),
        ("gh api repos/o/r -Fbody=@{p}", False),
        ("gh pr create --title t --template {p}", False),
        ("gh pr create --title t -T {p}", False),
        ("gh secret set MY_SECRET --env-file {p}", True),
        ("gh variable set MY_VAR --env-file={p}", True),
        ("gh secret set MY_SECRET -f {p}", True),
        ("gh variable set MY_VAR -f={p}", True),
    ],
)
def test_poam_2026_258_group_aware_file_shapes_and_ask_routing(
    tmp_path: Path,
    cmd_template: str,
    expect_ask_only: bool,
) -> None:
    """POAM-2026-258: all seven gh file flags, subcommand-gated shapes, and upload-intended ask routing."""
    token = "example-denied-token"
    clean_dir = tmp_path / token
    clean_dir.mkdir(parents=True, exist_ok=True)
    clean_file = clean_dir / "payload.txt"
    clean_file.write_text("clean content\n", encoding="utf-8")

    # Clean file at a token-bearing path excises cleanly with zero deny/ask findings.
    clean_outcome = check_command_payload_hygiene.audit_command_payloads_outcome(
        cmd_template.format(p=clean_file),
        prohibited_identifiers=[token],
    )
    assert clean_outcome.gh_is_write is True
    assert clean_outcome.deny_violations == ()
    assert clean_outcome.ask_findings == ()

    # Dirty file routes to ask_findings for --env-file / secret|variable -f and denies otherwise.
    dirty_file = tmp_path / "dirty.txt"
    dirty_file.write_text(f"secret={token}\n", encoding="utf-8")
    dirty_outcome = check_command_payload_hygiene.audit_command_payloads_outcome(
        cmd_template.format(p=dirty_file),
        prohibited_identifiers=[token],
    )
    assert dirty_outcome.gh_is_write is True
    if expect_ask_only:
        assert dirty_outcome.deny_violations == ()
        assert any("upload-intended file" in f for f in dirty_outcome.ask_findings)
    else:
        assert any("referenced payload" in v for v in dirty_outcome.deny_violations)


def test_poam_2026_258_group_aware_write_classification() -> None:
    """POAM-2026-258: gh workflow run is a write; gh run view / workflow view are read-only."""
    for write_cmd in (
        "gh workflow run deploy.yml",
        "gh secret set MY_SEC",
        "gh variable set MY_VAR",
        "gh release create v1.0",
        "gh release upload v1.0 ./dist.tgz",
        "gh agent-task create",
        "gh pr create --title test",
        "gh api repos/o/r -f body=ok",
    ):
        assert (
            check_command_payload_hygiene.audit_command_payloads_outcome(
                write_cmd, prohibited_identifiers=[]
            ).gh_is_write
            is True
        ), write_cmd

    for read_cmd in (
        "gh run view 12345",
        "gh workflow view deploy.yml",
        "gh workflow list",
        "gh pr view 42",
        "gh release view v1.0",
        "gh api repos/o/r",
    ):
        assert (
            check_command_payload_hygiene.audit_command_payloads_outcome(
                read_cmd, prohibited_identifiers=[]
            ).gh_is_write
            is False
        ), read_cmd


def test_poam_2026_257_dynamic_argument_assembly_staged_and_heredocs_safe() -> None:
    """POAM-2026-257: dynamic assembly targeting guarded sinks routes to ask_findings,
    while quoted stdin heredocs and standalone printf logging stay unflagged."""
    adversarial_cases = [
        "git commit -m \"$(printf '%s%s' clean msg)\"",
        'A=part1; B=part2; git commit -m "$A$B"',
        'eval "kubectl get pods"',
        "echo aGVsbG8= | base64 -d | gh pr create --body-file -",
        'MSG=$(printf "%s" "hello"); gh pr comment 1 -b "$MSG"',
        'terraform apply -var="tag=$(echo x)"',
    ]
    for cmd in adversarial_cases:
        outcome = check_command_payload_hygiene.audit_command_payloads_outcome(
            cmd, prohibited_identifiers=["example-denied-token"]
        )
        assert not outcome.deny_violations, (
            f"unexpected deny for clean-token cmd: {cmd}"
        )
        assert any("POAM-2026-257" in msg for msg in outcome.ask_findings), (
            f"expected POAM-2026-257 ask_finding for {cmd}, got {outcome.ask_findings}"
        )

    benign_cases = [
        "git commit -F - <<'EOF'\nUse printf and $HOME safely in commit notes\nEOF",
        "gh pr create --title 'docs: summary' --body-file - <<'EOF'\nExplains base64 -d and $VAR safely\nEOF",
        "printf '%s\\n' ok",
        "git push origin main",
    ]
    for cmd in benign_cases:
        outcome = check_command_payload_hygiene.audit_command_payloads_outcome(
            cmd,
            prohibited_identifiers=["example-denied-token"],
            unpushed_commit_count=1,
        )
        assert not any("POAM-2026-257" in msg for msg in outcome.ask_findings), (
            f"false positive POAM-2026-257 finding for benign cmd {cmd}: {outcome.ask_findings}"
        )

    # Scope boundary: quoted heredoc opened by a shell/interpreter is NOT redacted.
    shell_heredoc = check_command_payload_hygiene.audit_command_payloads_outcome(
        "bash <<'EOF'\necho ZWNobyBoaQo= | base64 -d\nEOF",
        prohibited_identifiers=["example-denied-token"],
    )
    assert any("POAM-2026-257" in msg for msg in shell_heredoc.ask_findings)

    spec = check_command_payload_hygiene.DYNAMIC_ASSEMBLY_DETECTOR_SPEC
    assert set(spec) >= {
        "guarded_sink_basenames",
        "payload_var_flags",
        "quoted_heredoc_start",
        "shell_interpreter_heredoc",
        "var_assign",
        "var_concat",
        "cmd_sub",
        "encoding_wrapper",
        "eval",
        "printf",
        "crude_sink",
        "var_ref",
    }


def test_security_scan_syft_excludes_ephemeral_venv_only() -> None:
    """POAM-2026-316 / CM-8: exclude ephemeral ./.venv/** from `syft dir:.` while
    preserving python-deps SBOM coverage and tracked repo/third_party lockfiles."""
    sec_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "security-scan.yml").read_text(encoding="utf-8")
    )
    sbom_job = sec_yaml["jobs"]["sbom-generation"]
    steps = {s.get("name"): s for s in sbom_job["steps"]}

    py_sbom_step = steps[
        "Generate Python SBOM (CycloneDX JSON — CM-8 / POAM-006 / POAM-2026-221)"
    ]
    assert "scripts/generate_sbom.py" in py_sbom_step["run"]
    assert "--type python" in py_sbom_step["run"]

    syft_step = steps["Generate filesystem SBOM with Syft"]
    syft_run = syft_step["run"]
    assert "--exclude './.venv/**'" in syft_run
    for forbidden_excl in (
        "node_modules",
        "third_party",
        "packages",
        "package-lock.json",
        "yarn.lock",
        "uv.lock",
    ):
        assert forbidden_excl not in syft_run.split("syft dir:.")[-1], (
            f"syft dir:. must not add blanket exclusion for {forbidden_excl!r}"
        )

    grype_step = steps["Check for critical CVEs with Grype (RA-5 / POAM-010)"]
    assert "--ignore" not in grype_step["run"]
    assert "--exclude" not in grype_step["run"]


def test_security_scan_has_no_schedule_and_nightly_rescan_is_isolated() -> None:
    """`security-scan.yml` must not run on `schedule` (which stamped `skipped` required checks on `main`), and `security-scan-nightly.yml` must stay schedule/dispatch-only with zero required-check name collisions."""
    sec_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "security-scan.yml").read_text(encoding="utf-8")
    )
    sec_on = sec_yaml.get("on", sec_yaml.get(True)) or {}
    assert "push" in sec_on
    assert "pull_request" in sec_on
    assert "schedule" not in sec_on, (
        "security-scan.yml must not declare on.schedule (use security-scan-nightly.yml)"
    )
    for req_job in ("rego-policy-lint", "secret-scan"):
        assert "if" not in sec_yaml["jobs"][req_job], (
            f"security-scan.yml::{req_job} must not conditionally skip"
        )

    nightly_yaml = yaml.safe_load(
        (WORKFLOWS_DIR / "security-scan-nightly.yml").read_text(encoding="utf-8")
    )
    nightly_on = nightly_yaml.get("on", nightly_yaml.get(True)) or {}
    assert "schedule" in nightly_on
    assert "workflow_dispatch" in nightly_on
    assert "push" not in nightly_on
    assert "pull_request" not in nightly_on
    assert nightly_yaml["permissions"] == {"contents": "read", "actions": "read"}

    from scripts.check_repo_rules import EXPECTED_MAIN_PUSH_CHECKS

    nightly_names = {str(job.get("name", "")) for job in nightly_yaml["jobs"].values()}
    assert nightly_names.isdisjoint(set(EXPECTED_MAIN_PUSH_CHECKS)), (
        "Nightly jobs must not reuse main required-check context names"
    )
    for job_name, job_cfg in nightly_yaml["jobs"].items():
        assert (job_cfg.get("permissions") or {}).get("contents") == "read"
        for step in job_cfg.get("steps", []):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                assert (step.get("with") or {}).get("persist-credentials") is False, (
                    f"security-scan-nightly.yml::{job_name} checkout must set persist-credentials: false"
                )


def test_lula_validate_workflow_runs_pinned_lula_tools_lint() -> None:
    """lula-validate.yml must install SHA-256 verified Lula v0.16.0 and lint all 10 OSCAL + 34 Lula documents."""
    lula_wf = yaml.safe_load(
        (WORKFLOWS_DIR / "lula-validate.yml").read_text(encoding="utf-8")
    )
    wf_on = lula_wf.get("on") or lula_wf.get(True) or {}
    for trigger_name in ("push", "pull_request"):
        paths = set(wf_on[trigger_name]["paths"])
        assert "compliance/oscal/**" in paths
        assert ".github/workflows/lula-validate.yml" in paths

    steps = lula_wf["jobs"]["lula-validate"]["steps"]
    install_step = next(
        s for s in steps if s.get("name") == "Install pinned Lula CLI (v0.16.0)"
    )
    assert 'LULA_VERSION="0.16.0"' in install_step["run"]
    assert (
        'LULA_SHA256="5581257b6d0bf446e0a6ca3598de1697565f343f40e73055d0320a11d3a8c25e"'
        in install_step["run"]
    )
    assert "sha256sum -c -" in install_step["run"]

    lint_step = next(
        s
        for s in steps
        if s.get("name")
        == "Validate OSCAL schemas and Lula manifests with lula tools lint"
    )
    assert "lula" in lint_step["run"] and "lint" in lint_step["run"]
    assert "len(oscal_files) == 10" in lint_step["run"]
    assert "len(lula_files) == 34" in lint_step["run"]
    assert (
        'invalid = [r for r in results if not r.get("valid", False)]'
        in lint_step["run"]
    )


def _gha_to_number(value: Any) -> float | None:
    """Coerce a GitHub Actions expression operand to number (`None` means NaN)."""
    if value is None or value is False:
        return 0.0
    if value is True:
        return 1.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return 0.0
        try:
            return float(stripped)
        except ValueError:
            return None
    return None


def _gha_equals(left: Any, right: Any) -> bool:
    """GitHub Actions abstract equality (`null == false` coerces both to `0`)."""
    if isinstance(left, bool) and isinstance(right, bool):
        return left is right
    if type(left) is type(right) and not isinstance(left, (dict, list)):
        return bool(left == right)
    if isinstance(left, str) and isinstance(right, str):
        return left.lower() == right.lower()
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return left is right
    num_l = _gha_to_number(left)
    num_r = _gha_to_number(right)
    if num_l is None or num_r is None:
        return False
    return num_l == num_r


def _gha_truthy(value: Any) -> bool:
    if value is None or value is False or value == 0:
        return False
    if isinstance(value, str) and value == "":
        return False
    return True


def _eval_gha_expr(expr: str, ctx: dict[str, Any]) -> Any:
    """Evaluate a GitHub Actions `${{ ... }}` expression using GHA coercion semantics."""
    token_spec = re.compile(
        r"\s+|(&&|\|\||==|!=|[!()])|('(?:[^']|'')*')|([A-Za-z_][A-Za-z0-9_.]*)|(\d+(?:\.\d+)?)"
    )
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = token_spec.match(expr, pos)
        if m is None:
            raise AssertionError(
                f"Unsupported GitHub Actions expression syntax at {pos}: {expr!r}"
            )
        pos = m.end()
        op, sq, ident, num = m.groups()
        if op:
            tokens.append(("OP", op))
        elif sq is not None:
            tokens.append(("STR", sq[1:-1].replace("''", "'")))
        elif ident is not None:
            tokens.append(("IDENT", ident))
        elif num is not None:
            tokens.append(("NUM", num))

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_or() -> Any:
        val = parse_and()
        while peek() == ("OP", "||"):
            consume()
            rhs = parse_and()
            val = val if _gha_truthy(val) else rhs
        return val

    def parse_and() -> Any:
        val = parse_eq()
        while peek() == ("OP", "&&"):
            consume()
            rhs = parse_eq()
            val = rhs if _gha_truthy(val) else val
        return val

    def parse_eq() -> Any:
        val = parse_unary()
        while peek() in {("OP", "=="), ("OP", "!=")}:
            _, op = consume()
            rhs = parse_unary()
            eq = _gha_equals(val, rhs)
            val = eq if op == "==" else not eq
        return val

    def parse_unary() -> Any:
        if peek() == ("OP", "!"):
            consume()
            return not _gha_truthy(parse_unary())
        return parse_primary()

    def parse_primary() -> Any:
        tok = consume()
        kind, raw = tok
        if kind == "OP" and raw == "(":
            val = parse_or()
            assert consume() == ("OP", ")"), f"Unclosed '(' in {expr!r}"
            return val
        if kind == "STR":
            return raw
        if kind == "NUM":
            return float(raw) if "." in raw else int(raw)
        if kind == "IDENT":
            if raw == "true":
                return True
            if raw == "false":
                return False
            if raw == "null":
                return None
            cur: Any = ctx
            for part in raw.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    return None
            return cur
        raise AssertionError(f"Unexpected token {tok!r} in {expr!r}")

    result = parse_or()
    assert idx == len(tokens), f"Trailing tokens in {expr!r}: {tokens[idx:]}"
    return result


def _render_gha_env_string(raw: Any, ctx: dict[str, Any]) -> str:
    if isinstance(raw, bool):
        return "true" if raw else "false"
    text = str(raw)

    def _sub(match: re.Match[str]) -> str:
        val = _eval_gha_expr(match.group(1), ctx)
        if val is None:
            return ""
        if isinstance(val, bool):
            return "true" if val else "false"
        return str(val)

    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", _sub, text)


def _capture_python_argv_for_step(
    tmp_path: Path, step: dict[str, Any], ctx: dict[str, Any]
) -> list[list[str]]:
    """Run a workflow step's shell script with a shim `python3` recording argv."""
    bin_dir = tmp_path / "shim_bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    log_file = tmp_path / "recorded_argv.json"
    if log_file.exists():
        log_file.unlink()
    shim = bin_dir / "python3"
    shim.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"p = pathlib.Path({str(log_file)!r})\n"
        "calls = json.loads(p.read_text()) if p.exists() else []\n"
        "calls.append(sys.argv[1:])\n"
        "p.write_text(json.dumps(calls))\n",
        encoding="utf-8",
    )
    shim.chmod(0o755)

    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
    }
    for k, v in (step.get("env") or {}).items():
        env[str(k)] = _render_gha_env_string(v, ctx)

    proc = subprocess.run(
        ["/usr/bin/bash", "-euo", "pipefail", "-c", str(step["run"])],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Step {step.get('name')!r} failed under event={ctx['github']['event_name']!r}: "
        f"stderr={proc.stderr!r}"
    )
    assert log_file.exists(), (
        f"Step {step.get('name')!r} did not invoke python3: stdout={proc.stdout!r}"
    )
    return json.loads(log_file.read_text(encoding="utf-8"))


def test_scheduled_issue_and_alert_sinks_activate_under_null_schedule_inputs(
    tmp_path: Path,
) -> None:
    """Scheduled surfacing workflows must enable issue syncing when `inputs` is null."""
    # Planted defect check: GitHub Actions coerces `null == false` -> true, so
    # `inputs.sync_github_issue != false` evaluates False when `schedule` runs.
    null_schedule_ctx: dict[str, Any] = {
        "github": {"event_name": "schedule", "repository": "google/cage-test"},
        "inputs": {},
        "vars": {},
        "secrets": {},
        "steps": {},
    }
    assert (
        _eval_gha_expr("inputs.sync_github_issue != false", null_schedule_ctx) is False
    )

    bad_negations: list[str] = []
    scheduled_issue_writers: set[str] = set()
    expr_re = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
    neq_false_re = re.compile(r"\b(?:inputs|vars)\.[A-Za-z0-9_]+\s*!=\s*false\b")

    for path, wf in _iter_workflows():
        wf_map: dict[Any, Any] = wf
        on_block = wf_map.get("on", wf_map.get(True)) or {}
        if "schedule" not in on_block:
            continue
        raw_text = path.read_text(encoding="utf-8")
        for match in expr_re.finditer(raw_text):
            if neq_false_re.search(match.group(1)):
                bad_negations.append(f"{path.name}: {match.group(0)}")
        for job in (wf.get("jobs") or {}).values():
            if not isinstance(job, dict):
                continue
            perms = job.get("permissions") or {}
            wf_perms = wf.get("permissions") or {}
            issues_perm = (
                perms.get("issues")
                if isinstance(perms, dict) and "issues" in perms
                else (wf_perms.get("issues") if isinstance(wf_perms, dict) else None)
            )
            if issues_perm == "write":
                scheduled_issue_writers.add(path.name)

    assert not bad_negations, (
        "Scheduled workflows must not use `!= false` on nullable inputs/vars "
        "(coerces `null` to `false` -> expression evaluates `false` on `schedule`):\n"
        + "\n".join(bad_negations)
    )

    expected_writers = {
        "client-release-reconciler.yml",
        "conformance-release-reconciler.yml",
        "main-result-reconciler.yml",
    }
    assert scheduled_issue_writers == expected_writers, (
        f"Update surfacing workflow coverage; found {sorted(scheduled_issue_writers)}"
    )

    # Verify every scheduled issue-syncing workflow actually passes `--sync-github-issue`
    # when invoked under a null-input `schedule` event, and respects opt-out on dispatch.
    base_ctx: dict[str, Any] = {
        "github": {"event_name": "schedule", "repository": "google/cage-test"},
        "inputs": {},
        "vars": {
            "CAGE_ALERT_VERIFIER_WIF_PROVIDER": "wif-provider",
            "CAGE_ALERT_VERIFIER_SERVICE_ACCOUNT": "sa@example.iam.gserviceaccount.com",
            "CAGE_ALERT_VERIFY_GCP_PROJECT": "proj",
            "CAGE_ALERT_VERIFY_PUBSUB_TOPIC": "topic",
            "CAGE_MAIN_RECONCILER_FLOOR_SHA": "a" * 40,
        },
        "secrets": {},
        "steps": {"gcp_auth": {"outputs": {"access_token": "tok"}}},
    }

    for idx, wf_name in enumerate(sorted(scheduled_issue_writers)):
        wf_data = yaml.safe_load((WORKFLOWS_DIR / wf_name).read_text(encoding="utf-8"))
        steps = [
            s
            for job in wf_data["jobs"].values()
            for s in job["steps"]
            if "scripts/reconcile_" in str(s.get("run", ""))
        ]
        assert steps, f"{wf_name} missing reconcile_* step"
        for step_idx, step in enumerate(steps):
            calls = _capture_python_argv_for_step(
                tmp_path / f"sched_{idx}_{step_idx}", step, base_ctx
            )
            assert len(calls) == 1
            assert "--sync-github-issue" in calls[0], (
                f"{wf_name} omitted --sync-github-issue under `schedule` (argv={calls[0]!r})"
            )

        step = steps[0]
        on_block = wf_data.get("on", wf_data.get(True)) or {}
        dispatch_inputs = (on_block.get("workflow_dispatch") or {}).get("inputs") or {}
        if "sync_github_issue" in dispatch_inputs:
            dispatch_true_ctx = {
                **base_ctx,
                "github": {**base_ctx["github"], "event_name": "workflow_dispatch"},
                "inputs": {"sync_github_issue": True},
            }
            calls_true = _capture_python_argv_for_step(
                tmp_path / f"disp_true_{idx}", step, dispatch_true_ctx
            )
            assert "--sync-github-issue" in calls_true[0], wf_name

            dispatch_false_ctx = {
                **base_ctx,
                "github": {**base_ctx["github"], "event_name": "workflow_dispatch"},
                "inputs": {"sync_github_issue": False},
            }
            calls_false = _capture_python_argv_for_step(
                tmp_path / f"disp_false_{idx}", step, dispatch_false_ctx
            )
            assert "--sync-github-issue" not in calls_false[0], wf_name

    # Also confirm scheduled alert-delivery verification runs under null schedule inputs.
    alert_wf = yaml.safe_load(
        (WORKFLOWS_DIR / "alert-delivery-check.yml").read_text(encoding="utf-8")
    )
    alert_step = next(
        s
        for job in alert_wf["jobs"].values()
        for s in job["steps"]
        if "scripts/verify_alert_delivery.py" in str(s.get("run", ""))
    )
    alert_ctx: dict[str, Any] = {
        **base_ctx,
        "vars": {
            **base_ctx["vars"],
            "CAGE_ALERT_VERIFY_PUBSUB_SUBSCRIPTION": "sub",
            "CAGE_ALERT_VERIFY_EXPECTED_CHANNEL": "chan",
        },
    }
    alert_calls = _capture_python_argv_for_step(
        tmp_path / "alert_sched", alert_step, alert_ctx
    )
    assert len(alert_calls) == 1
    assert "--project" in alert_calls[0]
    assert "--subscription" in alert_calls[0]
    assert "--emit-bridge-heartbeat-topic" not in alert_calls[0]
