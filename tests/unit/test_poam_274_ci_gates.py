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

"""Regression tests for POAM-2026-274 (CI gates, NeMo ConfigMap, and build/attest scripts)."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import check_apac_mas_posture, check_eu_ecb_posture

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_YML_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _extract_heredoc_python(run_script: str) -> str:
    match = re.search(
        r"python3\s+-\s+<<'EOF'\n(.*?)\n\s*EOF\s*$",
        run_script.strip(),
        re.DOTALL,
    )
    assert match, f"Expected python3 heredoc in:\n{run_script}"
    lines = match.group(1).splitlines()
    non_empty = [line for line in lines if line.strip()]
    indent = min(len(line) - len(line.lstrip(" ")) for line in non_empty)
    return "\n".join(line[indent:] if len(line) >= indent else line for line in lines)


def test_nemo_configmap_includes_all_six_rail_files_and_makefile_syncs() -> None:
    """ConfigMap snapshot and Makefile target must include generated_stpa_rails.co and all rail files."""
    rails_dir = REPO_ROOT / "config" / "rails"
    disk_files = {
        p.name: p.read_text(encoding="utf-8")
        for p in rails_dir.iterdir()
        if p.is_file()
        and not p.name.startswith(".")
        and p.suffix in {".py", ".yml", ".yaml", ".co"}
    }
    assert "generated_stpa_rails.co" in disk_files
    assert len(disk_files) == 6

    cm_doc = yaml.safe_load(
        (
            REPO_ROOT
            / "infra"
            / "modules"
            / "nemo_guardrails"
            / "nemo-rails-configmap.yaml"
        ).read_text(encoding="utf-8")
    )
    cm_data = cm_doc["data"]
    assert set(cm_data.keys()) == set(disk_files.keys())
    for fname, content in disk_files.items():
        assert cm_data[fname] == content, f"ConfigMap mismatch for {fname}"

    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert (
        "--from-file=generated_stpa_rails.co=config/rails/generated_stpa_rails.co"
        in makefile_text
    )


def test_nemo_freshness_ci_step_detects_non_actions_drift_and_missing_key(
    tmp_path: Path,
) -> None:
    """`nemo-freshness-check` must reject drift in prompts.yml/generated_stpa_rails.co even without PyYAML."""
    ci_data = yaml.safe_load(CI_YML_PATH.read_text(encoding="utf-8"))
    step_run = ci_data["jobs"]["nemo-freshness-check"]["steps"][2]["run"]
    script = _extract_heredoc_python(step_run)

    # Also prove the stdlib YAML ConfigMap parser succeeds when yaml is unavailable.
    stdlib_only_script = "import sys\nsys.modules['yaml'] = None\n" + script
    clean_proc = subprocess.run(
        [sys.executable, "-c", stdlib_only_script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_proc.returncode == 0, clean_proc.stdout + clean_proc.stderr

    # Plant drift in prompts.yml (double-quoted folded scalar) in temp tree.
    cm_dir = tmp_path / "infra" / "modules" / "nemo_guardrails"
    cm_dir.mkdir(parents=True)
    rails_dir = tmp_path / "config" / "rails"
    rails_dir.mkdir(parents=True)
    for p in (REPO_ROOT / "config" / "rails").iterdir():
        if p.is_file() and not p.name.startswith("."):
            (rails_dir / p.name).write_text(
                p.read_text(encoding="utf-8"), encoding="utf-8"
            )
    cm_src = (
        REPO_ROOT
        / "infra"
        / "modules"
        / "nemo_guardrails"
        / "nemo-rails-configmap.yaml"
    ).read_text(encoding="utf-8")
    (cm_dir / "nemo-rails-configmap.yaml").write_text(cm_src, encoding="utf-8")
    (rails_dir / "prompts.yml").write_text(
        (rails_dir / "prompts.yml").read_text(encoding="utf-8") + "\n# drift\n",
        encoding="utf-8",
    )

    drift_proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert drift_proc.returncode == 1
    assert "prompts.yml snapshot is stale" in drift_proc.stdout

    # Restore prompts.yml, remove generated_stpa_rails.co from ConfigMap data -> fails closed.
    (rails_dir / "prompts.yml").write_text(
        (REPO_ROOT / "config" / "rails" / "prompts.yml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cm_doc = yaml.safe_load(cm_src)
    cm_doc["data"].pop("generated_stpa_rails.co")
    (cm_dir / "nemo-rails-configmap.yaml").write_text(
        yaml.safe_dump(cm_doc), encoding="utf-8"
    )
    missing_proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_proc.returncode == 1
    assert "generated_stpa_rails.co" in missing_proc.stdout


def test_wheel_smoke_triggers_and_lockfile_constraints() -> None:
    """Wheel smoke CI triggers must cover pyproject.toml, uv.lock, and advisor; scripts use uv constraints."""
    ci_data = yaml.safe_load(CI_YML_PATH.read_text(encoding="utf-8"))
    client_diff_run = ci_data["jobs"]["client-sdk-wheel-smoke-bare"]["steps"][1]["run"]
    for needle in ("pyproject.toml", "uv.lock", "src/governed_financial_advisor/"):
        assert needle in client_diff_run

    conf_diff_run = ci_data["jobs"]["conformance-wheel-smoke"]["steps"][1]["run"]
    for needle in ("pyproject.toml", "uv.lock"):
        assert needle in conf_diff_run

    for script_name in (
        "smoke_test_client_wheel.sh",
        "smoke_test_conformance_wheel.sh",
    ):
        text = (REPO_ROOT / "scripts" / script_name).read_text(encoding="utf-8")
        assert "uv export --locked" in text
        assert '--constraint "$LOCK_CONSTRAINTS"' in text


def test_relocation_dry_run_pr_path_gating_and_push_unconditional() -> None:
    """`relocation-dry-run` must be path-gated on PRs and unconditional on push: main."""
    ci_data = yaml.safe_load(CI_YML_PATH.read_text(encoding="utf-8"))
    job = ci_data["jobs"]["relocation-dry-run"]
    assert job.get("if") is None

    steps = job["steps"]
    assert steps[0]["with"]["fetch-depth"] == 0

    changed_step = steps[1]
    assert changed_step["id"] == "changed"
    diff_run = changed_step["run"]
    assert 'if [ "$EVENT_NAME" != "pull_request" ]; then' in diff_run
    assert 'echo "run=true" >> "$GITHUB_OUTPUT"' in diff_run
    assert 'echo "run=false" >> "$GITHUB_OUTPUT"' in diff_run
    assert 'git diff --name-only "$BASE_SHA"...HEAD --' in diff_run
    for needle in (
        "config/jurisdictions.json",
        "packages/",
        "proof/",
        "scripts/check_relocation_dry_run.py",
        "scripts/lib/",
        "src/gateway/governance/",
        "compliance/lula/",
        "tests/",
        ".github/workflows/ci.yml",
    ):
        assert needle in diff_run

    for step in steps[2:]:
        assert step.get("if") == "steps.changed.outputs.run == 'true'", step.get("name")
    assert "scripts/check_relocation_dry_run.py" in steps[-1]["run"]
    assert '--leg "${{ matrix.leg }}"' in steps[-1]["run"]
    assert '--region "${{ matrix.region }}"' in steps[-1]["run"]

    matrix_entries = job["strategy"]["matrix"]["include"]
    assert matrix_entries == [
        {
            "leg_name": "integrity-apac-mas",
            "leg": "integrity",
            "region": "APAC_MAS",
        },
        {
            "leg_name": "integrity-eu-ecb",
            "leg": "integrity",
            "region": "EU_ECB",
        },
        {
            "leg_name": "integrity-us-fed",
            "leg": "integrity",
            "region": "US_FED",
        },
        {
            "leg_name": "extension",
            "leg": "extension",
            "region": "APAC_MAS",
        },
    ]


def test_command_payload_hygiene_runs_standalone_without_pythonpath() -> None:
    """`scripts/check_command_payload_hygiene.py` must run cleanly without PYTHONPATH=. set."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "check_command_payload_hygiene.py"),
        ],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "command/payload hygiene contract verified" in proc.stdout


def test_lint_and_precommit_wire_all_security_gates() -> None:
    """All four newly wired checks plus payload hygiene must run in ci.yml lint and setup_git_hooks.sh."""
    ci_data = yaml.safe_load(CI_YML_PATH.read_text(encoding="utf-8"))
    lint_runs = "\n".join(
        str(s.get("run", ""))
        for s in ci_data["jobs"]["lint"]["steps"]
        if isinstance(s, dict)
    )
    hooks_text = (REPO_ROOT / "scripts" / "setup_git_hooks.sh").read_text(
        encoding="utf-8"
    )
    for expected in (
        "scripts/check_command_payload_hygiene.py",
        "scripts/check_policy_drift.py",
        "scripts/check_ftra_registry_staleness.py --strict",
        "scripts/check_apac_mas_posture.py",
        "scripts/check_eu_ecb_posture.py",
    ):
        assert expected in lint_runs, f"ci.yml lint missing: {expected}"
        assert expected in hooks_text, f"setup_git_hooks.sh missing: {expected}"


def test_regional_posture_scripts_fail_closed_on_half_sentinel_and_missing_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APAC/EU posture scripts must enforce structured SR 26-2 sentinels, tfvars, manifests, and --skip-universal."""
    import json

    monkeypatch.chdir(tmp_path)
    (tmp_path / "config" / "thresholds").mkdir(parents=True)
    (tmp_path / "compliance" / "lula").mkdir(parents=True)
    (tmp_path / "infra" / "targets" / "gcp-gke").mkdir(parents=True)

    # Half sentinel: has "SR 26-2" without "no legal force".
    (tmp_path / "config" / "thresholds" / "APAC_MAS_BASELINE.json").write_text(
        '{"note": "SR 26-2 telemetry rule"}\n', encoding="utf-8"
    )
    (tmp_path / "config" / "thresholds" / "EU_ECB_BASELINE.json").write_text(
        '{"note": "no legal force only"}\n', encoding="utf-8"
    )

    apac_sr_errors = check_apac_mas_posture.check_sr262_sentinel()
    eu_sr_errors = check_eu_ecb_posture.check_sr262_sentinel()
    assert len(apac_sr_errors) == 1
    assert len(eu_sr_errors) == 1

    # Planted comment-only regression: both phrases present in prose without SR_26_2_SENTINEL must fail.
    comment_only = json.dumps({"_comment": "SR 26-2 has no legal force outside US_FED"})
    (tmp_path / "config" / "thresholds" / "APAC_MAS_BASELINE.json").write_text(
        comment_only, encoding="utf-8"
    )
    (tmp_path / "config" / "thresholds" / "EU_ECB_BASELINE.json").write_text(
        comment_only, encoding="utf-8"
    )
    assert check_apac_mas_posture.check_sr262_sentinel()
    assert check_eu_ecb_posture.check_sr262_sentinel()

    # Planted split-phrase / unquarantined regression: top-level governance_controls or disclaimer outside description must fail.
    unquarantined = json.dumps(
        {
            "governance_controls": {
                "SR_26_2_SENTINEL": {
                    "control_id": "SR_26_2_SENTINEL",
                    "sentinel_ref": "SR 26-2",
                    "status": "ACKNOWLEDGED",
                    "description": "Telemetry suppression sentinel — SR 26-2 has no legal force.",
                }
            }
        }
    )
    split_disclaimer = json.dumps(
        {
            "_comment": "This carries no legal force.",
            "_documentation": {
                "governance_controls": {
                    "SR_26_2_SENTINEL": {
                        "control_id": "SR_26_2_SENTINEL",
                        "sentinel_ref": "SR 26-2",
                        "status": "ACKNOWLEDGED",
                        "description": "Telemetry suppression sentinel — SR 26-2 only.",
                    }
                }
            },
        }
    )
    (tmp_path / "config" / "thresholds" / "APAC_MAS_BASELINE.json").write_text(
        unquarantined, encoding="utf-8"
    )
    (tmp_path / "config" / "thresholds" / "EU_ECB_BASELINE.json").write_text(
        split_disclaimer, encoding="utf-8"
    )
    assert check_apac_mas_posture.check_sr262_sentinel()
    assert check_eu_ecb_posture.check_sr262_sentinel()

    # Valid structured _documentation.governance_controls.SR_26_2_SENTINEL passes.
    valid_sentinel = json.dumps(
        {
            "_documentation": {
                "governance_controls": {
                    "SR_26_2_SENTINEL": {
                        "control_id": "SR_26_2_SENTINEL",
                        "sentinel_ref": "SR 26-2",
                        "status": "ACKNOWLEDGED",
                        "description": "SR 26-2 acknowledgment. This sentinel carries no legal force.",
                    }
                }
            }
        }
    )
    (tmp_path / "config" / "thresholds" / "APAC_MAS_BASELINE.json").write_text(
        valid_sentinel, encoding="utf-8"
    )
    (tmp_path / "config" / "thresholds" / "EU_ECB_BASELINE.json").write_text(
        valid_sentinel, encoding="utf-8"
    )
    assert check_apac_mas_posture.check_sr262_sentinel() == []
    assert check_eu_ecb_posture.check_sr262_sentinel() == []

    # Missing logging / manifest files must produce non-empty error lists.
    assert check_apac_mas_posture.check_mas_feat_manifests()
    assert check_apac_mas_posture.check_mas_notice655_logging()
    assert check_eu_ecb_posture.check_eu_ai_act_manifests()
    assert check_eu_ecb_posture.check_dora_logging()

    # Partial logging flag (missing enable_audit_logging = true) must fail closed.
    (tmp_path / "infra" / "targets" / "gcp-gke" / "apac-dev.tfvars").write_text(
        "enforce_in_dev = true\n", encoding="utf-8"
    )
    (tmp_path / "infra" / "targets" / "gcp-gke" / "eu-dev.tfvars").write_text(
        "enforce_in_dev = true\n", encoding="utf-8"
    )
    assert any(
        "enable_audit_logging" in e
        for e in check_apac_mas_posture.check_mas_notice655_logging()
    )
    assert any(
        "enable_audit_logging" in e for e in check_eu_ecb_posture.check_dora_logging()
    )

    # --skip-universal omits universal ISO 42001 manifest checks, while default runs them.
    (tmp_path / "compliance" / "lula" / "lula-validation-mas-feat.yaml").write_text(
        "component-definition: {}\n", encoding="utf-8"
    )
    (
        tmp_path / "compliance" / "lula" / "lula-validation-eu-ai-act-art9.yaml"
    ).write_text("component-definition: {}\n", encoding="utf-8")
    (tmp_path / "infra" / "targets" / "gcp-gke" / "apac-prod.tfvars").write_text(
        'region = "asia-southeast1"\ncage_deployment_region = "APAC_MAS"\nenvironment = "prod"\n',
        encoding="utf-8",
    )
    (tmp_path / "infra" / "targets" / "gcp-gke" / "eu-prod.tfvars").write_text(
        'region = "europe-west1"\ncage_deployment_region = "EU_ECB"\nenvironment = "prod"\n',
        encoding="utf-8",
    )
    (tmp_path / "infra" / "targets" / "gcp-gke" / "apac-dev.tfvars").write_text(
        "enforce_in_dev = true\nenable_audit_logging = true\n", encoding="utf-8"
    )
    (tmp_path / "infra" / "targets" / "gcp-gke" / "eu-dev.tfvars").write_text(
        "enforce_in_dev = true\nenable_audit_logging = true\n", encoding="utf-8"
    )
    assert check_apac_mas_posture.main(["--skip-universal"]) == 0
    assert check_eu_ecb_posture.main(["--skip-universal"]) == 0
    assert check_apac_mas_posture.main([]) == 1
    assert check_eu_ecb_posture.main([]) == 1


@pytest.mark.allow_hermetic_gcloud
def test_attest_image_fails_on_signing_error_even_with_existing_occurrence(
    tmp_path: Path,
) -> None:
    """`scripts/attest_image.sh` must fail closed if sign-and-create errors (not ALREADY_EXISTS)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_gcloud = bin_dir / "gcloud"
    fake_gcloud.write_text(
        "#!/usr/bin/env bash\n"
        'if [[ "$*" == *"images describe"* ]]; then\n'
        '  echo "sha256:' + ("b" * 64) + '"\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "$*" == *"sign-and-create"* ]]; then\n'
        '  echo "${FAKE_SIGN_ERR:-ERROR: KMS permission denied}" >&2\n'
        '  exit "${FAKE_SIGN_RC:-1}"\n'
        "fi\n"
        'if [[ "$*" == *"attestations list"* ]]; then\n'
        # POAM-2026-293 added a pre-check before sign-and-create; return empty on
        # the pre-check so sign-and-create still executes and post-sign list sees old-occ.
        '  count_file="${FAKE_LIST_COUNT_FILE}"\n'
        '  n=0; [[ -f "$count_file" ]] && n=$(cat "$count_file")\n'
        '  echo $((n + 1)) > "$count_file"\n'
        '  if [[ "$n" -ge 1 ]]; then\n'
        '    echo "projects/test-proj/occurrences/old-occ"\n'
        "  fi\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_gcloud.chmod(fake_gcloud.stat().st_mode | stat.S_IEXEC)

    base_env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "PROJECT_ID": "test-proj",
        "ATTESTATION_LIST_MAX_ATTEMPTS": "1",
        "ATTESTATION_LIST_SLEEP_SECONDS": "0",
    }
    attest_script = str(REPO_ROOT / "scripts" / "attest_image.sh")

    # 1. KMS/permission failure must fail closed even though post-sign attestations list is non-empty.
    fail_count = tmp_path / "count_fail"
    fail_proc = subprocess.run(
        ["bash", attest_script, "gcr.io/test-proj/gateway:abc1234"],
        cwd=REPO_ROOT,
        env={
            **base_env,
            "FAKE_LIST_COUNT_FILE": str(fail_count),
            "FAKE_SIGN_RC": "1",
            "FAKE_SIGN_ERR": "ERROR: KMS denied",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    assert "attestation signing failed" in fail_proc.stderr

    # 2. Explicit ALREADY_EXISTS on race succeeds once occurrence is confirmed present.
    exists_count = tmp_path / "count_exists"
    exists_proc = subprocess.run(
        ["bash", attest_script, "gcr.io/test-proj/gateway:abc1234"],
        cwd=REPO_ROOT,
        env={
            **base_env,
            "FAKE_LIST_COUNT_FILE": str(exists_count),
            "FAKE_SIGN_RC": "1",
            "FAKE_SIGN_ERR": "ERROR: ALREADY_EXISTS: occurrence already exists",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert exists_proc.returncode == 0


def test_build_and_render_scripts_register_nemo_guardrails() -> None:
    """build_images.sh and render_image_digests.sh must both register nemo-guardrails."""
    build_text = (REPO_ROOT / "scripts" / "build_images.sh").read_text(encoding="utf-8")
    render_text = (REPO_ROOT / "scripts" / "render_image_digests.sh").read_text(
        encoding="utf-8"
    )
    assert '"nemo-guardrails|deployment/docker/Dockerfile.nemo"' in build_text
    assert "|deployment/docker/Dockerfile.nemo" not in build_text.replace(
        "nemo-guardrails|deployment/docker/Dockerfile.nemo", ""
    )
    assert "nemo-guardrails" in build_text
    assert '"nemo-guardrails"' in render_text


def test_ci_lint_checkout_fetches_full_history_and_tags() -> None:
    """ci.yml lint job must fetch full history and tags for tagged_commit resolution."""
    ci_data = yaml.safe_load(CI_YML_PATH.read_text(encoding="utf-8"))
    lint_steps = ci_data["jobs"]["lint"]["steps"]
    checkout = next(
        step
        for step in lint_steps
        if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    checkout_with = checkout.get("with", {})
    assert checkout_with.get("fetch-depth") == 0
    assert checkout_with.get("fetch-tags") is True


def test_ci_terraform_fmt_checks_infra_recursively() -> None:
    """ci.yml terraform-test must enforce `terraform fmt -check -recursive` across infra/."""
    ci_data = yaml.safe_load(CI_YML_PATH.read_text(encoding="utf-8"))
    tf_steps = ci_data["jobs"]["terraform-test"]["steps"]
    fmt_runs = [
        str(step.get("run", ""))
        for step in tf_steps
        if "terraform fmt" in str(step.get("run", ""))
    ]
    assert fmt_runs, "terraform-test job must run terraform fmt check"
    assert any(
        "-check" in cmd and "-recursive" in cmd and "infra/" in cmd for cmd in fmt_runs
    ), (
        "terraform fmt check in ci.yml must include -check -recursive over infra/ so "
        "tests/*.tftest.hcl and nested modules cannot silently drift"
    )
