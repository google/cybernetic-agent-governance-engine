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

"""Structural regression guards for POAM-2026-279 integration hygiene."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import yaml

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_ci_workflow_has_no_false_green_integration_job() -> None:
    """ci.yml must never run `pytest -m integration` without `--run-integration`."""
    ci_data = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = ci_data.get("jobs", {})
    for job_name, job_cfg in jobs.items():
        for step in job_cfg.get("steps", []):
            run_cmd = step.get("run", "")
            if "-m integration" in run_cmd and "pytest" in run_cmd:
                assert "--run-integration" in run_cmd, (
                    f"ci.yml job {job_name!r} runs `-m integration` without "
                    "`--run-integration`, which silently skips every integration test."
                )


def test_integration_scripts_avoid_import_time_dotenv_or_http() -> None:
    """Integration/benchmark modules must not call load_dotenv or _backend_reachable at import time."""
    targets = (
        REPO_ROOT / "tests" / "test_langgraph_sdk_local.py",
        REPO_ROOT / "tests" / "test_agent_accuracy.py",
        REPO_ROOT / "tests" / "test_agent_performance.py",
        REPO_ROOT / "tests" / "red_team" / "adversarial_red_team.py",
        REPO_ROOT / "tests" / "red_team" / "run_red_team.py",
    )
    for path in targets:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        top_expr_calls: list[str] = []
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Only check decorators on functions/classes at collection time.
                for dec in stmt.decorator_list:
                    for node in ast.walk(dec):
                        if isinstance(node, ast.Call):
                            fn = node.func
                            top_expr_calls.append(
                                fn.id if isinstance(fn, ast.Name) else fn.attr
                            )
                continue
            if isinstance(stmt, ast.If) and (
                isinstance(stmt.test, ast.Compare)
                and isinstance(stmt.test.left, ast.Name)
                and stmt.test.left.id == "__name__"
            ):
                continue
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call):
                    fn = node.func
                    if isinstance(fn, ast.Name):
                        top_expr_calls.append(fn.id)
                    elif isinstance(fn, ast.Attribute):
                        top_expr_calls.append(fn.attr)

        assert "load_dotenv" not in top_expr_calls, (
            f"{path.relative_to(REPO_ROOT)} calls load_dotenv() at import time"
        )
        assert "_backend_reachable" not in top_expr_calls, (
            f"{path.relative_to(REPO_ROOT)} probes _backend_reachable() during collection"
        )


def test_agent_performance_and_red_team_define_pytest_functions() -> None:
    """CLI test modules must also expose real test_* functions for pytest."""
    for rel in (
        "tests/test_agent_performance.py",
        "tests/red_team/adversarial_red_team.py",
        "tests/red_team/run_red_team.py",
    ):
        path = REPO_ROOT / rel
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        test_fns = [
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
        ]
        assert test_fns, f"{rel} defines no top-level test_* function"


def test_provider_08_live_separates_unkeyed_and_keyed_fria() -> None:
    """provider_08 live test must verify keyed FRIA without swallowing missing keys."""
    source = (
        REPO_ROOT
        / "tests"
        / "integrations"
        / "provider_08"
        / "test_provider_08_live.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    fn_names = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert "test_live_validate_fria_fail_closed_without_key" in fn_names
    assert "test_live_validate_fria_with_key" in fn_names
    assert "FINDING_CODE_ENDPOINT_ERROR not in codes" in source


def test_conftest_has_no_redacted_langfuse_defaults_or_sh_psql() -> None:
    """tests/conftest.py must not hardcode REDACTED Langfuse defaults or sh -c psql."""
    source = (REPO_ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
    assert "REDACTED_LANGFUSE_COMPLIANCE_PK" not in source
    assert "REDACTED_LANGFUSE_COMPLIANCE_SK" not in source
    assert 'f"env {env_vars} psql' not in source
