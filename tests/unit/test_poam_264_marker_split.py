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

"""Regression guards for POAM-2026-264 and POAM-2026-263 marker separation."""

from __future__ import annotations

import ast
import configparser
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from tests.conftest import SELECTION_MARKERS
from tests.fixtures import deployment_region as dr

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _markers_in_expr(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for sub in ast.walk(node):
        if (
            isinstance(sub, ast.Attribute)
            and isinstance(sub.value, ast.Attribute)
            and getattr(sub.value, "attr", None) == "mark"
        ):
            found.add(sub.attr)
    return found


def _module_level_markers(tree: ast.Module) -> set[str]:
    marks: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "pytestmark":
                    marks |= _markers_in_expr(stmt.value)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "pytestmark"
            and stmt.value is not None
        ):
            marks |= _markers_in_expr(stmt.value)
    return marks


def test_selection_markers_match_pytest_ini_and_hook_contract() -> None:
    """SELECTION_MARKERS, pytest.ini, and scripts/setup_git_hooks.sh must stay in sync."""
    assert {"service_integration", "toolchain_integration"} <= SELECTION_MARKERS

    parser = configparser.ConfigParser()
    parser.read(REPO_ROOT / "pytest.ini", encoding="utf-8")
    declared = {
        line.split(":", 1)[0].strip()
        for line in parser["pytest"]["markers"].splitlines()
        if ":" in line and not line.strip().startswith("#")
    }
    assert SELECTION_MARKERS <= declared

    hook_source = (REPO_ROOT / "scripts" / "setup_git_hooks.sh").read_text(
        encoding="utf-8"
    )
    for marker in ("service_integration", "toolchain_integration"):
        assert f'"{marker}"' in hook_source


def test_non_cluster_flags_are_decoupled_from_gke_configmap_lookup() -> None:
    """service_integration and toolchain_integration never require ConfigMap/cage-deployment."""
    for active in (
        "--run-service-integration",
        "--run-toolchain-integration",
        "--run-live-external",
        "--run-partner-integration",
    ):
        cfg = SimpleNamespace(
            getoption=lambda opt, default=False, active=active: opt == active
        )
        assert dr.is_live_run(cfg) is False
        assert (
            dr.resolve_session_region(
                live=dr.is_live_run(cfg),
                namespace="unused",
                env_region="EU_ECB",
            )
            == "US_FED"
        )

    for live_opt in ("--run-integration", "--run-e2e"):
        cfg = SimpleNamespace(
            getoption=lambda opt, default=False, live_opt=live_opt: opt == live_opt
        )
        assert dr.is_live_run(cfg) is True


def test_non_gke_and_toolchain_modules_do_not_carry_integration_marker() -> None:
    """Split modules must use their dedicated non-cluster marker and never `integration`."""
    expected = {
        "tests/integrations/provider_06/test_provider_06_agent_integrity_conformance_live.py": "toolchain_integration",
        "tests/test_trade_governance_rego_live.py": "service_integration",
        "tests/test_redis_eviction_envelope.py": "service_integration",
        "tests/test_langgraph_sdk_local.py": "service_integration",
    }
    for rel, required_marker in expected.items():
        source = (REPO_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)
        all_markers = _markers_in_expr(tree)
        assert required_marker in all_markers, f"{rel} missing {required_marker}"
        assert "integration" not in all_markers, (
            f"{rel} must not retain conflated @pytest.mark.integration"
        )


def test_provider_06_conformance_has_no_requires_node_skipif_escape() -> None:
    """POAM-2026-263: missing Node.js must fail closed under --run-toolchain-integration."""
    rel = "tests/integrations/provider_06/test_provider_06_agent_integrity_conformance_live.py"
    source = (REPO_ROOT / rel).read_text(encoding="utf-8")
    assert "requires_node" not in source
    assert "pytest.mark.skipif" not in source


@pytest.mark.no_cover
def test_no_test_combines_integration_with_incompatible_execution_markers() -> None:
    """Never combine GKE `integration` with `local`, `service_integration`, `toolchain_integration`, or `live_external`."""
    forbidden = frozenset(
        {"local", "service_integration", "toolchain_integration", "live_external"}
    )
    for path in sorted((REPO_ROOT / "tests").rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        mod_marks = _module_level_markers(tree)
        for node in ast.walk(tree):
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and node.name.startswith("test_"):
                fn_marks = mod_marks.copy()
                for dec in node.decorator_list:
                    fn_marks |= _markers_in_expr(dec)
                if "integration" in fn_marks:
                    overlap = sorted(fn_marks & forbidden)
                    assert not overlap, (
                        f"{path.relative_to(REPO_ROOT)}::{node.name} mixes "
                        f"`integration` with {overlap}"
                    )


def test_ci_wires_toolchain_and_service_integration_with_fail_closed_flags() -> None:
    """ci.yml must actively execute toolchain_integration and service_integration with their flags."""
    ci_data = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = ci_data.get("jobs", {})
    assert "toolchain-integration" in jobs
    assert "service-integration" in jobs

    toolchain_runs = "\n".join(
        step.get("run", "") for step in jobs["toolchain-integration"].get("steps", [])
    )
    assert "-m toolchain_integration" in toolchain_runs
    assert "--run-toolchain-integration" in toolchain_runs

    service_runs = "\n".join(
        step.get("run", "") for step in jobs["service-integration"].get("steps", [])
    )
    assert "-m service_integration" in service_runs
    assert "--run-service-integration" in service_runs
