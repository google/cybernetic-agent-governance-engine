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

"""AST bijection gate banning silent test early returns and host-tool skips/fallbacks.

Closure regression guard for: POAM-2026-301

Enforces two structural invariants across ``tests/``:
1. No ``test_*`` function may exit early via a bare ``return`` (``ast.Return(value=None)``)
   outside nested helper definitions unless explicitly justified in ``EXEMPT_BARE_RETURNS``.
2. Checks on required host tools (``helm``, ``opa``, ``lula``, ``jq``, ``bash``, ``zsh``,
   ``terraform``) via ``shutil.which(...)`` may not ``return``, ``pytest.skip``, ``skipif``,
   or silently fall through into synthetic fallback code when missing, unless explicitly
   registered in ``EXEMPT_TOOL_SKIPS`` or ``EXEMPT_TOOL_LOCATOR_HELPERS``.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
TESTS_DIR = REPO_ROOT / "tests"
POAM_DOC_PATH = REPO_ROOT / "docs" / "POAM.md"

_POAM_ID_RE = re.compile(r"^POAM-\d{4}-\d+$")

REQUIRED_HOST_TOOLS: frozenset[str] = frozenset(
    {"helm", "opa", "lula", "jq", "bash", "zsh", "terraform"}
)


@dataclass(frozen=True)
class SilentSkipExemption:
    """Lifecycle-bound exemption classification for bare returns and tool skips."""

    permanence: Literal["permanent", "temporary"]
    poam_ref: str | None
    rationale: str


# Exact bijection of pre-existing bare `return` sites inside `test_*` functions.
# New bare returns are forbidden; rewrite with structured `if/else` assertions or pytest.raises.
EXEMPT_BARE_RETURNS: dict[tuple[str, str], SilentSkipExemption] = {
    (
        "tests/governor/golden/test_golden_verdicts.py",
        "test_golden_verdicts",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Explicit --regen-golden fixture regeneration mode returns after writing expected JSON.",
    ),
    (
        "tests/governor/test_composition_root.py",
        "test_empty_governor_denies_validate_action",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Accepts refusal either via GovernanceError exception or non-ALLOW verdict check below.",
    ),
    (
        "tests/test_jcs_property_invariants.py",
        "test_jcs_key_ordering_invariant",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Hypothesis @given property skips non-dict JSON values outside dict key-ordering scope.",
    ),
    (
        "tests/test_langfuse_smoke.py",
        "test_langfuse_trace_ingestion",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Live Langfuse polling loop returns once v4 events_only ingestion is confirmed.",
    ),
    (
        "tests/test_langgraph_sdk_local.py",
        "test_langgraph_server_connectivity",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Returns after primary /ok health endpoint asserts HTTP 200 (fallback /docs probe below).",
    ),
    (
        "tests/test_oscal_nemo_claims.py",
        "test_pii_component_discloses_its_open_poams",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Asserts closed-POAM gap absence before returning early from open-POAM disclosure checks.",
    ),
    (
        "tests/unit/test_docker_hermetic_guard.py",
        "test_probe_unopted_tmp_docker_stub_blocked_when_enabled",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Child-process probe helper invoked from test_guard_blocks_path_shadowing_tmp_docker_stub_without_explicit_opt_in.",
    ),
    (
        "tests/unit/test_gcloud_hermetic_guard.py",
        "test_probe_unopted_tmp_stub_blocked_when_enabled",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Child-process probe helper invoked from test_guard_blocks_path_shadowing_tmp_stub_without_explicit_opt_in.",
    ),
}

# Exact bijection of pre-existing skip / skipif guards on required host tools.
# Only `.terraform/providers` uninitialized local skips may be permanent (backed
# by unconditional CI terraform-test); missing host-binary skipif guards are temporary debt.
_PERMANENT_TOOL_SKIP_KEYS: frozenset[tuple[str, str, str]] = frozenset(
    {
        (
            "tests/infrastructure/test_gke_database_encryption_workaround.py",
            "test_live_provider_schema_and_validator_when_initialized",
            "terraform",
        )
    }
)

EXEMPT_TOOL_SKIPS: dict[tuple[str, str, str], SilentSkipExemption] = {
    (
        "tests/infrastructure/test_gke_database_encryption_workaround.py",
        "test_live_provider_schema_and_validator_when_initialized",
        "terraform",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Skips locally only when .terraform/providers is uninitialized; run_live_provider_check runs unconditionally in CI terraform-test.",
    ),
    (
        "tests/test_check_pr_mergeable.py",
        "<module>",
        "jq",
    ): SilentSkipExemption(
        permanence="temporary",
        poam_ref="POAM-2026-213",
        rationale="Legacy module-level skipif(JQ is None or BASH is None) silently skips 55 tests when jq is absent; convert to fail-closed assert.",
    ),
    (
        "tests/test_check_pr_mergeable.py",
        "<module>",
        "bash",
    ): SilentSkipExemption(
        permanence="temporary",
        poam_ref="POAM-2026-213",
        rationale="Legacy module-level skipif(JQ is None or BASH is None) silently skips shell script tests when bash is absent; convert to fail-closed assert.",
    ),
    (
        "tests/unit/test_poam_293_attest_image.py",
        "<module>",
        "bash",
    ): SilentSkipExemption(
        permanence="temporary",
        poam_ref="POAM-2026-213",
        rationale="Legacy module-level skipif(BASH is None) silently skips image attestation shell suite when bash is absent; convert to fail-closed assert.",
    ),
}

# Exact bijection of binary-locator helpers whose callers assert fail-closed non-None.
EXEMPT_TOOL_LOCATOR_HELPERS: dict[tuple[str, str, str], SilentSkipExemption] = {
    (
        "tests/integration/test_advisor_proxy_e2e_invariants.py",
        "_resolve_opa_bin",
        "opa",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Returns shutil.which('opa') to _real_opa_uds_sidecar, which calls pytest.fail if None.",
    ),
    (
        "tests/unit/test_control_attribution_parity.py",
        "_find_lula_binary",
        "lula",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Falls back from PATH to ~/.local/bin/lula and returns None; caller asserts lula_bin is not None.",
    ),
    (
        "tests/unit/test_oscal_idle_trace_remarks.py",
        "_find_lula_binary",
        "lula",
    ): SilentSkipExemption(
        permanence="permanent",
        poam_ref=None,
        rationale="Falls back from PATH to ~/.local/bin/lula and returns None; caller asserts lula_bin is not None.",
    ),
}


def _shutil_which_tool(node: ast.AST) -> str | None:
    """Return literal tool name if ``node`` is ``shutil.which('<req_tool>')``."""
    if not isinstance(node, ast.Call):
        return None
    fn = node.func
    if not (
        isinstance(fn, ast.Attribute)
        and fn.attr == "which"
        and isinstance(fn.value, ast.Name)
        and fn.value.id == "shutil"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ):
        return None
    tool = node.args[0].value
    return tool if tool in REQUIRED_HOST_TOOLS else None


def _expr_references_tools(
    expr: ast.AST, tool_vars: dict[str, str]
) -> list[tuple[str, bool]]:
    """Return all ``(tool_name, is_negative_test)`` references inside ``expr``."""
    direct = _shutil_which_tool(expr)
    if direct is not None:
        return [(direct, False)]
    if isinstance(expr, ast.Name) and expr.id in tool_vars:
        return [(tool_vars[expr.id], False)]
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return [
            (t, not neg) for t, neg in _expr_references_tools(expr.operand, tool_vars)
        ]
    if (
        isinstance(expr, ast.Compare)
        and len(expr.ops) == 1
        and len(expr.comparators) == 1
    ):
        lhs = _shutil_which_tool(expr.left) or (
            tool_vars.get(expr.left.id) if isinstance(expr.left, ast.Name) else None
        )
        rhs_none = (
            isinstance(expr.comparators[0], ast.Constant)
            and expr.comparators[0].value is None
        )
        if lhs is not None and rhs_none:
            if isinstance(expr.ops[0], (ast.Is, ast.Eq)):
                return [(lhs, True)]
            if isinstance(expr.ops[0], (ast.IsNot, ast.NotEq)):
                return [(lhs, False)]
    if isinstance(expr, ast.BoolOp):
        found: list[tuple[str, bool]] = []
        for val in expr.values:
            found.extend(_expr_references_tools(val, tool_vars))
        return found
    return []


def _is_pytest_skip_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "skip"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "pytest"
    )


def _is_pytest_fail_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "fail"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "pytest"
    )


def _stmt_block_fails_closed(stmts: list[ast.stmt], tool_var: str | None) -> bool:
    """Return True if a statement block unconditionally fails closed (assert / raise / pytest.fail)."""
    for stmt in stmts:
        if isinstance(stmt, ast.Assert):
            if tool_var is None:
                return True
            if any(
                isinstance(n, ast.Name) and n.id == tool_var
                for n in ast.walk(stmt.test)
            ) or any(_shutil_which_tool(n) is not None for n in ast.walk(stmt.test)):
                return True
        if isinstance(stmt, ast.Raise):
            return True
        if isinstance(stmt, ast.Expr) and _is_pytest_fail_call(stmt.value):
            return True
    return False


def _body_has_skip(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if _is_pytest_skip_call(sub):
                return True
    return False


def _body_has_bare_return(stmts: list[ast.stmt]) -> bool:
    stack = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Return) and node.value is None:
            return True
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt) or isinstance(child, ast.excepthandler):
                stack.append(child)
    return False


def scan_bare_returns_in_source(
    source: str, rel_path: str
) -> list[tuple[str, str, int]]:
    """Return ``(rel_path, qualname, lineno)`` for bare returns directly in ``test_*`` bodies."""
    tree = ast.parse(source, filename=rel_path)
    hits: list[tuple[str, str, int]] = []

    def _walk_scope(stmts: list[ast.stmt], prefix: str = "") -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                cls_prefix = f"{prefix}{stmt.name}."
                _walk_scope(stmt.body, cls_prefix)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name.startswith("test_"):
                    qual = f"{prefix}{stmt.name}"
                    stack = list(stmt.body)
                    while stack:
                        node = stack.pop()
                        if isinstance(
                            node,
                            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
                        ):
                            continue
                        if isinstance(node, ast.Return) and node.value is None:
                            hits.append((rel_path, qual, node.lineno))
                        for child in ast.iter_child_nodes(node):
                            if isinstance(child, (ast.stmt, ast.excepthandler)):
                                stack.append(child)

    _walk_scope(tree.body)
    return hits


def scan_tool_checks_in_source(
    source: str, rel_path: str
) -> tuple[
    list[tuple[str, str, str, int]],
    list[tuple[str, str, str, int]],
    list[tuple[str, str, str, int]],
]:
    """Scan ``shutil.which(<required_tool>)`` checks.

    Returns ``(skips, unclosed_checks, locator_helpers)`` where each entry carries
    ``(rel_path, qualname, tool, lineno)``.
    """
    tree = ast.parse(source, filename=rel_path)
    skips: list[tuple[str, str, str, int]] = []
    unclosed: list[tuple[str, str, str, int]] = []
    helpers: list[tuple[str, str, str, int]] = []

    # Check module-level bindings + pytestmark skipif referencing them.
    mod_tool_vars: dict[str, str] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            for sub in ast.walk(stmt.value):
                tool = _shutil_which_tool(sub)
                if tool is not None:
                    mod_tool_vars[stmt.targets[0].id] = tool
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "skipif"
            and node.args
        ):
            for tool_name, _ in _expr_references_tools(node.args[0], mod_tool_vars):
                skips.append((rel_path, "<module>", tool_name, node.lineno))

    def _is_nullable_locator_return(stmt: ast.stmt) -> bool:
        if not isinstance(stmt, ast.Return) or stmt.value is None:
            return False
        if isinstance(stmt.value, ast.Constant) and stmt.value.value is None:
            return True
        return (
            isinstance(stmt.value, ast.IfExp)
            and isinstance(stmt.value.orelse, ast.Constant)
            and stmt.value.orelse.value is None
        )

    def _inspect_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef, qual: str) -> None:
        local_vars: dict[str, str] = dict(mod_tool_vars)
        direct_calls: list[tuple[str, str | None, int]] = []
        for idx, stmt in enumerate(fn.body):
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                for sub in ast.walk(stmt.value):
                    tool = _shutil_which_tool(sub)
                    if tool is not None:
                        local_vars[stmt.targets[0].id] = tool
                        direct_calls.append((tool, stmt.targets[0].id, stmt.lineno))
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.value is not None
            ):
                for sub in ast.walk(stmt.value):
                    tool = _shutil_which_tool(sub)
                    if tool is not None:
                        local_vars[stmt.target.id] = tool
                        direct_calls.append((tool, stmt.target.id, stmt.lineno))
            else:
                for sub in ast.walk(stmt):
                    tool = _shutil_which_tool(sub)
                    if tool is not None:
                        direct_calls.append((tool, None, stmt.lineno))

            if isinstance(stmt, ast.If):
                for tool_name, is_neg in _expr_references_tools(stmt.test, local_vars):
                    check_body = stmt.body if is_neg else stmt.orelse
                    if _body_has_skip(stmt.body) or _body_has_skip(stmt.orelse):
                        skips.append((rel_path, qual, tool_name, stmt.lineno))
                    elif is_neg:
                        if _body_has_bare_return(
                            stmt.body
                        ) or not _stmt_block_fails_closed(check_body, None):
                            unclosed.append((rel_path, qual, tool_name, stmt.lineno))
                    else:
                        # Positive guard (`if shutil.which(X) is not None:` / `if tool_var:`):
                        # unless an explicit fail-closed assertion/else handles the None path,
                        # falling through silently enables synthetic fallback tests.
                        trailing = fn.body[idx + 1 :]
                        if not (
                            _stmt_block_fails_closed(stmt.orelse, None)
                            or _stmt_block_fails_closed(trailing, None)
                        ):
                            if not qual.startswith("test_") and any(
                                _is_nullable_locator_return(tail_stmt)
                                for tail_stmt in trailing
                            ):
                                helpers.append((rel_path, qual, tool_name, stmt.lineno))
                            else:
                                unclosed.append(
                                    (rel_path, qual, tool_name, stmt.lineno)
                                )

        # Check standalone bare returns returning an unvalidated shutil.which(...) from a helper.
        if (
            not qual.startswith("test_")
            and direct_calls
            and any(
                isinstance(stmt, ast.Return)
                and stmt.value is not None
                and _shutil_which_tool(stmt.value) is not None
                for stmt in fn.body
            )
        ):
            for stmt in fn.body:
                if isinstance(stmt, ast.Return) and stmt.value is not None:
                    tool = _shutil_which_tool(stmt.value)
                    if tool is not None:
                        helpers.append((rel_path, qual, tool, stmt.lineno))

    def _walk_defs(stmts: list[ast.stmt], prefix: str = "") -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                _walk_defs(stmt.body, f"{prefix}{stmt.name}.")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _inspect_fn(stmt, f"{prefix}{stmt.name}")

    _walk_defs(tree.body)
    return skips, unclosed, helpers


def _collect_repo_findings() -> tuple[
    dict[tuple[str, str], list[int]],
    dict[tuple[str, str, str], list[int]],
    list[tuple[str, str, str, int]],
    dict[tuple[str, str, str], list[int]],
]:
    bare_returns: dict[tuple[str, str], list[int]] = {}
    tool_skips: dict[tuple[str, str, str], list[int]] = {}
    unclosed_tools: list[tuple[str, str, str, int]] = []
    tool_helpers: dict[tuple[str, str, str], list[int]] = {}

    for path in sorted(TESTS_DIR.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        src = path.read_text(encoding="utf-8")
        for r_rel, qual, lineno in scan_bare_returns_in_source(src, rel):
            bare_returns.setdefault((r_rel, qual), []).append(lineno)
        skips, unclosed, helpers = scan_tool_checks_in_source(src, rel)
        for s_rel, qual, tool, lineno in skips:
            tool_skips.setdefault((s_rel, qual, tool), []).append(lineno)
        unclosed_tools.extend(unclosed)
        for h_rel, qual, tool, lineno in helpers:
            tool_helpers.setdefault((h_rel, qual, tool), []).append(lineno)

    return bare_returns, tool_skips, unclosed_tools, tool_helpers


def test_no_unexempted_bare_returns_in_tests() -> None:
    """Reject any new bare `return` inside a `test_*` function body (POAM-2026-301)."""
    discovered, _, _, _ = _collect_repo_findings()
    missing = set(discovered) - set(EXEMPT_BARE_RETURNS)
    stale = set(EXEMPT_BARE_RETURNS) - set(discovered)
    assert not missing, (
        "New bare `return` in test_* function (rewrite or justify in EXEMPT_BARE_RETURNS): "
        + ", ".join(f"{k[0]}::{k[1]} (L{discovered[k]})" for k in sorted(missing))
    )
    assert not stale, (
        "Stale entries in EXEMPT_BARE_RETURNS (remove removed/fixed sites): "
        + ", ".join(f"{k[0]}::{k[1]}" for k in sorted(stale))
    )


def test_no_silent_skips_or_fallbacks_on_required_host_tools() -> None:
    """Required host tools must fail closed rather than skip, return early, or fall back."""
    _, skips, unclosed, helpers = _collect_repo_findings()

    assert not unclosed, (
        "Unclosed shutil.which(<required_tool>) check(s) that neither assert fail-closed nor skip cleanly: "
        + ", ".join(f"{r}::{q} ({t} L{ln})" for r, q, t, ln in unclosed)
    )

    missing_skips = set(skips) - set(EXEMPT_TOOL_SKIPS)
    stale_skips = set(EXEMPT_TOOL_SKIPS) - set(skips)
    assert not missing_skips, (
        "New skip/skipif on required host tool (assert binary is not None instead): "
        + ", ".join(
            f"{k[0]}::{k[1]} [{k[2]}] (L{skips[k]})" for k in sorted(missing_skips)
        )
    )
    assert not stale_skips, "Stale entries in EXEMPT_TOOL_SKIPS: " + ", ".join(
        f"{k[0]}::{k[1]} [{k[2]}]" for k in sorted(stale_skips)
    )

    missing_helpers = set(helpers) - set(EXEMPT_TOOL_LOCATOR_HELPERS)
    stale_helpers = set(EXEMPT_TOOL_LOCATOR_HELPERS) - set(helpers)
    assert not missing_helpers, (
        "Unregistered host-tool locator helper returning possibly None: "
        + ", ".join(
            f"{k[0]}::{k[1]} [{k[2]}] (L{helpers[k]})" for k in sorted(missing_helpers)
        )
    )
    assert not stale_helpers, (
        "Stale entries in EXEMPT_TOOL_LOCATOR_HELPERS: "
        + ", ".join(f"{k[0]}::{k[1]} [{k[2]}]" for k in sorted(stale_helpers))
    )


def _load_poam_parser() -> Any:
    script_path = REPO_ROOT / "scripts" / "check_poam_lula_divergence.py"
    spec = importlib.util.spec_from_file_location(
        "check_poam_lula_divergence", script_path
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def validate_exemption_lifecycle(
    bare_returns: dict[tuple[str, str], SilentSkipExemption],
    tool_skips: dict[tuple[str, str, str], SilentSkipExemption],
    tool_helpers: dict[tuple[str, str, str], SilentSkipExemption],
    *,
    poam_path: Path = POAM_DOC_PATH,
    allow_permanent_tool_skips: frozenset[tuple[str, str, str]] = (
        _PERMANENT_TOOL_SKIP_KEYS
    ),
) -> None:
    """Verify every exemption is classified permanent or temporary with an open POA&M."""
    parser = _load_poam_parser()
    rows, parse_errs = parser._parse_primary_poam_text(
        poam_path.read_text(encoding="utf-8"), source_rel=str(poam_path)
    )
    assert not parse_errs, f"Failed parsing {poam_path}: {parse_errs}"
    open_ids = {
        r.finding_id for r in rows if not r.is_detail_section and r.status == "open"
    }
    closed_ids = {
        r.finding_id for r in rows if not r.is_detail_section and r.status == "closed"
    }

    def _check_mapping(
        mapping: dict[Any, SilentSkipExemption], *, is_tool_skip: bool
    ) -> None:
        for key, ex in mapping.items():
            assert len(ex.rationale.strip()) >= 20, f"{key} lacks clear rationale"
            if ex.permanence == "permanent":
                assert ex.poam_ref is None, (
                    f"{key}: permanent exemption must set poam_ref=None"
                )
                if is_tool_skip:
                    assert key in allow_permanent_tool_skips, (
                        f"{key}: missing-tool skipif cannot be marked permanent — cite an Open POAM-YYYY-NNN"
                    )
            elif ex.permanence == "temporary":
                assert ex.poam_ref is not None and _POAM_ID_RE.match(ex.poam_ref), (
                    f"{key}: temporary exemption must set valid poam_ref (got {ex.poam_ref!r})"
                )
                assert ex.poam_ref not in closed_ids, (
                    f"{key}: temporary exemption cites closed {ex.poam_ref!r} — retire this entry"
                )
                assert ex.poam_ref in open_ids, (
                    f"{key}: temporary exemption poam_ref {ex.poam_ref!r} is not an Open Findings row in {poam_path.name}"
                )
            else:
                raise AssertionError(f"{key}: invalid permanence={ex.permanence!r}")

    _check_mapping(bare_returns, is_tool_skip=False)
    _check_mapping(tool_skips, is_tool_skip=True)
    _check_mapping(tool_helpers, is_tool_skip=False)


def test_poam_301_exemption_lifecycle() -> None:
    """Every POAM-2026-301 exemption is permanent-justified or tied to an Open POA&M."""
    validate_exemption_lifecycle(
        EXEMPT_BARE_RETURNS,
        EXEMPT_TOOL_SKIPS,
        EXEMPT_TOOL_LOCATOR_HELPERS,
        poam_path=POAM_DOC_PATH,
    )


def test_locator_helper_callers_fail_closed() -> None:
    """Every helper in EXEMPT_TOOL_LOCATOR_HELPERS has fail-closed caller enforcement."""
    checks = {
        "tests/integration/test_advisor_proxy_e2e_invariants.py": "pytest.fail(\n            \"Native 'opa' binary must be installed",
        "tests/unit/test_control_attribution_parity.py": "assert lula_bin is not None",
        "tests/unit/test_oscal_idle_trace_remarks.py": "assert lula_bin is not None",
    }
    for rel, needle in checks.items():
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert needle in text, f"{rel} missing fail-closed assertion {needle!r}"


def test_self_check_detects_planted_bare_returns_and_tool_bypasses(
    tmp_path: Path,
) -> None:
    """Planted-defect negative tests proving the AST gate refuses all forbidden shapes."""
    bad_bare_return = """\
def test_silent(cond):
    if not cond:
        return
    assert True
"""
    assert len(scan_bare_returns_in_source(bad_bare_return, "synthetic.py")) == 1

    ok_nested_return = """\
def test_with_inner_helper():
    def log_message():
        return
    assert log_message() is None
"""
    assert scan_bare_returns_in_source(ok_nested_return, "synthetic.py") == []

    bad_skip = """\
import pytest, shutil
def test_opa():
    opa_bin = shutil.which("opa")
    if opa_bin is None:
        pytest.skip("missing")
"""
    skips, unclosed, _ = scan_tool_checks_in_source(bad_skip, "synthetic.py")
    assert len(skips) == 1 and skips[0][2] == "opa"
    assert unclosed == []

    bad_fallback = """\
import shutil
def render_chart():
    if shutil.which("helm") is not None:
        return "real"
    return "synthetic-yaml"
"""
    _, unclosed_fb, _ = scan_tool_checks_in_source(bad_fallback, "synthetic.py")
    assert len(unclosed_fb) == 1 and unclosed_fb[0][2] == "helm"

    bad_return_on_missing = """\
import shutil
def test_jq():
    if not shutil.which("jq"):
        return
"""
    _, unclosed_ret, _ = scan_tool_checks_in_source(
        bad_return_on_missing, "synthetic.py"
    )
    assert len(unclosed_ret) == 1 and unclosed_ret[0][2] == "jq"

    ok_assert = """\
import shutil
def render_chart():
    helm_bin = shutil.which("helm")
    assert helm_bin is not None
    return helm_bin
"""
    skips_ok, unclosed_ok, helpers_ok = scan_tool_checks_in_source(
        ok_assert, "synthetic.py"
    )
    assert skips_ok == [] and unclosed_ok == [] and helpers_ok == []

    # Lifecycle binding negative checks: closed/missing/permanent-skipif fail closed
    synthetic_poam = tmp_path / "POAM.md"
    synthetic_poam.write_text(
        """## Open Findings

| ID | Control | Issue | Severity | Target Closure |
|----|---------|-------|----------|----------------|
| POAM-2026-999 | SA-11 | Open synthetic finding | Moderate | 2026-12-31 |

## Closed Findings

| ID | Control | Description | Closed |
|----|---------|-------------|--------|
| POAM-2026-998 | SA-11 | Closed synthetic finding | 2026-12-05 |

### POAM-2026-998: Closed synthetic finding

**Control:** SA-11
**Status:** Closed (2026-12-05)
""",
        encoding="utf-8",
    )
    valid_temp_skip = {
        ("tests/a.py", "<module>", "jq"): SilentSkipExemption(
            permanence="temporary",
            poam_ref="POAM-2026-999",
            rationale="Valid temporary exemption pointing to an open POA&M row.",
        )
    }
    validate_exemption_lifecycle({}, valid_temp_skip, {}, poam_path=synthetic_poam)

    closed_ref_skip = {
        ("tests/a.py", "<module>", "jq"): SilentSkipExemption(
            permanence="temporary",
            poam_ref="POAM-2026-998",
            rationale="Stale temporary exemption citing a closed POA&M row.",
        )
    }
    with pytest.raises(AssertionError, match="closed 'POAM-2026-998'"):
        validate_exemption_lifecycle({}, closed_ref_skip, {}, poam_path=synthetic_poam)

    perm_abuse_skip = {
        ("tests/a.py", "<module>", "jq"): SilentSkipExemption(
            permanence="permanent",
            poam_ref=None,
            rationale="Attempted permanent exemption for a host jq skipif.",
        )
    }
    with pytest.raises(
        AssertionError, match="missing-tool skipif cannot be marked permanent"
    ):
        validate_exemption_lifecycle({}, perm_abuse_skip, {}, poam_path=synthetic_poam)
