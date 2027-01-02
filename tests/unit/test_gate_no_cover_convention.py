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

"""Behavioral AST guard requiring ``@pytest.mark.no_cover`` on full-repo gate tests.

Prevents ``--cov-branch --cov-context=test`` xdist worker timeouts (120s) caused by
coverage CTracer amplification over whole-repo AST, CLI, OSCAL, Lula, Bandit, and
POA&M self-tests. Keyed behaviorally off ``scripts/`` gate entrypoints and whole-tree
AST scanners across all ``tests/**/test_*.py`` files regardless of filename, with a
fallback guard on unclassified ``test_check_*.py`` modules.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local, pytest.mark.no_cover]

REPO_ROOT = Path(__file__).resolve().parents[2]
TESTS_ROOT = REPO_ROOT / "tests"
SCRIPTS_ROOT = REPO_ROOT / "scripts"

# Pure helpers that load one table/manifest or hash one script rather than
# scanning the repository tree.
_NON_SCAN_PREFIXES: tuple[str, ...] = (
    "load_",
    "read_",
    "parse_",
    "compute_",
    "expected_",
    "render_",
    "classify_",
    "build_",
    "_extract_",
    "_read_",
    "_parse_",
    "run_tlc",
    "verify_github_parity",
    "resolve_",
)
_GATE_CALL_VERBS: frozenset[str] = frozenset(
    {
        "main",
        "check",
        "run_check",
        "run_checks",
        "run_gate",
        "violations",
        "sync_violations",
        "import_violations",
        "rule_coverage_violations",
        "internal_contract_violations",
        "release_state_violations",
        "workflow_guard_drift",
        "partner_docs",
    }
)
_GATE_CALL_PREFIXES: tuple[str, ...] = (
    "run_check",
    "run_gate",
    "audit_",
    "scan_",
    "verify_",
    "validate_",
    "discover_",
    "extract_",
    "check_",
    "collect_",
)
_TMP_TOKENS: tuple[str, ...] = (
    "tmp_path",
    "tmp",
    "synth",
    "fake",
    "shadow",
    "_make_fake_repo",
    "_build_valid_synth",
    "_mini_repo",
    "_clone_config_tree",
)
_REDIRECT_TOKENS: tuple[str, ...] = (
    "REPO_ROOT",
    "_ROOT",
    "_DIR",
    "_ARTIFACTS",
    "_REGISTER",
)


@dataclass(frozen=True)
class ConventionViolation:
    """Single missing ``@pytest.mark.no_cover`` violation."""

    rel_path: str
    qualname: str
    line: int
    reason: str

    def format(self) -> str:
        return f"{self.rel_path}:{self.line} ({self.qualname}): {self.reason}"


def _is_gate_verb(name: str) -> bool:
    """Return True when ``name`` looks like a gate/scanner entrypoint rather than a small helper."""
    if name.startswith(_NON_SCAN_PREFIXES):
        return False
    return name in _GATE_CALL_VERBS or name.startswith(_GATE_CALL_PREFIXES)


def _node_has_walk_or_ast_parse(node: ast.AST) -> bool:
    """Fast AST check for file/AST tree traversal inside a function or class."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Attribute):
                if sub.func.attr in ("rglob", "glob", "walk", "parse"):
                    return True
                if (
                    sub.func.attr == "run"
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == "subprocess"
                ):
                    for arg in sub.args:
                        if isinstance(arg, ast.List) and any(
                            isinstance(el, ast.Constant)
                            and el.value in ("git", "bandit", "opa")
                            for el in arg.elts
                        ):
                            return True
            elif isinstance(sub.func, ast.Name) and (
                sub.func.id == "extract_all_oscal_claims"
                or sub.func.id.startswith("discover_")
            ):
                return True
    return False


def _expr_references_names(node: ast.AST, names: set[str]) -> bool:
    """True if ``node`` loads or accesses any identifier in ``names``."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in names:
            return True
    return False


def _index_script_scanners(scripts_root: Path) -> dict[str, set[str]]:
    """Dynamically index repo-scanning entrypoints across every ``scripts/*.py`` module."""
    out: dict[str, set[str]] = {}
    if not scripts_root.is_dir():
        return out

    for path in sorted(scripts_root.glob("*.py")):
        if path.stem == "__init__":
            continue
        try:
            tree = ast.parse(
                path.read_text(encoding="utf-8", errors="replace"),
                filename=str(path),
            )
        except SyntaxError:
            continue

        top_fns: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        top_classes: dict[str, ast.ClassDef] = {}
        repo_default_vars: set[str] = set()

        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                top_fns[stmt.name] = stmt
            elif isinstance(stmt, ast.ClassDef):
                top_classes[stmt.name] = stmt
            elif (
                isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None
            ):
                rhs_has_file_or_repo = (
                    "__file__"
                    in ast.unparse(stmt.value)  # module-level assigns are few and tiny
                    or _expr_references_names(stmt.value, repo_default_vars)
                )
                if rhs_has_file_or_repo:
                    tgts = (
                        stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    )
                    for tgt in tgts:
                        if isinstance(tgt, ast.Name):
                            repo_default_vars.add(tgt.id)

        symbol_nodes: dict[str, ast.AST] = {**top_fns, **top_classes}
        walk_seed: set[str] = set()
        calls_map: dict[str, set[str]] = {n: set() for n in symbol_nodes}

        for sym_name, sym_node in symbol_nodes.items():
            takes_root_default = False
            if isinstance(sym_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = [
                    *sym_node.args.defaults,
                    *(d for d in sym_node.args.kw_defaults if d is not None),
                ]
                takes_root_default = any(
                    isinstance(d, ast.Name) and d.id in repo_default_vars
                    for d in defaults
                )
            if takes_root_default or _node_has_walk_or_ast_parse(sym_node):
                walk_seed.add(sym_name)

            for sub in ast.walk(sym_node):
                if isinstance(sub, ast.Call):
                    if isinstance(sub.func, ast.Name) and sub.func.id in symbol_nodes:
                        calls_map[sym_name].add(sub.func.id)
                    elif isinstance(sub.func, ast.Attribute) and isinstance(
                        sub.func.value, ast.Name
                    ):
                        # e.g. self._helper(...) or ShippingCallGraph(...)
                        if sub.func.attr in top_fns:
                            calls_map[sym_name].add(sub.func.attr)

        reachable = set(walk_seed)
        changed = True
        while changed:
            changed = False
            for sym_name, callees in calls_map.items():
                if sym_name not in reachable and (callees & reachable):
                    reachable.add(sym_name)
                    changed = True

        exposed = {n for n in reachable if n in top_fns and _is_gate_verb(n)}
        if exposed and "main" in top_fns:
            exposed.add("main")
        if exposed:
            out[path.stem] = exposed

    return out


def _expr_has_marker_name(expr: ast.AST, target: str) -> bool:
    """True when decorator or ``pytestmark`` expression references ``target`` marker."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Attribute) and sub.attr == target:
            return True
        if isinstance(sub, ast.Name) and sub.id == target:
            return True
    return False


def _has_no_cover_marker(
    mod_tree: ast.Module,
    cls_node: ast.ClassDef | None,
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    """Return True if ``fn_node`` inherits or declares ``@pytest.mark.no_cover``."""
    if any(_expr_has_marker_name(d, "no_cover") for d in fn_node.decorator_list):
        return True
    if cls_node is not None and any(
        _expr_has_marker_name(d, "no_cover") for d in cls_node.decorator_list
    ):
        return True
    for stmt in mod_tree.body:
        if isinstance(stmt, ast.Assign):
            if any(
                isinstance(t, ast.Name) and t.id == "pytestmark" for t in stmt.targets
            ) and _expr_has_marker_name(stmt.value, "no_cover"):
                return True
    return False


def _is_flag_only_arg_expr(node: ast.AST) -> bool:
    """True when an argument expression is solely CLI flags or boolean/scalar flags."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (bool, int)):
            return True
        if isinstance(node.value, str):
            return node.value.startswith("-")
        return False
    if isinstance(node, ast.List):
        return all(
            isinstance(elt, ast.Constant)
            and isinstance(elt.value, str)
            and elt.value.startswith("-")
            for elt in node.elts
        )
    return False


def _is_fs_walk_call(sub: ast.Call) -> bool:
    """True when AST call traverses a filesystem tree (``Path.rglob`` or ``os.walk``)."""
    if not isinstance(sub.func, ast.Attribute):
        return False
    if sub.func.attr == "rglob":
        return True
    return (
        sub.func.attr == "walk"
        and isinstance(sub.func.value, ast.Name)
        and sub.func.value.id == "os"
    )


def _is_ast_parse_call(sub: ast.Call) -> bool:
    """True when AST call parses Python source via ``ast.parse(...)``."""
    return (
        isinstance(sub.func, ast.Attribute)
        and sub.func.attr == "parse"
        and isinstance(sub.func.value, ast.Name)
        and sub.func.value.id == "ast"
    )


def _detect_in_test_ast_scanners(
    mod_tree: ast.Module,
) -> tuple[set[str], set[str], set[str]]:
    """Find helper functions performing whole-tree filesystem walks and/or AST parses."""
    mod_fns = {
        stmt.name: stmt
        for stmt in mod_tree.body
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    eligible_helpers = {
        name: fn
        for name, fn in mod_fns.items()
        if not name.startswith("test_")
        and not any(tok in name for tok in ("synthetic", "_mini", "_clone", "_repo"))
    }

    rglob_fns: set[str] = set()
    astparse_fns: set[str] = set()
    helper_callees: dict[str, set[str]] = {}
    for name, fn in eligible_helpers.items():
        called: set[str] = set()
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name) and sub.func.id in eligible_helpers:
                    called.add(sub.func.id)
                if _is_fs_walk_call(sub):
                    rglob_fns.add(name)
                elif _is_ast_parse_call(sub):
                    astparse_fns.add(name)
        helper_callees[name] = called

    changed = True
    while changed:
        changed = False
        for name, callees in helper_callees.items():
            if name not in rglob_fns and (callees & rglob_fns):
                rglob_fns.add(name)
                changed = True
            if name not in astparse_fns and (callees & astparse_fns):
                astparse_fns.add(name)
                changed = True

    scanners = rglob_fns & astparse_fns
    return scanners, rglob_fns, astparse_fns


def _module_gate_context(
    mod_tree: ast.Module,
    script_scanners: dict[str, set[str]],
) -> tuple[dict[str, str], dict[str, tuple[str, str]], set[str], dict[str, str]]:
    """Extract scripts imports, dynamic spec loader helpers, and live-repo path variables."""
    gate_mods: dict[str, str] = {}
    gate_fns: dict[str, tuple[str, str]] = {}
    repo_vars: set[str] = set()
    helper_loaders: dict[str, str] = {}

    for stmt in mod_tree.body:
        if isinstance(stmt, ast.FunctionDef):
            stxt = ast.unparse(stmt)
            if "spec_from_file_location" in stxt:
                for stem in script_scanners:
                    if (
                        f"{stem}.py" in stxt
                        or f'"{stem}"' in stxt
                        or f"'{stem}'" in stxt
                    ):
                        helper_loaders[stmt.name] = stem

    for idx, stmt in enumerate(mod_tree.body):
        if isinstance(stmt, ast.ImportFrom) and stmt.module:
            if stmt.module == "scripts":
                for alias in stmt.names:
                    if alias.name in script_scanners:
                        gate_mods[alias.asname or alias.name] = alias.name
            elif stmt.module.startswith("scripts."):
                stem = stmt.module.split(".", 1)[1]
                for alias in stmt.names:
                    local = alias.asname or alias.name
                    if alias.name.startswith("DEFAULT_") or alias.name in (
                        "_REPO_ROOT",
                        "REPO_ROOT",
                        "_SRC_ROOT",
                        "SRC_ROOT",
                    ):
                        repo_vars.add(local)
                    elif stem in script_scanners:
                        gate_fns[local] = (stem, alias.name)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name.startswith("scripts."):
                    stem = alias.name.split(".", 1)[1]
                    if stem in script_scanners:
                        gate_mods[alias.asname or alias.name] = stem
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            rhs = ast.unparse(stmt.value)
            tgts = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names = [t.id for t in tgts if isinstance(t, ast.Name)]
            if "module_from_spec" in rhs:
                ctx = " ".join(
                    ast.unparse(s) for s in mod_tree.body[max(0, idx - 3) : idx + 1]
                )
                for stem in script_scanners:
                    if f"{stem}.py" in ctx or f'"{stem}"' in ctx or f"'{stem}'" in ctx:
                        for name in names:
                            gate_mods[name] = stem
            for hname, hstem in helper_loaders.items():
                if f"{hname}(" in rhs:
                    for name in names:
                        gate_mods[name] = hstem
            if (
                "__file__" in rhs
                or any(rv in rhs for rv in repo_vars)
                or any(f"{gm}." in rhs for gm in gate_mods)
                or "SCANNED_ROOTS" in names
            ):
                for name in names:
                    if not name.startswith(("EXEMPT", "SCRIPT", "_SCRIPT")):
                        repo_vars.add(name)

    return gate_mods, gate_fns, repo_vars, helper_loaders


def _detect_test_gate_reasons(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    script_scanners: dict[str, set[str]],
    in_test_helpers: tuple[set[str], set[str], set[str]],
    gate_mods: dict[str, str],
    gate_fns: dict[str, tuple[str, str]],
    repo_vars: set[str],
    helper_loaders: dict[str, str],
) -> list[str]:
    """Return concrete behavioral reasons if ``fn_node`` invokes a live-repo gate."""
    in_test_scanners, in_test_rglob_fns, in_test_astparse_fns = in_test_helpers
    param_names = {arg.arg for arg in [*fn_node.args.args, *fn_node.args.kwonlyargs]}
    if any("synthetic" in pname for pname in param_names):
        return []

    local_mods = dict(gate_mods)
    local_fns = dict(gate_fns)
    first_redirect_line: int | None = None
    mocked_gate_attrs: set[str] = set()

    for sub in ast.walk(fn_node):
        if (
            isinstance(sub, ast.ImportFrom)
            and sub.module
            and sub.module.startswith("scripts.")
        ):
            stem = sub.module.split(".", 1)[1]
            if stem in script_scanners:
                for alias in sub.names:
                    local_fns[alias.asname or alias.name] = (stem, alias.name)
        elif (
            isinstance(sub, ast.Assign)
            and len(sub.targets) == 1
            and isinstance(sub.targets[0], ast.Name)
        ):
            for hname, hstem in helper_loaders.items():
                if (
                    isinstance(sub.value, ast.Call)
                    and isinstance(sub.value.func, ast.Name)
                    and sub.value.func.id == hname
                ):
                    local_mods[sub.targets[0].id] = hstem
        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if (
                isinstance(sub.func.value, ast.Name)
                and sub.func.value.id == "monkeypatch"
            ):
                if sub.func.attr == "chdir":
                    if first_redirect_line is None or sub.lineno < first_redirect_line:
                        first_redirect_line = sub.lineno
                elif sub.func.attr == "setattr":
                    call_txt = ast.unparse(sub)
                    if any(tok in call_txt for tok in _REDIRECT_TOKENS):
                        if (
                            first_redirect_line is None
                            or sub.lineno < first_redirect_line
                        ):
                            first_redirect_line = sub.lineno
                    if (
                        len(sub.args) >= 2
                        and isinstance(sub.args[1], ast.Constant)
                        and isinstance(sub.args[1].value, str)
                    ):
                        mocked_gate_attrs.add(sub.args[1].value)

    reasons: list[str] = []
    for sub in ast.walk(fn_node):
        if not isinstance(sub, ast.Call):
            continue
        after_redirect = (
            first_redirect_line is not None and sub.lineno > first_redirect_line
        )
        all_args = [*sub.args, *(kw.value for kw in sub.keywords)]
        args_text = " ".join(ast.unparse(a) for a in all_args)
        refs_tmp = any(tok in args_text for tok in _TMP_TOKENS)
        refs_repo = any(rv in args_text for rv in repo_vars) or any(
            f"{gm}.DEFAULT_" in args_text
            or f"{gm}._REPO_ROOT" in args_text
            or f"{gm}.REPO_ROOT" in args_text
            for gm in local_mods
        )
        flag_only = all(_is_flag_only_arg_expr(a) for a in sub.args) and all(
            _is_flag_only_arg_expr(kw.value) for kw in sub.keywords
        )

        stem_fn: tuple[str, str] | None = None
        if (
            isinstance(sub.func, ast.Attribute)
            and isinstance(sub.func.value, ast.Name)
            and sub.func.value.id in local_mods
        ):
            stem_fn = (local_mods[sub.func.value.id], sub.func.attr)
        elif isinstance(sub.func, ast.Name) and sub.func.id in local_fns:
            stem_fn = local_fns[sub.func.id]

        if stem_fn is not None:
            stem, orig_fn = stem_fn
            if (
                orig_fn in script_scanners.get(stem, set())
                and orig_fn not in mocked_gate_attrs
            ):
                if (flag_only and not after_redirect and not mocked_gate_attrs) or (
                    refs_repo and not refs_tmp and "--workdir" not in args_text
                ):
                    reasons.append(f"calls live-repo gate {stem}.{orig_fn}()")
        elif (
            isinstance(sub.func, ast.Attribute)
            and isinstance(sub.func.value, ast.Name)
            and sub.func.value.id == "subprocess"
            and sub.func.attr in ("run", "check_output", "check_call")
        ):
            if (
                ("scripts/check_" in args_text or "bandit" in args_text)
                and not refs_tmp
                and ("SCANNED_ROOTS" in args_text or "scripts/check_" in args_text)
            ):
                reasons.append("subprocesses live-repo gate CLI")
        elif isinstance(sub.func, ast.Name) and sub.func.id in in_test_scanners:
            if (refs_repo or not all_args) and not refs_tmp:
                reasons.append(f"calls whole-tree AST scanner {sub.func.id}()")

    # Also catch inline or split whole-tree filesystem + AST scans inside test_* body.
    has_live_fs_walk = False
    has_ast_parse = False
    live_rglob_called: list[str] = []
    live_astparse_called: list[str] = []
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Call):
            if _is_fs_walk_call(sub):
                call_src = ast.unparse(sub)
                if not any(tok in call_src for tok in _TMP_TOKENS):
                    has_live_fs_walk = True
            elif _is_ast_parse_call(sub):
                has_ast_parse = True
            elif isinstance(sub.func, ast.Name):
                call_args = [*sub.args, *(kw.value for kw in sub.keywords)]
                call_arg_txt = " ".join(ast.unparse(a) for a in call_args)
                refs_tmp = any(tok in call_arg_txt for tok in _TMP_TOKENS)
                refs_repo = any(rv in call_arg_txt for rv in repo_vars)
                if (
                    sub.func.id in in_test_rglob_fns
                    and (refs_repo or not call_args)
                    and not refs_tmp
                ):
                    live_rglob_called.append(sub.func.id)
                if (
                    sub.func.id in in_test_astparse_fns
                    and (refs_repo or not call_args)
                    and not refs_tmp
                ):
                    live_astparse_called.append(sub.func.id)
    if (has_live_fs_walk or live_rglob_called) and (
        has_ast_parse or live_astparse_called
    ):
        split_pair = bool(live_rglob_called and live_astparse_called)
        already_combined = split_pair and bool(
            (set(live_rglob_called) & set(live_astparse_called)) & in_test_scanners
        )
        if not already_combined:
            if split_pair:
                reasons.append(
                    "calls whole-tree AST scanner "
                    f"{live_rglob_called[0]}()+{live_astparse_called[0]}()"
                )
            else:
                reasons.append("performs inline whole-tree filesystem + AST scan")

    return reasons


def validate_gate_no_cover_convention(
    repo_root: Path = REPO_ROOT,
) -> list[ConventionViolation]:
    """Audit all ``tests/**/test_*.py`` for unmarked full-repo gate/scanner self-tests."""
    scripts_root = repo_root / "scripts"
    tests_root = repo_root / "tests"
    if not tests_root.is_dir():
        return []

    script_scanners = _index_script_scanners(scripts_root)
    violations: list[ConventionViolation] = []

    for path in sorted(tests_root.rglob("test_*.py")):
        rel_path = path.relative_to(repo_root).as_posix()
        try:
            mod_tree = ast.parse(
                path.read_text(encoding="utf-8", errors="replace"),
                filename=str(path),
            )
        except SyntaxError:
            continue

        gate_mods, gate_fns, repo_vars, helper_loaders = _module_gate_context(
            mod_tree, script_scanners
        )
        in_test_scanners = _detect_in_test_ast_scanners(mod_tree)

        test_parents: list[
            tuple[ast.ClassDef | None, ast.FunctionDef | ast.AsyncFunctionDef]
        ] = []
        for top in mod_tree.body:
            if isinstance(
                top, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and top.name.startswith("test_"):
                test_parents.append((None, top))
            elif isinstance(top, ast.ClassDef):
                for member in top.body:
                    if isinstance(
                        member, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ) and member.name.startswith("test_"):
                        test_parents.append((top, member))

        file_has_no_cover = False
        file_has_tmp_only_gate_calls = False
        for cls_node, fn_node in test_parents:
            has_nc = _has_no_cover_marker(mod_tree, cls_node, fn_node)
            if has_nc:
                file_has_no_cover = True
            qualname = f"{cls_node.name}.{fn_node.name}" if cls_node else fn_node.name
            reasons = _detect_test_gate_reasons(
                fn_node,
                script_scanners,
                in_test_scanners,
                gate_mods,
                gate_fns,
                repo_vars,
                helper_loaders,
            )
            if reasons and not has_nc:
                violations.append(
                    ConventionViolation(
                        rel_path=rel_path,
                        qualname=qualname,
                        line=fn_node.lineno,
                        reason="; ".join(sorted(set(reasons))),
                    )
                )
            elif not reasons and (gate_mods or gate_fns):
                for sub in ast.walk(fn_node):
                    if isinstance(sub, ast.Call):
                        arg_txt = " ".join(ast.unparse(a) for a in sub.args)
                        if (
                            any(tok in arg_txt for tok in _TMP_TOKENS)
                            or "synthetic" in arg_txt
                        ):
                            file_has_tmp_only_gate_calls = True

        # Fallback: an unclassified test_check_* module touching scripts/ or repo_vars with 0 no_cover tests.
        if (
            path.name.startswith("test_check_")
            and test_parents
            and not file_has_no_cover
            and not file_has_tmp_only_gate_calls
            and not any(v.rel_path == rel_path for v in violations)
            and (gate_mods or gate_fns)
        ):
            violations.append(
                ConventionViolation(
                    rel_path=rel_path,
                    qualname="<module>",
                    line=1,
                    reason=(
                        "unclassified test_check_* module imports scripts/ gates with zero "
                        "@pytest.mark.no_cover tests and no detected synthetic tmp_path fixtures"
                    ),
                )
            )

    return violations


def test_full_repo_gate_tests_carry_no_cover_marker() -> None:
    """Every behavioral full-repo gate/scanner self-test must carry ``@pytest.mark.no_cover``."""
    violations = validate_gate_no_cover_convention(REPO_ROOT)
    assert not violations, (
        "Full-repo gate/scanner self-tests missing @pytest.mark.no_cover:\n"
        + "\n".join(f"  - {v.format()}" for v in violations)
    )


def _write_planted_gate_repo(root: Path, test_rel: str, test_body: str) -> None:
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "check_future_gate.py").write_text(
        "from pathlib import Path\n"
        "DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]\n"
        "def run_check(repo_root: Path = DEFAULT_REPO_ROOT) -> list[str]:\n"
        "    return [str(p) for p in repo_root.rglob('*.py')]\n"
        "def main(argv=None) -> int:\n"
        "    run_check()\n"
        "    return 0\n",
        encoding="utf-8",
    )
    test_file = root / test_rel
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(test_body, encoding="utf-8")


def test_behavioral_guard_catches_arbitrary_filename_without_curated_list(
    tmp_path: Path,
) -> None:
    """A new gate test in PR 5b NOT named ``test_check_*.py`` must still be caught."""
    # Neither filename matches test_check_*; detection relies purely on AST behaviour.
    unmarked = (
        "import pytest\n"
        "from scripts.check_future_gate import DEFAULT_REPO_ROOT, run_check\n\n"
        "def test_future_pr5b_multifile_gate() -> None:\n"
        "    assert run_check(DEFAULT_REPO_ROOT) == []\n"
    )
    _write_planted_gate_repo(tmp_path, "tests/unit/test_pr5b_multi_agent.py", unmarked)
    violations = validate_gate_no_cover_convention(tmp_path)
    assert len(violations) == 1
    assert violations[0].rel_path == "tests/unit/test_pr5b_multi_agent.py"
    assert violations[0].qualname == "test_future_pr5b_multifile_gate"

    marked = unmarked.replace(
        "def test_future_pr5b_multifile_gate",
        "@pytest.mark.no_cover\ndef test_future_pr5b_multifile_gate",
    )
    (tmp_path / "tests/unit/test_pr5b_multi_agent.py").write_text(
        marked, encoding="utf-8"
    )
    assert validate_gate_no_cover_convention(tmp_path) == []


def test_unclassified_test_check_module_fallback_fails_loudly(
    tmp_path: Path,
) -> None:
    """Fallback rejects an unclassified ``test_check_*`` file wrapping ``scripts/`` calls."""
    indirect = (
        "from scripts import check_future_gate\n\n"
        "def _indirect_invoke() -> int:\n"
        "    return check_future_gate.main([])\n\n"
        "def test_indirect_wrapper() -> None:\n"
        "    assert _indirect_invoke() == 0\n"
    )
    _write_planted_gate_repo(
        tmp_path, "tests/unit/test_check_custom_future.py", indirect
    )
    violations = validate_gate_no_cover_convention(tmp_path)
    assert len(violations) == 1
    assert violations[0].rel_path == "tests/unit/test_check_custom_future.py"


def test_conftest_rejects_mixing_covers_and_no_cover() -> None:
    """``_assert_no_cover_covers_disjoint`` must fail closed on conflicting markers."""
    from types import SimpleNamespace

    from tests.conftest import _assert_no_cover_covers_disjoint

    fake_item = SimpleNamespace(
        nodeid="tests/unit/test_conflict.py::test_bad",
        iter_markers=lambda: [
            SimpleNamespace(name="unit"),
            SimpleNamespace(name="covers"),
            SimpleNamespace(name="no_cover"),
        ],
    )
    with pytest.raises(pytest.UsageError, match="PYTEST MARKER CONFLICT"):
        _assert_no_cover_covers_disjoint([fake_item])  # type: ignore[list-item]
