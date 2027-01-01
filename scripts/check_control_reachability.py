#!/usr/bin/env python3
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

"""Mechanical caller-reachability gate for active controls & closed POA&M rows.

Closes the recurring dead-code closure failure pattern (e.g., POAM-2026-011,
POAM-2026-025, POAM-2026-232) and unwired config-declared controls (e.g.,
BoundingContractEnforcer.validate_instrument()):

  A unit test calling an enforcement function directly proves the function works,
  NOT that production code reaches it.

Checks (pure Python stdlib AST — zero repo imports, zero network):
  1. Manifest check (`--manifest <json>`): every listed active control symbol
     must have >= 1 non-test, non-self caller in shipping code (not just a
     definition, import, docstring, comment, `__all__`, or test file). Also
     flags dead islands where the only caller is another unreachable function
     (e.g., `lookup_broker_order_status` called only by unwired
     `reconcile_unknown_actuations`).
  2. Closed POA&M check (`--scan-poam`): parses `docs/POAM.md` Closed summary
     rows and (optionally) detail sections, extracts backticked callable symbol
     references (`foo()`, `Cls.bar()`), resolves them to concrete (non-Protocol,
     non-abstract, non-test) definitions in shipping code, skips explicitly
     withdrawn/deleted/historical prose clauses, and reports any symbol with
     zero non-test, non-self callers (or dead-island-only callers).

Exit codes:
  0 — all checked symbols are reachable in shipping code
  1 — one or more unreachable symbols / dead islands detected
  2 — CLI, missing file, or syntax error
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import tomllib

# Directories considered shipping Python code when present under repo_root.
DEFAULT_SHIPPING_ROOTS = ("src", "packages", "contrib")
EXCLUDED_DIR_PARTS = frozenset(
    {
        "tests",
        "test",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".git",
        "docs",
        "examples",
        "plans",
    }
)

# Decorators indicating verified runtime server/MCP/worker entry points
# (not dead when lacking direct Python call sites). Class lifecycle hooks
# (@property, Pydantic validators/serializers) are tracked separately and
# only count as live when their enclosing class is instantiated/referenced.
# Note: @staticmethod/@classmethod/@overload/@abstractmethod are NOT entrypoints.
RUNTIME_ENTRYPOINT_DECORATORS = frozenset(
    {
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "options",
        "head",
        "websocket",
        "api_route",
        "route",
        "middleware",
        "exception_handler",
        "on_event",
        "tool",
        "resource",
        "prompt",
        "action",  # NeMo decorator (note: requires separate Colang flow check)
    }
)
FRAMEWORK_DECORATOR_ATTRS = RUNTIME_ENTRYPOINT_DECORATORS
CLASS_HOOK_DECORATOR_ATTRS = frozenset(
    {
        "property",
        "cached_property",
        "field_validator",
        "model_validator",
        "validator",
        "root_validator",
        "field_serializer",
        "model_serializer",
    }
)
LIFECYCLE_DUNDERS = frozenset(
    {
        "__init__",
        "__new__",
        "__post_init__",
        "__call__",
        "__enter__",
        "__aenter__",
    }
)
MAX_REACHABILITY_DEPTH = 64

# Prose cues immediately surrounding a symbol indicating negative/historical
# evidence rather than a live active control claim.
NEGATIVE_CONTEXT_RE = re.compile(
    r"\b("
    r"deleted|removed|retired|replaced\s+by|superseded|withdrawn|"
    r"non-?existent|never\s+existed|no\s+longer\s+exists?|"
    r"dead[- ]code|zero\s+(?:production\s+)?call(?:er)?s?|uncalled|unwired|"
    r"not\s+wired|renamed\s+from|was\s+never\s+called|absent|stub[- ]only"
    r")\b",
    re.IGNORECASE,
)

# Backticked callable reference: `foo()` or `Cls.bar()` (optionally with args).
BACKTICK_CALL_RE = re.compile(
    r"`(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z_][A-Za-z0-9_]*)\([^`\n]*\)`"
)

POAM_ROW_RE = re.compile(r"^\|\s*(POAM-\d{4}-\d{3,})\s*\|\s*[^|]*\|\s*(.*)\|")
POAM_DETAIL_HEADER_RE = re.compile(r"^#{2,4}\s+(POAM-\d{4}-\d{3,})\b")

# Generic stdlib/framework method names too ambiguous to match without a class qualifier.
AMBIGUOUS_METHOD_NAMES = frozenset(
    {
        "get",
        "set",
        "run",
        "call",
        "close",
        "open",
        "read",
        "write",
        "load",
        "save",
        "send",
        "start",
        "stop",
        "reset",
        "clear",
        "check",
        "parse",
        "build",
        "create",
        "update",
        "delete",
        "init",
        "main",
        "apply",
        "pop",
        "items",
        "keys",
        "values",
        "format",
        "execute",
        "validate",
        "verify",
        "handle",
        "process",
        "emit",
        "flush",
        "fetch",
        "query",
        "put",
        "post",
        "patch",
        "head",
        "list",
        "append",
        "extend",
        "encode",
        "decode",
        "strip",
        "split",
        "join",
        "match",
        "search",
        "sub",
        "dump",
        "dumps",
        "loads",
        "info",
        "debug",
        "warning",
        "error",
        "exception",
        "critical",
        "log",
        "sleep",
        "now",
        "utcnow",
        "isoformat",
        "exists",
        "resolve",
        "read_text",
        "write_text",
        "model_dump",
        "model_validate",
        "from_env",
        "to_dict",
        "from_dict",
        "as_dict",
    }
)


FAILING_STATUSES = ("UNREACHABLE", "DEAD_ISLAND", "PARTIAL_ENTRYPOINT")


@dataclass(frozen=True)
class FuncDef:
    symbol_id: str  # relpath::qualname
    relpath: str
    qualname: str  # e.g. "ac_cbrn_keyword_scan" or "BoundingContractEnforcer.validate_instrument"
    name: str
    class_name: str | None
    line: int
    end_line: int
    is_method: bool
    is_protocol_or_abc: bool
    is_abstract_or_stub: bool
    is_framework_entrypoint: bool
    decorators: tuple[str, ...]
    is_class_hook: bool = False


@dataclass(frozen=True)
class CallSite:
    relpath: str
    line: int
    caller_id: str | None  # enclosing FuncDef.symbol_id, or None if module-level
    target_name: str
    qualifier: (
        str | None
    )  # attribute receiver name if known (e.g. "BoundingContractEnforcer")
    kind: str  # "call" or "ref"
    registration_kind: str | None = None


@dataclass
class SymbolResult:
    symbol: str
    source: str  # "manifest:<id>" or "poam:<row_id>"
    status: str  # "REACHABLE" | "UNREACHABLE" | "DEAD_ISLAND" | "PARTIAL_ENTRYPOINT" | "FRAMEWORK_ENTRYPOINT" | "SKIPPED_ABSTRACT" | "UNRESOLVED"
    definitions: list[str] = field(default_factory=list)
    direct_callers: list[str] = field(default_factory=list)
    external_callers: list[str] = field(default_factory=list)
    live_callers: list[str] = field(default_factory=list)
    dead_chain_callers: list[str] = field(default_factory=list)
    covered_entrypoints: list[str] = field(default_factory=list)
    missing_entrypoints: list[str] = field(default_factory=list)
    note: str = ""


def _is_shipping_py(path: Path, repo_root: Path) -> bool:
    if path.suffix != ".py":
        return False
    rel = path.relative_to(repo_root)
    parts = rel.parts
    if any(p in EXCLUDED_DIR_PARTS for p in parts[:-1]):
        return False
    # Exclude test files placed directly inside src/ trees.
    name = path.name
    if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
        return False
    # Under packages/ and contrib/, only include files inside a src/ subtree.
    if parts[0] in ("packages", "contrib") and "src" not in parts[1:]:
        return False
    return True


def _iter_shipping_files(repo_root: Path, roots: tuple[str, ...]) -> list[Path]:
    files: list[Path] = []
    for root_name in roots:
        root_dir = repo_root / root_name
        if not root_dir.is_dir():
            continue
        for p in sorted(root_dir.rglob("*.py")):
            if _is_shipping_py(p, repo_root):
                files.append(p)
    return files


def _decorator_tail(dec: ast.expr) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def _class_is_protocol_or_abc(node: ast.ClassDef) -> bool:
    for base in node.bases:
        tail = ""
        if isinstance(base, ast.Name):
            tail = base.id
        elif isinstance(base, ast.Attribute):
            tail = base.attr
        elif isinstance(base, ast.Subscript):
            val = base.value
            if isinstance(val, ast.Name):
                tail = val.id
            elif isinstance(val, ast.Attribute):
                tail = val.attr
        if tail in ("Protocol", "ABC", "ABCMeta"):
            return True
    return False


def _body_is_abstract_or_stub(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = fn.body
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if not body:
        return True
    if len(body) == 1:
        stmt = body[0]
        if isinstance(stmt, ast.Pass):
            return True
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            return True
        if isinstance(stmt, ast.Raise):
            exc = stmt.exc
            if (
                isinstance(exc, ast.Call)
                and isinstance(exc.func, ast.Name)
                and exc.func.id == "NotImplementedError"
            ):
                return True
            if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
                return True
    return False


def _is_annotation_node(parent: ast.AST | None, field_name: str | None) -> bool:
    if parent is None or field_name is None:
        return False
    if isinstance(parent, ast.arg) and field_name == "annotation":
        return True
    if (
        isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
        and field_name == "returns"
    ):
        return True
    if isinstance(parent, ast.AnnAssign) and field_name == "annotation":
        return True
    return False


def _is_all_assignment(node: ast.AST) -> bool:
    if isinstance(node, ast.Assign):
        return any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
    if isinstance(node, ast.AugAssign):
        return isinstance(node.target, ast.Name) and node.target.id == "__all__"
    return False


def _call_tail(fn: ast.expr, import_aliases: dict[str, str]) -> str:
    if isinstance(fn, ast.Name):
        return import_aliases.get(fn.id, fn.id)
    if isinstance(fn, ast.Attribute):
        return fn.attr
    return ""


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
    ):
        return any(
            isinstance(c, ast.Constant) and c.value == "__main__"
            for c in test.comparators
        )
    return False


def _build_module_map(
    repo_root: Path, py_files: list[Path]
) -> tuple[dict[str, str], dict[str, tuple[str, ...]]]:
    mod_to_rel: dict[str, str] = {}
    rel_pkg_parts: dict[str, tuple[str, ...]] = {}
    for p in py_files:
        rel = str(p.relative_to(repo_root))
        parts = p.relative_to(repo_root).parts
        if parts[0] in ("packages", "contrib") and "src" in parts:
            sub = parts[parts.index("src") + 1 :]
        elif parts[0] == "src":
            sub = parts[1:]
        else:
            sub = parts
        pkg_sub = tuple(sub[:-1])
        rel_pkg_parts[rel] = pkg_sub
        mod = (
            ".".join(pkg_sub)
            if sub[-1] == "__init__.py"
            else ".".join([*pkg_sub, sub[-1][:-3]])
        )
        if mod:
            mod_to_rel[mod] = rel
        if parts[0] == "src":
            full_parts = (
                parts[:-1]
                if parts[-1] == "__init__.py"
                else (*parts[:-1], parts[-1][:-3])
            )
            full_mod = ".".join(full_parts)
            if full_mod:
                mod_to_rel[full_mod] = rel
    return mod_to_rel, rel_pkg_parts


def _discover_pyproject_entrypoints(
    repo_root: Path, mod_to_rel: dict[str, str]
) -> tuple[set[str], set[str]]:
    """Return (symbol_ids, class_ids) declared under [project.scripts] / [project.entry-points]."""
    sym_ids: set[str] = set()
    cls_ids: set[str] = set()
    candidates = [repo_root / "pyproject.toml"]
    pkgs_dir = repo_root / "packages"
    if pkgs_dir.is_dir():
        candidates.extend(sorted(pkgs_dir.glob("*/pyproject.toml")))
    for pp in candidates:
        if not pp.is_file():
            continue
        try:
            data = tomllib.loads(pp.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        proj = data.get("project", {})
        if not isinstance(proj, dict):
            continue
        specs: list[str] = []
        scripts = proj.get("scripts")
        if isinstance(scripts, dict):
            specs.extend(str(v) for v in scripts.values())
        eps = proj.get("entry-points")
        if isinstance(eps, dict):
            for group in eps.values():
                if isinstance(group, dict):
                    specs.extend(str(v) for v in group.values())
        for spec in specs:
            if ":" not in spec:
                continue
            mod, obj = spec.split(":", 1)
            rel = mod_to_rel.get(mod.strip())
            if rel:
                target = obj.strip().split(".")[0]
                sid = f"{rel}::{target}"
                sym_ids.add(sid)
                cls_ids.add(sid)
    return sym_ids, cls_ids


def _format_caller_label(caller_id: str) -> str:
    if caller_id.startswith("<global>:"):
        return f"global {caller_id.split('::', 1)[1]}"
    if caller_id.startswith("<class>:"):
        return f"class {caller_id.split('::', 1)[1]}"
    if caller_id.startswith("<main>:"):
        return "__main__"
    if caller_id.startswith("<module>:"):
        return "module-level"
    if "::" in caller_id:
        return caller_id.split("::", 1)[1]
    return caller_id


def _infer_cls_from_expr(expr: ast.expr, import_aliases: dict[str, str]) -> str | None:
    """Infer an uppercase class name from ``Cls(...)`` or ``Cls.factory(...)``."""
    if not isinstance(expr, ast.Call):
        return None
    fn = expr.func
    if isinstance(fn, ast.Name):
        resolved = import_aliases.get(fn.id, fn.id)
        return resolved if resolved and resolved[0].isupper() else None
    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
        resolved = import_aliases.get(fn.value.id, fn.value.id)
        return resolved if resolved and resolved[0].isupper() else None
    return None


def _mark_deferred_root_expr(expr: ast.expr, out: set[int]) -> None:
    """Record AST node IDs representing deferred callables/factories (not eager args)."""
    if isinstance(expr, ast.Call):
        out.add(id(expr))
        out.add(id(expr.func))
        return
    if isinstance(expr, (ast.Name, ast.Attribute)):
        out.add(id(expr))
        return
    if isinstance(expr, ast.Lambda):
        _mark_deferred_root_expr(expr.body, out)


def _iter_scope_nodes(stmts: list[ast.stmt]) -> list[ast.AST]:
    """Walk AST nodes inside ``stmts`` without descending into nested defs/classes."""
    collected: list[ast.AST] = []
    stack: list[ast.AST] = list(stmts)
    while stack:
        cur = stack.pop()
        collected.append(cur)
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return collected


def _collect_deferred_reg_expr_ids(
    stmts: list[ast.stmt], import_aliases: dict[str, str]
) -> tuple[set[int], bool]:
    """Identify deferred ``background_tasks`` registrations within one function body."""
    deferred: set[int] = set()
    triggers_bg = False
    nodes = _iter_scope_nodes(stmts)
    bg_dict_vars: set[str] = set()

    for cur in nodes:
        if not isinstance(cur, ast.Call):
            continue
        tail = _call_tail(cur.func, import_aliases)
        if tail == "register_background_task":
            triggers_bg = True
            worker_arg = (
                cur.args[1]
                if len(cur.args) >= 2
                else next(
                    (kw.value for kw in cur.keywords if kw.arg == "coro_factory"), None
                )
            )
            if worker_arg is not None:
                _mark_deferred_root_expr(worker_arg, deferred)
        elif tail == "PluginContribution":
            bg_arg = next(
                (kw.value for kw in cur.keywords if kw.arg == "background_tasks"), None
            )
            if bg_arg is not None:
                triggers_bg = True
                if isinstance(bg_arg, ast.Dict):
                    for v in bg_arg.values:
                        _mark_deferred_root_expr(v, deferred)
                elif isinstance(bg_arg, ast.Name):
                    bg_dict_vars.add(bg_arg.id)
                else:
                    _mark_deferred_root_expr(bg_arg, deferred)

    if bg_dict_vars:
        for cur in nodes:
            if isinstance(cur, ast.Assign):
                for tgt in cur.targets:
                    if isinstance(tgt, ast.Name) and tgt.id in bg_dict_vars:
                        if isinstance(cur.value, ast.Dict):
                            for v in cur.value.values:
                                _mark_deferred_root_expr(v, deferred)
                        else:
                            _mark_deferred_root_expr(cur.value, deferred)
                    elif (
                        isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.value, ast.Name)
                        and tgt.value.id in bg_dict_vars
                    ):
                        _mark_deferred_root_expr(cur.value, deferred)
            elif (
                isinstance(cur, ast.AnnAssign)
                and isinstance(cur.target, ast.Name)
                and cur.target.id in bg_dict_vars
                and cur.value is not None
            ):
                if isinstance(cur.value, ast.Dict):
                    for v in cur.value.values:
                        _mark_deferred_root_expr(v, deferred)
                else:
                    _mark_deferred_root_expr(cur.value, deferred)
            elif (
                isinstance(cur, ast.Call)
                and isinstance(cur.func, ast.Attribute)
                and isinstance(cur.func.value, ast.Name)
                and cur.func.value.id in bg_dict_vars
                and cur.func.attr == "update"
            ):
                for arg in cur.args:
                    if isinstance(arg, ast.Dict):
                        for v in arg.values:
                            _mark_deferred_root_expr(v, deferred)
                    else:
                        _mark_deferred_root_expr(arg, deferred)
                for kw in cur.keywords:
                    _mark_deferred_root_expr(kw.value, deferred)

    return deferred, triggers_bg


class _FileIndexer(ast.NodeVisitor):
    """Collect concrete defs, scopes, classes, imports, and call/value refs in one file."""

    def __init__(
        self,
        relpath: str,
        *,
        pkg_sub: tuple[str, ...] = (),
        mod_to_rel: dict[str, str] | None = None,
    ) -> None:
        self.relpath = relpath
        self._pkg_sub = pkg_sub
        self._mod_to_rel = mod_to_rel or {}
        self.defs: list[FuncDef] = []
        self.sites: list[CallSite] = []
        self.import_sources: dict[str, tuple[str, str]] = {}
        self.imported_modules: set[str] = set()
        self.imported_symbols: dict[str, set[str]] = defaultdict(set)
        self.mod_aliases: dict[str, str] = {}
        self.classes: dict[str, tuple[str, tuple[str, ...]]] = {}
        self.server_lifespan_refs: list[tuple[str, str | None]] = []
        self.asgi_root: bool = False
        self.asgi_component_refs: list[tuple[str, str | None]] = []
        self.has_main_guard: bool = False
        self.bg_registrar_callers: set[str] = set()
        self.defined_globals: set[str] = set()
        self._class_stack: list[tuple[str, bool]] = []
        self._fn_stack: list[str] = []
        self._scope_stack: list[str] = [f"<module>:{relpath}"]
        self._in_main_guard: bool = False
        self._local_types_stack: list[dict[str, str]] = [{}]
        self._deferred_ids_stack: list[set[int]] = []
        self._in_annotation_depth = 0
        self._in_all_depth = 0
        self._call_func_ids: set[int] = set()
        self._import_aliases: dict[str, str] = {}
        self._extra_global_links: list[tuple[str, str]] = []

    def _resolve_alias(self, name: str) -> str:
        return self._import_aliases.get(name, name)

    def _current_caller(self) -> str:
        return self._scope_stack[-1]

    def _is_deferred(self, node: ast.AST) -> str | None:
        if self._deferred_ids_stack and id(node) in self._deferred_ids_stack[-1]:
            return "background_tasks"
        return None

    def _resolve_qualifier(self, value: ast.expr) -> str | None:
        if not isinstance(value, ast.Name):
            return None
        name = value.id
        if self._local_types_stack and name in self._local_types_stack[-1]:
            return self._local_types_stack[-1][name]
        return name

    def _update_local_type(self, name: str, value: ast.expr | None) -> None:
        if not self._local_types_stack:
            return
        inferred = (
            _infer_cls_from_expr(value, self._import_aliases)
            if value is not None
            else None
        )
        if inferred is not None:
            self._local_types_stack[-1][name] = inferred
        else:
            self._local_types_stack[-1].pop(name, None)

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        class_name = self._class_stack[-1][0] if self._class_stack else None
        in_proto = self._class_stack[-1][1] if self._class_stack else False
        qualname = f"{class_name}.{node.name}" if class_name else node.name
        symbol_id = f"{self.relpath}::{qualname}"
        decs = tuple(_decorator_tail(d) for d in node.decorator_list)
        is_fw = any(d in RUNTIME_ENTRYPOINT_DECORATORS for d in decs)
        is_hook = any(d in CLASS_HOOK_DECORATOR_ATTRS for d in decs)
        is_stub = (
            _body_is_abstract_or_stub(node)
            or ("abstractmethod" in decs)
            or ("overload" in decs)
        )
        if node.name == "register_background_task":
            self.bg_registrar_callers.add(symbol_id)
        self.defs.append(
            FuncDef(
                symbol_id=symbol_id,
                relpath=self.relpath,
                qualname=qualname,
                name=node.name,
                class_name=class_name,
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                is_method=class_name is not None,
                is_protocol_or_abc=in_proto,
                is_abstract_or_stub=is_stub,
                is_framework_entrypoint=is_fw,
                decorators=decs,
                is_class_hook=is_hook,
            )
        )
        # Visit decorators under the enclosing scope, and attribute default
        # argument expressions to this function itself so dead fn(default=helper)
        # never makes helper look live.
        for d in node.decorator_list:
            self.visit(d)
        self._fn_stack.append(symbol_id)
        self._scope_stack.append(symbol_id)
        self._local_types_stack.append({})
        self._deferred_ids_stack.append(set())
        for d in node.args.defaults:
            self.visit(d)
        for kw_d in node.args.kw_defaults:
            if kw_d is not None:
                self.visit(kw_d)
        self._deferred_ids_stack.pop()
        self._local_types_stack.pop()
        self._scope_stack.pop()
        self._fn_stack.pop()
        # Skip visiting function annotations (type hints aren't calls).
        self._in_annotation_depth += 1
        for arg in (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
            + ([node.args.vararg] if node.args.vararg else [])
            + ([node.args.kwarg] if node.args.kwarg else [])
        ):
            if arg.annotation is not None:
                self.visit(arg.annotation)
        if node.returns is not None:
            self.visit(node.returns)
        self._in_annotation_depth -= 1

        deferred_ids, triggers_bg = _collect_deferred_reg_expr_ids(
            node.body, self._import_aliases
        )
        if triggers_bg:
            self.bg_registrar_callers.add(symbol_id)

        self._fn_stack.append(symbol_id)
        self._scope_stack.append(symbol_id)
        self._local_types_stack.append({})
        self._deferred_ids_stack.append(deferred_ids)
        for stmt in node.body:
            # Skip module/function docstring constants.
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                continue
            self.visit(stmt)
        self._deferred_ids_stack.pop()
        self._local_types_stack.pop()
        self._scope_stack.pop()
        self._fn_stack.pop()

    def visit_If(self, node: ast.If) -> None:
        if (
            _is_main_guard(node)
            and not self._fn_stack
            and not self._class_stack
            and not self._in_main_guard
        ):
            self.has_main_guard = True
            self._in_main_guard = True
            self._scope_stack.append(f"<main>:{self.relpath}")
            self._local_types_stack.append({})
            for s in node.body:
                self.visit(s)
            self._local_types_stack.pop()
            self._scope_stack.pop()
            self._in_main_guard = False
            for s in node.orelse:
                self.visit(s)
            return
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        is_proto = _class_is_protocol_or_abc(node)
        bases: list[str] = []
        for b in node.bases:
            if isinstance(b, ast.Name):
                bases.append(b.id)
            elif isinstance(b, ast.Attribute):
                bases.append(b.attr)
            self.visit(b)
        for d in node.decorator_list:
            self.visit(d)
        cls_key = f"{self.relpath}::{node.name}"
        cls_scope = f"<class>:{cls_key}"
        self.classes[cls_key] = (cls_scope, tuple(bases))
        self._class_stack.append((node.name, is_proto))
        self._scope_stack.append(cls_scope)
        self._local_types_stack.append({})
        for stmt in node.body:
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                continue
            self.visit(stmt)
        self._local_types_stack.pop()
        self._scope_stack.pop()
        self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_fn(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_fn(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.target)
        # Collect uppercase class names referenced inside class field annotations
        # (e.g. `ucas: list[UCAModel]`) so nested Pydantic/dataclass models
        # become live when the enclosing class is live.
        if self._scope_stack and self._scope_stack[-1].startswith("<class>:"):
            for sub in ast.walk(node.annotation):
                if isinstance(sub, ast.Name) and sub.id and sub.id[0].isupper():
                    self.sites.append(
                        CallSite(
                            relpath=self.relpath,
                            line=node.lineno,
                            caller_id=self._current_caller(),
                            target_name=self._resolve_alias(sub.id),
                            qualifier=None,
                            kind="ref",
                            registration_kind=None,
                        )
                    )
        self._in_annotation_depth += 1
        self.visit(node.annotation)
        self._in_annotation_depth -= 1
        if node.value is not None:
            if isinstance(node.target, ast.Name):
                self._update_local_type(node.target.id, node.value)
            if (
                not self._fn_stack
                and not self._class_stack
                and not self._in_main_guard
                and isinstance(node.target, ast.Name)
            ):
                gname = f"<global>:{self.relpath}::{node.target.id}"
                self.defined_globals.add(gname)
                self._scope_stack.append(gname)
                self._local_types_stack.append({})
                self.visit(node.value)
                self._local_types_stack.pop()
                self._scope_stack.pop()
                return
            self.visit(node.value)

    def _extract_target_names(self, targets: list[ast.expr]) -> list[str]:
        names: list[str] = []
        for tgt in targets:
            if isinstance(tgt, ast.Name):
                names.append(tgt.id)
            elif isinstance(tgt, (ast.Tuple, ast.List)):
                names.extend(self._extract_target_names(tgt.elts))
        return names

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_all_assignment(node):
            return
        for tgt in node.targets:
            if isinstance(tgt, ast.Name):
                self._update_local_type(tgt.id, node.value)
        if not self._fn_stack and not self._class_stack and not self._in_main_guard:
            t_names = self._extract_target_names(node.targets)
            is_asgi_app = isinstance(node.value, ast.Call) and _call_tail(
                node.value.func, self._import_aliases
            ) in ("FastAPI", "Starlette", "FastMCP", "APIRouter")
            if t_names and not is_asgi_app:
                primary = f"<global>:{self.relpath}::{t_names[0]}"
                self.defined_globals.add(primary)
                for alias_name in t_names[1:]:
                    g_alias = f"<global>:{self.relpath}::{alias_name}"
                    self.defined_globals.add(g_alias)
                    self._extra_global_links.append((g_alias, primary))
                self._scope_stack.append(primary)
                self._local_types_stack.append({})
                self.visit(node.value)
                self._local_types_stack.pop()
                self._scope_stack.pop()
                return
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if _is_all_assignment(node):
            return
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            cur = a.name
            while cur:
                if cur in self._mod_to_rel:
                    self.imported_modules.add(self._mod_to_rel[cur])
                if "." not in cur:
                    break
                cur = cur.rsplit(".", 1)[0]
            asname = a.asname or a.name.split(".")[0]
            if a.name in self._mod_to_rel:
                self.mod_aliases[asname] = self._mod_to_rel[a.name]
        return

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = node.module or ""
        if node.level > 0:
            keep = max(0, len(self._pkg_sub) - (node.level - 1))
            anchor = self._pkg_sub[:keep]
            base = ".".join([*anchor, base]) if base else ".".join(anchor)
        if base in self._mod_to_rel:
            self.imported_modules.add(self._mod_to_rel[base])
        for alias in node.names:
            if alias.name == "*":
                continue
            cand = f"{base}.{alias.name}" if base else alias.name
            if cand in self._mod_to_rel:
                target_rel = self._mod_to_rel[cand]
                self.imported_modules.add(target_rel)
                self.mod_aliases[alias.asname or alias.name] = target_rel
            elif base:
                self.import_sources[alias.name] = (base, alias.name)
                if base in self._mod_to_rel:
                    self.imported_symbols[alias.asname or alias.name].add(
                        self._mod_to_rel[base]
                    )
                    if alias.asname and alias.asname != alias.name:
                        self.imported_symbols[alias.name].add(self._mod_to_rel[base])
            if alias.asname and alias.asname != alias.name:
                self._import_aliases[alias.asname] = alias.name
        return

    def _has_asgi_framework(self) -> bool:
        if self.asgi_root:
            return True
        if any(
            d.name in ("FastAPI", "Starlette", "FastMCP", "APIRouter")
            for d in self.defs
        ):
            return True
        for mod_name, sym_name in self.import_sources.values():
            if sym_name in ("FastAPI", "Starlette", "FastMCP", "APIRouter"):
                return True
            if mod_name == "fastapi" or mod_name.startswith(
                ("fastapi.", "starlette.", "fastmcp.", "mcp.")
            ):
                return True
        return False

    def _record_asgi_targets(self, fn_name: str, node: ast.Call) -> None:
        if fn_name in ("FastAPI", "Starlette", "FastMCP"):
            self.asgi_root = True
            for kw in node.keywords:
                if kw.arg == "lifespan":
                    if isinstance(kw.value, ast.Name):
                        self.server_lifespan_refs.append(
                            (self._resolve_alias(kw.value.id), None)
                        )
                    elif isinstance(kw.value, ast.Attribute):
                        self.server_lifespan_refs.append(
                            (
                                kw.value.attr,
                                self._resolve_qualifier(kw.value.value),
                            )
                        )
        elif (
            fn_name
            in (
                "add_middleware",
                "mount",
                "include_router",
                "add_exception_handler",
            )
            and self._has_asgi_framework()
        ):
            self.asgi_root = True
            arg_nodes = list(node.args) + [
                kw.value
                for kw in node.keywords
                if kw.arg in ("middleware_class", "app", "router", "handler")
            ]
            for arg in arg_nodes:
                if isinstance(arg, ast.Name):
                    self.asgi_component_refs.append((self._resolve_alias(arg.id), None))
                elif isinstance(arg, ast.Attribute):
                    self.asgi_component_refs.append(
                        (arg.attr, self._resolve_qualifier(arg.value))
                    )

    def visit_Call(self, node: ast.Call) -> None:
        if self._in_annotation_depth == 0:
            fn = node.func
            reg_kind = self._is_deferred(node) or self._is_deferred(fn)
            if isinstance(fn, ast.Name):
                self._call_func_ids.add(id(fn))
                resolved = self._resolve_alias(fn.id)
                self._record_asgi_targets(resolved, node)
                self.sites.append(
                    CallSite(
                        relpath=self.relpath,
                        line=node.lineno,
                        caller_id=self._current_caller(),
                        target_name=resolved,
                        qualifier=None,
                        kind="call",
                        registration_kind=reg_kind,
                    )
                )
            elif isinstance(fn, ast.Attribute):
                self._call_func_ids.add(id(fn))
                qual = self._resolve_qualifier(fn.value)
                self._record_asgi_targets(fn.attr, node)
                self.sites.append(
                    CallSite(
                        relpath=self.relpath,
                        line=node.lineno,
                        caller_id=self._current_caller(),
                        target_name=fn.attr,
                        qualifier=qual,
                        kind="call",
                        registration_kind=reg_kind,
                    )
                )
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if (
            self._in_annotation_depth == 0
            and isinstance(node.ctx, ast.Load)
            and id(node) not in self._call_func_ids
        ):
            self.sites.append(
                CallSite(
                    relpath=self.relpath,
                    line=node.lineno,
                    caller_id=self._current_caller(),
                    target_name=self._resolve_alias(node.id),
                    qualifier=None,
                    kind="ref",
                    registration_kind=self._is_deferred(node),
                )
            )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if (
            self._in_annotation_depth == 0
            and isinstance(node.ctx, ast.Load)
            and id(node) not in self._call_func_ids
        ):
            qual = self._resolve_qualifier(node.value)
            self.sites.append(
                CallSite(
                    relpath=self.relpath,
                    line=node.lineno,
                    caller_id=self._current_caller(),
                    target_name=node.attr,
                    qualifier=qual,
                    kind="ref",
                    registration_kind=self._is_deferred(node),
                )
            )
        self.generic_visit(node)


@dataclass(frozen=True)
class _BgDispatchState:
    start_all_live: bool
    activating: tuple[str, ...]
    covered: tuple[str, ...]
    missing: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.start_all_live and not self.missing


class ShippingCallGraph:
    def __init__(
        self, repo_root: Path, roots: tuple[str, ...] = DEFAULT_SHIPPING_ROOTS
    ) -> None:
        self.repo_root = repo_root
        py_files = _iter_shipping_files(repo_root, roots)
        self.mod_to_rel, self.rel_pkg_parts = _build_module_map(repo_root, py_files)

        self.defs_by_id: dict[str, FuncDef] = {}
        self.defs_by_name: dict[str, list[FuncDef]] = defaultdict(list)
        self.defs_by_qual: dict[str, list[FuncDef]] = defaultdict(list)
        self.defs_by_relpath: dict[str, list[FuncDef]] = defaultdict(list)
        self.sites_by_name: dict[str, list[CallSite]] = defaultdict(list)
        self.sites_by_caller: dict[str | None, list[CallSite]] = defaultdict(list)
        self.file_imports: dict[str, dict[str, tuple[str, str]]] = {}
        self.imported_modules_by_file: dict[str, set[str]] = defaultdict(set)
        self.imported_symbols_by_file: dict[str, dict[str, set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self.mod_aliases_by_file: dict[str, dict[str, str]] = defaultdict(dict)
        self.classes: dict[str, tuple[str, tuple[str, ...]]] = {}
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.asgi_root_files: set[str] = set()
        self.main_files: set[str] = set()
        self.bg_registrar_callers: set[str] = set()
        self.defined_globals: set[str] = set()
        raw_lifespan_refs: list[tuple[str, str, str | None]] = []
        raw_asgi_component_refs: list[tuple[str, str, str | None]] = []
        extra_global_links: list[tuple[str, str]] = []
        self.files_indexed = 0
        self.parse_errors: list[str] = []

        for py_path in py_files:
            rel = str(py_path.relative_to(repo_root))
            try:
                tree = ast.parse(
                    py_path.read_text(encoding="utf-8", errors="replace"), filename=rel
                )
            except SyntaxError as exc:
                self.parse_errors.append(f"{rel}:{exc.lineno}: {exc.msg}")
                continue
            self.files_indexed += 1
            idx = _FileIndexer(
                rel,
                pkg_sub=self.rel_pkg_parts.get(rel, ()),
                mod_to_rel=self.mod_to_rel,
            )
            idx.visit(tree)
            self.file_imports[rel] = idx.import_sources
            self.imported_modules_by_file[rel] = idx.imported_modules
            self.imported_symbols_by_file[rel] = idx.imported_symbols
            self.mod_aliases_by_file[rel] = idx.mod_aliases
            self.classes.update(idx.classes)
            for ck in idx.classes:
                self.classes_by_name[ck.split("::", 1)[1]].append(ck)
            if idx.asgi_root:
                self.asgi_root_files.add(rel)
            if idx.has_main_guard:
                self.main_files.add(rel)
            self.bg_registrar_callers.update(idx.bg_registrar_callers)
            self.defined_globals.update(idx.defined_globals)
            raw_lifespan_refs.extend(
                (rel, name, qual) for name, qual in idx.server_lifespan_refs
            )
            raw_asgi_component_refs.extend(
                (rel, name, qual) for name, qual in idx.asgi_component_refs
            )
            extra_global_links.extend(idx._extra_global_links)
            for d in idx.defs:
                self.defs_by_id[d.symbol_id] = d
                self.defs_by_name[d.name].append(d)
                self.defs_by_qual[d.qualname].append(d)
                self.defs_by_relpath[d.relpath].append(d)
            for s in idx.sites:
                self.sites_by_name[s.target_name].append(s)
                self.sites_by_caller[s.caller_id].append(s)

        self.server_lifespans: list[FuncDef] = []
        seen_ep: set[str] = set()
        for rel, name, qual in raw_lifespan_refs:
            for fd in self._resolve_ref_in_file(rel, name, qual):
                if (
                    fd.symbol_id not in seen_ep
                    and not fd.is_protocol_or_abc
                    and not fd.is_abstract_or_stub
                ):
                    seen_ep.add(fd.symbol_id)
                    self.server_lifespans.append(fd)

        # Build verified runtime entrypoint roots.
        self.runtime_entrypoints: set[str] = set()
        for d in self.defs_by_id.values():
            if (
                d.is_framework_entrypoint
                and "action" not in d.decorators
                and not (d.is_protocol_or_abc or d.is_abstract_or_stub)
            ):
                self.runtime_entrypoints.add(d.symbol_id)
        for sl in self.server_lifespans:
            self.runtime_entrypoints.add(sl.symbol_id)
        pp_syms, pp_clss = _discover_pyproject_entrypoints(repo_root, self.mod_to_rel)
        self.runtime_entrypoints.update(pp_syms)
        for ck in pp_clss:
            if ck in self.classes:
                self.runtime_entrypoints.add(ck)
        for mr in self.main_files:
            self.runtime_entrypoints.add(f"<main>:{mr}")
        for ar in self.asgi_root_files:
            self.runtime_entrypoints.add(f"<module>:{ar}")
        for rel, name, qual in raw_asgi_component_refs:
            for ck in self.classes_by_name.get(name, ()):
                c_rel = ck.split("::", 1)[0]
                if c_rel == rel or c_rel in self.imported_modules_by_file.get(rel, ()):
                    self.runtime_entrypoints.add(ck)
            for fd in self._resolve_ref_in_file(rel, name, qual):
                if not (fd.is_protocol_or_abc or fd.is_abstract_or_stub):
                    self.runtime_entrypoints.add(fd.symbol_id)

        # Build forward call graph edges + deferred RTA edges.
        self._fwd: dict[str, set[str]] = defaultdict(set)
        self._fwd_reg: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._rta_by_caller: dict[str, list[tuple[str, str, str | None]]] = defaultdict(
            list
        )
        self._rta_by_class: dict[str, list[tuple[str, str, str | None]]] = defaultdict(
            list
        )
        for alias_node, primary_node in extra_global_links:
            self._fwd[alias_node].add(primary_node)

        self._build_forward_graph()
        self._live_direct, _ = self._propagate_reach(
            self.runtime_entrypoints, allow_reg=False
        )
        self._live_with_reg, self._hooks_by_node = self._propagate_reach(
            self.runtime_entrypoints, allow_reg=True
        )
        self._without_cache: dict[
            tuple[frozenset[str], bool], tuple[set[str], dict[str, frozenset[str]]]
        ] = {}
        self._bg_dispatch_cache: _BgDispatchState | None = None

    def _add_graph_edge(self, cs: str, reg_kind: str | None, target_id: str) -> None:
        if reg_kind is None:
            self._fwd[cs].add(target_id)
        else:
            self._fwd_reg[cs].append((target_id, reg_kind))

    def _build_forward_graph(self) -> None:
        all_sites = [s for lst in self.sites_by_caller.values() for s in lst]
        for site in all_sites:
            cs = site.caller_id
            if cs is None:
                continue
            src_rel = site.relpath
            tgt = site.target_name
            qual = site.qualifier
            reg_kind = site.registration_kind

            # 1. Explicit module alias qualifier (e.g. `mod.fn()` or `mod.Cls`)
            if qual and qual in self.mod_aliases_by_file.get(src_rel, {}):
                t_rel = self.mod_aliases_by_file[src_rel][qual]
                cand = f"{t_rel}::{tgt}"
                if cand in self.defs_by_id:
                    fd = self.defs_by_id[cand]
                    if not (fd.is_protocol_or_abc or fd.is_abstract_or_stub):
                        self._add_graph_edge(cs, reg_kind, cand)
                g_cand = f"<global>:{t_rel}::{tgt}"
                if g_cand in self.defined_globals:
                    self._add_graph_edge(cs, reg_kind, g_cand)
                if cand in self.classes:
                    self._add_graph_edge(cs, reg_kind, cand)
                continue

            # 2. Module globals in same file or explicitly imported files
            g_local = f"<global>:{src_rel}::{tgt}"
            if g_local in self.defined_globals:
                self._add_graph_edge(cs, reg_kind, g_local)
            for t_rel in self.imported_symbols_by_file.get(src_rel, {}).get(tgt, ()):
                g_imp = f"<global>:{t_rel}::{tgt}"
                if g_imp in self.defined_globals:
                    self._add_graph_edge(cs, reg_kind, g_imp)

            # 3. Class instantiation or class reference
            for ck in self.classes_by_name.get(tgt, ()):
                c_rel = ck.split("::", 1)[0]
                if (
                    c_rel == src_rel
                    or c_rel in self.imported_modules_by_file.get(src_rel, ())
                    or site.kind == "call"
                ):
                    self._add_graph_edge(cs, reg_kind, ck)

            # 4. Function / method targets (respecting same-file & explicit import bindings)
            imp_files = self.imported_symbols_by_file.get(src_rel, {}).get(tgt, set())
            bound_top_defs: list[FuncDef] = []
            if qual is None:
                for t_rel in imp_files:
                    cand_fd = self.defs_by_id.get(f"{t_rel}::{tgt}")
                    if cand_fd is not None and not cand_fd.is_method:
                        bound_top_defs.append(cand_fd)
                same_fd = self.defs_by_id.get(f"{src_rel}::{tgt}")
                if same_fd is not None and not same_fd.is_method and not bound_top_defs:
                    bound_top_defs.append(same_fd)

            candidates = (
                bound_top_defs if bound_top_defs else self.defs_by_name.get(tgt, ())
            )
            for fd in candidates:
                if fd.is_protocol_or_abc or fd.is_abstract_or_stub:
                    continue
                if cs == fd.symbol_id:
                    continue
                if (
                    qual
                    and qual[0].isupper()
                    and fd.class_name
                    and qual != fd.class_name
                ):
                    continue
                if site.kind == "ref" and fd.is_method and qual is None:
                    continue
                if (
                    fd.name in AMBIGUOUS_METHOD_NAMES
                    and fd.class_name
                    and site.kind != "call"
                ):
                    continue
                if not fd.is_method and qual is None and fd.relpath != src_rel:
                    local_same = self.defs_by_id.get(f"{src_rel}::{tgt}")
                    if local_same is not None and not local_same.is_method:
                        continue
                if (fd.name.startswith("_") and not fd.is_method) or fd.name == "main":
                    if not self._can_resolve_in_file(src_rel, fd.relpath, qual):
                        continue
                if fd.is_method and fd.relpath != src_rel:
                    if fd.name.startswith("_") and qual != fd.class_name:
                        if fd.relpath not in self.imported_modules_by_file.get(
                            src_rel, ()
                        ):
                            continue
                    if (
                        (
                            fd.name in AMBIGUOUS_METHOD_NAMES
                            or qual is None
                            or not qual[0].isupper()
                        )
                        and qual != fd.class_name
                        and fd.relpath
                        not in self.imported_modules_by_file.get(src_rel, ())
                    ):
                        if site.kind == "call" and fd.class_name:
                            ckey = f"{fd.relpath}::{fd.class_name}"
                            self._rta_by_caller[cs].append(
                                (ckey, fd.symbol_id, reg_kind)
                            )
                            self._rta_by_class[ckey].append(
                                (cs, fd.symbol_id, reg_kind)
                            )
                        continue
                self._add_graph_edge(cs, reg_kind, fd.symbol_id)

    def _can_resolve_in_file(
        self, src_rel: str, tgt_rel: str, qual: str | None
    ) -> bool:
        if src_rel == tgt_rel:
            return True
        if qual and qual in self.mod_aliases_by_file.get(src_rel, {}):
            return self.mod_aliases_by_file[src_rel][qual] == tgt_rel
        return tgt_rel in self.imported_modules_by_file.get(src_rel, ())

    def _propagate_reach(
        self,
        seeds: set[str],
        *,
        allow_reg: bool = False,
        blocked: set[str] | None = None,
        follow_imports: bool = True,
    ) -> tuple[set[str], dict[str, frozenset[str]]]:
        blocked_set = blocked or set()
        live: set[str] = {s for s in seeds if s not in blocked_set}
        hooks: dict[str, set[str]] = defaultdict(set)
        queue: list[str] = list(live)
        idx = 0

        def _enqueue(node: str, inherited_hooks: set[str] | None = None) -> None:
            if node in blocked_set:
                return
            changed = False
            if inherited_hooks:
                prev = hooks[node]
                if not inherited_hooks.issubset(prev):
                    hooks[node].update(inherited_hooks)
                    changed = True
            if node not in live:
                live.add(node)
                queue.append(node)
            elif changed:
                queue.append(node)

        while idx < len(queue):
            cur = queue[idx]
            idx += 1
            cur_hooks = hooks.get(cur, set())

            # Propagate class lifecycle hooks, dunders, and base classes when class is live.
            if cur in self.classes:
                cls_scope, bases = self.classes[cur]
                c_rel, cls_name = cur.split("::", 1)
                _enqueue(cls_scope, cur_hooks)
                if follow_imports:
                    _enqueue(f"<module>:{c_rel}", cur_hooks)
                for caller_cs, sym_id, reg_kind in self._rta_by_class.get(cur, ()):
                    if reg_kind is not None and not allow_reg:
                        continue
                    if caller_cs in live:
                        nxt_hooks = set(hooks.get(caller_cs, ()))
                        if reg_kind is not None:
                            nxt_hooks.add(reg_kind)
                        _enqueue(sym_id, nxt_hooks)
                for fd in self.defs_by_relpath.get(c_rel, ()):
                    if fd.class_name == cls_name and not (
                        fd.is_protocol_or_abc or fd.is_abstract_or_stub
                    ):
                        if fd.name in LIFECYCLE_DUNDERS or fd.is_class_hook:
                            _enqueue(fd.symbol_id, cur_hooks)
                for b in bases:
                    for b_ck in self.classes_by_name.get(b, ()):
                        _enqueue(b_ck, cur_hooks)

            # Activate RTA edges awaiting this caller.
            for ckey, sym_id, reg_kind in self._rta_by_caller.get(cur, ()):
                if reg_kind is not None and not allow_reg:
                    continue
                if ckey in live:
                    nxt_hooks = set(cur_hooks)
                    if reg_kind is not None:
                        nxt_hooks.add(reg_kind)
                    _enqueue(sym_id, nxt_hooks)

            # Propagate static imports from live modules / live functions.
            if follow_imports:
                rel_owner: str | None = None
                if cur.startswith(("<module>:", "<main>:")):
                    rel_owner = cur.split(":", 1)[1]
                elif cur in self.defs_by_id:
                    rel_owner = self.defs_by_id[cur].relpath
                if rel_owner is not None:
                    for imp_rel in self.imported_modules_by_file.get(rel_owner, ()):
                        _enqueue(f"<module>:{imp_rel}", cur_hooks)

            for nxt in self._fwd.get(cur, ()):
                _enqueue(nxt, cur_hooks)

            if allow_reg:
                for nxt, reg_kind in self._fwd_reg.get(cur, ()):
                    _enqueue(nxt, cur_hooks | {reg_kind})

        frozen_hooks = {k: frozenset(v) for k, v in hooks.items() if v}
        return live, frozen_hooks

    def _module_defs(self, mod_path: str, name: str) -> list[FuncDef]:
        rel_mod = mod_path.replace(".", "/")
        candidates = (
            f"{rel_mod}.py",
            f"{rel_mod}/__init__.py",
            f"src/{rel_mod}.py",
            f"src/{rel_mod}/__init__.py",
        )
        for cand in candidates:
            if cand in self.defs_by_relpath:
                matches = [d for d in self.defs_by_relpath[cand] if d.name == name]
                if matches:
                    return matches
        return []

    def _resolve_ref_in_file(
        self, relpath: str, name: str, qual: str | None
    ) -> list[FuncDef]:
        if qual and qual in self.mod_aliases_by_file.get(relpath, {}):
            t_rel = self.mod_aliases_by_file[relpath][qual]
            fd = self.defs_by_id.get(f"{t_rel}::{name}")
            if fd is not None:
                return [fd]
        if qual is None:
            same = self.defs_by_id.get(f"{relpath}::{name}")
            if same is not None:
                return [same]
        imp = self.file_imports.get(relpath, {}).get(name)
        if imp is not None:
            mod_defs = self._module_defs(imp[0], imp[1])
            if mod_defs:
                return mod_defs
        matches = self.defs_by_name.get(name, [])
        if qual and qual[0].isupper():
            filtered = [d for d in matches if d.class_name == qual]
            if filtered:
                return filtered
        if qual is not None or name in AMBIGUOUS_METHOD_NAMES:
            return []
        return matches

    def _resolve_callee_defs(
        self, caller_relpath: str, site: CallSite
    ) -> list[FuncDef]:
        if site.qualifier and site.qualifier in self.mod_aliases_by_file.get(
            caller_relpath, {}
        ):
            t_rel = self.mod_aliases_by_file[caller_relpath][site.qualifier]
            fd = self.defs_by_id.get(f"{t_rel}::{site.target_name}")
            if fd is not None:
                return [fd]
        imp = self.file_imports.get(caller_relpath, {}).get(site.target_name)
        if imp is not None and site.qualifier is None:
            mod_defs = self._module_defs(imp[0], imp[1])
            if mod_defs:
                return mod_defs
        if site.qualifier is None:
            same = self.defs_by_id.get(f"{caller_relpath}::{site.target_name}")
            if same is not None:
                return [same]
        candidates = self.defs_by_name.get(site.target_name, [])
        if not candidates:
            return []
        if site.qualifier and site.qualifier[0].isupper():
            return [d for d in candidates if d.class_name == site.qualifier]
        if site.target_name in AMBIGUOUS_METHOD_NAMES and any(
            d.is_method for d in candidates
        ):
            return []
        if site.kind == "ref" and site.qualifier is None:
            return [d for d in candidates if not d.is_method]
        return candidates

    def _forward_reachable(self, entry_id: str) -> set[str]:
        reach, _ = self._propagate_reach(
            {entry_id}, allow_reg=False, follow_imports=False
        )
        return reach

    def _background_task_dispatch_state(self) -> _BgDispatchState:
        if self._bg_dispatch_cache is not None:
            return self._bg_dispatch_cache
        reg_files = {
            d.relpath
            for d in self.defs_by_name.get("register_background_task", [])
            if not (d.is_protocol_or_abc or d.is_abstract_or_stub)
        }
        start_defs = [
            d
            for d in self.defs_by_name.get("start_all", [])
            if not (d.is_protocol_or_abc or d.is_abstract_or_stub)
        ]
        if reg_files:
            preferred = [d for d in start_defs if d.relpath in reg_files]
            if preferred:
                start_defs = preferred
        start_ids = {d.symbol_id for d in start_defs}

        start_all_live = False
        for sd in start_defs:
            if sd.symbol_id in self._live_direct:
                start_all_live = True
                break
            for s in self._matching_sites(sd):
                if s.registration_kind is not None or s.caller_id is None:
                    continue
                live, _ = self._is_caller_live(
                    s.caller_id, {sd.symbol_id}, allow_reg=False
                )
                if live:
                    start_all_live = True
                    break
            if start_all_live:
                break

        activating: list[str] = []
        covered: list[str] = []
        missing: list[str] = []
        for ep in sorted(self.server_lifespans, key=lambda d: d.symbol_id):
            reach = self._forward_reachable(ep.symbol_id)
            if reach & self.bg_registrar_callers:
                activating.append(ep.symbol_id)
                if reach & start_ids:
                    covered.append(ep.symbol_id)
                else:
                    missing.append(ep.symbol_id)

        state = _BgDispatchState(
            start_all_live=start_all_live,
            activating=tuple(activating),
            covered=tuple(covered),
            missing=tuple(missing),
        )
        self._bg_dispatch_cache = state
        return state

    def resolve_defs(self, symbol: str) -> list[FuncDef]:
        """Resolve 'file::qual', 'Class.method', or bare 'func_name'."""
        if "::" in symbol:
            return [self.defs_by_id[symbol]] if symbol in self.defs_by_id else []
        if "." in symbol:
            matches = self.defs_by_qual.get(symbol, [])
            if matches:
                return matches
            tail = symbol.rsplit(".", 1)[-1]
            return self.defs_by_name.get(tail, [])
        return self.defs_by_name.get(symbol, [])

    def _matching_sites(
        self, fd: FuncDef, require_qualifier_for_common: bool = True
    ) -> list[CallSite]:
        sites = self.sites_by_name.get(fd.name, [])
        out: list[CallSite] = []
        for s in sites:
            # Exclude self-recursion / references inside the function's own body.
            if s.caller_id == fd.symbol_id:
                continue
            # If the site explicitly qualifies with a module alias, require module match.
            if s.qualifier and s.qualifier in self.mod_aliases_by_file.get(
                s.relpath, {}
            ):
                if self.mod_aliases_by_file[s.relpath][s.qualifier] != fd.relpath:
                    continue
            # If the site explicitly qualifies with a capitalized class name, require match.
            if (
                s.qualifier
                and s.qualifier[0].isupper()
                and fd.class_name
                and s.qualifier != fd.class_name
            ):
                continue
            # For value refs ('ref'), ignore bare variable loads that match a method
            # name (e.g., local var named `reason`) unless qualified or matching a
            # top-level function name.
            if s.kind == "ref" and fd.is_method and s.qualifier is None:
                continue
            if (
                require_qualifier_for_common
                and fd.name in AMBIGUOUS_METHOD_NAMES
                and fd.class_name
            ):
                # Avoid attributing unrelated `.validate()` / `.check()` calls to fd.
                if s.kind != "call":
                    continue
            # Block unrelated cross-file collisions for top-level private helpers / main().
            if (fd.name.startswith("_") and not fd.is_method) or fd.name == "main":
                if not self._can_resolve_in_file(s.relpath, fd.relpath, s.qualifier):
                    continue
            # Block cross-file private method collisions without class qualifier or import.
            if (
                fd.is_method
                and fd.relpath != s.relpath
                and fd.name.startswith("_")
                and s.qualifier != fd.class_name
                and fd.relpath not in self.imported_modules_by_file.get(s.relpath, ())
            ):
                continue
            out.append(s)
        return out

    def check_symbol(
        self, symbol: str, source: str, *, _visited: set[str] | None = None
    ) -> SymbolResult:
        res = SymbolResult(symbol=symbol, source=source, status="UNRESOLVED")
        defs = self.resolve_defs(symbol)
        if not defs:
            res.note = "No matching definition found under shipping roots"
            return res

        # If every definition is a Protocol/ABC/abstract stub, skip mechanically.
        concrete = [
            d for d in defs if not (d.is_protocol_or_abc or d.is_abstract_or_stub)
        ]
        res.definitions = [f"{d.relpath}:{d.line} ({d.qualname})" for d in defs]
        if not concrete:
            res.status = "SKIPPED_ABSTRACT"
            res.note = "Protocol/ABC/abstract stub only"
            return res

        # Only verified runtime server/MCP/worker entrypoints or declared script/lifespan
        # entrypoints count as FRAMEWORK_ENTRYPOINT immediately; class lifecycle hooks
        # (@property, @field_validator, etc.) require their enclosing class to be live.
        fw_defs = [
            d
            for d in concrete
            if (d.is_framework_entrypoint and "action" not in d.decorators)
            or d.symbol_id in self.runtime_entrypoints
        ]
        if fw_defs:
            res.status = "FRAMEWORK_ENTRYPOINT"
            decs = ", ".join(fw_defs[0].decorators) or "runtime entrypoint"
            res.note = f"Framework-dispatched ({decs})"
            return res

        def_files = {d.relpath for d in concrete}
        direct_sites: list[CallSite] = []
        external_sites: list[CallSite] = []
        for d in concrete:
            for s in self._matching_sites(d):
                direct_sites.append(s)
                if s.relpath not in def_files:
                    external_sites.append(s)

        res.direct_callers = sorted(
            {f"{s.relpath}:{s.line} ({s.kind})" for s in direct_sites}
        )
        res.external_callers = sorted(
            {f"{s.relpath}:{s.line} ({s.kind})" for s in external_sites}
        )

        # Class lifecycle hooks (@property, @model_validator, etc.) are invoked dynamically
        # when their enclosing class is instantiated/validated in live runtime code.
        live_hook_defs = [
            d
            for d in concrete
            if (d.is_class_hook or d.name in LIFECYCLE_DUNDERS)
            and d.symbol_id in self._live_direct
        ]
        if not direct_sites and not live_hook_defs:
            res.status = "UNREACHABLE"
            res.note = "Zero non-test, non-self call/ref sites in shipping code"
            return res

        # Check transitive reachability: first via direct (non-deferred) callers;
        # only if none exist, allow deferred registration edges (e.g. background_tasks)
        # and verify all activating server entrypoints dispatch start_all().
        visited = set() if _visited is None else set(_visited)
        visited.update(d.symbol_id for d in concrete)

        live: list[str] = [
            f"{d.relpath}:{d.line} (class hook on {d.class_name})"
            for d in live_hook_defs
        ]
        dead_chain: list[str] = []
        for s in direct_sites:
            if s.registration_kind is not None or s.caller_id is None:
                continue
            caller_live, _ = self._is_caller_live(s.caller_id, visited, allow_reg=False)
            label = f"{s.relpath}:{s.line} (in {_format_caller_label(s.caller_id)})"
            if caller_live:
                live.append(label)
            else:
                dead_chain.append(label)

        if live:
            res.live_callers = sorted(set(live))
            res.dead_chain_callers = sorted(set(dead_chain))
            res.status = "REACHABLE"
            return res

        hook_live: list[str] = []
        hook_kinds: set[str] = set()
        hook_dead: list[str] = list(dead_chain)
        for s in direct_sites:
            if s.caller_id is None:
                continue
            ok, hooks = self._is_caller_live(s.caller_id, visited, allow_reg=True)
            if s.registration_kind is not None:
                hooks = hooks | {s.registration_kind}
            label = f"{s.relpath}:{s.line} (in {_format_caller_label(s.caller_id)})"
            if ok and hooks:
                hook_kinds.update(hooks)
                hook_live.append(label)
            elif not ok:
                hook_dead.append(label)

        if hook_live and "background_tasks" in hook_kinds:
            bg = self._background_task_dispatch_state()
            res.covered_entrypoints = list(bg.covered)
            res.missing_entrypoints = list(bg.missing)
            if bg.ok:
                hook_live_set = set(hook_live)
                res.live_callers = sorted(hook_live_set)
                res.dead_chain_callers = sorted(set(hook_dead) - hook_live_set)
                res.status = "REACHABLE"
                if bg.covered:
                    res.note = (
                        f"Dispatched via background_tasks -> start_all() across "
                        f"{len(bg.covered)} activating server entrypoint(s)"
                    )
                return res
            if bg.missing and bg.covered:
                res.dead_chain_callers = sorted(
                    set(
                        hook_live + [f"{ep} (missing start_all())" for ep in bg.missing]
                    )
                )
                res.status = "PARTIAL_ENTRYPOINT"
                res.note = (
                    f"Registered via background_tasks across {len(bg.activating)} "
                    f"server entrypoints; started in {', '.join(bg.covered)} "
                    f"but missing start_all() in: {', '.join(bg.missing)}"
                )
                return res
            res.dead_chain_callers = sorted(set(hook_live + hook_dead))
            res.status = "DEAD_ISLAND"
            res.note = (
                f"Registered via background_tasks, but missing start_all() in: "
                f"{', '.join(bg.missing)}"
                if bg.missing
                else "Registered via background_tasks, but start_all() has zero live callers"
            )
            return res

        res.dead_chain_callers = sorted(set(dead_chain))
        res.status = "DEAD_ISLAND"
        res.note = "All shipping callers are themselves unreachable (dead call island)"
        return res

    def _is_caller_live(
        self,
        caller_id: str,
        visited: set[str],
        depth: int = 0,
        *,
        allow_reg: bool = False,
    ) -> tuple[bool, frozenset[str]]:
        if depth > MAX_REACHABILITY_DEPTH or caller_id in visited:
            return False, frozenset()
        live_pool = self._live_with_reg if allow_reg else self._live_direct
        if caller_id not in live_pool:
            return False, frozenset()
        relevant_blocked = frozenset(visited & live_pool)
        if not relevant_blocked:
            hooks = (
                self._hooks_by_node.get(caller_id, frozenset())
                if allow_reg
                else frozenset()
            )
            return True, hooks
        cache_key = (relevant_blocked, allow_reg)
        cached = self._without_cache.get(cache_key)
        if cached is None:
            cached = self._propagate_reach(
                self.runtime_entrypoints,
                allow_reg=allow_reg,
                blocked=set(relevant_blocked),
            )
            self._without_cache[cache_key] = cached
        sub_live, sub_hooks = cached
        if caller_id not in sub_live:
            return False, frozenset()
        return True, sub_hooks.get(caller_id, frozenset()) if allow_reg else frozenset()


def _extract_poam_closed_symbols(
    poam_path: Path, *, include_details: bool = True
) -> list[tuple[str, str]]:
    """Return (poam_id, symbol_name) from Closed summary rows and (optionally) their detail sections."""
    text = poam_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    in_closed = False
    closed_ids: set[str] = set()
    hits: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _scan_fragment(row_id: str, fragment: str) -> None:
        for cm in BACKTICK_CALL_RE.finditer(fragment):
            sym = cm.group(1)
            if sym in AMBIGUOUS_METHOD_NAMES or len(sym) < 4:
                continue
            if sym.startswith("__") and sym.endswith("__"):
                continue
            lo = max(0, cm.start() - 45)
            hi = min(len(fragment), cm.end() + 45)
            if NEGATIVE_CONTEXT_RE.search(fragment[lo:hi]):
                continue
            key = (row_id, sym)
            if key not in seen:
                seen.add(key)
                hits.append(key)

    for line in lines:
        if line.startswith("## "):
            in_closed = line.startswith("## Closed")
            continue
        if not in_closed or not line.startswith("| POAM-"):
            continue
        m = POAM_ROW_RE.match(line)
        if not m:
            continue
        row_id, desc = m.group(1), m.group(2)
        closed_ids.add(row_id)
        _scan_fragment(row_id, desc)

    if include_details and closed_ids:
        cur_id: str | None = None
        for line in lines:
            if line.startswith("## "):
                cur_id = None
                continue
            hm = POAM_DETAIL_HEADER_RE.match(line)
            if hm:
                rid = hm.group(1)
                cur_id = rid if rid in closed_ids else None
                continue
            if cur_id is not None:
                # Skip lines that explicitly discuss negative/withdrawn/unwired state.
                if NEGATIVE_CONTEXT_RE.search(line):
                    continue
                _scan_fragment(cur_id, line)
    return hits


def run_gate(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
    scan_poam: bool = False,
    symbols: list[str] | None = None,
    shipping_roots: tuple[str, ...] = DEFAULT_SHIPPING_ROOTS,
) -> dict[str, Any]:
    graph = ShippingCallGraph(repo_root, shipping_roots)
    results: list[SymbolResult] = []

    for sym in symbols or []:
        results.append(graph.check_symbol(sym, source="cli"))

    if manifest_path is not None:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = (
            manifest.get("controls", manifest)
            if isinstance(manifest, dict)
            else manifest
        )
        for entry in entries:
            cid = str(entry.get("id") or entry.get("control") or "manifest")
            sym = str(entry["symbol"])
            expect_reachable = bool(entry.get("expect_reachable", True))
            r = graph.check_symbol(sym, source=f"manifest:{cid}")
            if not expect_reachable:
                r.note = (r.note + " [expected_unreachable]").strip()
            results.append(r)

    if scan_poam:
        poam_path = repo_root / "docs" / "POAM.md"
        if not poam_path.is_file():
            raise FileNotFoundError(f"POA&M tracker not found: {poam_path}")
        for row_id, sym in _extract_poam_closed_symbols(poam_path):
            r = graph.check_symbol(sym, source=f"poam:{row_id}")
            # Skip prose references that don't resolve to a shipping Python def (e.g. OPA/TF/JS/test helpers).
            if r.status == "UNRESOLVED":
                continue
            results.append(r)

    failing = [r for r in results if r.status in FAILING_STATUSES]
    return {
        "repo_root": str(repo_root),
        "files_indexed": graph.files_indexed,
        "parse_errors": graph.parse_errors,
        "checked_count": len(results),
        "failing_count": len(failing),
        "results": [asdict(r) for r in results],
    }


def _load_allowlist(path: Path | None) -> dict[str, str]:
    """Return {symbol: reason} for explicitly allowlisted non-control entries."""
    if path is None:
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = raw.get("entries", raw) if isinstance(raw, dict) else raw
    out: dict[str, str] = {}
    if isinstance(entries, dict):
        for k, v in entries.items():
            out[str(k)] = str(v)
    elif isinstance(entries, list):
        for item in entries:
            sym = str(item["symbol"])
            reason = str(item.get("reason") or "").strip()
            if not reason:
                raise ValueError(
                    f"Allowlist entry for {sym!r} requires a non-empty reason"
                )
            out[sym] = reason
    return out


def _failure_identity(r: dict[str, Any]) -> str:
    return f"{r['symbol']}|{r['status']}"


def _detector_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


# Explicit schema v2 baseline classifications (prevents silent unmarked debt).
VALID_BASELINE_CATEGORIES = frozenset(
    {
        "dead_code_closure",
        "reopened_dead_code_closure",
        "unwired_config_control",
        "citation_update_only",
        "ast_dynamic_dispatch",
        "non_runtime_eval_or_script",
        "dead_helper_or_future_seam",
        "untriaged",
        "legacy",
    }
)
CLOSURE_GUARD_EXEMPT_CATEGORIES = frozenset(
    {
        "citation_update_only",
        "ast_dynamic_dispatch",
        "non_runtime_eval_or_script",
    }
)
REAL_DEBT_CATEGORIES = frozenset(
    {
        "dead_code_closure",
        "reopened_dead_code_closure",
        "unwired_config_control",
    }
)


def _load_poam_closed_dates(poam_path: Path) -> dict[str, str]:
    """Return {poam_id: closed_col} for rows inside `## Closed Findings`."""
    if not poam_path.is_file():
        return {}
    closed: dict[str, str] = {}
    in_closed = False
    for line in poam_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("## "):
            in_closed = line.startswith("## Closed")
            continue
        if not in_closed or not line.startswith("| POAM-"):
            continue
        m = POAM_ROW_RE.match(line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        closed[m.group(1)] = cells[-1] if cells else ""
    return closed


def _parse_baseline_entries(raw_entries: list[Any]) -> dict[str, dict[str, Any]]:
    """Normalize schema v1 (string) and v2 (metadata dict) baseline entries."""
    out: dict[str, dict[str, Any]] = {}
    for item in raw_entries:
        if isinstance(item, str):
            out[item] = {
                "id": item,
                "poam": [],
                "category": "legacy",
                "known_closed_dates": {},
                "note": "",
            }
        elif isinstance(item, dict):
            eid = str(item["id"])
            category = str(item.get("category") or "untriaged")
            if category not in VALID_BASELINE_CATEGORIES:
                raise ValueError(
                    f"Baseline entry {eid!r} has invalid category {category!r}; "
                    f"expected one of {sorted(VALID_BASELINE_CATEGORIES)}"
                )
            out[eid] = {
                "id": eid,
                "poam": [str(p) for p in item.get("poam", [])],
                "category": category,
                "known_closed_dates": {
                    str(k): str(v)
                    for k, v in (item.get("known_closed_dates") or {}).items()
                },
                "note": str(item.get("note") or ""),
            }
        else:
            raise ValueError(f"Unsupported baseline entry format: {item!r}")
    return out


def _apply_ratchet(
    report: dict[str, Any],
    *,
    allowlist: dict[str, str],
    baseline_path: Path | None,
    update_baseline: bool,
    recompute_reason: str | None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Filter allowlisted noise and apply monotonic shrink-only ratchet against baseline."""
    active_failures: list[dict[str, Any]] = []
    allowlisted_hits: list[dict[str, Any]] = []
    for r in report["results"]:
        if r["status"] not in FAILING_STATUSES:
            continue
        if r["symbol"] in allowlist:
            r["status"] = "ALLOWLISTED"
            r["note"] = f"Allowlisted: {allowlist[r['symbol']]}"
            allowlisted_hits.append(r)
        else:
            active_failures.append(r)

    current_ids = sorted({_failure_identity(r) for r in active_failures})
    report["allowlisted_count"] = len(allowlisted_hits)
    report["active_failure_count"] = len(active_failures)
    report["failing_count"] = len(active_failures)
    report["ratchet"] = None

    if baseline_path is None:
        return report

    det_sha = _detector_sha256()
    if update_baseline:
        existing_meta: dict[str, dict[str, Any]] = {}
        existing_reason = "initial ratchet baseline"
        if baseline_path.is_file():
            existing = json.loads(baseline_path.read_text(encoding="utf-8"))
            existing_meta = _parse_baseline_entries(existing.get("entries", []))
            existing_reason = str(existing.get("reason") or existing_reason)
            prev_ids = set(existing_meta)
            prev_sha = existing.get("detector_sha256", "")
            added = sorted(set(current_ids) - prev_ids)
            if prev_sha == det_sha and added and not recompute_reason:
                raise ValueError(
                    f"--update-baseline is shrink-only under unchanged detector; "
                    f"refusing to add {added}"
                )
            if prev_sha != det_sha and not recompute_reason:
                raise ValueError(
                    "Detector changed; pass --recompute-baseline --reason '...' to update baseline"
                )
        serialized_entries: list[dict[str, Any]] = [
            existing_meta.get(
                eid,
                {
                    "id": eid,
                    "poam": [],
                    "category": "untriaged",
                    "known_closed_dates": {},
                    "note": "",
                },
            )
            for eid in current_ids
        ]
        category_counts: dict[str, int] = defaultdict(int)
        for e in serialized_entries:
            category_counts[e["category"]] += 1
        untriaged_count = category_counts.get("untriaged", 0)
        payload = {
            "schema_version": 2,
            "detector_sha256": det_sha,
            "count": len(current_ids),
            "max_untriaged": untriaged_count,
            "category_caps": {k: category_counts[k] for k in sorted(category_counts)},
            "entries": serialized_entries,
            "reason": recompute_reason or existing_reason,
        }
        baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        report["ratchet"] = {
            "mode": "updated",
            "baseline_path": str(baseline_path),
            "baseline_count": len(current_ids),
            "new_failures": [],
            "resolved_since_baseline": [],
            "poam_closure_violations": [],
        }
        report["ratchet_ok"] = True
        return report

    if not baseline_path.is_file():
        raise FileNotFoundError(
            f"Baseline file not found: {baseline_path} (create with --update-baseline --reason '...')"
        )
    base = json.loads(baseline_path.read_text(encoding="utf-8"))
    base_meta = _parse_baseline_entries(base.get("entries", []))
    base_ids = set(base_meta)
    cur_set = set(current_ids)
    new_failures = sorted(cur_set - base_ids)
    resolved = sorted(base_ids - cur_set)

    # Refuse closing or re-closing any POA&M row bound to a standing baseline entry
    # (other than live citation/dynamic-dispatch/non-runtime categories)
    # until the symbol is wired and removed from the baseline.
    poam_closure_violations: list[str] = []
    if repo_root is not None:
        closed_dates = _load_poam_closed_dates(repo_root / "docs" / "POAM.md")
        for eid in sorted(base_ids & cur_set):
            meta = base_meta[eid]
            if meta["category"] in CLOSURE_GUARD_EXEMPT_CATEGORIES:
                continue
            known = meta["known_closed_dates"]
            for poam_id in meta["poam"]:
                if poam_id not in closed_dates:
                    continue
                cur_date = closed_dates[poam_id]
                if poam_id not in known:
                    poam_closure_violations.append(
                        f"{poam_id} moved to Closed Findings ({cur_date}) while "
                        f"{eid} remains unreachable in baseline"
                    )
                elif cur_date != known[poam_id]:
                    poam_closure_violations.append(
                        f"{poam_id} re-closed ({known[poam_id]} -> {cur_date}) while "
                        f"{eid} remains unreachable in baseline"
                    )

    base_category_counts: dict[str, int] = defaultdict(int)
    for meta in base_meta.values():
        base_category_counts[meta["category"]] += 1
    current_category_counts: dict[str, int] = defaultdict(int)
    for eid in cur_set:
        if eid in base_meta:
            current_category_counts[base_meta[eid]["category"]] += 1
        else:
            current_category_counts["untriaged"] += 1

    max_untriaged = int(base.get("max_untriaged", 0))
    untriaged_count = base_category_counts.get("untriaged", 0)
    untriaged_violations = (
        [
            f"untriaged count {untriaged_count} exceeds max_untriaged {max_untriaged}; "
            "classify baseline entries before landing"
        ]
        if untriaged_count > max_untriaged
        else []
    )

    category_caps = base.get("category_caps")
    category_violations: list[str] = []
    if isinstance(category_caps, dict):
        all_cats = sorted(set(category_caps) | set(current_category_counts))
        for cat in all_cats:
            cap = int(category_caps.get(cat, 0))
            actual_cat = current_category_counts.get(cat, 0)
            if actual_cat > cap:
                category_violations.append(
                    f"category {cat!r} grew to {actual_cat} (cap {cap})"
                )
            elif actual_cat < cap:
                category_violations.append(
                    f"category {cat!r} shrank to {actual_cat} (stale cap {cap}); "
                    "run --update-baseline to tighten category_caps"
                )

    real_debt_count = sum(
        current_category_counts.get(c, 0) for c in REAL_DEBT_CATEGORIES
    )

    report["ratchet"] = {
        "mode": "enforced",
        "baseline_path": str(baseline_path),
        "baseline_count": len(base_ids),
        "current_count": len(cur_set),
        "real_debt_count": real_debt_count,
        "category_counts": {
            k: current_category_counts[k] for k in sorted(current_category_counts)
        },
        "category_caps": (
            {str(k): int(v) for k, v in sorted(category_caps.items())}
            if isinstance(category_caps, dict)
            else None
        ),
        "category_violations": category_violations,
        "untriaged_count": untriaged_count,
        "max_untriaged": max_untriaged,
        "untriaged_violations": untriaged_violations,
        "new_failures": new_failures,
        "resolved_since_baseline": resolved,
        "poam_closure_violations": poam_closure_violations,
        "detector_changed": base.get("detector_sha256") != det_sha,
    }
    # Fail on ANY new unreachable symbol (regression), stale resolved entry
    # (so the baseline shrinks monotonically), POA&M closure without shrinking,
    # untriaged entries exceeding max_untriaged, or per-category cap drift.
    report["ratchet_ok"] = (
        (not new_failures)
        and (not resolved)
        and (not poam_closure_violations)
        and (not untriaged_violations)
        and (not category_violations)
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root", type=Path, required=True, help="Repository root to scan"
    )
    parser.add_argument(
        "--manifest", type=Path, help="JSON manifest of active control symbols"
    )
    parser.add_argument(
        "--scan-poam",
        action="store_true",
        help="Check callable symbols cited in docs/POAM.md Closed rows",
    )
    parser.add_argument(
        "--symbol",
        action="append",
        default=[],
        help="Explicit symbol to check (repeatable)",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        help="JSON allowlist of known non-control/polymorphic noise entries",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help="Ratchet baseline JSON (standing debt; shrink-only)",
    )
    parser.add_argument(
        "--update-baseline", action="store_true", help="Write/shrink baseline JSON"
    )
    parser.add_argument(
        "--recompute-baseline",
        action="store_true",
        help="Allow recomputing baseline when detector changes (requires --reason)",
    )
    parser.add_argument(
        "--reason",
        type=str,
        default=None,
        help="Audit reason for --recompute-baseline / initial baseline",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument(
        "--only-failures",
        action="store_true",
        help="Show only UNREACHABLE/DEAD_ISLAND/PARTIAL_ENTRYPOINT entries in text output",
    )
    args = parser.parse_args(argv)

    if not args.repo_root.is_dir():
        print(f"error: repo root not found: {args.repo_root}", file=sys.stderr)
        return 2
    if not (args.manifest or args.scan_poam or args.symbol):
        print(
            "error: specify at least one of --manifest, --scan-poam, or --symbol",
            file=sys.stderr,
        )
        return 2
    if args.recompute_baseline and not args.reason:
        print("error: --recompute-baseline requires --reason", file=sys.stderr)
        return 2

    try:
        allowlist = _load_allowlist(args.allowlist)
        report = run_gate(
            args.repo_root.resolve(),
            manifest_path=args.manifest,
            scan_poam=args.scan_poam,
            symbols=args.symbol,
        )
        report = _apply_ratchet(
            report,
            allowlist=allowlist,
            baseline_path=args.baseline,
            update_baseline=(args.update_baseline or args.recompute_baseline),
            recompute_reason=args.reason,
            repo_root=args.repo_root.resolve(),
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Indexed {report['files_indexed']} shipping Python files "
            f"({len(report['parse_errors'])} parse errors); "
            f"checked {report['checked_count']} symbol(s); "
            f"{report['failing_count']} failing "
            f"({report.get('allowlisted_count', 0)} allowlisted)."
        )
        for r in report["results"]:
            if args.only_failures and r["status"] not in FAILING_STATUSES:
                continue
            print(
                f"  [{r['status']:20s}] {r['source']:24s} {r['symbol']} — {r['note']}"
            )
            if r["definitions"] and r["status"] in FAILING_STATUSES:
                print(f"      def: {', '.join(r['definitions'][:3])}")
            if r["dead_chain_callers"]:
                print(
                    f"      dead_chain_callers: {', '.join(r['dead_chain_callers'][:4])}"
                )
        if report.get("ratchet"):
            rt = report["ratchet"]
            if rt["mode"] == "enforced":
                cats = rt.get("category_counts") or {}
                cat_str = ", ".join(f"{k}={v}" for k, v in cats.items())
                print(
                    f"  ratchet (enforced): real_debt={rt.get('real_debt_count', 0)}, "
                    f"total={rt['current_count']}/{rt['baseline_count']} [{cat_str}], "
                    f"untriaged={rt.get('untriaged_count', 0)}/{rt.get('max_untriaged', 0)}, "
                    f"new={rt['new_failures']}, "
                    f"resolved={rt['resolved_since_baseline']}, "
                    f"category_violations={rt.get('category_violations', [])}, "
                    f"poam_closure_violations={rt.get('poam_closure_violations', [])}"
                )
            else:
                print(f"  ratchet ({rt['mode']}): baseline={rt['baseline_count']}")

    if report.get("ratchet") is not None:
        return 0 if report.get("ratchet_ok") else 1
    return 1 if report["failing_count"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
