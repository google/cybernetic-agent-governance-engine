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

# Decorators indicating framework-dispatched entry points (not dead when lacking
# direct Python call sites). Note: @staticmethod/@classmethod are NOT included.
FRAMEWORK_DECORATOR_ATTRS = frozenset(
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
        "field_validator",
        "model_validator",
        "validator",
        "root_validator",
        "field_serializer",
        "model_serializer",
        "property",
        "cached_property",
        "overload",
        "abstractmethod",
        "action",  # NeMo decorator (note: requires separate Colang flow check)
    }
)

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
    """Collect concrete FunctionDefs and non-self call/value references in one file."""

    def __init__(self, relpath: str) -> None:
        self.relpath = relpath
        self.defs: list[FuncDef] = []
        self.sites: list[CallSite] = []
        self.import_sources: dict[str, tuple[str, str]] = {}
        self.server_lifespan_refs: list[tuple[str, str | None]] = []
        self.bg_registrar_callers: set[str] = set()
        self._class_stack: list[tuple[str, bool]] = []
        self._fn_stack: list[str] = []
        self._local_types_stack: list[dict[str, str]] = []
        self._deferred_ids_stack: list[set[int]] = []
        self._in_annotation_depth = 0
        self._in_all_depth = 0
        self._call_func_ids: set[int] = set()
        self._import_aliases: dict[str, str] = {}

    def _resolve_alias(self, name: str) -> str:
        return self._import_aliases.get(name, name)

    def _current_caller(self) -> str | None:
        return self._fn_stack[-1] if self._fn_stack else None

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
        is_fw = any(d in FRAMEWORK_DECORATOR_ATTRS for d in decs)
        is_stub = _body_is_abstract_or_stub(node)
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
                is_abstract_or_stub=is_stub or ("abstractmethod" in decs),
                is_framework_entrypoint=is_fw,
                decorators=decs,
            )
        )
        # Visit decorators under the enclosing caller scope, but attribute
        # default argument expressions to this function itself so an unwired
        # function using `fn=helper` as a default doesn't make `helper` look live.
        for d in node.decorator_list:
            self.visit(d)
        self._fn_stack.append(symbol_id)
        self._local_types_stack.append({})
        self._deferred_ids_stack.append(set())
        for d in node.args.defaults:
            self.visit(d)
        for kw_d in node.args.kw_defaults:
            if kw_d is not None:
                self.visit(kw_d)
        self._deferred_ids_stack.pop()
        self._local_types_stack.pop()
        self._fn_stack.pop()
        # Skip visiting annotations entirely (type hints aren't calls).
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
        self._fn_stack.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        is_proto = _class_is_protocol_or_abc(node)
        for d in node.decorator_list:
            self.visit(d)
        for b in node.bases:
            self.visit(b)
        self._class_stack.append((node.name, is_proto))
        for stmt in node.body:
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                continue
            self.visit(stmt)
        self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_fn(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_fn(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.target)
        self._in_annotation_depth += 1
        self.visit(node.annotation)
        self._in_annotation_depth -= 1
        if node.value is not None:
            if isinstance(node.target, ast.Name):
                self._update_local_type(node.target.id, node.value)
            self.visit(node.value)

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_all_assignment(node):
            return
        for tgt in node.targets:
            if isinstance(tgt, ast.Name):
                self._update_local_type(tgt.id, node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if _is_all_assignment(node):
            return
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        return

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                continue
            if node.module and node.level == 0:
                self.import_sources[alias.name] = (node.module, alias.name)
            if alias.asname and alias.asname != alias.name:
                self._import_aliases[alias.asname] = alias.name
        return

    def visit_Call(self, node: ast.Call) -> None:
        if self._in_annotation_depth == 0:
            fn = node.func
            reg_kind = self._is_deferred(node) or self._is_deferred(fn)
            if isinstance(fn, ast.Name):
                self._call_func_ids.add(id(fn))
                resolved = self._resolve_alias(fn.id)
                if resolved in ("FastAPI", "Starlette"):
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
                if fn.attr in ("FastAPI", "Starlette"):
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
        self.defs_by_id: dict[str, FuncDef] = {}
        self.defs_by_name: dict[str, list[FuncDef]] = defaultdict(list)
        self.defs_by_qual: dict[str, list[FuncDef]] = defaultdict(list)
        self.defs_by_relpath: dict[str, list[FuncDef]] = defaultdict(list)
        self.sites_by_name: dict[str, list[CallSite]] = defaultdict(list)
        self.sites_by_caller: dict[str | None, list[CallSite]] = defaultdict(list)
        self.file_imports: dict[str, dict[str, tuple[str, str]]] = {}
        self.bg_registrar_callers: set[str] = set()
        raw_lifespan_refs: list[tuple[str, str, str | None]] = []
        self.files_indexed = 0
        self.parse_errors: list[str] = []

        for py_path in _iter_shipping_files(repo_root, roots):
            rel = str(py_path.relative_to(repo_root))
            try:
                tree = ast.parse(
                    py_path.read_text(encoding="utf-8", errors="replace"), filename=rel
                )
            except SyntaxError as exc:
                self.parse_errors.append(f"{rel}:{exc.lineno}: {exc.msg}")
                continue
            self.files_indexed += 1
            idx = _FileIndexer(rel)
            idx.visit(tree)
            self.file_imports[rel] = idx.import_sources
            self.bg_registrar_callers.update(idx.bg_registrar_callers)
            for name, qual in idx.server_lifespan_refs:
                raw_lifespan_refs.append((rel, name, qual))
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
        self._bg_dispatch_cache: _BgDispatchState | None = None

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
        visited: set[str] = {entry_id}
        queue: list[str] = [entry_id]
        while queue:
            cur_id = queue.pop(0)
            cur_fd = self.defs_by_id.get(cur_id)
            if cur_fd is None:
                continue
            for site in self.sites_by_caller.get(cur_id, []):
                if site.registration_kind is not None:
                    continue
                for callee in self._resolve_callee_defs(cur_fd.relpath, site):
                    if callee.symbol_id not in visited:
                        visited.add(callee.symbol_id)
                        queue.append(callee.symbol_id)
        return visited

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
            if sd.is_framework_entrypoint and "action" not in sd.decorators:
                start_all_live = True
                break
            for s in self._matching_sites(sd):
                if s.registration_kind is not None:
                    continue
                if s.caller_id is None:
                    start_all_live = True
                    break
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

        # If any concrete definition is a framework-decorated entry point, treat reachable.
        # Note: @action is flagged separately because NeMo @action still needs a Colang flow!
        fw_defs = [
            d
            for d in concrete
            if d.is_framework_entrypoint and "action" not in d.decorators
        ]
        if fw_defs:
            res.status = "FRAMEWORK_ENTRYPOINT"
            res.note = f"Framework-dispatched ({', '.join(fw_defs[0].decorators)})"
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

        if not direct_sites:
            res.status = "UNREACHABLE"
            res.note = "Zero non-test, non-self call/ref sites in shipping code"
            return res

        # Check transitive reachability: first via direct (non-deferred) callers;
        # only if none exist, allow deferred registration edges (e.g. background_tasks)
        # and verify all activating server entrypoints dispatch start_all().
        visited = set() if _visited is None else set(_visited)
        visited.update(d.symbol_id for d in concrete)

        live: list[str] = []
        dead_chain: list[str] = []
        for s in direct_sites:
            if s.registration_kind is not None:
                continue
            if s.caller_id is None:
                live.append(f"{s.relpath}:{s.line} (module-level)")
                continue
            caller_live, _ = self._is_caller_live(s.caller_id, visited, allow_reg=False)
            if caller_live:
                live.append(
                    f"{s.relpath}:{s.line} (in {s.caller_id.split('::', 1)[1]})"
                )
            else:
                dead_chain.append(
                    f"{s.relpath}:{s.line} (in {s.caller_id.split('::', 1)[1]})"
                )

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
                if s.registration_kind is not None:
                    hook_kinds.add(s.registration_kind)
                    hook_live.append(f"{s.relpath}:{s.line} (module-level)")
                continue
            ok, hooks = self._is_caller_live(s.caller_id, visited, allow_reg=True)
            if s.registration_kind is not None:
                hooks = hooks | {s.registration_kind}
            if ok and hooks:
                hook_kinds.update(hooks)
                hook_live.append(
                    f"{s.relpath}:{s.line} (in {s.caller_id.split('::', 1)[1]})"
                )
            elif not ok:
                hook_dead.append(
                    f"{s.relpath}:{s.line} (in {s.caller_id.split('::', 1)[1]})"
                )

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
        if depth > 12:
            return True, frozenset()  # conservatively stop deep recursion
        if caller_id in visited:
            return False, frozenset()
        fd = self.defs_by_id.get(caller_id)
        if fd is None:
            return True, frozenset()
        if fd.is_framework_entrypoint and "action" not in fd.decorators:
            return True, frozenset()
        # Class lifecycle dunders are treated live when the class itself has external refs.
        if fd.name.startswith("__") and fd.name.endswith("__"):
            return True, frozenset()
        visited = visited | {caller_id}
        for s in self._matching_sites(fd):
            if s.registration_kind is not None and not allow_reg:
                continue
            edge_hooks = (
                frozenset({s.registration_kind})
                if s.registration_kind is not None
                else frozenset()
            )
            if s.caller_id is None:
                return True, edge_hooks
            sub_live, sub_hooks = self._is_caller_live(
                s.caller_id, visited, depth + 1, allow_reg=allow_reg
            )
            if sub_live:
                return True, edge_hooks | sub_hooks
        return False, frozenset()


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
