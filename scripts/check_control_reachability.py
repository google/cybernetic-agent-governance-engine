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


@dataclass
class SymbolResult:
    symbol: str
    source: str  # "manifest:<id>" or "poam:<row_id>"
    status: str  # "REACHABLE" | "UNREACHABLE" | "DEAD_ISLAND" | "FRAMEWORK_ENTRYPOINT" | "SKIPPED_ABSTRACT" | "UNRESOLVED"
    definitions: list[str] = field(default_factory=list)
    direct_callers: list[str] = field(default_factory=list)
    external_callers: list[str] = field(default_factory=list)
    live_callers: list[str] = field(default_factory=list)
    dead_chain_callers: list[str] = field(default_factory=list)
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


class _FileIndexer(ast.NodeVisitor):
    """Collect concrete FunctionDefs and non-self call/value references in one file."""

    def __init__(self, relpath: str) -> None:
        self.relpath = relpath
        self.defs: list[FuncDef] = []
        self.sites: list[CallSite] = []
        self._class_stack: list[tuple[str, bool]] = []
        self._fn_stack: list[str] = []
        self._in_annotation_depth = 0
        self._in_all_depth = 0
        self._call_func_ids: set[int] = set()
        self._import_aliases: dict[str, str] = {}

    def _resolve_alias(self, name: str) -> str:
        return self._import_aliases.get(name, name)

    def _current_caller(self) -> str | None:
        return self._fn_stack[-1] if self._fn_stack else None

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        class_name = self._class_stack[-1][0] if self._class_stack else None
        in_proto = self._class_stack[-1][1] if self._class_stack else False
        qualname = f"{class_name}.{node.name}" if class_name else node.name
        symbol_id = f"{self.relpath}::{qualname}"
        decs = tuple(_decorator_tail(d) for d in node.decorator_list)
        is_fw = any(d in FRAMEWORK_DECORATOR_ATTRS for d in decs)
        is_stub = _body_is_abstract_or_stub(node)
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
        for d in node.args.defaults:
            self.visit(d)
        for kw_d in node.args.kw_defaults:
            if kw_d is not None:
                self.visit(kw_d)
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

        self._fn_stack.append(symbol_id)
        for stmt in node.body:
            # Skip module/function docstring constants.
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                continue
            self.visit(stmt)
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
            self.visit(node.value)

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_all_assignment(node):
            return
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
            if alias.asname and alias.asname != alias.name:
                self._import_aliases[alias.asname] = alias.name
        return

    def visit_Call(self, node: ast.Call) -> None:
        if self._in_annotation_depth == 0:
            fn = node.func
            if isinstance(fn, ast.Name):
                self._call_func_ids.add(id(fn))
                self.sites.append(
                    CallSite(
                        relpath=self.relpath,
                        line=node.lineno,
                        caller_id=self._current_caller(),
                        target_name=self._resolve_alias(fn.id),
                        qualifier=None,
                        kind="call",
                    )
                )
            elif isinstance(fn, ast.Attribute):
                self._call_func_ids.add(id(fn))
                qual = fn.value.id if isinstance(fn.value, ast.Name) else None
                self.sites.append(
                    CallSite(
                        relpath=self.relpath,
                        line=node.lineno,
                        caller_id=self._current_caller(),
                        target_name=fn.attr,
                        qualifier=qual,
                        kind="call",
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
                )
            )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if (
            self._in_annotation_depth == 0
            and isinstance(node.ctx, ast.Load)
            and id(node) not in self._call_func_ids
        ):
            qual = node.value.id if isinstance(node.value, ast.Name) else None
            self.sites.append(
                CallSite(
                    relpath=self.relpath,
                    line=node.lineno,
                    caller_id=self._current_caller(),
                    target_name=node.attr,
                    qualifier=qual,
                    kind="ref",
                )
            )
        self.generic_visit(node)


class ShippingCallGraph:
    def __init__(
        self, repo_root: Path, roots: tuple[str, ...] = DEFAULT_SHIPPING_ROOTS
    ) -> None:
        self.repo_root = repo_root
        self.defs_by_id: dict[str, FuncDef] = {}
        self.defs_by_name: dict[str, list[FuncDef]] = defaultdict(list)
        self.defs_by_qual: dict[str, list[FuncDef]] = defaultdict(list)
        self.sites_by_name: dict[str, list[CallSite]] = defaultdict(list)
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
            for d in idx.defs:
                self.defs_by_id[d.symbol_id] = d
                self.defs_by_name[d.name].append(d)
                self.defs_by_qual[d.qualname].append(d)
            for s in idx.sites:
                self.sites_by_name[s.target_name].append(s)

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

        # Check transitive reachability: is at least one caller itself live (module-level,
        # framework entry point, or transitively reachable from one)?
        visited = set() if _visited is None else set(_visited)
        visited.update(d.symbol_id for d in concrete)

        live: list[str] = []
        dead_chain: list[str] = []
        for s in direct_sites:
            if s.caller_id is None:
                live.append(f"{s.relpath}:{s.line} (module-level)")
                continue
            if self._is_caller_live(s.caller_id, visited):
                live.append(
                    f"{s.relpath}:{s.line} (in {s.caller_id.split('::', 1)[1]})"
                )
            else:
                dead_chain.append(
                    f"{s.relpath}:{s.line} (in {s.caller_id.split('::', 1)[1]})"
                )

        res.live_callers = sorted(set(live))
        res.dead_chain_callers = sorted(set(dead_chain))
        if live:
            res.status = "REACHABLE"
            return res
        res.status = "DEAD_ISLAND"
        res.note = "All shipping callers are themselves unreachable (dead call island)"
        return res

    def _is_caller_live(
        self, caller_id: str, visited: set[str], depth: int = 0
    ) -> bool:
        if depth > 12:
            return True  # conservatively stop deep recursion
        if caller_id in visited:
            return False
        fd = self.defs_by_id.get(caller_id)
        if fd is None:
            return True
        if fd.is_framework_entrypoint and "action" not in fd.decorators:
            return True
        # Class lifecycle dunders are treated live when the class itself has external refs.
        if fd.name.startswith("__") and fd.name.endswith("__"):
            return True
        visited = visited | {caller_id}
        for s in self._matching_sites(fd):
            if s.caller_id is None:
                return True
            if self._is_caller_live(s.caller_id, visited, depth + 1):
                return True
        return False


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

    failing = [r for r in results if r.status in ("UNREACHABLE", "DEAD_ISLAND")]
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
        if r["status"] not in ("UNREACHABLE", "DEAD_ISLAND"):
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
        help="Show only UNREACHABLE/DEAD_ISLAND entries in text output",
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
            if args.only_failures and r["status"] not in ("UNREACHABLE", "DEAD_ISLAND"):
                continue
            print(
                f"  [{r['status']:20s}] {r['source']:24s} {r['symbol']} — {r['note']}"
            )
            if r["definitions"] and r["status"] in ("UNREACHABLE", "DEAD_ISLAND"):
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
