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

"""scripts/check_scan_normalization.py

Pure-stdlib AST gate: every function under ``src/`` that pattern-matches text
must either match against ``scan_projections()`` output
(``src/gateway/governance/scan_normalization.py``) or be explicitly classified
as a structural parser. A new scanner that matches raw text fails the gate.

Discovery (from the code, not a list of known scanners)
-------------------------------------------------------
A function is discovered if its own body (excluding nested ``def``s, which
are discovered separately) contains a *match site*:

1. ``<x>.search/match/fullmatch/findall/finditer/sub/subn(subject, ...)``, or
   ``re.<method>(pattern, ..., subject, ...)``.
2. ``<automaton>.iter(subject)`` where the receiver name contains
   ``automaton`` (Aho-Corasick keyword scanning).
3. ``<loop var> in subject`` (substring scanning of a keyword list), where the
   left side uses a ``for``/comprehension target and the subject's name looks
   like text (see ``_TEXTISH_RE``).
4. ``unicodedata.normalize(form, subject)`` (a private normalizer copy).

Classification (``config/scan_normalization_ledger.json``)
-----------------------------------------------------------
Every discovered function needs exactly one entry, keyed ``<path>::<qualname>``:

* ``content_scanner`` - every match-site subject must be derived from
  ``scan_projections(...)`` inside the function (assignment, ``for`` /
  comprehension target, or an expression over such a name).
* ``projection_consumer`` - match sites may use the function's parameters,
  but every call site in ``src/`` must pass ``scan_projections``-derived
  arguments (or the caller's own parameters if the caller is also a
  ``projection_consumer``). A consumer with zero call sites fails.
* ``structural`` - parses trusted or structured data, not a security verdict
  over untrusted free text. Requires a ``reason``. This is the escape hatch;
  it is visible in review and cannot be used silently.

The gate also fails on ledger entries that no longer match a discovered
function (stale), and on corpus floors so a broken walker cannot pass by
discovering nothing.

Limits (stated, not hidden): discovery does not see matching delegated to a
third-party library, and classification as ``structural`` is a reviewer
judgement the gate enforces as explicit, not as correct.

Usage::

    python scripts/check_scan_normalization.py [--root <dir>] [--verbose]
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

HELPER_MODULE = "src/gateway/governance/scan_normalization.py"
HELPER_FUNC = "scan_projections"
LEDGER_PATH = "config/scan_normalization_ledger.json"

MATCH_METHODS = frozenset(
    {"search", "match", "fullmatch", "findall", "finditer", "sub", "subn"}
)
CLASSES = frozenset({"content_scanner", "projection_consumer", "structural"})
_TEXTISH_RE = re.compile(
    r"(text|content|body|message|prompt|response|corpus|payload|lower|upper|"
    r"visible|desc|projection|projected)",
    re.IGNORECASE,
)
MIN_REASON_CHARS = 15
EXCLUDED_DIRS = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git", ".venv"}
)

# Corpus floors: fail if discovery silently collapses.
MIN_DISCOVERED_FUNCTIONS = 50
MIN_CONTENT_SCANNERS = 8


@dataclass
class MatchSite:
    lineno: int
    kind: str
    subject: ast.expr | None


@dataclass
class FuncRecord:
    key: str
    path: str
    qualname: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: frozenset[str]
    sites: list[MatchSite] = field(default_factory=list)


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------


def _own_nodes(func: ast.AST) -> Iterable[ast.AST]:
    """Yield nodes in ``func``'s body without descending into nested defs/classes."""
    stack = list(ast.iter_child_nodes(func))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _params(func: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
    a = func.args
    names = [p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs)]
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return frozenset(names) - {"self", "cls"}


def _target_names(target: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _load_names(expr: ast.AST) -> set[str]:
    return {
        n.id
        for n in ast.walk(expr)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }


def _receiver_name(expr: ast.expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return ""


def _is_helper_call(expr: ast.AST) -> bool:
    return (
        isinstance(expr, ast.Call)
        and _receiver_name(expr.func) == HELPER_FUNC
        and isinstance(expr.func, (ast.Name, ast.Attribute))
    )


def _loop_targets(func: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in _own_nodes(func):
        if isinstance(node, (ast.For, ast.AsyncFor)):
            names |= _target_names(node.target)
        elif isinstance(node, ast.comprehension):
            names |= _target_names(node.target)
    return names


def _local_names(rec: FuncRecord) -> set[str]:
    names = set(rec.params)
    for node in _own_nodes(rec.node):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                names |= _target_names(t)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            names |= _target_names(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            names |= _target_names(node.target)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    names |= _target_names(item.optional_vars)
    return names


def _routed_names(rec: FuncRecord, *, params_routed: bool) -> set[str]:
    """Fixpoint of local names derived from ``scan_projections`` (or params)."""
    routed: set[str] = set(rec.params) if params_routed else set()
    bindings: list[tuple[set[str], ast.AST]] = []
    for node in _own_nodes(rec.node):
        if isinstance(node, ast.Assign):
            tgt: set[str] = set()
            for t in node.targets:
                tgt |= _target_names(t)
            bindings.append((tgt, node.value))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value:
            bindings.append((_target_names(node.target), node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            bindings.append((_target_names(node.target), node.iter))
    changed = True
    while changed:
        changed = False
        for targets, value in bindings:
            if targets <= routed:
                continue
            if _is_helper_call(value) or (_load_names(value) & routed):
                routed |= targets
                changed = True
    return routed


def _subject_routed(
    subject: ast.expr | None, locals_: set[str], routed: set[str]
) -> bool:
    if subject is None:
        return False
    if _is_helper_call(subject):
        return True
    if isinstance(subject, ast.IfExp):
        # Only the branches flow into the matched value, not the condition.
        return _subject_routed(subject.body, locals_, routed) and _subject_routed(
            subject.orelse, locals_, routed
        )
    used = _load_names(subject) & locals_
    return bool(used) and used <= routed


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def _sites(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[MatchSite]:
    loop_vars = _loop_targets(func)
    sites: list[MatchSite] = []
    for node in _own_nodes(func):
        subj: ast.expr | None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            recv = node.func.value
            if attr in MATCH_METHODS:
                is_re_call = isinstance(recv, ast.Name) and recv.id == "re"
                is_sub = attr in {"sub", "subn"}
                pos_idx = (
                    (2 if is_re_call else 1) if is_sub else (1 if is_re_call else 0)
                )
                if len(node.args) > pos_idx:
                    subj = node.args[pos_idx]
                else:
                    subj = next(
                        (kw.value for kw in node.keywords if kw.arg == "string"),
                        None,
                    )
                if subj is not None:
                    sites.append(MatchSite(node.lineno, f"regex.{attr}", subj))
            elif attr == "iter" and "automaton" in _receiver_name(recv).lower():
                subj = node.args[0] if node.args else None
                sites.append(MatchSite(node.lineno, "automaton.iter", subj))
            elif (
                attr == "normalize"
                and isinstance(recv, ast.Name)
                and recv.id == "unicodedata"
            ):
                subj = node.args[1] if len(node.args) >= 2 else None
                sites.append(MatchSite(node.lineno, "unicodedata.normalize", subj))
        elif (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and isinstance(node.ops[0], (ast.In, ast.NotIn))
        ):
            left_vars = _load_names(node.left) & loop_vars
            subj = node.comparators[0]
            subj_name = (
                subj.id
                if isinstance(subj, ast.Name)
                else (subj.attr if isinstance(subj, ast.Attribute) else "")
            )
            if (
                left_vars
                and subj_name
                and not subj_name.lstrip("_").isupper()
                and _TEXTISH_RE.search(subj_name)
            ):
                sites.append(MatchSite(node.lineno, "substring.in", subj))
    return sites


def _walk(node: ast.AST, rel: str, prefix: tuple[str, ...]) -> Iterator[FuncRecord]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.ClassDef):
            yield from _walk(child, rel, (*prefix, child.name))
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qual = ".".join((*prefix, child.name))
            yield FuncRecord(f"{rel}::{qual}", rel, qual, child, _params(child))
            yield from _walk(child, rel, (*prefix, child.name))
        else:
            yield from _walk(child, rel, prefix)


def _all_functions(root: Path) -> list[FuncRecord]:
    """Every function under src/ (the helper module included, for call sites)."""
    out: list[FuncRecord] = []
    for path in sorted((root / "src").rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if any(p in EXCLUDED_DIRS for p in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError as exc:
            raise SystemExit(f"❌ cannot parse {rel}: {exc}") from exc
        out.extend(_walk(tree, rel, ()))
    return out


def discover(root: Path) -> dict[str, FuncRecord]:
    """Pattern-matching functions under src/, excluding the helper module."""
    records: dict[str, FuncRecord] = {}
    for rec in _all_functions(root):
        if rec.path == HELPER_MODULE:
            continue
        rec.sites = _sites(rec.node)
        if rec.sites:
            records[rec.key] = rec
    return records


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def load_ledger(root: Path) -> dict[str, dict[str, str]]:
    data = json.loads((root / LEDGER_PATH).read_text(encoding="utf-8"))
    entries = data.get("functions")
    if not isinstance(entries, dict):
        raise SystemExit(f"❌ {LEDGER_PATH}: top-level 'functions' object missing")
    return entries


def check(
    root: Path,
    *,
    verbose: bool = False,
    min_functions: int = MIN_DISCOVERED_FUNCTIONS,
    min_content: int = MIN_CONTENT_SCANNERS,
) -> list[str]:
    errors: list[str] = []
    helper = root / HELPER_MODULE
    if not helper.is_file() or f"def {HELPER_FUNC}(" not in helper.read_text(
        encoding="utf-8"
    ):
        return [f"{HELPER_MODULE}: missing or does not define {HELPER_FUNC}()"]

    records = discover(root)
    ledger = load_ledger(root)
    all_funcs = _all_functions(root)

    for key in sorted(set(ledger) - set(records)):
        errors.append(
            f"{key}: stale ledger entry (function gone or no longer pattern-matches)"
        )

    consumers: dict[str, FuncRecord] = {}
    n_content = 0
    for key, rec in sorted(records.items()):
        entry = ledger.get(key)
        first = rec.sites[0]
        if entry is None:
            errors.append(
                f"{rec.path}:{first.lineno}: {rec.qualname} pattern-matches text "
                f"({first.kind}) but is not in {LEDGER_PATH}. Match against "
                f"{HELPER_FUNC}() output and classify it content_scanner, or "
                f"classify it structural with a reason."
            )
            continue
        cls = entry.get("class")
        if cls not in CLASSES:
            errors.append(f"{key}: class must be one of {sorted(CLASSES)}, got {cls!r}")
            continue
        if cls == "structural":
            if len(str(entry.get("reason", "")).strip()) < MIN_REASON_CHARS:
                errors.append(f"{key}: structural entry needs a reason")
            continue
        locals_ = _local_names(rec)
        routed = _routed_names(rec, params_routed=(cls == "projection_consumer"))
        if cls == "content_scanner":
            n_content += 1
        else:
            consumers[rec.qualname.rsplit(".", 1)[-1]] = rec
        for site in rec.sites:
            if not _subject_routed(site.subject, locals_, routed):
                errors.append(
                    f"{rec.path}:{site.lineno}: {rec.qualname} ({cls}) matches a "
                    f"subject not derived from {HELPER_FUNC}() ({site.kind})"
                )

    # Projection consumers: every caller must pass routed arguments.
    for name, rec in sorted(consumers.items()):
        calls = 0
        for caller in all_funcs:
            caller_cls = ledger.get(caller.key, {}).get("class")
            c_locals = _local_names(caller)
            c_routed = _routed_names(
                caller, params_routed=(caller_cls == "projection_consumer")
            )
            for node in _own_nodes(caller.node):
                if not (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, (ast.Name, ast.Attribute))
                    and _receiver_name(node.func) == name
                ):
                    continue
                calls += 1
                for arg in [*node.args, *(k.value for k in node.keywords)]:
                    if _load_names(arg) & c_locals and not _subject_routed(
                        arg, c_locals, c_routed
                    ):
                        errors.append(
                            f"{caller.path}:{node.lineno}: {caller.qualname} passes "
                            f"a value not derived from {HELPER_FUNC}() to "
                            f"projection_consumer {name}()"
                        )
        if calls == 0:
            errors.append(f"{rec.key}: projection_consumer has no call sites in src/")

    if len(records) < min_functions:
        errors.append(
            f"discovered only {len(records)} pattern-matching functions "
            f"(floor {min_functions}); the walker is broken"
        )
    if n_content < min_content:
        errors.append(
            f"only {n_content} content_scanner functions (floor {min_content})"
        )
    if verbose:
        by_cls: dict[str, int] = {}
        for key in records:
            c = ledger.get(key, {}).get("class", "unclassified")
            by_cls[c] = by_cls.get(c, 0) + 1
        print(
            f"scan-normalization: {len(records)} pattern-matching functions "
            f"discovered under src/: "
            + ", ".join(f"{k}={v}" for k, v in sorted(by_cls.items()))
        )
    return errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    errors = check(args.root.resolve(), verbose=args.verbose)
    if errors:
        for err in errors:
            print(f"❌ {err}")
        print(f"\n❌ scan-normalization gate: {len(errors)} error(s).")
        return 1
    print("OK: every pattern-matching function in src/ is routed or classified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
