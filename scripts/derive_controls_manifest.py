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

"""Derive a caller-reachability control manifest from authoritative claim sources.

Replaces hand-curated control lists so the denominator is the set of controls
actually claimed active in the repository:
  1. OSCAL definitions & SSPs (`compliance/oscal/**/*.yaml`, `packages/cage-jurisdiction-*/src/*/data/oscal/*.yaml`)
  2. Evidence claim census (`compliance/oscal/evidence_claim_census.jsonl`, active verdicts + `code_anchors`)
  3. Lula validation manifests (`compliance/lula/lula-validation-*.yaml`, `packages/cage-jurisdiction-*/src/*/data/lula/lula-validation-*.yaml`)
  4. Active threshold toggles (`config/governance_thresholds.json` + `src/gateway/governance/schemas/thresholds.py`)
     — maps any `*_enabled` flag set/defaulting to True via adjacent comments/docstrings
     and stem matching against shipping Python definitions (e.g. `tier1_keywords_cbrn_enabled` -> `ac_cbrn_keyword_scan`,
     `pii_audit_log_enabled` -> `pii_audit_log`).
  5. Configured allowlists (`allowed_<plural>` fields with companion `validate_<singular>` methods
     defined in the same module, e.g. `allowed_instruments` -> `validate_instrument`).
  6. Closed POA&M evidence (`docs/POAM.md` `## Closed Findings` summary rows and their detail
     sections citing backticked `fn()` tokens, skipping negative/historical prose clauses).
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))
import check_control_reachability as gate  # noqa: E402

CALLABLE_RE = re.compile(
    r"(?:`|\b)((?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*)\(\)"
)
NEG_RE = gate.NEGATIVE_CONTEXT_RE


def _add_entry(
    entries: dict[str, dict[str, Any]],
    symbol: str,
    source: str,
    sources_seen: dict[str, set[str]],
) -> None:
    tail = symbol.rsplit(".", 1)[-1]
    if tail in gate.AMBIGUOUS_METHOD_NAMES or len(tail) < 4:
        return
    if tail.startswith("__") and tail.endswith("__"):
        return
    sources_seen.setdefault(symbol, set()).add(source)
    if symbol not in entries:
        entries[symbol] = {"id": source, "symbol": symbol, "sources": []}


def _scan_text_for_symbols(
    text: str,
    source_tag: str,
    entries: dict[str, dict[str, Any]],
    sources_seen: dict[str, set[str]],
) -> None:
    for m in CALLABLE_RE.finditer(text):
        lo = max(0, m.start() - 60)
        hi = min(len(text), m.end() + 60)
        if NEG_RE.search(text[lo:hi]):
            continue
        _add_entry(entries, m.group(1), source_tag, sources_seen)


def _derive_from_thresholds(
    repo_root: Path,
    graph: gate.ShippingCallGraph,
    entries: dict[str, dict[str, Any]],
    sources_seen: dict[str, set[str]],
) -> None:
    gt_path = repo_root / "config" / "governance_thresholds.json"
    active_flags: dict[str, str] = {}
    if gt_path.is_file():
        gt = json.loads(gt_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(gt, dict):
            for k, v in gt.items():
                if k.endswith("_enabled") and v is True:
                    # Collect adjacent comment text for hint matching.
                    stem = k.removesuffix("_enabled")
                    comment = " ".join(
                        str(cv)
                        for ck, cv in gt.items()
                        if ck.startswith("_comment")
                        and stem.split("_")[-1] in ck.lower()
                    )
                    active_flags[k] = comment

    schema_path = (
        repo_root / "src" / "gateway" / "governance" / "schemas" / "thresholds.py"
    )
    if schema_path.is_file():
        tree = ast.parse(
            schema_path.read_text(encoding="utf-8", errors="replace"),
            filename=str(schema_path),
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                name = node.target.id
                if (
                    name.endswith("_enabled")
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is True
                ):
                    active_flags.setdefault(name, "")

    for flag, comment in active_flags.items():
        # Strategy 1: explicit callable symbol in flag comment.
        for m in CALLABLE_RE.finditer(comment):
            _add_entry(entries, m.group(1), f"threshold:{flag}", sources_seen)
        # Strategy 2: match exact stem function (e.g. pii_audit_log_enabled -> pii_audit_log)
        stem = flag.removesuffix("_enabled")
        if stem in graph.defs_by_name:
            _add_entry(entries, stem, f"threshold:{flag}", sources_seen)
        # Strategy 3: require >=2 specific stem tokens (length >= 3) to avoid
        # overly broad single-token matches like `audit` matching unrelated helpers.
        tokens = [
            t.rstrip("s")
            for t in stem.split("_")
            if len(t) >= 3 and t not in ("tier1", "enabled")
        ]
        if "cbrn" in tokens:
            for dname in graph.defs_by_name:
                if "cbrn" in dname and (
                    "scan" in dname or "check" in dname or "filter" in dname
                ):
                    _add_entry(entries, dname, f"threshold:{flag}", sources_seen)
        elif len(tokens) >= 2:
            for dname in graph.defs_by_name:
                if all(t in dname for t in tokens) and dname != flag:
                    _add_entry(entries, dname, f"threshold:{flag}", sources_seen)


def _derive_from_allowlists(
    repo_root: Path,
    graph: gate.ShippingCallGraph,
    entries: dict[str, dict[str, Any]],
    sources_seen: dict[str, set[str]],
) -> None:
    """Find `allowed_<plural>` fields with a same-module `validate_<singular>` method."""
    for py_path in gate._iter_shipping_files(repo_root, gate.DEFAULT_SHIPPING_ROOTS):
        rel = str(py_path.relative_to(repo_root))
        try:
            src = py_path.read_text(encoding="utf-8", errors="replace")
            if "allowed_" not in src or "def validate_" not in src:
                continue
            tree = ast.parse(src, filename=rel)
        except SyntaxError:
            continue
        allowed_stems: set[str] = set()
        validate_methods: list[tuple[str | None, str]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                n = node.target.id
                if n.startswith("allowed_") and len(n) > len("allowed_"):
                    raw = n.removeprefix("allowed_")
                    allowed_stems.add(raw)
                    if raw.endswith("s"):
                        allowed_stems.add(raw[:-1])
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(
                        item, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ) and item.name.startswith("validate_"):
                        validate_methods.append((node.name, item.name))
            elif isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and node.name.startswith("validate_"):
                validate_methods.append((None, node.name))
        for cls_name, mname in validate_methods:
            vstem = mname.removeprefix("validate_")
            if vstem in allowed_stems:
                qual = f"{cls_name}.{mname}" if cls_name else mname
                _add_entry(
                    entries, qual, f"allowlist:{rel}:allowed_{vstem}s", sources_seen
                )


def _derive_from_poam_closed(
    repo_root: Path,
    entries: dict[str, dict[str, Any]],
    sources_seen: dict[str, set[str]],
) -> int:
    """Derive symbols cited as `fn()` tokens in Closed POA&M summary + detail rows."""
    poam_path = repo_root / "docs" / "POAM.md"
    if not poam_path.is_file():
        return 0
    hits = gate._extract_poam_closed_symbols(poam_path, include_details=True)
    for row_id, sym in hits:
        _add_entry(entries, sym, f"poam:{row_id}", sources_seen)
    return len(hits)


def derive_manifest(
    repo_root: Path, *, include_poam_closed: bool = True
) -> dict[str, Any]:
    graph = gate.ShippingCallGraph(repo_root)
    entries: dict[str, dict[str, Any]] = {}
    sources_seen: dict[str, set[str]] = {}
    stats: dict[str, int] = {
        "oscal_files": 0,
        "census_active_rows": 0,
        "lula_manifests": 0,
        "poam_closed_hits": 0,
    }

    # 1. OSCAL YAML definitions & SSPs
    oscal_files = sorted(
        list((repo_root / "compliance" / "oscal").glob("*.yaml"))
        + list((repo_root / "compliance" / "oscal" / "components").glob("*.yaml"))
        + list(
            (repo_root / "packages").glob("cage-jurisdiction-*/src/*/data/oscal/*.yaml")
        )
    )
    stats["oscal_files"] = len(oscal_files)
    for of in oscal_files:
        tag = f"oscal:{of.name}"
        _scan_text_for_symbols(
            of.read_text(encoding="utf-8", errors="replace"), tag, entries, sources_seen
        )

    # 2. evidence_claim_census.jsonl (active claims + code_anchors)
    census_path = repo_root / "compliance" / "oscal" / "evidence_claim_census.jsonl"
    if census_path.is_file():
        for line in census_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            verdict = r.get("verdict")
            if verdict in ("NOT_IN_FORCE", "NOT_A_CLAIM", "INHERITED"):
                continue
            stats["census_active_rows"] += 1
            ctrl = r.get("control") or "unknown"
            cust = r.get("custody") or {}
            rb = r.get("read_back") or {}
            blob = " ".join(
                [
                    r.get("claim") or "",
                    " ".join(r.get("evidence_named") or []),
                    cust.get("note") or "",
                    rb.get("check") or "",
                ]
            )
            _scan_text_for_symbols(blob, f"census:{ctrl}", entries, sources_seen)
            for a in r.get("code_anchors") or []:
                if isinstance(a, dict) and a.get("symbol"):
                    _add_entry(
                        entries, str(a["symbol"]), f"census-anchor:{ctrl}", sources_seen
                    )

    # 3. Lula validation manifests
    lula_files = sorted(
        list((repo_root / "compliance" / "lula").glob("lula-validation-*.yaml"))
        + list(
            (repo_root / "packages").glob(
                "cage-jurisdiction-*/src/*/data/lula/lula-validation-*.yaml"
            )
        )
    )
    stats["lula_manifests"] = len(lula_files)
    for lf in lula_files:
        tag = f"lula:{lf.name}"
        _scan_text_for_symbols(
            lf.read_text(encoding="utf-8", errors="replace"), tag, entries, sources_seen
        )

    # 4. governance_thresholds.json + schemas/thresholds.py active *_enabled toggles
    _derive_from_thresholds(repo_root, graph, entries, sources_seen)

    # 5. Same-module allowed_<plural> -> validate_<singular> pairs
    _derive_from_allowlists(repo_root, graph, entries, sources_seen)

    # 6. Closed POA&M rows + detail sections citing backticked fn() tokens
    if include_poam_closed:
        stats["poam_closed_hits"] = _derive_from_poam_closed(
            repo_root, entries, sources_seen
        )

    # Keep only symbols that resolve to a shipping Python definition so the
    # denominator reflects enforceable shipping controls (record unresolved count separately).
    # Deduplicate when both `Cls.method` and bare `method` resolve to the exact same def set.
    resolved_controls: list[dict[str, Any]] = []
    seen_def_sets: dict[tuple[str, ...], dict[str, Any]] = {}
    unresolved_count = 0
    for sym in sorted(entries, key=lambda s: ("." not in s, s)):
        srcs = sorted(sources_seen[sym])
        defs = graph.resolve_defs(sym)
        if not defs:
            unresolved_count += 1
            continue
        key = tuple(sorted(d.symbol_id for d in defs))
        if key in seen_def_sets:
            existing = seen_def_sets[key]
            existing["sources"] = sorted(set(existing["sources"]) | set(srcs))
            continue
        entry = {"id": srcs[0], "symbol": sym, "sources": srcs}
        seen_def_sets[key] = entry
        resolved_controls.append(entry)

    return {
        "repo_root": str(repo_root),
        "derived_from": stats,
        "raw_symbol_candidates": len(entries),
        "unresolved_non_shipping_candidates": unresolved_count,
        "resolved_control_count": len(resolved_controls),
        "controls": resolved_controls,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--no-poam-closed",
        action="store_true",
        help="Exclude docs/POAM.md Closed Findings fn() tokens from derivation.",
    )
    args = parser.parse_args(argv)
    manifest = derive_manifest(
        args.repo_root.resolve(), include_poam_closed=(not args.no_poam_closed)
    )
    args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"Derived manifest -> {args.output}: "
        f"{manifest['resolved_control_count']} resolved shipping controls "
        f"(from {manifest['raw_symbol_candidates']} raw candidates; "
        f"{manifest['unresolved_non_shipping_candidates']} unresolved/non-shipping; "
        f"sources={manifest['derived_from']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
