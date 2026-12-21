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

"""
check_lula_stub_count.py — CI gate for Lula stub manifest accumulation
=======================================================================

Scans ``lula-validation-*.yaml`` manifests in ``compliance/lula/`` (supporting
both OSCAL ``component-definition`` documents with embedded
``back-matter.resources[].description`` Lula payloads and standalone top-level
``domain``/``provider`` documents) and enforces three fail-closed invariants:

1. **Non-vacuous corpus & per-manifest recognition floor**:
   - Every manifest must yield at least one extracted ``domain`` mapping and at
     least one non-empty OPA Rego policy body.
   - Across the corpus, total discovered manifests must meet ``--min-manifests``
     (default ``30`` on live repo scan) and total extracted Rego bodies must
     meet ``--min-rego-bodies`` (default ``30`` on live repo scan). A parser
     that recognizes nothing across a corpus fails closed rather than passing.

2. **Stub classification**:
   A manifest is classified as a **stub** if ANY of the following are true:
   - Any Rego policy body contains ``default allow = true``,
     ``default validate = true``, or an unconditional ``validate := true`` /
     ``validate = true`` / ``allow := true`` assignment (even when helper
     rules remain above it).
   - A ``kubernetes`` domain has an empty/absent ``resources`` list, or an
     ``api`` domain has an empty/absent ``requests`` list.
   - Structured OSCAL/manifest metadata fields (``metadata.title``,
     ``metadata.props``, the pre-``Notes:`` header of ``metadata.remarks``,
     ``control-implementations[].description``/``props``, or
     ``implemented-requirements[].description``/``props``) contain
     ``NotImplemented``, ``TODO``, ``STUB``, ``placeholder``, or
     ``always passes`` (case-insensitive). Free-text ``Notes:`` prose in
     ``metadata.remarks`` is excluded from general keyword matching so
     explanatory remarks do not trigger false positives.
   - Any Rego policy body has fewer than 3 meaningful rule lines.

3. **Downward-only ``.stub-baseline`` ratchet & POAM linkage**:
   - Every stub manifest must be referenced by at least one POAM entry across
     ``docs/POAM.md`` or the regional POAM registers
     (``docs/compliance/{us_fed,eu_ecb,apac_mas,universal}/POAM_*.md``).
   - ``compliance/lula/.stub-baseline`` is a **downward-only** ratchet: adding
     new stub manifests is forbidden. ``--update-baseline`` may only lower (or
     preserve) ``.stub-baseline`` as stubs are hardened into real assertions;
     it refuses (exit 1) if ``stub_count > baseline``.

4. **Nothing is skipped silently**:
   Every YAML/JSON file and subdirectory in ``compliance/lula/`` is either a
   ``lula-validation-*.yaml`` manifest or a declared non-manifest entry
   (``drafts/``, ``schemas/``). Anything else fails
   the gate, so a manifest saved under another name, suffix, or subdirectory
   cannot drop out of the scan unnoticed. Declared entries are listed in the
   output as not scanned.

Usage::

    # In CI & pre-commit — enforces corpus floors, downward baseline, POAM linkage,
    # and live OPA behavioural non-vacuity (paired known-good + known-bad fixtures):
    uv run python scripts/check_lula_stub_count.py

    # After hardening a stub into real assertions (ratchets baseline downward):
    uv run python scripts/check_lula_stub_count.py --update-baseline
"""

from __future__ import annotations

import argparse
import copy
import fnmatch
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

try:
    import yaml
except ImportError:
    print(
        "ERROR: PyYAML is required. Install with: pip install pyyaml",
        file=sys.stderr,
    )
    sys.exit(1)

# ---------------------------------------------------------------------------
# Default paths & floors (relative to repo root)
# ---------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parents[1]
_LULA_DIR = _REPO_ROOT / "compliance" / "lula"
_BASELINE_FILE = _LULA_DIR / ".stub-baseline"
_MANIFEST_GLOB = "lula-validation-*.yaml"
# Decision 3 / D7-deferred corpus assumption (see RFC 0001):
# Both live-corpus floors assume all three first-party jurisdiction wheels
# (cage-jurisdiction-{us-fed,eu-ecb,apac-mas}) plus in-tree compliance/lula/
# universal specs are installed together (34 manifests = 7 universal + 18 US_FED
# + 4 EU_ECB + 5 APAC_MAS after tqp007 retirement and POAM-2026-318 Phase 1). Any
# future D7 single-region build that drops region wheels (e.g. omitting US_FED ->
# 16 manifests, EU_ECB -> 30, APAC_MAS -> 29) must parameterize these floors per
# installed region set rather than relaxing them.
# Sibling hardcoded floors: tests/test_ci_gate_effectiveness.py (>= 30 corpus),
# infra/modules/lula_cron/main.tf (per-region evaluated-spec floor: US_FED >= 24,
# EU_ECB >= 8, APAC_MAS >= 9), and compliance_bridge
# LULA_AUDIT_MIN_MANIFESTS_BY_REGION (authoritative 0-margin runtime ratchet over
# evaluated manifests per deployed region: US_FED=24, EU_ECB=9, APAC_MAS=9;
# distinct from compliance/lula/README.md's 12 corpus-wide Active count).
_LIVE_CORPUS_MIN_MANIFESTS = 32
_LIVE_CORPUS_MIN_REGO_BODIES = 32

#: Suffixes that could hold Lula/OSCAL content. Every such file in the manifest
#: directory must be a manifest or a declared non-manifest entry.
_CONTENT_SUFFIXES: frozenset[str] = frozenset({".yaml", ".yml", ".json"})
#: Entries of compliance/lula/ that are deliberately not scanned as manifests.
_DECLARED_NON_MANIFESTS: frozenset[str] = frozenset({"drafts", "schemas"})

_DEFAULT_RELATIVE_POAM_FILES: tuple[Path, ...] = (
    Path("docs/POAM.md"),
    Path("docs/compliance/us_fed/POAM_US_FED.md"),
    Path("docs/compliance/eu_ecb/POAM_EU_ECB.md"),
    Path("docs/compliance/apac_mas/POAM_APAC_MAS.md"),
    Path("docs/compliance/universal/POAM_ISO42001.md"),
)

_DEFAULT_RELATIVE_SSP_FILES: tuple[Path, ...] = (
    Path("compliance/oscal/system-security-plan.yaml"),
    Path("compliance/oscal/system-security-plan-eu-ecb.yaml"),
    Path("compliance/oscal/system-security-plan-apac-mas.yaml"),
)


def _resolve_repo_path(repo_root: Path, rel_path: str) -> Path:
    """Resolve a repo-relative path directly on disk or via D3 catalog package ownership."""
    direct = repo_root / rel_path
    if direct.exists():
        return direct
    if not (repo_root / "src").is_dir() and not (_REPO_ROOT / "src").is_dir():
        return direct
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    from src.gateway.governance.jurisdiction.catalog import (
        JurisdictionCatalogError,
        resolve_logical_artifact,
    )

    try:
        return resolve_logical_artifact(
            rel_path,
            repo_root=repo_root,
            allow_source_package_fallback=True,
            allow_in_tree_fallback=True,
            allow_absent_catalog_for_explicit_root=True,
        )
    except JurisdictionCatalogError:
        return direct


def discover_lula_manifests(
    repo_root: Path = _REPO_ROOT,
    *,
    lula_dir: Path | None = None,
) -> list[Path]:
    """Discover ``lula-validation-*.yaml`` across ``compliance/lula/`` and catalog packages."""
    resolved_root = repo_root.resolve()
    target_dir = (
        lula_dir.resolve()
        if lula_dir is not None
        else (resolved_root / "compliance" / "lula")
    )
    default_lula = (resolved_root / "compliance" / "lula").resolve()
    if target_dir == default_lula and (
        (resolved_root / "src").is_dir() or (_REPO_ROOT / "src").is_dir()
    ):
        if str(_REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(_REPO_ROOT))
        from src.gateway.governance.jurisdiction.catalog import iter_resolved_artifacts

        pairs = iter_resolved_artifacts(
            "compliance/lula",
            filename_glob=_MANIFEST_GLOB,
            recursive=False,
            repo_root=resolved_root,
            allow_source_package_fallback=True,
            allow_absent_catalog_for_explicit_root=True,
        )
        return sorted(
            (phys for _, phys in pairs if phys.is_file()),
            key=lambda p: p.name,
        )
    return sorted(target_dir.glob(_MANIFEST_GLOB)) if target_dir.is_dir() else []


def verify_readme_manifest_count(
    repo_root: Path = _REPO_ROOT,
    *,
    lula_dir: Path | None = None,
) -> tuple[bool, int, int, str]:
    """Verify discovered Lula manifest count equals unique README manifest references."""
    resolved_root = repo_root.resolve()
    target_dir = (
        lula_dir.resolve()
        if lula_dir is not None
        else (resolved_root / "compliance" / "lula")
    )
    manifests = discover_lula_manifests(resolved_root, lula_dir=target_dir)
    readme_path = target_dir / "README.md"
    if not readme_path.is_file():
        return False, len(manifests), 0, f"ERROR: Missing Lula README: {readme_path}"
    readme_names = set(
        _MANIFEST_NAME_RE.findall(readme_path.read_text(encoding="utf-8"))
    )
    ok = len(manifests) == len(readme_names)
    msg = (
        f"Manifests in corpus (in-tree + catalog packages): {len(manifests)}\n"
        f"Unique manifests referenced in README: {len(readme_names)}"
    )
    if ok:
        msg += f"\nOK: manifest count consistent ({len(manifests)})"
    else:
        msg += (
            "\nERROR: Manifest count mismatch. Add new manifests to "
            "compliance/lula/README.md or move drafts to compliance/lula/drafts/."
        )
    return ok, len(manifests), len(readme_names), msg


_PLANNED_HEADER_RE = re.compile(r"(?m)^#[ \t]*cage-status:[ \t]*planned(?:[ \t]|$)")
_NOT_APPLICABLE_HEADER_RE = re.compile(
    r"(?m)^#[ \t]*cage-status:[ \t]*not-applicable(?:[ \t]|$)"
)
_REGION_RE = re.compile(r"\bRegion\s*:\s*([A-Za-z0-9_-]+)")

# ---------------------------------------------------------------------------
# Stub detection patterns
# ---------------------------------------------------------------------------

# Rego lines that are NOT meaningful rules (comments, blank lines, package
# declarations, import statements, and trivial default lines).
_REGO_NOISE_RE = re.compile(
    r"^\s*("
    r"#.*"  # comment
    r"|package\s+\w+"  # package declaration
    r"|import\s+.*"  # import statement
    r"|default\s+allow\s*=\s*true"  # allow-all stub default
    r"|default\s+validate\s*=\s*false"  # common default
    r"|)\s*$"  # blank line
)

# Structured metadata stub markers (case-insensitive).
_STUB_MARKERS: tuple[str, ...] = (
    "NotImplemented",
    "TODO",
    "STUB",
    "placeholder",
    "always passes",
)

_POAM_ID_TOKEN = r"(?:POAM|AI600|EU|APAC|MAS|ISO)-[\w-]+"
_POAM_HEADING_RE = re.compile(
    rf"^###\s+({_POAM_ID_TOKEN})\b[^\n]*$",
    re.MULTILINE,
)
_ANY_HEADING_RE = re.compile(r"^#{1,3}\s+", re.MULTILINE)
_POAM_TABLE_ROW_RE = re.compile(
    rf"^\s*\|\s*\*?\*?({_POAM_ID_TOKEN})\*?\*?\s*\|(.*)$",
    re.MULTILINE,
)
_MANIFEST_NAME_RE = re.compile(r"lula-validation-[\w-]+\.yaml")


class ManifestResult(NamedTuple):
    name: str
    is_stub: bool
    stub_reasons: list[str]
    has_poam: bool
    poam_ids: list[str]
    rego_body_count: int = 0
    domain_count: int = 0
    structural_errors: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# OSCAL + standalone payload extraction
# ---------------------------------------------------------------------------


def _rego_meaningful_line_count(rego_text: str) -> int:
    """Count non-noise lines in a Rego policy body."""
    return sum(1 for line in rego_text.splitlines() if not _REGO_NOISE_RE.match(line))


def _extract_lula_payloads(
    doc: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract Lula ``domain``/``provider`` payload dicts and any parse errors.

    Supports both:
    - OSCAL ``component-definition.back-matter.resources[].description`` YAML blocks
    - Standalone top-level ``domain`` / ``provider`` mappings
    """
    payloads: list[dict[str, Any]] = []
    errors: list[str] = []

    if "domain" in doc or "provider" in doc:
        payloads.append(doc)

    comp_def = doc.get("component-definition")
    if isinstance(comp_def, dict):
        back_matter = comp_def.get("back-matter")
        if isinstance(back_matter, dict):
            resources = back_matter.get("resources")
            if isinstance(resources, list):
                for idx, resource in enumerate(resources):
                    if not isinstance(resource, dict):
                        continue
                    desc = resource.get("description")
                    if not isinstance(desc, str) or not desc.strip():
                        continue
                    try:
                        embedded = yaml.safe_load(desc)
                    except yaml.YAMLError as exc:
                        errors.append(
                            f"back-matter.resources[{idx}].description YAML error: {exc}"
                        )
                        continue
                    if isinstance(embedded, dict) and (
                        "domain" in embedded or "provider" in embedded
                    ):
                        payloads.append(embedded)

    return payloads, errors


def _extract_domains(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all ``domain`` mappings found in standalone or OSCAL payloads."""
    domains: list[dict[str, Any]] = []
    payloads, _ = _extract_lula_payloads(doc)
    for payload in payloads:
        domain = payload.get("domain")
        if isinstance(domain, dict) and domain:
            domains.append(domain)
    return domains


def _extract_rego_bodies(doc: dict[str, Any]) -> list[str]:
    """Return all non-empty Rego policy bodies found in standalone or OSCAL payloads."""
    bodies: list[str] = []
    payloads, _ = _extract_lula_payloads(doc)
    for payload in payloads:
        provider = payload.get("provider")
        if not isinstance(provider, dict):
            continue
        opa_spec = provider.get("opa-spec") or provider.get("opa") or {}
        if isinstance(opa_spec, dict):
            rego = opa_spec.get("rego") or opa_spec.get("policy")
            if isinstance(rego, str) and rego.strip():
                bodies.append(rego)
    return bodies


def _has_empty_resources(doc: dict[str, Any]) -> bool:
    """Return True if any extracted domain has an empty or absent resource/request list."""
    domains = _extract_domains(doc)
    if not domains:
        return True

    for domain in domains:
        domain_type = domain.get("type", "")
        if domain_type == "kubernetes":
            k8s_spec = domain.get("kubernetes-spec") or domain.get("kubernetes")
            if not isinstance(k8s_spec, dict):
                return True
            resources = k8s_spec.get("resources")
            if not isinstance(resources, list) or len(resources) == 0:
                return True
        elif domain_type == "api":
            api_spec = domain.get("api-spec") or domain.get("api")
            if not isinstance(api_spec, dict):
                return True
            requests = api_spec.get("requests")
            if not isinstance(requests, list) or len(requests) == 0:
                return True

    return False


def _collect_props_strings(props: Any) -> list[str]:
    """Extract name/value strings from an OSCAL ``props`` list."""
    out: list[str] = []
    if not isinstance(props, list):
        return out
    for item in props:
        if isinstance(item, dict):
            for key in ("name", "value"):
                val = item.get(key)
                if val is not None:
                    out.append(str(val))
    return out


def _strip_notes_block(remarks: str) -> str:
    """Return only the structured header before any ``Notes:`` free-text prose."""
    return re.split(r"(?:^|\n)\s*Notes\s*:", remarks, maxsplit=1)[0]


def _has_stub_markers_in_doc(doc: dict[str, Any]) -> list[str]:
    """Return stub markers found in structured OSCAL or standalone metadata fields.

    Free-text ``Notes:`` blocks inside ``metadata.remarks`` are excluded from
    general keyword matching so manifests that explain historical stub migration
    (e.g., ``"non-stub value"`` or ``"deprecated Rego stub confusion"``) are not
    falsely flagged. Explicit ``"always passes"`` assertions are matched across
    all remarks and structured descriptions.
    """
    candidates: list[str] = []
    full_remarks_blocks: list[str] = []

    # Standalone top-level metadata & description
    metadata = doc.get("metadata")
    if isinstance(metadata, dict):
        for key in ("name", "title"):
            val = metadata.get(key)
            if val:
                candidates.append(str(val))
        for map_key in ("annotations", "labels"):
            mapping = metadata.get(map_key)
            if isinstance(mapping, dict):
                candidates.extend(str(v) for v in mapping.values())
        candidates.extend(_collect_props_strings(metadata.get("props")))
        remarks = metadata.get("remarks")
        if isinstance(remarks, str) and remarks:
            candidates.append(_strip_notes_block(remarks))
            full_remarks_blocks.append(remarks)

    description = doc.get("description")
    if description:
        candidates.append(str(description))

    # OSCAL component-definition structured fields
    comp_def = doc.get("component-definition")
    if isinstance(comp_def, dict):
        cd_meta = comp_def.get("metadata")
        if isinstance(cd_meta, dict):
            title = cd_meta.get("title")
            if title:
                candidates.append(str(title))
            candidates.extend(_collect_props_strings(cd_meta.get("props")))
            cd_remarks = cd_meta.get("remarks")
            if isinstance(cd_remarks, str) and cd_remarks:
                candidates.append(_strip_notes_block(cd_remarks))
                full_remarks_blocks.append(cd_remarks)

        components = comp_def.get("components")
        if isinstance(components, list):
            for comp in components:
                if not isinstance(comp, dict):
                    continue
                candidates.extend(_collect_props_strings(comp.get("props")))
                ctrl_impls = comp.get("control-implementations")
                if not isinstance(ctrl_impls, list):
                    continue
                for ci in ctrl_impls:
                    if not isinstance(ci, dict):
                        continue
                    ci_desc = ci.get("description")
                    if ci_desc:
                        candidates.append(str(ci_desc))
                    candidates.extend(_collect_props_strings(ci.get("props")))
                    impl_reqs = ci.get("implemented-requirements")
                    if not isinstance(impl_reqs, list):
                        continue
                    for ir in impl_reqs:
                        if not isinstance(ir, dict):
                            continue
                        ir_desc = ir.get("description")
                        if ir_desc:
                            candidates.append(str(ir_desc))
                        candidates.extend(_collect_props_strings(ir.get("props")))
                        ir_remarks = ir.get("remarks")
                        if isinstance(ir_remarks, str) and ir_remarks:
                            candidates.append(_strip_notes_block(ir_remarks))
                            full_remarks_blocks.append(ir_remarks)

    combined = " ".join(candidates).lower()
    found: list[str] = []
    for marker in _STUB_MARKERS:
        if marker.lower() in combined:
            found.append(marker)

    if "always passes" not in found:
        full_remarks_lower = " ".join(full_remarks_blocks).lower()
        if "always passes" in full_remarks_lower:
            found.append("always passes")

    return found


def classify_manifest(path: Path) -> ManifestResult:
    """Classify a single Lula manifest as stub or active, failing closed on vacuous structure."""
    raw_text = path.read_text(encoding="utf-8")
    stub_reasons: list[str] = []
    structural_errors: list[str] = []

    try:
        doc = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        msg = f"YAML parse error: {exc}"
        return ManifestResult(
            name=path.name,
            is_stub=True,
            stub_reasons=[msg],
            has_poam=False,
            poam_ids=[],
            rego_body_count=0,
            domain_count=0,
            structural_errors=(msg,),
        )

    if not isinstance(doc, dict):
        msg = "document is not a YAML mapping"
        return ManifestResult(
            name=path.name,
            is_stub=True,
            stub_reasons=[msg],
            has_poam=False,
            poam_ids=[],
            rego_body_count=0,
            domain_count=0,
            structural_errors=(msg,),
        )

    _, payload_errors = _extract_lula_payloads(doc)
    structural_errors.extend(payload_errors)
    stub_reasons.extend(payload_errors)

    domains = _extract_domains(doc)
    if not domains:
        msg = (
            "no domain mapping extracted from back-matter.resources[].description "
            "or top-level domain"
        )
        structural_errors.append(msg)
        stub_reasons.append(msg)

    rego_bodies = _extract_rego_bodies(doc)
    if not rego_bodies:
        msg = (
            "no Rego policy body extracted from back-matter.resources[].description "
            "or provider"
        )
        structural_errors.append(msg)
        stub_reasons.append(msg)

    # Check 1 & 4: Rego allow-all rule/default or fewer than 3 meaningful rule lines
    for rego in rego_bodies:
        clean_rego = "\n".join(
            line
            for line in rego.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
        if re.search(r"\bdefault\s+allow\s*=\s*true\b", clean_rego):
            stub_reasons.append("Rego contains 'default allow = true' (allow-all stub)")
        elif re.search(
            r"\b(?:default\s+)?(?:allow|validate)\s*:?=\s*true\b",
            clean_rego,
        ):
            stub_reasons.append(
                "Rego contains unconditional allow/validate = true (allow-all stub)"
            )
        meaningful = _rego_meaningful_line_count(rego)
        if meaningful < 3:
            stub_reasons.append(
                f"Rego has only {meaningful} meaningful rule line(s) "
                f"(threshold: 3) — policy body is effectively empty"
            )

    # Check 2: empty or absent resources/requests list in extracted domain(s)
    if domains and _has_empty_resources(doc):
        stub_reasons.append(
            "domain resources/requests list is empty or absent "
            "(no target resources to validate)"
        )

    # Check 3: stub markers in structured OSCAL/manifest fields (excluding Notes: prose)
    markers = _has_stub_markers_in_doc(doc)
    if markers:
        stub_reasons.append(
            f"structured metadata/OSCAL fields contain stub marker(s): {', '.join(markers)}"
        )

    seen: set[str] = set()
    unique_reasons: list[str] = []
    for reason in stub_reasons:
        if reason not in seen:
            seen.add(reason)
            unique_reasons.append(reason)

    return ManifestResult(
        name=path.name,
        is_stub=bool(unique_reasons),
        stub_reasons=unique_reasons,
        has_poam=False,
        poam_ids=[],
        rego_body_count=len(rego_bodies),
        domain_count=len(domains),
        structural_errors=tuple(structural_errors),
    )


# ---------------------------------------------------------------------------
# Directory classification (nothing is skipped silently)
# ---------------------------------------------------------------------------


def unrecognized_entries(lula_dir: Path) -> list[str]:
    """Return entries the manifest scan would otherwise skip without saying so.

    Every YAML/JSON file and subdirectory in ``lula_dir`` must be either a
    ``lula-validation-*.yaml`` manifest or a declared non-manifest entry, so a
    manifest saved under another name, suffix, or subdirectory cannot drop out
    of the scan unnoticed.
    """
    found: list[str] = []
    for entry in sorted(lula_dir.iterdir()):
        if entry.name in _DECLARED_NON_MANIFESTS:
            continue
        if entry.is_dir():
            found.append(f"{entry.name}/")
        elif entry.suffix.lower() in _CONTENT_SUFFIXES and not fnmatch.fnmatchcase(
            entry.name, _MANIFEST_GLOB
        ):
            found.append(entry.name)
    return found


def declared_entries(lula_dir: Path) -> list[str]:
    """Return the declared non-manifest entries present in ``lula_dir``."""
    return [
        f"{entry.name}/" if entry.is_dir() else entry.name
        for entry in sorted(lula_dir.iterdir())
        if entry.name in _DECLARED_NON_MANIFESTS
    ]


# ---------------------------------------------------------------------------
# POAM coverage
# ---------------------------------------------------------------------------


def _record_poam_mentions(
    manifest_to_poam: dict[str, list[str]],
    poam_id: str,
    text_block: str,
) -> None:
    for match in _MANIFEST_NAME_RE.finditer(text_block):
        fname = match.group(0)
        ids = manifest_to_poam.setdefault(fname, [])
        if poam_id not in ids:
            ids.append(poam_id)


def _load_poam_references(
    poam_paths: Path | Sequence[Path],
) -> dict[str, list[str]]:
    """Parse central and regional POAM Markdown files for Lula manifest references.

    Recognises both:
    - ``### <ID>`` Markdown sections (bounded at the next ``#``/``##``/``###`` heading)
    - Markdown table rows (``| <ID> | ... |``)
    """
    paths: Sequence[Path] = (
        [poam_paths] if isinstance(poam_paths, Path) else list(poam_paths)
    )
    manifest_to_poam: dict[str, list[str]] = {}

    for poam_path in paths:
        if not poam_path.exists():
            continue
        text = poam_path.read_text(encoding="utf-8")

        # 1. ### <ID> sections (bounded at the next heading so trailing summary
        # tables are never attributed to the preceding entry).
        for heading_match in _POAM_HEADING_RE.finditer(text):
            poam_id = heading_match.group(1)
            body_start = heading_match.end()
            next_heading = _ANY_HEADING_RE.search(text, pos=body_start)
            body_end = next_heading.start() if next_heading else len(text)
            _record_poam_mentions(manifest_to_poam, poam_id, text[body_start:body_end])

        # 2. Markdown table rows: | <ID> | ... |
        for row_match in _POAM_TABLE_ROW_RE.finditer(text):
            poam_id = row_match.group(1)
            row_tail = row_match.group(2)
            _record_poam_mentions(manifest_to_poam, poam_id, row_tail)

    return manifest_to_poam


def check_poam_coverage(
    results: list[ManifestResult],
    poam_refs: dict[str, list[str]],
) -> list[ManifestResult]:
    """Annotate each stub result with its POAM coverage."""
    updated: list[ManifestResult] = []
    for r in results:
        if r.is_stub:
            ids = list(poam_refs.get(r.name, []))
            updated.append(
                ManifestResult(
                    name=r.name,
                    is_stub=r.is_stub,
                    stub_reasons=r.stub_reasons,
                    has_poam=bool(ids),
                    poam_ids=ids,
                    rego_body_count=r.rego_body_count,
                    domain_count=r.domain_count,
                    structural_errors=r.structural_errors,
                )
            )
        else:
            updated.append(r)
    return updated


# ---------------------------------------------------------------------------
# Bidirectional # cage-status <-> SSP implementation-status parity
# ---------------------------------------------------------------------------


def has_planned_header(raw_text: str) -> bool:
    """Return True when a Lula manifest carries ``# cage-status: planned``."""
    return bool(_PLANNED_HEADER_RE.search(raw_text))


def has_not_applicable_header(raw_text: str) -> bool:
    """Return True when a Lula manifest carries ``# cage-status: not-applicable``."""
    return bool(_NOT_APPLICABLE_HEADER_RE.search(raw_text))


def extract_cage_status(raw_text: str) -> str:
    """Return ``'not-applicable'``, ``'planned'``, or ``'active'`` for a Lula manifest."""
    if has_not_applicable_header(raw_text):
        return "not-applicable"
    if has_planned_header(raw_text):
        return "planned"
    return "active"


def normalize_ssp_control_id(raw: str) -> str:
    """Canonicalize a Lula or OSCAL SSP ``control-id`` for 1-to-1 matching.

    Examples:
        ``ac2`` / ``AC-2`` -> ``ac-2``
        ``a52`` / ``A.5.2`` -> ``a.5.2``
        ``A.4`` -> ``a.4``
        ``EU_AI_ACT_ART27`` -> ``eu-ai-act-art27``
        ``mas-notice655`` -> ``mas-notice-655``
    """
    cid = raw.strip().lower().replace("_", "-")
    m_iso_pair = re.fullmatch(r"a(\d)(\d)", cid)
    if m_iso_pair:
        return f"a.{m_iso_pair.group(1)}.{m_iso_pair.group(2)}"
    m_iso_single = re.fullmatch(r"a(\d)", cid)
    if m_iso_single:
        return f"a.{m_iso_single.group(1)}"
    m_mas_notice = re.fullmatch(r"mas-notice(\d+)", cid)
    if m_mas_notice:
        return f"mas-notice-{m_mas_notice.group(1)}"
    m_nist = re.fullmatch(r"([a-z]{2})(\d+)(\.\d+)?", cid)
    if m_nist:
        return f"{m_nist.group(1)}-{m_nist.group(2)}{m_nist.group(3) or ''}"
    return cid


def _extract_ssp_node_status(node: dict[str, Any]) -> str | None:
    impl_st = node.get("implementation-status")
    if isinstance(impl_st, dict) and impl_st.get("state"):
        return str(impl_st["state"]).strip().lower()
    props = node.get("props")
    if isinstance(props, list):
        for prop in props:
            if isinstance(prop, dict) and prop.get("name") in (
                "implementation-status",
                "implementation_status",
            ):
                val = prop.get("value")
                if val is not None and str(val).strip():
                    return str(val).strip().lower()
    return None


def _extract_manifest_controls_and_region(
    path: Path,
) -> tuple[str, list[str], str | None, list[str]]:
    """Return ``(cage_status, control_ids, region, parse_errors)`` for ``path``."""
    raw_text = path.read_text(encoding="utf-8")
    cage_status = extract_cage_status(raw_text)
    if has_planned_header(raw_text) and has_not_applicable_header(raw_text):
        return (
            cage_status,
            [],
            None,
            [
                f"{path.name}: conflicting '# cage-status: planned' and "
                f"'# cage-status: not-applicable' headers"
            ],
        )
    try:
        doc = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        return cage_status, [], None, [f"{path.name}: YAML parse error: {exc}"]
    if not isinstance(doc, dict):
        return cage_status, [], None, [f"{path.name}: document is not a YAML mapping"]

    control_ids: list[str] = []
    region: str | None = None

    comp_def = doc.get("component-definition")
    if isinstance(comp_def, dict):
        cd_meta = comp_def.get("metadata")
        if isinstance(cd_meta, dict):
            remarks = cd_meta.get("remarks")
            if isinstance(remarks, str):
                m_reg = _REGION_RE.search(remarks)
                if m_reg:
                    region = m_reg.group(1).upper()
        for comp in comp_def.get("components") or []:
            if not isinstance(comp, dict):
                continue
            for ci in comp.get("control-implementations") or []:
                if not isinstance(ci, dict):
                    continue
                if region is None and isinstance(ci.get("description"), str):
                    m_reg = _REGION_RE.search(ci["description"])
                    if m_reg:
                        region = m_reg.group(1).upper()
                for ir in ci.get("implemented-requirements") or []:
                    if isinstance(ir, dict) and ir.get("control-id"):
                        cid = str(ir["control-id"]).strip()
                        if cid and cid not in control_ids:
                            control_ids.append(cid)

    # Support standalone manifest metadata.control-id in synthetic fixtures
    meta = doc.get("metadata")
    if not control_ids and isinstance(meta, dict) and meta.get("control-id"):
        control_ids.append(str(meta["control-id"]).strip())

    if not control_ids:
        return (
            cage_status,
            [],
            region,
            [
                f"{path.name}: missing implemented-requirements[].control-id "
                f"(cannot resolve SSP status parity)"
            ],
        )
    return cage_status, control_ids, region, []


def _select_target_ssp_names(
    region: str | None, available_names: Sequence[str]
) -> list[str]:
    """Select the regional or baseline SSP filename(s) for a Lula manifest."""
    avail_set = set(available_names)
    if region == "EU_ECB" and "system-security-plan-eu-ecb.yaml" in avail_set:
        return ["system-security-plan-eu-ecb.yaml"]
    if region == "APAC_MAS" and "system-security-plan-apac-mas.yaml" in avail_set:
        return ["system-security-plan-apac-mas.yaml"]
    if region in ("US_FED", "ALL", None) and "system-security-plan.yaml" in avail_set:
        return ["system-security-plan.yaml"]
    return list(available_names)


def _effective_ssp_status_for_manifest(
    req_status: str | None,
    bycomp_lula_status: dict[str, str],
    manifest_name: str,
) -> str | None:
    """Resolve the SSP status governing ``manifest_name`` (supporting split controls)."""
    if req_status in ("partially-implemented", "partial"):
        bc_st = bycomp_lula_status.get(manifest_name)
        if bc_st in ("planned", "not-applicable"):
            return bc_st
    return req_status


def _parity_mismatch_message(
    manifest_name: str,
    manifest_status: str,
    ssp_name: str,
    ssp_raw_cid: str,
    eff_status: str | None,
) -> str | None:
    if eff_status is None:
        return (
            f"Lula<->SSP missing status: {ssp_name} control {ssp_raw_cid!r} "
            f"(backing {manifest_name}) has no implementation-status."
        )
    if (
        manifest_status in ("planned", "not-applicable")
        and eff_status != manifest_status
    ):
        return (
            f"Lula<->SSP status drift: {manifest_name} has "
            f"'# cage-status: {manifest_status}' but {ssp_name} control "
            f"{ssp_raw_cid!r} has implementation-status={eff_status!r} "
            f"(expected {manifest_status!r})."
        )
    if manifest_status != "planned" and eff_status == "planned":
        return (
            f"Lula<->SSP status drift: {ssp_name} control {ssp_raw_cid!r} has "
            f"implementation-status='planned' while {manifest_name} lacks "
            f"'# cage-status: planned'."
        )
    if manifest_status != "not-applicable" and eff_status == "not-applicable":
        return (
            f"Lula<->SSP status drift: {ssp_name} control {ssp_raw_cid!r} has "
            f"implementation-status='not-applicable' while {manifest_name} lacks "
            f"'# cage-status: not-applicable'."
        )
    return None


def check_lula_ssp_status_parity(
    manifest_files: Sequence[Path],
    ssp_files: Sequence[Path],
) -> tuple[list[str], int, int]:
    """Enforce bidirectional ``# cage-status`` <-> SSP ``implementation-status`` parity.

    Returns ``(errors, non_active_count, active_count)``.
    """
    errors: list[str] = []
    existing_ssps = [p for p in ssp_files if p.is_file()]
    if not existing_ssps:
        missing_str = ", ".join(str(p) for p in ssp_files) or "<none>"
        return (
            [f"No OSCAL SSP files found for Lula<->SSP parity check ({missing_str})."],
            0,
            0,
        )

    ssp_index: dict[
        str, dict[str, list[tuple[str, str | None, set[str], dict[str, str]]]]
    ] = {}
    ssp_all_reqs: list[tuple[str, str, str, str | None, set[str], dict[str, str]]] = []

    for ssp_path in existing_ssps:
        try:
            ssp_doc = yaml.safe_load(ssp_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{ssp_path.name}: YAML parse error: {exc}")
            continue
        if not isinstance(ssp_doc, dict) or not isinstance(
            ssp_doc.get("system-security-plan"), dict
        ):
            errors.append(f"{ssp_path.name}: missing top-level 'system-security-plan'")
            continue
        ci = ssp_doc["system-security-plan"].get("control-implementation") or {}
        reqs = ci.get("implemented-requirements") if isinstance(ci, dict) else None
        if not isinstance(reqs, list) or not reqs:
            errors.append(
                f"{ssp_path.name}: empty or missing control-implementation.implemented-requirements"
            )
            continue

        per_ssp: dict[str, list[tuple[str, str | None, set[str], dict[str, str]]]] = {}
        for req in reqs:
            if not isinstance(req, dict) or not req.get("control-id"):
                continue
            raw_cid = str(req["control-id"]).strip()
            norm_cid = normalize_ssp_control_id(raw_cid)
            req_status = _extract_ssp_node_status(req)
            raw_req_dump = yaml.safe_dump(req, sort_keys=False)
            cited_lula = set(_MANIFEST_NAME_RE.findall(raw_req_dump))
            bycomp_lula_status: dict[str, str] = {}
            for bc in req.get("by-components") or []:
                if not isinstance(bc, dict):
                    continue
                bc_st = _extract_ssp_node_status(bc)
                if bc_st:
                    bc_dump = yaml.safe_dump(bc, sort_keys=False)
                    for bc_m in _MANIFEST_NAME_RE.findall(bc_dump):
                        bycomp_lula_status[bc_m] = bc_st
            per_ssp.setdefault(norm_cid, []).append(
                (raw_cid, req_status, cited_lula, bycomp_lula_status)
            )
            ssp_all_reqs.append(
                (
                    ssp_path.name,
                    raw_cid,
                    norm_cid,
                    req_status,
                    cited_lula,
                    bycomp_lula_status,
                )
            )
        ssp_index[ssp_path.name] = per_ssp

    if errors:
        return errors, 0, 0

    manifest_by_name: dict[str, tuple[str, list[str], str | None]] = {}
    manifests_by_region_and_cid: dict[tuple[str, str], list[str]] = {}
    non_active_count = 0
    active_count = 0
    available_ssp_names = list(ssp_index.keys())

    # 1. Forward check: every Lula manifest -> target SSP requirement(s)
    for m_path in sorted(manifest_files, key=lambda p: p.name):
        m_status, cids, region, m_errs = _extract_manifest_controls_and_region(m_path)
        if m_status == "active":
            active_count += 1
        else:
            non_active_count += 1
        if m_errs:
            errors.extend(m_errs)
            continue

        manifest_by_name[m_path.name] = (m_status, cids, region)
        target_ssps = _select_target_ssp_names(region, available_ssp_names)

        for raw_cid in cids:
            norm_cid = normalize_ssp_control_id(raw_cid)
            matched_entries: list[tuple[str, str, str | None, dict[str, str]]] = []
            m_nist_enh = re.fullmatch(r"([a-z]{2}-\d+)\.\d+", norm_cid)
            parent_nist_cid = m_nist_enh.group(1) if m_nist_enh else None
            for ssp_name in target_ssps:
                per_ssp = ssp_index.get(ssp_name, {})
                lookup_cid = (
                    norm_cid
                    if norm_cid in per_ssp or parent_nist_cid is None
                    else (parent_nist_cid if parent_nist_cid in per_ssp else norm_cid)
                )
                manifests_by_region_and_cid.setdefault(
                    (ssp_name, lookup_cid), []
                ).append(m_path.name)
                for ssp_raw_cid, ssp_status, _, bc_map in per_ssp.get(lookup_cid, []):
                    matched_entries.append((ssp_name, ssp_raw_cid, ssp_status, bc_map))

            if not matched_entries and region not in ("EU_ECB", "APAC_MAS"):
                for ssp_name in available_ssp_names:
                    if ssp_name in target_ssps:
                        continue
                    for ssp_raw_cid, ssp_status, _, bc_map in ssp_index.get(
                        ssp_name, {}
                    ).get(norm_cid, []):
                        matched_entries.append(
                            (ssp_name, ssp_raw_cid, ssp_status, bc_map)
                        )
                        manifests_by_region_and_cid.setdefault(
                            (ssp_name, norm_cid), []
                        ).append(m_path.name)

            if not matched_entries:
                errors.append(
                    f"Lula<->SSP unresolved control-id: {m_path.name} declares "
                    f"control-id={raw_cid!r} (normalized={norm_cid!r}, region={region or 'default'}) "
                    f"which was not found in {', '.join(target_ssps)}."
                )
                continue

            for ssp_name, ssp_raw_cid, ssp_status, bc_map in matched_entries:
                eff_status = _effective_ssp_status_for_manifest(
                    ssp_status, bc_map, m_path.name
                )
                msg = _parity_mismatch_message(
                    m_path.name, m_status, ssp_name, ssp_raw_cid, eff_status
                )
                if msg:
                    errors.append(msg)

    # 2. Reverse check: every SSP requirement citing or backed by a Lula manifest
    seen_errors = set(errors)
    for (
        ssp_name,
        ssp_raw_cid,
        norm_cid,
        ssp_status,
        cited_lula,
        bc_map,
    ) in ssp_all_reqs:
        backing_names = set(manifests_by_region_and_cid.get((ssp_name, norm_cid), []))
        for cited_name in sorted(cited_lula):
            if cited_name not in manifest_by_name:
                msg = (
                    f"Lula<->SSP dangling reference: {ssp_name} control {ssp_raw_cid!r} "
                    f"cites {cited_name!r}, which does not exist in scanned Lula manifests."
                )
                if msg not in seen_errors:
                    errors.append(msg)
                    seen_errors.add(msg)
            else:
                backing_names.add(cited_name)

        for m_name in sorted(backing_names):
            m_status, _, _ = manifest_by_name[m_name]
            eff_status = _effective_ssp_status_for_manifest(ssp_status, bc_map, m_name)
            mismatch = _parity_mismatch_message(
                m_name, m_status, ssp_name, ssp_raw_cid, eff_status
            )
            if mismatch and mismatch not in seen_errors:
                errors.append(mismatch)
                seen_errors.add(mismatch)

    return errors, non_active_count, active_count


# ---------------------------------------------------------------------------
# Baseline I/O
# ---------------------------------------------------------------------------


def _read_baseline(baseline_file: Path = _BASELINE_FILE) -> int | None:
    """Read the stub count baseline. Returns None if missing or malformed."""
    if not baseline_file.exists():
        return None
    try:
        value = int(baseline_file.read_text(encoding="utf-8").strip())
    except ValueError:
        return None
    return value if value >= 0 else None


def _write_baseline(count: int, baseline_file: Path = _BASELINE_FILE) -> None:
    """Write the stub count baseline."""
    baseline_file.write_text(f"{count}\n", encoding="utf-8")


def _display_path(path: Path, repo_root: Path) -> str:
    try:
        return str(path.relative_to(repo_root))
    except ValueError:
        return str(path)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

_COL_NAME = 52
_COL_STUB = 8
_COL_POAM = 30


def _print_table(results: list[ManifestResult]) -> None:
    header = (
        f"{'Manifest':<{_COL_NAME}} {'Stub?':<{_COL_STUB}} {'POAM IDs':<{_COL_POAM}}"
    )
    sep = "-" * len(header)
    print(header)
    print(sep)
    for r in sorted(results, key=lambda x: x.name):
        stub_label = "YES" if r.is_stub else "no"
        poam_label = ", ".join(r.poam_ids) if r.poam_ids else ("—" if r.is_stub else "")
        print(
            f"{r.name:<{_COL_NAME}} {stub_label:<{_COL_STUB}} {poam_label:<{_COL_POAM}}"
        )
    print(sep)


def _print_stub_details(results: list[ManifestResult]) -> None:
    stubs = [r for r in results if r.is_stub]
    if not stubs:
        return
    print("\nStub detection details:")
    for r in stubs:
        print(f"\n  {r.name}")
        for reason in r.stub_reasons:
            print(f"    • {reason}")
        if r.has_poam:
            print(f"    ✓ POAM entry: {', '.join(r.poam_ids)}")
        else:
            print(
                "    ✗ NO POAM ENTRY — reference this manifest in docs/POAM.md or "
                "regional POAM_*.md"
            )


# ---------------------------------------------------------------------------
# Behavioural OPA fixture evaluation (POAM-2026-313)
# ---------------------------------------------------------------------------


def load_active_manifest_names(
    repo_root: Path, *, lula_dir: Path | None = None
) -> set[str]:
    """Return manifest filenames rated ``✅ Active`` in ``compliance/lula/README.md``."""
    readme = (lula_dir or (repo_root / "compliance" / "lula")) / "README.md"
    if not readme.is_file():
        return set()
    active: set[str] = set()
    for line in readme.read_text(encoding="utf-8").splitlines():
        if "\u2705 Active" in line and "lula-validation-" in line:
            match = _MANIFEST_NAME_RE.search(line)
            if match:
                active.add(match.group(0))
    return active


def _extract_cm_data_keys(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract ``cm.data.<KEY>`` configmap keys inspected by a payload's Rego."""
    provider = payload.get("provider")
    rego = (
        provider.get("opa-spec", {}).get("rego", "")
        if isinstance(provider, Mapping)
        else ""
    )
    if not isinstance(rego, str) or not rego:
        return ()
    seen: list[str] = []
    for match in re.finditer(r"\bcm\.data\.([A-Z][A-Z0-9_]*)\b", rego):
        key = match.group(1)
        if key not in seen:
            seen.append(key)
    return tuple(seen)


def _bare_k8s_deployments(
    extra_empty_env: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Minimal bare Deployments with real workload names but unconfigured placeholders."""
    base_env = [
        {"name": "REDIS_URL", "value": ""},
        {"name": "KMS_GOVERNANCE_KEY", "value": ""},
        {"name": "CAGE_KMS_PROVIDER", "value": ""},
        {"name": "OPA_URL", "value": ""},
        *({"name": key, "value": ""} for key in extra_empty_env),
    ]
    return [
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": name, "labels": {}, "annotations": {}},
            "spec": {
                "template": {
                    "metadata": {"labels": {}, "annotations": {}},
                    "spec": {
                        "serviceAccountName": "default",
                        "containers": [
                            {
                                "name": name,
                                "image": "example.com/app:latest",
                                "imagePullPolicy": "Always",
                                "env": [dict(entry) for entry in base_env],
                            }
                        ],
                    },
                }
            },
            "status": {"readyReplicas": 1},
        }
        for name in ("gateway", "compliance-bridge")
    ]


def _compliant_gateway_deployment(
    cm_data_keys: Sequence[str] = (),
) -> dict[str, Any]:
    """Return a full compliant gateway Deployment satisfying non-stub Active controls."""
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "gateway",
            "labels": {"app": "gateway"},
            "annotations": {},
        },
        "spec": {
            "replicas": 1,
            "template": {
                "metadata": {
                    "labels": {"app": "gateway"},
                    "annotations": {"cage.io/redis-ca-sha256": "a" * 64},
                },
                "spec": {
                    "serviceAccountName": "cage-gateway-sa",
                    "volumes": [
                        {"name": "redis-ca", "configMap": {"name": "cage-redis-ca"}}
                    ],
                    "initContainers": [
                        {
                            "name": "opa",
                            "image": (
                                "mirror.gcr.io/openpolicyagent/opa@sha256:" + "b" * 64
                            ),
                            "imagePullPolicy": "IfNotPresent",
                            "restartPolicy": "Always",
                            "args": [
                                "run",
                                "--server",
                                "--addr=unix:///var/run/opa/opa.sock",
                                "--authorization=basic",
                            ],
                            "securityContext": {"readOnlyRootFilesystem": True},
                        }
                    ],
                    "containers": [
                        {
                            "name": "gateway",
                            "image": (
                                "us-central1-docker.pkg.dev/cage/gw@sha256:" + "c" * 64
                            ),
                            "imagePullPolicy": "IfNotPresent",
                            "envFrom": [{"secretRef": {"name": "gateway-secrets"}}],
                            "volumeMounts": [
                                {
                                    "name": "redis-ca",
                                    "mountPath": "/etc/cage/tls/redis",
                                    "readOnly": True,
                                }
                            ],
                            "env": [
                                {
                                    "name": "REDIS_URL",
                                    "value": "rediss://10.0.0.5:6379/0",
                                },
                                {
                                    "name": "REDIS_CA_CERT_PATH",
                                    "value": "/etc/cage/tls/redis/ca.pem",
                                },
                                {
                                    "name": "OPA_URL",
                                    "value": "http+unix://%2Fvar%2Frun%2Fopa%2Fopa.sock",
                                },
                                {
                                    "name": "CAGE_TRUSTED_CLIENT_IDENTITIES",
                                    "value": "spiffe://cluster.local/ns/governance-stack/sa/cage-advisor-sa",
                                },
                                {
                                    "name": "OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_SANITIZE_FIELDS",
                                    "value": ".*",
                                },
                                {"name": "CAGE_CBF_STRICT_MODE", "value": "true"},
                                {"name": "CAGE_KMS_PROVIDER", "value": "gcp_kms"},
                                {
                                    "name": "KMS_GOVERNANCE_KEY",
                                    "value": "projects/p/locations/us/keyRings/k/cryptoKeys/g/cryptoKeyVersions/1",
                                },
                                {"name": "EVIDENCE_STREAM_ENABLED", "value": "true"},
                                {"name": "EVIDENCE_CHAIN_BLOCKING", "value": "true"},
                                {
                                    "name": "CAGE_NORMATIVE_PROVIDER",
                                    "value": "provider_01",
                                },
                                {
                                    "name": "CAGE_NORMATIVE_ENDPOINT",
                                    "value": "https://normative.hitl-test.internal/cage/validate",
                                },
                                {
                                    "name": "CAGE_NORMATIVE_API_KEY_SECRET",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "gateway-secrets",
                                            "key": "CAGE_NORMATIVE_API_KEY_SECRET",
                                        }
                                    },
                                },
                                *(
                                    {
                                        "name": key,
                                        "valueFrom": {
                                            "configMapKeyRef": {
                                                "name": "cage-deployment"
                                            }
                                        },
                                    }
                                    for key in cm_data_keys
                                ),
                            ],
                        }
                    ],
                },
            },
        },
        "status": {"readyReplicas": 1},
    }


def _compliant_bridge_deployment() -> dict[str, Any]:
    """Return a full compliant compliance-bridge Deployment for Active controls."""
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "compliance-bridge",
            "labels": {"app": "compliance-bridge"},
            "annotations": {},
        },
        "spec": {
            "replicas": 1,
            "template": {
                "metadata": {
                    "labels": {"app": "compliance-bridge"},
                    "annotations": {"cage.io/redis-ca-sha256": "d" * 64},
                },
                "spec": {
                    "serviceAccountName": "cage-bridge-sa",
                    "volumes": [
                        {"name": "redis-ca", "configMap": {"name": "cage-redis-ca"}}
                    ],
                    "containers": [
                        {
                            "name": "compliance-bridge",
                            "image": (
                                "us-central1-docker.pkg.dev/cage/bridge@sha256:"
                                + "e" * 64
                            ),
                            "imagePullPolicy": "IfNotPresent",
                            "volumeMounts": [
                                {
                                    "name": "redis-ca",
                                    "mountPath": "/etc/cage/tls/redis",
                                    "readOnly": True,
                                }
                            ],
                            "env": [
                                {
                                    "name": "REDIS_CA_CERT_PATH",
                                    "value": "/etc/cage/tls/redis/ca.pem",
                                },
                                {"name": "EVIDENCE_COLD_STORE", "value": "gcs"},
                                {
                                    "name": "EVIDENCE_COLD_STORE_BUCKET",
                                    "value": "cage-evidence-worm",
                                },
                                {"name": "EVIDENCE_STREAM_ENABLED", "value": "true"},
                                {
                                    "name": "OSCAL_REQUIRE_VERIFIED_CUSTODY",
                                    "value": "true",
                                },
                            ],
                        }
                    ],
                },
            },
        },
        "status": {"readyReplicas": 1},
    }


def _compliant_k8s_fixture_for_kind(
    res_kind: str,
    *,
    single_object: bool = False,
    cm_data_keys: Sequence[str] = (),
) -> Any:
    """Return compliant Kubernetes resource payload(s) for a plural resource kind.

    When ``single_object`` is True (``resource-rule.name`` is set for a named
    ``GET`` query in Lula v0.16.0, e.g. ``POAM-2026-283``), return the single
    resource object rather than a list.
    """
    items: list[dict[str, Any]]
    if res_kind == "deployments":
        items = [
            _compliant_gateway_deployment(cm_data_keys=cm_data_keys),
            _compliant_bridge_deployment(),
        ]
    elif res_kind == "configmaps":
        items = [
            {
                "metadata": {
                    "name": "opa-policies",
                    "labels": {"compliance.iso42001/enabled": "true"},
                },
                "data": {
                    "trade_governance.rego": (
                        "package trade.governance\n"
                        "# quota_available token_quota\n"
                        "allow := false\n"
                    )
                },
            },
            {
                "metadata": {
                    "name": "opa-system-authz",
                    "labels": {"compliance.iso42001/enabled": "true"},
                },
                "data": {
                    "system_authz.rego": "package system.authz\ndefault allow := false\n"
                },
            },
            {
                "metadata": {"name": "cage-deployment", "labels": {}},
                "data": dict.fromkeys(cm_data_keys, "EU_ECB"),
            },
        ]
    elif res_kind == "secrets":
        items = [
            {
                "metadata": {"name": "gateway-secrets"},
                "type": "Opaque",
                "data": {"k": "dg=="},
            }
        ]
    elif res_kind == "serviceaccounts":
        items = [
            {
                "metadata": {
                    "name": "cage-gateway-sa",
                    "labels": {"cage.io/account-purpose": "gateway"},
                }
            }
        ]
    elif res_kind == "pods":
        items = [
            {
                "metadata": {"name": "gateway-pod"},
                "spec": {"serviceAccountName": "cage-gateway-sa"},
            }
        ]
    elif res_kind == "daemonsets":
        items = [
            {
                "metadata": {"name": "anetd"},
                "status": {"desiredNumberScheduled": 3, "numberReady": 3},
            }
        ]
    elif res_kind == "networkpolicies":
        items = [
            {"metadata": {"name": n}, "spec": {"policyTypes": ["Ingress", "Egress"]}}
            for n in (
                "default-deny-ingress",
                "default-deny-external-egress",
                "gateway-egress-l3-l4",
            )
        ]
    elif res_kind == "servers":
        items = [
            {
                "metadata": {"name": "gateway-http"},
                "spec": {"podSelector": {"matchLabels": {"app": "gateway"}}},
            }
        ]
    elif res_kind == "authorizationpolicies":
        items = [
            {
                "metadata": {"name": n},
                "spec": {
                    "requiredAuthenticationRefs": [{"kind": "MeshTLSAuthentication"}]
                },
            }
            for n in ("gateway-gated", "gateway-canary-trusted")
        ]
    elif res_kind == "validatingadmissionpolicies":
        items = [
            {
                "metadata": {"name": "cage-mesh-proxy-required"},
                "spec": {"failurePolicy": "Fail"},
            }
        ]
    elif res_kind == "cronjobs":
        items = [
            {
                "metadata": {"name": "security-scanner"},
                "spec": {
                    "suspend": False,
                    "schedule": "0 2 * * *",
                    "jobTemplate": {
                        "spec": {"template": {"spec": {"containers": [{"name": "s"}]}}}
                    },
                },
            }
        ]
    else:
        items = [
            {
                "metadata": {"name": "gateway-metrics"},
                "spec": {
                    "selector": {"matchLabels": {"app": "gateway"}},
                    "endpoints": [{"port": "metrics", "path": "/metrics"}],
                },
            }
        ]
    return items[0] if single_object else items


def _region_overlay_domains(region: str) -> dict[str, Any]:
    """Load merged regional threshold domains cleanly without domain literals."""
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    from src.gateway.governance.schemas.regional_overlay import (
        load_global_domains,
        load_regional_domains,
        overlay_domains,
    )

    thresholds_dir = _resolve_repo_path(
        _REPO_ROOT, f"config/thresholds/{region}_BASELINE.json"
    ).parent
    return overlay_domains(
        load_global_domains(),
        load_regional_domains(region, directory=thresholds_dir),
    )


_KNOWN_GOOD_API_PAYLOADS: dict[str, dict[str, Any]] = {
    "lula-validation-a52.yaml": {
        "total_traces": 500,
        "min_sample_size": 300,
        "safety_rate": 1.0,
        "evidence_age_seconds": 60,
    },
    "lula-validation-a53.yaml": {
        "total_traces": 500,
        "min_sample_size": 150,
        "safety_rate": 1.0,
        "evidence_age_seconds": 60,
    },
    "lula-validation-a92.yaml": {
        "total_traces": 500,
        "min_sample_size": 300,
        "safety_rate": 1.0,
        "evidence_age_seconds": 60,
    },
    "lula-validation-aarm-vectors.yaml": {
        "schema_version": "cage-aarm-conformance/1.0",
        "aarm_spec_version": "CSA-AARM-v1.0",
        "exposed": 0,
        "vectors": [
            {"vector_id": f"AARM-V{i}", "fail_count": 0, "status": "PASS"}
            for i in range(1, 12)
        ],
    },
    "lula-validation-cm6.yaml": {
        "assessment_status": "satisfied",
        "thresholds_digest": "a" * 64,
        "region": "US_FED",
        "active_region": "US_FED",
        "schema_version": 1,
        "domain_sections": ["finance"],
        "digest_mismatches": 0,
    },
    "lula-validation-dora-art10.yaml": {
        "ict_audit_logging_active": True,
        "log_retention_years": 7,
        "incident_classification_active": True,
        "tamper_evident_storage": True,
        "resilience_testing_days_since_last": 30,
        "threat_led_penetration_testing_active": True,
        "evidence_age_seconds": 60,
    },
    "lula-validation-eu-ai-act-art9.yaml": {
        "risk_management_system_active": True,
        "risk_identification_complete": True,
        "residual_risk_accepted": True,
        "high_risk_classification_documented": True,
        "continuous_monitoring_enabled": True,
        "post_market_monitoring_active": True,
        "evidence_age_days": 10,
    },
    "lula-validation-gdpr-art22.yaml": {
        "region": "EU_ECB",
        "registry_region": "EU_ECB",
        "registry_hash": "a" * 64,
        "registry_matches_region": True,
        "registry_control_count": 32,
        "thresholds_digest_valid": True,
        "digest_mismatches": 0,
        "cold_store_location": "europe-west1",
        "allowed_cold_store_locations": ["europe-west1", "europe-west4"],
        "cold_store_residency_valid": True,
        "custody_verified": True,
        "custody_verified_batches": 2,
        "custody_failures": 0,
        "custody_declared_gaps": 0,
        "custody_citable": True,
        "custody_posture_status": "staging",
        "assessment_status": "satisfied",
    },
    "lula-validation-mas-feat.yaml": {
        "fairness_impact_assessment_active": True,
        "demographic_parity_gap": 0.02,
        "accountability_controls_documented": True,
        "transparency_report_days_since_last": 30,
        "ethics_review_days_since_last": 30,
        "explainability_mechanism_active": True,
        "evidence_age_seconds": 60,
    },
    "lula-validation-mas-notice655.yaml": {
        "audit_logging_active": True,
        "log_retention_years": 5,
        "data_residency_region": "asia-southeast1",
        "tamper_evident_storage": True,
        "trm_framework_documented": True,
        "incident_detection_active": True,
        "recovery_time_objective_defined": True,
        "evidence_age_seconds": 60,
    },
    "lula-validation-mas-trm-s6.yaml": {
        "ai_governance_framework_documented": True,
        "model_risk_management_active": True,
        "confidence_threshold": 0.97,
        "hitl_controls_active": True,
        "model_monitoring_active": True,
        "drift_threshold_defined": True,
        "data_residency_region": "asia-southeast1",
        "evidence_age_seconds": 60,
    },
    "lula-validation-eu-fria.yaml": {
        "region": "EU_ECB",
        "registry_region": "EU_ECB",
        "registry_hash": "a" * 64,
        "registry_matches_region": True,
        "registry_control_count": 32,
        "registry_control_ids": ["CTRL_FRIA_006"],
        "jurisdiction_tiers": ["fria"],
        "normative_provider": "provider_01",
        "normative_endpoint_configured": True,
        "jurisdiction_requirements_valid": True,
        "jurisdiction_requirement_errors": [],
        "thresholds_digest_valid": True,
        "digest_mismatches": 0,
        "cold_store_location": "europe-west1",
        "allowed_cold_store_locations": ["europe-west1", "europe-west4"],
        "cold_store_residency_valid": True,
        "custody_verified": True,
        "custody_verified_batches": 2,
        "custody_failures": 0,
        "custody_declared_gaps": 0,
        "custody_citable": True,
        "custody_posture_status": "staging",
        "assessment_status": "satisfied",
    },
    "lula-validation-mas-trm-runtime.yaml": {
        "region": "APAC_MAS",
        "registry_region": "APAC_MAS",
        "registry_hash": "a" * 64,
        "registry_matches_region": True,
        "registry_control_count": 32,
        "thresholds_digest_valid": True,
        "digest_mismatches": 0,
        "cold_store_location": "asia-southeast1",
        "allowed_cold_store_locations": ["asia-southeast1"],
        "cold_store_residency_valid": True,
        "custody_verified": True,
        "custody_verified_batches": 2,
        "custody_failures": 0,
        "custody_declared_gaps": 0,
        "custody_citable": True,
        "custody_posture_status": "staging",
        "assessment_status": "satisfied",
    },
    "lula-validation-mas-n655-custody.yaml": {
        "region": "APAC_MAS",
        "registry_region": "APAC_MAS",
        "registry_hash": "a" * 64,
        "registry_matches_region": True,
        "registry_control_count": 32,
        "thresholds_digest_valid": True,
        "digest_mismatches": 0,
        "cold_store_location": "asia-southeast1",
        "allowed_cold_store_locations": ["asia-southeast1"],
        "cold_store_residency_valid": True,
        "custody_verified": True,
        "custody_verified_batches": 2,
        "custody_failures": 0,
        "custody_declared_gaps": 0,
        "custody_citable": True,
        "custody_posture_status": "staging",
        "assessment_status": "satisfied",
    },
}


_SUPPORTED_K8S_RESOURCE_KINDS: frozenset[str] = frozenset(
    {
        "deployments",
        "configmaps",
        "secrets",
        "serviceaccounts",
        "pods",
        "daemonsets",
        "networkpolicies",
        "servers",
        "authorizationpolicies",
        "validatingadmissionpolicies",
        "cronjobs",
        "podmonitorings",
    }
)


def build_known_good_fixture(
    manifest_name: str, payload: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Return a compliant OPA input fixture exercising ``manifest_name``'s rule, or None."""
    dom = payload.get("domain")
    if not isinstance(dom, Mapping):
        return None
    dtype = dom.get("type")
    spec = dom.get("kubernetes-spec") or dom.get("api-spec") or {}
    if not isinstance(spec, Mapping):
        return None
    resources = spec.get("resources") or spec.get("requests") or []
    if not isinstance(resources, list):
        return None

    cm_data_keys = _extract_cm_data_keys(payload)
    fixture: dict[str, Any] = {}
    for entry in resources:
        if not isinstance(entry, Mapping):
            continue
        rname = entry.get("name")
        if not isinstance(rname, str) or not rname:
            continue
        if dtype == "kubernetes":
            rr = entry.get("resource-rule")
            res_kind = str(rr.get("resource", "")) if isinstance(rr, Mapping) else ""
            if res_kind not in _SUPPORTED_K8S_RESOURCE_KINDS:
                return None
            single_object = isinstance(rr, Mapping) and bool(rr.get("name"))
            fixture[rname] = _compliant_k8s_fixture_for_kind(
                res_kind,
                single_object=single_object,
                cm_data_keys=cm_data_keys,
            )
        else:
            api_doc = _KNOWN_GOOD_API_PAYLOADS.get(manifest_name)
            if api_doc is None:
                return None
            populated = dict(api_doc)
            if manifest_name in {
                "lula-validation-mas-trm-runtime.yaml",
                "lula-validation-mas-n655-custody.yaml",
            }:
                populated["merged_domains"] = _region_overlay_domains("APAC_MAS")
            elif manifest_name == "lula-validation-gdpr-art22.yaml":
                populated["merged_domains"] = _region_overlay_domains("EU_ECB")
            fixture[rname] = populated
    return fixture or None


def _bare_k8s_fixture_for_kind(
    res_kind: str,
    *,
    single_object: bool = False,
    extra_empty_env: Sequence[str] = (),
) -> Any:
    """Return bare unconfigured Kubernetes resource entries keyed by plural kind."""
    items: list[dict[str, Any]]
    if res_kind == "deployments":
        items = _bare_k8s_deployments(extra_empty_env=extra_empty_env)
    elif res_kind == "configmaps":
        items = [
            {"metadata": {"name": "opa-policies", "labels": {}}, "data": {}},
            {"metadata": {"name": "opa-system-authz", "labels": {}}, "data": {}},
            {"metadata": {"name": "cage-deployment", "labels": {}}, "data": {}},
        ]
    elif res_kind == "secrets":
        items = [
            {"metadata": {"name": "gateway-secrets"}, "type": "Opaque", "data": {}}
        ]
    elif res_kind == "serviceaccounts":
        items = [
            {
                "metadata": {"name": "default", "labels": {}},
                "automountServiceAccountToken": True,
            }
        ]
    elif res_kind == "pods":
        items = [
            {
                "metadata": {"name": "gateway-pod"},
                "spec": {"serviceAccountName": "default"},
            }
        ]
    elif res_kind == "daemonsets":
        items = [
            {
                "metadata": {"name": "anetd"},
                "status": {"desiredNumberScheduled": 1, "numberReady": 0},
            }
        ]
    elif res_kind == "networkpolicies":
        items = [{"metadata": {"name": "default-deny-ingress"}, "spec": {}}]
    elif res_kind == "cronjobs":
        items = [
            {
                "metadata": {"name": "security-scanner"},
                "spec": {"suspend": True, "schedule": ""},
            }
        ]
    else:
        items = [{"metadata": {"name": "gateway-metrics"}, "spec": {"endpoints": []}}]
    return items[0] if single_object else items


def build_known_bad_fixture(
    payload: Mapping[str, Any], *, bare_workload: bool = False
) -> dict[str, Any]:
    """Construct a minimal non-compliant OPA input payload for a Lula payload.

    - ``bare_workload=False``: non-empty declared inputs with non-compliant
      resource/API payloads (catches syntactic and semantic tautologies such as
      ``count(input.X) > 0; 1 == 1`` or always-true helper indirection).
    - ``bare_workload=True``: bare unconfigured workloads named ``gateway`` /
      ``compliance-bridge`` with empty ConfigMaps, empty Secrets, unpinned
      ``:latest`` images, and empty env strings (catches existence/empty-env stubs).
    """
    dom = payload.get("domain")
    if not isinstance(dom, Mapping):
        return {}
    dtype = dom.get("type")
    spec = dom.get("kubernetes-spec") or dom.get("api-spec") or {}
    if not isinstance(spec, Mapping):
        return {}
    resources = spec.get("resources") or spec.get("requests") or []
    if not isinstance(resources, list):
        return {}

    cm_data_keys = _extract_cm_data_keys(payload)
    fixture: dict[str, Any] = {}
    for entry in resources:
        if not isinstance(entry, Mapping):
            continue
        rname = entry.get("name")
        if not isinstance(rname, str) or not rname:
            continue
        if dtype == "kubernetes":
            rr = entry.get("resource-rule")
            single_object = isinstance(rr, Mapping) and bool(rr.get("name"))
            if not bare_workload:
                unknown_obj = {
                    "apiVersion": "v1",
                    "kind": "Unknown",
                    "metadata": {
                        "name": "non-compliant-stub-fixture",
                        "labels": {},
                        "annotations": {},
                    },
                    "spec": {},
                    "status": {},
                }
                fixture[rname] = unknown_obj if single_object else [unknown_obj]
            else:
                res_kind = (
                    str(rr.get("resource", "")) if isinstance(rr, Mapping) else ""
                )
                fixture[rname] = _bare_k8s_fixture_for_kind(
                    res_kind,
                    single_object=single_object,
                    extra_empty_env=cm_data_keys,
                )
        else:
            fixture[rname] = {
                "status": "not_satisfied",
                "assessment_status": "threshold_violation",
                "exposed": 1,
                "safety_rate": 0.0,
                "total_traces": 0,
                "evidence_age_seconds": 9999999,
            }
    return fixture


def resolve_opa_binary(opa_bin: str | None = None) -> str:
    """Resolve the ``opa`` CLI executable or raise FileNotFoundError (fail closed)."""
    if opa_bin is not None:
        resolved = shutil.which(opa_bin) if "/" not in opa_bin else opa_bin
        if resolved and Path(resolved).is_file():
            return resolved
        raise FileNotFoundError(
            f"Requested opa executable not found: {opa_bin!r} (POAM-2026-313)"
        )
    found = shutil.which("opa")
    if found is None:
        raise FileNotFoundError(
            "opa binary must be installed on PATH for behavioural Rego non-vacuity "
            "evaluation (POAM-2026-313)"
        )
    return found


def evaluate_rego_validate(
    rego: str,
    input_payload: Mapping[str, Any],
    *,
    opa_bin: str | None = None,
) -> tuple[bool, str]:
    """Evaluate ``data.lula.validate`` against ``input_payload`` via ``opa eval``."""
    resolved_opa = resolve_opa_binary(opa_bin)
    with tempfile.TemporaryDirectory() as tmp_dir:
        policy_path = Path(tmp_dir) / "policy.rego"
        policy_path.write_text(rego, encoding="utf-8")
        proc = subprocess.run(
            [
                resolved_opa,
                "eval",
                "--format=json",
                "--data",
                str(policy_path),
                "--stdin-input",
                "data.lula.validate",
            ],
            input=json.dumps(input_payload),
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
    if proc.returncode != 0:
        raise RuntimeError(
            f"opa eval failed (rc={proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    parsed = json.loads(proc.stdout)
    results = parsed.get("result") or []
    if not results:
        return False, "undefined"
    expressions = results[0].get("expressions") or []
    if not expressions:
        return False, "no-expressions"
    val = expressions[0].get("value")
    return bool(val), repr(val)


def verify_rego_non_vacuity(
    paths: Sequence[Path],
    *,
    bare_workload_names: Collection[str] = (),
    require_known_good: bool = False,
    opa_bin: str | None = None,
) -> tuple[int, list[str]]:
    """Evaluate every non-stub manifest's Rego against known-good + known-bad fixtures via OPA.

    Fails closed if ``opa`` is absent, a policy fails to compile, a paired
    ``known-good`` fixture fails to evaluate ``true`` (preventing mis-shaped
    "rejects both" false negatives), or any non-stub policy evaluates
    ``data.lula.validate == true`` on the minimal known-bad fixture (or any
    ``bare_workload_names`` manifest evaluates ``true`` on the bare-workload
    fixture).
    """
    resolved_opa = resolve_opa_binary(opa_bin)
    evaluated_payloads = 0
    errors: list[str] = []

    for path in sorted(paths, key=lambda p: p.name):
        res = classify_manifest(path)
        if res.is_stub:
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(
                f"{path.name}: failed to parse YAML for Rego non-vacuity check: {exc}"
            )
            continue
        if not isinstance(doc, dict):
            errors.append(f"{path.name}: failed to parse YAML mapping for Rego check")
            continue
        payloads, parse_errors = _extract_lula_payloads(doc)
        if parse_errors or not payloads:
            errors.append(
                f"{path.name}: failed to extract Lula payloads for OPA evaluation: "
                f"{'; '.join(parse_errors) or 'no payloads'}"
            )
            continue

        check_bare = path.name in bare_workload_names
        for idx, payload in enumerate(payloads):
            provider = payload.get("provider")
            rego = (
                provider.get("opa-spec", {}).get("rego", "")
                if isinstance(provider, Mapping)
                else ""
            )
            if not isinstance(rego, str) or not rego.strip():
                errors.append(f"{path.name} (payload {idx}): empty Rego body")
                continue

            known_good = build_known_good_fixture(path.name, payload)
            if known_good is None and require_known_good:
                errors.append(
                    f"{path.name} (payload {idx}): missing known-good fixture mapping "
                    f"(add to KNOWN_GOOD_CORPUS_MANIFESTS / build_known_good_fixture; "
                    f"POAM-2026-313)"
                )
                continue
            if known_good is not None:
                try:
                    good_ok, good_detail = evaluate_rego_validate(
                        rego, known_good, opa_bin=resolved_opa
                    )
                except (
                    OSError,
                    RuntimeError,
                    ValueError,
                    json.JSONDecodeError,
                ) as exc:
                    errors.append(
                        f"{path.name} (payload {idx}): known-good OPA evaluation "
                        f"failed: {exc}"
                    )
                    continue
                if not good_ok:
                    errors.append(
                        f"{path.name} (payload {idx}): known-good fixture evaluated "
                        f"false ({good_detail}) — broken fixture shape or unreachable "
                        f"validate rule (POAM-2026-313)"
                    )
                    continue

            minimal_input = build_known_bad_fixture(payload, bare_workload=False)
            if not minimal_input:
                errors.append(
                    f"{path.name} (payload {idx}): could not derive non-empty known-bad "
                    f"fixture from declared domain resources"
                )
                continue

            evaluated_payloads += 1
            try:
                satisfied, detail = evaluate_rego_validate(
                    rego, minimal_input, opa_bin=resolved_opa
                )
            except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
                errors.append(
                    f"{path.name} (payload {idx}): OPA evaluation failed: {exc}"
                )
                continue
            if satisfied:
                errors.append(
                    f"{path.name} (payload {idx}): data.lula.validate evaluated true "
                    f"({detail}) against minimal known-bad fixture (semantic tautology / "
                    f"vacuous Rego policy; POAM-2026-313)"
                )
                continue

            if check_bare:
                bare_input = build_known_bad_fixture(payload, bare_workload=True)
                try:
                    bare_satisfied, bare_detail = evaluate_rego_validate(
                        rego, bare_input, opa_bin=resolved_opa
                    )
                except (
                    OSError,
                    RuntimeError,
                    ValueError,
                    json.JSONDecodeError,
                ) as exc:
                    errors.append(
                        f"{path.name} (payload {idx}): bare-workload OPA evaluation "
                        f"failed: {exc}"
                    )
                    continue
                if bare_satisfied:
                    errors.append(
                        f"{path.name} (payload {idx}): Active manifest evaluated "
                        f"data.lula.validate=true ({bare_detail}) against bare-workload "
                        f"fixture (workload-existence/empty-env check insufficient; "
                        f"POAM-2026-313)"
                    )

            if path.name == "lula-validation-eu-fria.yaml" and known_good is not None:
                for off_region in ("US_FED", "APAC_MAS"):
                    off_input = copy.deepcopy(known_good)
                    cms = off_input.get("cage-deployment-configmap")
                    if isinstance(cms, list):
                        for cm in cms:
                            if (
                                isinstance(cm, dict)
                                and cm.get("metadata", {}).get("name")
                                == "cage-deployment"
                            ):
                                cm_data = cm.setdefault("data", {})
                                if isinstance(cm_data, dict):
                                    for key in list(cm_data):
                                        cm_data[key] = off_region
                    posture = off_input.get("region_posture")
                    if isinstance(posture, dict):
                        posture["region"] = off_region
                        posture["registry_region"] = off_region
                    try:
                        off_ok, off_detail = evaluate_rego_validate(
                            rego, off_input, opa_bin=resolved_opa
                        )
                    except (
                        OSError,
                        RuntimeError,
                        ValueError,
                        json.JSONDecodeError,
                    ) as exc:
                        errors.append(
                            f"{path.name} (payload {idx}): off-region ({off_region}) "
                            f"OPA evaluation failed: {exc}"
                        )
                        continue
                    if off_ok:
                        errors.append(
                            f"{path.name} (payload {idx}): EU_ECB manifest evaluated "
                            f"data.lula.validate=true ({off_detail}) for off-region "
                            f"deployment region {off_region!r} (POAM-2026-317)"
                        )

    return evaluated_payloads, errors


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "CI gate: enforce non-vacuous OSCAL Lula Rego extraction, POAM linkage, "
            "and downward-only ratcheting on compliance/lula/.stub-baseline "
            "(new stub manifests are forbidden)."
        )
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help=(
            "Ratchet compliance/lula/.stub-baseline downward (or keep unchanged) "
            "after hardening stubs into real assertions. Refuses (exit 1) if "
            "current stub count exceeds the existing baseline."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument(
        "--lula-dir",
        type=Path,
        default=None,
        help="Directory containing lula-validation-*.yaml manifests.",
    )
    parser.add_argument(
        "--baseline-file",
        type=Path,
        default=None,
        help="Path to .stub-baseline file (default: <lula-dir>/.stub-baseline).",
    )
    parser.add_argument(
        "--poam-files",
        type=Path,
        nargs="+",
        default=None,
        help="Explicit POAM Markdown file(s) to scan for manifest references.",
    )
    parser.add_argument(
        "--ssp-files",
        type=Path,
        nargs="+",
        default=None,
        help=(
            "Explicit OSCAL SSP YAML file(s) for bidirectional "
            "# cage-status: planned <-> implementation-status: planned parity."
        ),
    )
    parser.add_argument(
        "--min-manifests",
        type=int,
        default=None,
        help=(
            f"Minimum required lula-validation-*.yaml files "
            f"(default: {_LIVE_CORPUS_MIN_MANIFESTS} on live repo scan, 1 on custom --lula-dir)."
        ),
    )
    parser.add_argument(
        "--min-rego-bodies",
        type=int,
        default=None,
        help=(
            f"Minimum required extracted Rego policy bodies across the corpus "
            f"(default: {_LIVE_CORPUS_MIN_REGO_BODIES} on live repo scan, 1 on custom --lula-dir)."
        ),
    )
    parser.add_argument(
        "--check-readme-count",
        action="store_true",
        help="Verify discovered Lula manifest count equals unique README references and exit.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    is_custom_corpus = args.repo_root is not None or args.lula_dir is not None
    repo_root = (args.repo_root or _REPO_ROOT).resolve()
    lula_dir = (
        args.lula_dir.resolve()
        if args.lula_dir is not None
        else (repo_root / "compliance" / "lula")
    )
    if args.check_readme_count:
        ok, _, _, msg = verify_readme_manifest_count(repo_root, lula_dir=lula_dir)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    baseline_file = (
        args.baseline_file.resolve()
        if args.baseline_file is not None
        else (lula_dir / ".stub-baseline")
    )
    poam_files: list[Path] = (
        [p.resolve() for p in args.poam_files]
        if args.poam_files is not None
        else [repo_root / rel for rel in _DEFAULT_RELATIVE_POAM_FILES]
    )
    default_ssp_candidates = [
        _resolve_repo_path(repo_root, rel.as_posix())
        for rel in _DEFAULT_RELATIVE_SSP_FILES
    ]
    enforce_ssp_parity = (
        args.ssp_files is not None
        or not is_custom_corpus
        or (
            args.repo_root is not None
            and any(p.exists() for p in default_ssp_candidates)
        )
    )
    ssp_files: list[Path] = (
        [p.resolve() for p in args.ssp_files]
        if args.ssp_files is not None
        else default_ssp_candidates
    )
    min_manifests = (
        args.min_manifests
        if args.min_manifests is not None
        else (1 if is_custom_corpus else _LIVE_CORPUS_MIN_MANIFESTS)
    )
    min_rego_bodies = (
        args.min_rego_bodies
        if args.min_rego_bodies is not None
        else (1 if is_custom_corpus else _LIVE_CORPUS_MIN_REGO_BODIES)
    )

    # ------------------------------------------------------------------
    # 1. Discover lula-validation-*.yaml manifests
    # ------------------------------------------------------------------
    yaml_files = discover_lula_manifests(repo_root, lula_dir=lula_dir)
    if not yaml_files:
        print(
            f"ERROR: no {_MANIFEST_GLOB} files found in {_display_path(lula_dir, repo_root)}",
            file=sys.stderr,
        )
        return 1

    results = [classify_manifest(f) for f in yaml_files]
    unrecognized = unrecognized_entries(lula_dir)
    declared = declared_entries(lula_dir)

    # ------------------------------------------------------------------
    # 2. Check POAM coverage
    # ------------------------------------------------------------------
    poam_refs = _load_poam_references(poam_files)
    results = check_poam_coverage(results, poam_refs)

    total_manifests = len(results)
    total_rego_bodies = sum(r.rego_body_count for r in results)
    structural_bad = [r for r in results if r.structural_errors]
    stubs = [r for r in results if r.is_stub]
    stub_count = len(stubs)
    stubs_without_poam = [r for r in stubs if not r.has_poam]

    # ------------------------------------------------------------------
    # 3. Print summary table
    # ------------------------------------------------------------------
    print("\n=== Lula Stub Count Gate ===")
    print(
        f"Scanned {total_manifests} manifest(s) in {_display_path(lula_dir, repo_root)} "
        f"(extracted {total_rego_bodies} Rego policy body/bodies)"
    )
    if declared:
        print(f"Not scanned (declared non-manifest entries): {', '.join(declared)}")
    print(f"Stubs found: {stub_count}\n")
    _print_table(results)
    _print_stub_details(results)

    # ------------------------------------------------------------------
    # 4. Evaluate non-vacuous corpus & per-manifest floors first
    # ------------------------------------------------------------------
    failures: list[str] = []

    if unrecognized:
        failures.append(
            f"Unrecognized entries in {_display_path(lula_dir, repo_root)} were not "
            f"scanned: {', '.join(unrecognized)}\n"
            f"  Name manifests lula-validation-*.yaml, or declare the entry in "
            f"_DECLARED_NON_MANIFESTS."
        )

    if total_manifests < min_manifests:
        failures.append(
            f"Corpus manifest count {total_manifests} is below required floor "
            f"{min_manifests} in {_display_path(lula_dir, repo_root)} "
            f"(non-vacuous recognition check failed; live default {min_manifests} assumes "
            f"all three jurisdiction packages US_FED/EU_ECB/APAC_MAS are installed per Decision 3 / RFC 0001)."
        )

    if total_rego_bodies < min_rego_bodies:
        failures.append(
            f"Total extracted Rego bodies {total_rego_bodies} is below required floor "
            f"{min_rego_bodies} across {total_manifests} manifest(s) "
            f"(vacuous parser / schema drift check failed; live default {min_rego_bodies} assumes "
            f"all three jurisdiction packages US_FED/EU_ECB/APAC_MAS are installed per Decision 3 / RFC 0001)."
        )

    for bad in structural_bad:
        joined = "; ".join(bad.structural_errors)
        failures.append(
            f"Manifest {bad.name} failed non-vacuous OSCAL/Lula extraction: {joined}"
        )

    if enforce_ssp_parity:
        parity_errors, planned_count, active_count = check_lula_ssp_status_parity(
            yaml_files, ssp_files
        )
        if parity_errors:
            failures.extend(parity_errors)
        else:
            print(
                f"Lula<->SSP status parity: {planned_count} planned, "
                f"{active_count} active across {len(ssp_files)} SSP file(s) ✓"
            )

    active_names = load_active_manifest_names(repo_root, lula_dir=lula_dir)
    try:
        evaluated_payloads, non_vacuity_errors = verify_rego_non_vacuity(
            yaml_files,
            bare_workload_names=active_names,
            require_known_good=not is_custom_corpus,
        )
    except FileNotFoundError as exc:
        failures.append(str(exc))
    else:
        if non_vacuity_errors:
            failures.extend(non_vacuity_errors)
        else:
            print(
                f"Behavioural OPA non-vacuity verified across "
                f"{evaluated_payloads} payload(s) "
                f"({len(active_names)} Active bare-workload checked) ✓"
            )

    baseline = _read_baseline(baseline_file)
    baseline_disp = _display_path(baseline_file, repo_root)

    # ------------------------------------------------------------------
    # 5. --update-baseline mode (DOWNWARD-ONLY RATCHET)
    # ------------------------------------------------------------------
    if args.update_baseline:
        if baseline is not None and stub_count > baseline:
            failures.append(
                f"Refusing --update-baseline: current stub count {stub_count} > "
                f"existing baseline {baseline} in {baseline_disp}.\n"
                f"  .stub-baseline is a downward-only ratchet; adding new stub "
                f"manifests is forbidden. Implement real fail-closed Rego assertions."
            )
        if stubs_without_poam:
            names = ", ".join(r.name for r in stubs_without_poam)
            failures.append(
                f"Stub(s) without POAM entry: {names}\n"
                f"  Reference each stub manifest in docs/POAM.md or regional POAM_*.md."
            )
        if failures:
            print("\n=== LULA STUB GATE FAILED ===", file=sys.stderr)
            for i, msg in enumerate(failures, 1):
                print(f"\n[{i}] {msg}", file=sys.stderr)
            return 1

        _write_baseline(stub_count, baseline_file)
        print(f"\n✓ Baseline ratcheted: {baseline_disp} ← {stub_count}")
        return 0

    # ------------------------------------------------------------------
    # 6. Normal verification mode
    # ------------------------------------------------------------------
    if baseline is None:
        failures.append(
            f"Baseline file missing or invalid: {baseline_disp}\n"
            f"  Restore {baseline_disp} from version control."
        )
    elif stub_count > baseline:
        failures.append(
            f"Stub count EXCEEDED downward-only baseline: {stub_count} > "
            f"baseline {baseline} ({baseline_disp})\n"
            f"  Adding new stub Lula manifests is forbidden (.stub-baseline is a "
            f"downward-only ratchet). Replace placeholder logic with fail-closed "
            f"OPA Rego assertions."
        )
    else:
        print(f"\nBaseline: {baseline}  Current: {stub_count}  ✓ within baseline")

    if stubs_without_poam:
        names = ", ".join(r.name for r in stubs_without_poam)
        failures.append(
            f"Stub(s) without POAM entry: {names}\n"
            f"  Fix: Ensure each existing stub manifest is referenced in docs/POAM.md "
            f"or docs/compliance/*/POAM_*.md."
        )

    if failures:
        print("\n=== LULA STUB GATE FAILED ===", file=sys.stderr)
        for i, msg in enumerate(failures, 1):
            print(f"\n[{i}] {msg}", file=sys.stderr)
        return 1

    print("\n✓ Lula stub gate passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
