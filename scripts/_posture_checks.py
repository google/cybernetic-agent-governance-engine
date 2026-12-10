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

"""Shared validation helpers for regional compliance posture gates (PR 0 Items 5-6)."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections.abc import Callable

import yaml

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    iter_resolved_artifacts,
    resolve_logical_artifact,
)

UNIVERSAL_ISO42001_MANIFESTS: tuple[str, ...] = (
    "compliance/lula/lula-validation-a52.yaml",
    "compliance/lula/lula-validation-a53.yaml",
    "compliance/lula/lula-validation-a92.yaml",
    "compliance/lula/lula-validation-aarm-vectors.yaml",
)


def parse_posture_args(
    description: str, argv: list[str] | None = None
) -> argparse.Namespace:
    """Parse CLI arguments for regional compliance posture scripts."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--skip-universal",
        action="store_true",
        help="Skip universal ISO 42001 / AARM Lula manifest validation (covered by ci.yml).",
    )
    return parser.parse_args(argv)


def _active_repo_root() -> pathlib.Path:
    """Resolve current working directory as repo root (supports chdir test sandboxes)."""
    cwd = pathlib.Path.cwd()
    if (
        (cwd / "compliance").is_dir()
        or (cwd / "config").is_dir()
        or (cwd / "packages").is_dir()
    ):
        return cwd
    return _REPO_ROOT


def check_lula_yaml_manifests(glob_pattern: str, label: str) -> list[str]:
    """Verify matching Lula manifests exist and declare top-level component-definition."""
    errors: list[str] = []
    root = _active_repo_root()
    try:
        discovered = iter_resolved_artifacts(
            "compliance/lula",
            filename_glob=glob_pattern,
            recursive=False,
            repo_root=root,
            allow_source_package_fallback=True,
            allow_absent_catalog_for_explicit_root=True,
        )
    except JurisdictionCatalogError as exc:
        return [f"{label} Lula manifest resolution failed: {exc}"]
    print(f"Scanned {len(discovered)} {label} Lula manifest(s).")
    if not discovered:
        errors.append(f"no {label} Lula manifests found")
        return errors
    for logical_rel, manifest in discovered:
        fname = pathlib.PurePosixPath(logical_rel).name
        doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or "component-definition" not in doc:
            errors.append(f"{fname}: missing component-definition key")
        else:
            print(f"  OK {fname}")
    if not errors:
        print(
            f"All {len(discovered)} {label} Lula manifests passed YAML structure check."
        )
    return errors


def check_tfvars_residency(
    tfvars_rel: str,
    *,
    expected_region_prefix: str,
    expected_jurisdiction: str,
    regulation_label: str,
) -> list[str]:
    """Verify prod tfvars sets regional GCP location, jurisdiction, and prod environment."""
    errors: list[str] = []
    tfvars_path = pathlib.Path(tfvars_rel)
    if not tfvars_path.exists():
        errors.append(f"{tfvars_rel} not found")
        return errors
    content = tfvars_path.read_text(encoding="utf-8")
    region_match = re.search(r'region\s*=\s*"([^"]+)"', content)
    if not region_match:
        errors.append(f"region not found in {tfvars_path.name}")
        return errors
    region = region_match.group(1)
    if not region.startswith(expected_region_prefix):
        errors.append(
            f"{regulation_label} violation — {expected_jurisdiction} region must be "
            f"{expected_region_prefix}*, got: {region}"
        )
    else:
        print(f"{regulation_label} data residency OK: region={region}")

    jurisdiction_match = re.search(r'cage_deployment_region\s*=\s*"([^"]+)"', content)
    if not jurisdiction_match or jurisdiction_match.group(1) != expected_jurisdiction:
        errors.append(
            f"cage_deployment_region must be {expected_jurisdiction} in {tfvars_path.name}"
        )
    else:
        print(f"cage_deployment_region={expected_jurisdiction} — OK")

    if not re.search(r'environment\s*=\s*"prod"', content):
        errors.append(f'environment must be "prod" in {tfvars_path.name}')
    else:
        print('environment="prod" (local.enforcing_posture) — OK')
    return errors


def check_tfvars_dev_logging(tfvars_rel: str, regulation_label: str) -> list[str]:
    """Verify dev tfvars enables enforce_in_dev and enable_audit_logging."""
    errors: list[str] = []
    tfvars_path = pathlib.Path(tfvars_rel)
    if not tfvars_path.exists():
        errors.append(f"{tfvars_rel} not found")
        return errors
    content = tfvars_path.read_text(encoding="utf-8")
    if not re.search(r"enforce_in_dev\s*=\s*true", content):
        errors.append(f"enforce_in_dev = true not found in {tfvars_path.name}")
    if not re.search(r"enable_audit_logging\s*=\s*true", content):
        errors.append(f"enable_audit_logging = true not found in {tfvars_path.name}")
    if not errors:
        print(f"{regulation_label} audit logging configuration present — OK")
    return errors


def _validate_sentinel_doc(doc: object, filename: str) -> str | None:
    """Validate structured SR 26-2 sentinel at _documentation.governance_controls.SR_26_2_SENTINEL."""
    if not isinstance(doc, dict):
        return f"{filename}: root must be a JSON/YAML object for SR 26-2 sentinel check"
    docs_section = doc.get("_documentation")
    if not isinstance(docs_section, dict):
        return f"{filename}: missing structured '_documentation.governance_controls.SR_26_2_SENTINEL' object"
    controls = docs_section.get("governance_controls")
    if not isinstance(controls, dict):
        return f"{filename}: missing '_documentation.governance_controls' dict for SR_26_2_SENTINEL"
    sentinel = controls.get("SR_26_2_SENTINEL")
    if not isinstance(sentinel, dict):
        return f"{filename}: missing '_documentation.governance_controls.SR_26_2_SENTINEL' dict"
    if sentinel.get("control_id") != "SR_26_2_SENTINEL":
        return f"{filename}: SR_26_2_SENTINEL.control_id must be 'SR_26_2_SENTINEL'"
    if sentinel.get("sentinel_ref") != "SR 26-2":
        return f"{filename}: SR_26_2_SENTINEL.sentinel_ref must be 'SR 26-2'"
    if sentinel.get("status") != "ACKNOWLEDGED":
        return f"{filename}: SR_26_2_SENTINEL.status must be 'ACKNOWLEDGED'"
    description = sentinel.get("description")
    if not isinstance(description, str) or not description.strip():
        return f"{filename}: SR_26_2_SENTINEL.description must be a non-empty string"
    if "SR 26-2" not in description or "no legal force" not in description.lower():
        return f'{filename}: SR_26_2_SENTINEL.description must contain both "SR 26-2" and "no legal force"'
    return None


def check_sr262_sentinel(
    filename_predicate: Callable[[str], bool], region_label: str
) -> list[str]:
    """Validate structured SR 26-2 telemetry suppression sentinels in threshold baselines."""
    errors: list[str] = []
    root = _active_repo_root()
    try:
        threshold_pairs = iter_resolved_artifacts(
            "config/thresholds",
            filename_glob="*",
            recursive=False,
            repo_root=root,
            allow_source_package_fallback=True,
            allow_absent_catalog_for_explicit_root=True,
        )
    except JurisdictionCatalogError as exc:
        return [f"Threshold baseline resolution failed for {region_label}: {exc}"]
    region_files = [
        (logical_rel, p)
        for logical_rel, p in threshold_pairs
        if p.suffix in {".yaml", ".json"}
        and filename_predicate(pathlib.PurePosixPath(logical_rel).name)
    ]
    if not region_files:
        errors.append(
            f"No {region_label} threshold files found — SR 26-2 sentinel check failed"
        )
        return errors

    for logical_rel, f in region_files:
        fname = pathlib.PurePosixPath(logical_rel).name
        raw = f.read_text(encoding="utf-8")
        try:
            doc = json.loads(raw) if f.suffix == ".json" else yaml.safe_load(raw)
        except (ValueError, yaml.YAMLError) as exc:
            errors.append(
                f"{fname}: malformed threshold file while checking SR_26_2_SENTINEL: {exc}"
            )
            continue

        err = _validate_sentinel_doc(doc, fname)
        if err is not None:
            errors.append(err)
        else:
            print(f"SR 26-2 sentinel present in {fname} — OK")
    return errors


def check_iso42001_universal_manifests(region_context: str) -> list[str]:
    """Check ISO 42001 / AARM universal Lula manifests declare component-definition."""
    errors: list[str] = []
    validated: list[str] = []
    root = _active_repo_root()
    for path in UNIVERSAL_ISO42001_MANIFESTS:
        try:
            manifest = resolve_logical_artifact(
                path,
                repo_root=root,
                allow_source_package_fallback=True,
                allow_in_tree_fallback=True,
                allow_absent_catalog_for_explicit_root=True,
            )
        except JurisdictionCatalogError as exc:
            errors.append(f"{path}: {exc}")
            continue
        fname = pathlib.PurePosixPath(path).name
        if not manifest.exists():
            errors.append(f"{fname}: file not found")
            continue
        doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or "component-definition" not in doc:
            errors.append(f"{fname}: missing component-definition key")
        else:
            validated.append(fname)
            print(f"  OK {fname}")
    if not errors:
        print(
            f"All {len(validated)} universal ISO 42001 / AARM Lula manifests valid"
            f" ({region_context} context)."
        )
    return errors
