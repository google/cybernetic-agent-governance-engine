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

"""Enforce schema, digest, and bidirectional baseline/table lockstep for ``config/jurisdictions.json``.

Verifies that:
1. ``config/jurisdictions.json`` conforms to ``schemas/jurisdictions.schema.json``
   (including Phase-1 ``trust_tier`` bounds and separated ``provenance``,
   ``attestation``, and ``endorsement`` objects with ``additionalProperties: false``).
2. ``catalog.load_catalog()`` validates JCS ``manifest_sha256``, Phase-1 rules,
   and any ``package`` distribution entries without importing package code.
3. Registered catalog regions stand in exact **bidirectional lockstep** across:
   - expected in-tree core regions (``{"US_FED", "EU_ECB", "APAC_MAS"}``);
   - ``config/compliance/*_BASELINE.json`` (including ``_region`` metadata);
   - ``config/thresholds/*_BASELINE.json`` (including ``_region`` / ``jurisdiction``);
   - ``config/compliance/residency.json`` (``regions``, ``in_tree`` regions only) vs.
     packaged ``evidence.cold_store`` inside ``*_RUNTIME.json`` (``package`` regions only),
     failing closed on shadowed/missing entries and enforcing strict subset narrowing
     ``set(webhook_residency.allowed_region_suffixes) < set(cold_store.allowed_locations)``;
   - ``src/gateway/governance/jurisdiction/registry.py`` (``JURISDICTIONS``);
   - ``src/gateway/governance/oscal_ssp_exporter.py`` (``REGIONAL_PROFILES`` &
     ``_REGION_TO_FRAMEWORK_KEY``); and
   - ``src/gateway/governance/env_posture.py`` (``SUPPORTED_REGIONS``).

Usage:
    uv run python scripts/check_jurisdiction_registry.py --verbose

Exit codes:
    0 - Catalog schema, digest, and bidirectional lockstep checks passed.
    1 - Schema violation, digest mismatch, or lockstep mismatch detected.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalog,
    JurisdictionCatalogError,
    RuntimeMetadata,
    iter_resolved_artifacts,
    load_catalog,
    load_runtime_metadata,
    verify_package_entry,
)

EXPECTED_CORE_REGIONS: frozenset[str] = frozenset({"US_FED", "EU_ECB", "APAC_MAS"})
_BASELINE_SUFFIX = "_BASELINE.json"
_RUNTIME_SUFFIX = "_RUNTIME.json"


def _diff_region_sets(
    *,
    source_name: str,
    source_regions: set[str],
    target_name: str,
    target_regions: set[str],
) -> list[str]:
    errors: list[str] = []
    missing_in_target = sorted(source_regions - target_regions)
    if missing_in_target:
        errors.append(
            f"Lockstep mismatch: {source_name} declares region(s) {missing_in_target} "
            f"missing from {target_name}"
        )
    extra_in_target = sorted(target_regions - source_regions)
    if extra_in_target:
        errors.append(
            f"Lockstep mismatch: {target_name} declares region(s) {extra_in_target} "
            f"unregistered in {source_name}"
        )
    return errors


def _discover_baseline_regions(
    directory_prefix: str,
    label: str,
    *,
    catalog: JurisdictionCatalog,
    repo_root: Path,
) -> tuple[set[str], list[str]]:
    directory = repo_root / directory_prefix
    has_in_tree = any(
        entry.origin == "in_tree" for entry in catalog.jurisdictions.values()
    )
    if not directory.is_dir() and has_in_tree:
        return set(), [f"Missing directory for {label}: {directory}"]
    regions: set[str] = set()
    errors: list[str] = []
    for logical_rel, path in iter_resolved_artifacts(
        directory_prefix,
        filename_glob=f"*{_BASELINE_SUFFIX}",
        recursive=False,
        catalog=catalog,
        repo_root=repo_root,
        allow_source_package_fallback=True,
    ):
        fname = Path(logical_rel).name
        region = fname[: -len(_BASELINE_SUFFIX)]
        if not region:
            errors.append(
                f"Empty region prefix in {label} baseline file: {logical_rel}"
            )
            continue
        regions.add(region)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Unreadable or invalid JSON in {path}: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"{path} root must be a JSON object")
            continue
        declared_region = doc.get("_region")
        if declared_region is not None and declared_region != region:
            errors.append(
                f"{path} _region={declared_region!r} disagrees with filename region {region!r}"
            )
    return regions, errors


def _discover_runtime_regions(
    directory_prefix: str,
    runtime_validator: Draft202012Validator,
    *,
    catalog: JurisdictionCatalog,
    repo_root: Path,
) -> tuple[set[str], list[str]]:
    directory = repo_root / directory_prefix
    has_in_tree = any(
        entry.origin == "in_tree" for entry in catalog.jurisdictions.values()
    )
    if not directory.is_dir() and has_in_tree:
        return set(), [
            f"Missing directory for jurisdiction runtime metadata: {directory}"
        ]
    regions: set[str] = set()
    errors: list[str] = []
    for logical_rel, path in iter_resolved_artifacts(
        directory_prefix,
        filename_glob=f"*{_RUNTIME_SUFFIX}",
        recursive=False,
        catalog=catalog,
        repo_root=repo_root,
        allow_source_package_fallback=True,
    ):
        fname = Path(logical_rel).name
        region = fname[: -len(_RUNTIME_SUFFIX)]
        if not region:
            errors.append(
                f"Empty region prefix in runtime metadata file: {logical_rel}"
            )
            continue
        regions.add(region)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Unreadable or invalid JSON in {path}: {exc}")
            continue
        for err in sorted(
            runtime_validator.iter_errors(doc), key=lambda e: list(e.path)
        ):
            loc = ".".join(str(p) for p in err.path) or "<root>"
            errors.append(
                f"Runtime metadata schema violation in {path.name} at {loc}: {err.message}"
            )
        if isinstance(doc, dict) and doc.get("region") != region:
            errors.append(
                f"{path} region={doc.get('region')!r} disagrees with filename region {region!r}"
            )
    return regions, errors


def check_jurisdiction_registry(
    *,
    repo_root: Path = _REPO_ROOT,
    expected_regions: frozenset[str] | None = EXPECTED_CORE_REGIONS,
    exact_expected_regions: bool = False,
    runtime_jurisdictions: Iterable[str] | None = None,
    runtime_regional_profiles: Iterable[str] | None = None,
    runtime_framework_keys: Mapping[str, str] | None = None,
    runtime_supported_regions: Iterable[str] | None = None,
    verbose: bool = False,
) -> tuple[int, list[str]]:
    """Run all catalog schema, digest, and bidirectional lockstep validations."""
    errors: list[str] = []

    catalog_path = repo_root / "config" / "jurisdictions.json"
    schema_path = repo_root / "schemas" / "jurisdictions.schema.json"
    runtime_schema_path = repo_root / "schemas" / "jurisdiction_runtime.schema.json"

    if not schema_path.is_file():
        return 1, [f"Jurisdiction schema file missing: {schema_path}"]
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return 1, [
            f"Jurisdiction schema unreadable or invalid JSON ({schema_path}): {exc}"
        ]

    if not runtime_schema_path.is_file():
        return 1, [f"Runtime metadata schema file missing: {runtime_schema_path}"]
    try:
        runtime_schema = json.loads(runtime_schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return 1, [
            f"Runtime metadata schema unreadable or invalid JSON ({runtime_schema_path}): {exc}"
        ]
    runtime_validator = Draft202012Validator(runtime_schema)

    if not catalog_path.is_file():
        return 1, [f"Jurisdiction catalog file missing: {catalog_path}"]
    try:
        raw_catalog: Any = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return 1, [
            f"Jurisdiction catalog unreadable or invalid JSON ({catalog_path}): {exc}"
        ]

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(raw_catalog), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"JSON Schema violation at {loc}: {err.message}")

    try:
        catalog = load_catalog(catalog_path)
    except JurisdictionCatalogError as exc:
        errors.append(str(exc))
        return 1, errors

    if errors:
        return 1, errors

    loaded_runtime_by_region: dict[str, RuntimeMetadata] = {}
    for region, entry in catalog.jurisdictions.items():
        if entry.origin == "package":
            if not (
                repo_root
                / "packages"
                / (entry.distribution or "")
                / "src"
                / (entry.distribution or "").replace("-", "_")
            ).is_dir():
                try:
                    verify_package_entry(entry)
                except JurisdictionCatalogError as exc:
                    errors.append(str(exc))
            for mapping in entry.artifacts:
                shadowed = repo_root / mapping.logical
                if shadowed.exists():
                    errors.append(
                        f"Shadowed in-tree artifact still exists for package region "
                        f"{region!r}: {mapping.logical}"
                    )
        if not entry.runtime_metadata_path:
            errors.append(
                f"Jurisdiction {region!r} in config/jurisdictions.json must declare 'runtime_metadata_path'"
            )
        else:
            try:
                loaded_runtime_by_region[region] = load_runtime_metadata(
                    region,
                    catalog=catalog,
                    catalog_path=catalog_path,
                    repo_root=repo_root,
                )
            except JurisdictionCatalogError as exc:
                errors.append(str(exc))

    try:
        runtime_regions, runtime_errs = _discover_runtime_regions(
            "config/jurisdictions",
            runtime_validator,
            catalog=catalog,
            repo_root=repo_root,
        )
    except JurisdictionCatalogError as exc:
        return 1, [*errors, str(exc)]
    errors.extend(runtime_errs)
    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=set(catalog.jurisdictions.keys()),
            target_name="config/jurisdictions/*_RUNTIME.json",
            target_regions=runtime_regions,
        )
    )

    catalog_regions = set(catalog.jurisdictions.keys())

    if expected_regions is not None:
        if exact_expected_regions:
            errors.extend(
                _diff_region_sets(
                    source_name="expected core regions",
                    source_regions=set(expected_regions),
                    target_name="config/jurisdictions.json",
                    target_regions=catalog_regions,
                )
            )
        else:
            missing_core = sorted(set(expected_regions) - catalog_regions)
            if missing_core:
                errors.append(
                    f"Lockstep mismatch: expected core regions declares region(s) "
                    f"{missing_core} missing from config/jurisdictions.json"
                )

    try:
        compliance_regions, compliance_errs = _discover_baseline_regions(
            "config/compliance",
            "compliance",
            catalog=catalog,
            repo_root=repo_root,
        )
    except JurisdictionCatalogError as exc:
        return 1, [*errors, str(exc)]
    errors.extend(compliance_errs)
    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=catalog_regions,
            target_name="config/compliance/*_BASELINE.json",
            target_regions=compliance_regions,
        )
    )

    try:
        threshold_regions, threshold_errs = _discover_baseline_regions(
            "config/thresholds",
            "thresholds",
            catalog=catalog,
            repo_root=repo_root,
        )
    except JurisdictionCatalogError as exc:
        return 1, [*errors, str(exc)]
    errors.extend(threshold_errs)
    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=catalog_regions,
            target_name="config/thresholds/*_BASELINE.json",
            target_regions=threshold_regions,
        )
    )

    in_tree_regions = {
        r for r, e in catalog.jurisdictions.items() if e.origin == "in_tree"
    }
    package_regions = {
        r for r, e in catalog.jurisdictions.items() if e.origin == "package"
    }
    raw_res_regions: dict[str, Any] = {}
    residency_path = repo_root / "config" / "compliance" / "residency.json"
    if not residency_path.is_file():
        if in_tree_regions:
            errors.append(f"Missing residency rules file: {residency_path}")
    else:
        try:
            residency_doc = json.loads(residency_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Unreadable or invalid JSON in {residency_path}: {exc}")
        else:
            parsed_res_regions = (
                residency_doc.get("regions")
                if isinstance(residency_doc, dict)
                else None
            )
            if not isinstance(parsed_res_regions, dict):
                errors.append(f"{residency_path} must contain a 'regions' object")
            else:
                raw_res_regions = parsed_res_regions
                for pkg_region in sorted(package_regions & set(raw_res_regions)):
                    errors.append(
                        f"Shadowed in-tree artifact still exists for package region "
                        f"{pkg_region!r}: config/compliance/residency.json (regions.{pkg_region})"
                    )
                errors.extend(
                    _diff_region_sets(
                        source_name="in-tree catalog regions (config/jurisdictions.json)",
                        source_regions=in_tree_regions,
                        target_name="config/compliance/residency.json",
                        target_regions=set(raw_res_regions.keys()),
                    )
                )

    for region, entry in catalog.jurisdictions.items():
        rt_meta = loaded_runtime_by_region.get(region)
        cold_store_locations: set[str] | None = None
        if entry.origin == "package":
            if rt_meta is not None:
                if rt_meta.cold_store is None:
                    errors.append(
                        f"Package region {region!r} missing required evidence.cold_store "
                        f"in {entry.runtime_metadata_path}"
                    )
                else:
                    cold_store_locations = set(rt_meta.cold_store.allowed_locations)
        else:
            if rt_meta is not None and rt_meta.cold_store is not None:
                errors.append(
                    f"Shadowed cold-store residency rule exists for in-tree region {region!r}: "
                    f"{entry.runtime_metadata_path} defines evidence.cold_store alongside "
                    "config/compliance/residency.json"
                )
            res_rule = raw_res_regions.get(region)
            if isinstance(res_rule, dict):
                locs = res_rule.get("allowed_locations")
                if (
                    isinstance(locs, list)
                    and locs
                    and all(isinstance(loc, str) and loc.strip() for loc in locs)
                ):
                    cold_store_locations = {loc.strip().lower() for loc in locs}
                else:
                    errors.append(
                        f"config/compliance/residency.json regions.{region}.allowed_locations "
                        "must be a non-empty list of non-empty strings"
                    )

        if rt_meta is not None and cold_store_locations is not None:
            webhook_set = {
                s.strip().lower() for s in rt_meta.webhook_allowed_region_suffixes
            }
            extra_webhook = sorted(webhook_set - cold_store_locations)
            if extra_webhook:
                errors.append(
                    f"Webhook residency invariant violation for {region!r}: "
                    f"webhook_residency.allowed_region_suffixes contains {extra_webhook} "
                    "outside cold-storage allowed_locations"
                )
            elif webhook_set == cold_store_locations:
                errors.append(
                    f"Webhook residency invariant violation for {region!r}: "
                    "webhook_residency.allowed_region_suffixes equals cold-storage "
                    f"allowed_locations ({sorted(webhook_set)}); webhook allowlist must remain strictly narrower"
                )

    if runtime_jurisdictions is None:
        from src.gateway.governance.jurisdiction.registry import JURISDICTIONS

        reg_keys = set(JURISDICTIONS.keys())
    else:
        reg_keys = set(runtime_jurisdictions)
    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=catalog_regions,
            target_name="JURISDICTIONS (registry.py)",
            target_regions=reg_keys,
        )
    )

    if runtime_regional_profiles is None or runtime_framework_keys is None:
        from src.gateway.governance.oscal_ssp_exporter import (
            _REGION_TO_FRAMEWORK_KEY,
            REGIONAL_PROFILES,
        )

        profile_keys = (
            set(REGIONAL_PROFILES.keys())
            if runtime_regional_profiles is None
            else set(runtime_regional_profiles)
        )
        fw_keys_map: Mapping[str, str] = (
            _REGION_TO_FRAMEWORK_KEY
            if runtime_framework_keys is None
            else runtime_framework_keys
        )
    else:
        profile_keys = set(runtime_regional_profiles)
        fw_keys_map = runtime_framework_keys

    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=catalog_regions,
            target_name="REGIONAL_PROFILES (oscal_ssp_exporter.py)",
            target_regions=profile_keys,
        )
    )
    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=catalog_regions,
            target_name="_REGION_TO_FRAMEWORK_KEY (oscal_ssp_exporter.py)",
            target_regions=set(fw_keys_map.keys()),
        )
    )
    for region, entry in catalog.jurisdictions.items():
        expected_fw = fw_keys_map.get(region)
        if expected_fw is not None and entry.framework_key != expected_fw:
            errors.append(
                f"Framework key mismatch for {region!r}: config/jurisdictions.json declares "
                f"{entry.framework_key!r}, _REGION_TO_FRAMEWORK_KEY declares {expected_fw!r}"
            )

    if runtime_supported_regions is None:
        from src.gateway.governance.env_posture import SUPPORTED_REGIONS

        sup_keys = set(SUPPORTED_REGIONS)
    else:
        sup_keys = set(runtime_supported_regions)
    errors.extend(
        _diff_region_sets(
            source_name="config/jurisdictions.json",
            source_regions=catalog_regions,
            target_name="SUPPORTED_REGIONS (env_posture.py)",
            target_regions=sup_keys,
        )
    )

    if errors:
        return 1, errors

    if verbose:
        print(
            f"✅ Jurisdiction registry verified ({len(catalog_regions)} regions in lockstep: "
            f"{sorted(catalog_regions)}; manifest_sha256={catalog.manifest_sha256[:16]})."
        )
    return 0, []


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the jurisdiction registry & lockstep gate."""
    parser = argparse.ArgumentParser(
        prog="check_jurisdiction_registry",
        description="Verify config/jurisdictions.json schema, JCS digest, and baseline/table lockstep.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Print summary when all checks pass.",
    )
    args = parser.parse_args(argv)
    rc, errors = check_jurisdiction_registry(verbose=args.verbose)
    if errors:
        for err in errors:
            print(f"❌ {err}", file=sys.stderr)
        return rc
    if not args.verbose:
        print("OK: jurisdiction registry and baseline lockstep verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
