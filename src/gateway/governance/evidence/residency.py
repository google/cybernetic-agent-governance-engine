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
residency.py — Declarative Evidence Storage Residency Resolver

Provides backend-agnostic, table-driven data residency validation for evidence
cold storage across CAGE compliance jurisdictions (US_FED, EU_ECB, APAC_MAS).

Enforces:
    - GDPR Art. 44 (EU sovereign data boundaries, e.g. europe-west1)
    - MAS TRM §4.2 (Singapore sovereign data boundaries, e.g. asia-southeast1)
    - NIST SP 800-53 / FedRAMP (US sovereign data boundaries, e.g. us-central1)
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.gateway.governance.env_posture import is_enforcing, resolve_deployment_region
from src.gateway.governance.jurisdiction.catalog import (
    ColdStoreResidency,
    JurisdictionCatalogError,
    load_catalog,
    load_runtime_metadata,
    load_runtime_metadata_optional,
    resolve_artifact,
    resolve_in_tree_artifact,
)

logger = logging.getLogger(__name__)

# Default config path relative to repo root
_REPO_RESIDENCY_PATH = (
    Path(__file__).parents[4] / "config" / "compliance" / "residency.json"
)
_DEFAULT_CONFIG_PATH = _REPO_RESIDENCY_PATH

#: Carries the WORM cold-store bucket's immutable cloud location (injected by
#: Terraform from ``module.worm_bucket.bucket_location``, never inferred from
#: the caller pod's ``GOOGLE_CLOUD_LOCATION`` or ``AWS_REGION`` or a bucket-name
#: prefix).
COLD_STORE_LOCATION_ENV_VAR = "EVIDENCE_COLD_STORE_LOCATION"


class ResidencyViolationError(RuntimeError):
    """Raised when cold store bucket configuration violates jurisdictional data residency."""


class MissingBucketConfigError(ResidencyViolationError):
    """Raised when required bucket environment variable is unset."""


@dataclass(frozen=True)
class RegionalResidencyRule:
    """Residency constraints for a specific deployment region."""

    region: str
    jurisdiction: str
    env_var: str
    allowed_locations: tuple[str, ...]


_CONFIG_CACHE: dict[str, Any] | None = None


def load_residency_config(
    config_path: str | Path | None = None,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Load declarative residency rules strictly from ``residency.json``.

    Does not read packaged ``evidence.cold_store`` runtime metadata; semantic
    callers should use :func:`get_regional_rule` instead. When ``region`` is
    specified, ``in_tree`` regions resolve the repo ``residency.json`` while
    ``package`` regions fail closed unless they explicitly bundle that path.

    Args:
        config_path: Optional path to ``residency.json``.
        region: Optional deployment region for catalog artifact lookup.

    Returns:
        Parsed dictionary from ``residency.json``.
    """
    global _CONFIG_CACHE
    use_default = config_path is None and _DEFAULT_CONFIG_PATH == _REPO_RESIDENCY_PATH
    if use_default and region is None and _CONFIG_CACHE is not None:
        return _CONFIG_CACHE

    if not use_default:
        target_path = Path(config_path) if config_path else _DEFAULT_CONFIG_PATH
    elif region is not None:
        target_path = resolve_artifact(
            region,
            "config/compliance/residency.json",
            allow_in_tree_fallback=False,
        )
    else:
        target_path = resolve_in_tree_artifact("config/compliance/residency.json")

    if not target_path.exists():
        raise FileNotFoundError(
            f"Residency configuration file not found at: {target_path}"
        )

    with open(target_path, encoding="utf-8") as f:
        data = json.load(f)

    if use_default and region is None:
        _CONFIG_CACHE = data
    return data


def clear_residency_cache() -> None:
    """Clear cached configuration for test isolation."""
    global _CONFIG_CACHE
    _CONFIG_CACHE = None


def _rule_from_mapping(
    region: str, rule_data: Mapping[str, Any]
) -> RegionalResidencyRule:
    return RegionalResidencyRule(
        region=region,
        jurisdiction=str(rule_data.get("jurisdiction", "")),
        env_var=str(rule_data.get("env_var", "")),
        allowed_locations=tuple(
            str(loc).strip().lower() for loc in rule_data.get("allowed_locations", [])
        ),
    )


def _rule_from_cold_store(
    region: str, cold_store: ColdStoreResidency
) -> RegionalResidencyRule:
    return RegionalResidencyRule(
        region=region,
        jurisdiction=cold_store.jurisdiction,
        env_var=cold_store.env_var,
        allowed_locations=tuple(
            loc.strip().lower() for loc in cold_store.allowed_locations
        ),
    )


def get_regional_rule(
    region: str,
    config_path: str | Path | None = None,
) -> RegionalResidencyRule:
    """Fetch structured cold-store residency rule by consulting the catalog origin.

    - ``origin == "package"`` reads ``evidence.cold_store`` from runtime metadata
      and fails closed if in-tree ``config/compliance/residency.json`` still carries a
      shadowed entry for ``region`` or if ``evidence.cold_store`` is absent.
    - ``origin == "in_tree"`` reads ``config/compliance/residency.json`` and fails
      closed if runtime metadata also defines ``evidence.cold_store`` or if the
      in-tree entry is absent.
    """
    use_default = config_path is None and _DEFAULT_CONFIG_PATH == _REPO_RESIDENCY_PATH
    if not use_default:
        config = load_residency_config(config_path)
        regions_map = config.get("regions", {})
        if region not in regions_map:
            raise ResidencyViolationError(
                f"Unknown deployment region '{region}'. Must be one of: {list(regions_map.keys())}"
            )
        return _rule_from_mapping(region, regions_map[region])

    try:
        active_catalog = load_catalog()
        entry = active_catalog.entry_for(region)
    except JurisdictionCatalogError as exc:
        raise ResidencyViolationError(
            f"Unknown deployment region '{region}': {exc}"
        ) from exc

    try:
        in_tree_path = resolve_in_tree_artifact("config/compliance/residency.json")
    except JurisdictionCatalogError as exc:
        raise ResidencyViolationError(
            f"Unknown deployment region '{region}': {exc}"
        ) from exc

    in_tree_regions: dict[str, Any] = {}
    if in_tree_path.exists():
        try:
            raw_in_tree = json.loads(in_tree_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ResidencyViolationError(
                f"Unreadable or invalid residency config at {in_tree_path}: {exc}"
            ) from exc
        raw_map = raw_in_tree.get("regions") if isinstance(raw_in_tree, dict) else None
        if not isinstance(raw_map, dict):
            raise ResidencyViolationError(
                f"Invalid residency config at {in_tree_path}: expected 'regions' object"
            )
        in_tree_regions = raw_map

    if entry.origin == "package":
        if region in in_tree_regions:
            raise ResidencyViolationError(
                f"Shadowed in-tree artifact still exists for package region "
                f"{region!r}: config/compliance/residency.json declares regions.{region}"
            )
        try:
            meta = load_runtime_metadata(region, catalog=active_catalog)
        except JurisdictionCatalogError as exc:
            raise ResidencyViolationError(
                f"Unknown deployment region '{region}': {exc}"
            ) from exc
        if meta.cold_store is None:
            raise ResidencyViolationError(
                f"Package region '{region}' defines neither packaged "
                "'evidence.cold_store' nor in-tree residency rule"
            )
        return _rule_from_cold_store(region, meta.cold_store)

    # origin == "in_tree"
    try:
        in_tree_config = load_residency_config(region=region)
        in_tree_meta = load_runtime_metadata_optional(region, catalog=active_catalog)
    except JurisdictionCatalogError as exc:
        raise ResidencyViolationError(
            f"Unknown deployment region '{region}': {exc}"
        ) from exc

    regions_map = in_tree_config.get("regions", {})
    if not isinstance(regions_map, dict):
        raise ResidencyViolationError(
            "Invalid residency config: expected 'regions' object"
        )
    has_in_tree = region in regions_map
    has_cold_store = in_tree_meta is not None and in_tree_meta.cold_store is not None
    if has_in_tree and has_cold_store:
        raise ResidencyViolationError(
            f"Shadowed in-tree artifact still exists for region {region!r}: "
            "both config/compliance/residency.json and evidence.cold_store are defined"
        )
    if has_cold_store:
        raise ResidencyViolationError(
            f"In-tree region '{region}' declares 'evidence.cold_store' in runtime "
            "metadata without a config/compliance/residency.json entry"
        )
    if not has_in_tree:
        raise ResidencyViolationError(
            f"Unknown deployment region '{region}'. Must be one of: {list(regions_map.keys())}"
        )
    return _rule_from_mapping(region, regions_map[region])


def resolve_cold_store_bucket(
    region: str | None = None,
    location: str | None = None,
    backend_id: str | None = None,
    bucket_override: str | None = None,
    config_path: str | Path | None = None,
) -> str:
    """Resolve and validate the cold storage bucket for the current deployment region.

    Evaluation Order:
        1. Resolve region from the ``region`` arg, else ``resolve_deployment_region()``.
        2. Resolve candidate bucket name:
           a. ``bucket_override`` (if provided)
           b. Regional env var (e.g. ``EVIDENCE_COLD_STORE_BUCKET_EU``)
           c. Global fallback ``EVIDENCE_COLD_STORE_BUCKET``
        3. In permissive postures (``dev``, ``test``, ``ci``), skip geographic
           location validation and return the non-empty bucket name.
        4. In every enforcing posture (``production``, ``staging``, ``local``,
           or an unknown ``CAGE_ENV``), require the bucket's cloud location
           (``location`` arg or ``EVIDENCE_COLD_STORE_LOCATION``, lowercased)
           to belong to ``rule.allowed_locations``. Neither bucket-name
           prefixes nor the caller pod's ``GOOGLE_CLOUD_LOCATION`` /
           ``AWS_REGION`` satisfy residency.

    Args:
        region: Deployment region ("US_FED", "EU_ECB", or "APAC_MAS").
        location: Bucket cloud location (e.g. "europe-west1", "asia-southeast1", "us-central1").
        backend_id: Storage backend identifier ("gcs", "s3", "null").
        bucket_override: Explicit bucket name to validate.
        config_path: Custom path to residency.json.

    Returns:
        Validated bucket name string.

    Raises:
        MissingBucketConfigError: If required bucket environment variable is unset.
        ResidencyViolationError: If bucket location is missing or violates residency rules.
    """
    _ = backend_id
    active_region = (region or resolve_deployment_region()).strip()
    rule = get_regional_rule(active_region, config_path=config_path)

    candidate = (bucket_override or "").strip()
    if not candidate:
        candidate = os.environ.get(rule.env_var, "").strip()
    if not candidate:
        candidate = os.environ.get("EVIDENCE_COLD_STORE_BUCKET", "").strip()
    if not candidate:
        raise MissingBucketConfigError(
            f"Missing required bucket configuration for region '{active_region}'. "
            f"Set environment variable '{rule.env_var}' or 'EVIDENCE_COLD_STORE_BUCKET'."
        )

    if not is_enforcing():
        logger.info(
            "Geographic residency checks skipped in permissive posture. Region: %s, Bucket: %s",
            active_region,
            candidate,
        )
        return candidate

    raw_location = (
        location
        if location is not None
        else os.environ.get(COLD_STORE_LOCATION_ENV_VAR, "")
    )
    active_location = raw_location.strip().lower()
    if not active_location:
        raise ResidencyViolationError(
            f"Bucket '{candidate}' cannot be verified for region '{active_region}': "
            f"an enforcing posture requires {COLD_STORE_LOCATION_ENV_VAR} "
            f"(the bucket's immutable cloud location) to be set to one of "
            f"{rule.allowed_locations}."
        )
    if active_location not in rule.allowed_locations:
        raise ResidencyViolationError(
            f"Storage location '{active_location}' for bucket '{candidate}' violates "
            f"data residency for region '{active_region}'. Allowed locations: "
            f"{rule.allowed_locations}"
        )

    return candidate
