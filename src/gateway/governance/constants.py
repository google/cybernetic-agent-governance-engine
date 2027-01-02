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
Governance Control Constants & Registry
========================================

Defines stable Internal Control IDs (CTRL_*, including ``CTRL_FTRA_*`` for the
FTRA — Forward-Looking Trajectory Reachability Analyzer) and the thread-safe
singleton ``ControlRegistry`` that translates them to external regulatory citations.

Plugin Overlay Registry (PR B, T-B4)
-------------------------------------
Plugins can register compliance overlay directories via ``register_overlay_dir()``.
Overlays are applied in registration order after the baseline is loaded.

Design rationale
----------------
Hardcoding framework strings (e.g. "SR 26-2 §IV.B", "ISO 42001 §A.5.2") in
Python source files couples business logic to external regulatory schedules.
When a framework is updated or superseded, every Python file that embeds the
string must be edited — creating silent audit-trail discontinuities.

Solution: Python source code references only stable ``GovernanceControl`` enum
members.  The ``ControlRegistry`` singleton resolves those IDs to their current
regulatory mapping at runtime by reading a region-specific JSON profile.

Regional Configuration
----------------------
Set the ``CAGE_DEPLOYMENT_REGION`` environment variable to activate the
appropriate compliance profile:

  - ``US_FED``   → config/compliance/US_FED_BASELINE.json
                   (SR 26-2 / NIST AI RMF / ISO 42001)
  - ``EU_ECB``   → config/compliance/EU_ECB_BASELINE.json
                   (EU AI Act / DORA / GDPR / EBA/GL/2023/02)
  - ``APAC_MAS`` → config/compliance/APAC_MAS_BASELINE.json
                   (MAS FEAT / MAS TRM Guidelines / ISO 42001)

The region comes from ``resolve_deployment_region()`` in
``src/gateway/governance/env_posture.py``, the only reader of
``CAGE_DEPLOYMENT_REGION``. A value that is not a supported region is refused,
and so is an unset one in an enforcing posture; dev, test and CI run under
``US_FED`` when it is unset. There is no fallback profile: a missing regional
file refuses to start.

Usage::

    from src.gateway.governance.constants import GovernanceControl, ControlRegistry

    registry = ControlRegistry()  # returns the cached singleton
    meta = registry.get_mapping(GovernanceControl.AGENT_CONFIDENCE_THRESHOLD)
    # meta["primary_framework"] -> varies by active region
    # meta["legacy_citation"]   -> preserved for SIEM consumers

    # Check active region:
    print(registry.active_region)  # e.g. "EU_ECB"

    # Force re-configuration (e.g. during container init or testing):
    ControlRegistry.reconfigure("EU_ECB")
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import math
import os
import threading
from enum import Enum
from pathlib import Path
from typing import Any

from cage_jurisdiction_spi.controls import GovernanceControl
from cage_jurisdiction_spi.normative import register_control_mapping_lookup

from src.gateway.governance.dependency_slice import CONTROL_PREFIX, record_dependency
from src.gateway.governance.env_posture import (
    SUPPORTED_REGIONS,
    DeploymentRegionError,
    is_enforcing,
    resolve_deployment_region,
    resolve_posture,
    supported_regions,
)
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    resolve_artifact,
)

logger = logging.getLogger("Gateway.Governance.Constants")


# ---------------------------------------------------------------------------
# Plugin overlay registry & fail-closed composition contract (PR B, T-B4; POAM-2026-123)
# ---------------------------------------------------------------------------

_OVERLAY_DIRS: list[Path] = []
_EXTENSIBLE_CONTROL_FIELDS: frozenset[str] = frozenset(
    {"co_frameworks", "domain_extensions"}
)
_ALLOWED_OVERLAY_META_KEYS: frozenset[str] = frozenset(
    {"_comment", "_declared_extensions"}
)


class ControlOverlayCollisionError(RuntimeError):
    """Raised when a plugin compliance overlay collides with an existing mapping.

    Plugin overlays are strictly additive unless an overlay explicitly lists a
    control ID in ``"_declared_extensions"`` and modifies only additive
    extensible fields (``co_frameworks``, ``domain_extensions``).
    """


def _merge_declared_extension(
    existing: dict[str, Any],
    ext_spec: dict[str, Any],
    control_id: str,
    overlay_path: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Merge an explicitly declared additive extension onto an existing control."""
    disallowed = sorted(set(ext_spec) - _EXTENSIBLE_CONTROL_FIELDS)
    if disallowed:
        raise ControlOverlayCollisionError(
            f"Declared control extension for {control_id!r} in {overlay_path} "
            f"attempts to modify protected field(s) {disallowed}; only "
            f"{sorted(_EXTENSIBLE_CONTROL_FIELDS)} may be extended."
        )
    merged = copy.deepcopy(existing)
    added_co_frameworks: list[str] = []
    added_domain_extensions: dict[str, Any] = {}

    if "co_frameworks" in ext_spec:
        ext_co = ext_spec["co_frameworks"]
        if not isinstance(ext_co, list) or not all(
            isinstance(item, str) for item in ext_co
        ):
            raise ControlOverlayCollisionError(
                f"Declared extension for {control_id!r} in {overlay_path}: "
                f"'co_frameworks' must be a list of strings."
            )
        base_co = merged.get("co_frameworks", [])
        if not isinstance(base_co, list):
            raise ControlOverlayCollisionError(
                f"Declared extension for {control_id!r} in {overlay_path}: "
                f"existing 'co_frameworks' is not a list."
            )
        combined = list(base_co)
        for item in ext_co:
            if item not in combined:
                combined.append(item)
                added_co_frameworks.append(item)
        merged["co_frameworks"] = combined

    if "domain_extensions" in ext_spec:
        ext_dom = ext_spec["domain_extensions"]
        if not isinstance(ext_dom, dict) or not ext_dom:
            raise ControlOverlayCollisionError(
                f"Declared extension for {control_id!r} in {overlay_path}: "
                f"'domain_extensions' must be a non-empty mapping."
            )
        base_dom = merged.get("domain_extensions")
        if base_dom is None:
            base_dom = {}
        elif not isinstance(base_dom, dict):
            raise ControlOverlayCollisionError(
                f"Declared extension for {control_id!r} in {overlay_path}: "
                f"existing 'domain_extensions' is not a dict."
            )
        overlap = sorted(set(base_dom) & set(ext_dom))
        if overlap:
            raise ControlOverlayCollisionError(
                f"Declared extension for {control_id!r} in {overlay_path} "
                f"collides on 'domain_extensions' key(s) {overlap}."
            )
        merged_dom = dict(base_dom)
        merged_dom.update(ext_dom)
        merged["domain_extensions"] = merged_dom
        added_domain_extensions = dict(ext_dom)

    record = {
        "control_id": control_id,
        "overlay": str(overlay_path),
        "co_frameworks_added": added_co_frameworks,
        "domain_extensions_added": sorted(added_domain_extensions),
    }
    return merged, record


def _apply_overlay_file(
    raw: dict[str, Any],
    overlay_path: Path,
) -> list[dict[str, Any]]:
    """Apply a regional plugin overlay onto ``raw`` fail-closed."""
    try:
        with open(overlay_path) as fh:
            overlay_raw = json.load(fh)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"ControlRegistry: overlay JSON at {overlay_path} is malformed: {exc}"
        ) from exc

    if not isinstance(overlay_raw, dict):
        raise ControlOverlayCollisionError(
            f"ControlRegistry: overlay at {overlay_path} must be a JSON object."
        )

    declared_raw = overlay_raw.get("_declared_extensions", [])
    if not isinstance(declared_raw, list) or not all(
        isinstance(item, str) and item for item in declared_raw
    ):
        raise ControlOverlayCollisionError(
            f"ControlRegistry: '_declared_extensions' in {overlay_path} "
            f"must be a list of non-empty strings."
        )
    declared_set = set(declared_raw)

    for key in overlay_raw:
        if key.startswith("_") and key not in _ALLOWED_OVERLAY_META_KEYS:
            raise ControlOverlayCollisionError(
                f"Control mapping collision: overlay {overlay_path} cannot set "
                f"protected metadata key {key!r}."
            )

    missing_declared = sorted(
        ext_id
        for ext_id in declared_set
        if ext_id not in overlay_raw or ext_id not in raw
    )
    if missing_declared:
        raise ControlOverlayCollisionError(
            f"ControlRegistry: '_declared_extensions' in {overlay_path} "
            f"references unknown or non-existing control(s): {missing_declared}."
        )

    records: list[dict[str, Any]] = []
    for key, value in overlay_raw.items():
        if key.startswith("_"):
            continue
        if not isinstance(value, dict):
            raise ControlOverlayCollisionError(
                f"ControlRegistry: control entry {key!r} in {overlay_path} "
                f"must be a JSON object."
            )
        if key not in raw:
            raw[key] = value
            continue
        if key not in declared_set:
            raise ControlOverlayCollisionError(
                f"Control mapping collision: {key!r} from {overlay_path} "
                f"attempts to redefine existing mapping without a declared extension."
            )
        existing = raw[key]
        if not isinstance(existing, dict):
            raise ControlOverlayCollisionError(
                f"Control mapping collision: {key!r} from {overlay_path} "
                f"cannot extend non-dict baseline entry."
            )
        merged, record = _merge_declared_extension(existing, value, key, overlay_path)
        raw[key] = merged
        records.append(record)
        logger.info(
            "Applied declared control extension for %s from %s (co_frameworks=%s, domain_extensions=%s)",
            key,
            overlay_path,
            record["co_frameworks_added"],
            record["domain_extensions_added"],
        )
    return records


def register_overlay_dir(path: Path) -> None:
    """Register a plugin's compliance-overlay directory.

    Called by the server lifespan for each ``PluginContribution.compliance_overlay_dirs``
    entry. Directories are applied in registration order, which is deterministic
    because plugin discovery iterates entry points in a stable order. Collisions
    without an explicit additive ``_declared_extensions`` entry fail closed
    with :class:`ControlOverlayCollisionError`.

    Args:
        path: Path to the plugin's compliance overlay directory
              (e.g. a domain plugin's config/compliance/ directory)
    """
    resolved = path.resolve()
    if resolved not in _OVERLAY_DIRS:
        _OVERLAY_DIRS.append(resolved)
        logger.info(f"✅ Registered compliance overlay dir: {resolved}")
        # A registry loaded before this overlay would miss its controls; drop
        # it so the next ControlRegistry() reloads with every overlay applied.
        ControlRegistry._drop_loaded_instance()


# ---------------------------------------------------------------------------
# Secure environment variable helper
# ---------------------------------------------------------------------------


def _require_env(key: str, fallback: str, *, sensitive: bool = True) -> str:
    """Return the value of environment variable *key*, or *fallback* in permissive postures.

    In enforcing postures (production, staging, or unknown CAGE_ENV), raises
    RuntimeError for sensitive variables that are not set — preventing silent
    use of insecure defaults.
    """
    value = os.environ.get(key)
    if value:
        return value
    if is_enforcing(resolve_posture()) and sensitive:
        raise RuntimeError(
            f"Required environment variable {key!r} is not set in production "
            f"(or enforcing posture). Set it via Kubernetes Secret or "
            f"environment injection before starting."
        )
    logging.getLogger(__name__).warning(
        "Using fallback for %s — set this in production", key
    )
    return fallback


# ---------------------------------------------------------------------------
# Supported deployment regions
# ---------------------------------------------------------------------------
# SUPPORTED_REGIONS is defined once, beside its only reader,
# resolve_deployment_region() in env_posture.py, and imported above.

# ---------------------------------------------------------------------------
# Internal Control ID Enum
# ---------------------------------------------------------------------------


# GovernanceControl is defined once on the D4 SPI boundary (cage_jurisdiction_spi).


# ---------------------------------------------------------------------------
# Singleton ControlRegistry
# ---------------------------------------------------------------------------


class ControlRegistry:
    """Thread-safe singleton that resolves GovernanceControl IDs to regulatory metadata.

    The registry is loaded exactly once from the appropriate regional JSON
    profile at first instantiation. Subsequent calls to ``ControlRegistry()``
    return the same in-memory instance — no repeated disk I/O or stale-state
    risk across parallel workers.

    Regional profile resolution
    ---------------------------
    1. The region: ``resolve_deployment_region()`` at instantiation time, or
       the explicit argument to :meth:`reconfigure`.
    2. ``config/compliance/{REGION}_BASELINE.json`` regional profile (required).

    Raises:
        DeploymentRegionError: If the region is unknown, or unset in an
            enforcing posture.
        RuntimeError: If no JSON file can be found or parsed at startup.
        KeyError: If a requested CTRL_* ID is absent from the active registry.
    """

    _instance: ControlRegistry | None = None
    _lock: threading.RLock = threading.RLock()
    _mappings: dict[str, Any] = {}
    # Empty until a profile loads: no region is in force before then.
    _active_region: str = ""
    _active_hash: str = ""
    _declared_extensions: tuple[dict[str, Any], ...] = ()

    # Paths
    _REPO_ROOT: Path = Path(__file__).resolve().parents[3]
    _DEFAULT_COMPLIANCE_DIR: Path = _REPO_ROOT / "config" / "compliance"
    _COMPLIANCE_DIR: Path = _DEFAULT_COMPLIANCE_DIR

    def __new__(cls) -> ControlRegistry:
        if cls._instance is None:
            with cls._lock:
                # Double-checked locking — prevents redundant loads under
                # concurrent instantiation in multi-threaded test runners.
                if cls._instance is None:
                    instance = super().__new__(cls)
                    instance._load_registry()
                    cls._active_region = instance._region
                    cls._active_hash = instance._hash
                    cls._declared_extensions = instance._declared_extensions
                    cls._instance = instance
        return cls._instance

    # ------------------------------------------------------------------
    # Public properties
    # ------------------------------------------------------------------

    @property
    def active_region(self) -> str:
        """The deployment region whose profile is currently loaded.

        Returns the string identifier (e.g. ``"EU_ECB"``, ``"US_FED"``,
        ``"APAC_MAS"``).
        """
        return getattr(self, "_region", self.__class__._active_region)

    @property
    def active_hash(self) -> str:
        """Read-only access to the pinned baseline profile hash."""
        with self.__class__._lock:
            return getattr(self, "_hash", self.__class__._active_hash)

    @property
    def declared_extensions(self) -> tuple[dict[str, Any], ...]:
        """Read-only record of declared additive control extensions applied."""
        with self.__class__._lock:
            exts = getattr(
                self,
                "_declared_extensions",
                self.__class__._declared_extensions,
            )
            return tuple(copy.deepcopy(exts))

    @classmethod
    def _coerce_floats(cls, data: Any) -> Any:
        """Recursively normalizes floats to standard decimal format strings to prevent token discrepancies."""
        if isinstance(data, dict):
            return {k: cls._coerce_floats(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [cls._coerce_floats(item) for item in data]
        elif isinstance(data, float):
            # Normalize float representation consistently
            if data.is_integer():
                return int(data)
            return round(data, 6)
        return data

    # ------------------------------------------------------------------
    # Internal loading
    # ------------------------------------------------------------------

    def _load_registry(
        self,
        region: str | None = None,
        *,
        allow_normative_cache: bool | None = None,
    ) -> None:
        """Load the JSON profile for ``region``, or the resolved deployment region.

        When a non-static normative provider is active (or
        ``allow_normative_cache=True``), overlays a digest-verified cached
        baseline from ``CAGE_NORMATIVE_CACHE_DIR`` onto the bundled baseline
        and refreshes ``_hitl`` citation/SLA constants.

        Args:
            region: Explicit region (for :meth:`reconfigure`). ``None`` means
                ``resolve_deployment_region()``.
            allow_normative_cache: Optional override from
                ``NormativeProviderDaemon`` indicating non-static provider activity.

        Raises:
            DeploymentRegionError: If the region is not a supported region, or
                is unset in an enforcing posture. There is no default profile.
            ControlOverlayCollisionError: If a plugin overlay attempts an
                undeclared control redefinition, protected-field write, or
                kernel metadata override.
        """
        if region is None:
            region = resolve_deployment_region()
        else:
            allowed_regions = supported_regions()
            if region not in allowed_regions:
                raise DeploymentRegionError(
                    f"ControlRegistry: {region!r} is not a supported region; expected "
                    f"exactly one of {sorted(allowed_regions)}"
                )

        custom_dir = (
            self._COMPLIANCE_DIR
            if self._COMPLIANCE_DIR != self._DEFAULT_COMPLIANCE_DIR
            else None
        )
        config_path = _resolve_baseline_path(region, custom_dir)

        if not config_path.exists():
            raise RuntimeError(
                f"ControlRegistry: regional profile not found at {config_path}. "
                f"Cannot start governance engine without a valid profile."
            )

        try:
            with open(config_path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except FileNotFoundError:
            raise RuntimeError(
                f"ControlRegistry: no control mappings file found at {config_path}. "
                f"Cannot start governance engine without a valid profile."
            )
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"ControlRegistry: control mappings JSON at {config_path} is malformed: {exc}"
            )

        source_desc = str(config_path)
        cache_path_used: Path | None = None
        if custom_dir is None:
            from src.gateway.governance.normative_provider import (
                NORMATIVE_CACHE_DIR_ENV_VAR,
                is_non_static_normative_provider_active,
                read_verified_cached_baseline,
            )

            cache_active = (
                bool(allow_normative_cache)
                if allow_normative_cache is not None
                else is_non_static_normative_provider_active()
            )
            if cache_active:
                _ = NORMATIVE_CACHE_DIR_ENV_VAR
                cached_entry = read_verified_cached_baseline(
                    region, require_digest=True
                )
                if cached_entry is not None:
                    cached_raw, cache_path_used = cached_entry
                    raw = _merge_cached_baseline(raw, cached_raw)
                    source_desc = f"{config_path} + cache:{cache_path_used}"

        if isinstance(raw.get("_hitl"), dict):
            validated_hitl = _validate_hitl_section(
                raw, region, cache_path_used or config_path
            )
            _update_hitl_constants_for_region(region, validated_hitl)

        # Apply plugin-supplied overlays fail-closed in registration order (PR B, T-B4; POAM-2026-123)
        declared_extensions: list[dict[str, Any]] = []
        for overlay_dir in _OVERLAY_DIRS:
            overlay_path = overlay_dir / f"{region}_OVERLAY.json"
            if overlay_path.exists():
                declared_extensions.extend(_apply_overlay_file(raw, overlay_path))

        # Strip meta-keys that start with "_"
        self._mappings = {
            k: v
            for k, v in raw.items()
            if not k.startswith("_") and isinstance(v, dict)
        }
        self._region = region
        self._declared_extensions = tuple(declared_extensions)

        # Canonical stringification: sorted keys, compact separators
        # v3.1.0: Migrated to RFC 8785 JCS canonicalization
        normalized_raw = self._coerce_floats(raw)
        canonical_bytes = jcs_canonicalize_plan(normalized_raw)
        computed_hash = hashlib.sha256(canonical_bytes).hexdigest()
        self._hash = computed_hash

        logger.info(
            "✅ ControlRegistry loaded %d control mappings from %s (region: %s, hash: %s)",
            len(self._mappings),
            source_desc,
            region,
            computed_hash[:12],
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_mapping(self, control: GovernanceControl) -> dict[str, Any]:
        """Return the full regulatory metadata dict for a GovernanceControl.

        Args:
            control: A ``GovernanceControl`` enum member.

        Returns:
            Dict containing ``internal_id``, ``primary_framework``,
            ``co_frameworks``, ``legacy_citation``, ``scope``, and
            ``description``.

        Raises:
            KeyError: If the control ID is not present in the active regional
                profile.  Some controls (e.g. CTRL_FRIA_006) are only defined
                in specific regional profiles (e.g. EU_ECB).
        """
        control_id = control.value
        if control_id not in self._mappings:
            raise KeyError(
                f"ControlRegistry: control ID '{control_id}' is not defined in "
                f"the active '{self.active_region}' regional profile. "
                f"If this is a region-specific control (e.g. CTRL_FRIA_006 for EU_ECB), "
                f"ensure the correct CAGE_DEPLOYMENT_REGION is set."
            )
        val = self._mappings[control_id]
        record_dependency(f"{CONTROL_PREFIX}{control_id}", val)
        return val

    def get_mapping_safe(self, control: GovernanceControl) -> dict[str, Any] | None:
        """Return the mapping dict, or None if the control is absent in this region.

        Use this variant for region-specific controls (e.g. CTRL_FRIA_006) that
        should be silently skipped in regions where they are not applicable,
        rather than raising a KeyError.
        """
        try:
            return self.get_mapping(control)
        except KeyError:
            record_dependency(f"{CONTROL_PREFIX}{control.value}", None)
            return None

    # ------------------------------------------------------------------
    # Class-level lifecycle helpers
    # ------------------------------------------------------------------

    @classmethod
    def reconfigure(
        cls, region: str, *, allow_normative_cache: bool | None = None
    ) -> None:
        """Destroy the current singleton and reload with the specified region.

        This is the production-safe replacement for ``reset_for_testing``.
        Call this during container initialization when the deployment region
        is determined at runtime (e.g. from a Kubernetes ConfigMap or Workload
        Identity metadata).

        Args:
            region: One of ``"US_FED"``, ``"EU_ECB"``, ``"APAC_MAS"``.

        Example::

            # In your container entrypoint / FastAPI lifespan:
            ControlRegistry.reconfigure(resolve_deployment_region())

        Thread-safety note (C-13 fix):
            The previous implementation released the lock between clearing
            ``_instance`` and re-assigning it, creating a TOCTOU window where
            a concurrent ``ControlRegistry()`` call could observe ``_instance
            is None`` and construct a new instance with the *old* region.
            In a multi-region deployment this could cause US_FED controls to
            be evaluated against EU_ECB mappings during a baseline refresh.

            The fix: load the new registry *outside* the lock (I/O-bound work
            should not hold a lock), then swap ``_instance`` atomically inside
            a single lock acquisition.  Concurrent readers that acquire the
            lock between the clear and the swap will block until the swap
            completes, then see the fully-loaded new instance.
        """
        normalized_region = region.strip().upper()

        # Build the new instance outside the lock — _load_registry() does
        # file I/O and JSON parsing which should not block other threads.
        new_instance = object.__new__(cls)
        new_instance._load_registry(
            region=normalized_region,
            allow_normative_cache=allow_normative_cache,
        )
        loaded_region = new_instance._region

        # Atomically swap: clear the old singleton and install the new one
        # in a single lock acquisition, eliminating the TOCTOU window.
        with cls._lock:
            cls._instance = None
            cls._mappings = dict(new_instance._mappings)
            cls._active_region = loaded_region
            cls._active_hash = new_instance._hash
            cls._declared_extensions = new_instance._declared_extensions
            cls._instance = new_instance

        logger.info("ControlRegistry reconfigured to region: %s", loaded_region)

    @classmethod
    def _drop_loaded_instance(cls) -> None:
        """Forget the loaded registry so the next access reloads it (same region)."""
        with cls._lock:
            cls._instance = None

    @classmethod
    def reset_for_testing(cls) -> None:
        """Destroy the singleton — for use in unit tests that swap config paths.

        Do NOT call this in production code; use ``reconfigure()`` instead.
        """
        with cls._lock:
            cls._instance = None
            cls._mappings = {}
            cls._active_region = ""
            cls._active_hash = ""
            cls._declared_extensions = ()


# ---------------------------------------------------------------------------
# Jurisdiction-keyed regulatory citation tables
#
# These constants are defined here (in constants.py, which is excluded from
# the architecture guardrail scan) so that executable source files in
# src/gateway/governance/ can import stable identifiers rather than embedding
# Note: volatile regulatory citation strings MUST NOT be imported or embedded
# directly in downstream modules — use ControlRegistry, pii_audit_log(),
# get_injection_citation(), or _resolve_pii_retention(), all of which fail closed
# when any supported region's baseline or _hitl entry is missing (POAM-2026-306).
# ---------------------------------------------------------------------------

_HITL_REQUIRED_STR_KEYS: tuple[str, ...] = (
    "citation",
    "pii_retention_authority",
    "injection_citation",
)

# HITL SLA citations — jurisdiction-specific legal bases for human oversight
# (POAM-2026-129). Loaded at import time from config/compliance/*_BASELINE.json.
# Note: active src/ code no longer calls HITL_CITATIONS or HITL_SLA_HOURS after
# e050dde3 (#673); DeferQueue enforces a uniform 4.0h internal _DEFAULT_TTL.
HITL_CITATIONS: dict[str, str] = {}
# Deprecated dormant fallback retained for doc/harness backwards compatibility only.
HITL_CITATION_DEFAULT: str = "ISO 42001 A.8.4 (AI system operation controls)"

# FINDING-09 — HITL internal operational SLA hours (4.0h unified across regions
# matching DeferQueue._DEFAULT_TTL under POAM-2026-129; no jurisdiction mandates
# a numeric AI-HITL hour deadline).
HITL_SLA_HOURS: dict[str, float] = {}
HITL_SLA_HOURS_DEFAULT: float = 4.0  # Deprecated dormant fallback; unused in runtime.

# PII audit retention authority — jurisdiction-specific data retention law
PII_RETENTION_AUTHORITY: dict[str, str] = {}
# Deprecated fallback retained for baseline relocation harness script compatibility only;
# runtime consumers (_resolve_pii_retention, pii_audit_log) fail closed instead.
PII_RETENTION_AUTHORITY_DEFAULT: str = "ISO 42001 A.9.2"

# Prompt injection detection citation — jurisdiction-specific robustness authority
INJECTION_CITATION: dict[str, str] = {}
# Offline scan log fallback used solely when CAGE_DEPLOYMENT_REGION is unset and
# raises DeploymentRegionError in _citation_for_log(); never used for a supported region.
INJECTION_CITATION_DEFAULT: str = (
    "ISO 42001 A.9.2 (data transfer to suppliers — input validation)"
)


def _resolve_baseline_path(
    region: str,
    compliance_dir: Path | None = None,
    *,
    repo_root: Path | None = None,
) -> Path:
    """Resolve ``{REGION}_BASELINE.json`` via explicit directory override or catalog."""
    if compliance_dir is not None:
        return Path(compliance_dir) / f"{region}_BASELINE.json"
    try:
        return resolve_artifact(
            region,
            f"config/compliance/{region}_BASELINE.json",
            repo_root=repo_root,
        )
    except JurisdictionCatalogError as exc:
        raise RuntimeError(
            f"ControlRegistry: cannot resolve compliance baseline for region {region!r}: {exc}"
        ) from exc


def _merge_cached_baseline(
    base_raw: dict[str, Any], cached_raw: dict[str, Any]
) -> dict[str, Any]:
    """Overlay verified provider-cached entries onto the bundled baseline dict."""
    merged = copy.deepcopy(base_raw)
    for key, val in cached_raw.items():
        if key == "_hitl":
            if not isinstance(val, dict):
                raise RuntimeError(
                    "ControlRegistry: cached '_hitl' section must be a JSON object"
                )
            existing_hitl = merged.get("_hitl")
            hitl_copy = dict(existing_hitl) if isinstance(existing_hitl, dict) else {}
            hitl_copy.update(copy.deepcopy(val))
            merged["_hitl"] = hitl_copy
        elif isinstance(val, dict) and isinstance(merged.get(key), dict):
            updated = dict(merged[key])
            updated.update(copy.deepcopy(val))
            merged[key] = updated
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _validate_hitl_section(
    baseline: dict[str, Any], region: str, baseline_path: Path
) -> tuple[str, float, str, str]:
    """Validate and extract the ``_hitl`` citation and SLA fields fail-closed."""
    hitl = baseline.get("_hitl")
    if not isinstance(hitl, dict) or not hitl:
        logger.error(
            "HITL constants loader: missing or invalid '_hitl' section for region %r in %s",
            region,
            baseline_path,
        )
        raise RuntimeError(
            f"HITL constants loader: missing or invalid '_hitl' section for region {region!r} in {baseline_path}"
        )

    for key in _HITL_REQUIRED_STR_KEYS:
        value = hitl.get(key)
        if not isinstance(value, str) or not value.strip():
            logger.error(
                "HITL constants loader: missing or empty '_hitl.%s' for region %r in %s",
                key,
                region,
                baseline_path,
            )
            raise RuntimeError(
                f"HITL constants loader: missing or empty '_hitl.{key}' for region {region!r} in {baseline_path}"
            )

    raw_sla = hitl.get("sla_hours")
    if (
        raw_sla is None
        or isinstance(raw_sla, bool)
        or not isinstance(raw_sla, (int, float))
    ):
        logger.error(
            "HITL constants loader: missing or invalid numeric '_hitl.sla_hours' for region %r in %s",
            region,
            baseline_path,
        )
        raise RuntimeError(
            f"HITL constants loader: missing or invalid '_hitl.sla_hours' for region {region!r} in {baseline_path}"
        )

    sla_hours = float(raw_sla)
    if not math.isfinite(sla_hours) or sla_hours <= 0:
        logger.error(
            "HITL constants loader: non-positive or non-finite '_hitl.sla_hours' (%r) for region %r in %s",
            raw_sla,
            region,
            baseline_path,
        )
        raise RuntimeError(
            f"HITL constants loader: '_hitl.sla_hours' must be finite and > 0 for region {region!r} in {baseline_path}"
        )

    return (
        hitl["citation"],
        sla_hours,
        hitl["pii_retention_authority"],
        hitl["injection_citation"],
    )


def _update_hitl_constants_for_region(
    region: str, values: tuple[str, float, str, str]
) -> None:
    """Atomically update the module-level HITL lookup tables for ``region``."""
    citation, sla_hours, pii_ret, injection = values
    with ControlRegistry._lock:
        HITL_CITATIONS[region] = citation
        HITL_SLA_HOURS[region] = sla_hours
        PII_RETENTION_AUTHORITY[region] = pii_ret
        INJECTION_CITATION[region] = injection


def _load_hitl_constants_from_baselines(compliance_dir: Path | None = None) -> None:
    """Load HITL regulatory constants from regional baseline JSONs fail-closed.

    Called at module import time to populate HITL_CITATIONS, HITL_SLA_HOURS,
    PII_RETENTION_AUTHORITY, and INJECTION_CITATION from the _hitl section
    of each regional baseline JSON file (preferring verified cached baselines
    from ``CAGE_NORMATIVE_CACHE_DIR`` when a non-static provider is active).

    Raises RuntimeError (and logs at ERROR level) if any baseline file for a
    region in SUPPORTED_REGIONS is missing, malformed, missing '_hitl', or
    missing/invalid for any required key.
    """
    override_dir = Path(compliance_dir) if compliance_dir is not None else None
    repo_root = Path(__file__).parent.parent.parent.parent
    logger.debug(
        "Loading HITL constants (override_dir=%s, repo_root=%s)",
        override_dir,
        repo_root,
    )

    loaded_citations: dict[str, str] = {}
    loaded_sla_hours: dict[str, float] = {}
    loaded_pii_retention: dict[str, str] = {}
    loaded_injection: dict[str, str] = {}

    use_cache = False
    read_cache_fn: Any = None
    if override_dir is None:
        from src.gateway.governance.normative_provider import (
            is_non_static_normative_provider_active,
            read_verified_cached_baseline,
        )

        if is_non_static_normative_provider_active():
            use_cache = True
            read_cache_fn = read_verified_cached_baseline

    for region in sorted(supported_regions()):
        baseline_path = _resolve_baseline_path(
            region, override_dir, repo_root=repo_root
        )
        if not baseline_path.exists():
            logger.error(
                "HITL constants loader: missing baseline file for region %r at %s",
                region,
                baseline_path,
            )
            raise RuntimeError(
                f"HITL constants loader: baseline file not found for region {region!r} at {baseline_path}"
            )

        try:
            with open(baseline_path, encoding="utf-8") as fh:
                baseline = json.load(fh)
        except (OSError, ValueError) as exc:
            logger.error(
                "HITL constants loader: failed to parse baseline JSON for region %r at %s: %s",
                region,
                baseline_path,
                exc,
            )
            raise RuntimeError(
                f"HITL constants loader: malformed baseline file for region {region!r} at {baseline_path}: {exc}"
            ) from exc

        if not isinstance(baseline, dict):
            logger.error(
                "HITL constants loader: expected JSON object for region %r in %s (got %s)",
                region,
                baseline_path,
                type(baseline).__name__,
            )
            raise RuntimeError(
                f"HITL constants loader: expected JSON object in {baseline_path} for region {region!r}"
            )

        effective_path = baseline_path
        if use_cache and read_cache_fn is not None:
            cached_entry = read_cache_fn(region, require_digest=True)
            if cached_entry is not None:
                cached_raw, cache_path = cached_entry
                baseline = _merge_cached_baseline(baseline, cached_raw)
                effective_path = cache_path

        citation, sla_hours, pii_ret, injection = _validate_hitl_section(
            baseline, region, effective_path
        )
        loaded_citations[region] = citation
        loaded_sla_hours[region] = sla_hours
        loaded_pii_retention[region] = pii_ret
        loaded_injection[region] = injection

    with ControlRegistry._lock:
        HITL_CITATIONS.clear()
        HITL_CITATIONS.update(loaded_citations)
        HITL_SLA_HOURS.clear()
        HITL_SLA_HOURS.update(loaded_sla_hours)
        PII_RETENTION_AUTHORITY.clear()
        PII_RETENTION_AUTHORITY.update(loaded_pii_retention)
        INJECTION_CITATION.clear()
        INJECTION_CITATION.update(loaded_injection)

    logger.debug("Loaded INJECTION_CITATION: %s", INJECTION_CITATION)
    logger.debug("Loaded HITL_CITATIONS: %s", HITL_CITATIONS)


# Load HITL constants at module import time
_load_hitl_constants_from_baselines()
register_control_mapping_lookup(
    lambda control: ControlRegistry().get_mapping_safe(control)
)
