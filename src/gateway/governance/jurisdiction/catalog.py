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

"""Fail-closed jurisdiction catalog loader (``core``, ``first_party_pinned``, and ``external`` data-only).

Loads and validates ``config/jurisdictions.json`` before any package import
or region selection happens. Separated ``provenance``, ``attestation``, and
``endorsement`` fields are mandatory from Phase 1 onward (D2); ``trust_tier:
"external"`` is restricted strictly to ``kind="data"``,
``obligation_factory="none"``, ``warrant_policy="mandatory_all_overrides"``,
and ``endorsement.legal_warranty=False`` (``external`` + ``spi`` remains closed
until an out-of-process runner exists).
"""

from __future__ import annotations

import fnmatch
import hashlib
import importlib.metadata
import json
import os
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

from cage_jurisdiction_spi.contribution import VALID_WARRANT_POLICIES
from cage_jurisdiction_spi.normative import register_artifact_resolver

from src.gateway.governance.vendor.jcs import canonicalize

SCHEMA_VERSION = "cage-jurisdictions/1"
RUNTIME_METADATA_SCHEMA_VERSION = "cage-jurisdiction-runtime/1"
EXPECTED_MANIFEST_ENV_VAR = "CAGE_EXPECTED_JURISDICTIONS_SHA256"
SINGLE_POSTURE_ENV_VAR = "CAGE_SINGLE_POSTURE"
DEFAULT_CATALOG_PATH = (
    Path(__file__).resolve().parents[4] / "config" / "jurisdictions.json"
)
_REPO_ROOT = DEFAULT_CATALOG_PATH.parents[1]

REGION_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PACKAGE_DIST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

VALID_ORIGINS: frozenset[str] = frozenset({"in_tree", "package"})
VALID_PACKAGE_KINDS: frozenset[str] = frozenset({"data", "spi"})
PHASE_1_TRUST_TIERS: frozenset[str] = frozenset({"core", "first_party_pinned"})
VALID_TRUST_TIERS: frozenset[str] = frozenset(
    {"core", "first_party_pinned", "external"}
)
VALID_OBLIGATION_FACTORIES: frozenset[str] = frozenset({"none", "eu_ai_act"})
VALID_MAINTAINER_STANDINGS: frozenset[str] = frozenset(
    {"first_party", "partner", "community"}
)
VALID_ATTESTATION_MODES: frozenset[str] = frozenset(
    {
        "in_tree_git",
        "repo_sha256_pin",
        "signed_manifest",
        "institutional_warrant",
        "self_attested",
        "none",
    }
)
VALID_EVIDENCE_BASES: frozenset[str] = frozenset(
    {"primary", "mixed", "knowledge_unverified", "secondary_only"}
)
VALID_ENDORSEMENT_LEVELS: frozenset[str] = frozenset(
    {"reference_only", "maintainer_curated", "unendorsed_third_party"}
)

_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {"schema_version", "manifest_sha256", "jurisdictions"}
)
_ENTRY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "origin",
        "trust_tier",
        "framework_key",
        "target_governing_version",
        "provenance",
        "attestation",
        "endorsement",
    }
)
_ENTRY_PACKAGE_ONLY_KEYS: frozenset[str] = frozenset(
    {"kind", "distribution", "version", "content_tree_sha256", "artifacts"}
)
_ENTRY_ALLOWED_KEYS: frozenset[str] = (
    _ENTRY_REQUIRED_KEYS
    | _ENTRY_PACKAGE_ONLY_KEYS
    | frozenset({"warrant_policy", "obligation_factory", "runtime_metadata_path"})
)
_PROVENANCE_KEYS: frozenset[str] = frozenset(
    {"author", "publisher", "maintainer_standing"}
)
_ATTESTATION_KEYS: frozenset[str] = frozenset(
    {"mode", "trust_anchor_ref", "evidence_basis"}
)
_ENDORSEMENT_KEYS: frozenset[str] = frozenset({"level", "legal_warranty"})
_ARTIFACT_KEYS: frozenset[str] = frozenset({"logical", "resource"})


class JurisdictionCatalogError(RuntimeError):
    """Raised when ``config/jurisdictions.json`` or a package fails verification."""


@dataclass(frozen=True)
class ProvenanceInfo:
    """Authorship and maintainer-standing disclosure for a jurisdiction pack."""

    author: str
    publisher: str
    maintainer_standing: str


@dataclass(frozen=True)
class AttestationInfo:
    """Content-integrity and evidence-basis disclosure."""

    mode: str
    trust_anchor_ref: str | None
    evidence_basis: str


@dataclass(frozen=True)
class EndorsementInfo:
    """Maintainer legal-warranty and endorsement disclosure."""

    level: str
    legal_warranty: bool


@dataclass(frozen=True)
class ArtifactMapping:
    """Maps a logical repo path to a package resource path."""

    logical: str
    resource: str


@dataclass(frozen=True)
class JurisdictionEntry:
    """Validated entry for a single deployment region in ``config/jurisdictions.json``."""

    region: str
    origin: str
    trust_tier: str
    framework_key: str
    target_governing_version: str
    provenance: ProvenanceInfo
    attestation: AttestationInfo
    endorsement: EndorsementInfo
    warrant_policy: str | None = None
    obligation_factory: str = "none"
    runtime_metadata_path: str | None = None
    kind: str | None = None
    distribution: str | None = None
    version: str | None = None
    content_tree_sha256: str | None = None
    artifacts: tuple[ArtifactMapping, ...] = ()

    def to_disclosure_dict(self) -> dict[str, Any]:
        """Return structured D2 provenance, attestation, and endorsement disclosure."""
        effective_policy = self.warrant_policy or (
            "mandatory_all_overrides"
            if self.trust_tier == "external"
            else "per_norm_declaration"
        )
        disclosure: dict[str, Any] = {
            "region": self.region,
            "origin": self.origin,
            "trust_tier": self.trust_tier,
            "framework_key": self.framework_key,
            "target_governing_version": self.target_governing_version,
            "warrant_policy": effective_policy,
            "obligation_factory": self.obligation_factory,
            "provenance": {
                "author": self.provenance.author,
                "publisher": self.provenance.publisher,
                "maintainer_standing": self.provenance.maintainer_standing,
            },
            "attestation": {
                "mode": self.attestation.mode,
                "trust_anchor_ref": self.attestation.trust_anchor_ref,
                "evidence_basis": self.attestation.evidence_basis,
            },
            "endorsement": {
                "level": self.endorsement.level,
                "legal_warranty": self.endorsement.legal_warranty,
            },
        }
        if self.origin == "package":
            disclosure["kind"] = self.kind
            disclosure["distribution"] = self.distribution
            disclosure["version"] = self.version
            disclosure["content_tree_sha256"] = self.content_tree_sha256
        return disclosure


@dataclass(frozen=True)
class ColdStoreResidency:
    """Validated cold-storage evidence residency rule from runtime metadata."""

    jurisdiction: str
    env_var: str
    allowed_locations: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeMetadata:
    """Validated per-region runtime governance & compliance metadata."""

    schema_version: str
    region: str
    iso_span_attribute: str
    iso_annex_a_crosswalk: Mapping[str, str]
    iso_event_control_map: Mapping[str, str]
    controls: Mapping[str, dict[str, Any]]
    sla_seconds: Mapping[str, int]
    encryption_citation: str
    erasure_citation: str | None
    worm_bucket_env_var: str
    webhook_allowed_region_suffixes: tuple[str, ...]
    cold_store: ColdStoreResidency | None = None


@dataclass(frozen=True)
class JurisdictionCatalog:
    """Validated catalog of deployment regions loaded from disk."""

    schema_version: str
    manifest_sha256: str
    jurisdictions: Mapping[str, JurisdictionEntry]

    @property
    def supported_regions(self) -> frozenset[str]:
        """Set of all registered deployment region identifiers."""
        return frozenset(self.jurisdictions.keys())

    def entry_for(self, region: str) -> JurisdictionEntry:
        """Return the catalog entry for ``region``, failing closed if absent."""
        entry = self.jurisdictions.get(region)
        if entry is None:
            raise JurisdictionCatalogError(
                f"Region {region!r} is not present in jurisdiction catalog; "
                f"registered regions: {sorted(self.jurisdictions)}"
            )
        return entry


def compute_manifest_sha256(jurisdictions: Mapping[str, Any]) -> str:
    """Compute the RFC 8785 JCS SHA-256 hex digest over ``jurisdictions``."""
    canonical_bytes = bytes(canonicalize(dict(jurisdictions)))
    return hashlib.sha256(canonical_bytes).hexdigest()


def _require_nonempty_str(value: Any, *, field: str, ctx: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): {field!r} must be a non-empty string"
        )
    return value


def _check_exact_keys(
    obj: Mapping[str, Any],
    *,
    required: frozenset[str],
    allowed: frozenset[str],
    ctx: str,
) -> None:
    keys = frozenset(obj.keys())
    missing = sorted(required - keys)
    if missing:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): missing required keys {missing}"
        )
    unexpected = sorted(keys - allowed)
    if unexpected:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): unexpected keys {unexpected}"
        )


def _require_mapping(value: Any, *, field: str, ctx: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): {field!r} must be a JSON object, "
            f"got {type(value).__name__}"
        )
    return value


def _validate_relpath(raw: str, *, field: str, ctx: str) -> str:
    value = _require_nonempty_str(raw, field=field, ctx=ctx)
    if "\\" in value or value.startswith("/"):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog path invalid ({ctx}): {field!r} ({value!r}) must be a relative POSIX path"
        )
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog path traversal rejected ({ctx}): {field!r} ({value!r})"
        )
    return value


def _parse_provenance(raw: Any, ctx: str) -> ProvenanceInfo:
    obj = _require_mapping(raw, field="provenance", ctx=ctx)
    _check_exact_keys(
        obj,
        required=_PROVENANCE_KEYS,
        allowed=_PROVENANCE_KEYS,
        ctx=f"{ctx}.provenance",
    )
    author = _require_nonempty_str(
        obj["author"], field="author", ctx=f"{ctx}.provenance"
    )
    publisher = _require_nonempty_str(
        obj["publisher"], field="publisher", ctx=f"{ctx}.provenance"
    )
    standing = _require_nonempty_str(
        obj["maintainer_standing"],
        field="maintainer_standing",
        ctx=f"{ctx}.provenance",
    )
    if standing not in VALID_MAINTAINER_STANDINGS:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}.provenance): "
            f"invalid maintainer_standing {standing!r}; expected one of {sorted(VALID_MAINTAINER_STANDINGS)}"
        )
    return ProvenanceInfo(
        author=author, publisher=publisher, maintainer_standing=standing
    )


def _parse_attestation(raw: Any, ctx: str) -> AttestationInfo:
    obj = _require_mapping(raw, field="attestation", ctx=ctx)
    _check_exact_keys(
        obj,
        required=_ATTESTATION_KEYS,
        allowed=_ATTESTATION_KEYS,
        ctx=f"{ctx}.attestation",
    )
    mode = _require_nonempty_str(obj["mode"], field="mode", ctx=f"{ctx}.attestation")
    if mode not in VALID_ATTESTATION_MODES:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}.attestation): "
            f"invalid mode {mode!r}; expected one of {sorted(VALID_ATTESTATION_MODES)}"
        )
    anchor_raw = obj["trust_anchor_ref"]
    if anchor_raw is not None:
        anchor_raw = _require_nonempty_str(
            anchor_raw, field="trust_anchor_ref", ctx=f"{ctx}.attestation"
        )
    evidence_basis = _require_nonempty_str(
        obj["evidence_basis"], field="evidence_basis", ctx=f"{ctx}.attestation"
    )
    if evidence_basis not in VALID_EVIDENCE_BASES:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}.attestation): "
            f"invalid evidence_basis {evidence_basis!r}; expected one of {sorted(VALID_EVIDENCE_BASES)}"
        )
    return AttestationInfo(
        mode=mode, trust_anchor_ref=anchor_raw, evidence_basis=evidence_basis
    )


def _parse_endorsement(raw: Any, ctx: str) -> EndorsementInfo:
    obj = _require_mapping(raw, field="endorsement", ctx=ctx)
    _check_exact_keys(
        obj,
        required=_ENDORSEMENT_KEYS,
        allowed=_ENDORSEMENT_KEYS,
        ctx=f"{ctx}.endorsement",
    )
    level = _require_nonempty_str(obj["level"], field="level", ctx=f"{ctx}.endorsement")
    if level not in VALID_ENDORSEMENT_LEVELS:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}.endorsement): "
            f"invalid level {level!r}; expected one of {sorted(VALID_ENDORSEMENT_LEVELS)}"
        )
    warranty = obj["legal_warranty"]
    if not isinstance(warranty, bool):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}.endorsement): "
            f"'legal_warranty' must be a boolean, got {type(warranty).__name__}"
        )
    if level in ("reference_only", "unendorsed_third_party") and warranty:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog disclosure invalid ({ctx}.endorsement): "
            f"level {level!r} cannot assert legal_warranty=true"
        )
    return EndorsementInfo(level=level, legal_warranty=warranty)


def _parse_artifacts(raw: Any, ctx: str) -> tuple[ArtifactMapping, ...]:
    if not isinstance(raw, list) or not raw:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): 'artifacts' must be a non-empty list"
        )
    seen_logical: set[str] = set()
    seen_resource: set[str] = set()
    items: list[ArtifactMapping] = []
    for idx, entry in enumerate(raw):
        item_ctx = f"{ctx}.artifacts[{idx}]"
        obj = _require_mapping(entry, field="artifact", ctx=item_ctx)
        _check_exact_keys(
            obj, required=_ARTIFACT_KEYS, allowed=_ARTIFACT_KEYS, ctx=item_ctx
        )
        logical = _validate_relpath(obj["logical"], field="logical", ctx=item_ctx)
        resource = _validate_relpath(obj["resource"], field="resource", ctx=item_ctx)
        if logical in seen_logical:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog duplicate logical path {logical!r} in {ctx}"
            )
        if resource in seen_resource:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog duplicate resource path {resource!r} in {ctx}"
            )
        seen_logical.add(logical)
        seen_resource.add(resource)
        items.append(ArtifactMapping(logical=logical, resource=resource))
    return tuple(items)


def _parse_entry(region: Any, raw_entry: Any, path_label: str) -> JurisdictionEntry:
    if not isinstance(region, str) or not REGION_KEY_RE.fullmatch(region):
        raise JurisdictionCatalogError(
            f"Invalid jurisdiction region key {region!r} in {path_label}: "
            f"must match {REGION_KEY_RE.pattern}"
        )
    ctx = f"{path_label} -> jurisdictions[{region!r}]"
    obj = _require_mapping(raw_entry, field=region, ctx=ctx)
    _check_exact_keys(
        obj, required=_ENTRY_REQUIRED_KEYS, allowed=_ENTRY_ALLOWED_KEYS, ctx=ctx
    )

    origin = _require_nonempty_str(obj["origin"], field="origin", ctx=ctx)
    if origin not in VALID_ORIGINS:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"invalid origin {origin!r}; expected one of {sorted(VALID_ORIGINS)}"
        )

    trust_tier = _require_nonempty_str(obj["trust_tier"], field="trust_tier", ctx=ctx)
    if trust_tier not in VALID_TRUST_TIERS:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"invalid trust_tier {trust_tier!r}; expected one of {sorted(VALID_TRUST_TIERS)}"
        )

    framework_key = _require_nonempty_str(
        obj["framework_key"], field="framework_key", ctx=ctx
    )
    target_governing_version = _require_nonempty_str(
        obj["target_governing_version"],
        field="target_governing_version",
        ctx=ctx,
    )

    warrant_policy: str | None = None
    if "warrant_policy" in obj:
        warrant_policy = _require_nonempty_str(
            obj["warrant_policy"], field="warrant_policy", ctx=ctx
        )
        if warrant_policy not in VALID_WARRANT_POLICIES:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog schema invalid ({ctx}): "
                f"invalid warrant_policy {warrant_policy!r}; expected one of {sorted(VALID_WARRANT_POLICIES)}"
            )

    obligation_factory = "none"
    if "obligation_factory" in obj:
        obligation_factory = _require_nonempty_str(
            obj["obligation_factory"], field="obligation_factory", ctx=ctx
        )
        if obligation_factory not in VALID_OBLIGATION_FACTORIES:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog schema invalid ({ctx}): "
                f"invalid obligation_factory {obligation_factory!r}; expected one of {sorted(VALID_OBLIGATION_FACTORIES)}"
            )

    runtime_metadata_path: str | None = None
    if "runtime_metadata_path" in obj:
        runtime_metadata_path = _validate_relpath(
            obj["runtime_metadata_path"], field="runtime_metadata_path", ctx=ctx
        )

    provenance = _parse_provenance(obj["provenance"], ctx)
    attestation = _parse_attestation(obj["attestation"], ctx)
    endorsement = _parse_endorsement(obj["endorsement"], ctx)

    if origin == "in_tree":
        if trust_tier != "core":
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog schema invalid ({ctx}): "
                f"origin 'in_tree' requires trust_tier 'core', got {trust_tier!r}"
            )
        present_pkg_keys = sorted(_ENTRY_PACKAGE_ONLY_KEYS & frozenset(obj.keys()))
        if present_pkg_keys:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog schema invalid ({ctx}): "
                f"origin 'in_tree' cannot declare package fields {present_pkg_keys}"
            )
        return JurisdictionEntry(
            region=region,
            origin=origin,
            trust_tier=trust_tier,
            framework_key=framework_key,
            target_governing_version=target_governing_version,
            provenance=provenance,
            attestation=attestation,
            endorsement=endorsement,
            warrant_policy=warrant_policy,
            obligation_factory=obligation_factory,
            runtime_metadata_path=runtime_metadata_path,
        )

    # origin == "package"
    if trust_tier not in ("first_party_pinned", "external"):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"origin 'package' requires trust_tier in ['external', 'first_party_pinned'], "
            f"got {trust_tier!r}"
        )
    missing_pkg = sorted(_ENTRY_PACKAGE_ONLY_KEYS - frozenset(obj.keys()))
    if missing_pkg:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"origin 'package' missing required fields {missing_pkg}"
        )
    kind = _require_nonempty_str(obj["kind"], field="kind", ctx=ctx)
    if kind not in VALID_PACKAGE_KINDS:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"invalid package kind {kind!r}; expected one of {sorted(VALID_PACKAGE_KINDS)}"
        )
    if kind == "data" and obligation_factory != "none":
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"kind 'data' packages must declare obligation_factory 'none', got {obligation_factory!r}"
        )
    if trust_tier == "external":
        if kind != "data":
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog refuses trust_tier 'external' with kind={kind!r} ({ctx}): "
                "'external' modules are restricted strictly to kind='data' until an "
                "out-of-process capability runner exists"
            )
        if obligation_factory != "none":
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog refuses trust_tier 'external' with "
                f"obligation_factory={obligation_factory!r} ({ctx}): requires 'none'"
            )
        if warrant_policy != "mandatory_all_overrides":
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog refuses trust_tier 'external' without "
                f"warrant_policy='mandatory_all_overrides' ({ctx}): got {warrant_policy!r}"
            )
        if endorsement.legal_warranty:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog refuses trust_tier 'external' with "
                f"legal_warranty=true ({ctx})"
            )
    distribution = _require_nonempty_str(
        obj["distribution"], field="distribution", ctx=ctx
    )
    if not PACKAGE_DIST_RE.fullmatch(distribution):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"invalid distribution name {distribution!r}"
        )
    version = _require_nonempty_str(obj["version"], field="version", ctx=ctx)
    if not SEMVER_RE.fullmatch(version):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"version {version!r} must match MAJOR.MINOR.PATCH"
        )
    content_tree_sha256 = _require_nonempty_str(
        obj["content_tree_sha256"], field="content_tree_sha256", ctx=ctx
    )
    if not SHA256_HEX_RE.fullmatch(content_tree_sha256):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({ctx}): "
            f"content_tree_sha256 must be a 64-char lowercase hex SHA-256 digest"
        )
    artifacts = _parse_artifacts(obj["artifacts"], ctx)
    if runtime_metadata_path is not None:
        declared_logicals = {
            _normalize_logical_path(item.logical) for item in artifacts
        }
        if _normalize_logical_path(runtime_metadata_path) not in declared_logicals:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog schema invalid ({ctx}): "
                f"package entry declares runtime_metadata_path {runtime_metadata_path!r} "
                "which is absent from artifacts[]"
            )
    return JurisdictionEntry(
        region=region,
        origin=origin,
        trust_tier=trust_tier,
        framework_key=framework_key,
        target_governing_version=target_governing_version,
        provenance=provenance,
        attestation=attestation,
        endorsement=endorsement,
        warrant_policy=warrant_policy,
        obligation_factory=obligation_factory,
        runtime_metadata_path=runtime_metadata_path,
        kind=kind,
        distribution=distribution,
        version=version,
        content_tree_sha256=content_tree_sha256,
        artifacts=artifacts,
    )


_CATALOG_CACHE: dict[tuple[str, str, str], JurisdictionCatalog] = {}
_MAX_CATALOG_CACHE_ENTRIES = 64


def load_catalog(
    catalog_path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> JurisdictionCatalog:
    """Load, schema-validate, and digest-verify ``config/jurisdictions.json``.

    Raises:
        JurisdictionCatalogError: On missing, unreadable, malformed, schema-invalid,
            empty, invalid-region-key, duplicate-framework, Phase-2 ``external``,
            or digest-mismatched catalogs.
    """
    path = DEFAULT_CATALOG_PATH if catalog_path is None else Path(catalog_path)
    if not path.exists():
        raise JurisdictionCatalogError(f"Jurisdiction catalog file not found: {path}")
    if path.is_dir():
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog path is a directory, not a file: {path}"
        )
    try:
        raw_bytes = path.read_bytes()
        raw_text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog file is unreadable ({path}): {exc}"
        ) from exc

    env_source = os.environ if env is None else env
    expected_pin = (env_source.get(EXPECTED_MANIFEST_ENV_VAR) or "").strip()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    cache_key = (str(path.resolve()), raw_sha256, expected_pin)
    cached = _CATALOG_CACHE.get(cache_key)
    if cached is not None:
        return cached

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog contains invalid JSON ({path}, line {exc.lineno}, col {exc.colno}): {exc.msg}"
        ) from exc

    path_label = str(path)
    if not isinstance(raw, Mapping):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({path_label}): "
            f"top-level JSON must be an object, got {type(raw).__name__}"
        )
    _check_exact_keys(
        raw, required=_TOP_LEVEL_KEYS, allowed=_TOP_LEVEL_KEYS, ctx=path_label
    )

    schema_version = raw["schema_version"]
    if schema_version != SCHEMA_VERSION:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({path_label}): "
            f"unsupported schema_version {schema_version!r}; expected {SCHEMA_VERSION!r}"
        )

    manifest_sha256 = raw["manifest_sha256"]
    if not isinstance(manifest_sha256, str) or not SHA256_HEX_RE.fullmatch(
        manifest_sha256
    ):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({path_label}): "
            "manifest_sha256 must be a 64-char lowercase hex SHA-256 digest"
        )

    raw_jurisdictions = raw["jurisdictions"]
    if not isinstance(raw_jurisdictions, Mapping):
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog schema invalid ({path_label}): "
            f"'jurisdictions' must be a JSON object, got {type(raw_jurisdictions).__name__}"
        )
    if not raw_jurisdictions:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog invalid ({path_label}): "
            "zero regions declared ('jurisdictions' map is empty)"
        )

    parsed_entries: dict[str, JurisdictionEntry] = {}
    seen_frameworks: dict[str, str] = {}
    for region, raw_entry in raw_jurisdictions.items():
        entry = _parse_entry(region, raw_entry, path_label)
        previous_region = seen_frameworks.get(entry.framework_key)
        if previous_region is not None:
            raise JurisdictionCatalogError(
                f"Jurisdiction catalog duplicate framework_key {entry.framework_key!r} "
                f"across {previous_region!r} and {entry.region!r} in {path_label}"
            )
        seen_frameworks[entry.framework_key] = entry.region
        parsed_entries[entry.region] = entry

    computed_sha256 = compute_manifest_sha256(raw_jurisdictions)
    if computed_sha256 != manifest_sha256:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog manifest_sha256 mismatch in {path_label}: "
            f"declared {manifest_sha256}, computed {computed_sha256}"
        )

    if expected_pin and expected_pin != computed_sha256:
        raise JurisdictionCatalogError(
            f"Jurisdiction catalog {EXPECTED_MANIFEST_ENV_VAR} pin mismatch: "
            f"expected {expected_pin}, catalog manifest_sha256 is {computed_sha256}"
        )

    result = JurisdictionCatalog(
        schema_version=SCHEMA_VERSION,
        manifest_sha256=computed_sha256,
        jurisdictions=MappingProxyType(parsed_entries),
    )
    if len(_CATALOG_CACHE) >= _MAX_CATALOG_CACHE_ENTRIES:
        _CATALOG_CACHE.clear()
    _CATALOG_CACHE[cache_key] = result
    return result


def load_supported_regions(
    catalog_path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> frozenset[str]:
    """Return the validated region key set from ``config/jurisdictions.json``."""
    return load_catalog(catalog_path, env=env).supported_regions


def resolve_jurisdiction_disclosure_optional(
    region: str | None = None,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
) -> dict[str, Any] | None:
    """Return the D2 disclosure dict for ``region`` if registered in the catalog."""
    if region is None:
        from src.gateway.governance.env_posture import resolve_deployment_region

        region = resolve_deployment_region()
    normalized = str(region).strip().upper()
    if not normalized:
        return None
    active_catalog = (
        catalog if catalog is not None else load_catalog(catalog_path=catalog_path)
    )
    entry = active_catalog.jurisdictions.get(normalized)
    return entry.to_disclosure_dict() if entry is not None else None


def current_jurisdiction_disclosure(
    region: str | None = None,
    *,
    catalog_path: Path | None = None,
) -> dict[str, Any] | None:
    """Return D2 disclosure for ``region`` (or active region) when a catalog exists."""
    target_catalog = (
        DEFAULT_CATALOG_PATH if catalog_path is None else Path(catalog_path)
    )
    if not target_catalog.is_file():
        return None
    return resolve_jurisdiction_disclosure_optional(region, catalog_path=target_catalog)


def build_jurisdiction_disclosure_props(
    disclosure: Mapping[str, Any] | None,
) -> list[dict[str, str]]:
    """Serialize a D2 disclosure payload as standard OSCAL ``metadata.props`` entries."""
    if disclosure is None:
        return []
    ns = "https://cage.laah.cybernetics.dev/ns/oscal"
    prov = disclosure["provenance"]
    att = disclosure["attestation"]
    end = disclosure["endorsement"]
    return [
        {
            "name": "jurisdiction_trust_tier",
            "ns": ns,
            "value": str(disclosure["trust_tier"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_provenance_author",
            "ns": ns,
            "value": str(prov["author"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_provenance_publisher",
            "ns": ns,
            "value": str(prov["publisher"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_maintainer_standing",
            "ns": ns,
            "value": str(prov["maintainer_standing"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_attestation_mode",
            "ns": ns,
            "value": str(att["mode"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_attestation_evidence_basis",
            "ns": ns,
            "value": str(att["evidence_basis"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_endorsement_level",
            "ns": ns,
            "value": str(end["level"]),
            "class": "jurisdiction-disclosure",
        },
        {
            "name": "jurisdiction_endorsement_legal_warranty",
            "ns": ns,
            "value": str(end["legal_warranty"]).lower(),
            "class": "jurisdiction-disclosure",
        },
    ]


def _normalize_logical_path(logical_path: str | Path) -> str:
    """Validate and normalize a repo-relative POSIX logical artifact path."""
    raw = (
        logical_path.as_posix() if isinstance(logical_path, Path) else str(logical_path)
    )
    cleaned = raw.strip()
    if not cleaned:
        raise JurisdictionCatalogError("Logical artifact path must not be empty")
    if cleaned.startswith("/") or "\\" in cleaned:
        raise JurisdictionCatalogError(
            f"Logical artifact path must be a relative POSIX path, got {logical_path!r}"
        )
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise JurisdictionCatalogError(
            f"Logical artifact path contains disallowed traversal: {logical_path!r}"
        )
    return "/".join(parts)


def _verify_contained_path(base_root: Path, candidate: Path, *, label: str) -> Path:
    """Verify ``candidate`` stays inside ``base_root`` with zero symlinks along the suffix."""
    resolved_root = base_root.resolve()
    try:
        rel = candidate.relative_to(base_root)
    except ValueError as exc:
        raise JurisdictionCatalogError(
            f"Resolved {label} escapes base root {base_root}: {candidate}"
        ) from exc

    current = base_root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise JurisdictionCatalogError(f"Symlinked {label} forbidden: {current}")

    resolved_target = candidate.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise JurisdictionCatalogError(f"Path escape detected for {label}: {candidate}")
    return resolved_target


def _resolve_repo_root(repo_root: Path | None) -> Path:
    return _REPO_ROOT if repo_root is None else Path(repo_root)


def _load_active_catalog(
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
    allow_absent_for_explicit_root: bool = False,
) -> tuple[JurisdictionCatalog | None, Path]:
    """Load the active jurisdiction catalog alongside its repository root."""
    root = _resolve_repo_root(repo_root)
    if catalog is not None:
        return catalog, root
    if catalog_path is not None:
        return load_catalog(catalog_path), root
    if repo_root is not None:
        candidate = root / "config" / "jurisdictions.json"
        if not candidate.exists() and allow_absent_for_explicit_root:
            return None, root
        return load_catalog(candidate), root
    return load_catalog(), root


def _source_package_root(entry: JurisdictionEntry, repo_root: Path) -> Path | None:
    """Return the workspace ``packages/<dist>/src/<import_pkg>`` directory if present."""
    if entry.distribution is None:
        return None
    import_pkg = entry.distribution.replace("-", "_")
    candidate = repo_root / "packages" / entry.distribution / "src" / import_pkg
    if candidate.is_symlink():
        raise JurisdictionCatalogError(
            f"Symlinked jurisdiction package root forbidden: {candidate}"
        )
    if candidate.is_dir():
        return candidate
    return None


def _package_roots_for_entry(
    entry: JurisdictionEntry,
    *,
    repo_root: Path,
    expected_governing_version: str | None = None,
    require_non_editable: bool = True,
    allow_source_package_fallback: bool = True,
) -> list[Path]:
    """Resolve and digest-verify payload root(s) for a ``package`` catalog entry."""
    is_explicit_foreign_root = repo_root.resolve() != _REPO_ROOT.resolve()
    src_root = (
        _source_package_root(entry, repo_root)
        if allow_source_package_fallback
        else None
    )
    if src_root is not None and is_explicit_foreign_root:
        if (
            expected_governing_version is not None
            and entry.target_governing_version != expected_governing_version
        ):
            raise JurisdictionCatalogError(
                f"Region {entry.region!r} target_governing_version mismatch: "
                f"expected {expected_governing_version!r}, got {entry.target_governing_version!r}"
            )
        return [_verify_package_payload_root(entry, src_root)]

    roots: list[Path] = []
    if src_root is not None:
        roots.append(_verify_package_payload_root(entry, src_root))
    try:
        installed_root = verify_package_entry(
            entry,
            expected_governing_version=expected_governing_version,
            require_non_editable=require_non_editable,
        )
    except JurisdictionCatalogError as exc:
        if allow_source_package_fallback and roots and "is not installed" in str(exc):
            return roots
        raise
    if all(existing.resolve() != installed_root.resolve() for existing in roots):
        roots.insert(0, installed_root)
    return roots


def resolve_in_tree_artifact(
    logical_path: str | Path,
    *,
    repo_root: Path | None = None,
) -> Path:
    """Resolve an ``in_tree`` logical path safely beneath ``repo_root``."""
    normalized = _normalize_logical_path(logical_path)
    root = _resolve_repo_root(repo_root)
    candidate = root / normalized
    return _verify_contained_path(root, candidate, label="in-tree artifact")


def resolve_artifact(
    region: str,
    logical_path: str | Path,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
    expected_governing_version: str | None = None,
    require_non_editable: bool = True,
    allow_in_tree_fallback: bool = False,
) -> Path:
    """Resolve ``logical_path`` for ``region`` from ``in_tree`` repo or verified ``package``.

    For ``package`` entries, package version, non-editable install metadata,
    declared resource containment, and ``content_tree_sha256`` are verified
    before returning the located path.
    """
    normalized = _normalize_logical_path(logical_path)
    active_catalog, root = _load_active_catalog(
        catalog=catalog, catalog_path=catalog_path, repo_root=repo_root
    )
    assert active_catalog is not None
    entry = active_catalog.entry_for(region)
    if entry.origin == "in_tree":
        return resolve_in_tree_artifact(normalized, repo_root=root)

    pkg_root = verify_package_entry(
        entry,
        expected_governing_version=expected_governing_version,
        require_non_editable=require_non_editable,
    )
    for mapping in entry.artifacts:
        if _normalize_logical_path(mapping.logical) == normalized:
            candidate = pkg_root / _normalize_logical_path(mapping.resource)
            return _verify_contained_path(
                pkg_root,
                candidate,
                label=f"jurisdiction resource {mapping.resource!r}",
            )

    if allow_in_tree_fallback:
        return resolve_in_tree_artifact(normalized, repo_root=root)

    raise JurisdictionCatalogError(
        f"Jurisdiction package {entry.distribution!r} (region {region!r}) "
        f"declares no artifact for logical path {normalized!r}"
    )


def resolve_logical_artifact(
    logical_path: str | Path,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
    allow_source_package_fallback: bool = True,
    allow_in_tree_fallback: bool = True,
    allow_absent_catalog_for_explicit_root: bool = False,
) -> Path:
    """Resolve any ``logical_path`` via D3 catalog ownership (package first, then in-tree).

    Unlike ``resolve_artifact(region, ...)``, callers (repo gates, conformance
    tooling, exporters accepting ``--ssp``, and tests) do not need to know the
    owning region beforehand. Fails closed if two ``package`` entries claim the
    same logical path, if package digest/containment verification fails, or if
    ``allow_in_tree_fallback=False`` and no package claims the path.
    """
    normalized = _normalize_logical_path(logical_path)
    active_catalog, root = _load_active_catalog(
        catalog=catalog,
        catalog_path=catalog_path,
        repo_root=repo_root,
        allow_absent_for_explicit_root=allow_absent_catalog_for_explicit_root,
    )

    matches: list[tuple[str, Path]] = []
    if active_catalog is not None:
        for region, entry in active_catalog.jurisdictions.items():
            if entry.origin != "package":
                continue
            for mapping in entry.artifacts:
                if _normalize_logical_path(mapping.logical) != normalized:
                    continue
                pkg_roots = _package_roots_for_entry(
                    entry,
                    repo_root=root,
                    allow_source_package_fallback=allow_source_package_fallback,
                )
                pkg_root = pkg_roots[0]
                resolved = _verify_contained_path(
                    pkg_root,
                    pkg_root / _normalize_logical_path(mapping.resource),
                    label=f"jurisdiction resource {mapping.resource!r}",
                )
                matches.append((region, resolved))

    if len(matches) > 1:
        owners = [region for region, _ in matches]
        raise JurisdictionCatalogError(
            f"Ambiguous logical artifact {normalized!r} claimed by multiple packages: {owners}"
        )
    if matches:
        return matches[0][1]

    if allow_in_tree_fallback:
        return resolve_in_tree_artifact(normalized, repo_root=root)

    raise JurisdictionCatalogError(
        f"No jurisdiction package declares logical path {normalized!r}"
    )


def _matches_prefix_and_glob(
    logical: str,
    *,
    prefix: str,
    filename_glob: str,
    recursive: bool,
) -> bool:
    if prefix:
        if not logical.startswith(prefix + "/"):
            return False
        remainder = logical[len(prefix) + 1 :]
    else:
        remainder = logical
    if not remainder:
        return False
    if not recursive and "/" in remainder:
        return False
    return fnmatch.fnmatchcase(PurePosixPath(logical).name, filename_glob)


def iter_resolved_artifacts(
    directory_prefix: str | Path = "",
    *,
    filename_glob: str = "*",
    recursive: bool = True,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
    allow_source_package_fallback: bool = True,
    allow_absent_catalog_for_explicit_root: bool = False,
) -> list[tuple[str, Path]]:
    """Discover ``(logical_path, physical_path)`` pairs across in-tree and package roots.

    When an entry has ``origin == "package"``, its declared artifacts are resolved
    from the verified package root (installed distribution or workspace source
    package when ``allow_source_package_fallback=True``) under their canonical
    ``logical`` repo-relative paths. Remaining files under ``repo_root / directory_prefix``
    are discovered in-tree without duplicating package-owned logical paths.
    """
    prefix_raw = (
        directory_prefix.as_posix()
        if isinstance(directory_prefix, Path)
        else str(directory_prefix)
    ).strip()
    prefix = (
        "" if prefix_raw in ("", ".", "./") else _normalize_logical_path(prefix_raw)
    )

    active_catalog, root = _load_active_catalog(
        catalog=catalog,
        catalog_path=catalog_path,
        repo_root=repo_root,
        allow_absent_for_explicit_root=allow_absent_catalog_for_explicit_root,
    )

    by_logical: dict[str, Path] = {}
    if active_catalog is not None:
        for entry in active_catalog.jurisdictions.values():
            if entry.origin != "package":
                continue
            has_candidate = any(
                _matches_prefix_and_glob(
                    _normalize_logical_path(mapping.logical),
                    prefix=prefix,
                    filename_glob=filename_glob,
                    recursive=recursive,
                )
                for mapping in entry.artifacts
            )
            if not has_candidate:
                continue
            pkg_roots = _package_roots_for_entry(
                entry,
                repo_root=root,
                allow_source_package_fallback=allow_source_package_fallback,
            )
            pkg_root = pkg_roots[0]
            for mapping in entry.artifacts:
                logical = _normalize_logical_path(mapping.logical)
                if not _matches_prefix_and_glob(
                    logical,
                    prefix=prefix,
                    filename_glob=filename_glob,
                    recursive=recursive,
                ):
                    continue
                target = _verify_contained_path(
                    pkg_root,
                    pkg_root / _normalize_logical_path(mapping.resource),
                    label=f"jurisdiction resource {mapping.resource!r}",
                )
                if not target.is_file():
                    raise JurisdictionCatalogError(
                        f"Jurisdiction package {entry.distribution!r} missing declared resource {mapping.resource!r}"
                    )
                if logical in by_logical:
                    raise JurisdictionCatalogError(
                        f"Duplicate package claim for logical artifact {logical!r}"
                    )
                by_logical[logical] = target

    scan_base = root / prefix if prefix else root
    if scan_base.is_symlink():
        raise JurisdictionCatalogError(
            f"Symlinked directory forbidden during artifact discovery: {scan_base}"
        )
    if scan_base.is_dir():
        candidates = (
            sorted(scan_base.rglob("*")) if recursive else sorted(scan_base.iterdir())
        )
        resolved_root = root.resolve()
        for cand in candidates:
            if cand.is_symlink() or not cand.is_file():
                continue
            resolved_cand = cand.resolve()
            if not resolved_cand.is_relative_to(resolved_root):
                raise JurisdictionCatalogError(
                    f"Path escape detected during artifact discovery: {cand}"
                )
            logical = resolved_cand.relative_to(resolved_root).as_posix()
            if not prefix and logical.startswith("packages/"):
                continue
            if not _matches_prefix_and_glob(
                logical,
                prefix=prefix,
                filename_glob=filename_glob,
                recursive=recursive,
            ):
                continue
            by_logical.setdefault(logical, resolved_cand)

    return sorted(by_logical.items(), key=lambda item: item[0])


def logical_path_for_physical(
    path: str | Path,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
    allow_source_package_fallback: bool = True,
    allow_absent_catalog_for_explicit_root: bool = False,
) -> str:
    """Map an in-tree or relocated package payload ``path`` to its canonical logical path."""
    active_catalog, root = _load_active_catalog(
        catalog=catalog,
        catalog_path=catalog_path,
        repo_root=repo_root,
        allow_absent_for_explicit_root=allow_absent_catalog_for_explicit_root,
    )
    resolved_target = Path(path).resolve()
    if active_catalog is not None:
        for entry in active_catalog.jurisdictions.values():
            if entry.origin != "package":
                continue
            pkg_roots = _package_roots_for_entry(
                entry,
                repo_root=root,
                allow_source_package_fallback=allow_source_package_fallback,
            )
            for pkg_root in pkg_roots:
                resolved_pkg_root = pkg_root.resolve()
                if not resolved_target.is_relative_to(resolved_pkg_root):
                    continue
                rel_in_pkg = resolved_target.relative_to(resolved_pkg_root).as_posix()
                for mapping in entry.artifacts:
                    if _normalize_logical_path(mapping.resource) == rel_in_pkg:
                        return _normalize_logical_path(mapping.logical)

    resolved_root = root.resolve()
    if resolved_target.is_relative_to(resolved_root):
        return resolved_target.relative_to(resolved_root).as_posix()
    raise JurisdictionCatalogError(
        f"Path {path!r} does not reside under repo root {root} or any active jurisdiction package"
    )


def resolve_framework_mapping(
    framework_id: str,
    file_stem: str,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
) -> Path:
    """Resolve ``config/oscal/framework_mappings/{file_stem}.json`` via catalog."""
    fid = framework_id.strip().upper()
    logical = _normalize_logical_path(
        f"config/oscal/framework_mappings/{file_stem}.json"
    )
    active_catalog, root = _load_active_catalog(
        catalog=catalog, catalog_path=catalog_path, repo_root=repo_root
    )
    assert active_catalog is not None
    for entry in active_catalog.jurisdictions.values():
        if entry.framework_key.strip().upper() == fid:
            return resolve_artifact(
                entry.region,
                logical,
                catalog=active_catalog,
                repo_root=root,
                allow_in_tree_fallback=True,
            )
    return resolve_in_tree_artifact(logical, repo_root=root)


def framework_keys_by_region(
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
) -> dict[str, str]:
    """Return ``{region: framework_key}`` derived from the validated catalog."""
    active_catalog = load_catalog(catalog_path) if catalog is None else catalog
    return {
        region: entry.framework_key
        for region, entry in active_catalog.jurisdictions.items()
    }


_RUNTIME_METADATA_CACHE: dict[tuple[str, str, str, str, int], RuntimeMetadata] = {}


def _require_str_map(raw: Any, *, field: str, ctx: str) -> Mapping[str, str]:
    obj = _require_mapping(raw, field=field, ctx=ctx)
    out: dict[str, str] = {}
    for key, val in obj.items():
        if not isinstance(key, str) or not key.strip():
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({ctx}.{field}): map keys must be non-empty strings"
            )
        if not isinstance(val, str) or not val.strip():
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({ctx}.{field}): value for {key!r} must be a non-empty string"
            )
        out[key] = val
    return MappingProxyType(out)


def _parse_runtime_metadata_doc(
    raw_doc: Any, *, expected_region: str, ctx: str
) -> RuntimeMetadata:
    doc = _require_mapping(raw_doc, field="runtime_metadata", ctx=ctx)
    schema_ver = _require_nonempty_str(
        doc.get("schema_version"), field="schema_version", ctx=ctx
    )
    if schema_ver != RUNTIME_METADATA_SCHEMA_VERSION:
        raise JurisdictionCatalogError(
            f"Runtime metadata schema invalid ({ctx}): unsupported schema_version "
            f"{schema_ver!r}; expected {RUNTIME_METADATA_SCHEMA_VERSION!r}"
        )
    region = _require_nonempty_str(doc.get("region"), field="region", ctx=ctx)
    if region != expected_region:
        raise JurisdictionCatalogError(
            f"Runtime metadata region mismatch ({ctx}): declared region {region!r} "
            f"!= catalog region {expected_region!r}"
        )

    iso_obj = _require_mapping(doc.get("iso_control"), field="iso_control", ctx=ctx)
    span_attribute = _require_nonempty_str(
        iso_obj.get("span_attribute"), field="iso_control.span_attribute", ctx=ctx
    )
    annex_a_crosswalk = _require_str_map(
        iso_obj.get("annex_a_crosswalk"), field="iso_control.annex_a_crosswalk", ctx=ctx
    )
    event_control_map = _require_str_map(
        iso_obj.get("event_control_map"), field="iso_control.event_control_map", ctx=ctx
    )

    cb_obj = _require_mapping(
        doc.get("compliance_bridge"), field="compliance_bridge", ctx=ctx
    )
    controls_raw = _require_mapping(
        cb_obj.get("controls"), field="compliance_bridge.controls", ctx=ctx
    )
    controls_out: dict[str, dict[str, Any]] = {}
    for cid, cmeta in controls_raw.items():
        if not isinstance(cid, str) or not cid.strip():
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({ctx}.compliance_bridge.controls): empty control ID"
            )
        cmeta_map = _require_mapping(
            cmeta, field=f"controls[{cid!r}]", ctx=f"{ctx}.compliance_bridge"
        )
        controls_out[cid] = {
            "name": _require_nonempty_str(
                cmeta_map.get("name"), field="name", ctx=f"{ctx}.controls[{cid!r}]"
            ),
            "scoreName": _require_nonempty_str(
                cmeta_map.get("scoreName"),
                field="scoreName",
                ctx=f"{ctx}.controls[{cid!r}]",
            ),
            "iso_clause": _require_nonempty_str(
                cmeta_map.get("iso_clause"),
                field="iso_clause",
                ctx=f"{ctx}.controls[{cid!r}]",
            ),
            "frameworks": dict(
                _require_str_map(
                    cmeta_map.get("frameworks"),
                    field="frameworks",
                    ctx=f"{ctx}.controls[{cid!r}]",
                )
            ),
        }

    sla_raw = _require_mapping(
        cb_obj.get("sla_seconds"), field="compliance_bridge.sla_seconds", ctx=ctx
    )
    sla_out: dict[str, int] = {}
    for cid, seconds in sla_raw.items():
        if (
            not isinstance(cid, str)
            or not cid.strip()
            or isinstance(seconds, bool)
            or not isinstance(seconds, int)
            or seconds < 1
        ):
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({ctx}.compliance_bridge.sla_seconds): "
                f"invalid SLA target ({cid!r}: {seconds!r})"
            )
        sla_out[cid] = seconds

    encryption_citation = _require_nonempty_str(
        cb_obj.get("encryption_citation"),
        field="compliance_bridge.encryption_citation",
        ctx=ctx,
    )

    privacy_obj = _require_mapping(doc.get("privacy"), field="privacy", ctx=ctx)
    erasure_raw = privacy_obj.get("erasure_citation")
    if erasure_raw is not None:
        erasure_citation: str | None = _require_nonempty_str(
            erasure_raw, field="privacy.erasure_citation", ctx=ctx
        )
    else:
        erasure_citation = None

    evidence_obj = _require_mapping(doc.get("evidence"), field="evidence", ctx=ctx)
    _check_exact_keys(
        evidence_obj,
        required=frozenset({"worm_bucket_env_var"}),
        allowed=frozenset({"worm_bucket_env_var", "cold_store"}),
        ctx=f"{ctx}.evidence",
    )
    worm_bucket_env_var = _require_nonempty_str(
        evidence_obj.get("worm_bucket_env_var"),
        field="evidence.worm_bucket_env_var",
        ctx=ctx,
    )
    cold_store: ColdStoreResidency | None = None
    if "cold_store" in evidence_obj and evidence_obj["cold_store"] is not None:
        cs_ctx = f"{ctx}.evidence.cold_store"
        cs_obj = _require_mapping(
            evidence_obj["cold_store"], field="evidence.cold_store", ctx=ctx
        )
        _check_exact_keys(
            cs_obj,
            required=frozenset({"jurisdiction", "env_var", "allowed_locations"}),
            allowed=frozenset({"jurisdiction", "env_var", "allowed_locations"}),
            ctx=cs_ctx,
        )
        cs_jurisdiction = _require_nonempty_str(
            cs_obj.get("jurisdiction"), field="jurisdiction", ctx=cs_ctx
        )
        cs_env_var = _require_nonempty_str(
            cs_obj.get("env_var"), field="env_var", ctx=cs_ctx
        )
        if not REGION_KEY_RE.fullmatch(cs_env_var):
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({cs_ctx}): "
                f"'env_var' ({cs_env_var!r}) must match {REGION_KEY_RE.pattern}"
            )
        raw_locs = cs_obj.get("allowed_locations")
        if not isinstance(raw_locs, list) or not raw_locs:
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({cs_ctx}): "
                "'allowed_locations' must be a non-empty list"
            )
        normalized_locs = tuple(
            _require_nonempty_str(loc, field="allowed_locations[]", ctx=cs_ctx)
            .strip()
            .lower()
            for loc in raw_locs
        )
        if len(set(normalized_locs)) != len(normalized_locs):
            raise JurisdictionCatalogError(
                f"Runtime metadata schema invalid ({cs_ctx}): "
                "'allowed_locations' must not contain duplicate entries"
            )
        cold_store = ColdStoreResidency(
            jurisdiction=cs_jurisdiction,
            env_var=cs_env_var,
            allowed_locations=normalized_locs,
        )

    webhook_obj = _require_mapping(
        doc.get("webhook_residency"), field="webhook_residency", ctx=ctx
    )
    suffixes_raw = webhook_obj.get("allowed_region_suffixes")
    if not isinstance(suffixes_raw, list) or not suffixes_raw:
        raise JurisdictionCatalogError(
            f"Runtime metadata schema invalid ({ctx}.webhook_residency): "
            "'allowed_region_suffixes' must be a non-empty list"
        )
    suffixes = tuple(
        _require_nonempty_str(s, field="allowed_region_suffixes[]", ctx=ctx)
        for s in suffixes_raw
    )

    if cold_store is not None:
        webhook_set = {s.strip().lower() for s in suffixes}
        cold_set = set(cold_store.allowed_locations)
        extra_webhook = sorted(webhook_set - cold_set)
        if extra_webhook:
            raise JurisdictionCatalogError(
                f"Runtime metadata webhook_residency violation ({ctx}): "
                f"allowed_region_suffixes contains location(s) {extra_webhook} outside "
                "evidence.cold_store.allowed_locations"
            )
        if webhook_set == cold_set:
            raise JurisdictionCatalogError(
                f"Runtime metadata webhook_residency violation ({ctx}): "
                "allowed_region_suffixes equals evidence.cold_store.allowed_locations; "
                "webhook allowlist must remain strictly narrower (webhook < cold_store)"
            )

    return RuntimeMetadata(
        schema_version=schema_ver,
        region=region,
        iso_span_attribute=span_attribute,
        iso_annex_a_crosswalk=annex_a_crosswalk,
        iso_event_control_map=event_control_map,
        controls=MappingProxyType(controls_out),
        sla_seconds=MappingProxyType(sla_out),
        encryption_citation=encryption_citation,
        erasure_citation=erasure_citation,
        worm_bucket_env_var=worm_bucket_env_var,
        webhook_allowed_region_suffixes=suffixes,
        cold_store=cold_store,
    )


def load_runtime_metadata(
    region: str,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
) -> RuntimeMetadata:
    """Load and validate per-region runtime metadata via the jurisdiction catalog."""
    normalized_region = region.strip().upper()
    active_catalog, root = _load_active_catalog(
        catalog=catalog, catalog_path=catalog_path, repo_root=repo_root
    )
    assert active_catalog is not None
    entry = active_catalog.entry_for(normalized_region)
    if not entry.runtime_metadata_path:
        raise JurisdictionCatalogError(
            f"Jurisdiction {normalized_region!r} has no runtime_metadata_path declared in catalog"
        )
    target_path = resolve_artifact(
        normalized_region,
        entry.runtime_metadata_path,
        catalog=active_catalog,
        catalog_path=catalog_path,
        repo_root=root,
    )
    if not target_path.exists() or not target_path.is_file():
        raise JurisdictionCatalogError(
            f"Runtime metadata file missing for {normalized_region!r}: {target_path}"
        )
    try:
        mtime_ns = target_path.stat().st_mtime_ns
    except OSError as exc:
        raise JurisdictionCatalogError(
            f"Runtime metadata file unreadable ({target_path}): {exc}"
        ) from exc

    cat_key = str(DEFAULT_CATALOG_PATH if catalog_path is None else catalog_path)
    cache_key = (
        cat_key,
        active_catalog.manifest_sha256,
        normalized_region,
        str(target_path),
        mtime_ns,
    )
    cached = _RUNTIME_METADATA_CACHE.get(cache_key)
    if cached is not None:
        return cached

    try:
        raw_doc = json.loads(target_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise JurisdictionCatalogError(
            f"Runtime metadata unreadable or invalid JSON ({target_path}): {exc}"
        ) from exc

    parsed = _parse_runtime_metadata_doc(
        raw_doc, expected_region=normalized_region, ctx=str(target_path)
    )
    _RUNTIME_METADATA_CACHE[cache_key] = parsed
    return parsed


def load_runtime_metadata_optional(
    region: str | None,
    *,
    catalog: JurisdictionCatalog | None = None,
    catalog_path: Path | None = None,
    repo_root: Path | None = None,
) -> RuntimeMetadata | None:
    """Load runtime metadata if ``region`` is registered in the catalog; else return None."""
    if not isinstance(region, str) or not region.strip():
        return None
    normalized_region = region.strip().upper()
    active_catalog, root = _load_active_catalog(
        catalog=catalog, catalog_path=catalog_path, repo_root=repo_root
    )
    assert active_catalog is not None
    entry = active_catalog.jurisdictions.get(normalized_region)
    if entry is None:
        return None
    if not entry.runtime_metadata_path:
        return None
    return load_runtime_metadata(
        normalized_region,
        catalog=active_catalog,
        catalog_path=catalog_path,
        repo_root=root,
    )


def compute_content_tree_sha256(package_root: Path) -> str:
    """Compute a deterministic digest over non-metadata payload files in ``package_root``.

    Excludes ``*.dist-info``, ``__pycache__``, ``*.pyc``, ``*.pyo``, and ``*.pth``.
    Fails closed on any symlink or path escape inside the package root.
    """
    if not package_root.exists() or not package_root.is_dir():
        raise JurisdictionCatalogError(
            f"Package content root does not exist or is not a directory: {package_root}"
        )
    resolved_root = package_root.resolve()
    entries: list[list[str]] = []

    def _walk(directory: Path) -> None:
        for child in sorted(directory.iterdir(), key=lambda p: p.name):
            if child.is_symlink():
                raise JurisdictionCatalogError(
                    f"Symlink forbidden inside jurisdiction package tree: {child}"
                )
            rel_parts = child.relative_to(package_root).parts
            if any(
                part == "__pycache__" or part.endswith(".dist-info")
                for part in rel_parts
            ):
                continue
            if child.is_dir():
                _walk(child)
                continue
            if child.suffix in (".pyc", ".pyo", ".pth"):
                continue
            resolved_child = child.resolve()
            if not resolved_child.is_relative_to(resolved_root):
                raise JurisdictionCatalogError(
                    f"Path escape detected inside jurisdiction package tree: {child}"
                )
            rel_posix = child.relative_to(package_root).as_posix()
            digest = hashlib.sha256(resolved_child.read_bytes()).hexdigest()
            entries.append([rel_posix, digest])

    _walk(package_root)
    if not entries:
        raise JurisdictionCatalogError(
            f"Jurisdiction package tree has no payload files: {package_root}"
        )
    entries.sort(key=lambda item: item[0])
    return hashlib.sha256(bytes(canonicalize(entries))).hexdigest()


def _verify_package_payload_root(
    entry: JurisdictionEntry,
    pkg_root: Path,
) -> Path:
    """Verify containment, ``content_tree_sha256``, and declared resources for a package root."""
    if not pkg_root.exists() or not pkg_root.is_dir():
        raise JurisdictionCatalogError(
            f"Jurisdiction package {entry.distribution!r} payload root missing: {pkg_root}"
        )
    if pkg_root.is_symlink():
        raise JurisdictionCatalogError(
            f"Symlinked jurisdiction package root forbidden: {pkg_root}"
        )

    actual_tree_digest = compute_content_tree_sha256(pkg_root)
    if actual_tree_digest != entry.content_tree_sha256:
        raise JurisdictionCatalogError(
            f"Jurisdiction package {entry.distribution!r} content_tree_sha256 mismatch: "
            f"expected {entry.content_tree_sha256}, computed {actual_tree_digest}"
        )

    resolved_root = pkg_root.resolve()
    for mapping in entry.artifacts:
        target = pkg_root / mapping.resource
        if target.is_symlink():
            raise JurisdictionCatalogError(
                f"Symlinked jurisdiction resource forbidden: {target}"
            )
        if not target.exists() or not target.is_file():
            raise JurisdictionCatalogError(
                f"Jurisdiction package {entry.distribution!r} missing declared resource {mapping.resource!r}"
            )
        if not target.resolve().is_relative_to(resolved_root):
            raise JurisdictionCatalogError(
                f"Jurisdiction resource path escape rejected: {target}"
            )

    return pkg_root


def verify_package_entry(
    entry: JurisdictionEntry,
    *,
    expected_governing_version: str | None = None,
    require_non_editable: bool = True,
) -> Path:
    """Locate a ``package`` jurisdiction distribution without importing package code.

    Verifies version, non-editable install (PEP 610 ``direct_url.json``),
    ``target_governing_version``, symlink/path containment, and
    ``content_tree_sha256`` before any artifact file is read.
    """
    if entry.origin != "package" or entry.distribution is None:
        raise JurisdictionCatalogError(
            f"Region {entry.region!r} has origin {entry.origin!r}, not 'package'"
        )
    if (
        expected_governing_version is not None
        and entry.target_governing_version != expected_governing_version
    ):
        raise JurisdictionCatalogError(
            f"Region {entry.region!r} target_governing_version mismatch: "
            f"expected {expected_governing_version!r}, got {entry.target_governing_version!r}"
        )

    try:
        dist = importlib.metadata.distribution(entry.distribution)
    except importlib.metadata.PackageNotFoundError as exc:
        raise JurisdictionCatalogError(
            f"Jurisdiction package {entry.distribution!r} (region {entry.region!r}) is not installed"
        ) from exc

    if dist.version != entry.version:
        raise JurisdictionCatalogError(
            f"Jurisdiction package {entry.distribution!r} version mismatch: "
            f"catalog expects {entry.version!r}, installed is {dist.version!r}"
        )

    if require_non_editable:
        direct_url_raw = dist.read_text("direct_url.json")
        if direct_url_raw is not None:
            try:
                direct_url = json.loads(direct_url_raw)
            except json.JSONDecodeError as exc:
                raise JurisdictionCatalogError(
                    f"Malformed direct_url.json in {entry.distribution!r}: {exc}"
                ) from exc
            if not isinstance(direct_url, Mapping):
                raise JurisdictionCatalogError(
                    f"Malformed direct_url.json in {entry.distribution!r}: expected JSON object"
                )
            dir_info = direct_url.get("dir_info")
            if isinstance(dir_info, Mapping) and dir_info.get("editable") is True:
                raise JurisdictionCatalogError(
                    f"Jurisdiction package {entry.distribution!r} is an editable install, "
                    "which is forbidden for pinned jurisdiction packages"
                )
            raw_url = direct_url.get("url")
            if raw_url is not None:
                if not isinstance(raw_url, str) or not raw_url.startswith("file://"):
                    raise JurisdictionCatalogError(
                        f"Jurisdiction package {entry.distribution!r} direct_url.json URL "
                        f"must use file:// scheme, got {raw_url!r}"
                    )
                url_path = raw_url.rstrip("/").rsplit("/", 1)[-1]
                expected_slug = entry.distribution.lower()
                expected_mod = expected_slug.replace("-", "_")
                if isinstance(dir_info, Mapping):
                    if url_path.lower() != expected_slug:
                        raise JurisdictionCatalogError(
                            f"Jurisdiction package {entry.distribution!r} direct_url.json URL "
                            f"mismatch: {raw_url!r} does not target {entry.distribution!r}"
                        )
                elif not url_path.lower().startswith(
                    (f"{expected_slug}-", f"{expected_mod}-")
                ):
                    raise JurisdictionCatalogError(
                        f"Jurisdiction package {entry.distribution!r} direct_url.json URL "
                        f"mismatch: {raw_url!r} does not match {entry.distribution!r}"
                    )

    import_pkg = entry.distribution.replace("-", "_")
    pkg_root = Path(str(dist.locate_file(import_pkg)))
    return _verify_package_payload_root(entry, pkg_root)


def verify_single_posture_startup(
    active_region: str,
    *,
    installed_regions: Collection[str] | None = None,
    catalog: JurisdictionCatalog | None = None,
    single_posture: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> None:
    """Enforce D7 single-posture invariants when single-posture deploy mode is active.

    When enabled (``CAGE_SINGLE_POSTURE=true`` or ``single_posture=True``),
    requires ``len(installed_regions) == 1`` and exact match with ``active_region``.
    Multi-posture dev/test/CI runs leave this mode off unless explicitly activated.
    """
    if single_posture is None:
        env_source = os.environ if env is None else env
        flag_val = (env_source.get(SINGLE_POSTURE_ENV_VAR) or "").strip().lower()
        single_posture = flag_val in ("true", "1", "t", "y", "yes", "on")
    if not single_posture:
        return

    active_catalog = load_catalog(env=env) if catalog is None else catalog
    if installed_regions is None:
        installed = [
            region
            for region, entry in active_catalog.jurisdictions.items()
            if entry.origin == "package"
        ]
        # While regions remain in_tree in Phase 1 PR 1, allow explicit installed_regions
        # or fall back to catalog entries only when package entries exist.
        if not installed:
            installed = list(active_catalog.jurisdictions.keys())
    else:
        installed = list(installed_regions)

    if len(installed) != 1:
        raise JurisdictionCatalogError(
            f"Single-posture startup requires exactly 1 installed jurisdiction, "
            f"found {len(installed)}: {sorted(installed)}"
        )
    if installed[0] != active_region:
        raise JurisdictionCatalogError(
            f"Single-posture region mismatch: installed jurisdiction is {installed[0]!r}, "
            f"active deployment region is {active_region!r}"
        )


register_artifact_resolver(resolve_artifact)
