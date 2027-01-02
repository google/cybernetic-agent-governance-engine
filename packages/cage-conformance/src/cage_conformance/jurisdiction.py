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

"""Standalone ``jurisdiction-v1`` bundle verifier. Standard library only.

Checks structural, cryptographic-digest, OSCAL/Lula-envelope, anti-stub, and
AST-purity invariants on a self-contained ``cage-jurisdiction-bundle/1`` JSON
document without importing ``src/`` or ``proof/`` internals.

Threshold polarity, ``superset_required``, ``overridden_paths``-to-``NormBinding``
coverage, and anti-self-waiver are deliberately left to kernel
``assemble_governor()`` enforcement rather than reimplemented here; this verifier
only records declared override paths as non-adjudicated observations.
"""

from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

from .report import AssertionResult, ConformanceReport, InputDigest, Provenance
from .stream_invariants import jcs_bytes

JURISDICTION_BUNDLE_SCHEMA_VERSION = "cage-jurisdiction-bundle/1"
JURISDICTION_CATALOG_SCHEMA_VERSION = "cage-jurisdictions/1"
JURISDICTION_RUNTIME_SCHEMA_VERSION = "cage-jurisdiction-runtime/1"

#: Assertions checked for the ``jurisdiction-v1`` contract profile.
JURISDICTION_RULES: dict[str, str] = {
    "bundle_structure": (
        "Bundle matches cage-jurisdiction-bundle/1 with valid region, section "
        "shapes, and non-adjudicated override declarations"
    ),
    "manifest_integrity": (
        "Catalog entry satisfies D2 provenance, attestation, and endorsement "
        "invariants and manifest JCS SHA-256 digest"
    ),
    "digest_integrity": (
        "Package content_tree_sha256, artifact mappings, and file SHA-256 "
        "digests verify without path escapes or symlinks"
    ),
    "oscal_shape": (
        "OSCAL 1.0.4 System Security Plan and Profile envelopes satisfy "
        "required structural shape"
    ),
    "lula_envelope": (
        "Every Lula validation manifest defines a valid v0.16.0 envelope, "
        "domain inputs, and single validate-if Rego rule"
    ),
    "anti_stub": (
        "No Lula allow-all stubs, empty resource/request domains, placeholder "
        "markers, or trivial Rego bodies are present"
    ),
    "ast_purity": (
        "Bundled Python modules contain zero src/proof imports, dynamic imports, "
        "code-exec sinks, or forbidden runtime/vendor imports"
    ),
}

_INPUT_ASSERTION = "input"
_MAX_DETAILS = 25

_REGION_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_SHA256_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")
_PACKAGE_DIST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_SAFE_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_REGO_PACKAGE_RE = re.compile(r"^\s*package\s+[A-Za-z_][A-Za-z0-9_.]*", re.MULTILINE)
_REGO_VALIDATE_HEAD_RE = re.compile(r"^\s*validate\b", re.MULTILINE)
_REGO_VALIDATE_IF_RE = re.compile(r"^\s*validate\s+if\s*\{", re.MULTILINE)
_REGO_VALIDATE_TRUE_RE = re.compile(r"^\s*validate\s*(?::?=|=)\s*true\b", re.MULTILINE)
_REGO_DEFAULT_ALLOW_TRUE_RE = re.compile(
    r"^\s*default\s+allow\s*(?::?=|=)\s*true\b", re.MULTILINE
)
_REGO_NOISE_RE = re.compile(
    r"^\s*("
    r"#.*"
    r"|package\s+[A-Za-z_][A-Za-z0-9_.]*"
    r"|import\s+.*"
    r"|default\s+allow\s*(?::?=|=)\s*true"
    r"|default\s+validate\s*(?::?=|=)\s*false"
    r"|)\s*$"
)
_STUB_MARKERS: tuple[str, ...] = (
    "NotImplemented",
    "TODO",
    "STUB",
    "placeholder",
    "always passes",
)

_REQUIRED_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "region",
        "catalog_entry",
        "oscal",
        "lula_validations",
    }
)
_ALLOWED_BUNDLE_KEYS: frozenset[str] = _REQUIRED_BUNDLE_KEYS | frozenset(
    {
        "catalog_manifest",
        "package_files",
        "artifact_digests",
        "compliance_baseline",
        "thresholds_baseline",
        "framework_mapping",
        "residency",
        "runtime_metadata",
    }
)
_RUNTIME_REQUIRED_SECTIONS: frozenset[str] = frozenset(
    {
        "schema_version",
        "region",
        "iso_control",
        "compliance_bridge",
        "privacy",
        "evidence",
        "webhook_residency",
    }
)

_CATALOG_TOP_KEYS: frozenset[str] = frozenset(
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

_VALID_ORIGINS: frozenset[str] = frozenset({"in_tree", "package"})
_VALID_TRUST_TIERS: frozenset[str] = frozenset(
    {"core", "first_party_pinned", "external"}
)
_VALID_PACKAGE_KINDS: frozenset[str] = frozenset({"data", "spi"})
_VALID_WARRANT_POLICIES: frozenset[str] = frozenset(
    {"per_norm_declaration", "mandatory_all_overrides"}
)
_VALID_MAINTAINER_STANDINGS: frozenset[str] = frozenset(
    {"first_party", "partner", "community"}
)
_VALID_ATTESTATION_MODES: frozenset[str] = frozenset(
    {
        "in_tree_git",
        "repo_sha256_pin",
        "signed_manifest",
        "institutional_warrant",
        "self_attested",
        "none",
    }
)
_VALID_EVIDENCE_BASES: frozenset[str] = frozenset(
    {"primary", "mixed", "knowledge_unverified", "secondary_only"}
)
_VALID_ENDORSEMENT_LEVELS: frozenset[str] = frozenset(
    {"reference_only", "maintainer_curated", "unendorsed_third_party"}
)
_ALLOWED_PACKAGE_FILE_KEYS: frozenset[str] = frozenset(
    {"resource", "logical", "sha256", "content_b64", "text", "is_symlink"}
)
_METADATA_FILE_SUFFIXES: frozenset[str] = frozenset({".pyc", ".pyo", ".pth"})

_FORBIDDEN_IMPORT_PREFIXES: tuple[str, ...] = (
    "src",
    "proof",
    "tests",
    "scripts",
    "cage_finance",
    "cage_healthcare",
    "cage_physical_ai",
    "compliance_bridge",
    "integrations",
    "governed_financial_advisor",
    "eval_harness",
    "google.cloud",
    "google.genai",
    "google.generativeai",
    "google.adk",
    "boto3",
    "botocore",
    "azure",
    "subprocess",
    "socket",
    "ctypes",
    "requests",
    "httpx",
    "aiohttp",
    "urllib.request",
    "http.client",
    "builtins",
)
_DYNAMIC_LOADER_CALLS: frozenset[str] = frozenset(
    {"spec_from_file_location", "module_from_spec", "exec_module"}
)
_FORBIDDEN_CODE_SINKS: frozenset[str] = frozenset({"eval", "exec", "compile"})
#: Names that reach ``_FORBIDDEN_CODE_SINKS`` and ``__import__`` with no import
#: statement to flag. A module body gets ``__builtins__`` as a dict, so
#: ``__builtins__["exec"](src)`` is the same callable as a bare ``exec(src)``.
_FORBIDDEN_CODE_SINK_GLOBALS: frozenset[str] = frozenset({"__builtins__"})
#: Process-execution attributes on modules this verifier otherwise admits for
#: their pure parts. ``os.system`` and the ``spawn``/``exec`` family start a
#: child process exactly as ``subprocess`` does, which is a forbidden import.
_FORBIDDEN_PROCESS_SINKS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "asyncio": frozenset({"create_subprocess_exec", "create_subprocess_shell"}),
        "os": frozenset(
            {
                "execl",
                "execle",
                "execlp",
                "execlpe",
                "execv",
                "execve",
                "execvp",
                "execvpe",
                "fork",
                "forkpty",
                "popen",
                "posix_spawn",
                "posix_spawnp",
                "spawnl",
                "spawnle",
                "spawnlp",
                "spawnlpe",
                "spawnv",
                "spawnve",
                "spawnvp",
                "spawnvpe",
                "system",
            }
        ),
    }
)
_DATA_INIT_ALLOWED_ASSIGNMENTS: frozenset[str] = frozenset({"__version__", "__all__"})


def parse_jurisdiction_bundle(raw_bytes: bytes, source: str) -> dict[str, Any]:
    """Decode and require a JSON object for ``--jurisdiction`` CLI inputs."""
    text = raw_bytes.decode("utf-8")
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError(
            f"{source}: expected a top-level JSON object, got {type(doc).__name__}"
        )
    return doc


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _format_errors(errors: Sequence[str]) -> str:
    shown = "; ".join(errors[:_MAX_DETAILS])
    hidden = len(errors) - _MAX_DETAILS
    return f"{shown}; (+{hidden} more)" if hidden > 0 else shown


def _validate_relpath(raw: Any, *, field: str, errors: list[str]) -> str | None:
    if not _is_nonempty_str(raw):
        errors.append(f"{field} must be a non-empty relative POSIX path")
        return None
    cleaned = str(raw).strip()
    if "\\" in cleaned or cleaned.startswith("/"):
        errors.append(f"{field} ({cleaned!r}) must be a relative POSIX path")
        return None
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    raw_parts = cleaned.split("/")
    if not parts or any(part in ("", ".", "..") for part in raw_parts):
        errors.append(f"{field} ({cleaned!r}) contains empty segment or path traversal")
        return None
    return "/".join(parts)


def _check_exact_keys(
    obj: Mapping[str, Any],
    *,
    required: frozenset[str],
    allowed: frozenset[str],
    ctx: str,
    errors: list[str],
) -> None:
    keys = frozenset(obj.keys())
    missing = sorted(required - keys)
    unexpected = sorted(keys - allowed)
    if missing:
        errors.append(f"{ctx} missing required keys {missing}")
    if unexpected:
        errors.append(f"{ctx} has unknown keys {unexpected}")


def _collect_declared_override_paths(
    node: Mapping[str, Any],
    *,
    prefix: str = "domains",
) -> list[str]:
    """Record declared threshold override paths without adjudicating kernel rules."""
    observed: list[str] = []
    for key in sorted(node):
        if key.startswith("_"):
            continue
        val = node[key]
        path = f"{prefix}.{key}"
        if isinstance(val, Mapping):
            if "value" in val and len(val) <= 4:
                if "requires_warrant" in val:
                    observed.append(
                        f"{path} (requires_warrant={val['requires_warrant']!r})"
                    )
                else:
                    observed.append(path)
            else:
                observed.extend(_collect_declared_override_paths(val, prefix=path))
        elif key != "_comment":
            observed.append(path)
    return observed


def _check_bundle_structure(
    bundle: Mapping[str, Any],
) -> tuple[bool, str, int, str | None]:
    errors: list[str] = []
    _check_exact_keys(
        bundle,
        required=_REQUIRED_BUNDLE_KEYS,
        allowed=_ALLOWED_BUNDLE_KEYS,
        ctx="bundle",
        errors=errors,
    )

    schema_ver = bundle.get("schema_version")
    if schema_ver != JURISDICTION_BUNDLE_SCHEMA_VERSION:
        errors.append(
            f"schema_version must be {JURISDICTION_BUNDLE_SCHEMA_VERSION!r}, "
            f"got {schema_ver!r}"
        )

    raw_region = bundle.get("region")
    region: str | None = None
    if not isinstance(raw_region, str) or not _REGION_KEY_RE.fullmatch(raw_region):
        errors.append(f"region {raw_region!r} must match {_REGION_KEY_RE.pattern}")
    else:
        region = raw_region

    checked = 0
    if isinstance(bundle.get("catalog_entry"), Mapping):
        checked += 1
    else:
        errors.append("catalog_entry must be a JSON object")

    oscal_doc = bundle.get("oscal")
    if not isinstance(oscal_doc, Mapping):
        errors.append("oscal must be a JSON object")
    else:
        if isinstance(oscal_doc.get("ssp"), Mapping):
            checked += 1
        else:
            errors.append("oscal.ssp must be a JSON object")
        if isinstance(oscal_doc.get("profile"), Mapping):
            checked += 1
        else:
            errors.append("oscal.profile must be a JSON object")

    lula_raw = bundle.get("lula_validations")
    if not isinstance(lula_raw, list) or not lula_raw:
        errors.append("lula_validations must be a non-empty list")
    elif all(isinstance(item, Mapping) for item in lula_raw):
        checked += len(lula_raw)
    else:
        errors.append("every entry in lula_validations must be a JSON object")

    if "catalog_manifest" in bundle:
        if isinstance(bundle["catalog_manifest"], Mapping):
            checked += 1
        else:
            errors.append("catalog_manifest must be a JSON object")

    if "package_files" in bundle:
        pkg_files = bundle["package_files"]
        if isinstance(pkg_files, list) and all(
            isinstance(item, Mapping) for item in pkg_files
        ):
            checked += len(pkg_files)
        else:
            errors.append("package_files must be a list of JSON objects")

    if "artifact_digests" in bundle:
        if isinstance(bundle["artifact_digests"], Mapping):
            checked += 1
        else:
            errors.append("artifact_digests must be a JSON object")

    for opt_section in (
        "compliance_baseline",
        "thresholds_baseline",
        "framework_mapping",
        "residency",
        "runtime_metadata",
    ):
        if opt_section in bundle:
            if isinstance(bundle[opt_section], Mapping):
                checked += 1
            else:
                errors.append(f"{opt_section} must be a JSON object")

    comp_base = bundle.get("compliance_baseline")
    if isinstance(comp_base, Mapping) and region is not None:
        cb_region = comp_base.get("_region")
        if isinstance(cb_region, str) and cb_region != region:
            errors.append(
                f"compliance_baseline._region {cb_region!r} != bundle region {region!r}"
            )

    declared_overrides: list[str] = []
    thresh_base = bundle.get("thresholds_baseline")
    if isinstance(thresh_base, Mapping):
        if region is not None:
            for tag_key in ("_region", "jurisdiction", "cage_deployment_region"):
                tag_val = thresh_base.get(tag_key)
                if isinstance(tag_val, str) and tag_val != region:
                    errors.append(
                        f"thresholds_baseline.{tag_key} {tag_val!r} != bundle region {region!r}"
                    )
        domains = thresh_base.get("domains")
        if domains is not None:
            if not isinstance(domains, Mapping):
                errors.append("thresholds_baseline.domains must be a JSON object")
            else:
                declared_overrides = _collect_declared_override_paths(domains)

    runtime_meta = bundle.get("runtime_metadata")
    if isinstance(runtime_meta, Mapping):
        missing_rt = sorted(_RUNTIME_REQUIRED_SECTIONS - frozenset(runtime_meta))
        if missing_rt:
            errors.append(f"runtime_metadata missing required keys {missing_rt}")
        if runtime_meta.get("schema_version") != JURISDICTION_RUNTIME_SCHEMA_VERSION:
            errors.append(
                "runtime_metadata.schema_version must be "
                f"{JURISDICTION_RUNTIME_SCHEMA_VERSION!r}"
            )
        if region is not None and runtime_meta.get("region") != region:
            errors.append(
                f"runtime_metadata.region {runtime_meta.get('region')!r} != {region!r}"
            )
        for sub_key in (
            "iso_control",
            "compliance_bridge",
            "privacy",
            "evidence",
            "webhook_residency",
        ):
            if sub_key in runtime_meta and not isinstance(
                runtime_meta[sub_key], Mapping
            ):
                errors.append(f"runtime_metadata.{sub_key} must be a JSON object")
        ev_obj = runtime_meta.get("evidence")
        if isinstance(ev_obj, Mapping) and "cold_store" in ev_obj:
            cs_obj = ev_obj["cold_store"]
            if not isinstance(cs_obj, Mapping):
                errors.append(
                    "runtime_metadata.evidence.cold_store must be a JSON object"
                )
            else:
                _check_exact_keys(
                    cs_obj,
                    required=frozenset(
                        {"jurisdiction", "env_var", "allowed_locations"}
                    ),
                    allowed=frozenset({"jurisdiction", "env_var", "allowed_locations"}),
                    ctx="runtime_metadata.evidence.cold_store",
                    errors=errors,
                )
                for req_str_key in ("jurisdiction", "env_var"):
                    if req_str_key in cs_obj and not _is_nonempty_str(
                        cs_obj.get(req_str_key)
                    ):
                        errors.append(
                            f"runtime_metadata.evidence.cold_store.{req_str_key} "
                            "must be a non-empty string"
                        )
                locs = cs_obj.get("allowed_locations")
                if (
                    not isinstance(locs, list)
                    or not locs
                    or not all(_is_nonempty_str(x) for x in locs)
                ):
                    errors.append(
                        "runtime_metadata.evidence.cold_store.allowed_locations "
                        "must be a non-empty list of strings"
                    )

    if errors:
        return False, _format_errors(errors), checked, region

    detail = f"region={region}; checked={checked}"
    if declared_overrides:
        preview = declared_overrides[:8]
        suffix = (
            f" (+{len(declared_overrides) - 8} more)"
            if len(declared_overrides) > 8
            else ""
        )
        detail += (
            f"; declared_threshold_overrides={preview}{suffix} "
            "(coverage/polarity/superset adjudicated by kernel assemble_governor())"
        )
    return True, detail, checked, region


def _check_catalog_entry(
    entry: Mapping[str, Any],
    *,
    ctx: str,
    errors: list[str],
) -> None:
    _check_exact_keys(
        entry,
        required=_ENTRY_REQUIRED_KEYS,
        allowed=_ENTRY_ALLOWED_KEYS,
        ctx=ctx,
        errors=errors,
    )
    origin = entry.get("origin")
    if origin not in _VALID_ORIGINS:
        errors.append(
            f"{ctx}.origin must be one of {sorted(_VALID_ORIGINS)}, got {origin!r}"
        )

    trust_tier = entry.get("trust_tier")
    if trust_tier not in _VALID_TRUST_TIERS:
        errors.append(
            f"{ctx}.trust_tier must be one of {sorted(_VALID_TRUST_TIERS)}, got {trust_tier!r}"
        )

    for key in ("framework_key", "target_governing_version"):
        if not _is_nonempty_str(entry.get(key)):
            errors.append(f"{ctx}.{key} must be a non-empty string")

    if (
        "warrant_policy" in entry
        and entry["warrant_policy"] not in _VALID_WARRANT_POLICIES
    ):
        errors.append(
            f"{ctx}.warrant_policy {entry['warrant_policy']!r} not in "
            f"{sorted(_VALID_WARRANT_POLICIES)}"
        )

    if "obligation_factory" in entry:
        factory = entry["obligation_factory"]
        if not isinstance(factory, str) or not _SAFE_IDENT_RE.fullmatch(factory):
            errors.append(
                f"{ctx}.obligation_factory {factory!r} must match {_SAFE_IDENT_RE.pattern}"
            )

    runtime_rel: str | None = None
    if "runtime_metadata_path" in entry:
        runtime_rel = _validate_relpath(
            entry["runtime_metadata_path"],
            field=f"{ctx}.runtime_metadata_path",
            errors=errors,
        )

    prov = entry.get("provenance")
    if not isinstance(prov, Mapping):
        errors.append(f"{ctx}.provenance must be a JSON object")
    else:
        _check_exact_keys(
            prov,
            required=_PROVENANCE_KEYS,
            allowed=_PROVENANCE_KEYS,
            ctx=f"{ctx}.provenance",
            errors=errors,
        )
        for key in ("author", "publisher"):
            if not _is_nonempty_str(prov.get(key)):
                errors.append(f"{ctx}.provenance.{key} must be a non-empty string")
        if prov.get("maintainer_standing") not in _VALID_MAINTAINER_STANDINGS:
            errors.append(
                f"{ctx}.provenance.maintainer_standing {prov.get('maintainer_standing')!r} "
                f"not in {sorted(_VALID_MAINTAINER_STANDINGS)}"
            )

    att = entry.get("attestation")
    if not isinstance(att, Mapping):
        errors.append(f"{ctx}.attestation must be a JSON object")
    else:
        _check_exact_keys(
            att,
            required=_ATTESTATION_KEYS,
            allowed=_ATTESTATION_KEYS,
            ctx=f"{ctx}.attestation",
            errors=errors,
        )
        if att.get("mode") not in _VALID_ATTESTATION_MODES:
            errors.append(
                f"{ctx}.attestation.mode {att.get('mode')!r} "
                f"not in {sorted(_VALID_ATTESTATION_MODES)}"
            )
        anchor = att.get("trust_anchor_ref")
        if anchor is not None and not _is_nonempty_str(anchor):
            errors.append(
                f"{ctx}.attestation.trust_anchor_ref must be non-empty string or null"
            )
        if att.get("evidence_basis") not in _VALID_EVIDENCE_BASES:
            errors.append(
                f"{ctx}.attestation.evidence_basis {att.get('evidence_basis')!r} "
                f"not in {sorted(_VALID_EVIDENCE_BASES)}"
            )

    end = entry.get("endorsement")
    if not isinstance(end, Mapping):
        errors.append(f"{ctx}.endorsement must be a JSON object")
    else:
        _check_exact_keys(
            end,
            required=_ENDORSEMENT_KEYS,
            allowed=_ENDORSEMENT_KEYS,
            ctx=f"{ctx}.endorsement",
            errors=errors,
        )
        level = end.get("level")
        warranty = end.get("legal_warranty")
        if level not in _VALID_ENDORSEMENT_LEVELS:
            errors.append(
                f"{ctx}.endorsement.level {level!r} "
                f"not in {sorted(_VALID_ENDORSEMENT_LEVELS)}"
            )
        if not isinstance(warranty, bool):
            errors.append(f"{ctx}.endorsement.legal_warranty must be a boolean")
        elif level in ("reference_only", "unendorsed_third_party") and warranty:
            errors.append(
                f"{ctx}.endorsement level {level!r} cannot claim legal_warranty=true"
            )

    if origin == "in_tree":
        if trust_tier != "core":
            errors.append(
                f"{ctx}: origin 'in_tree' requires trust_tier 'core', got {trust_tier!r}"
            )
        forbidden_pkg = sorted(_ENTRY_PACKAGE_ONLY_KEYS & frozenset(entry))
        if forbidden_pkg:
            errors.append(
                f"{ctx}: origin 'in_tree' cannot declare package fields {forbidden_pkg}"
            )
        return

    if origin == "package":
        if trust_tier not in ("first_party_pinned", "external"):
            errors.append(
                f"{ctx}: origin 'package' requires trust_tier in "
                "['external', 'first_party_pinned'], "
                f"got {trust_tier!r}"
            )
        missing_pkg = sorted(_ENTRY_PACKAGE_ONLY_KEYS - frozenset(entry))
        if missing_pkg:
            errors.append(
                f"{ctx}: origin 'package' missing required fields {missing_pkg}"
            )
            return
        if entry.get("kind") not in _VALID_PACKAGE_KINDS:
            errors.append(
                f"{ctx}.kind must be one of {sorted(_VALID_PACKAGE_KINDS)}, got {entry.get('kind')!r}"
            )
        if trust_tier == "external":
            if entry.get("kind") != "data":
                errors.append(
                    f"{ctx}: trust_tier 'external' requires kind 'data' (got {entry.get('kind')!r}; "
                    "'spi' is forbidden until an out-of-process runner exists)"
                )
            if entry.get("obligation_factory", "none") != "none":
                errors.append(
                    f"{ctx}: trust_tier 'external' requires obligation_factory 'none' "
                    f"(got {entry.get('obligation_factory')!r})"
                )
            if entry.get("warrant_policy") != "mandatory_all_overrides":
                errors.append(
                    f"{ctx}: trust_tier 'external' requires warrant_policy 'mandatory_all_overrides' "
                    f"(got {entry.get('warrant_policy')!r})"
                )
            if isinstance(end, Mapping) and end.get("legal_warranty") is True:
                errors.append(
                    f"{ctx}: trust_tier 'external' cannot claim endorsement.legal_warranty=true"
                )
        dist = entry.get("distribution")
        if not isinstance(dist, str) or not _PACKAGE_DIST_RE.fullmatch(dist):
            errors.append(f"{ctx}.distribution {dist!r} invalid")
        ver = entry.get("version")
        if not isinstance(ver, str) or not _SEMVER_RE.fullmatch(ver):
            errors.append(f"{ctx}.version {ver!r} must match MAJOR.MINOR.PATCH")
        tree_sha = entry.get("content_tree_sha256")
        if not isinstance(tree_sha, str) or not _SHA256_LOWER_RE.fullmatch(tree_sha):
            errors.append(
                f"{ctx}.content_tree_sha256 must be 64 lowercase hex characters"
            )

        artifacts_raw = entry.get("artifacts")
        if not isinstance(artifacts_raw, list) or not artifacts_raw:
            errors.append(f"{ctx}.artifacts must be a non-empty list")
            return
        seen_logical: set[str] = set()
        seen_resource: set[str] = set()
        for idx, item in enumerate(artifacts_raw):
            item_ctx = f"{ctx}.artifacts[{idx}]"
            if not isinstance(item, Mapping):
                errors.append(f"{item_ctx} must be a JSON object")
                continue
            _check_exact_keys(
                item,
                required=_ARTIFACT_KEYS,
                allowed=_ARTIFACT_KEYS,
                ctx=item_ctx,
                errors=errors,
            )
            logical = _validate_relpath(
                item.get("logical"), field=f"{item_ctx}.logical", errors=errors
            )
            resource = _validate_relpath(
                item.get("resource"), field=f"{item_ctx}.resource", errors=errors
            )
            if logical is not None:
                if logical in seen_logical:
                    errors.append(f"{ctx} duplicate logical path {logical!r}")
                seen_logical.add(logical)
            if resource is not None:
                if resource in seen_resource:
                    errors.append(f"{ctx} duplicate resource path {resource!r}")
                seen_resource.add(resource)
        if runtime_rel is not None and runtime_rel not in seen_logical:
            errors.append(
                f"{ctx}.runtime_metadata_path {runtime_rel!r} is missing from artifacts[]"
            )


def _check_manifest_integrity(
    bundle: Mapping[str, Any], region: str | None
) -> tuple[bool, str]:
    errors: list[str] = []
    entry = bundle.get("catalog_entry")
    if not isinstance(entry, Mapping):
        return False, "catalog_entry missing or not a JSON object"

    _check_catalog_entry(entry, ctx="catalog_entry", errors=errors)

    manifest = bundle.get("catalog_manifest")
    if manifest is not None:
        if not isinstance(manifest, Mapping):
            errors.append("catalog_manifest must be a JSON object")
        else:
            _check_exact_keys(
                manifest,
                required=_CATALOG_TOP_KEYS,
                allowed=_CATALOG_TOP_KEYS,
                ctx="catalog_manifest",
                errors=errors,
            )
            if manifest.get("schema_version") != JURISDICTION_CATALOG_SCHEMA_VERSION:
                errors.append(
                    "catalog_manifest.schema_version must be "
                    f"{JURISDICTION_CATALOG_SCHEMA_VERSION!r}"
                )
            declared_sha = manifest.get("manifest_sha256")
            jurisdictions = manifest.get("jurisdictions")
            if not isinstance(jurisdictions, Mapping) or not jurisdictions:
                errors.append(
                    "catalog_manifest.jurisdictions must be a non-empty JSON object"
                )
            else:
                for key, item in jurisdictions.items():
                    if not isinstance(key, str) or not _REGION_KEY_RE.fullmatch(key):
                        errors.append(f"catalog_manifest invalid region key {key!r}")
                    elif isinstance(item, Mapping):
                        _check_catalog_entry(
                            item,
                            ctx=f"catalog_manifest.jurisdictions[{key!r}]",
                            errors=errors,
                        )
                    else:
                        errors.append(
                            f"catalog_manifest.jurisdictions[{key!r}] must be a JSON object"
                        )
                computed = hashlib.sha256(jcs_bytes(dict(jurisdictions))).hexdigest()
                if not isinstance(declared_sha, str) or not _SHA256_LOWER_RE.fullmatch(
                    declared_sha
                ):
                    errors.append(
                        "catalog_manifest.manifest_sha256 must be 64 lowercase hex characters"
                    )
                elif computed != declared_sha:
                    errors.append(
                        f"catalog_manifest.manifest_sha256 mismatch: declared {declared_sha}, "
                        f"computed {computed}"
                    )
                if region is not None:
                    if region not in jurisdictions:
                        errors.append(
                            f"catalog_manifest.jurisdictions missing region {region!r}"
                        )
                    elif jurisdictions[region] != entry:
                        errors.append(
                            f"catalog_manifest.jurisdictions[{region!r}] differs from bundle catalog_entry"
                        )

    if errors:
        return False, _format_errors(errors)
    policy = entry.get("warrant_policy")
    note = (
        f"; warrant_policy_declared={policy!r} (enforced by kernel)" if policy else ""
    )
    return (
        True,
        f"origin={entry.get('origin')}; trust_tier={entry.get('trust_tier')}{note}",
    )


def _decode_package_file(
    raw_entry: Mapping[str, Any],
    *,
    ctx: str,
    errors: list[str],
) -> tuple[str | None, str | None, bytes | None, str | None]:
    unexpected = sorted(frozenset(raw_entry) - _ALLOWED_PACKAGE_FILE_KEYS)
    if unexpected:
        errors.append(f"{ctx} has unknown keys {unexpected}")
    if raw_entry.get("is_symlink") is True:
        errors.append(f"{ctx}: symlinked resource forbidden")

    res = _validate_relpath(
        raw_entry.get("resource"), field=f"{ctx}.resource", errors=errors
    )
    logical: str | None = None
    if "logical" in raw_entry and raw_entry["logical"] is not None:
        logical = _validate_relpath(
            raw_entry["logical"], field=f"{ctx}.logical", errors=errors
        )

    if res is not None:
        parts = PurePosixPath(res).parts
        if any(part == "__pycache__" or part.endswith(".dist-info") for part in parts):
            errors.append(f"{ctx}: metadata/cache path forbidden in payload ({res!r})")
        if PurePosixPath(res).suffix in _METADATA_FILE_SUFFIXES:
            errors.append(f"{ctx}: bytecode/pth file forbidden in payload ({res!r})")

    has_b64 = "content_b64" in raw_entry and raw_entry["content_b64"] is not None
    has_text = "text" in raw_entry and raw_entry["text"] is not None
    if has_b64 == has_text:
        errors.append(f"{ctx} must provide exactly one of content_b64 or text")
        return res, logical, None, None

    payload: bytes | None = None
    if has_b64:
        b64_val = raw_entry["content_b64"]
        if not isinstance(b64_val, str):
            errors.append(f"{ctx}.content_b64 must be a string")
            return res, logical, None, None
        try:
            payload = base64.b64decode(b64_val.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
            errors.append(f"{ctx}.content_b64 invalid base64: {exc}")
            return res, logical, None, None
    else:
        text_val = raw_entry["text"]
        if not isinstance(text_val, str):
            errors.append(f"{ctx}.text must be a string")
            return res, logical, None, None
        payload = text_val.encode("utf-8")

    actual_sha = hashlib.sha256(payload).hexdigest()
    declared_sha = raw_entry.get("sha256")
    if declared_sha is not None:
        if not isinstance(declared_sha, str) or not _SHA256_LOWER_RE.fullmatch(
            declared_sha
        ):
            errors.append(f"{ctx}.sha256 must be 64 lowercase hex characters")
        elif declared_sha != actual_sha:
            errors.append(
                f"{ctx} SHA-256 mismatch for {res or ctx}: declared {declared_sha}, computed {actual_sha}"
            )
    return res, logical, payload, actual_sha


def _check_digest_integrity(
    bundle: Mapping[str, Any], region: str | None
) -> tuple[bool, str, dict[str, bytes]]:
    errors: list[str] = []
    decoded_files: dict[str, bytes] = {}
    file_digests: dict[str, str] = {}
    logical_to_resource: dict[str, str] = {}

    raw_files = bundle.get("package_files")
    if raw_files is not None:
        if not isinstance(raw_files, list):
            errors.append("package_files must be a list")
        else:
            for idx, item in enumerate(raw_files):
                if not isinstance(item, Mapping):
                    errors.append(f"package_files[{idx}] must be a JSON object")
                    continue
                res, logical, payload, sha = _decode_package_file(
                    item, ctx=f"package_files[{idx}]", errors=errors
                )
                if res is not None and payload is not None and sha is not None:
                    if res in decoded_files:
                        errors.append(f"duplicate package_files resource {res!r}")
                    else:
                        decoded_files[res] = payload
                        file_digests[res] = sha
                    if logical is not None:
                        logical_to_resource[logical] = res

    raw_digests = bundle.get("artifact_digests")
    validated_digests: dict[str, str] = {}
    if raw_digests is not None:
        if not isinstance(raw_digests, Mapping):
            errors.append("artifact_digests must be a JSON object")
        else:
            for path_key, digest_val in raw_digests.items():
                rel = _validate_relpath(
                    path_key, field="artifact_digests key", errors=errors
                )
                if not isinstance(digest_val, str) or not _SHA256_LOWER_RE.fullmatch(
                    digest_val
                ):
                    errors.append(
                        f"artifact_digests[{path_key!r}] must be 64 lowercase hex characters"
                    )
                    continue
                if rel is not None:
                    validated_digests[rel] = digest_val
                    target_res = logical_to_resource.get(rel, rel)
                    if (
                        target_res in file_digests
                        and file_digests[target_res] != digest_val
                    ):
                        errors.append(
                            f"artifact_digests[{rel!r}] {digest_val} != package file SHA-256 "
                            f"{file_digests[target_res]}"
                        )

    entry = bundle.get("catalog_entry")
    if not isinstance(entry, Mapping):
        return False, "catalog_entry missing or invalid", decoded_files

    origin = entry.get("origin")
    if origin == "package":
        if not decoded_files:
            errors.append("origin 'package' requires non-empty verified package_files")
        else:
            tree_entries = sorted(
                ([res, sha] for res, sha in file_digests.items()),
                key=lambda item: item[0],
            )
            computed_tree = hashlib.sha256(jcs_bytes(tree_entries)).hexdigest()
            expected_tree = entry.get("content_tree_sha256")
            if computed_tree != expected_tree:
                errors.append(
                    f"content_tree_sha256 mismatch: expected {expected_tree}, computed {computed_tree}"
                )

        artifacts = entry.get("artifacts")
        if isinstance(artifacts, list):
            for idx, mapping in enumerate(artifacts):
                if not isinstance(mapping, Mapping):
                    continue
                res = _validate_relpath(
                    mapping.get("resource"),
                    field=f"catalog_entry.artifacts[{idx}].resource",
                    errors=errors,
                )
                logical = _validate_relpath(
                    mapping.get("logical"),
                    field=f"catalog_entry.artifacts[{idx}].logical",
                    errors=errors,
                )
                if res is not None and res not in decoded_files:
                    errors.append(
                        f"catalog_entry artifact {res!r} missing from package_files"
                    )
                if logical is not None and res is not None:
                    if (
                        logical in logical_to_resource
                        and logical_to_resource[logical] != res
                    ):
                        errors.append(
                            f"logical path {logical!r} resource mismatch between catalog_entry "
                            f"({res!r}) and package_files ({logical_to_resource[logical]!r})"
                        )
                    logical_to_resource.setdefault(logical, res)
                    if logical in validated_digests and res in file_digests:
                        if validated_digests[logical] != file_digests[res]:
                            errors.append(
                                f"artifact_digests[{logical!r}] mismatches resource {res!r}"
                            )

        # Cross-check mapped JSON sections against decoded package_files bytes
        if region is not None:
            section_slots: dict[str, Any] = {}
            fw_key = entry.get("framework_key")
            rt_path = entry.get("runtime_metadata_path")
            if isinstance(bundle.get("compliance_baseline"), Mapping):
                section_slots[f"config/compliance/{region}_BASELINE.json"] = bundle[
                    "compliance_baseline"
                ]
            if isinstance(bundle.get("thresholds_baseline"), Mapping):
                section_slots[f"config/thresholds/{region}_BASELINE.json"] = bundle[
                    "thresholds_baseline"
                ]
            if (
                isinstance(fw_key, str)
                and fw_key
                and isinstance(bundle.get("framework_mapping"), Mapping)
            ):
                section_slots[f"config/oscal/framework_mappings/{fw_key}.json"] = (
                    bundle["framework_mapping"]
                )
            if isinstance(bundle.get("residency"), Mapping):
                section_slots["config/compliance/residency.json"] = bundle["residency"]
            if isinstance(rt_path, str) and isinstance(
                bundle.get("runtime_metadata"), Mapping
            ):
                section_slots[rt_path] = bundle["runtime_metadata"]

            for slot_logical, expected_obj in section_slots.items():
                mapped_res = logical_to_resource.get(slot_logical)
                if mapped_res is None or mapped_res not in decoded_files:
                    continue
                try:
                    parsed_pkg_json = json.loads(
                        decoded_files[mapped_res].decode("utf-8")
                    )
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    errors.append(
                        f"{mapped_res}: invalid JSON for {slot_logical!r}: {exc}"
                    )
                    continue
                if parsed_pkg_json != expected_obj:
                    errors.append(
                        f"split-view mismatch: bundle section for {slot_logical!r} "
                        f"differs from package file {mapped_res!r}"
                    )
    elif origin == "in_tree":
        if not decoded_files and not validated_digests:
            errors.append(
                "origin 'in_tree' requires non-empty artifact_digests or package_files"
            )
    else:
        errors.append(f"cannot verify digests with invalid origin {origin!r}")

    if errors:
        return False, _format_errors(errors), decoded_files
    return (
        True,
        f"verified {len(decoded_files)} package file(s), {len(validated_digests)} artifact digest(s)",
        decoded_files,
    )


def _has_ssp_requirement_narrative(req: Mapping[str, Any]) -> bool:
    if _is_nonempty_str(req.get("description")) or _is_nonempty_str(req.get("remarks")):
        return True
    bcs = req.get("by-components")
    if isinstance(bcs, list):
        return any(
            isinstance(bc, Mapping) and _is_nonempty_str(bc.get("description"))
            for bc in bcs
        )
    return False


def _check_oscal_shape(
    bundle: Mapping[str, Any], region: str | None
) -> tuple[bool, str]:
    errors: list[str] = []
    oscal = bundle.get("oscal")
    if not isinstance(oscal, Mapping):
        return False, "oscal section missing or not a JSON object"

    ssp_doc = oscal.get("ssp")
    if not isinstance(ssp_doc, Mapping) or not isinstance(
        ssp_doc.get("system-security-plan"), Mapping
    ):
        errors.append("oscal.ssp must contain a 'system-security-plan' object")
    else:
        ssp = ssp_doc["system-security-plan"]
        if not _is_nonempty_str(ssp.get("uuid")):
            errors.append(
                "oscal.ssp.system-security-plan.uuid must be a non-empty string"
            )
        meta = ssp.get("metadata")
        if not isinstance(meta, Mapping):
            errors.append("oscal.ssp.system-security-plan.metadata must be an object")
        else:
            for key in ("title", "version"):
                if not _is_nonempty_str(meta.get(key)):
                    errors.append(f"oscal.ssp.metadata.{key} must be non-empty")
            if meta.get("oscal-version") != "1.0.4":
                errors.append(
                    f"oscal.ssp.metadata.oscal-version must be '1.0.4', got {meta.get('oscal-version')!r}"
                )
            props = meta.get("props")
            if props is not None:
                if not isinstance(props, list):
                    errors.append("oscal.ssp.metadata.props must be a list")
                else:
                    for idx, prop in enumerate(props):
                        if not isinstance(prop, Mapping) or not _is_nonempty_str(
                            prop.get("name")
                        ):
                            errors.append(
                                f"oscal.ssp.metadata.props[{idx}] missing name"
                            )
                            continue
                        if (
                            prop.get("name") == "cage-deployment-region"
                            and region is not None
                            and prop.get("value") != region
                        ):
                            errors.append(
                                f"oscal.ssp metadata prop cage-deployment-region "
                                f"{prop.get('value')!r} != {region!r}"
                            )

        imp_profile = ssp.get("import-profile")
        if not isinstance(imp_profile, Mapping) or not isinstance(
            imp_profile.get("href"), str
        ):
            errors.append(
                "oscal.ssp.import-profile must be an object with string 'href'"
            )

        sys_char = ssp.get("system-characteristics")
        if not isinstance(sys_char, Mapping):
            errors.append("oscal.ssp.system-characteristics must be an object")
        else:
            for key in ("system-name", "security-sensitivity-level"):
                if not _is_nonempty_str(sys_char.get(key)):
                    errors.append(
                        f"oscal.ssp.system-characteristics.{key} must be non-empty"
                    )
            status_obj = sys_char.get("status")
            if not isinstance(status_obj, Mapping) or not _is_nonempty_str(
                status_obj.get("state")
            ):
                errors.append(
                    "oscal.ssp.system-characteristics.status.state must be non-empty"
                )

        sys_impl = ssp.get("system-implementation")
        if not isinstance(sys_impl, Mapping):
            errors.append("oscal.ssp.system-implementation must be an object")
        else:
            comps = sys_impl.get("components")
            if not isinstance(comps, list) or not comps:
                errors.append(
                    "oscal.ssp.system-implementation.components must be non-empty"
                )
            else:
                for idx, comp in enumerate(comps):
                    if not isinstance(comp, Mapping) or not all(
                        _is_nonempty_str(comp.get(k)) for k in ("uuid", "type", "title")
                    ):
                        errors.append(
                            f"oscal.ssp.system-implementation.components[{idx}] missing uuid/type/title"
                        )

        ctrl_impl = ssp.get("control-implementation")
        if not isinstance(ctrl_impl, Mapping):
            errors.append("oscal.ssp.control-implementation must be an object")
        else:
            reqs = ctrl_impl.get("implemented-requirements")
            if not isinstance(reqs, list) or not reqs:
                errors.append(
                    "oscal.ssp.control-implementation.implemented-requirements must be non-empty"
                )
            else:
                for idx, req in enumerate(reqs):
                    if (
                        not isinstance(req, Mapping)
                        or not _is_nonempty_str(req.get("uuid"))
                        or not _is_nonempty_str(req.get("control-id"))
                        or not _has_ssp_requirement_narrative(req)
                    ):
                        errors.append(
                            "oscal.ssp.control-implementation.implemented-requirements"
                            f"[{idx}] missing uuid/control-id/narrative"
                        )

    prof_doc = oscal.get("profile")
    if not isinstance(prof_doc, Mapping) or not isinstance(
        prof_doc.get("profile"), Mapping
    ):
        errors.append("oscal.profile must contain a 'profile' object")
    else:
        if "oscal-version" in prof_doc and prof_doc["oscal-version"] != "1.0.4":
            errors.append(
                f"oscal.profile top-level oscal-version must be '1.0.4', got {prof_doc['oscal-version']!r}"
            )
        prof = prof_doc["profile"]
        if not _is_nonempty_str(prof.get("uuid")):
            errors.append("oscal.profile.profile.uuid must be non-empty")
        p_meta = prof.get("metadata")
        if not isinstance(p_meta, Mapping):
            errors.append("oscal.profile.profile.metadata must be an object")
        else:
            if not _is_nonempty_str(p_meta.get("title")):
                errors.append("oscal.profile.metadata.title must be non-empty")
            if p_meta.get("oscal-version") != "1.0.4":
                errors.append(
                    f"oscal.profile.metadata.oscal-version must be '1.0.4', got {p_meta.get('oscal-version')!r}"
                )
        imports = prof.get("imports")
        if not isinstance(imports, list) or not imports:
            errors.append("oscal.profile.imports must be a non-empty list")
        else:
            for idx, imp in enumerate(imports):
                if not isinstance(imp, Mapping) or not isinstance(imp.get("href"), str):
                    errors.append(
                        f"oscal.profile.imports[{idx}] must be an object with string 'href'"
                    )
                elif not any(
                    k in imp
                    for k in ("include-all", "include-controls", "exclude-controls")
                ):
                    errors.append(
                        f"oscal.profile.imports[{idx}] missing include-all/include-controls selector"
                    )

    if errors:
        return False, _format_errors(errors)
    return True, "SSP and Profile OSCAL 1.0.4 structure verified"


def _extract_lula_payloads(
    entry: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract structured Lula payloads from standalone JSON or OSCAL component-definition."""
    payloads: list[dict[str, Any]] = []
    errors: list[str] = []

    explicit = entry.get("payloads")
    if explicit is not None:
        if not isinstance(explicit, list):
            errors.append("payloads must be a list")
        else:
            for idx, item in enumerate(explicit):
                if isinstance(item, Mapping):
                    payloads.append(dict(item))
                else:
                    errors.append(f"payloads[{idx}] must be a JSON object")
            if payloads:
                return payloads, errors

    doc = entry.get("document")
    if not isinstance(doc, Mapping):
        errors.append("document must be a JSON object")
        return payloads, errors

    if "domain" in doc or "provider" in doc:
        payloads.append(dict(doc))

    comp_def = doc.get("component-definition")
    if isinstance(comp_def, Mapping):
        back_matter = comp_def.get("back-matter")
        resources = (
            back_matter.get("resources") if isinstance(back_matter, Mapping) else None
        )
        if isinstance(resources, list):
            for idx, res in enumerate(resources):
                if not isinstance(res, Mapping):
                    errors.append(f"back-matter.resources[{idx}] must be a JSON object")
                    continue
                lula_obj = res.get("lula_payload")
                if isinstance(lula_obj, Mapping):
                    payloads.append(dict(lula_obj))
                    continue
                desc = res.get("description")
                if isinstance(desc, Mapping):
                    payloads.append(dict(desc))
                elif isinstance(desc, str) and desc.strip():
                    try:
                        decoded = json.loads(desc)
                    except json.JSONDecodeError as exc:
                        errors.append(
                            f"back-matter.resources[{idx}].description must be a JSON object or parseable JSON: {exc}"
                        )
                        continue
                    if isinstance(decoded, Mapping):
                        payloads.append(dict(decoded))
                    else:
                        errors.append(
                            f"back-matter.resources[{idx}].description JSON must be an object"
                        )

    return payloads, errors


def _validate_lula_domain_resources(
    domain: Mapping[str, Any], *, ctx: str, errors: list[str]
) -> list[str]:
    dtype = domain.get("type")
    resource_names: list[str] = []
    if dtype == "kubernetes":
        spec = domain.get("kubernetes-spec") or domain.get("kubernetes")
        resources = spec.get("resources") if isinstance(spec, Mapping) else None
        if not isinstance(resources, list) or not resources:
            errors.append(f"{ctx}: kubernetes domain requires non-empty resources list")
            return []
        for idx, kr in enumerate(resources):
            if not isinstance(kr, Mapping) or not _is_nonempty_str(kr.get("name")):
                errors.append(f"{ctx}: kubernetes resource[{idx}] missing name")
                continue
            resource_names.append(str(kr["name"]))
            rule = kr.get("resource-rule")
            ns = rule.get("namespaces") if isinstance(rule, Mapping) else None
            if not isinstance(ns, list) or not ns:
                errors.append(
                    f"{ctx}: kubernetes resource {kr['name']!r} missing non-empty namespaces"
                )
    elif dtype == "api":
        spec = domain.get("api-spec") or domain.get("api")
        reqs = spec.get("requests") if isinstance(spec, Mapping) else None
        if not isinstance(reqs, list) or not reqs:
            errors.append(f"{ctx}: api domain requires non-empty requests list")
            return []
        for idx, req in enumerate(reqs):
            if not isinstance(req, Mapping) or not _is_nonempty_str(req.get("name")):
                errors.append(f"{ctx}: api request[{idx}] missing name")
                continue
            resource_names.append(str(req["name"]))
            if not _is_nonempty_str(req.get("url")) and not _is_nonempty_str(
                req.get("req")
            ):
                errors.append(f"{ctx}: api request {req['name']!r} missing url/req")
            if not _is_nonempty_str(req.get("method")):
                errors.append(f"{ctx}: api request {req['name']!r} missing method")
    elif dtype == "file":
        spec = domain.get("file-spec") or domain.get("file")
        if not isinstance(spec, Mapping):
            errors.append(f"{ctx}: file domain missing file-spec object")
    else:
        errors.append(f"{ctx}: unsupported domain.type {dtype!r}")
    return resource_names


def _clean_rego(rego_text: str) -> str:
    return "\n".join(
        line
        for line in rego_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def _check_lula_envelope(bundle: Mapping[str, Any]) -> tuple[bool, str]:
    errors: list[str] = []
    lula_list = bundle.get("lula_validations")
    if not isinstance(lula_list, list) or not lula_list:
        return False, "lula_validations must be a non-empty list"

    checked_payloads = 0
    for idx, entry in enumerate(lula_list):
        if not isinstance(entry, Mapping):
            errors.append(f"lula_validations[{idx}] must be a JSON object")
            continue
        name = entry.get("name")
        ctx = name if _is_nonempty_str(name) else f"lula_validations[{idx}]"
        if not _is_nonempty_str(name):
            errors.append(f"lula_validations[{idx}] missing non-empty name")
        doc = entry.get("document")
        if isinstance(doc, Mapping) and "component-definition" in doc:
            comp_def = doc["component-definition"]
            if not isinstance(comp_def, Mapping):
                errors.append(f"{ctx}: component-definition must be an object")
            else:
                if not _is_nonempty_str(comp_def.get("uuid")):
                    errors.append(f"{ctx}: component-definition.uuid missing")
                meta = comp_def.get("metadata")
                if not isinstance(meta, Mapping) or not all(
                    _is_nonempty_str(meta.get(k))
                    for k in ("title", "version", "oscal-version")
                ):
                    errors.append(
                        f"{ctx}: component-definition.metadata missing title/version/oscal-version"
                    )
                comps = comp_def.get("components")
                if not isinstance(comps, list) or not comps:
                    errors.append(
                        f"{ctx}: component-definition.components must be non-empty"
                    )
                else:
                    for cidx, comp in enumerate(comps):
                        if not isinstance(comp, Mapping) or not _is_nonempty_str(
                            comp.get("uuid")
                        ):
                            errors.append(f"{ctx}: component[{cidx}] missing uuid")
                            continue
                        impls = comp.get("control-implementations")
                        if not isinstance(impls, list) or not impls:
                            errors.append(
                                f"{ctx}: component[{cidx}] missing control-implementations"
                            )
                bm = comp_def.get("back-matter")
                bm_res = bm.get("resources") if isinstance(bm, Mapping) else None
                if not isinstance(bm_res, list) or not bm_res:
                    errors.append(
                        f"{ctx}: component-definition missing back-matter.resources"
                    )

        payloads, parse_errs = _extract_lula_payloads(entry)
        errors.extend(f"{ctx}: {err}" for err in parse_errs)
        if not payloads:
            errors.append(f"{ctx}: zero Lula payloads extracted")
            continue

        for pidx, payload in enumerate(payloads):
            checked_payloads += 1
            p_ctx = f"{ctx}[{pidx}]"
            dom = payload.get("domain")
            if not isinstance(dom, Mapping):
                errors.append(f"{p_ctx}: missing domain mapping")
                rnames: list[str] = []
            else:
                rnames = _validate_lula_domain_resources(dom, ctx=p_ctx, errors=errors)

            prov = payload.get("provider")
            if not isinstance(prov, Mapping) or prov.get("type") != "opa":
                errors.append(f"{p_ctx}: provider must be an object with type 'opa'")
                continue
            opa_spec = prov.get("opa-spec") or prov.get("opa")
            if not isinstance(opa_spec, Mapping):
                errors.append(f"{p_ctx}: missing provider.opa-spec mapping")
                continue
            output_cfg = opa_spec.get("output")
            if not isinstance(output_cfg, Mapping) or not _is_nonempty_str(
                output_cfg.get("validation")
            ):
                errors.append(f"{p_ctx}: opa-spec.output.validation must be non-empty")
            rego_raw = opa_spec.get("rego") or opa_spec.get("policy")
            if not _is_nonempty_str(rego_raw):
                errors.append(f"{p_ctx}: opa-spec.rego must be non-empty")
                continue

            clean_rego = _clean_rego(str(rego_raw))
            if not _REGO_PACKAGE_RE.search(clean_rego):
                errors.append(f"{p_ctx}: Rego missing package declaration")
            heads = _REGO_VALIDATE_HEAD_RE.findall(clean_rego)
            if len(heads) != 1:
                errors.append(
                    f"{p_ctx}: Rego must define exactly 1 `validate` rule (found {len(heads)})"
                )
            elif not _REGO_VALIDATE_IF_RE.search(clean_rego):
                errors.append(
                    f"{p_ctx}: Rego `validate` rule must use `validate if {{ ... }}`"
                )

            for rname in rnames:
                dot_pat = f"count(input.{rname}) > 0"
                bracket_pat = f'count(input["{rname}"]) > 0'
                if dot_pat not in clean_rego and bracket_pat not in clean_rego:
                    errors.append(
                        f"{p_ctx}: Rego missing non-empty input check for {rname!r}"
                    )

    if errors:
        return False, _format_errors(errors)
    return (
        True,
        f"verified {len(lula_list)} Lula manifest(s), {checked_payloads} payload(s)",
    )


def _collect_props_strings(props: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(props, list):
        return out
    for item in props:
        if isinstance(item, Mapping):
            for key in ("name", "value"):
                if item.get(key) is not None:
                    out.append(str(item[key]))
    return out


def _strip_notes_block(remarks: str) -> str:
    return re.split(r"(?:^|\n)\s*Notes\s*:", remarks, maxsplit=1)[0]


def _scan_lula_stub_markers(doc: Mapping[str, Any]) -> list[str]:
    candidates: list[str] = []
    full_remarks: list[str] = []

    meta = doc.get("metadata")
    if isinstance(meta, Mapping):
        for key in ("name", "title"):
            if meta.get(key):
                candidates.append(str(meta[key]))
        for map_key in ("annotations", "labels"):
            mapping = meta.get(map_key)
            if isinstance(mapping, Mapping):
                candidates.extend(str(v) for v in mapping.values())
        candidates.extend(_collect_props_strings(meta.get("props")))
        remarks = meta.get("remarks")
        if isinstance(remarks, str) and remarks:
            candidates.append(_strip_notes_block(remarks))
            full_remarks.append(remarks)

    if doc.get("description"):
        candidates.append(str(doc["description"]))

    comp_def = doc.get("component-definition")
    if isinstance(comp_def, Mapping):
        cd_meta = comp_def.get("metadata")
        if isinstance(cd_meta, Mapping):
            if cd_meta.get("title"):
                candidates.append(str(cd_meta["title"]))
            candidates.extend(_collect_props_strings(cd_meta.get("props")))
            cd_remarks = cd_meta.get("remarks")
            if isinstance(cd_remarks, str) and cd_remarks:
                candidates.append(_strip_notes_block(cd_remarks))
                full_remarks.append(cd_remarks)
        comps = comp_def.get("components")
        if isinstance(comps, list):
            for comp in comps:
                if not isinstance(comp, Mapping):
                    continue
                candidates.extend(_collect_props_strings(comp.get("props")))
                impls = comp.get("control-implementations")
                if not isinstance(impls, list):
                    continue
                for ci in impls:
                    if not isinstance(ci, Mapping):
                        continue
                    if ci.get("description"):
                        candidates.append(str(ci["description"]))
                    candidates.extend(_collect_props_strings(ci.get("props")))
                    reqs = ci.get("implemented-requirements")
                    if not isinstance(reqs, list):
                        continue
                    for req in reqs:
                        if not isinstance(req, Mapping):
                            continue
                        if req.get("description"):
                            candidates.append(str(req["description"]))
                        candidates.extend(_collect_props_strings(req.get("props")))
                        ir_remarks = req.get("remarks")
                        if isinstance(ir_remarks, str) and ir_remarks:
                            candidates.append(_strip_notes_block(ir_remarks))
                            full_remarks.append(ir_remarks)

    combined = " ".join(candidates).lower()
    found = [marker for marker in _STUB_MARKERS if marker.lower() in combined]
    if (
        "always passes" not in found
        and "always passes" in " ".join(full_remarks).lower()
    ):
        found.append("always passes")
    return found


def _check_anti_stub(bundle: Mapping[str, Any]) -> tuple[bool, str]:
    errors: list[str] = []
    lula_list = bundle.get("lula_validations")
    if not isinstance(lula_list, list) or not lula_list:
        return False, "lula_validations missing or empty"

    checked_bodies = 0
    for idx, entry in enumerate(lula_list):
        if not isinstance(entry, Mapping):
            errors.append(f"lula_validations[{idx}] must be a JSON object")
            continue
        ctx = (
            entry.get("name")
            if _is_nonempty_str(entry.get("name"))
            else f"lula_validations[{idx}]"
        )
        doc = entry.get("document")
        if isinstance(doc, Mapping):
            markers = _scan_lula_stub_markers(doc)
            if markers:
                errors.append(f"{ctx}: stub marker(s) in metadata: {markers}")

        payloads, parse_errs = _extract_lula_payloads(entry)
        errors.extend(f"{ctx}: {err}" for err in parse_errs)
        if not payloads:
            errors.append(f"{ctx}: no Lula payloads for anti-stub check")
            continue

        for pidx, payload in enumerate(payloads):
            p_ctx = f"{ctx}[{pidx}]"
            dom = payload.get("domain")
            if not isinstance(dom, Mapping):
                errors.append(f"{p_ctx}: missing domain")
            else:
                _validate_lula_domain_resources(dom, ctx=p_ctx, errors=errors)

            prov = payload.get("provider")
            opa_spec = (
                (prov.get("opa-spec") or prov.get("opa"))
                if isinstance(prov, Mapping)
                else None
            )
            rego_raw = (
                (opa_spec.get("rego") or opa_spec.get("policy"))
                if isinstance(opa_spec, Mapping)
                else None
            )
            if not _is_nonempty_str(rego_raw):
                errors.append(f"{p_ctx}: missing Rego body")
                continue
            checked_bodies += 1
            rego_text = str(rego_raw)
            clean_rego = _clean_rego(rego_text)
            if _REGO_DEFAULT_ALLOW_TRUE_RE.search(clean_rego):
                errors.append(f"{p_ctx}: allow-all stub `default allow = true`")
            if _REGO_VALIDATE_TRUE_RE.search(clean_rego):
                errors.append(f"{p_ctx}: allow-all stub `validate := true`")
            meaningful = sum(
                1 for line in rego_text.splitlines() if not _REGO_NOISE_RE.match(line)
            )
            if meaningful < 3:
                errors.append(
                    f"{p_ctx}: trivial Rego body ({meaningful} meaningful lines < 3)"
                )

    if errors:
        return False, _format_errors(errors)
    return True, f"verified {checked_bodies} non-stub Lula Rego body/bodies"


def _is_forbidden_import(name: str) -> bool:
    for prefix in _FORBIDDEN_IMPORT_PREFIXES:
        if name == prefix or name.startswith(prefix + "."):
            return True
    return False


def _is_pure_data_init(tree: ast.Module) -> str | None:
    """Ensure a ``kind == 'data'`` ``__init__.py`` executes zero runtime logic."""
    for idx, stmt in enumerate(tree.body):
        if (
            idx == 0
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if (
                isinstance(target, ast.Name)
                and target.id in _DATA_INIT_ALLOWED_ASSIGNMENTS
            ):
                try:
                    ast.literal_eval(stmt.value)
                except (ValueError, TypeError):
                    return (
                        f"line {stmt.lineno}: {target.id!r} in data-package __init__.py "
                        "must use a literal value"
                    )
                continue
        return (
            f"line {stmt.lineno}: data-package __init__.py permits only docstring and "
            "literal __version__/__all__ metadata"
        )
    return None


def _scan_python_ast(resource: str, source: str, *, is_data_pkg: bool) -> list[str]:
    errors: list[str] = []
    try:
        tree = ast.parse(source, filename=resource)
    except SyntaxError as exc:
        return [f"{resource}:{exc.lineno}: syntax error: {exc.msg}"]

    if is_data_pkg:
        if PurePosixPath(resource).name != "__init__.py":
            errors.append(
                f"{resource}: kind 'data' cannot bundle non-__init__.py modules"
            )
        else:
            init_err = _is_pure_data_init(tree)
            if init_err is not None:
                errors.append(f"{resource}:{init_err}")

    importlib_aliases: set[str] = set()
    util_aliases: set[str] = set()
    import_module_aliases: set[str] = set()
    loader_fn_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_import(alias.name):
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden import {alias.name!r}"
                    )
                bound = alias.asname or alias.name.split(".")[0]
                if alias.name == "importlib":
                    importlib_aliases.add(bound)
                elif alias.name == "importlib.util":
                    if alias.asname:
                        util_aliases.add(alias.asname)
                    else:
                        importlib_aliases.add("importlib")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level == 0 and mod:
                if _is_forbidden_import(mod):
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden import from {mod!r}"
                    )
                for alias in node.names:
                    full = f"{mod}.{alias.name}"
                    if _is_forbidden_import(full):
                        errors.append(
                            f"{resource}:{node.lineno}: forbidden import {full!r}"
                        )
                if mod == "importlib":
                    for alias in node.names:
                        bound = alias.asname or alias.name
                        if alias.name == "import_module":
                            import_module_aliases.add(bound)
                        elif alias.name == "util":
                            util_aliases.add(bound)
                elif mod == "importlib.util":
                    for alias in node.names:
                        if alias.name in _DYNAMIC_LOADER_CALLS:
                            loader_fn_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.Name):
            if node.id in _FORBIDDEN_CODE_SINK_GLOBALS:
                errors.append(
                    f"{resource}:{node.lineno}: forbidden code-exec handle {node.id}"
                )
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                if func.id == "__import__":
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden dynamic __import__()"
                    )
                elif func.id in _FORBIDDEN_CODE_SINKS:
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden code-exec sink {func.id}()"
                    )
                elif func.id in import_module_aliases or func.id in loader_fn_aliases:
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden dynamic loader {func.id}()"
                    )
            elif isinstance(func, ast.Attribute):
                base = func.value
                if isinstance(base, ast.Name) and func.attr in (
                    _FORBIDDEN_PROCESS_SINKS.get(base.id, frozenset())
                ):
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden process-exec sink "
                        f"{base.id}.{func.attr}()"
                    )
                if (
                    func.attr == "import_module"
                    and isinstance(func.value, ast.Name)
                    and func.value.id in importlib_aliases
                ):
                    errors.append(
                        f"{resource}:{node.lineno}: forbidden dynamic importlib.import_module()"
                    )
                elif func.attr in _DYNAMIC_LOADER_CALLS:
                    is_util_attr = (
                        isinstance(func.value, ast.Name)
                        and func.value.id in util_aliases
                    ) or (
                        isinstance(func.value, ast.Attribute)
                        and func.value.attr == "util"
                        and isinstance(func.value.value, ast.Name)
                        and func.value.value.id in importlib_aliases
                    )
                    if func.attr == "exec_module" or is_util_attr:
                        errors.append(
                            f"{resource}:{node.lineno}: forbidden dynamic loader .{func.attr}()"
                        )

    return errors


def _check_ast_purity(
    bundle: Mapping[str, Any], decoded_files: Mapping[str, bytes]
) -> tuple[bool, str]:
    py_resources = sorted(res for res in decoded_files if res.endswith(".py"))
    if not py_resources:
        return True, "0 Python modules in bundle (data-only)"

    entry = bundle.get("catalog_entry")
    is_data_pkg = (
        isinstance(entry, Mapping)
        and entry.get("origin") == "package"
        and entry.get("kind") == "data"
    )
    errors: list[str] = []
    for res in py_resources:
        try:
            source = decoded_files[res].decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{res}: unreadable UTF-8 Python source: {exc}")
            continue
        errors.extend(_scan_python_ast(res, source, is_data_pkg=is_data_pkg))

    if errors:
        return False, _format_errors(errors)
    return True, f"verified {len(py_resources)} pure Python module(s)"


def verify_jurisdiction(
    bundle: Mapping[str, Any],
    *,
    provenance: Provenance,
    inputs: Sequence[InputDigest],
) -> ConformanceReport:
    """Verify a ``cage-jurisdiction-bundle/1`` JSON document against ``jurisdiction-v1``."""
    struct_ok, struct_detail, checked, region = _check_bundle_structure(bundle)
    manifest_ok, manifest_detail = _check_manifest_integrity(bundle, region)
    digest_ok, digest_detail, decoded_files = _check_digest_integrity(bundle, region)
    oscal_ok, oscal_detail = _check_oscal_shape(bundle, region)
    lula_ok, lula_detail = _check_lula_envelope(bundle)
    stub_ok, stub_detail = _check_anti_stub(bundle)
    ast_ok, ast_detail = _check_ast_purity(bundle, decoded_files)

    outcomes: dict[str, tuple[bool, str]] = {
        "bundle_structure": (struct_ok, struct_detail),
        "manifest_integrity": (manifest_ok, manifest_detail),
        "digest_integrity": (digest_ok, digest_detail),
        "oscal_shape": (oscal_ok, oscal_detail),
        "lula_envelope": (lula_ok, lula_detail),
        "anti_stub": (stub_ok, stub_detail),
        "ast_purity": (ast_ok, ast_detail),
    }

    assertions: list[AssertionResult] = [
        AssertionResult(
            assertion_id=_INPUT_ASSERTION,
            title="At least one bundle artifact was checked",
            passed=checked > 0,
            detail="" if checked else "no bundle artifacts in the input",
        )
    ]
    for rule_id, title in JURISDICTION_RULES.items():
        passed, detail = outcomes[rule_id]
        assertions.append(
            AssertionResult(
                assertion_id=rule_id,
                title=title,
                passed=passed,
                detail=detail,
            )
        )

    return ConformanceReport(
        mode="jurisdiction",
        inputs=tuple(inputs),
        checked=checked,
        provenance=provenance,
        assertions=tuple(assertions),
    )


__all__ = [
    "JURISDICTION_BUNDLE_SCHEMA_VERSION",
    "JURISDICTION_CATALOG_SCHEMA_VERSION",
    "JURISDICTION_RULES",
    "JURISDICTION_RUNTIME_SCHEMA_VERSION",
    "parse_jurisdiction_bundle",
    "verify_jurisdiction",
]
