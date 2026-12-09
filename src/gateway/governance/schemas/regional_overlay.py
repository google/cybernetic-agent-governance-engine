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

"""Regional overlay of domain threshold sections.

``config/governance_thresholds.json`` holds the global ``domains.<section>``
blocks. A deployment region may tighten them: the ``domains`` object of
``config/thresholds/{REGION}_BASELINE.json`` is deep-merged onto the global
blocks when the thresholds are loaded, so every ``THRESHOLDS.resolve(...)``
reader (CBF ``threshold_key``, STPA ``threshold_ref``, domain tiers) sees the
region's effective values.

The kernel treats each section as an opaque tree. It never names a domain
key; the domain plugin's own schema validates the merged section at governor
assembly (``assembly._validate_threshold_sections``), and an unknown or
invalid key fails assembly there. The merge itself fails closed when:

* the regional file is missing, unreadable, or its ``domains`` is not an
  object of objects;
* a regional section has no global counterpart (a region tunes a domain the
  global file declares; it cannot add one);
* a regional value would replace an object with a scalar or vice versa.

Keys starting with ``_`` are annotations (``_comment``, citations). They are
dropped from the effective sections, so domain schemas can forbid unknown
keys without tripping over documentation.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Union, get_args, get_origin

from pydantic import BaseModel

from src.gateway.governance.contracts import (
    MONOTONICITY_HIGHER_IS_STRICTER,
    MONOTONICITY_IMMUTABLE,
    MONOTONICITY_LOWER_IS_STRICTER,
    MONOTONICITY_NORM_METADATA,
    MONOTONICITY_SUPERSET_REQUIRED,
    MONOTONICITY_TRUE_IS_STRICTER,
    VALID_THRESHOLD_MONOTONICITIES,
)
from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    resolve_artifact,
)

#: Directory holding the per-region ``{REGION}_BASELINE.json`` files.
_DEFAULT_THRESHOLDS_DIR: Path = (
    Path(__file__).resolve().parents[4] / "config" / "thresholds"
)
REGIONAL_THRESHOLDS_DIR: Path = _DEFAULT_THRESHOLDS_DIR
_DEFAULT_GLOBAL_CONFIG_PATH: Path = (
    Path(__file__).resolve().parents[4] / "config" / "governance_thresholds.json"
)

_ANNOTATION_PREFIX = "_"
_MISSING = object()


class RegionalOverlayError(ValueError):
    """The regional baseline cannot be overlaid onto the global thresholds."""


@dataclass(frozen=True)
class DomainOverrideAnalysis:
    """Hydrated diff, monotonicity rules, and canonical dotted override paths."""

    overridden_paths: tuple[str, ...]
    effective_leaves: Mapping[str, Any]
    base_leaves: Mapping[str, Any]
    leaf_rules: Mapping[str, str | None]


def load_global_domains(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load the clean global ``domains`` sections from ``governance_thresholds.json``."""
    target = _DEFAULT_GLOBAL_CONFIG_PATH if path is None else Path(path)
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RegionalOverlayError(
            f"cannot read global thresholds {target}: {exc}"
        ) from exc
    if not isinstance(raw, Mapping):
        raise RegionalOverlayError(f"{target} must contain a JSON object")
    domains = raw.get("domains", {})
    if not isinstance(domains, Mapping):
        raise RegionalOverlayError(f"{target}: 'domains' must be an object")
    return {
        str(name): _strip_annotations(section)
        for name, section in domains.items()
        if not _is_annotation(name) and isinstance(section, Mapping)
    }


def regional_baseline_path(region: str, directory: Path | None = None) -> Path:
    """Path of ``region``'s threshold baseline (``{REGION}_BASELINE.json``)."""
    if directory is not None and (
        directory != REGIONAL_THRESHOLDS_DIR
        or REGIONAL_THRESHOLDS_DIR != _DEFAULT_THRESHOLDS_DIR
    ):
        return Path(directory) / f"{region}_BASELINE.json"
    try:
        return resolve_artifact(region, f"config/thresholds/{region}_BASELINE.json")
    except JurisdictionCatalogError as exc:
        raise RegionalOverlayError(
            f"cannot resolve regional threshold baseline for region {region!r}: {exc}"
        ) from exc


def load_regional_domains(
    region: str, directory: Path | None = None
) -> dict[str, dict[str, Any]]:
    """The ``domains`` object of ``region``'s baseline (``{}`` if it declares none).

    Raises:
        RegionalOverlayError: The file is missing or malformed, or ``domains``
            is not an object whose values are objects.
    """
    path = regional_baseline_path(region, directory)
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise RegionalOverlayError(
            f"cannot read regional threshold baseline {path}: {exc}"
        ) from exc
    if not isinstance(raw, Mapping):
        raise RegionalOverlayError(f"{path} must contain a JSON object")
    domains = raw.get("domains", {})
    if not isinstance(domains, Mapping):
        raise RegionalOverlayError(f"{path}: 'domains' must be an object")
    sections: dict[str, dict[str, Any]] = {}
    for name, section in domains.items():
        if _is_annotation(name):
            continue
        if not isinstance(section, Mapping):
            raise RegionalOverlayError(
                f"{path}: 'domains.{name}' must be an object, "
                f"got {type(section).__name__}"
            )
        sections[name] = dict(section)
    return sections


def overlay_domains(
    base: Mapping[str, Mapping[str, Any]],
    overlay: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Deep-merge regional ``overlay`` sections onto the global ``base`` sections.

    Returns a new tree (inputs are not mutated) with annotation keys removed.
    Lists and scalars in ``overlay`` replace the global value; objects merge
    key by key.

    Raises:
        RegionalOverlayError: A regional section has no global counterpart, or
            a value changes shape (object vs. non-object).
    """
    merged: dict[str, dict[str, Any]] = {
        name: _strip_annotations(section)
        for name, section in base.items()
        if not _is_annotation(name)
    }
    for name, section in overlay.items():
        if _is_annotation(name):
            continue
        if name not in merged:
            raise RegionalOverlayError(
                f"regional section 'domains.{name}' has no global counterpart "
                "in governance_thresholds.json"
            )
        merged[name] = _merge(merged[name], section, f"domains.{name}")
    return merged


def _is_annotation(key: object) -> bool:
    return isinstance(key, str) and key.startswith(_ANNOTATION_PREFIX)


def strip_annotations(value: Any) -> Any:
    """Recursively strip ``_``-prefixed annotation keys from mappings."""
    if isinstance(value, Mapping):
        return {
            k: strip_annotations(v) for k, v in value.items() if not _is_annotation(k)
        }
    return value


def _strip_annotations(value: Any) -> Any:
    return strip_annotations(value)


def _merge(
    base: Mapping[str, Any], overlay: Mapping[str, Any], path: str
) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if _is_annotation(key):
            continue
        here = f"{path}.{key}"
        if key in merged:
            base_is_object = isinstance(merged[key], Mapping)
            if base_is_object != isinstance(value, Mapping):
                raise RegionalOverlayError(
                    f"regional value for '{here}' changes shape: global is "
                    f"{type(merged[key]).__name__}, regional is {type(value).__name__}"
                )
            if base_is_object:
                merged[key] = _merge(merged[key], value, here)
                continue
        merged[key] = _strip_annotations(value)
    return merged


def _unwrap_model_type(annotation: Any) -> type[BaseModel] | None:
    """Resolve nested Pydantic ``BaseModel`` class from a field type annotation."""
    current = annotation
    for _ in range(8):
        if isinstance(current, type) and issubclass(current, BaseModel):
            return current
        origin = get_origin(current)
        if origin is Annotated:
            args = get_args(current)
            if args:
                current = args[0]
                continue
        if origin is Union or str(type(current).__name__) == "UnionType":
            non_none = [a for a in get_args(current) if a is not type(None)]
            if len(non_none) == 1:
                current = non_none[0]
                continue
        return None
    return None


def _field_monotonicity(schema_cls: Any, relative_parts: tuple[str, ...]) -> str | None:
    """Look up the declared ``monotonicity`` policy for a dotted leaf in a schema."""
    current: Any = schema_cls
    for idx, key in enumerate(relative_parts):
        if not (isinstance(current, type) and issubclass(current, BaseModel)):
            return None
        field_info = current.model_fields.get(key)
        if field_info is None:
            return None
        if idx == len(relative_parts) - 1:
            extra = field_info.json_schema_extra
            if isinstance(extra, Mapping) and "monotonicity" in extra:
                rule = extra["monotonicity"]
                return str(rule) if rule is not None else None
            return None
        current = _unwrap_model_type(field_info.annotation)
    return None


def _values_equal(base_val: Any, eff_val: Any) -> bool:
    """Compare two threshold leaves without equating ``bool`` and ``int``."""
    if base_val is _MISSING or eff_val is _MISSING:
        return base_val is eff_val
    if isinstance(base_val, bool) != isinstance(eff_val, bool):
        return False
    return bool(base_val == eff_val)


def validate_leaf_monotonicity(
    dot_path: str, base_val: Any, eff_val: Any, rule: str | None
) -> None:
    """Enforce that an overridden leaf never relaxes the hydrated global baseline."""
    if _values_equal(base_val, eff_val):
        if rule == MONOTONICITY_SUPERSET_REQUIRED and (
            isinstance(eff_val, Sequence) and len(eff_val) < 1
        ):
            raise RegionalOverlayError(f"{dot_path}: value must not be empty ({rule})")
        return

    if rule is None or rule not in VALID_THRESHOLD_MONOTONICITIES:
        raise RegionalOverlayError(
            f"threshold override {dot_path!r} has no declared monotonicity direction "
            f"(got {rule!r})"
        )

    if rule == MONOTONICITY_HIGHER_IS_STRICTER:
        if (
            isinstance(base_val, bool)
            or isinstance(eff_val, bool)
            or not isinstance(base_val, (int, float))
            or not isinstance(eff_val, (int, float))
        ):
            raise RegionalOverlayError(
                f"{dot_path}: {rule} requires numeric values, got "
                f"base={base_val!r}, effective={eff_val!r}"
            )
        if eff_val < base_val:
            raise RegionalOverlayError(
                f"{dot_path}: regional value {eff_val!r} relaxes global baseline "
                f"{base_val!r} ({rule}: requires >= {base_val!r})"
            )
        return

    if rule == MONOTONICITY_LOWER_IS_STRICTER:
        if (
            isinstance(base_val, bool)
            or isinstance(eff_val, bool)
            or not isinstance(base_val, (int, float))
            or not isinstance(eff_val, (int, float))
        ):
            raise RegionalOverlayError(
                f"{dot_path}: {rule} requires numeric values, got "
                f"base={base_val!r}, effective={eff_val!r}"
            )
        if eff_val > base_val:
            raise RegionalOverlayError(
                f"{dot_path}: regional value {eff_val!r} relaxes global baseline "
                f"{base_val!r} ({rule}: requires <= {base_val!r})"
            )
        return

    if rule == MONOTONICITY_SUPERSET_REQUIRED:
        if (
            isinstance(base_val, (str, bytes, Mapping))
            or isinstance(eff_val, (str, bytes, Mapping))
            or not isinstance(base_val, Sequence)
            or not isinstance(eff_val, Sequence)
        ):
            raise RegionalOverlayError(
                f"{dot_path}: {rule} requires sequences, got "
                f"base={type(base_val).__name__}, effective={type(eff_val).__name__}"
            )
        if len(eff_val) < 1:
            raise RegionalOverlayError(
                f"{dot_path}: regional value must not be empty ({rule})"
            )
        missing = sorted(set(base_val) - set(eff_val))
        if missing:
            raise RegionalOverlayError(
                f"{dot_path}: regional value {list(eff_val)!r} drops base contract(s) "
                f"{missing} ({rule})"
            )
        return

    if rule == MONOTONICITY_TRUE_IS_STRICTER:
        if not isinstance(base_val, bool) or not isinstance(eff_val, bool):
            raise RegionalOverlayError(
                f"{dot_path}: {rule} requires booleans, got "
                f"base={base_val!r}, effective={eff_val!r}"
            )
        if base_val is True and eff_val is False:
            raise RegionalOverlayError(
                f"{dot_path}: regional value False relaxes global baseline True ({rule})"
            )
        return

    if rule == MONOTONICITY_IMMUTABLE:
        raise RegionalOverlayError(
            f"{dot_path}: regional value {eff_val!r} modifies immutable global "
            f"baseline {base_val!r}"
        )

    # MONOTONICITY_NORM_METADATA: comparative ordering is inapplicable; checked at binding time.


def hydrate_domain_section(
    schema_cls: Any,
    raw_section: Mapping[str, Any],
    *,
    section_name: str,
    label: str = "section",
) -> dict[str, Any]:
    """Validate and default-hydrate a domain threshold section via its schema."""
    clean = strip_annotations(raw_section)
    if not isinstance(clean, Mapping):
        raise RegionalOverlayError(
            f"{label} 'domains.{section_name}' must be a mapping"
        )
    if hasattr(schema_cls, "model_validate"):
        model = schema_cls.model_validate(clean)
        return dict(model.model_dump())
    if callable(schema_cls):
        schema_cls(**clean)
    return dict(clean)


def _walk_domain_leaves(
    *,
    section_name: str,
    schema_cls: Any,
    rel_parts: tuple[str, ...],
    base_node: Any,
    eff_node: Any,
    enforce_schema_monotonicity: bool,
    overridden: list[str],
    effective_leaves: dict[str, Any],
    base_leaves: dict[str, Any],
    leaf_rules: dict[str, str | None],
) -> None:
    if isinstance(base_node, Mapping) and isinstance(eff_node, Mapping):
        keys = sorted(set(base_node.keys()) | set(eff_node.keys()))
        for key in keys:
            key_str = str(key)
            if _is_annotation(key_str):
                continue
            _walk_domain_leaves(
                section_name=section_name,
                schema_cls=schema_cls,
                rel_parts=(*rel_parts, key_str),
                base_node=base_node.get(key, _MISSING),
                eff_node=eff_node.get(key, _MISSING),
                enforce_schema_monotonicity=enforce_schema_monotonicity,
                overridden=overridden,
                effective_leaves=effective_leaves,
                base_leaves=base_leaves,
                leaf_rules=leaf_rules,
            )
        return

    if isinstance(eff_node, Mapping) and base_node is _MISSING:
        for key in sorted(eff_node.keys()):
            key_str = str(key)
            if _is_annotation(key_str):
                continue
            _walk_domain_leaves(
                section_name=section_name,
                schema_cls=schema_cls,
                rel_parts=(*rel_parts, key_str),
                base_node=_MISSING,
                eff_node=eff_node[key],
                enforce_schema_monotonicity=enforce_schema_monotonicity,
                overridden=overridden,
                effective_leaves=effective_leaves,
                base_leaves=base_leaves,
                leaf_rules=leaf_rules,
            )
        return

    if isinstance(base_node, Mapping) and eff_node is _MISSING:
        for key in sorted(base_node.keys()):
            key_str = str(key)
            if _is_annotation(key_str):
                continue
            _walk_domain_leaves(
                section_name=section_name,
                schema_cls=schema_cls,
                rel_parts=(*rel_parts, key_str),
                base_node=base_node[key],
                eff_node=_MISSING,
                enforce_schema_monotonicity=enforce_schema_monotonicity,
                overridden=overridden,
                effective_leaves=effective_leaves,
                base_leaves=base_leaves,
                leaf_rules=leaf_rules,
            )
        return

    dot_path = ".".join(("domains", section_name, *rel_parts))
    rule = (
        _field_monotonicity(schema_cls, rel_parts)
        if enforce_schema_monotonicity
        else None
    )
    if eff_node is not _MISSING:
        effective_leaves[dot_path] = eff_node
    if base_node is not _MISSING:
        base_leaves[dot_path] = base_node
    leaf_rules[dot_path] = rule

    if not _values_equal(base_node, eff_node):
        if enforce_schema_monotonicity:
            validate_leaf_monotonicity(dot_path, base_node, eff_node, rule)
        overridden.append(dot_path)
    elif enforce_schema_monotonicity and rule is not None:
        validate_leaf_monotonicity(dot_path, base_node, eff_node, rule)


def evaluate_domain_overrides(
    threshold_sections: Mapping[str, Any],
    effective_domains: Mapping[str, Mapping[str, Any]],
    global_domains: Mapping[str, Mapping[str, Any]],
) -> DomainOverrideAnalysis:
    """Validate schemas, check monotonicity on hydrated baselines, and collect ``overridden_paths``."""
    overridden: list[str] = []
    effective_leaves: dict[str, Any] = {}
    base_leaves: dict[str, Any] = {}
    leaf_rules: dict[str, str | None] = {}

    for section_name, schema_cls in sorted(threshold_sections.items()):
        if section_name not in effective_domains:
            raise RegionalOverlayError(
                f"threshold section 'domains.{section_name}' is missing from effective thresholds"
            )
        raw_eff = effective_domains[section_name]
        raw_base = global_domains.get(section_name, {})
        eff_dict = hydrate_domain_section(
            schema_cls,
            raw_eff,
            section_name=section_name,
            label="effective",
        )
        base_dict = hydrate_domain_section(
            schema_cls,
            raw_base,
            section_name=section_name,
            label="global",
        )
        is_pydantic = isinstance(schema_cls, type) and issubclass(schema_cls, BaseModel)
        _walk_domain_leaves(
            section_name=section_name,
            schema_cls=schema_cls,
            rel_parts=(),
            base_node=base_dict,
            eff_node=eff_dict,
            enforce_schema_monotonicity=is_pydantic,
            overridden=overridden,
            effective_leaves=effective_leaves,
            base_leaves=base_leaves,
            leaf_rules=leaf_rules,
        )

    for section_name in sorted(set(effective_domains.keys()) - set(threshold_sections)):
        eff_clean = strip_annotations(effective_domains[section_name])
        base_clean = strip_annotations(global_domains.get(section_name, {}))
        _walk_domain_leaves(
            section_name=section_name,
            schema_cls=None,
            rel_parts=(),
            base_node=base_clean,
            eff_node=eff_clean,
            enforce_schema_monotonicity=False,
            overridden=overridden,
            effective_leaves=effective_leaves,
            base_leaves=base_leaves,
            leaf_rules=leaf_rules,
        )

    return DomainOverrideAnalysis(
        overridden_paths=tuple(sorted(overridden)),
        effective_leaves=effective_leaves,
        base_leaves=base_leaves,
        leaf_rules=leaf_rules,
    )


__all__ = [
    "REGIONAL_THRESHOLDS_DIR",
    "DomainOverrideAnalysis",
    "RegionalOverlayError",
    "evaluate_domain_overrides",
    "hydrate_domain_section",
    "load_global_domains",
    "load_regional_domains",
    "overlay_domains",
    "regional_baseline_path",
    "strip_annotations",
    "validate_leaf_monotonicity",
]
