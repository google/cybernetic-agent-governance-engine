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
"""Lula Manifest <-> lula_cron RBAC Permission Parity Gate (POAM-2026-283).

Verifies that every in-cluster executed ``compliance/lula/lula-validation-*.yaml``
manifest's ``domain.kubernetes-spec.resources[].resource-rule`` (API group,
resource, namespace scope, and ``list`` vs. named ``get`` verb matching
``resource_names``) is covered by a bound ``ClusterRole`` or namespace ``Role``
in ``infra/modules/lula_cron/``.
"""

from __future__ import annotations

import argparse
import functools
import importlib.util
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import yaml

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]
LULA_DIR_REL = Path("compliance") / "lula"
LULA_CRON_REL = Path("infra") / "modules" / "lula_cron"

MIN_EXECUTED_K8S_RULES_BY_REGION: dict[str, int] = {
    "ALL": 21,  # repo-wide parity across Universal + all 3 region packages
    "US_FED": 20,  # Universal + US_FED executed Kubernetes resource-rules
    "EU_ECB": 6,  # Universal (4) + EU_ECB (2) executed Kubernetes resource-rules
    "APAC_MAS": 5,  # Universal (4) + APAC_MAS (1) executed Kubernetes resource-rules
}
MIN_EXECUTED_K8S_RULES = MIN_EXECUTED_K8S_RULES_BY_REGION["ALL"]

CLUSTER_ROLE_TYPES: frozenset[str] = frozenset(
    {"kubernetes_cluster_role", "kubernetes_cluster_role_v1"}
)
CLUSTER_ROLE_BINDING_TYPES: frozenset[str] = frozenset(
    {"kubernetes_cluster_role_binding", "kubernetes_cluster_role_binding_v1"}
)
ROLE_TYPES: frozenset[str] = frozenset({"kubernetes_role", "kubernetes_role_v1"})
ROLE_BINDING_TYPES: frozenset[str] = frozenset(
    {"kubernetes_role_binding", "kubernetes_role_binding_v1"}
)

_PLANNED_STATUS_RE = re.compile(
    r"(?m)^#[ \t]*cage-status:[ \t]*(?:planned|not-applicable)(?:[ \t]|$)"
)
_LIST_ATTR_START_RE = re.compile(
    r"^[ \t]*(?P<attr>[A-Za-z0-9_]+)[ \t]*=[ \t]*\[", re.MULTILINE
)


class RbacParityError(RuntimeError):
    """Raised when an executed Lula resource-rule lacks matching lula_cron RBAC."""


@dataclass(frozen=True)
class RbacRule:
    """Single RBAC policy rule extracted from a Terraform Role or ClusterRole."""

    role_resource_id: str
    scope: str  # "cluster" or "namespace"
    namespace: str | None
    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    verbs: tuple[str, ...]
    resource_names: tuple[str, ...]

    def covers(self, req: LulaResourceQuery) -> bool:
        """Return True iff this RBAC rule permits *req* under Kubernetes RBAC."""
        if req.group not in self.api_groups:
            return False
        if req.resource not in self.resources:
            return False

        if self.scope == "namespace":
            # A namespace-scoped Role never satisfies cluster-scoped or
            # cross-namespace queries (Kubernetes rejects `namespaces: [""]`
            # or omitted namespaces against a Role).
            if not self.namespace or not req.namespaces:
                return False
            if any(ns != self.namespace for ns in req.namespaces):
                return False

        if req.object_name is None:
            # Lula issues a LIST request when resource-rule.name is omitted.
            # Kubernetes RBAC refuses LIST when resourceNames is restricted.
            return "list" in self.verbs and not self.resource_names

        # Lula issues a GET /.../<resource>/<name> request when name is set.
        if "get" not in self.verbs:
            return False
        return not self.resource_names or req.object_name in self.resource_names


@dataclass(frozen=True)
class LulaResourceQuery:
    """Single Kubernetes API query extracted from a Lula manifest resource-rule."""

    manifest: str
    alias: str
    group: str
    resource: str
    namespaces: tuple[str, ...]
    object_name: str | None


@dataclass(frozen=True)
class RbacParityReport:
    """Summary returned on a passing RBAC parity check."""

    manifests_checked: tuple[str, ...]
    queries_checked: tuple[LulaResourceQuery, ...]
    bound_rules_count: int
    resolved_namespace: str


@functools.cache
def _sibling_script(name: str) -> ModuleType:
    path = Path(__file__).resolve().parent / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_lula_rbac_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _parse_bracket_list(
    body: str, attr: str, var_env: Mapping[str, str]
) -> tuple[str, ...] | None:
    """Extract a single- or multi-line HCL string list attribute from *body*."""
    k8s_parity = _sibling_script("check_k8s_terraform_parity")
    masked = k8s_parity._mask_nested_blocks(body)
    for match in _LIST_ATTR_START_RE.finditer(masked):
        if match.group("attr") != attr:
            continue
        start = match.end() - 1
        depth = 0
        in_str = False
        escape = False
        end = -1
        for idx in range(start, len(masked)):
            ch = masked[idx]
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end < 0:
            raise RbacParityError(f"Unclosed HCL list for attribute '{attr}'")
        raw_list = masked[start : end + 1]
        return k8s_parity._parse_string_list(raw_list, dict(var_env))
    return None


def _resolve_lula_namespace(repo_root: Path) -> str:
    """Resolve ``var.namespace`` passed to ``module.lula_cron``."""
    k8s_parity = _sibling_script("check_k8s_terraform_parity")
    lula_cron_dir = repo_root / LULA_CRON_REL
    mod_defaults = k8s_parity._extract_module_variable_defaults(lula_cron_dir)
    if mod_defaults.get("namespace"):
        return mod_defaults["namespace"]

    targets_dir = repo_root / "infra" / "targets"
    if targets_dir.is_dir():
        for target_dir in sorted(p for p in targets_dir.iterdir() if p.is_dir()):
            target_vars = k8s_parity._extract_module_variable_defaults(target_dir)
            ns_mod_name: str | None = None
            lula_ns_expr: str | None = None
            for tf_file in sorted(target_dir.glob("*.tf")):
                cleaned = k8s_parity._strip_hcl_comments(
                    tf_file.read_text(encoding="utf-8")
                )
                for block in k8s_parity._iter_top_blocks(cleaned, tf_file):
                    header_parts = block.header.split()
                    if len(header_parts) < 2 or header_parts[0] != "module":
                        continue
                    mod_label = header_parts[1].strip('"')
                    if mod_label == "lula_cron":
                        lula_ns_expr = k8s_parity._raw_hcl_attribute(
                            block.body, "namespace"
                        )
                    elif mod_label == "namespace":
                        name_expr = k8s_parity._raw_hcl_attribute(block.body, "name")
                        if name_expr is not None:
                            resolved = k8s_parity._resolve_hcl_scalar(
                                name_expr, target_vars
                            )
                            if resolved and not resolved.startswith("<unresolved:"):
                                ns_mod_name = resolved
            if lula_ns_expr is not None:
                direct = k8s_parity._resolve_hcl_scalar(lula_ns_expr, target_vars)
                if direct and not direct.startswith("<unresolved:"):
                    return direct
                if lula_ns_expr.strip() == "module.namespace.name" and ns_mod_name:
                    return ns_mod_name

    raise RbacParityError(
        "Cannot resolve var.namespace for infra/modules/lula_cron "
        "(no module default and no resolvable target caller)."
    )


def _extract_binding_ref(
    body: str,
    expected_kind: str,
    resource_type_prefix: str,
    source_file: Path,
    start_line: int,
    var_env: Mapping[str, str],
) -> tuple[str | None, str | None]:
    """Return (role_resource_name, binding_error) for a RoleBinding/ClusterRoleBinding."""
    k8s_parity = _sibling_script("check_k8s_terraform_parity")
    role_refs = k8s_parity._find_child_blocks(body, "role_ref", source_file, start_line)
    subjects = k8s_parity._find_child_blocks(body, "subject", source_file, start_line)
    if not role_refs or not subjects:
        return None, "missing role_ref or subject block"

    rr = role_refs[0].body
    rr_kind = k8s_parity._resolve_hcl_scalar(
        k8s_parity._raw_hcl_attribute(rr, "kind") or "", dict(var_env)
    )
    if rr_kind != expected_kind:
        return None, f"role_ref.kind={rr_kind!r} != {expected_kind!r}"

    rr_name_raw = (k8s_parity._raw_hcl_attribute(rr, "name") or "").strip()
    ref_match = re.match(
        rf"^({re.escape(resource_type_prefix)}_[A-Za-z0-9_]*)\.([A-Za-z0-9_]+)\.metadata(?:\[0\])?\.name$",
        rr_name_raw,
    )
    bound_target: str | None = None
    if ref_match:
        bound_target = f"{ref_match.group(1)}.{ref_match.group(2)}"
    else:
        resolved_name = k8s_parity._resolve_hcl_scalar(rr_name_raw, dict(var_env))
        if resolved_name and not resolved_name.startswith("<unresolved:"):
            bound_target = f"literal:{resolved_name}"

    if bound_target is None:
        return None, f"unresolvable role_ref.name={rr_name_raw!r}"

    sa_bound = False
    for subj in subjects:
        sb = subj.body
        s_kind = k8s_parity._resolve_hcl_scalar(
            k8s_parity._raw_hcl_attribute(sb, "kind") or "", dict(var_env)
        )
        s_name = (k8s_parity._raw_hcl_attribute(sb, "name") or "").strip()
        s_ns_raw = (k8s_parity._raw_hcl_attribute(sb, "namespace") or "").strip()
        s_ns_resolved = k8s_parity._resolve_hcl_scalar(s_ns_raw, dict(var_env))
        sa_matches = (
            s_name == "var.service_account_name"
            or k8s_parity._resolve_hcl_scalar(s_name, dict(var_env))
            == var_env.get("service_account_name")
        )
        ns_matches = s_ns_raw == "var.namespace" or s_ns_resolved == var_env.get(
            "namespace"
        )
        if s_kind == "ServiceAccount" and sa_matches and ns_matches:
            sa_bound = True
            break

    if not sa_bound:
        return None, "subject does not bind Lula ServiceAccount in var.namespace"
    return bound_target, None


def _extract_lula_cron_rbac_rules(
    repo_root: Path, resolved_namespace: str
) -> list[RbacRule]:
    """Parse all bound ClusterRole and namespace Role rules from ``lula_cron``."""
    k8s_parity = _sibling_script("check_k8s_terraform_parity")
    lula_cron_dir = repo_root / LULA_CRON_REL
    if not lula_cron_dir.is_dir():
        raise RbacParityError(f"Missing directory: {lula_cron_dir}")

    tf_files = sorted(lula_cron_dir.glob("*.tf"))
    if not tf_files:
        raise RbacParityError(f"No .tf files found in {lula_cron_dir}")

    var_env: dict[str, str] = {
        "namespace": resolved_namespace,
        "service_account_name": "<lula-sa>",
    }

    cluster_roles: dict[str, tuple[str | None, list[RbacRule]]] = {}
    namespaced_roles: dict[str, tuple[str | None, str | None, list[RbacRule]]] = {}
    bound_cluster_targets: set[str] = set()
    bound_role_targets: set[tuple[str, str]] = set()

    for tf_file in tf_files:
        cleaned = k8s_parity._strip_hcl_comments(tf_file.read_text(encoding="utf-8"))
        for block in k8s_parity._iter_top_blocks(cleaned, tf_file):
            m = re.match(r'^resource\s+"([^"]+)"\s+"([^"]+)"$', block.header)
            if not m:
                continue
            rtype, rname = m.group(1), m.group(2)
            full_id = f"{rtype}.{rname}"
            meta_blocks = k8s_parity._find_child_blocks(
                block.body, "metadata", tf_file, block.start_line
            )
            meta_name: str | None = None
            meta_ns: str | None = None
            if meta_blocks:
                mb = meta_blocks[0].body
                meta_name = k8s_parity._resolve_hcl_scalar(
                    k8s_parity._raw_hcl_attribute(mb, "name") or "", var_env
                )
                meta_ns = k8s_parity._resolve_hcl_scalar(
                    k8s_parity._raw_hcl_attribute(mb, "namespace") or "", var_env
                )

            if rtype in CLUSTER_ROLE_TYPES or rtype in ROLE_TYPES:
                scope = "cluster" if rtype in CLUSTER_ROLE_TYPES else "namespace"
                rule_blocks = k8s_parity._find_child_blocks(
                    block.body, "rule", tf_file, block.start_line
                )
                parsed_rules: list[RbacRule] = []
                for rb in rule_blocks:
                    api_groups = _parse_bracket_list(rb.body, "api_groups", var_env)
                    resources = _parse_bracket_list(rb.body, "resources", var_env)
                    verbs = _parse_bracket_list(rb.body, "verbs", var_env)
                    resource_names = (
                        _parse_bracket_list(rb.body, "resource_names", var_env) or ()
                    )
                    if api_groups is None or resources is None or verbs is None:
                        raise RbacParityError(
                            f"{tf_file.relative_to(repo_root)}:{rb.start_line} "
                            f"{full_id} rule missing api_groups/resources/verbs"
                        )
                    parsed_rules.append(
                        RbacRule(
                            role_resource_id=full_id,
                            scope=scope,
                            namespace=meta_ns if scope == "namespace" else None,
                            api_groups=api_groups,
                            resources=resources,
                            verbs=verbs,
                            resource_names=resource_names,
                        )
                    )
                if scope == "cluster":
                    cluster_roles[full_id] = (meta_name, parsed_rules)
                else:
                    namespaced_roles[full_id] = (meta_name, meta_ns, parsed_rules)

            elif rtype in CLUSTER_ROLE_BINDING_TYPES:
                target, err = _extract_binding_ref(
                    block.body,
                    "ClusterRole",
                    "kubernetes_cluster_role",
                    tf_file,
                    block.start_line,
                    var_env,
                )
                if err or target is None:
                    raise RbacParityError(
                        f"{tf_file.relative_to(repo_root)}:{block.start_line} "
                        f"{full_id}: invalid ClusterRoleBinding ({err})"
                    )
                bound_cluster_targets.add(target)

            elif rtype in ROLE_BINDING_TYPES:
                target, err = _extract_binding_ref(
                    block.body,
                    "Role",
                    "kubernetes_role",
                    tf_file,
                    block.start_line,
                    var_env,
                )
                if err or target is None or not meta_ns:
                    raise RbacParityError(
                        f"{tf_file.relative_to(repo_root)}:{block.start_line} "
                        f"{full_id}: invalid RoleBinding ({err or 'missing namespace'})"
                    )
                bound_role_targets.add((meta_ns, target))

    effective_rules: list[RbacRule] = []
    for cr_id, (cr_name, rules) in cluster_roles.items():
        if cr_id in bound_cluster_targets or (
            cr_name and f"literal:{cr_name}" in bound_cluster_targets
        ):
            effective_rules.extend(rules)

    for role_id, (role_name, role_ns, rules) in namespaced_roles.items():
        if not role_ns:
            continue
        if (role_ns, role_id) in bound_role_targets or (
            role_name and (role_ns, f"literal:{role_name}") in bound_role_targets
        ):
            effective_rules.extend(rules)

    if not effective_rules:
        raise RbacParityError(
            f"No bound ClusterRole or Role rules found in {LULA_CRON_REL}"
        )
    return effective_rules


def _extract_executed_lula_queries(
    repo_root: Path,
    *,
    region: str = "ALL",
) -> tuple[tuple[str, ...], list[LulaResourceQuery]]:
    """Return manifests loaded by ``lula_cron`` and all Kubernetes queries."""
    lula_dir = repo_root / LULA_DIR_REL
    if not lula_dir.is_dir():
        raise RbacParityError(f"Missing Lula manifests directory: {lula_dir}")

    if str(DEFAULT_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(DEFAULT_REPO_ROOT))
    from src.gateway.governance.jurisdiction.catalog import (
        iter_resolved_artifacts,
        load_catalog,
    )

    normalized_region = region.strip().upper()
    if normalized_region not in MIN_EXECUTED_K8S_RULES_BY_REGION:
        raise RbacParityError(
            f"Unsupported region {region!r}; expected one of "
            f"{sorted(MIN_EXECUTED_K8S_RULES_BY_REGION)}"
        )

    package_owner_by_logical: dict[str, str] = {}
    catalog_file = repo_root / "config" / "jurisdictions.json"
    if normalized_region != "ALL" and catalog_file.is_file():
        catalog = load_catalog(catalog_file)
        for reg_name, entry in catalog.jurisdictions.items():
            if entry.origin == "package":
                for art in entry.artifacts:
                    package_owner_by_logical[art.logical] = reg_name

    stub_mod = _sibling_script("check_lula_stub_count")
    manifests: list[str] = []
    queries: list[LulaResourceQuery] = []

    lula_pairs = iter_resolved_artifacts(
        "compliance/lula",
        filename_glob="lula-validation-*.yaml",
        recursive=False,
        repo_root=repo_root,
        allow_source_package_fallback=True,
        allow_absent_catalog_for_explicit_root=True,
    )
    for logical_rel, path in sorted(lula_pairs, key=lambda item: Path(item[0]).name):
        if normalized_region != "ALL":
            owner = package_owner_by_logical.get(logical_rel)
            if owner is not None and owner != normalized_region:
                continue
        raw_text = path.read_text(encoding="utf-8")
        if _PLANNED_STATUS_RE.search(raw_text):
            continue
        manifests.append(path.name)
        doc = yaml.safe_load(raw_text)
        payloads, errors = stub_mod._extract_lula_payloads(
            doc if isinstance(doc, dict) else {}
        )
        if errors:
            raise RbacParityError(f"{path.name}: {'; '.join(errors)}")

        for payload in payloads:
            domain = payload.get("domain")
            if not isinstance(domain, Mapping) or domain.get("type") != "kubernetes":
                continue
            spec = domain.get("kubernetes-spec")
            if not isinstance(spec, Mapping):
                raise RbacParityError(
                    f"{path.name}: kubernetes domain missing kubernetes-spec"
                )
            for entry in spec.get("resources") or ():
                rule = (
                    entry.get("resource-rule") if isinstance(entry, Mapping) else None
                )
                if (
                    not isinstance(rule, Mapping)
                    or not entry.get("name")
                    or not rule.get("resource")
                ):
                    raise RbacParityError(
                        f"{path.name}: invalid kubernetes-spec resource entry {entry!r}"
                    )
                if "group" not in rule or rule["group"] is None:
                    raise RbacParityError(
                        f"{path.name}: resource {entry['name']!r} resource-rule missing 'group'"
                    )
                raw_name = rule.get("name")
                obj_name = str(raw_name) if raw_name else None
                queries.append(
                    LulaResourceQuery(
                        manifest=path.name,
                        alias=str(entry["name"]),
                        group=str(rule["group"]),
                        resource=str(rule["resource"]),
                        namespaces=tuple(
                            str(ns) for ns in (rule.get("namespaces") or ())
                        ),
                        object_name=obj_name,
                    )
                )

    return tuple(manifests), queries


def verify_lula_rbac_parity(
    repo_root: Path = DEFAULT_REPO_ROOT,
    *,
    enforce_floors: bool = True,
    region: str = "ALL",
) -> RbacParityReport:
    """Verify every executed Lula ``resource-rule`` has matching ``lula_cron`` RBAC."""
    resolved_ns = _resolve_lula_namespace(repo_root)
    rules = _extract_lula_cron_rbac_rules(repo_root, resolved_ns)
    manifests, queries = _extract_executed_lula_queries(repo_root, region=region)
    normalized_region = region.strip().upper()
    min_rules = MIN_EXECUTED_K8S_RULES_BY_REGION[normalized_region]

    if enforce_floors and len(queries) < min_rules:
        raise RbacParityError(
            f"Corpus floor check failed ({normalized_region}): found {len(queries)} "
            f"kubernetes resource-rule(s) < min_rules={min_rules}"
        )

    uncovered: list[str] = []
    for query in queries:
        if any(rule.covers(query) for rule in rules):
            continue
        op = (
            f"GET name={query.object_name!r}"
            if query.object_name is not None
            else "LIST (no resource-rule.name)"
        )
        ns_desc = list(query.namespaces) if query.namespaces else ["<cluster>"]
        api_group = query.group or '"" (core)'
        uncovered.append(
            f"  - {LULA_DIR_REL.as_posix()}/{query.manifest} [{query.alias}]: "
            f"{op} group={api_group} resource={query.resource!r} namespaces={ns_desc} "
            f"has no matching bound rule in {LULA_CRON_REL.as_posix()}"
        )

    if uncovered:
        raise RbacParityError(
            f"Lula RBAC parity check failed ({len(uncovered)} uncovered resource-rule(s)):\n"
            + "\n".join(uncovered)
        )

    return RbacParityReport(
        manifests_checked=manifests,
        queries_checked=tuple(queries),
        bound_rules_count=len(rules),
        resolved_namespace=resolved_ns,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify every in-cluster Lula kubernetes-spec resource-rule has "
            "matching ClusterRole/Role permissions in infra/modules/lula_cron/."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Repository root path (defaults to repo root).",
    )
    parser.add_argument(
        "--region",
        default="ALL",
        choices=sorted(MIN_EXECUTED_K8S_RULES_BY_REGION),
        help="Deployment region scope (ALL checks repo-wide shared RBAC parity).",
    )
    parser.add_argument(
        "--no-floors",
        action="store_true",
        help="Disable corpus-size floors (for synthetic unit-test fixtures).",
    )
    args = parser.parse_args(argv)

    try:
        report = verify_lula_rbac_parity(
            args.repo_root.resolve(),
            enforce_floors=not args.no_floors,
            region=args.region,
        )
    except RbacParityError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: verified {len(report.queries_checked)} Kubernetes resource-rule(s) "
        f"across {len(report.manifests_checked)} in-cluster Lula manifest(s) against "
        f"{report.bound_rules_count} bound RBAC rule(s) in infra/modules/lula_cron "
        f"(namespace={report.resolved_namespace})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
