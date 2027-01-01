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
"""Deterministic census validator and markdown renderer for OSCAL evidence claims.

Implements PR-9 Check 4 ("OSCAL census diff"):
1. Extracts every structured control claim from the 7 OSCAL YAML artifacts under
   ``compliance/oscal/`` (Ring 1 SSPs + Ring 2 component definitions, STPA patch,
   and common-controls catalog) plus the ``SA11-SYSTEMIC`` synthetic rollup.
2. Verifies 1-to-1 completeness against ``compliance/oscal/evidence_claim_census.jsonl``
   (zero ungraded claims and zero orphaned census rows).
3. Verifies freshness: every entry's ``description_sha256`` and ``status_extracted``
   must match the live OSCAL YAML at HEAD.
4. Verifies schema invariants, prohibits legacy ``N-nn`` finding IDs, and resolves
   all repository file paths cited in ``cites`` and ``read_back.check`` against the
   working tree (or git history when revision-pinned as ``<sha>^:<path>``).
5. Renders ``docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md`` deterministically
   (``--render``) and verifies byte-for-byte parity (``--verify-rendered``).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_SCRIPT_REPO_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = _SCRIPT_REPO_ROOT
DEFAULT_OSCAL_DIR = REPO_ROOT / "compliance/oscal"
DEFAULT_CENSUS_PATH = DEFAULT_OSCAL_DIR / "evidence_claim_census.jsonl"
DEFAULT_REGISTER_PATH = REPO_ROOT / "docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md"


def _resolve_repo_file(
    repo_root: Path,
    rel_path: str,
    resolve_cache: dict[str, Path] | None = None,
) -> Path:
    """Resolve a repo-relative path via disk or D3 catalog package ownership."""
    if resolve_cache is not None and rel_path in resolve_cache:
        return resolve_cache[rel_path]
    direct = repo_root / rel_path
    if direct.exists():
        resolved = direct
    else:
        if str(_SCRIPT_REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(_SCRIPT_REPO_ROOT))
        from src.gateway.governance.jurisdiction.catalog import (
            JurisdictionCatalogError,
            resolve_logical_artifact,
        )

        try:
            resolved = resolve_logical_artifact(
                rel_path,
                repo_root=repo_root,
                allow_source_package_fallback=True,
                allow_in_tree_fallback=True,
                allow_absent_catalog_for_explicit_root=True,
            )
        except JurisdictionCatalogError:
            resolved = direct
    if resolve_cache is not None:
        resolve_cache[rel_path] = resolved
    return resolved


def _iter_oscal_yaml_files(oscal_dir: Path) -> list[tuple[str, Path]]:
    """Yield ``(rel_to_oscal_dir, physical_path)`` across in-tree and package OSCAL YAMLs."""
    resolved = oscal_dir.resolve()
    if resolved.name == "oscal" and resolved.parent.name == "compliance":
        repo_root = resolved.parent.parent
        if str(_SCRIPT_REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(_SCRIPT_REPO_ROOT))
        from src.gateway.governance.jurisdiction.catalog import (
            JurisdictionCatalogError,
            iter_resolved_artifacts,
        )

        try:
            discovered = iter_resolved_artifacts(
                "compliance/oscal",
                filename_glob="*.yaml",
                recursive=True,
                repo_root=repo_root,
                allow_source_package_fallback=True,
                allow_absent_catalog_for_explicit_root=True,
            )
            return [
                (logical.removeprefix("compliance/oscal/"), phys)
                for logical, phys in discovered
            ]
        except JurisdictionCatalogError:
            raise
    if not oscal_dir.is_dir():
        return []
    return [
        (path.relative_to(oscal_dir).as_posix(), path)
        for path in sorted(oscal_dir.rglob("*.yaml"))
    ]


RING1_FILES = {
    "system-security-plan.yaml",
    "system-security-plan-eu-ecb.yaml",
    "system-security-plan-apac-mas.yaml",
}

VALID_VERDICTS = {
    "HOLDS",
    "WEAKER",
    "NOT_IN_FORCE",
    "INHERITED",
    "ROLLUP",
    "NOT_A_CLAIM",
}
VALID_DISPOSITIONS = {
    "holds",
    "restate",
    "fix",
    "reopen",
    "n/a",
}
VALID_CUSTODY_GRADES = {
    "PLANE",
    "CONFIG",
    "GOV_WRITABLE",
    "UNKNOWN",
    "PROVIDER",
    "n/a",
    None,
}
VALID_READ_BACK_GRADES = {"OBSERVES", "PRESENCE", "NONE", "n/a", None}
VALID_LIFETIME_GRADES = {"OUTLIVES", "REPO", "SHORTER", "UNKNOWN", "n/a", None}

# Meta-schema and gate-hygiene tests validate static YAML/JSON/markdown shapes,
# never runtime control effectiveness, and cannot back a HOLDS control claim (POAM-2026-235).
META_SCHEMA_TEST_FILES: frozenset[str] = frozenset(
    {
        "tests/test_lula_v0160_schema.py",
        "tests/unit/test_lula_description_parity.py",
        "tests/unit/test_lula_selector_parity.py",
        "tests/unit/test_lula_rating_breakdown.py",
        "tests/test_ci_gate_effectiveness.py",
        "tests/test_check_oscal_claim_census.py",
        "tests/test_check_poam_lula_divergence.py",
        "tests/test_check_doc_references.py",
        "tests/unit/test_check_gate_w_freshness.py",
    }
)

ANCHOR_REQUIRED_CODE_PATHS: tuple[str, ...] = (
    "src/compliance_bridge/metrics.py",
    "src/compliance_bridge/aarm_mapper.py",
    "src/compliance_bridge/sla_monitor.py",
)
MIN_CODE_ANCHORED_ROWS = 10

LEGACY_N_FINDING_RE = re.compile(r"\bN-\d+\b")
PINNED_CITE_PATH_RE = re.compile(
    r"^(?P<rev>[0-9a-f]{7,40}\^?):(?P<path>(?:src|infra|tests|compliance|deployment|scripts|config|docs|\.github|packages|proof)/[^\s:#();,]+)"
)
CITED_REPO_PATH_RE = re.compile(
    r"^((?:src|infra|tests|compliance|deployment|scripts|config|docs|\.github|packages|proof)/[^\s:#();,]+)"
)
PINNED_READ_BACK_REPO_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])(?P<rev>[0-9a-f]{7,40}\^?):(?P<path>(?:src|infra|tests|compliance|deployment|scripts|config|docs|\.github|packages|proof)/(?:[A-Za-z0-9_./-]+/)?(?:Dockerfile(?![.A-Za-z0-9_-])|Makefile(?![.A-Za-z0-9_-])|[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+))(?::L?\d+(?:[-,L\d]+)?|#[A-Za-z0-9_.:/-]+)?"
)
READ_BACK_REPO_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])((?:src|infra|tests|compliance|deployment|scripts|config|docs|\.github|packages|proof)/(?:[A-Za-z0-9_./-]+/)?(?:Dockerfile(?![.A-Za-z0-9_-])|Makefile(?![.A-Za-z0-9_-])|[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+))"
)
PROSE_PATH_LINE_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])((?:src|infra|tests|compliance|deployment|scripts|config|docs|\.github|packages|proof)/(?:[A-Za-z0-9_./-]+/)?(?:Dockerfile(?![.A-Za-z0-9_-])|Makefile(?![.A-Za-z0-9_-])|[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+))(?::(L?\d+(?:-(?:L?\d+))?(?:,(?:L?\d+(?:-(?:L?\d+))?))*))?"
)
SYMBOL_QUAL_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])((?:src|tests|scripts|packages|proof)/[A-Za-z0-9_./-]+\.py)::([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?)"
)
TEST_FN_IDENT_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])(test_[a-z0-9_]{4,})(?!\.py\b)(?![A-Za-z0-9_])"
)
DIRECT_FALLBACK_PROSE_RE = re.compile(
    r"(?:\b_DevSigner\b|\bLocalEd25519\w*\b|\bhmac_fallback\b|CAGE_SEAL_STRICT_MODE\s*=\s*['\"]?false['\"]?)",
    re.IGNORECASE,
)
NON_STRICT_SEAL_ENV_RE = re.compile(
    r"""(?:(?:setenv|setdefault)\(\s*["']CAGE_SEAL_STRICT_MODE["']\s*,\s*["']false["']\s*\)|environ\s*\[\s*["']CAGE_SEAL_STRICT_MODE["']\s*\]\s*=\s*["']false["']|["']CAGE_SEAL_STRICT_MODE["']\s*:\s*["']false["'])""",
    re.IGNORECASE,
)
SOFTWARE_SIGNER_FALLBACK_RE = re.compile(
    r"\b(?:SoftwareEd25519Provider|is_software_fallback)\b"
)


@dataclass(frozen=True)
class EvidenceStoreProvenance:
    """Authoritative custody and retention provenance for an evidence/telemetry store."""

    store_id: str
    label: str
    storage_custody: str
    content_custody: str
    retention: str
    writer_and_credential: str
    forgery_or_suppression_surface: str
    retention_and_integrity_detail: str
    cited_for: str


EVIDENCE_STORE_PROVENANCE: tuple[EvidenceStoreProvenance, ...] = (
    EvidenceStoreProvenance(
        store_id="evidence_stream_worm",
        label="**Evidence stream -> bridge -> WORM** (`evidence_stream_worm`)",
        storage_custody="PLANE",
        content_custody="PLANE",
        retention="2555d (prod) / 1d (staging)",
        writer_and_credential=(
            "Gateway appends unsigned records to IAM-authenticated Valkey (DB 1); "
            "bridge re-verifies chain, signs **one `cage-evidence-batch/2` attestation "
            "per batch** stamping `deployment_posture` (`compliance-evidence`, `F-90`; "
            "pre-stamping `cage-evidence-batch/1` qualified as `unstamped_v1`), and writes WORM"
        ),
        forgery_or_suppression_surface=(
            "Governance-plane identities; a node compromise (`F-72`); on staging before "
            "`PR-10`, documented teardown (`F-94`) and workload CMEK key (`F-97`)"
        ),
        retention_and_integrity_detail=(
            "Locked `2555 d` (prod) or `1 d` (staging). Staging objects are deleted at "
            "teardown until `PR-10` (`R-10`). Unkeyed hash until bridge batch signature"
        ),
        cited_for="`AU-2`, `AU-9`, `AU-10`, `AU-12` evidence-of-execution",
    ),
    EvidenceStoreProvenance(
        store_id="langfuse_app",
        label="**Langfuse application project** (`langfuse_app`)",
        storage_custody="PLANE",
        content_custody="GOV_WRITABLE",
        retention="2555d (prod) / 1d (staging)",
        writer_and_credential=(
            "Gateway and advisor share one key pair (`advisor-secrets`, `F-84` until `PR-5`)"
        ),
        forgery_or_suppression_surface=(
            "Governed advisor can write (`GOV_WRITABLE`) and feed causal world-model "
            "inputs (`F-92`); any key holder can delete from the ClickHouse query plane"
        ),
        retention_and_integrity_detail=(
            "Raw events locked `2555 d` (prod) / `1 d` (staging); `langfuse_event_upload` "
            "bucket lacks CMEK and versioning (`F-105`)"
        ),
        cited_for="SSP `AU-2` and `AU-12` decision-time (reclassified to telemetry in `PR-7c`)",
    ),
    EvidenceStoreProvenance(
        store_id="langfuse_compliance",
        label="**Langfuse compliance project** (`langfuse_compliance`)",
        storage_custody="PLANE",
        content_custody="PLANE",
        retention="query-plane",
        writer_and_credential="Bridge audit workflow with dedicated keys (`POAM-019` guard)",
        forgery_or_suppression_surface="Compliance bridge",
        retention_and_integrity_detail=(
            "Query plane for Lula ingest findings (`audit_workflow.py`); per-control `safety_rate` "
            "in `metrics.py` reads the `evidence_stream_worm` / Valkey DB 1 custody chain rather "
            "than Langfuse trace outcomes (`POAM-2026-234`, `POAM-2026-235`)"
        ),
        cited_for="`AU-9` isolation",
    ),
    EvidenceStoreProvenance(
        store_id="container_stdout",
        label="**Container stdout** (`container_stdout`)",
        storage_custody="PROVIDER",
        content_custody="GOV_WRITABLE",
        retention="30d",
        writer_and_credential="Each container, through the GKE node logging agent",
        forgery_or_suppression_surface="Each container, for its own stream",
        retention_and_integrity_detail="Cloud Logging `_Default`, `30 d` (`F-88`)",
        cited_for="Operational debugging only",
    ),
    EvidenceStoreProvenance(
        store_id="gmp_monarch",
        label="**GMP / Monarch metrics** (`gmp_monarch`)",
        storage_custody="PLANE",
        content_custody="GOV_WRITABLE",
        retention="24m",
        writer_and_credential=(
            "Google Managed Prometheus scrapes gateway `:9090/metrics` via Terraform "
            "`PodMonitoring/gateway-metrics` (`#664`); metric values are pod-emitted"
        ),
        forgery_or_suppression_surface=(
            "`PLANE` Managed Prometheus TSDB storage; scraped pod controls counter/gauge "
            "content (`GOV_WRITABLE` for compromised target pod)"
        ),
        retention_and_integrity_detail=(
            "Google Cloud Managed Service for Prometheus (`24m` / 24-month TSDB retention)"
        ),
        cited_for="SSP `AU-12` operational safety & custody counters",
    ),
    EvidenceStoreProvenance(
        store_id="actuator_receipts",
        label="**Actuator receipts** (`actuator_receipts`)",
        storage_custody="PLANE",
        content_custody="PROVIDER",
        retention="chain-bound",
        writer_and_credential="Partner asymmetric key, verified out-of-band by `kid`",
        forgery_or_suppression_surface="Partner signing key",
        retention_and_integrity_detail="Bound into the gateway `cage:evidence:stream` hash chain",
        cited_for="`no_direct_bind`",
    ),
    EvidenceStoreProvenance(
        store_id="reconciler_state",
        label="**Reconciler** (`reconciler_state`)",
        storage_custody="PLANE",
        content_custody="PLANE",
        retention="300s TTL",
        writer_and_credential=(
            "`reconciliation-worker` (`#664` in Terraform); custodian defaults to "
            "`_DefaultSimulatedProvider` unless non-simulated ledger wired"
        ),
        forgery_or_suppression_surface="Reconciler GSA (`reconciler-snapshot` KMS key)",
        retention_and_integrity_detail=(
            "Redis 300 s TTL; discrepancy fences are not hash-chained on DB 1 until `§11b` (`F-86`)"
        ),
        cited_for="`CA-7` / `SI-10` (`POAM-2026-096`)",
    ),
    EvidenceStoreProvenance(
        store_id="dataplane_v2_logs",
        label="**Dataplane V2 policy logs** (`dataplane_v2_logs`, planned `PR-7b`)",
        storage_custody="PROVIDER",
        content_custody="PLANE",
        retention="30d",
        writer_and_credential="Node datapath (`k8s_node`)",
        forgery_or_suppression_surface=(
            "Node compromise; drops logs above `500 conn/s` per node (`F-87`)"
        ),
        retention_and_integrity_detail="Cloud Logging `_Default`, `30 d`",
        cited_for="`SC-7` (`D-195-4`, `R-5`)",
    ),
    EvidenceStoreProvenance(
        store_id="vpc_firewall_nat_logs",
        label="**VPC firewall and Cloud NAT logs** (`vpc_firewall_nat_logs`, inert until `PR-2`)",
        storage_custody="PROVIDER",
        content_custody="PROVIDER",
        retention="30d",
        writer_and_credential="Google VPC network (`cage-vpc-staging`, `F-01`, `F-87`)",
        forgery_or_suppression_surface=(
            "Project network admins (`SetIamPolicy` / Admin Activity records changes)"
        ),
        retention_and_integrity_detail="Cloud Logging `_Default`, `30 d`",
        cited_for="`SC-7` egress corroboration (`R-5`)",
    ),
    EvidenceStoreProvenance(
        store_id="cloud_audit_admin_activity",
        label="**Cloud Audit Logs — Admin Activity** (`cloud_audit_admin_activity`)",
        storage_custody="PROVIDER",
        content_custody="PROVIDER",
        retention="400d",
        writer_and_credential="Google Cloud control plane",
        forgery_or_suppression_surface="Cannot be disabled by project owners",
        retention_and_integrity_detail="`_Required`, `400 d`; not exported until `R-4` (`F-88`)",
        cited_for="Control-plane mutation audit",
    ),
    EvidenceStoreProvenance(
        store_id="cloud_audit_kms_data_access",
        label="**Cloud Audit Logs — KMS Data Access (`AsymmetricSign`)** (`cloud_audit_kms_data_access`, `AS-6`)",
        storage_custody="PROVIDER",
        content_custody="PROVIDER",
        retention="30d",
        writer_and_credential="Google Cloud KMS",
        forgery_or_suppression_surface=(
            "Disabled by default (`F-83`, `F-96`); holders of `setIamPolicy` can turn off "
            "(Admin Activity records it, `F-89`)"
        ),
        retention_and_integrity_detail=(
            "`_Default`, `30 d` unless exported to `PR-10` locked log bucket (`R-4`)"
        ),
        cited_for="`AS-6` / `R-4` Q2 governor corroboration",
    ),
    EvidenceStoreProvenance(
        store_id="infra_events",
        label="**INFRA events (`/v1/infra/events`)** (`infra_events`)",
        storage_custody="PROVIDER",
        content_custody="GOV_WRITABLE",
        retention="30d",
        writer_and_credential=(
            "Any holder of shared `CAGE_INTERNAL_TOKEN`, including the advisor (`advisor-secrets`, `F-85`)"
        ),
        forgery_or_suppression_surface=(
            "Governed advisor (`GOV_WRITABLE`) until `§11a` (`R-3`) enforces mesh identity "
            "and full-payload hash"
        ),
        retention_and_integrity_detail=(
            "After `#667` retired ClickHouse `cage_evidence`, `src/compliance_bridge/main.py:765` "
            "logs unchained JSON to container stdout (`Cloud Logging _Default`, `30 d`); "
            "`record_hash` excludes payload until `§11a` (`F-85`)"
        ),
        cited_for="`AU-2`, `SI-7` (`POAM-021`)",
    ),
)


def status_of(node: dict[str, Any]) -> str | None:
    """Extract the OSCAL implementation-status state from a requirement or by-component."""
    st = node.get("implementation-status")
    if isinstance(st, dict) and st.get("state"):
        return str(st["state"])
    for prop in node.get("props", []) or []:
        if isinstance(prop, dict) and prop.get("name") in (
            "implementation-status",
            "implementation_status",
        ):
            return str(prop.get("value"))
    return None


def links_of(node: dict[str, Any]) -> list[str]:
    """Return href strings from an OSCAL node's links array."""
    return [
        str(link.get("href", ""))
        for link in node.get("links", []) or []
        if isinstance(link, dict)
    ]


def text_of(node: dict[str, Any], *, include_remarks: bool = False) -> str:
    """Return normalized description, statements, and non-status props text.

    OSCAL 1.0.4 forbids ``description`` on SSP ``implemented-requirement`` nodes,
    so ``include_remarks=True`` falls back to ``remarks`` when ``description`` is
    absent while keeping all component-definition hashes unchanged.
    """
    raw_desc = node.get("description")
    if not raw_desc and include_remarks:
        raw_desc = node.get("remarks")
    parts = [str(raw_desc or "")]
    for st in node.get("statements", []) or []:
        if isinstance(st, dict):
            parts.append(str(st.get("description", "") or ""))
    for prop in node.get("props", []) or []:
        if isinstance(prop, dict) and prop.get("name") not in (
            "implementation-status",
        ):
            pname = prop.get("name")
            pval = prop.get("value")
            parts.append(f"[{pname}={pval}]")
    return " ".join(" ".join(p.split()) for p in parts if p)


def compute_description_sha256(text: str, links: list[str]) -> str:
    """Compute canonical SHA-256 over normalized claim text and link hrefs."""
    norm = " ".join((text + " " + " ".join(links)).split())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _ssp_components(doc: dict[str, Any]) -> dict[str, str]:
    ssp = doc.get("system-security-plan", {})
    comps = (ssp.get("system-implementation", {}) or {}).get("components", []) or []
    return {
        str(c.get("uuid")): str(c.get("title", ""))
        for c in comps
        if isinstance(c, dict) and c.get("uuid")
    }


def extract_ssp(
    path: Path, doc: dict[str, Any], *, rel_file: str | None = None
) -> list[dict[str, Any]]:
    """Extract requirement and by-component claims from a Ring-1 SSP YAML document."""
    out: list[dict[str, Any]] = []
    file_name = Path(rel_file).name if rel_file else path.name
    titles = _ssp_components(doc)
    ci = doc["system-security-plan"].get("control-implementation", {}) or {}
    for req in ci.get("implemented-requirements", []) or []:
        cid = req.get("control-id")
        rstat = status_of(req)
        ruuid = req.get("uuid")
        rtext = text_of(req, include_remarks=True)
        rlinks = links_of(req)
        out.append(
            {
                "ring": 1,
                "file": file_name,
                "id": f"{file_name}#{ruuid}",
                "level": "requirement",
                "control": cid,
                "component": "",
                "status": rstat,
                "text": rtext,
                "links": rlinks,
                "description_sha256": compute_description_sha256(rtext, rlinks),
            }
        )
        containers = [req] + [
            s for s in req.get("statements", []) or [] if isinstance(s, dict)
        ]
        for cont in containers:
            for bc in cont.get("by-components", []) or []:
                bcuuid = bc.get("uuid")
                comp_uuid = str(bc.get("component-uuid", ""))
                btext = text_of(bc)
                blinks = links_of(bc)
                out.append(
                    {
                        "ring": 1,
                        "file": file_name,
                        "id": f"{file_name}#{bcuuid}",
                        "level": "by-component",
                        "control": cid,
                        "component": titles.get(comp_uuid, comp_uuid),
                        "status": status_of(bc) or rstat,
                        "text": btext,
                        "links": blinks,
                        "description_sha256": compute_description_sha256(btext, blinks),
                    }
                )
    return out


def extract_generic(
    path: Path, doc: object, *, rel_file: str | None = None
) -> list[dict[str, Any]]:
    """Extract control-bearing entries from a Ring-2 OSCAL YAML document."""
    out: list[dict[str, Any]] = []
    file_key = rel_file or path.name

    def walk(node: object, comp: str, trail: str) -> None:
        if isinstance(node, dict):
            here = (
                str(node.get("title") or "")
                if "control-implementations" in node
                else comp
            )
            if "control-id" in node and (
                "description" in node
                or "statements" in node
                or (file_key == "stpa_compiler_ssp_patch.yaml" and "remarks" in node)
            ):
                uid = node.get("uuid") or f"path:{trail}"
                ntext = text_of(
                    node,
                    include_remarks=(file_key == "stpa_compiler_ssp_patch.yaml"),
                )
                nlinks = links_of(node)
                out.append(
                    {
                        "ring": 2,
                        "file": file_key,
                        "id": f"{file_key}#{uid}",
                        "level": "entry",
                        "control": node.get("control-id"),
                        "component": here or "",
                        "status": status_of(node),
                        "text": ntext,
                        "links": nlinks,
                        "description_sha256": compute_description_sha256(ntext, nlinks),
                    }
                )
            for k, v in node.items():
                walk(v, here or comp, f"{trail}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, comp, f"{trail}[{i}]")

    walk(doc, "", "")
    return out


def validate_oscal_structure(oscal_dir: Path = DEFAULT_OSCAL_DIR) -> list[str]:
    """Validate structural invariants on OSCAL YAML documents under *oscal_dir*."""
    errors: list[str] = []
    if not oscal_dir.is_dir():
        return errors
    for rel_file, path in _iter_oscal_yaml_files(oscal_dir):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            continue
        cd = doc.get("component-definition")
        if isinstance(cd, dict):
            for c_idx, comp in enumerate(cd.get("components") or []):
                if not isinstance(comp, dict):
                    continue
                comp_title = (
                    comp.get("title") or comp.get("uuid") or f"components[{c_idx}]"
                )
                for ci_idx, ci in enumerate(comp.get("control-implementations") or []):
                    if not isinstance(ci, dict):
                        continue
                    if "type" in ci or "control-implementations" in ci:
                        nested_title = (
                            ci.get("title") or ci.get("uuid") or f"index {ci_idx}"
                        )
                        errors.append(
                            f"{rel_file}: component {nested_title!r} is nested inside "
                            f"{comp_title!r}.control-implementations[{ci_idx}] instead of top-level 'components:'"
                        )
    return errors


def extract_all_oscal_claims(
    oscal_dir: Path = DEFAULT_OSCAL_DIR,
) -> dict[str, dict[str, Any]]:
    """Extract all structured claims across ``oscal_dir/**/*.yaml`` keyed by ``<rel_file>#<uuid>``."""
    extracted: dict[str, dict[str, Any]] = {}
    for rel_file, path in _iter_oscal_yaml_files(oscal_dir):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            continue
        rows = (
            extract_ssp(path, doc, rel_file=rel_file)
            if rel_file in RING1_FILES
            else extract_generic(path, doc, rel_file=rel_file)
        )
        for row in rows:
            extracted[row["id"]] = row
    return extracted


def load_census(census_path: Path = DEFAULT_CENSUS_PATH) -> list[dict[str, Any]]:
    """Load census rows from a JSONL file."""
    return [
        json.loads(line)
        for line in census_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _pinned_path_exists_in_git(
    rev: str,
    rel_path: str,
    repo_root: Path,
    *,
    pin_cache: dict[tuple[str, str], bool] | None = None,
    ancestor_cache: dict[str, bool] | None = None,
) -> bool:
    """Verify a revision-pinned ``<sha>^:<path>`` citation resolves on an ancestor of HEAD."""
    key = (rev, rel_path)
    if pin_cache is not None and key in pin_cache:
        return pin_cache[key]
    base_rev = rev.rstrip("^")
    if ancestor_cache is not None and base_rev in ancestor_cache:
        is_anc = ancestor_cache[base_rev]
    else:
        anc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", base_rev, "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        is_anc = anc.returncode == 0
        if ancestor_cache is not None:
            ancestor_cache[base_rev] = is_anc
    if not is_anc:
        if pin_cache is not None:
            pin_cache[key] = False
        return False
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{rev}:{rel_path}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    ok = proc.returncode == 0
    if pin_cache is not None:
        pin_cache[key] = ok
    return ok


def _discover_test_functions(repo_root: Path) -> set[str]:
    """Return all ``def test_*`` / ``async def test_*`` symbol names across test trees."""
    found: set[str] = set()
    for sub in ("tests", "packages"):
        root = repo_root / sub
        if not root.is_dir():
            continue
        for py_path in root.rglob("*.py"):
            try:
                tree = ast.parse(
                    py_path.read_text(encoding="utf-8", errors="replace"),
                    filename=str(py_path),
                )
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                    node.name.startswith("test_")
                ):
                    found.add(node.name)
    return found


def _line_count(path: Path, cache: dict[Path, int]) -> int:
    """Return 1-based total line count of *path*, cached per validation run."""
    if path not in cache:
        cache[path] = len(
            path.read_text(encoding="utf-8", errors="replace").splitlines()
        )
    return cache[path]


def _ast_symbol_slice(
    path: Path,
    symbol: str,
    parsed_cache: dict[Path, tuple[ast.Module, list[str]] | None] | None = None,
) -> str | None:
    """Return source slice of *symbol* (``name`` or ``Class::method`` / ``Class.method``) in *path*."""
    if parsed_cache is not None and path in parsed_cache:
        cached = parsed_cache[path]
        if cached is None:
            return None
        tree, lines = cached
    else:
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError):
            if parsed_cache is not None:
                parsed_cache[path] = None
            return None
        lines = source.splitlines()
        if parsed_cache is not None:
            parsed_cache[path] = (tree, lines)
    normalized = symbol.replace("::", ".")
    parts = normalized.split(".")

    def _slice_node(node: ast.AST) -> str:
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno)
        return "\n".join(lines[max(0, lineno - 1) : end_lineno])

    if len(parts) == 1:
        target = parts[0]
        for node in tree.body:
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.name == target
            ):
                return _slice_node(node)
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id == target:
                        return _slice_node(node)
            if (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == target
            ):
                return _slice_node(node)
        return None

    if len(parts) == 2:
        cls_name, attr_name = parts
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for child in node.body:
                    if (
                        isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and child.name == attr_name
                    ):
                        return _slice_node(child)
    return None


def _validate_line_spec(
    idx: int,
    rid: str,
    field_label: str,
    rel_path: str,
    line_spec: str,
    total_lines: int,
    errors: list[str],
) -> None:
    """Verify every ``L?<start>(-L?<end>)?`` segment in *line_spec* lies within ``[1, total_lines]``."""
    for seg in line_spec.split(","):
        bounds = [p.lstrip("L") for p in seg.split("-") if p]
        if not bounds or not all(b.isdigit() for b in bounds):
            continue
        nums = [int(b) for b in bounds]
        if len(nums) == 2 and nums[0] > nums[1]:
            errors.append(
                f"Row {idx} ({rid}): inverted line range in {field_label}: "
                f"{rel_path}:{line_spec}"
            )
            return
        for ln in nums:
            if ln < 1 or ln > total_lines:
                errors.append(
                    f"Row {idx} ({rid}): out-of-bounds line citation in {field_label}: "
                    f"{rel_path}:{line_spec} (line {ln} exceeds {total_lines} lines)"
                )
                return


def _validate_code_anchors(
    idx: int,
    rid: str,
    row: dict[str, Any],
    repo_root: Path,
    errors: list[str],
    resolve_cache: dict[str, Path] | None = None,
    parsed_cache: dict[Path, tuple[ast.Module, list[str]] | None] | None = None,
) -> bool:
    """Validate structural ``code_anchors`` on *row*; return True if >=1 anchor was checked."""
    anchors = row.get("code_anchors")
    if anchors is None:
        return False
    if not isinstance(anchors, list) or not anchors:
        errors.append(
            f"Row {idx} ({rid}): 'code_anchors' must be a non-empty list when present"
        )
        return False

    valid_any = False
    for a_idx, anchor in enumerate(anchors):
        if not isinstance(anchor, dict):
            errors.append(f"Row {idx} ({rid}): code_anchors[{a_idx}] must be an object")
            continue
        rel_path = anchor.get("path")
        if not isinstance(rel_path, str) or not rel_path.strip():
            errors.append(
                f"Row {idx} ({rid}): code_anchors[{a_idx}] missing non-empty 'path'"
            )
            continue
        full_path = _resolve_repo_file(repo_root, rel_path, resolve_cache)
        if not full_path.is_file():
            errors.append(
                f"Row {idx} ({rid}): code_anchor path does not exist: {rel_path}"
            )
            continue

        symbol = anchor.get("symbol")
        if symbol is not None:
            if not isinstance(symbol, str) or not symbol.strip():
                errors.append(
                    f"Row {idx} ({rid}): code_anchors[{a_idx}] 'symbol' must be a non-empty string"
                )
                continue
            target_text = _ast_symbol_slice(full_path, symbol, parsed_cache)
            if target_text is None:
                errors.append(
                    f"Row {idx} ({rid}): code_anchor symbol does not exist: {rel_path}::{symbol}"
                )
                continue
        else:
            target_text = full_path.read_text(encoding="utf-8", errors="replace")

        must_contain = anchor.get("must_contain") or []
        must_not_contain = anchor.get("must_not_contain") or []
        if not isinstance(must_contain, list) or not isinstance(must_not_contain, list):
            errors.append(
                f"Row {idx} ({rid}): code_anchors[{a_idx}] must_contain/must_not_contain must be lists"
            )
            continue
        if symbol is None and not must_contain and not must_not_contain:
            errors.append(
                f"Row {idx} ({rid}): code_anchors[{a_idx}] on {rel_path} must declare symbol, must_contain, or must_not_contain"
            )
            continue

        for needle in must_contain:
            if not isinstance(needle, str) or needle not in target_text:
                errors.append(
                    f"Row {idx} ({rid}): code_anchor drift on {rel_path}"
                    f"{f'::{symbol}' if symbol else ''}: missing required snippet {needle!r}"
                )
        for forbidden in must_not_contain:
            if isinstance(forbidden, str) and forbidden in target_text:
                errors.append(
                    f"Row {idx} ({rid}): code_anchor drift on {rel_path}"
                    f"{f'::{symbol}' if symbol else ''}: found forbidden snippet {forbidden!r}"
                )
        valid_any = True
    return valid_any


def validate_census(
    census_rows: list[dict[str, Any]],
    extracted: dict[str, dict[str, Any]],
    repo_root: Path = REPO_ROOT,
    oscal_dir: Path | None = None,
) -> list[str]:
    """Validate completeness, freshness, schema, finding IDs, line bounds, and code anchors."""
    effective_oscal_dir = oscal_dir or (repo_root / "compliance/oscal")
    errors: list[str] = validate_oscal_structure(effective_oscal_dir)
    by_id: dict[str, dict[str, Any]] = {}
    line_cache: dict[Path, int] = {}
    resolve_cache: dict[str, Path] = {}
    pin_cache: dict[tuple[str, str], bool] = {}
    ancestor_cache: dict[str, bool] = {}
    parsed_cache: dict[Path, tuple[ast.Module, list[str]] | None] = {}
    test_fn_cache: set[str] | None = None
    anchored_row_count = 0

    for idx, row in enumerate(census_rows, 1):
        rid = row.get("id")
        if not rid or not isinstance(rid, str):
            errors.append(f"Row {idx}: missing string 'id'")
            continue
        if rid in by_id:
            errors.append(f"Row {idx} ({rid}): duplicate census id")
        by_id[rid] = row

        raw_row = json.dumps(row, ensure_ascii=False)
        legacy_n = LEGACY_N_FINDING_RE.findall(raw_row)
        if legacy_n:
            errors.append(
                f"Row {idx} ({rid}): un-renumbered legacy finding ID(s) {sorted(set(legacy_n))}"
            )

        verdict = row.get("verdict")
        if verdict not in VALID_VERDICTS:
            errors.append(f"Row {idx} ({rid}): invalid verdict {verdict!r}")

        disp = row.get("disposition") or "n/a"
        if disp not in VALID_DISPOSITIONS:
            errors.append(f"Row {idx} ({rid}): invalid disposition {disp!r}")

        custody = row.get("custody")
        c_grade = custody.get("grade") if isinstance(custody, dict) else custody
        if c_grade not in VALID_CUSTODY_GRADES:
            errors.append(f"Row {idx} ({rid}): invalid custody grade {c_grade!r}")

        read_back = row.get("read_back")
        rb_grade = read_back.get("grade") if isinstance(read_back, dict) else read_back
        if rb_grade not in VALID_READ_BACK_GRADES:
            errors.append(f"Row {idx} ({rid}): invalid read_back grade {rb_grade!r}")

        lifetime = row.get("lifetime")
        lt_grade = lifetime.get("grade") if isinstance(lifetime, dict) else lifetime
        if lt_grade not in VALID_LIFETIME_GRADES:
            errors.append(f"Row {idx} ({rid}): invalid lifetime grade {lt_grade!r}")

        paths_missing_blob = " ".join(str(x) for x in (row.get("paths_missing") or []))

        for cite in row.get("cites") or []:
            for part in str(cite).split(";"):
                segment = part.strip()
                mp = PINNED_CITE_PATH_RE.match(segment)
                if mp:
                    rev = mp.group("rev")
                    rel_path = mp.group("path").rstrip(".,;")
                    if not _pinned_path_exists_in_git(
                        rev,
                        rel_path,
                        repo_root,
                        pin_cache=pin_cache,
                        ancestor_cache=ancestor_cache,
                    ):
                        errors.append(
                            f"Row {idx} ({rid}): pinned repository path does not resolve in git: {rev}:{rel_path}"
                        )
                    continue
                m = CITED_REPO_PATH_RE.match(segment)
                if m:
                    rel_path = m.group(1).rstrip(".,;")
                    if not _resolve_repo_file(
                        repo_root, rel_path, resolve_cache
                    ).exists():
                        errors.append(
                            f"Row {idx} ({rid}): cited repository path does not exist: {rel_path}"
                        )

        rb_check = read_back.get("check", "") if isinstance(read_back, dict) else ""
        if verdict == "HOLDS":
            holds_rb_blob = " ".join(
                [str(rb_check)] + [str(x) for x in (row.get("evidence_named") or [])]
            )
            for meta_test in sorted(META_SCHEMA_TEST_FILES):
                if meta_test in holds_rb_blob:
                    errors.append(
                        f"Row {idx} ({rid}): HOLDS claim cannot rely on meta/schema test {meta_test!r}"
                    )

            fb_match = DIRECT_FALLBACK_PROSE_RE.search(holds_rb_blob)
            if fb_match:
                errors.append(
                    f"Row {idx} ({rid}): HOLDS claim cannot rely on fallback/dev signer marker {fb_match.group(0)!r}"
                )

            unpinned_holds_rb = PINNED_READ_BACK_REPO_PATH_RE.sub(" ", holds_rb_blob)
            cited_test_files: list[tuple[str, str]] = []
            seen_holds_paths: set[str] = set()
            has_non_test_kms_check = False
            for m_hp in READ_BACK_REPO_PATH_RE.finditer(unpinned_holds_rb):
                hp_rel = m_hp.group(1).rstrip(".,;")
                if hp_rel in seen_holds_paths:
                    continue
                seen_holds_paths.add(hp_rel)
                hp_full = _resolve_repo_file(repo_root, hp_rel, resolve_cache)
                if hp_rel.endswith((".tf", ".tftest.hcl")) and hp_full.is_file():
                    has_non_test_kms_check = True
                if (
                    hp_rel.endswith(".py")
                    and ("tests/" in hp_rel or Path(hp_rel).name.startswith("test_"))
                    and hp_full.is_file()
                ):
                    hp_text = hp_full.read_text(encoding="utf-8", errors="replace")
                    cited_test_files.append((hp_rel, hp_text))
                    if NON_STRICT_SEAL_ENV_RE.search(hp_text):
                        errors.append(
                            f"Row {idx} ({rid}): HOLDS claim relies on fallback-mode test suite "
                            f"{hp_rel!r} setting CAGE_SEAL_STRICT_MODE=false"
                        )

            ctrl_norm = str(row.get("control") or "").lower()
            if (
                ctrl_norm in {"sc-12", "sc-13"}
                and row.get("status_extracted") == "implemented"
                and cited_test_files
                and not has_non_test_kms_check
                and all(
                    SOFTWARE_SIGNER_FALLBACK_RE.search(txt)
                    for _, txt in cited_test_files
                )
            ):
                errors.append(
                    f"Row {idx} ({rid}): HOLDS implemented {ctrl_norm} claim relies solely on "
                    "software-fallback test signers without KMS/IaC verification"
                )

            if (repo_root / "tests").is_dir():
                oscal_text = str(extracted.get(rid, {}).get("text", "") or "")
                fn_sources = (
                    ("oscal.text", oscal_text),
                    ("claim", str(row.get("claim") or "")),
                    ("read_back.check", str(rb_check)),
                )
                for src_label, fn_blob in fn_sources:
                    for m_fn in TEST_FN_IDENT_RE.finditer(fn_blob):
                        fn_name = m_fn.group(1)
                        if fn_name in paths_missing_blob:
                            continue
                        if test_fn_cache is None:
                            test_fn_cache = _discover_test_functions(repo_root)
                        if fn_name not in test_fn_cache:
                            errors.append(
                                f"Row {idx} ({rid}): HOLDS {src_label} cites missing test function {fn_name!r}"
                            )

        prose_fields: list[tuple[str, str]] = [
            ("cites", " ; ".join(str(c) for c in (row.get("cites") or []))),
            ("read_back.check", str(rb_check)),
            (
                "read_back.note",
                str(read_back.get("note", "")) if isinstance(read_back, dict) else "",
            ),
            (
                "read_back.runs_in",
                str(read_back.get("runs_in", ""))
                if isinstance(read_back, dict)
                else "",
            ),
            (
                "custody.note",
                str(custody.get("note", "")) if isinstance(custody, dict) else "",
            ),
            (
                "lifetime.note",
                str(lifetime.get("note", "")) if isinstance(lifetime, dict) else "",
            ),
            (
                "w_binding.object",
                str(row["w_binding"].get("object", ""))
                if isinstance(row.get("w_binding"), dict)
                else "",
            ),
            ("notes", str(row.get("notes") or "")),
        ]
        if verdict == "HOLDS":
            for ev_item in row.get("evidence_named") or []:
                prose_fields.append(("evidence_named", str(ev_item)))

        for field_label, blob_str in prose_fields:
            if not blob_str:
                continue
            pinned_spans: list[tuple[int, int]] = []
            for mp_rb in PINNED_READ_BACK_REPO_PATH_RE.finditer(blob_str):
                pinned_spans.append((mp_rb.start(), mp_rb.end()))
                rev = mp_rb.group("rev")
                rel_path = mp_rb.group("path").rstrip(".,;")
                if not _pinned_path_exists_in_git(
                    rev,
                    rel_path,
                    repo_root,
                    pin_cache=pin_cache,
                    ancestor_cache=ancestor_cache,
                ):
                    errors.append(
                        f"Row {idx} ({rid}): pinned {field_label} repository path does not resolve in git: {rev}:{rel_path}"
                    )
            for m_pl in PROSE_PATH_LINE_RE.finditer(blob_str):
                if any(
                    ps <= m_pl.start() and m_pl.end() <= pe for ps, pe in pinned_spans
                ):
                    continue
                rel_path = m_pl.group(1).rstrip(".,;")
                if any(ch in rel_path for ch in ("<", ">", "{", "}", "*")):
                    continue
                if rel_path in paths_missing_blob:
                    continue
                full_p = _resolve_repo_file(repo_root, rel_path, resolve_cache)
                if not full_p.exists():
                    errors.append(
                        f"Row {idx} ({rid}): {field_label} repository path does not exist: {rel_path}"
                    )
                    continue
                line_spec = m_pl.group(2)
                if line_spec and full_p.is_file():
                    _validate_line_spec(
                        idx,
                        rid,
                        field_label,
                        rel_path,
                        line_spec,
                        _line_count(full_p, line_cache),
                        errors,
                    )

        symbol_sources = " ; ".join(
            [str(x) for x in (row.get("evidence_named") or [])]
            + [str(x) for x in (row.get("cites") or [])]
        )
        for m_sym in SYMBOL_QUAL_RE.finditer(symbol_sources):
            sym_path, sym_name = m_sym.group(1), m_sym.group(2)
            if (
                f"{sym_path}::{sym_name}" in paths_missing_blob
                or sym_path in paths_missing_blob
            ):
                continue
            full_sym_p = _resolve_repo_file(repo_root, sym_path, resolve_cache)
            if (
                full_sym_p.is_file()
                and _ast_symbol_slice(full_sym_p, sym_name, parsed_cache) is None
            ):
                errors.append(
                    f"Row {idx} ({rid}): cited Python symbol does not exist: {sym_path}::{sym_name}"
                )

        has_anchor = _validate_code_anchors(
            idx, rid, row, repo_root, errors, resolve_cache, parsed_cache
        )
        if has_anchor:
            anchored_row_count += 1
        elif len(census_rows) >= 100 and verdict in {"HOLDS", "WEAKER", "NOT_IN_FORCE"}:
            for req_code_path in ANCHOR_REQUIRED_CODE_PATHS:
                if req_code_path in raw_row and req_code_path not in paths_missing_blob:
                    errors.append(
                        f"Row {idx} ({rid}): references {req_code_path} without structural 'code_anchors' binding"
                    )
                    break

    if len(census_rows) >= 100 and anchored_row_count < MIN_CODE_ANCHORED_ROWS:
        errors.append(
            f"Census code_anchors floor breached: {anchored_row_count} anchored rows < {MIN_CODE_ANCHORED_ROWS}"
        )

    census_oscal_ids = set(by_id.keys()) - {"SA11-SYSTEMIC"}
    extracted_ids = set(extracted.keys())

    missing_from_census = sorted(extracted_ids - census_oscal_ids)
    for mid in missing_from_census:
        errors.append(f"Ungraded OSCAL claim missing from census: {mid}")

    orphaned_in_census = sorted(census_oscal_ids - extracted_ids)
    for oid in orphaned_in_census:
        errors.append(f"Orphaned census entry not present in OSCAL files: {oid}")

    sa11_rollup_hashes: list[str] = []
    for rid in sorted(census_oscal_ids & extracted_ids):
        row = by_id[rid]
        ext = extracted[rid]
        expected_sha = ext["description_sha256"]
        actual_sha = row.get("description_sha256")
        if actual_sha != expected_sha:
            errors.append(
                f"{rid}: description_sha256 drift (census={actual_sha}, oscal={expected_sha})"
            )
        expected_status = ext["status"]
        actual_status = row.get("status_extracted")
        if actual_status != expected_status:
            errors.append(
                f"{rid}: status drift (census={actual_status!r}, oscal={expected_status!r})"
            )
        if row.get("verdict") == "ROLLUP" and row.get("control") == "sa-11":
            sa11_rollup_hashes.append(f"{rid}:{expected_sha}")

    if "SA11-SYSTEMIC" not in by_id:
        errors.append("Missing required synthetic rollup entry: SA11-SYSTEMIC")
    else:
        expected_sa11_sha = hashlib.sha256(
            "\n".join(sorted(sa11_rollup_hashes)).encode("utf-8")
        ).hexdigest()
        actual_sa11_sha = by_id["SA11-SYSTEMIC"].get("description_sha256")
        if actual_sa11_sha != expected_sa11_sha:
            errors.append(
                f"SA11-SYSTEMIC: rollup description_sha256 drift "
                f"(census={actual_sa11_sha}, expected={expected_sa11_sha})"
            )

    return errors


def _esc(val: object, maxlen: int | None = None) -> str:
    if val is None:
        return "—"
    text = str(val).replace("|", "\\|").replace("\n", " ").strip()
    if maxlen and len(text) > maxlen:
        text = text[: maxlen - 1].rstrip() + "…"
    return text


def _grade_str(obj: object, maxlen: int = 80) -> str:
    if isinstance(obj, dict):
        grade = obj.get("grade", "—")
        note = obj.get("note") or obj.get("check") or ""
        return f"**`{grade}`**: {_esc(note, maxlen)}"
    return f"**`{_esc(obj, maxlen)}`**"


def _wb_str(obj: object, maxlen: int = 55) -> str:
    if isinstance(obj, dict):
        val = obj.get("value", False)
        note = obj.get("object") or obj.get("note") or ""
        return f"**`{val}`**" + (
            f" ({_esc(note, maxlen)})" if val and note and note != "n/a" else ""
        )
    return f"**`{bool(obj)}`**"


def _slice_counts(srows: list[dict[str, Any]]) -> dict[str, int]:
    out = {
        "total": len(srows),
        "HOLDS": 0,
        "WEAKER": 0,
        "NOT_IN_FORCE": 0,
        "INHERITED": 0,
        "ROLLUP": 0,
        "NOT_A_CLAIM": 0,
        "w_binding": 0,
        "reopen": 0,
    }
    for r in srows:
        v = str(r.get("verdict"))
        if v in out:
            out[v] += 1
        wb = r.get("w_binding")
        wb_val = wb.get("value", False) if isinstance(wb, dict) else bool(wb)
        if wb_val:
            out["w_binding"] += 1
        if r.get("disposition") == "reopen":
            out["reopen"] += 1
    return out


def _pct(num: int, den: int) -> str:
    if den == 0:
        return "0.0%"
    return f"{(100.0 * num / den):.1f}%"


def render_register_markdown(rows: list[dict[str, Any]]) -> str:
    """Render the complete OSCAL Evidence-Claim Sweep Register in Markdown."""
    rel_root = "../.."
    by_slice: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_slice.setdefault(str(row["slice"]), []).append(row)

    tot = _slice_counts(rows)
    n_oscal = tot["total"] - (
        1 if any(r.get("id") == "SA11-SYSTEMIC" for r in rows) else 0
    )
    n_graded = tot["HOLDS"] + tot["WEAKER"] + tot["NOT_IN_FORCE"]
    sa11_rollups = sum(
        1 for r in rows if r.get("verdict") == "ROLLUP" and r.get("control") == "sa-11"
    )
    dup_rollups = tot["ROLLUP"] - sa11_rollups

    lines: list[str] = []
    lines.append(
        f"# OSCAL Evidence-Claim Sweep Register (Rings 1 & 2 — {tot['total']} Entries, Generated)"
    )
    lines.append("")
    lines.append(
        f"**Source of truth:** [`compliance/oscal/evidence_claim_census.jsonl`]({rel_root}/compliance/oscal/evidence_claim_census.jsonl) | "
        f"**Generator & Validator:** [`scripts/check_oscal_claim_census.py`]({rel_root}/scripts/check_oscal_claim_census.py) | "
        f"**POA&M trackers:** [`docs/POAM.md`](../POAM.md) · [`docs/compliance/us_fed/POAM_US_FED.md`](us_fed/POAM_US_FED.md)"
    )
    lines.append("")
    lines.append("## 1. Executive Summary & Cross-Tabulation")
    lines.append("")
    lines.append(
        f"Across all 8 structured OSCAL files (`{n_oscal}` entries plus `SA11-SYSTEMIC` = **`{tot['total']}` entries**), "
        f"**`{n_graded}` entries are substantively graded CAGE claims** "
        f"(`{tot['HOLDS']} HOLDS` / `{_pct(tot['HOLDS'], n_graded)}`, "
        f"`{tot['WEAKER']} WEAKER`, `{tot['NOT_IN_FORCE']} NOT_IN_FORCE`), "
        f"alongside **`{tot['INHERITED']} INHERITED`** (`common-controls-catalog.yaml`), "
        f"**`{tot['ROLLUP']} ROLLUP`** (`{sa11_rollups}` generated `SA-11` by-components "
        f"evaluated together under `SA11-SYSTEMIC` plus `{dup_rollups}` duplicate "
        f"`component-definition.yaml` entries), and "
        f"**`{tot['NOT_A_CLAIM']} NOT_A_CLAIM`** (`planned` or `under-development`)."
    )
    lines.append("")
    lines.append(
        "| Slice | OSCAL File(s) | Entries | `HOLDS` | `WEAKER` | `NOT_IN_FORCE` | `INHERITED` | `ROLLUP` | `NOT_A_CLAIM` | `w_binding=true` | Reopen |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

    slice_specs = [
        (
            "ring1_usfed",
            "**Ring 1a**",
            f"[`system-security-plan.yaml`]({rel_root}/compliance/oscal/system-security-plan.yaml) (`US_FED`)",
        ),
        (
            "ring1_euapac",
            "**Ring 1b**",
            f"[`system-security-plan-eu-ecb.yaml`]({rel_root}/compliance/oscal/system-security-plan-eu-ecb.yaml), "
            f"[`system-security-plan-apac-mas.yaml`]({rel_root}/compliance/oscal/system-security-plan-apac-mas.yaml) + `SA11-SYSTEMIC`",
        ),
        (
            "ring2_sp80053cd",
            "**Ring 2a**",
            f"[`sp800-53-component-definition.yaml`]({rel_root}/compliance/oscal/sp800-53-component-definition.yaml), "
            f"[`components/cage_client_sdk.yaml`]({rel_root}/compliance/oscal/components/cage_client_sdk.yaml)",
        ),
        (
            "ring2_cd_patch",
            "**Ring 2b**",
            f"[`component-definition.yaml`]({rel_root}/compliance/oscal/component-definition.yaml), "
            f"[`stpa_compiler_ssp_patch.yaml`]({rel_root}/compliance/oscal/stpa_compiler_ssp_patch.yaml)",
        ),
        (
            "ring2_ccc",
            "**Ring 2c**",
            f"[`common-controls-catalog.yaml`]({rel_root}/compliance/oscal/common-controls-catalog.yaml)",
        ),
    ]
    for sl_key, sl_label, sl_desc in slice_specs:
        sc = _slice_counts(by_slice.get(sl_key, []))
        lines.append(
            f"| {sl_label} | {sl_desc} | {sc['total']} | {sc['HOLDS']} | {sc['WEAKER']} | "
            f"{sc['NOT_IN_FORCE']} | {sc['INHERITED']} | {sc['ROLLUP']} | {sc['NOT_A_CLAIM']} | "
            f"{sc['w_binding']} | {sc['reopen']} |"
        )
    lines.append(
        f"| **Total** | **All 8 OSCAL structured files + `SA11-SYSTEMIC`** | **{tot['total']}** | "
        f"**{tot['HOLDS']}** | **{tot['WEAKER']}** | **{tot['NOT_IN_FORCE']}** | "
        f"**{tot['INHERITED']}** | **{tot['ROLLUP']}** | **{tot['NOT_A_CLAIM']}** | "
        f"**{tot['w_binding']}** | **{tot['reopen']}** |"
    )
    lines.append("")
    lines.append(
        f"### Read-Back x Verdict ({n_graded} Substantively Graded Entries: `HOLDS` + `WEAKER` + `NOT_IN_FORCE`)"
    )
    lines.append("")
    lines.append(
        "| `read_back` Grade | `HOLDS` | `WEAKER` | `NOT_IN_FORCE` | Total | Rate Holding |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")

    rb_labels = [
        ("OBSERVES", "| **`OBSERVES`** (behavioural / runtime check exists)"),
        ("PRESENCE", "| **`PRESENCE`** (static / shape / consistency check only)"),
        ("NONE", "| **`NONE`** (no check or schema-broken Lula check)"),
    ]
    graded_all = [
        r for r in rows if r.get("verdict") in ("HOLDS", "WEAKER", "NOT_IN_FORCE")
    ]
    for rb_key, rb_label in rb_labels:
        rb_rows = [
            r
            for r in graded_all
            if (
                r.get("read_back", {}).get("grade")
                if isinstance(r.get("read_back"), dict)
                else r.get("read_back")
            )
            == rb_key
        ]
        h_c = sum(1 for r in rb_rows if r.get("verdict") == "HOLDS")
        w_c = sum(1 for r in rb_rows if r.get("verdict") == "WEAKER")
        n_c = sum(1 for r in rb_rows if r.get("verdict") == "NOT_IN_FORCE")
        t_c = len(rb_rows)
        lines.append(f"{rb_label} | {h_c} | {w_c} | {n_c} | {t_c} | {_pct(h_c, t_c)} |")
    lines.append(
        f"| **Total** | **{tot['HOLDS']}** | **{tot['WEAKER']}** | **{tot['NOT_IN_FORCE']}** | "
        f"**{n_graded}** | **{_pct(tot['HOLDS'], n_graded)}** |"
    )
    lines.append("")
    lines.append("### Baseline Sweep Reopenings (Classified by Closure-Failure Shape)")
    lines.append("")
    lines.append(
        "| POA&M ID | Control | Closed On | Closure-Failure Shape | Sweep Entry(s) | Why Baseline Closure Evidence Did Not Hold |"
    )
    lines.append("|---|---|---|---|---|---|")
    lines.append(
        f"| **`POAM-2026-011`** | `SC-8` | `2026-08-27` ([`docs/POAM.md:L178`](../POAM.md#L178)) | **Dead-code closure** (mechanism exists in `src/`; nothing in production calls it) | `component-definition.yaml#9a54f2ba-2c57-507f-9f66-1dc037d252bb` | Closed on `create_hardened_client_context()` ([`tls_context.py:L35`]({rel_root}/src/gateway/infrastructure/tls_context.py#L35)) and [`test_tls_enforcement.py`]({rel_root}/tests/test_tls_enforcement.py). Zero production call sites in `src/` call `create_hardened_client_context()`, and the cited commit `c8d66189…` resolves nowhere (`POAM-2026-119`, `F-104`). |"
    )
    lines.append(
        f"| **`POAM-2026-072`** | `AC-3` / `SC-4` | `2026-09-14` ([`docs/POAM.md:L229`](../POAM.md#L229)) | **Dead-code closure** (mechanism exists in `src/`; nothing in production calls it) | `system-security-plan.yaml#d92663cf-045a-5a25-b54f-6d3bfe91af0c` (`sc-17`), `sp800-53-component-definition.yaml#ce6cc017-ba7f-54d9-87a0-7c8628e0b00a` (`au-10`, restated onto `RelianceRecord` in `#669`) | Closed on `BrokerActuator` + `sp800-53-component-definition.yaml` updates; `CredentialBrokerAdapter` ([`credential_broker.py:L110`]({rel_root}/src/gateway/governance/seams/credential_broker.py#L110)) is a `Protocol` with zero concrete implementations in `src/`, [`broker_actuator.py:L57`]({rel_root}/src/cage_finance/actuators/broker_actuator.py#L57) reads `BROKER_API_KEY` directly, and [`adapter.py:L411-L421`]({rel_root}/src/integrations/actuator_01/adapter.py#L411-L421) skips the broker gate when `broker=None` (`F-104`). |"
    )
    lines.append(
        "| **`POAM-021`** | `SI-4` | `2026-05-27` ([`docs/compliance/us_fed/POAM_US_FED.md:L76`](us_fed/POAM_US_FED.md#L76)) | **Out-of-state closure** (artifact outside Terraform state) | `system-security-plan.yaml#a174b8e7-e0b4-5323-b603-6fa74c4d2ef5` (`au-2`), `sp800-53-component-definition.yaml#42c2150e-0256-4ef0-b49b-8a7ee847f9cc` (`si-4`) | Closed on unmanaged AgentSight daemon config (out of Terraform state, unbuilt `agentsight-bpf` image, posts to `/v1/infra/events` `F-85`). |"
    )
    lines.append(
        "| **`POAM-2026-080`** | `IA-9` / `AC-3` / `SC-8` | `2026-09-27` ([`docs/POAM.md:L235`](../POAM.md#L235)) | **Out-of-state closure** (shadow manifest + loopback identity bypass) | `system-security-plan.yaml#96c43ef5-76cb-5e9c-a953-ee2f88ed3ef4`, `system-security-plan.yaml#8d6fe9d6-a673-5422-a37f-169660240647`; `sp800-53-component-definition.yaml#230de322-4b76-4a0d-b07d-267f4fa23769` (`sc-8`) | Closed citing unmanaged `de5534ac:deployment/k8s/linkerd-mtls-policy.yaml` (out of Terraform state; `infra/modules/service_mesh` omits OPA and NeMo `Server`/`AuthorizationPolicy`, `F-17`/`F-19`) and `WorkloadIdentityMiddleware` loopback header trust (`F-38`/`F-39`, `F-106`, remediated in `#684`). |"
    )
    lines.append(
        f"| **`POAM-2026-096`** | `CA-7` / `SI-10` | `2026-10-03` ([`docs/POAM.md:L245`](../POAM.md#L245)) | **Out-of-state / simulated closure** | `sp800-53-component-definition.yaml#17537e23-e213-4c9c-b583-68992eb29794` (`ca-7`) | Closed on unmanaged `de5534ac:deployment/k8s/reconciliation-worker.yaml` (reconciler KSA and workload moved into Terraform in `#664` at [`iam.tf:L341-L345`]({rel_root}/infra/targets/gcp-gke/iam.tf#L341-L345)), while `ReconciliationDaemon.from_env()` ([`daemon.py:L1015`]({rel_root}/src/gateway/governance/reconciliation/daemon.py#L1015)) defaults to `_DefaultSimulatedProvider` and discrepancy fencing emits no chained DB 1 evidence record (`F-86`). |"
    )
    lines.append("")
    lines.append(
        "### Evidence Store & Provenance Registry (Backing Custody & Lifetime Checks)"
    )
    lines.append("")
    lines.append(
        "| Source | Custody (`storage` / `content`) | Retention | Writer and Credential | Who Can Forge, Suppress, or Delete | Retention and Integrity | Cited For |"
    )
    lines.append("|---|---|---|---|---|---|---|")
    for sp in EVIDENCE_STORE_PROVENANCE:
        lines.append(
            f"| {sp.label} | `{sp.storage_custody}` / `{sp.content_custody}` | `{sp.retention}` | "
            f"{sp.writer_and_credential} | {sp.forgery_or_suppression_surface} | "
            f"{sp.retention_and_integrity_detail} | {sp.cited_for} |"
        )
    lines.append("")

    titles = {
        "ring1_usfed": f"## 2. Ring 1a — `system-security-plan.yaml` (`US_FED`, {len(by_slice.get('ring1_usfed', []))} entries)",
        "ring1_euapac": f"## 3. Ring 1b — `system-security-plan-eu-ecb.yaml`, `system-security-plan-apac-mas.yaml` & `SA11-SYSTEMIC` ({len(by_slice.get('ring1_euapac', []))} entries)",
        "ring2_sp80053cd": f"## 4. Ring 2a — `sp800-53-component-definition.yaml` & `compliance/oscal/components/cage_client_sdk.yaml` ({len(by_slice.get('ring2_sp80053cd', []))} entries)",
        "ring2_cd_patch": f"## 5. Ring 2b — `component-definition.yaml` & `stpa_compiler_ssp_patch.yaml` ({len(by_slice.get('ring2_cd_patch', []))} entries)",
        "ring2_ccc": f"## 6. Ring 2c — `common-controls-catalog.yaml` ({len(by_slice.get('ring2_ccc', []))} entries)",
    }

    for sl in [
        "ring1_usfed",
        "ring1_euapac",
        "ring2_sp80053cd",
        "ring2_cd_patch",
        "ring2_ccc",
    ]:
        srows = by_slice.get(sl, [])
        lines.append(titles[sl])
        lines.append("")
        if sl == "ring2_ccc":
            caveated = [
                r
                for r in srows
                if r.get("control")
                in ("cm-2", "cm-8", "cp-2", "cp-9", "cp-10", "sc-28")
            ]
            pure = [r for r in srows if r not in caveated]
            lines.append(
                f"All {len(srows)} controls in [`common-controls-catalog.yaml`]({rel_root}/compliance/oscal/common-controls-catalog.yaml) are cloud-provider (`GCP-Inherited`) or customer-organization (`Inherited` / `Hybrid`) inheritance boundaries (`verdict: INHERITED`, `disposition: holds`, `w_binding: false`). Six controls carry boundary scope caveats (cannot be claimed as pure `GCP-Inherited` without customer configuration):"
            )
            lines.append("")
            lines.append("| ID | Control | Claim | Boundary Caveat | Verdict | Disp. |")
            lines.append("|---|---|---|---|---|---|")
            for r in caveated:
                cid = _esc(str(r["id"]).split("#")[-1], 36)
                ctrl = _esc(r.get("control"), 16)
                claim = _esc(r.get("claim"), 90)
                cust = r.get("custody")
                cnote = _esc(cust.get("note") if isinstance(cust, dict) else cust, 160)
                lines.append(
                    f"| `{cid}` | `{ctrl}` | {claim} | {cnote} | `INHERITED` | `holds` |"
                )
            lines.append("")
            p_items = [
                f"`{r.get('control')}` (`{str(r['id']).split('#')[-1]}`)" for r in pure
            ]
            lines.append(
                f"**Remaining {len(pure)} `INHERITED` (`holds`) controls:** "
                + ", ".join(p_items)
                + "."
            )
            lines.append("")
            continue

        graded_rows = [
            r for r in srows if r.get("verdict") in ("HOLDS", "WEAKER", "NOT_IN_FORCE")
        ]
        rollup_rows = [r for r in srows if r.get("verdict") == "ROLLUP"]
        nac_rows = [r for r in srows if r.get("verdict") == "NOT_A_CLAIM"]

        lines.append(
            "| ID | Ctrl | Component / Status | Claim | Custody | Read-Back | Lifetime | `w_binding` | Verdict / Disp. | `read_back_to_hold` (What Read-Back Makes It Hold) |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for r in graded_rows:
            rid_str = str(r["id"])
            cid = _esc(rid_str.split("#")[-1] if "#" in rid_str else rid_str, 38)
            ctrl = _esc(r.get("control"), 16)
            comp = _esc(r.get("component") or "req", 24)
            st = _esc(r.get("status_written") or "—", 12)
            claim = _esc(r.get("claim"), 85)
            cg = _grade_str(r.get("custody"), 75)
            rg = _grade_str(r.get("read_back"), 75)
            lg = _grade_str(r.get("lifetime"), 50)
            wb = _wb_str(r.get("w_binding"), 50)
            verd = r.get("verdict")
            disp = r.get("disposition") or "n/a"
            vd = f"**`{verd}`** (`{disp}`)"
            rb_hold = _esc(r.get("read_back_to_hold") or "—", 115)
            if r.get("refs"):
                ref_list = ",".join(str(x) for x in r["refs"])
                rb_hold += f" [`{_esc(ref_list, 35)}`]"
            lines.append(
                f"| `{cid}` | `{ctrl}` | {comp} (`{st}`) | {claim} | {cg} | {rg} | {lg} | {wb} | {vd} | {rb_hold} |"
            )
        lines.append("")
        if rollup_rows:
            r_items = [
                f"`{str(r['id']).split('#')[-1]}` (`{r.get('control')}`)"
                for r in rollup_rows
            ]
            lines.append(
                f"**`ROLLUP` entries (`{len(rollup_rows)}`, graded under `SA11-SYSTEMIC` in §3, disposition `restate`):** "
                + ", ".join(r_items)
                + "."
            )
            lines.append("")
        if nac_rows:
            n_items = [
                f"`{str(r['id']).split('#')[-1]}` (`{r.get('control')}`, `{r.get('status_written')}`)"
                for r in nac_rows
            ]
            lines.append(
                f"**`NOT_A_CLAIM` entries (`{len(nac_rows)}`, `planned` or `not-applicable`):** "
                + ", ".join(n_items)
                + "."
            )
            lines.append("")

    return "\n".join(lines) + "\n"


def _parse_markdown_table_under_heading(
    text: str, heading: str
) -> list[dict[str, str]]:
    """Parse the first GFM table appearing under ``## <heading>``."""
    lines = text.splitlines()
    in_section = False
    headers: list[str] | None = None
    rows: list[dict[str, str]] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_section:
                break
            in_section = stripped == f"## {heading}"
            continue
        if not in_section:
            continue
        if not stripped.startswith("|"):
            if headers is not None and stripped:
                break
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if headers is None:
            headers = cells
            continue
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        if len(cells) != len(headers):
            continue
        rows.append(dict(zip(headers, cells)))
    return rows


def _normalize_readme_status(raw_status: str) -> str:
    """Strip parenthetical annotations such as ``partial (see POAM)``."""
    return re.sub(r"\s*\([^)]*\)\s*$", "", raw_status).strip().lower()


def validate_oscal_readme_parity(
    readme_path: Path,
    oscal_dir: Path,
) -> list[str]:
    """Verify ``compliance/oscal/README.md`` control status tables match OSCAL YAMLs."""
    errors: list[str] = []
    if not readme_path.exists():
        return [f"OSCAL README not found: {readme_path}"]

    text = readme_path.read_text(encoding="utf-8")

    sp800_path = oscal_dir / "sp800-53-component-definition.yaml"
    if sp800_path.exists():
        sp800_doc = yaml.safe_load(sp800_path.read_text(encoding="utf-8")) or {}
        cd_statuses: dict[tuple[str, str], set[str]] = {}
        for comp in sp800_doc.get("component-definition", {}).get("components", []):
            comp_title = str(comp.get("title", "")).strip()
            for ci in comp.get("control-implementations", []) or []:
                for req in ci.get("implemented-requirements", []) or []:
                    cid = str(req.get("control-id", "")).strip().lower()
                    props = {
                        str(p.get("name", "")): str(p.get("value", "")).strip().lower()
                        for p in (req.get("props", []) or [])
                    }
                    status = props.get("implementation-status", "")
                    if cid and comp_title and status:
                        cd_statuses.setdefault((cid, comp_title), set()).add(status)

        sp_rows = _parse_markdown_table_under_heading(text, "SP 800-53 Controls Mapped")
        if not sp_rows:
            errors.append(
                f"{readme_path}: missing or empty 'SP 800-53 Controls Mapped' table"
            )
        for row in sp_rows:
            cid = row.get("Control", "").strip().lower()
            comp_cell = row.get("Component", "").strip()
            status_norm = _normalize_readme_status(row.get("Status", ""))
            components = [c.strip() for c in comp_cell.split(" + ") if c.strip()]
            combined_statuses: set[str] = set()
            for comp_name in components:
                found = cd_statuses.get((cid, comp_name))
                if not found:
                    errors.append(
                        f"{readme_path}: SP 800-53 row ({cid.upper()}, {comp_name!r}) "
                        "not found in sp800-53-component-definition.yaml"
                    )
                else:
                    combined_statuses.update(found)
            if combined_statuses:
                if "partial" in combined_statuses:
                    allowed = {"partial"}
                elif "partially-implemented" in combined_statuses:
                    allowed = {"partially-implemented"}
                else:
                    allowed = combined_statuses
                if status_norm not in allowed:
                    errors.append(
                        f"{readme_path}: SP 800-53 row {cid.upper()} ({comp_cell}) "
                        f"claims status {status_norm!r}, expected {sorted(allowed)} "
                        "from sp800-53-component-definition.yaml"
                    )

    ssp_path = oscal_dir / "system-security-plan.yaml"
    if ssp_path.exists():
        ssp_doc = yaml.safe_load(ssp_path.read_text(encoding="utf-8")) or {}
        ssp_statuses: dict[str, set[str]] = {}
        for req in (
            ssp_doc.get("system-security-plan", {})
            .get("control-implementation", {})
            .get("implemented-requirements", [])
            or []
        ):
            cid = str(req.get("control-id", "")).strip().lower()
            props = {
                str(p.get("name", "")): str(p.get("value", "")).strip().lower()
                for p in (req.get("props", []) or [])
            }
            status = props.get("implementation-status", "")
            if cid and status:
                ssp_statuses.setdefault(cid, set()).add(status)

        iso_rows = _parse_markdown_table_under_heading(
            text, "ISO 42001 Controls Mapped"
        )
        if not iso_rows:
            errors.append(
                f"{readme_path}: missing or empty 'ISO 42001 Controls Mapped' table"
            )
        for row in iso_rows:
            cid = row.get("Control", "").strip().lower()
            status_norm = _normalize_readme_status(row.get("Status", ""))
            expected = ssp_statuses.get(cid)
            if not expected:
                errors.append(
                    f"{readme_path}: ISO 42001 row {cid.upper()} not found in "
                    "system-security-plan.yaml"
                )
            elif status_norm not in expected:
                errors.append(
                    f"{readme_path}: ISO 42001 row {cid.upper()} claims status "
                    f"{status_norm!r}, expected {sorted(expected)} from "
                    "system-security-plan.yaml"
                )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the OSCAL evidence-claim census and render the markdown register."
    )
    parser.add_argument(
        "--census",
        type=Path,
        default=DEFAULT_CENSUS_PATH,
        help="Path to evidence_claim_census.jsonl",
    )
    parser.add_argument(
        "--oscal-dir",
        type=Path,
        default=DEFAULT_OSCAL_DIR,
        help="Path to compliance/oscal directory",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root for resolving cited file paths",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        default=True,
        help="Validate census completeness, hashes, schema, and path citations (default)",
    )
    parser.add_argument(
        "--render",
        type=Path,
        default=None,
        help="Write rendered markdown register to this path",
    )
    parser.add_argument(
        "--verify-rendered",
        type=Path,
        default=None,
        help="Verify that the markdown file at this path matches rendered output byte-for-byte",
    )
    args = parser.parse_args(argv)

    if not args.census.exists():
        print(f"ERROR: census file not found: {args.census}", file=sys.stderr)
        return 1

    rows = load_census(args.census)
    extracted = extract_all_oscal_claims(args.oscal_dir)
    errors = validate_census(rows, extracted, args.repo_root, args.oscal_dir)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    readme_path = args.oscal_dir / "README.md"
    if readme_path.exists():
        readme_errors = validate_oscal_readme_parity(readme_path, args.oscal_dir)
        if readme_errors:
            for err in readme_errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1

    rendered_md = render_register_markdown(rows)
    if args.render is not None:
        args.render.parent.mkdir(parents=True, exist_ok=True)
        args.render.write_text(rendered_md, encoding="utf-8")
        print(f"Rendered {len(rows)} entries to {args.render}")

    if args.verify_rendered is not None:
        if not args.verify_rendered.exists():
            print(
                f"FAIL: rendered markdown file not found: {args.verify_rendered}",
                file=sys.stderr,
            )
            return 1
        actual_md = args.verify_rendered.read_text(encoding="utf-8")
        if actual_md != rendered_md:
            print(
                f"FAIL: {args.verify_rendered} is out of sync with {args.census}; "
                f"re-run with --render {args.verify_rendered}",
                file=sys.stderr,
            )
            return 1

    print(
        f"OK: {len(rows)} census entries validated against {len(extracted)} OSCAL claims (0 errors)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
