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

"""Regression guards for POAM-2026-276 Lula manifest and count reconciliation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from src.gateway.governance.jurisdiction.catalog import resolve_logical_artifact

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
LULA_DIR = REPO_ROOT / "compliance" / "lula"


def _load_lula_payload(name: str) -> tuple[dict, dict, str]:
    path = resolve_logical_artifact(f"compliance/lula/{name}", repo_root=REPO_ROOT)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    comp = doc["component-definition"]
    res = comp["back-matter"]["resources"][0]
    payload = yaml.safe_load(res["description"])
    rego = payload["provider"]["opa-spec"]["rego"]
    return comp, payload, rego


def test_cilium_dpv2_header_matches_anetd_and_networkpolicy_rego() -> None:
    comp, payload, rego = _load_lula_payload("lula-validation-cilium-dpv2.yaml")
    remarks = comp["metadata"]["remarks"]
    assert "GKE Dataplane V2 (anetd) & L3/L4 NetworkPolicy Enforcement" in remarks
    assert "no Gateway API" not in remarks
    resource_names = {
        r["name"] for r in payload["domain"]["kubernetes-spec"]["resources"]
    }
    assert resource_names == {"anetd-daemonset", "cage-network-policies"}
    assert "anetd_daemonset_ready" in rego
    assert "dataplane_v2_network_policies_present" in rego


def test_ia3_verifies_linkerd_crds_and_admission_policy() -> None:
    comp, payload, rego = _load_lula_payload("lula-validation-ia3.yaml")
    remarks = comp["metadata"]["remarks"]
    assert "Server/AuthorizationPolicy CRDs" in remarks
    assert "cage-mesh-proxy-required" in remarks

    resource_names = {
        r["name"]: r["resource-rule"]
        for r in payload["domain"]["kubernetes-spec"]["resources"]
    }
    assert {"mesh-servers", "mesh-authz-policies", "mesh-admission-policies"} <= set(
        resource_names
    )
    assert resource_names["mesh-admission-policies"]["namespaces"] == [""]
    assert 'count(input["mesh-servers"]) > 0' in rego
    assert 'count(input["mesh-authz-policies"]) > 0' in rego
    assert 'count(input["mesh-admission-policies"]) > 0' in rego
    assert "linkerd_mesh_policies_active" in rego
    assert "gateway-http" in rego
    assert "MeshTLSAuthentication" in rego
    assert "cage-mesh-proxy-required" in rego


def test_si2_remarks_match_digest_pinning_and_pull_policy_rego() -> None:
    comp, _payload, rego = _load_lula_payload("lula-validation-si2.yaml")
    remarks = comp["metadata"]["remarks"]
    assert "Image Digest Pinning & Pull Policy Enforcement" in remarks
    assert "cage_images_pinned" in remarks
    assert "optional_images_pinned" in remarks
    assert "all_containers_pull_policy_valid" in remarks
    assert "all_containers_pull_policy_valid" in rego


def test_au12_references_v320_evidence_stream_and_not_removed_audit_logger() -> None:
    raw = resolve_logical_artifact(
        "compliance/lula/lula-validation-au12.yaml", repo_root=REPO_ROOT
    ).read_text(encoding="utf-8")
    assert "audit_logger.py" not in raw
    assert "src/gateway/governance/evidence/stream.py" in raw
    assert "src/gateway/governance/evidence/cold_store.py" in raw
    _comp, payload, rego = _load_lula_payload("lula-validation-au12.yaml")
    resource_names = {
        r["name"] for r in payload["domain"]["kubernetes-spec"]["resources"]
    }
    assert resource_names == {"cage-deployments"}
    assert "gateway_blocking_evidence_ready" in rego
    assert "bridge_cold_store_ready" in rego
    assert "compliance-bridge" in rego


def test_lula_active_count_and_archived_results_reconciled() -> None:
    assert not (LULA_DIR / "assessment-results.yaml").exists()
    assert (
        REPO_ROOT / "compliance" / "archive" / "lula-assessment-results-2026-08-29.yaml"
    ).is_file()

    gate_w = json.loads(
        (REPO_ROOT / "compliance" / "gate_w_certification.json").read_text(
            encoding="utf-8"
        )
    )
    r29 = gate_w["lula_result_breakdown"]["ratings_from_2026_11_29"]
    assert r29["evaluated_rated_active_count"] == 10
    assert r29["evaluated_stub_count"] == 16
    assert len(r29["evaluated_rated_active"]) == 10
    assert "lula-validation-ac3.yaml" not in r29["evaluated_rated_active"]
    assert "lula-validation-sc4.yaml" not in r29["evaluated_rated_active"]

    compliance_md = (REPO_ROOT / "COMPLIANCE.md").read_text(encoding="utf-8")
    assert "10 of the 25 evaluated manifests Active" in compliance_md
    assert "The 15 evaluated stubs" in compliance_md
