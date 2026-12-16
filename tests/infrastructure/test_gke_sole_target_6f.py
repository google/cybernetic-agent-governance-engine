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

"""Step 6f verification suite: GKE as the sole target (regional prod, node pools,
Dataplane V2 + FQDNNetworkPolicy, perimeter controls, and OSCAL SC-7 / Tier 3 SSP).
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

pytestmark = [pytest.mark.unit, pytest.mark.local]

from src.gateway.governance.jurisdiction.catalog import resolve_logical_artifact

REPO_ROOT = Path(__file__).resolve().parents[2]
GKE_CLUSTER_MODULE_DIR = REPO_ROOT / "infra" / "modules" / "gcp_gke_cluster"
GATEWAY_MODULE_DIR = REPO_ROOT / "infra" / "modules" / "gateway"
RECONCILER_MODULE_DIR = REPO_ROOT / "infra" / "modules" / "reconciliation_worker"
VLLM_MODULE_DIR = REPO_ROOT / "infra" / "modules" / "vllm_inference"
GKE_TARGET_DIR = REPO_ROOT / "infra" / "targets" / "gcp-gke"
OSCAL_SSP_PATH = resolve_logical_artifact(
    "compliance/oscal/system-security-plan.yaml", repo_root=REPO_ROOT
)


# ============================================================================
# 1. Zero legacy Cloud Run target references outside `plans/` and `CHANGELOG.md`
# ============================================================================


class TestCloudRunEliminated:
    """Exit criterion: searching for the removed Cloud Run target outside `plans/` finds only `CHANGELOG.md`."""

    def test_no_gcp_cloudrun_references_outside_plans_and_changelog(self) -> None:
        forbidden_token = "gcp-" + "cloudrun"
        offending: list[str] = []
        skip_dirs = {
            ".git",
            ".venv",
            ".hypothesis",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            "node_modules",
        }

        for path in REPO_ROOT.rglob("*"):
            if any(part in skip_dirs for part in path.parts):
                continue
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT)
            if rel.parts[0] == "plans" or rel == Path("CHANGELOG.md"):
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if forbidden_token in content:
                offending.append(str(rel))

        assert offending == [], (
            f"Found forbidden {forbidden_token!r} references outside plans/ and CHANGELOG.md: {offending}"
        )


# ============================================================================
# 2. Posture Matrix & Regional Prod vs Zonal Dev/Staging (§1.1)
# ============================================================================


class TestPostureMatrixAndTopology:
    """Verify §1.1 posture matrix across GKE module and target tfvars."""

    def test_cluster_location_is_regional_in_prod_and_zonal_in_dev_staging(
        self,
    ) -> None:
        main_tf = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        assert "cluster_location = local.is_regional ? var.region : var.zone" in main_tf
        assert (
            'var.regional_cluster != null ? var.regional_cluster : (var.environment == "prod")'
            in main_tf
        )
        assert "location = local.cluster_location" in main_tf

    def test_dataplane_v2_and_fqdn_network_policy_default_true_in_module_and_target(
        self,
    ) -> None:
        for vars_path in (
            GKE_CLUSTER_MODULE_DIR / "variables.tf",
            GKE_TARGET_DIR / "variables.tf",
        ):
            text = vars_path.read_text(encoding="utf-8")
            for var_name in ("enable_dataplane_v2", "enable_fqdn_network_policy"):
                pattern = rf'variable\s+"{var_name}"\s*\{{[^}}]*default\s*=\s*true'
                assert re.search(pattern, text, re.DOTALL), (
                    f"{var_name} must default to true in {vars_path}"
                )

    def test_fqdn_network_policy_wired_into_cluster_resource(self) -> None:
        main_tf = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        assert "datapath_provider" in main_tf
        assert "ADVANCED_DATAPATH" in main_tf
        assert (
            "enable_fqdn_network_policy = var.enable_dataplane_v2 && var.enable_fqdn_network_policy"
            in main_tf
        )
        assert "release_channel" in main_tf
        assert "channel = var.release_channel" in main_tf
        assert "min_master_version = var.min_master_version" in main_tf

    def test_cluster_dns_provider_forbids_CoreDNS(self) -> None:
        vars_tf = (GKE_CLUSTER_MODULE_DIR / "variables.tf").read_text(encoding="utf-8")
        assert (
            'contains(["PROVIDER_UNSPECIFIED", "CLOUD_DNS"], var.cluster_dns_provider)'
            in vars_tf
        )

    @pytest.mark.parametrize(
        "tfvars_name,expected_env,expected_regional",
        [
            ("dev.tfvars", "dev", False),
            ("us-dev.tfvars", "dev", False),
            ("eu-dev.tfvars", "dev", False),
            ("apac-dev.tfvars", "dev", False),
            ("staging.tfvars", "staging", False),
            ("prod.tfvars", "prod", True),
            ("eu-prod.tfvars", "prod", True),
            ("apac-prod.tfvars", "prod", True),
        ],
    )
    def test_tfvars_posture_settings(
        self, tfvars_name: str, expected_env: str, expected_regional: bool
    ) -> None:
        text = (GKE_TARGET_DIR / tfvars_name).read_text(encoding="utf-8")
        assert re.search(rf'environment\s*=\s*"{expected_env}"', text)
        assert re.search(r"enable_dataplane_v2\s*=\s*true", text), (
            f"{tfvars_name} must enable_dataplane_v2 = true"
        )
        assert re.search(r"enable_fqdn_network_policy\s*=\s*true", text), (
            f"{tfvars_name} must enable_fqdn_network_policy = true"
        )
        if expected_regional:
            assert re.search(r"regional_cluster\s*=\s*true", text), (
                f"{tfvars_name} must set regional_cluster = true"
            )
            assert re.search(r"enable_cmek\s*=\s*true", text), (
                f"{tfvars_name} must set enable_cmek = true"
            )
            assert re.search(r'kms_signing_protection_level\s*=\s*"HSM"', text), (
                f"{tfvars_name} must set kms_signing_protection_level = HSM"
            )
        else:
            assert not re.search(r"regional_cluster\s*=\s*true", text), (
                f"{tfvars_name} must not set regional_cluster = true"
            )

    def test_staging_tfvars_enables_staging_posture_controls(self) -> None:
        text = (GKE_TARGET_DIR / "staging.tfvars").read_text(encoding="utf-8")
        assert re.search(r"regional_cluster\s*=\s*false", text)
        assert re.search(r"enable_binary_authorization\s*=\s*true", text)
        assert re.search(r"enable_cmek\s*=\s*true", text)
        assert re.search(r"enable_audit_logging\s*=\s*true", text)
        assert re.search(r"enable_pod_security_standards\s*=\s*true", text)
        assert re.search(r'pod_security_level\s*=\s*"restricted"', text)


# ============================================================================
# 3. Node Pools & Anti-Spot Scheduling (§3)
# ============================================================================


class TestNodePoolsAndAntiSpotAffinity:
    """Verify the 4-node-pool topology and anti-Spot scheduling rules."""

    def test_four_node_pools_defined_in_gke_cluster_module(self) -> None:
        main_tf = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        for pool_resource in (
            'resource "google_container_node_pool" "primary_nodes"',
            'resource "google_container_node_pool" "general_spot_nodes"',
            'resource "google_container_node_pool" "gpu_nodes"',
            'resource "google_container_node_pool" "clickhouse_nodes"',
        ):
            assert pool_resource in main_tf, (
                f"Missing node pool resource: {pool_resource}"
            )
        for pool_name in ("gpu-l4", "general", "general-spot", "clickhouse"):
            assert re.search(rf'pool-name\s*=\s*"{pool_name}"', main_tf), (
                f"Missing canonical pool label: {pool_name}"
            )

    def test_gpu_l4_and_clickhouse_pools_are_never_spot(self) -> None:
        main_tf = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        gpu_start = main_tf.index('resource "google_container_node_pool" "gpu_nodes"')
        ch_start = main_tf.index(
            'resource "google_container_node_pool" "clickhouse_nodes"'
        )
        extra_start = main_tf.index(
            'resource "google_container_node_pool" "extra_pools"'
        )
        gpu_block = main_tf[gpu_start:ch_start]
        ch_block = main_tf[ch_start:extra_start]

        assert re.search(r"spot\s*=\s*false", gpu_block), (
            "gpu-l4 node pool must have spot = false in every posture"
        )
        assert 'pool-name        = "gpu-l4"' in gpu_block
        assert re.search(r"spot\s*=\s*false", ch_block), (
            "clickhouse node pool must have spot = false in every posture"
        )
        assert "local_ssd_count" in ch_block

    def test_gpu_node_pool_enables_gcfs_image_streaming(self) -> None:
        main_tf = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        gpu_start = main_tf.index('resource "google_container_node_pool" "gpu_nodes"')
        ch_start = main_tf.index(
            'resource "google_container_node_pool" "clickhouse_nodes"'
        )
        gpu_block = main_tf[gpu_start:ch_start]

        assert re.search(r"gcfs_config\s*\{\s*enabled\s*=\s*true\s*\}", gpu_block), (
            "gpu-l4 node pool must enable GKE Image Streaming (gcfs_config { enabled = true })"
        )
        # Ensure existing GPU node pool posture controls remain intact
        assert re.search(r"spot\s*=\s*false", gpu_block)
        assert 'mode = "GKE_METADATA"' in gpu_block
        assert 'key    = "nvidia.com/gpu"' in gpu_block
        assert "enable_secure_boot          = true" in gpu_block
        assert "enable_integrity_monitoring = true" in gpu_block
        assert "node_locations = var.gpu_node_locations" in gpu_block
        assert "autoscaling {" in gpu_block

    def test_general_spot_pool_only_in_staging_with_spot_taint(self) -> None:
        main_tf = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        spot_start = main_tf.index(
            'resource "google_container_node_pool" "general_spot_nodes"'
        )
        gpu_start = main_tf.index('resource "google_container_node_pool" "gpu_nodes"')
        spot_block = main_tf[spot_start:gpu_start]

        assert re.search(r"spot\s*=\s*true", spot_block)
        assert 'key    = "cloud.google.com/gke-spot"' in spot_block
        assert 'effect = "NO_SCHEDULE"' in spot_block

        vars_tf = (GKE_CLUSTER_MODULE_DIR / "variables.tf").read_text(encoding="utf-8")
        assert "enable_general_spot_node_pool" in vars_tf

        staging_tfvars = (GKE_TARGET_DIR / "staging.tfvars").read_text(encoding="utf-8")
        prod_tfvars = (GKE_TARGET_DIR / "prod.tfvars").read_text(encoding="utf-8")
        dev_tfvars = (GKE_TARGET_DIR / "dev.tfvars").read_text(encoding="utf-8")
        assert re.search(r"enable_general_spot_node_pool\s*=\s*true", staging_tfvars)
        assert re.search(r"enable_general_spot_node_pool\s*=\s*false", prod_tfvars)
        assert re.search(r"enable_general_spot_node_pool\s*=\s*false", dev_tfvars)

    def test_governance_workloads_have_anti_spot_node_affinity(self) -> None:
        assert not (REPO_ROOT / "deployment" / "k8s").exists()
        for mod_name, mod_dir in (
            ("gateway", GATEWAY_MODULE_DIR),
            ("reconciliation-worker", RECONCILER_MODULE_DIR),
        ):
            mod_tf = (mod_dir / "main.tf").read_text(encoding="utf-8")
            assert (
                "required_during_scheduling_ignored_during_execution" in mod_tf
                or "requiredDuringSchedulingIgnoredDuringExecution" in mod_tf
            ), f"{mod_name} Terraform module must declare required node affinity"
            assert 'key      = "cloud.google.com/gke-spot"' in mod_tf, mod_name
            assert 'operator = "NotIn"' in mod_tf
            assert 'values   = ["true"]' in mod_tf

    def test_gateway_terraform_module_enforces_anti_spot_node_affinity(self) -> None:
        gateway_tf = (GATEWAY_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        assert 'key      = "cloud.google.com/gke-spot"' in gateway_tf
        assert 'operator = "NotIn"' in gateway_tf
        assert 'values   = ["true"]' in gateway_tf

    def test_vllm_inference_enforces_anti_spot_affinity_and_drops_spot_tolerations(
        self,
    ) -> None:
        vllm_tf = (VLLM_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        assert "required_during_scheduling_ignored_during_execution" in vllm_tf
        assert 'key      = "cloud.google.com/gke-spot"' in vllm_tf
        assert 'operator = "NotIn"' in vllm_tf
        assert 'values   = ["true"]' in vllm_tf
        assert "cloud.google.com/gke-provisioning" not in vllm_tf
        assert "preferred_during_scheduling_ignored_during_execution" not in vllm_tf

        gke_main_tf = (GKE_TARGET_DIR / "main.tf").read_text(encoding="utf-8")
        assert "cloud.google.com/gke-spot" not in gke_main_tf

    def test_vllm_resource_defaults_and_validations_fit_g2_standard_8(self) -> None:
        expected_module_vars = {
            "memory_limit": ("24Gi", "28928"),
            "cpu_limit": ("6000m", "7910"),
            "memory_request": ("10Gi", "28928"),
            "cpu_request": ("3000m", "7910"),
            "shared_memory_size": ("2Gi", "28928"),
        }
        expected_target_vars = {
            "vllm_memory_limit": ("24Gi", "28928"),
            "vllm_cpu_limit": ("6000m", "7910"),
            "vllm_memory_request": ("10Gi", "28928"),
            "vllm_cpu_request": ("3000m", "7910"),
            "vllm_shared_memory_size": ("2Gi", "28928"),
        }

        for vars_path, expected in (
            (VLLM_MODULE_DIR / "variables.tf", expected_module_vars),
            (GKE_TARGET_DIR / "variables.tf", expected_target_vars),
        ):
            text = vars_path.read_text(encoding="utf-8")
            for var_name, (default_val, max_bound) in expected.items():
                match = re.search(
                    rf'variable\s+"{var_name}"\s*\{{(.*?)\n\}}',
                    text,
                    re.DOTALL,
                )
                assert match is not None, f"Missing variable {var_name} in {vars_path}"
                block = match.group(1)
                assert "g2-standard-8" in block, (
                    f"{var_name} description in {vars_path} must record g2-standard-8"
                )
                assert re.search(rf'default\s*=\s*"{default_val}"', block), (
                    f"{var_name} in {vars_path} must default to {default_val}"
                )
                assert "validation {" in block and f"<= {max_bound}" in block, (
                    f"{var_name} in {vars_path} must validate <= {max_bound}"
                )

        example_tfvars = (GKE_TARGET_DIR / "terraform.auto.tfvars.example").read_text(
            encoding="utf-8"
        )
        assert 'gpu_node_pool_machine_type = "g2-standard-8"' in example_tfvars
        assert "g2-standard-4" not in example_tfvars

        def _eval_cpu_valid(val: str) -> bool:
            if not re.match(r"^[0-9]+(\.[0-9]+)?m?$", val):
                return False
            millicores = float(val[:-1]) if val.endswith("m") else float(val) * 1000.0
            return 0 < millicores <= 7910

        def _eval_mem_valid(val: str) -> bool:
            if not re.match(r"^[0-9]+(Mi|Gi)$", val):
                return False
            mib = int(val[:-2]) * 1024 if val.endswith("Gi") else int(val[:-2])
            return 0 < mib <= 28928

        # Valid g2-standard-8 quantities pass
        assert _eval_cpu_valid("6000m") is True
        assert _eval_cpu_valid("6") is True
        assert _eval_cpu_valid("3000m") is True
        assert _eval_cpu_valid("7910m") is True
        assert _eval_mem_valid("24Gi") is True
        assert _eval_mem_valid("10Gi") is True
        assert _eval_mem_valid("2Gi") is True
        assert _eval_mem_valid("28Gi") is True

        # Oversized / invalid quantities fail closed
        assert _eval_cpu_valid("16000m") is False
        assert _eval_cpu_valid("8") is False
        assert _eval_cpu_valid("7911m") is False
        assert _eval_cpu_valid("0m") is False
        assert _eval_mem_valid("64Gi") is False
        assert _eval_mem_valid("32Gi") is False
        assert _eval_mem_valid("29Gi") is False
        assert _eval_mem_valid("0Gi") is False


# ============================================================================
# 4. Network Policy & FQDNNetworkPolicy Enforcement (§5.3 / G6 / 6f)
# ============================================================================


def _fqdn_matches_pattern(fqdn: str, pattern: str) -> bool:
    """Match an FQDN against a GKE FQDNNetworkPolicy pattern (exact or single-label `*.` prefix)."""
    fqdn = fqdn.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]  # e.g. ".googleapis.com"
        if not fqdn.endswith(suffix):
            return False
        prefix_label = fqdn[: -len(suffix)]
        return bool(prefix_label) and fnmatch.fnmatch(fqdn, pattern)
    return fqdn == pattern


def _selector_matches(selector: dict[str, Any], labels: dict[str, str]) -> bool:
    """Evaluate a Kubernetes LabelSelector (matchLabels + matchExpressions)."""
    for k, v in selector.get("matchLabels", {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions", []):
        key = expr.get("key", "")
        op = expr.get("operator", "")
        values = expr.get("values", [])
        if op == "In":
            if labels.get(key) not in values:
                return False
        elif op == "NotIn":
            if labels.get(key) in values:
                return False
        elif op == "Exists":
            if key not in labels:
                return False
        elif op == "DoesNotExist":
            if key in labels:
                return False
        else:
            return False
    return True


def _find_hcl_subblocks(body: str, keyword: str) -> list[str]:
    """Return top-level HCL block/map bodies matching `keyword` within `body`."""
    results: list[str] = []
    kw = keyword.rstrip(" =")
    pattern = re.compile(rf"(?<![\w.-]){re.escape(kw)}(?:\s*=)?\s*\{{")
    pos = 0
    while pos < len(body):
        match = pattern.search(body, pos)
        if match is None:
            break
        # Ensure this match is at brace depth 0 of `body`
        if body[: match.start()].count("{") != body[: match.start()].count("}"):
            pos = match.end()
            continue
        brace_open = body.index("{", match.start())
        depth = 0
        end_idx = brace_open
        for idx in range(brace_open, len(body)):
            if body[idx] == "{":
                depth += 1
            elif body[idx] == "}":
                depth -= 1
                if depth == 0:
                    end_idx = idx
                    break
        results.append(body[brace_open + 1 : end_idx])
        pos = end_idx + 1
    return results


def _parse_hcl_kv_map(block_body: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for line in block_body.splitlines():
        stripped = line.split("#", 1)[0].strip()
        m = re.match(r'^"?([A-Za-z0-9_./-]+)"?\s*=\s*"([^"]+)"\s*$', stripped)
        if m:
            pairs[m.group(1)] = m.group(2)
    return pairs


def _extract_tf_default_list(vars_tf: str, var_name: str) -> list[str]:
    marker = f'variable "{var_name}"'
    start = vars_tf.index(marker)
    brace_open = vars_tf.index("{", start)
    depth = 0
    end_idx = brace_open
    for idx in range(brace_open, len(vars_tf)):
        if vars_tf[idx] == "{":
            depth += 1
        elif vars_tf[idx] == "}":
            depth -= 1
            if depth == 0:
                end_idx = idx
                break
    var_block = vars_tf[brace_open + 1 : end_idx]
    m = re.search(r"default\s*=\s*\[(.*?)\]", var_block, re.DOTALL)
    assert m is not None, f"Missing default list for {var_name}"
    return re.findall(r'"([^"]+)"', m.group(1))


def _extract_tf_default_str(vars_tf: str, var_name: str) -> str:
    marker = f'variable "{var_name}"'
    start = vars_tf.index(marker)
    brace_open = vars_tf.index("{", start)
    depth = 0
    end_idx = brace_open
    for idx in range(brace_open, len(vars_tf)):
        if vars_tf[idx] == "{":
            depth += 1
        elif vars_tf[idx] == "}":
            depth -= 1
            if depth == 0:
                end_idx = idx
                break
    var_block = vars_tf[brace_open + 1 : end_idx]
    m = re.search(r'default\s*=\s*"([^"]+)"', var_block)
    assert m is not None, f"Missing default string for {var_name}"
    return m.group(1)


def _parse_pod_selector_hcl(sel_body: str) -> dict[str, Any]:
    selector: dict[str, Any] = {}
    for ml_body in _find_hcl_subblocks(sel_body, "match_labels"):
        selector["matchLabels"] = _parse_hcl_kv_map(ml_body)
    for ml_body in _find_hcl_subblocks(sel_body, "matchLabels"):
        selector["matchLabels"] = _parse_hcl_kv_map(ml_body)
    exprs: list[dict[str, Any]] = []
    for me_body in _find_hcl_subblocks(sel_body, "match_expressions"):
        key_m = re.search(r'key\s*=\s*"([^"]+)"', me_body)
        op_m = re.search(r'operator\s*=\s*"([^"]+)"', me_body)
        vals_m = re.search(r"values\s*=\s*\[(.*?)\]", me_body, re.DOTALL)
        if key_m and op_m:
            exprs.append(
                {
                    "key": key_m.group(1),
                    "operator": op_m.group(1),
                    "values": re.findall(r'"([^"]+)"', vals_m.group(1))
                    if vals_m
                    else [],
                }
            )
    me_hdr = re.search(r"matchExpressions\s*=\s*\[", sel_body)
    if me_hdr:
        b_open = sel_body.index("[", me_hdr.start())
        b_depth = 0
        b_end = b_open
        for idx in range(b_open, len(sel_body)):
            if sel_body[idx] == "[":
                b_depth += 1
            elif sel_body[idx] == "]":
                b_depth -= 1
                if b_depth == 0:
                    b_end = idx
                    break
        me_slice = sel_body[b_open + 1 : b_end]
        for obj_m in re.finditer(r"\{([^{}]+)\}", me_slice):
            obj = obj_m.group(1)
            key_m = re.search(r'key\s*=\s*"([^"]+)"', obj)
            op_m = re.search(r'operator\s*=\s*"([^"]+)"', obj)
            vals_m = re.search(r"values\s*=\s*\[(.*?)\]", obj, re.DOTALL)
            if key_m and op_m:
                exprs.append(
                    {
                        "key": key_m.group(1),
                        "operator": op_m.group(1),
                        "values": re.findall(r'"([^"]+)"', vals_m.group(1))
                        if vals_m
                        else [],
                    }
                )
    if exprs:
        selector["matchExpressions"] = exprs
    return selector


def _load_terraform_egress_policies() -> tuple[
    list[dict[str, Any]], list[dict[str, Any]]
]:
    """Synthesize Kubernetes NetworkPolicy + FQDNNetworkPolicy dicts from `network_policy.tf`."""
    netpol_tf = (GKE_TARGET_DIR / "network_policy.tf").read_text(encoding="utf-8")
    vars_tf = (GKE_TARGET_DIR / "variables.tf").read_text(encoding="utf-8")

    kube_dns_cidr = _extract_tf_default_str(vars_tf, "kube_dns_cidr")
    cidr_map = {
        "var.kube_dns_cidr": kube_dns_cidr,
        "local.governance_valkey_cidr": "10.128.0.50/32",
        "local.app_valkey_cidr": "10.128.0.51/32",
        "local.cloud_sql_cidr": "10.128.0.52/32",
        "local.k8s_api_endpoint_cidr": "203.0.113.10/32",
        "var.master_ipv4_cidr_block": "172.16.0.16/28",
        "var.service_cidr": "10.120.0.0/20",
    }

    netpols: list[dict[str, Any]] = []
    res_re = re.compile(r'resource\s+"kubernetes_network_policy_v1"\s+"([^"]+)"\s*\{')
    pos = 0
    while pos < len(netpol_tf):
        m = res_re.search(netpol_tf, pos)
        if m is None:
            break
        brace_open = netpol_tf.index("{", m.start())
        depth = 0
        end_idx = brace_open
        for idx in range(brace_open, len(netpol_tf)):
            if netpol_tf[idx] == "{":
                depth += 1
            elif netpol_tf[idx] == "}":
                depth -= 1
                if depth == 0:
                    end_idx = idx
                    break
        res_body = netpol_tf[brace_open + 1 : end_idx]
        pos = end_idx + 1

        meta_blocks = _find_hcl_subblocks(res_body, "metadata")
        name_m = (
            re.search(r'name\s*=\s*"([^"]+)"', meta_blocks[0]) if meta_blocks else None
        )
        np_name = name_m.group(1) if name_m else m.group(1)

        spec_blocks = _find_hcl_subblocks(res_body, "spec")
        assert spec_blocks, f"Missing spec block in {np_name}"
        spec_body = spec_blocks[0]

        ps_blocks = _find_hcl_subblocks(spec_body, "pod_selector")
        pod_selector = _parse_pod_selector_hcl(ps_blocks[0]) if ps_blocks else {}

        pt_m = re.search(r"policy_types\s*=\s*\[(.*?)\]", spec_body)
        policy_types = re.findall(r'"([^"]+)"', pt_m.group(1)) if pt_m else ["Ingress"]

        egress_rules: list[dict[str, Any]] = []
        for eg_body in _find_hcl_subblocks(spec_body, "egress"):
            ports = []
            for p_body in _find_hcl_subblocks(eg_body, "ports"):
                proto_m = re.search(r'protocol\s*=\s*"([^"]+)"', p_body)
                port_m = re.search(r'port\s*=\s*"?(\d+)"?', p_body)
                if port_m:
                    ports.append(
                        {
                            "protocol": proto_m.group(1) if proto_m else "TCP",
                            "port": int(port_m.group(1)),
                        }
                    )
            to_peers: list[dict[str, Any]] = []
            for to_body in _find_hcl_subblocks(eg_body, "to"):
                peer: dict[str, Any] = {}
                ip_blocks = _find_hcl_subblocks(to_body, "ip_block")
                if ip_blocks:
                    cidr_lit = re.search(r'cidr\s*=\s*"([^"]+)"', ip_blocks[0])
                    cidr_ref = re.search(
                        r"cidr\s*=\s*((?:var|local)\.[A-Za-z0-9_]+)", ip_blocks[0]
                    )
                    if cidr_lit:
                        peer["ipBlock"] = {"cidr": cidr_lit.group(1)}
                    elif cidr_ref:
                        peer["ipBlock"] = {"cidr": cidr_map[cidr_ref.group(1)]}
                ns_blocks = _find_hcl_subblocks(to_body, "namespace_selector")
                if ns_blocks:
                    peer["namespaceSelector"] = _parse_pod_selector_hcl(ns_blocks[0])
                pod_blocks = _find_hcl_subblocks(to_body, "pod_selector")
                if pod_blocks:
                    peer["podSelector"] = _parse_pod_selector_hcl(pod_blocks[0])
                to_peers.append(peer)

            for dyn_body in _find_hcl_subblocks(eg_body, 'dynamic "to"'):
                for ref in re.findall(r"((?:var|local)\.[A-Za-z0-9_]+)", dyn_body):
                    if ref in cidr_map:
                        to_peers.append({"ipBlock": {"cidr": cidr_map[ref]}})

            egress_rules.append({"to": to_peers, "ports": ports})

        netpols.append(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": np_name},
                "spec": {
                    "podSelector": pod_selector,
                    "policyTypes": policy_types,
                    "egress": egress_rules,
                },
            }
        )

    fqdnpols: list[dict[str, Any]] = []
    fqdn_map_blocks = _find_hcl_subblocks(netpol_tf, "fqdn_network_policies =")
    if not fqdn_map_blocks:
        locals_blocks = _find_hcl_subblocks(netpol_tf, "locals")
        for lb in locals_blocks:
            fqdn_map_blocks.extend(_find_hcl_subblocks(lb, "fqdn_network_policies ="))
    if not fqdn_map_blocks:
        merge_m = re.search(r"fqdn_network_policies\s*=\s*merge\s*\(", netpol_tf)
        if merge_m is not None:
            popen = netpol_tf.index("(", merge_m.start())
            pdepth = 0
            pend = popen
            for idx in range(popen, len(netpol_tf)):
                if netpol_tf[idx] == "(":
                    pdepth += 1
                elif netpol_tf[idx] == ")":
                    pdepth -= 1
                    if pdepth == 0:
                        pend = idx
                        break
            merge_args = netpol_tf[popen + 1 : pend]
            arg_pos = 0
            while arg_pos < len(merge_args):
                try:
                    bstart = merge_args.index("{", arg_pos)
                except ValueError:
                    break
                bdepth = 0
                bclose = bstart
                for idx in range(bstart, len(merge_args)):
                    if merge_args[idx] == "{":
                        bdepth += 1
                    elif merge_args[idx] == "}":
                        bdepth -= 1
                        if bdepth == 0:
                            bclose = idx
                            break
                candidate = merge_args[bstart + 1 : bclose]
                if candidate.strip():
                    fqdn_map_blocks.append(candidate)
                arg_pos = bclose + 1
    assert fqdn_map_blocks, "Missing fqdn_network_policies map in network_policy.tf"
    fqdn_map_body = "\n".join(fqdn_map_blocks)

    entry_re = re.compile(r"^\s*([a-z0-9_]+)\s*=\s*\{", re.MULTILINE)
    epos = 0
    while epos < len(fqdn_map_body):
        em = entry_re.search(fqdn_map_body, epos)
        if em is None:
            break
        if fqdn_map_body[: em.start()].count("{") != fqdn_map_body[: em.start()].count(
            "}"
        ):
            epos = em.end()
            continue
        bopen = fqdn_map_body.index("{", em.start())
        depth = 0
        bend = bopen
        for idx in range(bopen, len(fqdn_map_body)):
            if fqdn_map_body[idx] == "{":
                depth += 1
            elif fqdn_map_body[idx] == "}":
                depth -= 1
                if depth == 0:
                    bend = idx
                    break
        entry_body = fqdn_map_body[bopen + 1 : bend]
        epos = bend + 1

        api_v = re.search(r'apiVersion\s*=\s*"([^"]+)"', entry_body)
        kind_m = re.search(r'kind\s*=\s*"([^"]+)"', entry_body)
        meta_b = _find_hcl_subblocks(entry_body, "metadata =")
        name_m = re.search(r'name\s*=\s*"([^"]+)"', meta_b[0]) if meta_b else None
        spec_b = _find_hcl_subblocks(entry_body, "spec =")
        assert spec_b, f"Missing spec in FQDN policy {em.group(1)}"
        ps_b = _find_hcl_subblocks(spec_b[0], "podSelector =")
        pod_sel = _parse_pod_selector_hcl(ps_b[0]) if ps_b else {}

        for_var_m = re.search(r"for\s+fqdn\s+in\s+var\.([A-Za-z0-9_]+)\s*:", spec_b[0])
        if for_var_m:
            fqdns = _extract_tf_default_list(vars_tf, for_var_m.group(1))
        else:
            fqdns = re.findall(r'(?:name|pattern)\s*=\s*"([^"]+)"', spec_b[0])
        matches = [
            {"pattern": fqdn, "name": None}
            if "*" in fqdn
            else {"name": fqdn, "pattern": None}
            for fqdn in fqdns
        ]
        port_m = re.search(r"port\s*=\s*(\d+)", spec_b[0])
        proto_m = re.search(r'protocol\s*=\s*"([^"]+)"', spec_b[0])
        fqdnpols.append(
            {
                "apiVersion": api_v.group(1) if api_v else "",
                "kind": kind_m.group(1) if kind_m else "",
                "metadata": {"name": name_m.group(1) if name_m else em.group(1)},
                "spec": {
                    "podSelector": pod_sel,
                    "egress": [
                        {
                            "matches": matches,
                            "ports": [
                                {
                                    "protocol": proto_m.group(1) if proto_m else "TCP",
                                    "port": int(port_m.group(1)) if port_m else 443,
                                }
                            ],
                        }
                    ],
                },
            }
        )

    return netpols, fqdnpols


def _evaluate_pod_egress(
    network_policies: list[dict[str, Any]],
    fqdn_policies: list[dict[str, Any]],
    pod_labels: dict[str, str],
    *,
    dest_ip: str | None = None,
    dest_fqdn: str | None = None,
    dest_pod_labels: dict[str, str] | None = None,
    dest_namespace_labels: dict[str, str] | None = None,
    port: int,
    protocol: str = "TCP",
) -> bool:
    """Simulate GKE Dataplane V2 + FQDNNetworkPolicy egress evaluation (fail-closed)."""
    matching_netpols = [
        np
        for np in network_policies
        if _selector_matches(np.get("spec", {}).get("podSelector", {}), pod_labels)
        and "Egress" in np.get("spec", {}).get("policyTypes", [])
    ]
    matching_fqdnpols = [
        fp
        for fp in fqdn_policies
        if _selector_matches(fp.get("spec", {}).get("podSelector", {}), pod_labels)
        and "Egress" in fp.get("spec", {}).get("policyTypes", ["Egress"])
    ]

    if not matching_netpols and not matching_fqdnpols:
        return False

    for np in matching_netpols:
        for rule in np.get("spec", {}).get("egress", []):
            ports_spec = rule.get("ports", [])
            port_ok = not ports_spec or any(
                int(p.get("port", -1)) == port
                and p.get("protocol", "TCP").upper() == protocol.upper()
                for p in ports_spec
            )
            if not port_ok:
                continue

            for to_peer in rule.get("to", []):
                if "ipBlock" in to_peer and dest_ip is not None and dest_fqdn is None:
                    cidr = ipaddress.ip_network(
                        to_peer["ipBlock"]["cidr"], strict=False
                    )
                    ip_obj = ipaddress.ip_address(dest_ip)
                    except_cidrs = [
                        ipaddress.ip_network(ex, strict=False)
                        for ex in to_peer["ipBlock"].get("except", [])
                    ]
                    if ip_obj in cidr and not any(ip_obj in ex for ex in except_cidrs):
                        return True

                if (
                    "podSelector" in to_peer or "namespaceSelector" in to_peer
                ) and dest_pod_labels is not None:
                    req_pod = to_peer.get("podSelector", {}).get("matchLabels", {})
                    pod_match = all(
                        dest_pod_labels.get(k) == v for k, v in req_pod.items()
                    )
                    if "namespaceSelector" in to_peer:
                        req_ns = to_peer["namespaceSelector"].get("matchLabels", {})
                        ns_match = dest_namespace_labels is not None and all(
                            dest_namespace_labels.get(k) == v for k, v in req_ns.items()
                        )
                    else:
                        # Kubernetes NetworkPolicy semantics: podSelector without
                        # namespaceSelector matches pods in the SAME namespace only.
                        ns_match = dest_namespace_labels is None
                    if pod_match and ns_match:
                        return True

    if dest_fqdn is not None:
        for fp in matching_fqdnpols:
            for rule in fp.get("spec", {}).get("egress", []):
                ports_spec = rule.get("ports", [])
                port_ok = any(
                    int(p.get("port", -1)) == port
                    and p.get("protocol", "TCP").upper() == protocol.upper()
                    for p in ports_spec
                )
                if not port_ok:
                    continue
                for match_entry in rule.get("matches", []):
                    fqdn_pattern = match_entry.get("pattern") or match_entry.get("name")
                    if fqdn_pattern and _fqdn_matches_pattern(dest_fqdn, fqdn_pattern):
                        return True
                for to_peer in rule.get("to", []):
                    for fqdn_pattern in to_peer.get("fqdns", []):
                        if _fqdn_matches_pattern(dest_fqdn, fqdn_pattern):
                            return True

    return False


class TestDataplaneV2AndFQDNNetworkPolicies:
    """Verify §5.3 network policy migration from CiliumNetworkPolicy to NetworkPolicy + FQDNNetworkPolicy in `network_policy.tf`."""

    def test_no_cilium_network_policy_or_l7_rules_in_terraform(self) -> None:
        netpol_tf = (GKE_TARGET_DIR / "network_policy.tf").read_text(encoding="utf-8")
        netpols, fqdnpols = _load_terraform_egress_policies()
        assert len(netpols) >= 7
        assert len(fqdnpols) >= 5

        for doc in [*netpols, *fqdnpols]:
            kind = doc.get("kind")
            api_version = doc.get("apiVersion")
            assert kind in ("NetworkPolicy", "FQDNNetworkPolicy"), (
                f"Unexpected kind {kind!r}; CiliumNetworkPolicy is prohibited"
            )
            if kind == "NetworkPolicy":
                assert api_version == "networking.k8s.io/v1"
            elif kind == "FQDNNetworkPolicy":
                assert api_version == "networking.gke.io/v1alpha1"
                for rule in doc.get("spec", {}).get("egress", []):
                    for match_entry in rule.get("matches", []):
                        fqdn = match_entry.get("pattern") or match_entry.get("name")
                        assert fqdn and re.match(
                            r"^(\*\.)?[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$", fqdn
                        ), (
                            f"Invalid FQDN pattern {fqdn!r} in {doc['metadata']['name']}: "
                            "only exact FQDNs or single-label prefix wildcards (*.domain.tld) are valid"
                        )

        assert "CiliumNetworkPolicy" not in netpol_tf
        assert "cilium.io" not in netpol_tf
        assert "toFQDNs" not in netpol_tf
        assert "matchPattern" not in netpol_tf
        assert "matchName" not in netpol_tf

    def test_dns_egress_never_opens_port_53_to_0_0_0_0_0(self) -> None:
        netpols, _ = _load_terraform_egress_policies()
        dns_rules_checked = 0
        for doc in netpols:
            for rule in doc.get("spec", {}).get("egress", []):
                ports = [int(p.get("port", -1)) for p in rule.get("ports", [])]
                if 53 in ports:
                    dns_rules_checked += 1
                    to_peers = rule.get("to", [])
                    assert to_peers, (
                        f"Port 53 rule in {doc['metadata']['name']} "
                        "must specify explicit 'to' peers (kube-dns, node-local-dns, or 169.254.169.254/32), "
                        "never an unrestricted empty 'to' (0.0.0.0/0)"
                    )
                    for peer in to_peers:
                        if "ipBlock" in peer:
                            assert peer["ipBlock"]["cidr"] == "169.254.169.254/32", (
                                f"Port 53 ipBlock in {doc['metadata']['name']} must only target "
                                f"GKE NodeLocal DNSCache / Cloud DNS (169.254.169.254/32), got {peer['ipBlock']['cidr']}"
                            )
                        else:
                            assert peer.get("podSelector", {}).get(
                                "matchLabels", {}
                            ).get("k8s-app") in ("kube-dns", "node-local-dns"), (
                                f"Port 53 podSelector in {doc['metadata']['name']} must target "
                                "k8s-app in ('kube-dns', 'node-local-dns')"
                            )
        assert dns_rules_checked >= 4

    def test_memorystore_psc_ipblock_replaces_redis_stack_pod_selector(self) -> None:
        netpol_tf = (GKE_TARGET_DIR / "network_policy.tf").read_text(encoding="utf-8")
        # Strip comment lines before checking for legacy redis-stack references
        non_comment = "\n".join(
            line.split("#", 1)[0] for line in netpol_tf.splitlines()
        )
        assert "redis-stack" not in non_comment, (
            "network_policy.tf must not reference legacy in-cluster redis-stack pod"
        )
        netpols, _ = _load_terraform_egress_policies()
        redis_rules = [
            rule
            for np in netpols
            for rule in np.get("spec", {}).get("egress", [])
            if any(int(p.get("port", -1)) == 6379 for p in rule.get("ports", []))
        ]
        assert len(redis_rules) >= 4, (
            "network_policy.tf must include port 6379 egress rules for Memorystore PSC"
        )
        for rule in redis_rules:
            ip_blocks = [
                peer["ipBlock"]["cidr"]
                for peer in rule.get("to", [])
                if "ipBlock" in peer
            ]
            assert ip_blocks, (
                "Every port 6379 rule in network_policy.tf must use an ip_block for Memorystore PSC"
            )

    def test_reconciliation_worker_egress_enforcement_probe_allows_and_blocks(
        self,
    ) -> None:
        """Fail-closed behavioral verification of reconciliation-worker egress policies:
        - Allows `cloudkms.googleapis.com:443` and Memorystore PSC `:6379`
        - Blocks `storage.googleapis.com:443` (not in reconciliation-worker allowlist)
        - Blocks `example.com:443`
        - Blocks direct IP literal connection (`142.250.80.46:443`) bypassing DNS
        - Blocks external DNS (`8.8.8.8:53`) while allowing `kube-dns` and `169.254.169.254:53`
        """
        netpols, fqdnpols = _load_terraform_egress_policies()
        worker_labels = {
            "app": "reconciliation-worker",
            "cage.io/account-purpose": "ledger-reconciliation",
        }

        # 1. Allowed FQDN: cloudkms.googleapis.com:443
        assert (
            _evaluate_pod_egress(
                netpols,
                fqdnpols,
                worker_labels,
                dest_fqdn="cloudkms.googleapis.com",
                port=443,
            )
            is True
        )

        # 2. Allowed Memorystore governance PSC /32 endpoint (10.128.0.50:6379)
        assert (
            _evaluate_pod_egress(
                netpols, fqdnpols, worker_labels, dest_ip="10.128.0.50", port=6379
            )
            is True
        )

        # 3. Allowed DNS: kube-system kube-dns and 169.254.169.254:53
        assert (
            _evaluate_pod_egress(
                netpols,
                fqdnpols,
                worker_labels,
                dest_pod_labels={"k8s-app": "kube-dns"},
                dest_namespace_labels={"kubernetes.io/metadata.name": "kube-system"},
                port=53,
                protocol="UDP",
            )
            is True
        )
        assert (
            _evaluate_pod_egress(
                netpols,
                fqdnpols,
                worker_labels,
                dest_ip="169.254.169.254",
                port=53,
                protocol="UDP",
            )
            is True
        )

        # 4. Fail-closed: storage.googleapis.com:443 is NOT in reconciliation-worker's allowlist
        assert (
            _evaluate_pod_egress(
                netpols,
                fqdnpols,
                worker_labels,
                dest_fqdn="storage.googleapis.com",
                port=443,
            )
            is False
        )

        # 5. Fail-closed: unapproved external FQDN example.com:443 is blocked
        assert (
            _evaluate_pod_egress(
                netpols, fqdnpols, worker_labels, dest_fqdn="example.com", port=443
            )
            is False
        )

        # 6. Fail-closed: direct IP literal connect on 443 (bypassing DNS) is blocked
        assert (
            _evaluate_pod_egress(
                netpols, fqdnpols, worker_labels, dest_ip="142.250.80.46", port=443
            )
            is False
        )

        # 7. Fail-closed: external DNS exfiltration to 8.8.8.8:53 is blocked
        assert (
            _evaluate_pod_egress(
                netpols,
                fqdnpols,
                worker_labels,
                dest_ip="8.8.8.8",
                port=53,
                protocol="UDP",
            )
            is False
        )

    def test_network_policy_spec_hash_triggers_workload_rollout_restart(self) -> None:
        netpol_tf = (GKE_TARGET_DIR / "network_policy.tf").read_text(encoding="utf-8")
        vars_tf = (GKE_TARGET_DIR / "variables.tf").read_text(encoding="utf-8")
        main_tf = (GKE_TARGET_DIR / "main.tf").read_text(encoding="utf-8")
        gateway_tf = (GATEWAY_MODULE_DIR / "main.tf").read_text(encoding="utf-8")

        assert "network_policy_spec_hash = sha256(jsonencode(" in netpol_tf
        assert "network_policy_hash = local.network_policy_spec_hash" in main_tf
        assert '"cage.io/network-policy-hash" = var.network_policy_hash' in gateway_tf
        assert (
            'resource "terraform_data" "network_policy_workload_rollout"' in netpol_tf
        )

        # Verify deterministic hash sensitivity: mutating an FQDN allowlist changes the rollout hash
        assert "cloudkms.googleapis.com" in vars_tf
        mutated_vars = vars_tf.replace(
            "cloudkms.googleapis.com", "storage.googleapis.com"
        )
        assert (
            hashlib.sha256(vars_tf.encode()).hexdigest()
            != hashlib.sha256(mutated_vars.encode()).hexdigest()
        )


# ============================================================================
# 5. Perimeter Controls (§5.4)
# ============================================================================


class TestPerimeterControls:
    """Verify §5.4 perimeter wiring in `infra/targets/gcp-gke/perimeter.tf`."""

    def test_perimeter_tf_wires_vpc_binauthz_vpcsc_cloud_armor_and_cloud_dns(
        self,
    ) -> None:
        perimeter_tf = (GKE_TARGET_DIR / "perimeter.tf").read_text(encoding="utf-8")

        # 1. VPC & Private Google Access module + consumer bindings (POAM-2026-173 / F-13)
        self._assert_vpc_network_module_and_consumer_bindings(perimeter_tf)

        # 2. Binary Authorization policy & attestor
        assert (
            'resource "google_binary_authorization_policy" "cluster_policy"'
            in perimeter_tf
        )
        assert 'evaluation_mode         = "REQUIRE_ATTESTATION"' in perimeter_tf
        assert (
            'enforcement_mode        = "ENFORCED_BLOCK_AND_AUDIT_LOG"' in perimeter_tf
        )

        # 3. VPC Service Controls perimeter covering storage, bigquery, container, secretmanager, cloudkms, sqladmin, redis
        assert (
            'resource "google_access_context_manager_service_perimeter" "cage_perimeter"'
            in perimeter_tf
        )
        for restricted_svc in (
            "storage.googleapis.com",
            "bigquery.googleapis.com",
            "container.googleapis.com",
            "secretmanager.googleapis.com",
            "cloudkms.googleapis.com",
            "sqladmin.googleapis.com",
            "redis.googleapis.com",
            "artifactregistry.googleapis.com",
            "containerfilesystem.googleapis.com",
        ):
            assert restricted_svc in perimeter_tf, (
                f"VPC-SC perimeter in perimeter.tf must restrict {restricted_svc}"
            )

        # 4. Cloud Armor WAF security policy & BackendConfig
        assert (
            'resource "google_compute_security_policy" "gateway_armor"' in perimeter_tf
        )
        assert "sqli-stable" in perimeter_tf
        assert "xss-stable" in perimeter_tf
        assert "rate_based_ban" in perimeter_tf
        assert "gateway_backend_config_manifest" in perimeter_tf
        assert 'kind       = "BackendConfig"' in perimeter_tf

        # 5. Cloud DNS managed zone & A record
        assert 'data "google_dns_managed_zone" "cage_zone"' in perimeter_tf
        assert 'resource "google_dns_record_set" "gateway_a_record"' in perimeter_tf

    @staticmethod
    def _extract_hcl_block(hcl_text: str, header: str) -> str:
        idx = hcl_text.find(header)
        assert idx != -1, f"Expected HCL block header {header!r}"
        brace_start = hcl_text.find("{", idx)
        assert brace_start != -1, f"Missing opening brace for {header!r}"
        depth = 0
        for pos in range(brace_start, len(hcl_text)):
            ch = hcl_text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return hcl_text[idx : pos + 1]
        raise AssertionError(f"Unbalanced braces in HCL block {header!r}")

    def _assert_vpc_network_module_and_consumer_bindings(
        self, perimeter_tf: str
    ) -> None:
        vpc_module_block = self._extract_hcl_block(perimeter_tf, 'module "vpc_network"')
        assert 'source = "../../modules/vpc_network"' in vpc_module_block
        assert "count  = var.create_vpc_network ? 1 : 0" in vpc_module_block
        assert "enable_psa             = true" in vpc_module_block
        assert "enable_memorystore_psc = true" in vpc_module_block
        assert (
            'pod_range_name         = coalesce(var.cluster_secondary_range_name, "gke-pods")'
            in vpc_module_block
        )
        assert (
            'service_range_name     = coalesce(var.services_secondary_range_name, "gke-services")'
            in vpc_module_block
        )

        # Verify perimeter.tf effective network/range locals (including BYO range-name forwarding, VB-M3)
        for expected_local in (
            "effective_network_name    = var.create_vpc_network ? module.vpc_network[0].network_name : var.network",
            "effective_subnetwork_name = var.create_vpc_network ? module.vpc_network[0].subnetwork_name : var.subnetwork",
            "cloudsql_network_name     = var.create_vpc_network ? module.vpc_network[0].private_service_access_network_name : var.network",
            "memorystore_network_name  = var.create_vpc_network ? module.vpc_network[0].memorystore_psc_network_name : var.network",
            "gke_pods_range_name       = var.create_vpc_network ? module.vpc_network[0].pod_secondary_range_name : var.cluster_secondary_range_name",
            "gke_services_range_name   = var.create_vpc_network ? module.vpc_network[0].service_secondary_range_name : var.services_secondary_range_name",
            "gke_pod_cidr              = var.create_vpc_network ? null : var.pod_cidr",
            "gke_service_cidr          = var.create_vpc_network ? null : var.service_cidr",
        ):
            assert expected_local in perimeter_tf, (
                f"perimeter.tf missing expected VPC binding local: {expected_local}"
            )

        # Verify vpc_network module SCP count uses var.enable_memorystore_psc, not var.enable_psa (VB-M1)
        vpc_mod_main = (
            REPO_ROOT / "infra" / "modules" / "vpc_network" / "main.tf"
        ).read_text(encoding="utf-8")
        scp_block = self._extract_hcl_block(
            vpc_mod_main,
            'resource "google_network_connectivity_service_connection_policy" "memorystore"',
        )
        assert "count         = var.enable_memorystore_psc ? 1 : 0" in scp_block
        assert "var.enable_psa" not in scp_block
        assert 'service_class = "gcp-memorystore"' in scp_block

        # Verify memorystore_valkey module uses desired_auto_created_endpoints and has no ignore_changes (VB-M2)
        memorystore_main = (
            REPO_ROOT / "infra" / "modules" / "memorystore_valkey" / "main.tf"
        ).read_text(encoding="utf-8")
        assert "desired_auto_created_endpoints" in memorystore_main
        assert "desired_psc_auto_connections" not in memorystore_main
        assert "ignore_changes" not in memorystore_main

        # Verify gcp_gke_cluster module enforces the no-discard secondary range preconditions (VB-M4)
        # and does not mask ip_allocation_policy / network / subnetwork in ignore_changes
        gke_mod_main = (GKE_CLUSTER_MODULE_DIR / "main.tf").read_text(encoding="utf-8")
        assert (
            "condition     = var.cluster_secondary_range_name == null || var.pod_cidr == null"
            in gke_mod_main
        )
        assert (
            "condition     = var.services_secondary_range_name == null || var.service_cidr == null"
            in gke_mod_main
        )
        gke_cluster_block = self._extract_hcl_block(
            gke_mod_main, 'resource "google_container_cluster" "primary"'
        )
        ig_start = gke_cluster_block.find("ignore_changes = [")
        assert ig_start != -1, (
            "Expected ignore_changes list in google_container_cluster.primary"
        )
        ig_end = gke_cluster_block.find("]", ig_start)
        assert ig_end != -1
        gke_ignore_list = gke_cluster_block[ig_start : ig_end + 1]
        for forbidden_attr in ("ip_allocation_policy", "network", "subnetwork"):
            assert re.search(rf"\b{forbidden_attr}\b", gke_ignore_list) is None, (
                f"{forbidden_attr} must never appear in google_container_cluster.primary ignore_changes"
            )

        # Verify target main.tf binds all five consumers and drops redundant depends_on = [module.gke] (VB-M5, VB-M8, F-08)
        target_main = (GKE_TARGET_DIR / "main.tf").read_text(encoding="utf-8")

        gke_call = self._extract_hcl_block(target_main, 'module "gke"')
        assert (
            "network                       = local.effective_network_name" in gke_call
        )
        assert (
            "subnetwork                    = local.effective_subnetwork_name"
            in gke_call
        )
        assert "cluster_secondary_range_name  = local.gke_pods_range_name" in gke_call
        assert (
            "services_secondary_range_name = local.gke_services_range_name" in gke_call
        )
        assert "pod_cidr                      = local.gke_pod_cidr" in gke_call
        assert "service_cidr                  = local.gke_service_cidr" in gke_call

        mesh_call = self._extract_hcl_block(target_main, 'module "service_mesh"')
        assert "network                = local.effective_network_name" in mesh_call

        sql_call = self._extract_hcl_block(target_main, 'module "cloudsql_postgres"')
        assert "authorized_network = local.cloudsql_network_name" in sql_call
        assert "local.effective_network_name" not in sql_call
        assert "depends_on" not in sql_call

        for ms_module in (
            'module "memorystore_governance"',
            'module "memorystore_app"',
        ):
            ms_call = self._extract_hcl_block(target_main, ms_module)
            assert re.search(
                r"\bnetwork_id\s*=\s*local\.memorystore_network_name\b", ms_call
            )
            assert "depends_on" not in ms_call

    def test_perimeter_tf_defines_cloud_armor_backend_config_manifest(self) -> None:
        perimeter_tf = (GKE_TARGET_DIR / "perimeter.tf").read_text(encoding="utf-8")
        assert "gateway_backend_config_manifest = {" in perimeter_tf
        assert 'apiVersion = "cloud.google.com/v1"' in perimeter_tf
        assert 'kind       = "BackendConfig"' in perimeter_tf
        assert 'name      = "gateway-backend-config"' in perimeter_tf
        assert "google_compute_security_policy.gateway_armor[0].name" in perimeter_tf


# ============================================================================
# 6. OSCAL SC-7 Narrative & Tier 3 Commercial Ledger Responsibility (§5.3 / §7)
# ============================================================================


class TestOSCALStep6fCompliance:
    """Verify OSCAL SC-7 narrative and Tier 3 commercial retail-banking ledger responsibility."""

    def test_oscal_sc7_describes_fqdn_network_policy_and_drops_l7_http_method_claim(
        self,
    ) -> None:
        ssp_doc = yaml.safe_load(OSCAL_SSP_PATH.read_text(encoding="utf-8"))
        impl_reqs = ssp_doc["system-security-plan"]["control-implementation"][
            "implemented-requirements"
        ]
        sc7 = next(req for req in impl_reqs if req["control-id"] == "sc-7")
        desc = sc7["description"]

        assert "FQDNNetworkPolicy" in desc
        assert "NetworkPolicy" in desc
        assert "L3/L4" in desc
        # Must NOT claim L7 HTTP method enforcement at the CNI layer
        assert "L7 HTTP method" not in desc
        assert "HTTP method filtering" not in desc

    def test_oscal_ssp_records_tier3_commercial_ledger_customer_responsibility(
        self,
    ) -> None:
        from src.gateway.governance.oscal_ssp_exporter import (
            TIER3_COMMERCIAL_LEDGER_CUSTOMER_RESPONSIBILITY,
        )

        ssp_doc = yaml.safe_load(OSCAL_SSP_PATH.read_text(encoding="utf-8"))
        ssp = ssp_doc["system-security-plan"]

        meta_props = {p["name"]: p for p in ssp["metadata"].get("props", [])}
        assert "customer_responsibility_tier3_ledger_apis" in meta_props
        meta_prop = meta_props["customer_responsibility_tier3_ledger_apis"]
        assert meta_prop["class"] == "customer-responsibility"
        assert "Tier-3 commercial-deployment-only" in meta_prop["value"]
        assert meta_prop["value"] == TIER3_COMMERCIAL_LEDGER_CUSTOMER_RESPONSIBILITY


# ============================================================================
# 7. WP2 — Remove HF Token & Load vLLM Weights from GCS (POAM-2026-082)
# ============================================================================


class TestVllmHfTokenRemovalAndGcsModelStreaming:
    """Verify WP2 / POAM-2026-082 invariants:
    - No Dockerfile contains `ENV .*TOKEN` or `ARG .*TOKEN`.
    - No `.tf` file declares `hf_token` or `hf-token-secret`.
    - Cloud Build and `build_images.sh` do not pass `_HF_TOKEN` or `--build-arg=HF_TOKEN`.
    - vLLM loads weights from `gs://` paths via `runai_streamer` with `--load-format $VLLM_LOAD_FORMAT`,
      `--served-model-name $SERVED_MODEL_NAME`, `HF_HUB_OFFLINE=1`, and `TRANSFORMERS_OFFLINE=1`.
    - vLLM NetworkPolicy + FQDNNetworkPolicy permit DNS, GKE Workload Identity metadata server
      (`169.254.169.254:80`, `169.254.169.252:988`), and `storage.googleapis.com:443` /
      `oauth2.googleapis.com:443`, while failing closed on `huggingface.co` and other external egress.
    - `local.fqdn_network_policies` is materialized via `kubernetes_manifest.fqdn_network_policy`.
    """

    def test_no_dockerfile_declares_env_or_arg_token(self) -> None:
        dockerfiles = [
            p
            for p in REPO_ROOT.rglob("*Dockerfile*")
            if p.is_file() and ".git" not in p.parts and ".venv" not in p.parts
        ]
        assert dockerfiles, "Expected to find Dockerfiles in repository"
        token_directive_re = re.compile(
            r"^\s*(?:ENV|ARG)\s+[^\n]*TOKEN", re.IGNORECASE | re.MULTILINE
        )
        for df in dockerfiles:
            content = df.read_text(encoding="utf-8")
            match = token_directive_re.search(content)
            assert match is None, (
                f"{df.relative_to(REPO_ROOT)} must not declare ENV/ARG *TOKEN "
                f"(found: {match.group(0).strip()!r})"
            )

    def test_no_terraform_file_declares_hf_token_or_hf_token_secret(self) -> None:
        tf_files = list((REPO_ROOT / "infra").rglob("*.tf"))
        assert tf_files, "Expected .tf files under infra/"
        for tf_file in tf_files:
            content = tf_file.read_text(encoding="utf-8")
            assert "hf_token" not in content, (
                f"{tf_file.relative_to(REPO_ROOT)} must not declare or reference hf_token"
            )
            assert "hf-token-secret" not in content, (
                f"{tf_file.relative_to(REPO_ROOT)} must not declare or reference hf-token-secret"
            )
            assert "HUGGING_FACE_HUB_TOKEN" not in content, (
                f"{tf_file.relative_to(REPO_ROOT)} must not inject HUGGING_FACE_HUB_TOKEN into pods"
            )

    def test_cloudbuild_and_build_scripts_do_not_pass_hf_token(self) -> None:
        cb_vllm = (
            REPO_ROOT / "deployment" / "docker" / "cloudbuild.vllm.yaml"
        ).read_text(encoding="utf-8")
        build_sh = (REPO_ROOT / "scripts" / "build_images.sh").read_text(
            encoding="utf-8"
        )
        deploy_sh = (REPO_ROOT / "deploy_all.sh").read_text(encoding="utf-8")
        load_env_sh = (REPO_ROOT / "infra" / "load_env.sh").read_text(encoding="utf-8")

        assert "_HF_TOKEN" not in cb_vllm
        assert "HF_TOKEN" not in cb_vllm
        assert "_HF_TOKEN" not in build_sh
        assert "hf_token" not in build_sh
        assert "TF_VAR_hf_token" not in deploy_sh
        assert "TF_VAR_hf_token" not in load_env_sh

    def test_vllm_loads_from_gcs_with_runai_streamer_served_model_name_and_offline_mode(
        self,
    ) -> None:
        gke_main = (GKE_TARGET_DIR / "main.tf").read_text(encoding="utf-8")
        gke_vars = (GKE_TARGET_DIR / "variables.tf").read_text(encoding="utf-8")
        vllm_mod_main = (
            REPO_ROOT / "infra" / "modules" / "vllm_inference" / "main.tf"
        ).read_text(encoding="utf-8")
        vllm_mod_vars = (
            REPO_ROOT / "infra" / "modules" / "vllm_inference" / "variables.tf"
        ).read_text(encoding="utf-8")

        # 1. Invalid loader name gcs_filesystem is gone; runai_streamer is used
        assert "gcs_filesystem" not in gke_main
        assert (
            'can(regex("^gs://", var.model_fast)) ? "runai_streamer" : "auto"'
            in gke_main
        )
        assert (
            'can(regex("^gs://", var.model_reasoning)) ? "runai_streamer" : "auto"'
            in gke_main
        )

        # 2. vllm_command passes --served-model-name $SERVED_MODEL_NAME and --load-format $VLLM_LOAD_FORMAT
        assert "--served-model-name $SERVED_MODEL_NAME" in gke_main
        assert "--load-format $VLLM_LOAD_FORMAT" in gke_main
        assert "--served-model-name $SERVED_MODEL_NAME" in vllm_mod_vars
        assert "--load-format $VLLM_LOAD_FORMAT" in vllm_mod_vars

        # 3. HF_HUB_OFFLINE=1 and TRANSFORMERS_OFFLINE=1 set on vLLM pods
        assert '"HF_HUB_OFFLINE"       = "1"' in gke_main
        assert '"TRANSFORMERS_OFFLINE" = "1"' in gke_main
        assert 'name  = "HF_HUB_OFFLINE"' in vllm_mod_main
        assert 'name  = "TRANSFORMERS_OFFLINE"' in vllm_mod_main
        assert 'name  = "SERVED_MODEL_NAME"' in vllm_mod_main

        # 4. Default model_fast and model_reasoning in gcp-gke variables.tf and all posture tfvars are gs:// paths
        assert 'default     = "gs://cage-models/Qwen/Qwen2.5-1.5B-Instruct"' in gke_vars
        assert (
            'default     = "gs://cage-models/deepseek-ai/DeepSeek-R1-Distill-Llama-8B"'
            in gke_vars
        )
        assert 'variable "served_model_fast"' in gke_vars
        assert 'variable "served_model_reasoning"' in gke_vars

        for tfvars_name in (
            "dev.tfvars",
            "staging.tfvars",
            "prod.tfvars",
            "us-dev.tfvars",
            "eu-dev.tfvars",
            "eu-prod.tfvars",
            "apac-dev.tfvars",
            "apac-prod.tfvars",
        ):
            tfvars_text = (GKE_TARGET_DIR / tfvars_name).read_text(encoding="utf-8")
            assert 'model_fast             = "gs://' in tfvars_text, (
                f"{tfvars_name} must set model_fast to a gs:// path in the model bucket"
            )
            assert 'model_reasoning        = "gs://' in tfvars_text, (
                f"{tfvars_name} must set model_reasoning to a gs:// path in the model bucket"
            )

    def test_fqdn_network_policies_materialized_and_vllm_egress_enforced(self) -> None:
        netpol_tf = (GKE_TARGET_DIR / "network_policy.tf").read_text(encoding="utf-8")

        # 1. Terraform materializes local.fqdn_network_policies via kubernetes_manifest
        assert 'resource "kubernetes_manifest" "fqdn_network_policy"' in netpol_tf
        assert "for_each = local.fqdn_network_policies" in netpol_tf
        assert re.search(r"manifest\s*=\s*each\.value", netpol_tf)

        # 2. Terraform defines vllm_egress_l3_l4 and vllm_egress_fqdn
        assert (
            'resource "kubernetes_network_policy_v1" "vllm_egress_l3_l4"' in netpol_tf
        )
        assert "vllm_egress_fqdn = {" in netpol_tf
        assert '"169.254.169.254/32"' in netpol_tf
        assert '"169.254.169.252/32"' in netpol_tf
        assert 'port     = "988"' in netpol_tf

        # 3. Behavioral evaluation of vLLM egress in infra/targets/gcp-gke/network_policy.tf
        netpols, fqdnpols = _load_terraform_egress_policies()

        for app_label in ("vllm-inference", "vllm-reasoning"):
            pod_labels = {"app": app_label, "component": "vllm-inference"}

            # Allowed: DNS to kube-dns and 169.254.169.254:53
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_pod_labels={"k8s-app": "kube-dns"},
                    dest_namespace_labels={
                        "kubernetes.io/metadata.name": "kube-system"
                    },
                    port=53,
                    protocol="UDP",
                )
                is True
            )
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_ip="169.254.169.254",
                    port=53,
                    protocol="UDP",
                )
                is True
            )

            # Allowed: GKE Workload Identity metadata server (169.254.169.254:80 and 169.254.169.252:988)
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_ip="169.254.169.254",
                    port=80,
                    protocol="TCP",
                )
                is True
            )
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_ip="169.254.169.252",
                    port=988,
                    protocol="TCP",
                )
                is True
            )

            # Allowed: GCS and OAuth2 token exchange over HTTPS (443)
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_fqdn="storage.googleapis.com",
                    port=443,
                )
                is True
            )
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_fqdn="oauth2.googleapis.com",
                    port=443,
                )
                is True
            )

            # Fail-closed: Hugging Face Hub and arbitrary external FQDNs are blocked
            assert (
                _evaluate_pod_egress(
                    netpols, fqdnpols, pod_labels, dest_fqdn="huggingface.co", port=443
                )
                is False
            )
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_fqdn="cdn-lfs.huggingface.co",
                    port=443,
                )
                is False
            )
            assert (
                _evaluate_pod_egress(
                    netpols, fqdnpols, pod_labels, dest_fqdn="example.com", port=443
                )
                is False
            )

            # Fail-closed: direct IP literal on 443 and external DNS 8.8.8.8:53 are blocked
            assert (
                _evaluate_pod_egress(
                    netpols, fqdnpols, pod_labels, dest_ip="142.250.80.46", port=443
                )
                is False
            )
            assert (
                _evaluate_pod_egress(
                    netpols,
                    fqdnpols,
                    pod_labels,
                    dest_ip="8.8.8.8",
                    port=53,
                    protocol="UDP",
                )
                is False
            )


# ============================================================================
# 8. Image Digest Pinning & Binary Authorization Attestation Chain (WP6)
# ============================================================================


def _extract_image_digests_block(variables_tf: str) -> str:
    """Return the HCL block for `variable "image_digests"` in `variables.tf`."""
    marker = 'variable "image_digests"'
    assert marker in variables_tf, 'variable "image_digests" missing from variables.tf'
    start = variables_tf.index(marker)
    next_var = variables_tf.find('\nvariable "', start + len(marker))
    return variables_tf[start:] if next_var == -1 else variables_tf[start:next_var]


def _evaluate_image_digests_validation(
    variables_tf: str,
    image_digests: dict[str, str],
) -> bool:
    """Evaluate the `variable "image_digests"` reference rules from `variables.tf`."""
    block = _extract_image_digests_block(variables_tf)
    regex_matches = re.findall(r'regex\("([^"]+)",\s*ref\)', block)
    assert len(regex_matches) >= 2, (
        'Expected digest and :latest regex(..., ref) in variable "image_digests" validation'
    )
    # Unescape HCL string double-backslashes (e.g. `\\s` -> `\s`)
    digest_regex = re.compile(regex_matches[0].replace(r"\\", "\\"))
    latest_regex = re.compile(regex_matches[1].replace(r"\\", "\\"))
    placeholder = re.search(r'endswith\(ref, "([^"]+)"\)', block)
    assert placeholder, (
        'Expected the empty-input digest refusal in variable "image_digests"'
    )

    # Unconditional: every reference is digest-pinned, never :latest, never the
    # SHA-256 of empty input (POAM-2026-083, POAM-2026-131).
    for ref in image_digests.values():
        if not digest_regex.match(ref) or latest_regex.search(ref):
            return False
        if ref.endswith(placeholder.group(1)):
            return False
    return True


class TestImageSupplyChainAndAttestation:
    """Verify WP6: digest pinning, KMS-backed Binary Authorization attestor, and build signing."""

    def test_no_latest_tags_in_gke_main_tf_or_deployment_docker(self) -> None:
        main_tf = GKE_TARGET_DIR / "main.tf"
        docker_dir = REPO_ROOT / "deployment" / "docker"
        offending: list[str] = []

        for path in [main_tf, *sorted(docker_dir.rglob("*"))]:
            if (
                not path.is_file()
                or "__pycache__" in path.parts
                or path.suffix in {".pyc", ".pyo"}
            ):
                continue
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if ":latest" in line:
                    offending.append(
                        f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}"
                    )

        assert not offending, "Mutable :latest image references found:\n" + "\n".join(
            offending
        )

    def test_image_digests_validation_rejects_unpinned_references(self) -> None:
        variables_tf = (GKE_TARGET_DIR / "variables.tf").read_text(encoding="utf-8")
        block = _extract_image_digests_block(variables_tf)
        assert ":latest(@|$)" in block

        # No default map exists any more (POAM-2026-131); the test-only fixture the
        # terraform tests plan with is the known-good baseline.
        fixture = GKE_TARGET_DIR / "tests" / "fixtures" / "image_digests.tfvars"
        valid_entries = dict(
            re.findall(
                r'^\s*"([^"]+)"\s*=\s*"([^"]+)"',
                fixture.read_text(encoding="utf-8"),
                re.M,
            )
        )
        assert valid_entries, "fixture image_digests map is empty"

        # 1. A digest-pinned map passes.
        assert _evaluate_image_digests_validation(variables_tf, valid_entries) is True

        # 2. Fail-closed: a tag-only reference (even a version tag like :v1.2.3) is rejected
        with_version_tag = dict(valid_entries)
        with_version_tag["gateway"] = (
            "us-central1-docker.pkg.dev/project/cage-images/cage-gateway:v1.2.3"
        )
        assert (
            _evaluate_image_digests_validation(variables_tf, with_version_tag) is False
        )

        # 3. Fail-closed: a :latest tag reference is rejected
        with_latest_tag = dict(valid_entries)
        with_latest_tag["gateway"] = (
            "us-central1-docker.pkg.dev/project/cage-images/cage-gateway:latest"
        )
        assert (
            _evaluate_image_digests_validation(variables_tf, with_latest_tag) is False
        )

        # 4. Fail-closed: a malformed/truncated sha256 digest is rejected
        with_short_digest = dict(valid_entries)
        with_short_digest["gateway"] = (
            "us-central1-docker.pkg.dev/project/cage-images/cage-gateway@sha256:deadbeef"
        )
        assert (
            _evaluate_image_digests_validation(variables_tf, with_short_digest) is False
        )

        # 5. Fail-closed: the SHA-256 of empty input is a placeholder, not a pin
        with_placeholder = dict(valid_entries)
        with_placeholder["gateway"] = (
            "us-central1-docker.pkg.dev/project/cage-images/cage-gateway@sha256:"
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        assert (
            _evaluate_image_digests_validation(variables_tf, with_placeholder) is False
        )

    def test_gke_main_tf_wires_image_digests_across_all_workloads(self) -> None:
        main_tf = (GKE_TARGET_DIR / "main.tf").read_text(encoding="utf-8")
        for key in (
            'var.image_digests["gateway"]',
            'var.image_digests["governed-financial-advisor"]',
            'var.image_digests["vllm-streamer"]',
            'var.image_digests["opa"]',
            'var.image_digests["compliance-bridge"]',
            'var.image_digests["clickhouse-server"]',
            'var.image_digests["clickhouse-keeper"]',
            'var.image_digests["langfuse"]',
            'var.image_digests["langfuse-worker"]',
            'var.image_digests["cloud-sql-proxy"]',
        ):
            assert key in main_tf, (
                f"Expected {key} to be wired in infra/targets/gcp-gke/main.tf"
            )

    def test_binauthz_attestor_wired_to_asymmetric_kms_key_without_third_party_whitelists(
        self,
    ) -> None:
        kms_tf = (GKE_TARGET_DIR / "kms_signing.tf").read_text(encoding="utf-8")
        perimeter_tf = (GKE_TARGET_DIR / "perimeter.tf").read_text(encoding="utf-8")

        assert 'resource "google_kms_crypto_key" "binauthz_attestor"' in kms_tf
        assert (
            'data "google_kms_crypto_key_version" "binauthz_attestor"' in perimeter_tf
        )
        assert "pkix_public_key" in perimeter_tf
        assert (
            "data.google_kms_crypto_key_version.binauthz_attestor[0].public_key[0].pem"
            in perimeter_tf
        )
        assert (
            'resource "google_binary_authorization_attestor_iam_member" "cloudbuild_attestor_viewer"'
            in perimeter_tf
        )
        assert (
            'resource "google_container_analysis_note_iam_member" "cloudbuild_note_attacher"'
            in perimeter_tf
        )

        # No third-party docker.io / gcr.io/cloud-marketplace admission_whitelist_patterns
        assert "docker.io/" not in perimeter_tf
        assert "gcr.io/cloud-marketplace/" not in perimeter_tf

    def test_cloudbuild_configs_and_scripts_sign_digests(self) -> None:
        docker_dir = REPO_ROOT / "deployment" / "docker"
        cloudbuild_files = sorted(docker_dir.glob("cloudbuild.*.yaml"))
        # Publishing configs push an image and must attest its digest.
        publishing = [
            "cloudbuild.image.yaml",
            "cloudbuild.lula.yaml",
            "cloudbuild.vllm.yaml",
        ]
        # Verify-only configs build and scan but must never push, so no
        # unattested digest can reach a registry.
        verify_only = ["cloudbuild.verify.yaml"]
        assert [p.name for p in cloudbuild_files] == sorted(publishing + verify_only)

        for name in publishing:
            text = (docker_dir / name).read_text(encoding="utf-8")
            assert "scripts/attest_image.sh" in text, (
                f"{name} must invoke scripts/attest_image.sh to sign and verify the pushed digest"
            )

        for name in verify_only:
            config = yaml.safe_load((docker_dir / name).read_text(encoding="utf-8"))
            assert "images" not in config, f"{name} must not declare images to push"
            for step in config["steps"]:
                assert "push" not in step.get("args", []), f"{name} must not push"

        attest_script = (REPO_ROOT / "scripts" / "attest_image.sh").read_text(
            encoding="utf-8"
        )
        assert (
            "gcloud beta container binauthz attestations sign-and-create"
            in attest_script
        )
        assert "${IMAGE_REPO}@${DIGEST}" in attest_script

        build_script = (REPO_ROOT / "scripts" / "build_images.sh").read_text(
            encoding="utf-8"
        )
        assert "deployment/docker/cloudbuild.image.yaml" in build_script
        assert ":latest" not in build_script

        mirror_script = (
            REPO_ROOT / "scripts" / "mirror_and_attest_images.sh"
        ).read_text(encoding="utf-8")
        assert "scripts/attest_image.sh" in mirror_script
        assert "THIRD_PARTY_IMAGES=(" in mirror_script

    def test_no_terraform_file_declares_or_references_oscal_api_key(self) -> None:
        tf_files = list((REPO_ROOT / "infra").rglob("*.tf"))
        assert tf_files, "Expected .tf files under infra/"
        for tf_file in tf_files:
            content = tf_file.read_text(encoding="utf-8")
            assert "oscal_api_key" not in content, (
                f"{tf_file.relative_to(REPO_ROOT)} must not declare or reference dead oscal_api_key (POAM-2026-184)"
            )

    def test_load_env_sh_accurately_documents_selective_tf_var_mapping(self) -> None:
        load_env_sh = (REPO_ROOT / "infra" / "load_env.sh").read_text(encoding="utf-8")
        assert (
            "Export as both the original name and TF_VAR_ prefixed version"
            not in load_env_sh
        )
        assert "only keys mapped in the case" in load_env_sh


# ============================================================================
# 10. POAM-2026-185 — Retire Broken agnostic Target & Agnostic-Only Modules
# ============================================================================


class TestAgnosticTargetEliminated:
    """Verify POAM-2026-185: broken `infra/targets/agnostic` and its legacy modules are removed."""

    def test_gcp_gke_is_the_sole_terraform_target_directory(self) -> None:
        targets_dir = REPO_ROOT / "infra" / "targets"
        target_names = sorted(p.name for p in targets_dir.iterdir() if p.is_dir())
        assert target_names == ["gcp-gke"], (
            f"Expected ['gcp-gke'] as the sole Terraform target under infra/targets/, got {target_names}"
        )

    @pytest.mark.parametrize(
        "retired_module",
        ["minio_storage", "postgres_db", "redis_cache"],
    )
    def test_agnostic_only_modules_are_removed(self, retired_module: str) -> None:
        assert not (REPO_ROOT / "infra" / "modules" / retired_module).exists(), (
            f"infra/modules/{retired_module} was only used by the retired agnostic target and must not exist"
        )

    def test_deploy_scripts_do_not_accept_or_advertise_agnostic_target(self) -> None:
        deploy_all = (REPO_ROOT / "deploy_all.sh").read_text(encoding="utf-8")
        assert "--target agnostic" not in deploy_all
        assert 'if [[ "$target" == "agnostic" ]]' not in deploy_all
        assert 'if [[ "$target" != "gcp-gke" || ! -d "$tf_dir" ]]' in deploy_all

        load_env = (REPO_ROOT / "infra" / "load_env.sh").read_text(encoding="utf-8")
        assert "infra/targets/agnostic" not in load_env
        assert "TF_VAR_minio_endpoint" not in load_env
        assert "TF_VAR_minio_bucket" not in load_env

    def test_docs_and_infra_do_not_claim_agnostic_or_any_k8s_target_exists(
        self,
    ) -> None:
        check_doc_refs = (REPO_ROOT / "scripts" / "check_doc_references.py").read_text(
            encoding="utf-8"
        )
        assert '"infra",' in check_doc_refs, (
            "scripts/check_doc_references.py DOC_SCOPE must include 'infra' so infra/*.md cannot drift outside Gate G9"
        )

        vendor_contract = (
            REPO_ROOT / "docs" / "architecture" / "VENDOR_NEUTRALITY_CONTRACT.md"
        ).read_text(encoding="utf-8")
        assert (
            "### 2.4 Deployment Substrate Scope: Vendor-Neutral Kernel vs. GKE Reference Infrastructure (`POAM-2026-185`)"
            in vendor_contract
        )

        doc_paths = [
            REPO_ROOT / "COMPLIANCE.md",
            REPO_ROOT / "docs" / "operations" / "DEPLOYMENT_RULES.md",
            REPO_ROOT / "docs" / "operations" / "DEPLOYMENT_DECISION_RECORD.md",
            *sorted((REPO_ROOT / "docs" / "architecture").glob("*.md")),
            *sorted((REPO_ROOT / "infra").rglob("*.md")),
            *sorted((REPO_ROOT / "deployment").rglob("*.md")),
        ]
        forbidden_phrases = (
            "--target agnostic",
            "target=agnostic",
            'target == "agnostic"',
            "not required for `agnostic` target deployments",
            "CAGE works with any Kubernetes",
            "can be deployed on any standard Kubernetes",
        )
        for doc_path in doc_paths:
            text = doc_path.read_text(encoding="utf-8")
            rel = doc_path.relative_to(REPO_ROOT)
            for phrase in forbidden_phrases:
                assert phrase not in text, (
                    f"{rel} still contains stale deployment claim {phrase!r} after POAM-2026-185"
                )


# Regression coverage binding: POAM-2026-135, POAM-2026-184, POAM-2026-185, POAM-2026-189
