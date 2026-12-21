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
"""POAM-2026-307 regression guards for non-prod GKE Fleet Connect Gateway access."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
GKE_TARGET_DIR = REPO_ROOT / "infra" / "targets" / "gcp-gke"
CONNECT_GATEWAY_TF = GKE_TARGET_DIR / "connect_gateway.tf"
PROVIDERS_TF = GKE_TARGET_DIR / "providers.tf"
OUTPUTS_TF = GKE_TARGET_DIR / "outputs.tf"
LIVE_VERIFIER_TF = GKE_TARGET_DIR / "live_verifier.tf"
BOOTSTRAP_SCRIPT = REPO_ROOT / "scripts" / "bootstrap_gcp_project.sh"
DEPLOY_SCRIPT = REPO_ROOT / "deploy_all.sh"


def _strip_hcl_comments(text: str) -> str:
    return "\n".join(
        re.sub(r"\s+#.*$", "", line)
        for line in text.splitlines()
        if not line.lstrip().startswith(("#", "//"))
    )


def test_connect_gateway_is_strictly_non_prod_and_composes_with_live_verifier() -> None:
    tf_text = _strip_hcl_comments(CONNECT_GATEWAY_TF.read_text(encoding="utf-8"))
    outputs_text = _strip_hcl_comments(OUTPUTS_TF.read_text(encoding="utf-8"))

    # Plan-time non-prod gates must remain in resource preconditions (never standalone terraform_data).
    assert "terraform_data" not in tf_text
    assert (
        'contains(["prod", "production"], lower(trimspace(var.environment)))' in tf_text
    )
    assert tf_text.count("!local.connect_gateway_is_prod") >= 5

    # Enabling Connect Gateway without live_test_operator_principals must fail via
    # resource precondition rather than silently skipping live_verifier IAM or Fleet provisioning.
    assert "local.connect_gateway_verifier_iam_active" in tf_text
    assert tf_text.count("local.live_verifier_enabled") >= 4
    assert "local.live_verifier_email" in tf_text

    # Exact non-prod API surface required for Fleet Connect Gateway.
    for api in (
        "gkehub.googleapis.com",
        "gkeconnect.googleapis.com",
        "connectgateway.googleapis.com",
    ):
        assert api in tf_text

    # Connect Gateway IAM bindings must compose strictly with cage-live-verifier
    # and optional non-prod cage-gate-w-operator without creating direct human or cluster-admin backdoors.
    assert "roles/gkehub.gatewayAdmin" in tf_text
    assert "roles/gkehub.viewer" in tf_text
    # Exclude only the two SA token-creator blocks / precondition error strings referencing principals.
    stripped_gate_w_token_creator = re.sub(
        r'resource\s+"google_service_account_iam_binding"\s+"gate_w_operator_token_creator"\s*\{[^}]*\}',
        "",
        tf_text,
    )
    assert "var.live_test_operator_principals" not in re.sub(
        r"local\.live_verifier_enabled", "", stripped_gate_w_token_creator
    )
    # Only the single-namespace reader ClusterRole (namespaces get on governance-stack) may exist.
    cluster_role_blocks = re.findall(
        r'resource\s+"kubernetes_cluster_role_v1"\s+"([^"]+)"\s*\{(.*?)\n\}',
        tf_text,
        re.DOTALL,
    )
    assert [name for name, _ in cluster_role_blocks] == ["gate_w_operator_ns_reader"]
    assert 'resources      = ["namespaces"]' in cluster_role_blocks[0][1]
    assert 'verbs          = ["get"]' in cluster_role_blocks[0][1]
    assert "cluster-admin" not in tf_text
    assert "master_authorized_networks_config" not in tf_text

    # Output command must always invoke the programmatic Connect Gateway kubeconfig
    # wrapper with cage-live-verifier impersonation (never raw get-credentials).
    gw_output = re.search(
        r'output\s+"kubectl_connect_gateway_command"\s*\{(.*?)\n\}',
        outputs_text,
        re.DOTALL,
    )
    assert gw_output is not None
    assert "scripts/connect_gateway_kubeconfig.py configure" in gw_output.group(1)
    assert "--impersonate-service-account=" in gw_output.group(1)
    assert "gcloud container fleet memberships get-credentials" not in outputs_text


def test_live_verifier_portforward_supports_connect_gateway_without_exec_or_secrets() -> (
    None
):
    lv_text = _strip_hcl_comments(LIVE_VERIFIER_TF.read_text(encoding="utf-8"))

    portforward_rule = re.search(
        r'resources\s*=\s*\[\s*"pods/portforward"\s*\]\s*verbs\s*=\s*\[(.*?)\]',
        lv_text,
        re.DOTALL,
    )
    assert portforward_rule is not None
    verbs = set(re.findall(r'"([^"]+)"', portforward_rule.group(1)))
    assert {"get", "create"} <= verbs

    # Ensure Connect Gateway composition never opens pods/exec or secrets.
    assert '"pods/exec"' not in lv_text
    assert '"secrets"' not in lv_text


def test_bootstrap_script_scopes_connect_gateway_apis_to_non_prod() -> None:
    script = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")

    # Connect Gateway APIs must live behind the non-prod guard rather than
    # unconditionally inside REQUIRED_APIS for prod projects.
    req_block = re.search(r"REQUIRED_APIS=\((.*?)\)", script, re.DOTALL)
    assert req_block is not None
    for api in (
        "gkehub.googleapis.com",
        "gkeconnect.googleapis.com",
        "connectgateway.googleapis.com",
    ):
        assert api not in req_block.group(1)
        assert api in script

    assert 'if [[ "$ENV" != "prod" ]]; then' in script
    assert '--service="gkehub.googleapis.com"' in script


def test_providers_route_non_prod_via_connect_gateway_without_bypassing_prod() -> None:
    """POAM-2026-307: Kubernetes & Helm providers route via Connect Gateway in non-prod only."""
    providers_text = _strip_hcl_comments(PROVIDERS_TF.read_text(encoding="utf-8"))
    connect_gw_text = _strip_hcl_comments(
        CONNECT_GATEWAY_TF.read_text(encoding="utf-8")
    )
    deploy_text = DEPLOY_SCRIPT.read_text(encoding="utf-8")

    # Both providers must consume the same Connect Gateway-aware host/CA locals
    # so Helm and Kubernetes cannot drift back to direct cluster_endpoint dials.
    for provider_name in ("kubernetes", "helm"):
        block = re.search(
            rf'provider\s+"{provider_name}"\s*\{{(.*?)\n\}}',
            providers_text,
            re.DOTALL,
        )
        assert block is not None, f"Missing provider {provider_name!r} in providers.tf"
        assert "local.kubernetes_provider_host" in block.group(1)
        assert "local.kubernetes_provider_ca_certificate" in block.group(1)
        assert "cluster_endpoint" not in block.group(1)

    assert "var.bootstrap_without_cluster" in providers_text
    assert "local.connect_gateway_enabled" in providers_text
    assert "google_gke_hub_membership.primary[0].location" in providers_text
    assert "google_gke_hub_membership.primary[0].membership_id" in providers_text
    assert "connectgateway.googleapis.com" in providers_text
    assert "data.google_project.current.number" in providers_text
    assert "module.gke.cluster_endpoint" in providers_text
    assert "base64decode(module.gke.cluster_ca_certificate)" in providers_text

    # Stage 1 must provision the Fleet membership so Stage 2 providers can
    # immediately authenticate via Connect Gateway on clean projects.
    assert "bootstrap_without_cluster" not in re.search(
        r"connect_gateway_membership_active\s*=\s*\((.*?)\)",
        connect_gw_text,
        re.DOTALL,
    ).group(1)
    assert '"-target=google_gke_hub_membership.primary"' in deploy_text

    # POAM-2026-308: port_forward.sh and staging_lifecycle.sh must route through
    # connect_gateway_kubeconfig.py so --use_application_default_credentials cannot slip back in.
    pf_text = (REPO_ROOT / "scripts" / "port_forward.sh").read_text(encoding="utf-8")
    lifecycle_text = (REPO_ROOT / "scripts" / "staging_lifecycle.sh").read_text(
        encoding="utf-8"
    )
    assert "connect_gateway_kubeconfig.py" in pf_text
    assert "--require-connect-gateway" in pf_text
    assert "connect_gateway_kubeconfig.py" in lifecycle_text
    assert "run_as_live_verifier" in lifecycle_text
