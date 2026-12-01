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
"""Infrastructure regression guards for POAM-2026-275 IaC hardening."""

from __future__ import annotations

import pathlib
import re

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_GKE_DIR = _REPO_ROOT / "infra" / "targets" / "gcp-gke"
_MODULES_DIR = _REPO_ROOT / "infra" / "modules"

_ENFORCING_TFVARS = (
    "staging.tfvars",
    "prod.tfvars",
    "eu-prod.tfvars",
    "apac-prod.tfvars",
    "eu-dev.tfvars",
    "apac-dev.tfvars",
)
_EXAMPLE_PLACEHOLDER_RE = re.compile(r"(?i)(?:@|\.)example(?:\.(?:com|org|net))?")


def _strip_comments(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def test_enforcing_tfvars_contain_no_example_placeholders() -> None:
    """Enforcing .tfvars profiles must not ship .example or @example.* HITL anchors."""
    for name in _ENFORCING_TFVARS:
        text = _strip_comments((_GKE_DIR / name).read_text(encoding="utf-8"))
        assert not _EXAMPLE_PLACEHOLDER_RE.search(text), (
            f"{name} still contains .example / @example.* HITL placeholder values"
        )


def test_webauthn_variable_defaults_have_no_example_domains() -> None:
    """gateway, compliance_bridge, and gcp-gke must not default WebAuthn RP ID/origins to .example."""
    checks = (
        (
            _MODULES_DIR / "gateway" / "variables.tf",
            "webauthn_rp_id",
            "webauthn_allowed_origins",
        ),
        (
            _MODULES_DIR / "compliance_bridge" / "variables.tf",
            "webauthn_rp_id",
            "webauthn_allowed_origins",
        ),
        (
            _GKE_DIR / "variables.tf",
            "operator_webauthn_rp_id",
            "operator_webauthn_allowed_origins",
        ),
    )
    for path, rp_var, origins_var in checks:
        text = path.read_text(encoding="utf-8")
        rp_match = re.search(rf'(?ms)variable "{rp_var}" \{{(.*?)^\}}', text)
        origins_match = re.search(rf'(?ms)variable "{origins_var}" \{{(.*?)^\}}', text)
        assert rp_match is not None and re.search(
            r'default\s*=\s*""', rp_match.group(1)
        ), f"{path.relative_to(_REPO_ROOT)}:{rp_var} must default to empty string"
        assert origins_match is not None and re.search(
            r"default\s*=\s*\[\]", origins_match.group(1)
        ), f"{path.relative_to(_REPO_ROOT)}:{origins_var} must default to empty list"


def test_operator_oidc_audience_defaults_to_empty() -> None:
    """gcp-gke and compliance_bridge must default operator_oidc_audience to empty (POAM-2026-280)."""
    for path in (
        _MODULES_DIR / "compliance_bridge" / "variables.tf",
        _GKE_DIR / "variables.tf",
    ):
        text = path.read_text(encoding="utf-8")
        match = re.search(r'(?ms)variable "operator_oidc_audience" \{(.*?)^\}', text)
        assert match is not None and re.search(r'default\s*=\s*""', match.group(1)), (
            f"{path.relative_to(_REPO_ROOT)}:operator_oidc_audience must default to empty string"
        )


def test_enforcing_cluster_controls_guard_is_wired_to_cluster_targets() -> None:
    """main.tf must declare enforcing_cluster_controls_guard and wire it to module.gke, namespace, service_mesh."""
    main_tf = (_GKE_DIR / "main.tf").read_text(encoding="utf-8")
    assert 'resource "terraform_data" "enforcing_cluster_controls_guard"' in main_tf
    assert (
        "!local.enforcing_posture || (\n"
        "        var.enable_pod_security_standards &&\n"
        '        var.pod_security_level != "privileged" &&\n'
        "        var.enable_cmek &&\n"
        "        var.enable_binary_authorization\n"
        "      )"
    ) in main_tf
    for consumer in ('module "gke"', 'module "namespace"', 'module "service_mesh"'):
        idx = main_tf.find(consumer)
        assert idx != -1, f"Missing {consumer} in main.tf"
        next_mod = main_tf.find("\nmodule ", idx + len(consumer))
        end = next_mod if next_mod != -1 else len(main_tf)
        assert "terraform_data.enforcing_cluster_controls_guard" in main_tf[idx:end], (
            f"{consumer} must depend on terraform_data.enforcing_cluster_controls_guard"
        )


def test_cloud_armor_backend_config_materialized_and_attached_to_gateway() -> None:
    """Cloud Armor BackendConfig must be materialized in K8s and bound onto kubernetes_service.gateway."""
    perimeter_tf = (_GKE_DIR / "perimeter.tf").read_text(encoding="utf-8")
    assert 'resource "kubernetes_manifest" "gateway_backend_config"' in perimeter_tf
    assert "manifest = local.gateway_backend_config_manifest" in perimeter_tf

    gke_main_tf = (_GKE_DIR / "main.tf").read_text(encoding="utf-8")
    assert re.search(
        r'backend_config_name\s*=\s*var\.enable_cloud_armor\s*\?\s*local\.gateway_backend_config_manifest\.metadata\.name\s*:\s*""',
        gke_main_tf,
    )
    assert "kubernetes_manifest.gateway_backend_config" in gke_main_tf

    gw_main_tf = (_MODULES_DIR / "gateway" / "main.tf").read_text(encoding="utf-8")
    assert '"cloud.google.com/backend-config" = jsonencode({' in gw_main_tf


def test_lula_cron_secrets_rbac_is_least_privilege() -> None:
    """lula_cron namespace Role must restrict Secrets reads to gateway-secrets with get only."""
    lula_tf = (_MODULES_DIR / "lula_cron" / "main.tf").read_text(encoding="utf-8")
    role_idx = lula_tf.find(
        'resource "kubernetes_role_v1" "lula_namespace_secrets_reader"'
    )
    assert role_idx != -1
    role_block = lula_tf[role_idx : role_idx + 800]
    assert 'resources      = ["secrets"]' in role_block
    assert 'resource_names = ["gateway-secrets"]' in role_block
    assert 'verbs          = ["get"]' in role_block


def test_legacy_manual_secret_scripts_are_retired() -> None:
    """Legacy manual-secret CLI scripts creating/patching secrets outside Terraform must not exist."""
    retired = (
        "create_secret_manual.py",
        "fix_langsmith.py",
        "rebuild_backend.py",
        "setup_reconciliation_secret.sh",
    )
    for filename in retired:
        assert not (_REPO_ROOT / "deployment" / "scripts" / filename).exists(), (
            f"Retired manual secret script still present: deployment/scripts/{filename}"
        )


def test_ci_terraform_test_runs_gateway_module_tests() -> None:
    """ci.yml::terraform-test must execute terraform test for infra/modules/gateway."""
    ci_yml = (_REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    assert "terraform -chdir=infra/modules/gateway test" in ci_yml
