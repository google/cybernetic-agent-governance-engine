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

"""Unit and planted-mismatch tests for scripts/check_lula_rbac_parity.py."""

from __future__ import annotations

import functools
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest
import yaml

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]


@functools.cache
def _load_gate() -> ModuleType:
    path = REPO_ROOT / "scripts" / "check_lula_rbac_parity.py"
    spec = importlib.util.spec_from_file_location("check_lula_rbac_parity", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MINIMAL_LULA_CRON_TF = """\
variable "namespace" {
  type    = string
  default = "governance-stack"
}

variable "service_account_name" {
  type = string
}

resource "kubernetes_cluster_role_v1" "lula_reader" {
  metadata {
    name = "cage-lula-auditor-reader-${var.namespace}"
  }

  rule {
    api_groups = ["apps"]
    resources  = ["deployments"]
    verbs      = ["get", "list"]
  }

  rule {
    api_groups = ["policy.linkerd.io"]
    resources  = ["servers"]
    verbs      = ["get", "list"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "lula_reader" {
  metadata {
    name = "cage-lula-auditor-reader-${var.namespace}"
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.lula_reader.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = var.service_account_name
    namespace = var.namespace
  }
}

resource "kubernetes_role_v1" "lula_namespace_secrets_reader" {
  metadata {
    name      = "cage-lula-secrets-reader"
    namespace = var.namespace
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["gateway-secrets"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding_v1" "lula_namespace_secrets_reader" {
  metadata {
    name      = "cage-lula-secrets-reader"
    namespace = var.namespace
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.lula_namespace_secrets_reader.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = var.service_account_name
    namespace = var.namespace
  }
}
"""


def _write_synthetic_tree(
    tmp_path: Path,
    *,
    tf_body: str = _MINIMAL_LULA_CRON_TF,
    resources: list[dict[str, object]],
    header: str = "",
) -> Path:
    repo = tmp_path / "repo"
    lula_cron = repo / "infra" / "modules" / "lula_cron"
    lula_cron.mkdir(parents=True)
    (lula_cron / "main.tf").write_text(tf_body, encoding="utf-8")

    lula_dir = repo / "compliance" / "lula"
    lula_dir.mkdir(parents=True)
    payload = yaml.safe_dump(
        {
            "domain": {
                "type": "kubernetes",
                "kubernetes-spec": {"resources": resources},
            },
            "provider": {
                "type": "opa",
                "opa-spec": {"rego": "package lula\nvalidate if { true }\n"},
            },
        },
        sort_keys=False,
    )
    oscal = {
        "component-definition": {
            "back-matter": {
                "resources": [
                    {
                        "uuid": "00000000-0000-0000-0000-000000000001",
                        "title": "Lula Validation — Synthetic",
                        "description": payload,
                    }
                ]
            }
        }
    }
    text = (header + "\n" if header else "") + yaml.safe_dump(oscal, sort_keys=False)
    (lula_dir / "lula-validation-synth.yaml").write_text(text, encoding="utf-8")
    return repo


@pytest.mark.no_cover
def test_real_repo_lula_rbac_parity_passes() -> None:
    gate = _load_gate()
    report = gate.verify_lula_rbac_parity(REPO_ROOT, enforce_floors=True)
    assert len(report.queries_checked) >= gate.MIN_EXECUTED_K8S_RULES
    assert report.resolved_namespace == "governance-stack"


def test_matching_named_secret_get_and_cluster_list_passes(tmp_path: Path) -> None:
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "gw-secret",
                "resource-rule": {
                    "name": "gateway-secrets",
                    "group": "",
                    "version": "v1",
                    "resource": "secrets",
                    "namespaces": ["governance-stack"],
                },
            },
            {
                "name": "mesh-servers",
                "resource-rule": {
                    "group": "policy.linkerd.io",
                    "version": "v1beta3",
                    "resource": "servers",
                    "namespaces": ["governance-stack"],
                },
            },
        ],
    )
    report = gate.verify_lula_rbac_parity(repo, enforce_floors=False)
    assert len(report.queries_checked) == 2


def test_planted_unnamed_secret_list_regression_fails(tmp_path: Path) -> None:
    """Reproduces #1000: LIST secrets without resource-rule.name rejected by resource_names Role."""
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "cage-secrets",
                "resource-rule": {
                    "group": "",
                    "version": "v1",
                    "resource": "secrets",
                    "namespaces": ["governance-stack"],
                },
            }
        ],
    )
    with pytest.raises(
        gate.RbacParityError, match="LIST \\(no resource-rule\\.name\\)"
    ):
        gate.verify_lula_rbac_parity(repo, enforce_floors=False)


def test_planted_missing_crd_rule_regression_fails(tmp_path: Path) -> None:
    """Reproduces #1001: CRD added to ia3 without lula_reader ClusterRole rule."""
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "mesh-admission-policies",
                "resource-rule": {
                    "group": "admissionregistration.k8s.io",
                    "version": "v1",
                    "resource": "validatingadmissionpolicies",
                    "namespaces": [""],
                },
            }
        ],
    )
    with pytest.raises(gate.RbacParityError, match="validatingadmissionpolicies"):
        gate.verify_lula_rbac_parity(repo, enforce_floors=False)


def test_planted_wrong_namespace_for_role_fails(tmp_path: Path) -> None:
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "other-ns-secret",
                "resource-rule": {
                    "name": "gateway-secrets",
                    "group": "",
                    "version": "v1",
                    "resource": "secrets",
                    "namespaces": ["kube-system"],
                },
            }
        ],
    )
    with pytest.raises(gate.RbacParityError, match="kube-system"):
        gate.verify_lula_rbac_parity(repo, enforce_floors=False)


def test_planted_wrong_resource_name_fails(tmp_path: Path) -> None:
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "other-secret",
                "resource-rule": {
                    "name": "linkerd-identity-issuer",
                    "group": "",
                    "version": "v1",
                    "resource": "secrets",
                    "namespaces": ["governance-stack"],
                },
            }
        ],
    )
    with pytest.raises(gate.RbacParityError, match="linkerd-identity-issuer"):
        gate.verify_lula_rbac_parity(repo, enforce_floors=False)


def test_planned_manifest_is_excluded_until_activated(tmp_path: Path) -> None:
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        header="# cage-status: planned",
        resources=[
            {
                "name": "scanner-cronjob",
                "resource-rule": {
                    "group": "batch",
                    "version": "v1",
                    "resource": "cronjobs",
                    "namespaces": ["governance-stack"],
                },
            }
        ],
    )
    report = gate.verify_lula_rbac_parity(repo, enforce_floors=False)
    assert report.queries_checked == ()


def test_unbound_role_does_not_satisfy_query(tmp_path: Path) -> None:
    gate = _load_gate()
    unbound_tf = _MINIMAL_LULA_CRON_TF.replace(
        "name      = var.service_account_name",
        'name      = "some-other-sa"',
    )
    repo = _write_synthetic_tree(
        tmp_path,
        tf_body=unbound_tf,
        resources=[
            {
                "name": "deploys",
                "resource-rule": {
                    "group": "apps",
                    "version": "v1",
                    "resource": "deployments",
                    "namespaces": ["governance-stack"],
                },
            }
        ],
    )
    with pytest.raises(gate.RbacParityError, match="subject does not bind"):
        gate.verify_lula_rbac_parity(repo, enforce_floors=False)


def test_corpus_floor_enforced(tmp_path: Path) -> None:
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "deploys",
                "resource-rule": {
                    "group": "apps",
                    "version": "v1",
                    "resource": "deployments",
                    "namespaces": ["governance-stack"],
                },
            }
        ],
    )
    with pytest.raises(gate.RbacParityError, match="Corpus floor check failed"):
        gate.verify_lula_rbac_parity(repo, enforce_floors=True)


@pytest.mark.no_cover
@pytest.mark.parametrize(
    ("region", "expected_min"),
    [
        ("ALL", 23),
        ("US_FED", 20),
        ("EU_ECB", 8),
        ("APAC_MAS", 5),
    ],
)
def test_live_repo_rbac_parity_passes_for_each_region(
    region: str, expected_min: int
) -> None:
    gate = _load_gate()
    assert gate.MIN_EXECUTED_K8S_RULES_BY_REGION[region] == expected_min
    report = gate.verify_lula_rbac_parity(REPO_ROOT, enforce_floors=True, region=region)
    assert len(report.queries_checked) >= expected_min
    assert gate.main(["--region", region]) == 0


def test_region_scoping_rejects_below_regional_k8s_floor(tmp_path: Path) -> None:
    gate = _load_gate()
    repo = _write_synthetic_tree(
        tmp_path,
        resources=[
            {
                "name": "deploys",
                "resource-rule": {
                    "group": "apps",
                    "version": "v1",
                    "resource": "deployments",
                    "namespaces": ["governance-stack"],
                },
            }
        ],
    )
    with pytest.raises(
        gate.RbacParityError, match=r"Corpus floor check failed \(EU_ECB\).*min_rules=8"
    ):
        gate.verify_lula_rbac_parity(repo, enforce_floors=True, region="EU_ECB")


def test_gate_wired_into_ci_and_precommit_hooks() -> None:
    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    hooks_sh = (REPO_ROOT / "scripts" / "setup_git_hooks.sh").read_text(
        encoding="utf-8"
    )
    assert "scripts/check_lula_rbac_parity.py" in ci_yml
    assert "scripts/check_lula_rbac_parity.py" in hooks_sh
