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

# ─── Scoped Live-Test Verifier Identity & Admission Guard (POAM-2026-285) ────
# NIST SP 800-53 AC-6 (Least Privilege), CM-7 (Least Functionality), CA-7.
#
# Prevents workstation live suites (--run-integration, --run-e2e,
# --run-live-external, Gate W probes) from executing under a maintainer's
# personal roles/owner user principal while avoiding deployer privilege
# (sa-cage-deployer) or custody-chain modification:
#   1. Provisions cage-live-verifier exclusively in non-prod when explicit
#      operator principals are declared (0 resources in prod/production).
#   2. Binds roles/iam.serviceAccountTokenCreator strictly on the verifier SA
#      resource (never at project level).
#   3. Grants only roles/container.clusterViewer + explicit K8s Roles (zero
#      secrets reads, zero pods/exec, zero cronjobs/deployments patch/scale —
#      keeping Lula audit quiescing strictly on sa-cage-deployer so the verifier
#      cannot suppress evidence of failure).
#   4. Grants read-only roles/storage.objectViewer on the WORM bucket and
#      conditions roles/storage.objectCreator strictly on the sibling `live-tests/`
#      prefix (evidence-stream/ custody write and delete remain denied).
#   5. Pairs RBAC with `restricted` PSA on `default` and a fail-closed,
#      principal-scoped ValidatingAdmissionPolicy pinning `default` Pods to
#      automountServiceAccountToken=false and governance-stack Jobs to
#      cage-advisor-sa (zero GSA, zero K8s RBAC) with token automount disabled.

locals {
  live_verifier_is_prod        = contains(["prod", "production"], lower(trimspace(var.environment)))
  live_verifier_enabled        = !local.live_verifier_is_prod && length(var.live_test_operator_principals) > 0
  live_verifier_sa_id          = "cage-live-verifier"
  live_verifier_max_principals = 3
  live_verifier_principals_valid_shape = alltrue([
    for p in var.live_test_operator_principals :
    can(regex("^(user|serviceAccount|group):[^\\s@]+@[^\\s@]+\\.[^\\s]+$", p)) &&
    !contains(["allUsers", "allAuthenticatedUsers"], p) &&
    p != "serviceAccount:${google_service_account.deployer.account_id}@${var.project_id}.iam.gserviceaccount.com" &&
    !can(regex("^serviceAccount:[0-9]+-compute@developer\\.gserviceaccount\\.com$", p))
  ])
  live_verifier_email = (
    local.live_verifier_enabled
    ? google_service_account.live_verifier[0].email
    : ""
  )
}

resource "google_service_account" "live_verifier" {
  count = length(var.live_test_operator_principals) > 0 || local.live_verifier_enabled ? 1 : 0

  account_id   = local.live_verifier_sa_id
  display_name = "CAGE Live Test Verifier"
  description  = "Least-privilege impersonated identity for workstation live suites (POAM-2026-285 Option B; non-prod only)"
  project      = var.project_id

  lifecycle {
    precondition {
      condition     = !local.live_verifier_is_prod
      error_message = "POAM-2026-285: live_test_operator_principals and cage-live-verifier are strictly prohibited in prod/production environments."
    }
    precondition {
      condition     = length(var.live_test_operator_principals) <= local.live_verifier_max_principals
      error_message = "POAM-2026-285: live_test_operator_principals must contain at most 3 principals."
    }
    precondition {
      condition     = local.live_verifier_principals_valid_shape
      error_message = "POAM-2026-285: every live_test_operator_principals entry must be user:/serviceAccount:/group:<email> (no wildcards or sa-cage-deployer)."
    }
  }
}

resource "google_service_account_iam_binding" "live_verifier_token_creator" {
  count = length(var.live_test_operator_principals) > 0 ? 1 : 0

  service_account_id = google_service_account.live_verifier[0].name
  role               = "roles/iam.serviceAccountTokenCreator"
  members            = var.live_test_operator_principals

  lifecycle {
    precondition {
      condition     = !local.live_verifier_is_prod && length(var.live_test_operator_principals) <= local.live_verifier_max_principals && local.live_verifier_principals_valid_shape
      error_message = "POAM-2026-285: SA-level tokenCreator binding is permitted only for <= 3 non-prod named operator principals."
    }
  }
}

# Cluster endpoint discovery (`gcloud container clusters get-credentials`) only;
# Kubernetes authorization comes strictly from the explicit Roles below.
resource "google_project_iam_member" "live_verifier_cluster_viewer" {
  count = local.live_verifier_enabled ? 1 : 0

  project = var.project_id
  role    = "roles/container.clusterViewer"
  member  = "serviceAccount:${google_service_account.live_verifier[0].email}"
}

resource "google_project_iam_member" "live_verifier_logging_viewer" {
  count = local.live_verifier_enabled ? 1 : 0

  project = var.project_id
  role    = "roles/logging.privateLogViewer"
  member  = "serviceAccount:${google_service_account.live_verifier[0].email}"
}

resource "google_project_iam_member" "live_verifier_monitoring_viewer" {
  count = local.live_verifier_enabled ? 1 : 0

  project = var.project_id
  role    = "roles/monitoring.viewer"
  member  = "serviceAccount:${google_service_account.live_verifier[0].email}"
}

resource "google_privateca_ca_pool_iam_member" "live_verifier_cas_requester" {
  count = local.live_verifier_enabled ? 1 : 0

  ca_pool = module.service_mesh.ca_pool_id
  role    = "roles/privateca.certificateRequester"
  member  = "serviceAccount:${google_service_account.live_verifier[0].email}"
}

resource "google_storage_bucket_iam_member" "live_verifier_worm_viewer" {
  count = local.live_verifier_enabled && !var.external_evidence_domain_enabled ? 1 : 0

  bucket = module.worm_bucket.bucket_name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.live_verifier[0].email}"
}

resource "google_storage_bucket_iam_member" "live_verifier_worm_live_tests_creator" {
  count = local.live_verifier_enabled && !var.external_evidence_domain_enabled && !var.certification_mode ? 1 : 0

  bucket = module.worm_bucket.bucket_name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.live_verifier[0].email}"

  condition {
    title       = "live_tests_prefix_only"
    description = "Allow writing synthetic non-evidentiary live-test objects only under live-tests/; evidence-stream/ custody writes and all deletes remain denied."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${module.worm_bucket.bucket_name}/objects/live-tests/\")"
  }
}

resource "kubernetes_role_v1" "live_verifier_governance_stack" {
  count = local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name      = "cage-live-verifier"
    namespace = module.namespace.name
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  # Read-only inspection of workloads and ConfigMaps (no secrets, no pods/exec,
  # no cronjobs/deployments patch/scale to prevent suppressing Lula or gateway).
  rule {
    api_groups = [""]
    resources  = ["pods", "pods/log", "services", "configmaps"]
    verbs      = ["get", "list", "watch"]
  }

  # E2E suite ConfigMaps (paired with live-verifier-guard VAP name scoping).
  rule {
    api_groups = [""]
    resources  = ["configmaps"]
    verbs      = ["create"]
  }

  rule {
    api_groups = [""]
    resources  = ["configmaps"]
    resource_names = [
      "cage-gate-w-seed-runner",
      "cage-verify-trade-e2e-a-runner",
      "cage-verify-trade-e2e-b-runner",
    ]
    verbs = ["update", "patch", "delete"]
  }

  rule {
    api_groups = [""]
    resources  = ["pods/portforward"]
    # Direct kubectl port-forward uses POST ("create"), while Fleet Connect
    # Gateway WebSocket tunneling also requires "get" on pods/portforward
    # (POAM-2026-307). pods/exec and pods/attach remain excluded.
    verbs = ["get", "create"]
  }

  rule {
    api_groups = ["apps"]
    resources  = ["deployments"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = ["discovery.k8s.io"]
    resources  = ["endpointslices"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = ["batch"]
    resources  = ["cronjobs"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = ["batch"]
    resources  = ["jobs"]
    verbs      = ["get", "list", "watch", "create", "delete"]
  }

  depends_on = [module.gke, module.namespace]
}

resource "kubernetes_role_binding_v1" "live_verifier_governance_stack" {
  count = local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name      = "cage-live-verifier"
    namespace = module.namespace.name
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.live_verifier_governance_stack[0].metadata[0].name
  }

  subject {
    kind      = "User"
    name      = google_service_account.live_verifier[0].email
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_role_v1" "live_verifier_default_probe" {
  count = local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name      = "cage-live-verifier-binauthz-probe"
    namespace = "default"
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get", "list", "create", "delete"]
  }

  depends_on = [module.gke]
}

resource "kubernetes_role_binding_v1" "live_verifier_default_probe" {
  count = local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name      = "cage-live-verifier-binauthz-probe"
    namespace = "default"
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.live_verifier_default_probe[0].metadata[0].name
  }

  subject {
    kind      = "User"
    name      = google_service_account.live_verifier[0].email
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_labels" "default_namespace_restricted_psa" {
  count = !var.bootstrap_without_cluster ? 1 : 0

  api_version = "v1"
  kind        = "Namespace"

  metadata {
    name = "default"
  }

  labels = {
    "pod-security.kubernetes.io/enforce"         = "restricted"
    "pod-security.kubernetes.io/enforce-version" = "latest"
    "pod-security.kubernetes.io/audit"           = "restricted"
    "pod-security.kubernetes.io/audit-version"   = "latest"
    "pod-security.kubernetes.io/warn"            = "restricted"
    "pod-security.kubernetes.io/warn-version"    = "latest"
  }

  depends_on = [module.gke]
}

resource "helm_release" "live_verifier_guard" {
  count = local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  name            = "live-verifier-guard"
  chart           = "${path.module}/charts/live-verifier-guard"
  namespace       = module.namespace.name
  upgrade_install = true
  atomic          = true
  cleanup_on_fail = true
  timeout         = 180

  values = [yamlencode({
    verifierUsername         = google_service_account.live_verifier[0].email
    gateWOperatorUsername    = local.connect_gateway_enabled ? google_service_account.gate_w_operator[0].email : ""
    governanceNamespace      = module.namespace.name
    allowedJobServiceAccount = local.ksa_advisor
    lulaJobServiceAccount    = local.ksa_lula
    templateSha256           = filesha256("${path.module}/charts/live-verifier-guard/templates/live-verifier-guard.yaml")
    operatorTemplateSha256   = filesha256("${path.module}/charts/live-verifier-guard/templates/gate-w-operator-guard.yaml")
  })]

  depends_on = [
    module.gke,
    module.namespace,
    kubernetes_role_binding_v1.live_verifier_governance_stack,
    kubernetes_role_binding_v1.live_verifier_default_probe,
    kubernetes_labels.default_namespace_restricted_psa,
  ]
}
