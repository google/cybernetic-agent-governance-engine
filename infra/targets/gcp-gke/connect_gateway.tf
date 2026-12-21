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

# ─── Non-Prod Connect Gateway & Fleet Membership (POAM-2026-307) ──────────────
#
# Enables operator workstation / shared-NAT access to non-prod GKE clusters
# (e.g. cage-staging) through Google Cloud Fleet Connect Gateway without
# adding ephemeral /24–/16 NAT ranges to master_authorized_networks_config or
# relaxing local.enforcing_posture (POAM-2026-126 / control_plane_access_guard).
#
# Security boundaries enforced at plan time:
#   1. Strictly prohibited in prod/production: defaults to enabled in non-prod
#      and disabled in prod, and refuses explicit enable_connect_gateway = true
#      in prod/production via resource lifecycle preconditions.
#   2. API enablement is scoped non-prod only (gkehub, gkeconnect,
#      connectgateway) so prod keeps the minimal core API surface.
#   3. Fail-closed composition with cage-live-verifier (POAM-2026-285 Option B):
#      Connect Gateway APIs, regional Fleet membership, and Gateway IAM
#      bindings (roles/gkehub.gatewayAdmin + roles/gkehub.viewer on
#      cage-live-verifier) require live_test_operator_principals to declare
#      1-3 named principals via resource preconditions (never silently
#      skipping IAM/membership when principals are empty). In-cluster K8s RBAC
#      and the live-verifier-guard VAP continue to govern every action.

locals {
  connect_gateway_is_prod = contains(["prod", "production"], lower(trimspace(var.environment)))
  connect_gateway_requested = (
    var.enable_connect_gateway != null ? var.enable_connect_gateway : false
  )
  connect_gateway_enabled = (
    !local.connect_gateway_is_prod &&
    (var.enable_connect_gateway != null ? var.enable_connect_gateway : true)
  )
  connect_gateway_api_active = (
    local.connect_gateway_enabled || local.connect_gateway_requested
  )
  connect_gateway_membership_active = (
    local.connect_gateway_enabled || local.connect_gateway_requested
  )
  connect_gateway_verifier_iam_active = (
    local.connect_gateway_enabled || local.connect_gateway_requested
  )
  connect_gateway_principals_error = "POAM-2026-307: Connect Gateway is enabled in non-prod and requires 1-3 named principals in live_test_operator_principals (for cage-live-verifier Gateway IAM); set live_test_operator_principals in terraform.auto.tfvars or set enable_connect_gateway = false."
  connect_gateway_cluster_path = (
    "projects/${var.project_id}/locations/${module.gke.cluster_location}/clusters/${module.gke.cluster_name}"
  )
  connect_gateway_apis = toset([
    "gkehub.googleapis.com",
    "gkeconnect.googleapis.com",
    "connectgateway.googleapis.com",
  ])
}

resource "google_project_service" "connect_gateway" {
  for_each = local.connect_gateway_api_active ? local.connect_gateway_apis : toset([])

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false

  lifecycle {
    precondition {
      condition     = !local.connect_gateway_is_prod
      error_message = "POAM-2026-307: Connect Gateway and Fleet APIs (gkehub, gkeconnect, connectgateway) are strictly prohibited in prod/production environments."
    }
    precondition {
      condition     = local.connect_gateway_is_prod || local.live_verifier_enabled
      error_message = local.connect_gateway_principals_error
    }
  }
}

resource "google_gke_hub_membership" "primary" {
  count = local.connect_gateway_membership_active ? 1 : 0

  project       = var.project_id
  membership_id = module.gke.cluster_name
  # Register regionally to match the cluster's region so Connect Gateway
  # traffic routes via the regional endpoint rather than the global hop.
  location = var.region

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    component   = "connect-gateway"
    poam        = "poam-2026-307"
  }

  endpoint {
    gke_cluster {
      resource_link = "//container.googleapis.com/${local.connect_gateway_cluster_path}"
    }
  }

  authority {
    issuer = "https://container.googleapis.com/v1/${local.connect_gateway_cluster_path}"
  }

  depends_on = [
    module.gke,
    google_project_service.connect_gateway,
  ]

  lifecycle {
    precondition {
      condition     = !local.connect_gateway_is_prod
      error_message = "POAM-2026-307: GKE Fleet membership registration for Connect Gateway is strictly prohibited in prod/production environments."
    }
    precondition {
      condition     = local.connect_gateway_is_prod || local.live_verifier_enabled
      error_message = local.connect_gateway_principals_error
    }
  }
}

# Compose Connect Gateway authorization directly with the scoped
# cage-live-verifier service account (POAM-2026-285). Note that
# roles/gkehub.gatewayAdmin is required for gkehub.gateway.stream (used by
# `kubectl port-forward`), while Kubernetes RBAC + live-verifier-guard VAP still
# deny secrets, pods/exec, and non-runner mutations in-cluster.
resource "google_project_iam_member" "live_verifier_connect_gateway_admin" {
  count = local.connect_gateway_verifier_iam_active ? 1 : 0

  project = var.project_id
  role    = "roles/gkehub.gatewayAdmin"
  member  = "serviceAccount:${local.live_verifier_email}"

  depends_on = [
    google_project_service.connect_gateway,
    google_gke_hub_membership.primary,
  ]

  lifecycle {
    precondition {
      condition     = !local.connect_gateway_is_prod
      error_message = "POAM-2026-307: Connect Gateway IAM bindings are strictly prohibited in prod/production environments."
    }
    precondition {
      condition     = local.connect_gateway_is_prod || local.live_verifier_enabled
      error_message = local.connect_gateway_principals_error
    }
  }
}

resource "google_project_iam_member" "live_verifier_connect_gateway_viewer" {
  count = local.connect_gateway_verifier_iam_active ? 1 : 0

  project = var.project_id
  role    = "roles/gkehub.viewer"
  member  = "serviceAccount:${local.live_verifier_email}"

  depends_on = [
    google_project_service.connect_gateway,
    google_gke_hub_membership.primary,
  ]

  lifecycle {
    precondition {
      condition     = !local.connect_gateway_is_prod
      error_message = "POAM-2026-307: Connect Gateway Fleet viewer bindings are strictly prohibited in prod/production environments."
    }
    precondition {
      condition     = local.connect_gateway_is_prod || local.live_verifier_enabled
      error_message = local.connect_gateway_principals_error
    }
  }
}

# Separate non-prod audit-operator identity for Connect Gateway Gate W actions
# (triggering Job/lula-gate-w from CronJob/lula-audit, reading bridge internal
# tokens for port-forwarded /v1/evidence/verify probes, inspecting namespace PSS,
# and Phase 6 quiescing). Keeps cage-live-verifier unable to trigger audits or
# read Secrets and keeps sa-cage-deployer WIF trust isolated in wif.tf.
resource "google_service_account" "gate_w_operator" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled ? 1 : 0

  account_id   = "cage-gate-w-operator"
  display_name = "CAGE Non-Prod Gate W Connect Gateway Operator"
  description  = "Scoped non-prod operator identity for triggering CronJob/lula-audit and reading bridge internal tokens over Connect Gateway without relaxing cage-live-verifier separation (POAM-2026-307)"
  project      = var.project_id

  lifecycle {
    precondition {
      condition     = !local.connect_gateway_is_prod
      error_message = "POAM-2026-307: cage-gate-w-operator is strictly prohibited in prod/production environments."
    }
  }
}

resource "google_service_account_iam_binding" "gate_w_operator_token_creator" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled ? 1 : 0

  service_account_id = google_service_account.gate_w_operator[0].name
  role               = "roles/iam.serviceAccountTokenCreator"
  members            = var.live_test_operator_principals
}

resource "google_project_iam_member" "gate_w_operator_cluster_viewer" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled ? 1 : 0

  project = var.project_id
  role    = "roles/container.clusterViewer"
  member  = "serviceAccount:${google_service_account.gate_w_operator[0].email}"
}

resource "google_project_iam_member" "gate_w_operator_connect_gateway_admin" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled ? 1 : 0

  project = var.project_id
  role    = "roles/gkehub.gatewayAdmin"
  member  = "serviceAccount:${google_service_account.gate_w_operator[0].email}"

  depends_on = [
    google_project_service.connect_gateway,
    google_gke_hub_membership.primary,
  ]
}

resource "google_project_iam_member" "gate_w_operator_connect_gateway_viewer" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled ? 1 : 0

  project = var.project_id
  role    = "roles/gkehub.viewer"
  member  = "serviceAccount:${google_service_account.gate_w_operator[0].email}"

  depends_on = [
    google_project_service.connect_gateway,
    google_gke_hub_membership.primary,
  ]
}

resource "kubernetes_cluster_role_v1" "gate_w_operator_ns_reader" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name = "cage-gate-w-operator-ns-reader"
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  rule {
    api_groups     = [""]
    resources      = ["namespaces"]
    resource_names = [module.namespace.name]
    verbs          = ["get"]
  }

  depends_on = [module.gke, module.namespace]
}

resource "kubernetes_cluster_role_binding_v1" "gate_w_operator_ns_reader" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name = "cage-gate-w-operator-ns-reader"
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.gate_w_operator_ns_reader[0].metadata[0].name
  }

  subject {
    kind      = "User"
    name      = google_service_account.gate_w_operator[0].email
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_role_v1" "gate_w_operator_governance_stack" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name      = "cage-gate-w-operator"
    namespace = module.namespace.name
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  rule {
    api_groups = [""]
    resources  = ["pods", "pods/log"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["compliance-bridge-secrets", "gateway-secrets"]
    verbs          = ["get"]
  }

  rule {
    api_groups     = ["batch"]
    resources      = ["cronjobs"]
    resource_names = ["lula-audit"]
    verbs          = ["get", "patch"]
  }

  rule {
    api_groups = ["batch"]
    resources  = ["jobs"]
    verbs      = ["get", "list", "watch", "create", "delete"]
  }

  rule {
    api_groups     = ["apps"]
    resources      = ["deployments"]
    resource_names = ["gateway", "reconciliation-worker"]
    verbs          = ["get"]
  }

  rule {
    api_groups     = ["apps"]
    resources      = ["deployments/scale"]
    resource_names = ["gateway", "reconciliation-worker"]
    verbs          = ["get", "patch", "update"]
  }

  depends_on = [module.gke, module.namespace]
}

resource "kubernetes_role_binding_v1" "gate_w_operator_governance_stack" {
  count = local.connect_gateway_enabled && local.live_verifier_enabled && !var.bootstrap_without_cluster ? 1 : 0

  metadata {
    name      = "cage-gate-w-operator"
    namespace = module.namespace.name
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "cybernetic-governance-engine"
    }
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.gate_w_operator_governance_stack[0].metadata[0].name
  }

  subject {
    kind      = "User"
    name      = google_service_account.gate_w_operator[0].email
    api_group = "rbac.authorization.k8s.io"
  }
}
