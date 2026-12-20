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

# POAM-2026-307 (AC-3 / SC-7 / CM-6 / CA-7): non-prod GKE Fleet Connect Gateway
# registration and scoped cage-live-verifier composition without relaxing
# master_authorized_networks_config or local.enforcing_posture.

mock_provider "google" {
  mock_data "google_monitoring_notification_channel" {
    defaults = {
      enabled = true
      name    = "projects/connect-gw-test-project/notificationChannels/12345"
    }
  }
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }
}
mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "random" {}

override_module {
  target = module.gke
  outputs = {
    cluster_ca_certificate = "dGVzdA=="
    cluster_endpoint       = "203.0.113.10"
    cluster_location       = "us-central1-a"
    cluster_name           = "cage-staging"
    is_regional            = false
    master_authorized_cidrs = [
      "203.0.113.7/32",
    ]
    node_pools             = {}
    workload_identity_pool = "connect-gw-test-project.svc.id.goog"
  }
}

override_module {
  target = module.memorystore_governance
  outputs = {
    managed_server_ca     = ["-----BEGIN CERTIFICATE-----test-----END CERTIFICATE-----"]
    primary_endpoint_ip   = "10.10.0.5"
    primary_endpoint_port = 6379
    replica_count         = 1
  }
}

override_module {
  target = module.memorystore_app
  outputs = {
    primary_endpoint_ip   = "10.10.0.6"
    primary_endpoint_port = 6379
  }
}

variables {
  project_id                        = "connect-gw-test-project"
  evidence_project_id               = "connect-gw-evidence-project"
  authorized_networks               = [{ cidr = "203.0.113.7/32", display_name = "test" }]
  langfuse_compliance_public_key    = "fake-compliance-public-key"
  langfuse_compliance_secret_key    = "fake-compliance-secret-key"
  trusted_operator_identities       = ["risk-officer-1@hitl-test.internal", "risk-officer-2@hitl-test.internal"]
  operator_oidc_issuer              = "https://idp.hitl-test.internal"
  operator_oidc_audience            = "cage-compliance-bridge"
  operator_jwks_uri                 = "https://idp.hitl-test.internal/.well-known/jwks.json"
  operator_webauthn_rp_id           = "console.hitl-test.internal"
  operator_webauthn_allowed_origins = ["https://console.hitl-test.internal"]
  allow_uncommissioned_webauthn     = false
}

run "staging_enables_connect_gateway_apis_membership_and_verifier_iam" {
  command = plan

  override_resource {
    target          = google_service_account.live_verifier[0]
    override_during = plan
    values = {
      email = "cage-live-verifier@connect-gw-test-project.iam.gserviceaccount.com"
      name  = "projects/connect-gw-test-project/serviceAccounts/cage-live-verifier@connect-gw-test-project.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target          = google_service_account.gate_w_operator[0]
    override_during = plan
    values = {
      email = "cage-gate-w-operator@connect-gw-test-project.iam.gserviceaccount.com"
      name  = "projects/connect-gw-test-project/serviceAccounts/cage-gate-w-operator@connect-gw-test-project.iam.gserviceaccount.com"
    }
  }

  variables {
    live_test_operator_principals = [
      "user:qa-operator@hitl-test.internal",
    ]
  }

  assert {
    condition = (
      length(google_project_service.connect_gateway) == 3 &&
      toset(keys(google_project_service.connect_gateway)) == toset([
        "gkehub.googleapis.com",
        "gkeconnect.googleapis.com",
        "connectgateway.googleapis.com",
      ]) &&
      alltrue([
        for s in values(google_project_service.connect_gateway) :
        s.disable_on_destroy == false
      ])
    )
    error_message = "Staging must enable gkehub, gkeconnect, and connectgateway APIs with disable_on_destroy = false."
  }

  assert {
    condition = (
      length(google_gke_hub_membership.primary) == 1 &&
      google_gke_hub_membership.primary[0].membership_id == "cage-staging" &&
      google_gke_hub_membership.primary[0].location == "us-central1" &&
      google_gke_hub_membership.primary[0].endpoint[0].gke_cluster[0].resource_link == "//container.googleapis.com/projects/connect-gw-test-project/locations/us-central1-a/clusters/cage-staging" &&
      google_gke_hub_membership.primary[0].authority[0].issuer == "https://container.googleapis.com/v1/projects/connect-gw-test-project/locations/us-central1-a/clusters/cage-staging"
    )
    error_message = "Staging must register cage-staging in a regional Fleet membership pointing at module.gke."
  }

  assert {
    condition = (
      length(google_project_iam_member.live_verifier_connect_gateway_admin) == 1 &&
      google_project_iam_member.live_verifier_connect_gateway_admin[0].role == "roles/gkehub.gatewayAdmin" &&
      google_project_iam_member.live_verifier_connect_gateway_admin[0].member == "serviceAccount:cage-live-verifier@connect-gw-test-project.iam.gserviceaccount.com" &&
      length(google_project_iam_member.live_verifier_connect_gateway_viewer) == 1 &&
      google_project_iam_member.live_verifier_connect_gateway_viewer[0].role == "roles/gkehub.viewer" &&
      google_project_iam_member.live_verifier_connect_gateway_viewer[0].member == "serviceAccount:cage-live-verifier@connect-gw-test-project.iam.gserviceaccount.com" &&
      module.gke.master_authorized_cidrs == ["203.0.113.7/32"] &&
      local.enforcing_posture &&
      local.kubernetes_provider_host == "https://us-central1-connectgateway.googleapis.com/v1/projects/123456789012/locations/us-central1/gkeMemberships/cage-staging" &&
      local.kubernetes_provider_ca_certificate == "" &&
      output.kubectl_connect_gateway_command == "python3 scripts/connect_gateway_kubeconfig.py configure --membership=cage-staging --location=us-central1 --project=connect-gw-test-project --impersonate-service-account=cage-live-verifier@connect-gw-test-project.iam.gserviceaccount.com"
    )
    error_message = "Staging Connect Gateway must preserve master_authorized_networks_config and enforcing posture while binding roles/gkehub.gatewayAdmin and roles/gkehub.viewer strictly to cage-live-verifier."
  }

  assert {
    condition = (
      length(google_service_account.gate_w_operator) == 1 &&
      google_service_account.gate_w_operator[0].account_id == "cage-gate-w-operator" &&
      length(kubernetes_role_v1.gate_w_operator_governance_stack) == 1 &&
      !anytrue([
        for r in kubernetes_role_v1.gate_w_operator_governance_stack[0].rule :
        contains(r.resources, "deployments") && length(setintersection(toset(r.verbs), toset(["patch", "update", "delete", "create"]))) > 0
      ]) &&
      length(regexall("cage-gate-w-operator@connect-gw-test-project\\.iam\\.gserviceaccount\\.com", helm_release.live_verifier_guard[0].values[0])) == 1 &&
      yamldecode(helm_release.live_verifier_guard[0].values[0]).lulaJobServiceAccount == "cage-lula-sa" &&
      yamldecode(helm_release.live_verifier_guard[0].values[0]).gateWOperatorUsername == "cage-gate-w-operator@connect-gw-test-project.iam.gserviceaccount.com"
    )
    error_message = "Staging Connect Gateway must provision cage-gate-w-operator with read-only deployments RBAC and symmetric VAP values in live-verifier-guard."
  }
}

run "staging_refuses_enabled_connect_gateway_with_empty_principals" {
  command = plan

  variables {
    enable_connect_gateway        = null
    live_test_operator_principals = []
  }

  expect_failures = [
    google_project_service.connect_gateway,
  ]
}

run "staging_refuses_explicit_enable_connect_gateway_with_empty_principals" {
  command = plan

  variables {
    enable_connect_gateway        = true
    live_test_operator_principals = []
  }

  expect_failures = [
    google_project_service.connect_gateway,
  ]
}

run "prod_disables_connect_gateway_by_default" {
  command = plan

  variables {
    environment                   = "prod"
    regional_cluster              = true
    enable_deletion_protection    = true
    enable_connect_gateway        = null
    live_test_operator_principals = []
  }

  assert {
    condition = (
      length(google_project_service.connect_gateway) == 0 &&
      length(google_gke_hub_membership.primary) == 0 &&
      length(google_project_iam_member.live_verifier_connect_gateway_admin) == 0 &&
      length(google_project_iam_member.live_verifier_connect_gateway_viewer) == 0 &&
      length(google_service_account.gate_w_operator) == 0 &&
      length(kubernetes_role_v1.gate_w_operator_governance_stack) == 0 &&
      local.kubernetes_provider_host == "https://203.0.113.10" &&
      local.kubernetes_provider_ca_certificate == "test" &&
      output.connect_gateway_membership_id == "" &&
      output.connect_gateway_location == "" &&
      output.kubectl_connect_gateway_command == ""
    )
    error_message = "Prod must keep Fleet/Connect Gateway APIs, membership, and IAM completely disabled by default."
  }
}

run "prod_refuses_explicit_enable_connect_gateway" {
  command = plan

  variables {
    environment                   = "prod"
    regional_cluster              = true
    enable_connect_gateway        = true
    live_test_operator_principals = []
  }

  expect_failures = [
    google_project_service.connect_gateway,
  ]
}

run "staging_respects_explicit_disable" {
  command = plan

  variables {
    enable_connect_gateway        = false
    live_test_operator_principals = ["user:qa-operator@hitl-test.internal"]
  }

  assert {
    condition = (
      length(google_project_service.connect_gateway) == 0 &&
      length(google_gke_hub_membership.primary) == 0 &&
      length(google_project_iam_member.live_verifier_connect_gateway_admin) == 0 &&
      length(google_project_iam_member.live_verifier_connect_gateway_viewer) == 0 &&
      local.kubernetes_provider_host == "https://203.0.113.10" &&
      local.kubernetes_provider_ca_certificate == "test" &&
      output.kubectl_connect_gateway_command == ""
    )
    error_message = "Explicit enable_connect_gateway = false in non-prod must plan zero Connect Gateway resources."
  }
}

run "staging_respects_explicit_disable_with_empty_principals" {
  command = plan

  variables {
    enable_connect_gateway        = false
    live_test_operator_principals = []
  }

  assert {
    condition = (
      length(google_project_service.connect_gateway) == 0 &&
      length(google_gke_hub_membership.primary) == 0 &&
      length(google_project_iam_member.live_verifier_connect_gateway_admin) == 0 &&
      length(google_project_iam_member.live_verifier_connect_gateway_viewer) == 0 &&
      local.kubernetes_provider_host == "https://203.0.113.10" &&
      local.kubernetes_provider_ca_certificate == "test" &&
      output.kubectl_connect_gateway_command == ""
    )
    error_message = "Explicit enable_connect_gateway = false in non-prod with empty live_test_operator_principals must plan zero Connect Gateway resources cleanly."
  }
}

run "bootstrap_without_cluster_keeps_membership_and_stubs_providers" {
  command = plan

  variables {
    bootstrap_without_cluster = true
    live_test_operator_principals = [
      "user:qa-operator@hitl-test.internal",
    ]
  }

  assert {
    condition = (
      length(google_project_service.connect_gateway) == 3 &&
      length(google_gke_hub_membership.primary) == 1 &&
      length(google_project_iam_member.live_verifier_connect_gateway_admin) == 1 &&
      length(google_project_iam_member.live_verifier_connect_gateway_viewer) == 1 &&
      local.kubernetes_provider_host == "https://127.0.0.1:65535" &&
      local.kubernetes_provider_ca_certificate == "" &&
      output.connect_gateway_membership_id == "" &&
      output.kubectl_connect_gateway_command == ""
    )
    error_message = "Stage 1 bootstrap_without_cluster = true must provision Connect Gateway APIs, Fleet membership, and verifier IAM so Stage 2 can connect while stubbing Kubernetes/Helm providers on 127.0.0.1:65535."
  }
}

run "staging_connect_gateway_zero_cidrs_allows_plan_with_verifier_iam" {
  command = plan

  variables {
    authorized_networks           = []
    enable_connect_gateway        = true
    live_test_operator_principals = ["user:qa-operator@hitl-test.internal"]
  }

  assert {
    condition = (
      local.enforcing_posture &&
      length(var.authorized_networks) == 0 &&
      length(google_gke_hub_membership.primary) == 1 &&
      length(google_project_iam_member.live_verifier_connect_gateway_admin) == 1 &&
      length(google_project_iam_member.live_verifier_connect_gateway_viewer) == 1 &&
      local.kubernetes_provider_host == "https://us-central1-connectgateway.googleapis.com/v1/projects/123456789012/locations/us-central1/gkeMemberships/cage-staging" &&
      local.kubernetes_provider_ca_certificate == ""
    )
    error_message = "Zero-CIDR staging Connect Gateway must pass control_plane_access_guard, wire membership and verifier IAM, and route Kubernetes/Helm providers via Connect Gateway."
  }
}
