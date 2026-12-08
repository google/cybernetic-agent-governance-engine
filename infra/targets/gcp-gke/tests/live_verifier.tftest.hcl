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

# Plan-time verification of the non-prod scoped live-test verifier SA
# (POAM-2026-285 Option B): non-prod only, bounded operator count, SA-level
# TokenCreator binding, clusterViewer + secret/exec/cronjob-free RBAC,
# sibling `live-tests/`-only WORM objectCreator condition, `default` restricted
# PSA, and fail-closed principal-scoped ValidatingAdmissionPolicy.

mock_provider "google" {
  mock_data "google_monitoring_notification_channel" {
    defaults = {
      enabled = true
      name    = "projects/cage-test-project/notificationChannels/12345"
    }
  }
  mock_resource "google_container_cluster" {
    override_during = plan
    defaults = {
      endpoint    = "203.0.113.10"
      master_auth = [{ cluster_ca_certificate = "dGVzdA==", client_certificate = "", client_key = "", client_certificate_config = [] }]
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
    node_pools             = {}
    workload_identity_pool = "live-verifier-test.svc.id.goog"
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
  project_id                        = "live-verifier-test"
  authorized_networks               = [{ cidr = "203.0.113.7/32", display_name = "test" }]
  langfuse_compliance_public_key    = "fake-compliance-public-key"
  langfuse_compliance_secret_key    = "fake-compliance-secret-key"
  operator_oidc_issuer              = "https://idp.hitl-test.internal"
  operator_oidc_audience            = "cage-compliance-bridge"
  operator_jwks_uri                 = "https://idp.hitl-test.internal/.well-known/jwks.json"
  trusted_operator_identities       = ["alice@hitl-test.internal", "bob@hitl-test.internal"]
  allow_uncommissioned_webauthn     = false
  operator_webauthn_rp_id           = "console.hitl-test.internal"
  operator_webauthn_allowed_origins = ["https://console.hitl-test.internal"]
}

run "disabled_by_default_creates_zero_verifier_resources" {
  command = plan

  variables {
    enable_connect_gateway        = false
    live_test_operator_principals = []
  }

  assert {
    condition = (
      length(google_service_account.live_verifier) == 0 &&
      length(google_service_account_iam_binding.live_verifier_token_creator) == 0 &&
      length(helm_release.live_verifier_guard) == 0 &&
      length(kubernetes_labels.default_namespace_restricted_psa) == 1
    )
    error_message = "Default empty live_test_operator_principals must provision zero verifier resources while labeling default namespace restricted PSA."
  }
}

run "refuses_live_verifier_in_prod" {
  command = plan

  variables {
    environment                   = "prod"
    certification_mode            = true
    enable_cloud_armor            = true
    evidence_project_id           = "live-verifier-evidence-test"
    live_test_operator_principals = ["user:operator@hitl-test.internal"]
  }

  expect_failures = [
    google_service_account.live_verifier,
  ]
}

run "refuses_more_than_three_principals" {
  command = plan

  variables {
    live_test_operator_principals = [
      "user:one@hitl-test.internal",
      "user:two@hitl-test.internal",
      "user:three@hitl-test.internal",
      "user:four@hitl-test.internal",
    ]
  }

  expect_failures = [
    google_service_account.live_verifier,
  ]
}

run "refuses_wildcard_or_deployer_principal" {
  command = plan

  variables {
    live_test_operator_principals = ["serviceAccount:sa-cage-deployer@live-verifier-test.iam.gserviceaccount.com"]
  }

  expect_failures = [
    google_service_account.live_verifier,
  ]
}

run "staging_provisions_scoped_verifier_and_least_privilege_rbac_and_vap" {
  command = plan

  variables {
    live_test_operator_principals = ["user:operator@hitl-test.internal"]
  }

  assert {
    condition = (
      length(google_service_account.live_verifier) == 1 &&
      google_service_account.live_verifier[0].account_id == "cage-live-verifier" &&
      google_service_account_iam_binding.live_verifier_token_creator[0].role == "roles/iam.serviceAccountTokenCreator" &&
      google_project_iam_member.live_verifier_cluster_viewer[0].role == "roles/container.clusterViewer" &&
      google_project_iam_member.live_verifier_logging_viewer[0].role == "roles/logging.privateLogViewer" &&
      google_project_iam_member.live_verifier_monitoring_viewer[0].role == "roles/monitoring.viewer" &&
      google_privateca_ca_pool_iam_member.live_verifier_cas_requester[0].role == "roles/privateca.certificateRequester" &&
      google_storage_bucket_iam_member.live_verifier_worm_viewer[0].role == "roles/storage.objectViewer" &&
      google_storage_bucket_iam_member.live_verifier_worm_live_tests_creator[0].role == "roles/storage.objectCreator" &&
      length(regexall("objects/live-tests/", google_storage_bucket_iam_member.live_verifier_worm_live_tests_creator[0].condition[0].expression)) == 1 &&
      length(kubernetes_role_v1.live_verifier_governance_stack) == 1 &&
      length(kubernetes_role_v1.live_verifier_default_probe) == 1 &&
      length(helm_release.live_verifier_guard) == 1 &&
      !anytrue([
        for r in kubernetes_role_v1.live_verifier_governance_stack[0].rule :
        contains(r.resources, "secrets") || contains(r.resources, "pods/exec") ||
        (contains(r.resources, "cronjobs") && length(setintersection(toset(r.verbs), toset(["patch", "update", "delete"]))) > 0) ||
        (contains(r.resources, "deployments") && length(setintersection(toset(r.verbs), toset(["patch", "update", "delete", "create"]))) > 0) ||
        (contains(r.resources, "configmaps") && length(setintersection(toset(r.verbs), toset(["update", "patch", "delete"]))) > 0 && length(r.resource_names) == 0)
      ])
    )
    error_message = "Staging cage-live-verifier must bind TokenCreator on SA, grant clusterViewer/log/mon/CAS/live-tests-conditioned WORM, omit secrets/exec/cronjob-patch/unscoped-configmap-mutation RBAC, and deploy live-verifier-guard VAP."
  }
}
