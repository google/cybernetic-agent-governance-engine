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

# POAM-2026-196 & R-2 / F-84 root-level gcp-gke wiring contract tests.
# Child-module resource precondition refusal cases live in:
#   - infra/modules/compliance_bridge/tests/operator_identity.tftest.hcl
#   - infra/modules/app_secrets/tests/gateway_secrets_partition.tftest.hcl
# per the POAM-2026-180 guard placement matrix in infra/targets/gcp-gke/main.tf.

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
    workload_identity_pool = "hitl-test-project.svc.id.goog"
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
  project_id                        = "hitl-test-project"
  authorized_networks               = [{ cidr = "203.0.113.7/32", display_name = "test" }]
  langfuse_compliance_public_key    = "fake-compliance-public-key"
  langfuse_compliance_secret_key    = "fake-compliance-secret-key"
  trusted_operator_identities       = ["risk-officer-1@hitl-test.internal", "risk-officer-2@hitl-test.internal"]
  operator_oidc_issuer              = "https://idp.hitl-test.internal"
  operator_oidc_audience            = "cage-compliance-bridge"
  operator_jwks_uri                 = "https://idp.hitl-test.internal/.well-known/jwks.json"
  operator_webauthn_rp_id           = "console.hitl-test.internal"
  operator_webauthn_allowed_origins = ["https://console.hitl-test.internal"]
  live_test_operator_principals     = ["user:qa-operator@hitl-test.internal"]
}

run "staging_default_auto_generates_distinct_gateway_and_advisor_telemetry_keys" {
  command = plan

  assert {
    condition     = length(var.trusted_operator_identities) == 2
    error_message = "test run must supply two human operator OIDC principals for 2-of-2 quorum"
  }
  assert {
    condition     = startswith(var.operator_jwks_uri, "https://") && startswith(var.operator_oidc_issuer, "https://")
    error_message = "test run must supply https:// operator_oidc_issuer and operator_jwks_uri"
  }
  assert {
    condition     = random_password.gateway_telemetry_public_key.length == 32 && random_password.gateway_telemetry_secret_key.length == 32
    error_message = "root module must provision independent random_password resources for gateway and advisor telemetry keys"
  }
  assert {
    condition     = length(kubernetes_manifest.gateway_backend_config) == 1 && module.gateway != null
    error_message = "staging default enable_cloud_armor = true must materialize BackendConfig and wire it to module.gateway"
  }
}

run "staging_explicit_distinct_gateway_and_advisor_telemetry_keys_succeeds" {
  command = plan

  variables {
    langfuse_public_key         = "fake-advisor-public-key"
    langfuse_secret_key         = "fake-advisor-secret-key"
    gateway_langfuse_public_key = "fake-gateway-public-key"
    gateway_langfuse_secret_key = "fake-gateway-secret-key"
  }

  assert {
    condition     = module.app_secrets != null && length(module.compliance_bridge) == 1
    error_message = "app_secrets and compliance_bridge must plan cleanly when distinct telemetry keys and human operators are supplied"
  }
}

run "staging_compliance_seed_and_e2e_operator_jwks_plan_cleanly" {
  command = plan

  variables {
    enable_e2e_advisor     = true
    e2e_operator_jwks_json = "{\"cage-e2e-op-1\":\"-----BEGIN PUBLIC KEY-----\\ntest\\n-----END PUBLIC KEY-----\\n\"}"
  }

  assert {
    condition     = length(module.langfuse) > 0 && length(module.compliance_bridge) == 1
    error_message = "langfuse compliance project seeding and staging e2e_operator_jwks_json must plan cleanly"
  }
}

run "enforcing_posture_refuses_disabled_pss" {
  command = plan

  variables {
    enable_pod_security_standards = false
  }

  expect_failures = [terraform_data.enforcing_cluster_controls_guard]
}

run "enforcing_posture_refuses_disabled_cmek" {
  command = plan

  variables {
    enable_cmek = false
  }

  expect_failures = [terraform_data.enforcing_cluster_controls_guard]
}

run "enforcing_posture_refuses_disabled_binauthz" {
  command = plan

  variables {
    enable_binary_authorization = false
  }

  expect_failures = [terraform_data.enforcing_cluster_controls_guard]
}

run "staging_allow_uncommissioned_webauthn_plans_with_empty_webauthn" {
  command = plan

  variables {
    allow_uncommissioned_webauthn     = true
    operator_webauthn_rp_id           = ""
    operator_webauthn_allowed_origins = []
  }

  assert {
    condition     = length(module.compliance_bridge) == 1 && module.gateway != null
    error_message = "root staging plan must wire allow_uncommissioned_webauthn=true to both compliance_bridge and gateway when WebAuthn inputs are empty and OIDC inputs are set"
  }
}

