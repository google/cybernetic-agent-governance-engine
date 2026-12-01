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

# Plan-time contracts for gateway Cloud Armor BackendConfig Service annotation
# and enforcing-posture WebAuthn fail-closed preconditions (POAM-2026-275).

mock_provider "kubernetes" {}
mock_provider "helm" {}

variables {
  namespace                      = "governance-stack"
  image                          = "us-central1-docker.pkg.dev/hitl-test-project/cage-images/gateway@sha256:0000000000000000000000000000000000000000000000000000000000000001"
  opa_image                      = "openpolicyagent/opa@sha256:0000000000000000000000000000000000000000000000000000000000000002"
  project_id                     = "hitl-test-project"
  region                         = "us-central1"
  redis_host                     = "10.10.0.5"
  cage_inference_backend         = "vllm"
  vllm_base_url                  = "http://vllm-inference:8000/v1"
  vllm_reasoning_api_base        = "http://vllm-inference:8000/v1"
  vllm_fast_api_base             = "http://vllm-inference:8000/v1"
  guardrails_model_name          = "mock-model"
  governance_salt                = "test-governance-salt"
  trusted_client_identities      = ["financial-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"]
  service_account_name           = "cage-gateway-sa"
  reconciler_kms_key             = "projects/hitl-test-project/locations/us-central1/keyRings/cage/cryptoKeys/reconciler/cryptoKeyVersions/1"
  governance_redis_replica_count = 1
  enable_redis_tls               = true
  redis_ca_pem                   = "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"
  evidence_stream_redis_url      = "rediss://10.10.0.5:6379"
  evidence_stream_redis_db       = 0
  evidence_stream_key            = "cage:evidence:stream"
  deployment_config_map_name     = "cage-deployment"

  cage_env                 = "staging"
  webauthn_rp_id           = "console.hitl-test.internal"
  webauthn_allowed_origins = ["https://console.hitl-test.internal"]
  backend_config_name      = "gateway-backend-config"
}

run "gateway_service_binds_backend_config_when_set" {
  command = plan

  assert {
    condition = (
      kubernetes_service.gateway.metadata[0].annotations["cloud.google.com/backend-config"] == jsonencode({
        default = "gateway-backend-config"
      })
    )
    error_message = "kubernetes_service.gateway must carry cloud.google.com/backend-config JSON annotation when backend_config_name is set"
  }
}

run "gateway_service_omits_backend_config_when_empty" {
  command = plan

  variables {
    backend_config_name = ""
  }

  assert {
    condition = !contains(
      keys(coalesce(kubernetes_service.gateway.metadata[0].annotations, tomap({}))),
      "cloud.google.com/backend-config",
    )
    error_message = "kubernetes_service.gateway must omit cloud.google.com/backend-config when backend_config_name is empty"
  }
}

run "enforcing_empty_webauthn_rp_id_is_refused" {
  command = plan

  variables {
    webauthn_rp_id = ""
  }

  expect_failures = [
    helm_release.gateway,
  ]
}

run "enforcing_example_webauthn_rp_id_is_refused" {
  command = plan

  variables {
    webauthn_rp_id = "hitl.cage.example"
  }

  expect_failures = [
    helm_release.gateway,
  ]
}

run "enforcing_example_webauthn_origin_is_refused" {
  command = plan

  variables {
    webauthn_allowed_origins = ["https://hitl.example.com"]
  }

  expect_failures = [
    helm_release.gateway,
  ]
}

run "enforcing_http_webauthn_origin_is_refused" {
  command = plan

  variables {
    webauthn_allowed_origins = ["http://console.hitl-test.internal"]
  }

  expect_failures = [
    helm_release.gateway,
  ]
}

run "development_allows_empty_webauthn_settings" {
  command = plan

  variables {
    cage_env                 = "development"
    webauthn_rp_id           = ""
    webauthn_allowed_origins = []
  }

  assert {
    condition     = kubernetes_service.gateway.metadata[0].name == "gateway"
    error_message = "development posture should plan cleanly without enforcing WebAuthn settings"
  }
}

run "staging_allow_uncommissioned_webauthn_plans_when_empty" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
    webauthn_rp_id                = ""
    webauthn_allowed_origins      = []
  }

  assert {
    condition     = kubernetes_service.gateway.metadata[0].name == "gateway"
    error_message = "staging gateway must plan cleanly when allow_uncommissioned_webauthn=true and both WebAuthn inputs are empty"
  }
}

run "staging_allow_uncommissioned_webauthn_refuses_example_rp_id" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
    webauthn_rp_id                = "hitl.cage.example"
    webauthn_allowed_origins      = []
  }

  expect_failures = [
    helm_release.gateway,
  ]
}

run "staging_allow_uncommissioned_webauthn_refuses_non_empty_webauthn_values" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
  }

  expect_failures = [
    helm_release.gateway,
  ]
}

run "prod_refuses_allow_uncommissioned_webauthn" {
  command = plan

  variables {
    cage_env                      = "prod"
    allow_uncommissioned_webauthn = true
    webauthn_rp_id                = ""
    webauthn_allowed_origins      = []
  }

  expect_failures = [
    helm_release.gateway,
  ]
}
