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

# Plan-time contract of the POAM-2026-196 HITL human operator precondition on
# kubernetes_deployment.compliance_bridge. Tested from the module's own test
# directory per the POAM-2026-180 placement matrix in infra/targets/gcp-gke/main.tf.

mock_provider "kubernetes" {}
mock_provider "helm" {}

variables {
  namespace                  = "governance-stack"
  image                      = "us-central1-docker.pkg.dev/hitl-test-project/cage-images/compliance-bridge@sha256:0000000000000000000000000000000000000000000000000000000000000001"
  service_account_name       = "cage-compliance-bridge-sa"
  vllm_base_url              = "http://vllm-inference:8000/v1"
  vllm_api_key               = "not-needed"
  oscal_s3_bucket            = "cage-oscal-staging"
  oscal_s3_region            = "us-central1"
  evidence_stream_redis_url  = "rediss://10.10.0.5:6379"
  evidence_stream_redis_db   = 0
  evidence_stream_key        = "cage:evidence:stream"
  enable_redis_tls           = true
  redis_ca_pem               = "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"
  deployment_config_map_name = "cage-deployment"

  cage_env                     = "staging"
  evidence_cold_store_location = "us-central1"
  alert_channel                = "pubsub"
  alert_pubsub_topic           = "projects/hitl-test-project/topics/cage-alerts"
  trusted_operator_identities  = ["risk-officer-1@hitl-test.internal", "risk-officer-2@hitl-test.internal"]
  operator_oidc_issuer         = "https://idp.hitl-test.internal"
  operator_oidc_audience       = "cage-compliance-bridge"
  operator_jwks_uri            = "https://idp.hitl-test.internal/.well-known/jwks.json"
  webauthn_rp_id               = "console.hitl-test.internal"
  webauthn_allowed_origins     = ["https://console.hitl-test.internal"]
}

run "enforcing_valid_human_operator_identities_plans" {
  command = plan

  assert {
    condition = (
      kubernetes_deployment.compliance_bridge.metadata[0].name == "compliance-bridge" &&
      !contains(
        keys(coalesce(kubernetes_deployment.compliance_bridge.spec[0].template[0].metadata[0].annotations, tomap({}))),
        "config.linkerd.io/skip-inbound-ports",
      )
    )
    error_message = "compliance-bridge deployment must plan cleanly with zero config.linkerd.io/skip-inbound-ports bypass"
  }
}

run "enforcing_empty_operator_identities_is_refused" {
  command = plan

  variables {
    trusted_operator_identities = []
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_example_operator_identity_is_refused" {
  command = plan

  variables {
    trusted_operator_identities = ["risk-officer-1@example.com"]
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_example_oidc_issuer_is_refused" {
  command = plan

  variables {
    operator_oidc_issuer = "https://idp.cage.example"
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_example_webauthn_rp_id_is_refused" {
  command = plan

  variables {
    webauthn_rp_id = "console.cage.example"
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_spiffe_workload_operator_identity_is_refused" {
  command = plan

  variables {
    trusted_operator_identities = [
      "spiffe://cluster.local/ns/governance-stack/sa/governed-financial-advisor",
    ]
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_linkerd_workload_operator_identity_is_refused" {
  command = plan

  variables {
    trusted_operator_identities = [
      "cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local",
    ]
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_gserviceaccount_operator_identity_is_refused" {
  command = plan

  variables {
    trusted_operator_identities = [
      "cage-deployer@proj-123.iam.gserviceaccount.com",
    ]
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_non_https_operator_jwks_uri_is_refused" {
  command = plan

  variables {
    operator_jwks_uri = "http://idp.hitl-test.internal/.well-known/jwks.json"
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_empty_operator_oidc_audience_is_refused" {
  command = plan

  variables {
    operator_oidc_audience = ""
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_whitespace_operator_oidc_audience_is_refused" {
  command = plan

  variables {
    operator_oidc_audience = "   "
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "development_posture_allows_empty_operator_identities" {
  command = plan

  variables {
    cage_env                    = "development"
    trusted_operator_identities = []
    operator_oidc_issuer        = ""
    operator_oidc_audience      = ""
    operator_jwks_uri           = ""
    webauthn_rp_id              = ""
    webauthn_allowed_origins    = []
  }

  assert {
    condition     = kubernetes_deployment.compliance_bridge.metadata[0].name == "compliance-bridge"
    error_message = "development posture must allow empty operator OIDC config"
  }
}

run "staging_e2e_operator_jwks_json_wires_env_var" {
  command = plan

  variables {
    enable_e2e_mode    = true
    operator_jwks_json = "{\"cage-e2e-op-1\":\"-----BEGIN PUBLIC KEY-----\\ntest\\n-----END PUBLIC KEY-----\\n\"}"
  }

  assert {
    condition = contains(
      [for e in kubernetes_deployment.compliance_bridge.spec[0].template[0].spec[0].container[0].env : e.name],
      "CAGE_OPERATOR_JWKS_JSON"
    )
    error_message = "staging enable_e2e_mode must wire CAGE_OPERATOR_JWKS_JSON into compliance-bridge"
  }
}

run "prod_refuses_enable_e2e_mode" {
  command = plan

  variables {
    cage_env        = "prod"
    enable_e2e_mode = true
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "prod_refuses_operator_jwks_json" {
  command = plan

  variables {
    cage_env           = "prod"
    operator_jwks_json = "{\"cage-e2e-op-1\":\"test\"}"
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "staging_allow_uncommissioned_webauthn_plans_when_empty_and_oidc_valid" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
    webauthn_rp_id                = ""
    webauthn_allowed_origins      = []
  }

  assert {
    condition     = kubernetes_deployment.compliance_bridge.metadata[0].name == "compliance-bridge"
    error_message = "staging must plan cleanly when allow_uncommissioned_webauthn=true, both WebAuthn inputs are empty, and all four OIDC inputs are valid"
  }
}

run "staging_allow_uncommissioned_webauthn_still_refuses_empty_oidc_issuer" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
    webauthn_rp_id                = ""
    webauthn_allowed_origins      = []
    operator_oidc_issuer          = ""
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "staging_allow_uncommissioned_webauthn_refuses_example_webauthn_rp_id" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
    webauthn_rp_id                = "console.cage.example"
    webauthn_allowed_origins      = []
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "staging_allow_uncommissioned_webauthn_refuses_non_empty_webauthn_values" {
  command = plan

  variables {
    allow_uncommissioned_webauthn = true
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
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
    kubernetes_deployment.compliance_bridge,
  ]
}

run "staging_allows_shared_gcloud_sdk_audience" {
  command = plan

  variables {
    cage_env               = "staging"
    operator_oidc_audience = "32555940559.apps.googleusercontent.com"
  }

  assert {
    condition     = kubernetes_deployment.compliance_bridge.metadata[0].name == "compliance-bridge"
    error_message = "staging may opt into the shared public gcloud CLI client ID (documented in POAM-2026-275)"
  }
}

run "prod_refuses_shared_gcloud_sdk_audience" {
  command = plan

  variables {
    cage_env               = "prod"
    operator_oidc_audience = "32555940559.apps.googleusercontent.com"
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_empty_cold_store_location_is_refused" {
  command = plan

  variables {
    evidence_cold_store_location = ""
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_console_alert_channel_is_refused" {
  command = plan

  variables {
    alert_channel = "console"
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_pubsub_without_topic_is_refused" {
  command = plan

  variables {
    alert_channel      = "pubsub"
    alert_pubsub_topic = ""
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_webhook_without_configured_secret_is_refused" {
  command = plan

  variables {
    alert_channel            = "webhook"
    alert_webhook_configured = false
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "enforcing_pagerduty_without_routing_key_is_refused" {
  command = plan

  variables {
    alert_channel                    = "pagerduty"
    pagerduty_routing_key_configured = false
  }

  expect_failures = [
    kubernetes_deployment.compliance_bridge,
  ]
}

run "compliance_bridge_defaults_redis_url_to_evidence_stream_redis_url" {
  command = plan

  assert {
    condition = anytrue([
      for e in kubernetes_deployment.compliance_bridge.spec[0].template[0].spec[0].container[0].env :
      e.name == "REDIS_URL" && e.value == "rediss://10.10.0.5:6379"
    ])
    error_message = "compliance-bridge must fall back REDIS_URL to var.evidence_stream_redis_url when var.redis_url is unset (POAM-2026-286)"
  }
}

run "compliance_bridge_honors_explicit_redis_url" {
  command = plan

  variables {
    redis_url = "redis://10.20.0.5:6379"
  }

  assert {
    condition = anytrue([
      for e in kubernetes_deployment.compliance_bridge.spec[0].template[0].spec[0].container[0].env :
      e.name == "REDIS_URL" && e.value == "redis://10.20.0.5:6379"
    ])
    error_message = "compliance-bridge must inject explicit var.redis_url into REDIS_URL (POAM-2026-286)"
  }
}


