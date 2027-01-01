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

# Plan-time contract for writable CAGE_NORMATIVE_CACHE_DIR under readOnlyRootFilesystem (POAM-2026-334).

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
  deployment_region        = "EU_ECB"
  cage_normative_provider  = "provider_01"
  cage_normative_endpoint  = "https://provider.partner.internal/cage/validate"
  webauthn_rp_id           = "console.hitl-test.internal"
  webauthn_allowed_origins = ["https://console.hitl-test.internal"]
}

run "gateway_normative_cache_has_writable_emptydir_under_readonly_rootfs" {
  command = plan

  assert {
    condition = (
      local.gateway_app_container.securityContext.readOnlyRootFilesystem == true &&
      contains([
        for e in local.gateway_app_container.env :
        "${e.name}=${try(e.value, "")}"
      ], "CAGE_NORMATIVE_CACHE_DIR=/var/cache/cage/normative") &&
      contains([
        for m in local.gateway_app_container.volumeMounts :
        "${m.name}:${m.mountPath}:${m.readOnly}"
      ], "normative-cache:/var/cache/cage/normative:false") &&
      contains([
        for v in local.gateway_volumes :
        "${v.name}:${try(v.emptyDir.medium, "")}"
      ], "normative-cache:Memory")
    )
    error_message = "Gateway container must mount a writable normative-cache emptyDir at /var/cache/cage/normative matching CAGE_NORMATIVE_CACHE_DIR while keeping readOnlyRootFilesystem = true (POAM-2026-334)"
  }
}
