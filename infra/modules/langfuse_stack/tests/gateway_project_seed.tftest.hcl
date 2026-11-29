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

# POAM-2026-236 (AU-2 / AU-12 / F-84 / F-92): plan-time contracts of dedicated
# gateway operational telemetry project seeding in infra/modules/langfuse_stack:
# 1. Passing langfuse_gateway_project_id + distinct public/secret keys provisions
#    gateway-public-key / gateway-secret-key in Secret/langfuse-secrets, sets
#    LANGFUSE_GATEWAY_INIT_* env vars on Deployment/langfuse-web, mounts the
#    unified seed_isolated_projects.js ConfigMap (including Redis DEL invalidation),
#    and pins the script digest on Pod annotations.
# 2. Specifying langfuse_gateway_project_id with empty keys or keys shared with
#    advisor or compliance fails closed at kubernetes_secret.langfuse_secrets.

mock_provider "kubernetes" {}
mock_provider "random" {}

variables {
  namespace                      = "governance-stack"
  langfuse_image                 = "langfuse/langfuse@sha256:0000000000000000000000000000000000000000000000000000000000000001"
  langfuse_worker_image          = "langfuse/langfuse-worker@sha256:0000000000000000000000000000000000000000000000000000000000000002"
  cloudsql_proxy_image           = "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:0000000000000000000000000000000000000000000000000000000000000003"
  database_url                   = "postgresql://fixture:fixture@127.0.0.1:5432/langfuse"
  clickhouse_url                 = "http://clickhouse:8123"
  clickhouse_migration_url       = "clickhouse://langfuse_app:fixture@clickhouse:9000/langfuse"
  redis_connection_string        = "redis://127.0.0.1:6379"
  redis_host                     = "127.0.0.1"
  redis_port                     = "6379"
  langfuse_public_key            = "fake-advisor-public-key"
  langfuse_secret_key            = "fake-advisor-secret-key"
  langfuse_compliance_project_id = "cage-compliance"
  langfuse_compliance_public_key = "fake-compliance-public-key"
  langfuse_compliance_secret_key = "fake-compliance-secret-key"
  langfuse_gateway_project_id    = "cage-gateway"
  langfuse_gateway_public_key    = "fake-gateway-public-key"
  langfuse_gateway_secret_key    = "fake-gateway-secret-key"
}

run "isolated_gateway_and_compliance_projects_seed_cleanly" {
  command = plan

  assert {
    condition     = length(kubernetes_config_map_v1.langfuse_compliance_init) == 1
    error_message = "langfuse_stack must provision ConfigMap/langfuse-compliance-init when isolated projects are seeded"
  }

  assert {
    condition     = strcontains(kubernetes_config_map_v1.langfuse_compliance_init[0].data["seed_isolated_projects.js"], "api-key:") && strcontains(kubernetes_config_map_v1.langfuse_compliance_init[0].data["seed_isolated_projects.js"], "LANGFUSE_GATEWAY_INIT_PROJECT_ID") && strcontains(kubernetes_config_map_v1.langfuse_compliance_init[0].data["seed_isolated_projects.js"], "cage_gw_apikey_0000000001")
    error_message = "seed_isolated_projects.js must idempotently seed gateway api_keys and flush api-key:<fastHash> cache entries"
  }

  assert {
    condition     = nonsensitive(kubernetes_secret.langfuse_secrets.data["gateway-public-key"]) == "fake-gateway-public-key" && nonsensitive(kubernetes_secret.langfuse_secrets.data["gateway-secret-key"]) == "fake-gateway-secret-key"
    error_message = "Secret/langfuse-secrets must store gateway-public-key and gateway-secret-key"
  }

  assert {
    condition = anytrue([
      for e in kubernetes_deployment.langfuse_web.spec[0].template[0].spec[0].container[0].env :
      e.name == "LANGFUSE_GATEWAY_INIT_PROJECT_ID" && e.value == "cage-gateway"
    ])
    error_message = "Deployment/langfuse-web must receive LANGFUSE_GATEWAY_INIT_PROJECT_ID=cage-gateway"
  }
}

run "empty_gateway_keys_when_project_id_set_fail_closed" {
  command = plan

  variables {
    langfuse_gateway_public_key = ""
    langfuse_gateway_secret_key = ""
  }

  expect_failures = [kubernetes_secret.langfuse_secrets]
}

run "shared_gateway_and_advisor_public_key_fails_closed" {
  command = plan

  variables {
    langfuse_gateway_public_key = "fake-advisor-public-key"
  }

  expect_failures = [kubernetes_secret.langfuse_secrets]
}

run "shared_gateway_and_compliance_public_key_fails_closed" {
  command = plan

  variables {
    langfuse_gateway_public_key = "fake-compliance-public-key"
  }

  expect_failures = [kubernetes_secret.langfuse_secrets]
}
