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

# POAM-2026-156 item 3 (SC-24): plan-time contracts of the governance Valkey
# instance's persistence. Whenever the posture enforces (local.enforcing_posture
# in main.tf: the prod and staging tiers always, dev only under a compliance
# flag), the governance instance plans AOF with append_fsync = ALWAYS, and
# otherwise an explicit DISABLED. The app instance always plans an explicit
# DISABLED. The profile runs read the committed .tfvars files and plan the
# tier, region and compliance flags each one sets, so an edit that would take
# AOF away from a profile fails here.
#
# Unlike the other files in this directory, this one does not override the two
# Memorystore modules. Each plans its real google_memorystore_instance against
# the mock provider, and the assertions read the persistence back from the
# planned resource through the module's outputs. The module runs at the end
# test infra/modules/memorystore_valkey on its own: its default, what it renders
# and what it refuses. Mock providers only, so no credentials and no state.
# CI's terraform-test job runs this file with the staging profile
# (.github/workflows/ci.yml).
#
# The key values below are test fixtures, not credentials.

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

  # The plan needs both instances' endpoints and the governance instance's
  # managed CA known: the target interpolates the endpoints into URLs, and the
  # gateway and compliance-bridge modules count their CA ConfigMaps from the CA.
  # Only computed attributes the configuration leaves unset take these defaults.
  # persistence_config is deliberately not among them: it must come from the
  # module, or the assertions below fail.
  mock_resource "google_memorystore_instance" {
    override_during = plan
    defaults = {
      endpoints = [{
        connections = [{
          psc_auto_connection = [{
            connection_type    = "CONNECTION_TYPE_PRIMARY"
            forwarding_rule    = "projects/persistence-test-project/regions/us-central1/forwardingRules/test"
            ip_address         = "10.10.0.5"
            network            = "projects/persistence-test-project/global/networks/default"
            port               = 6379
            project_id         = "persistence-test-project"
            psc_connection_id  = "test"
            service_attachment = "projects/persistence-test-project/regions/us-central1/serviceAttachments/test"
          }]
        }]
      }]
      managed_server_ca = [{ ca_certs = [{ certificates = ["-----BEGIN CERTIFICATE-----test-----END CERTIFICATE-----"] }] }]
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
    workload_identity_pool = "persistence-test-project.svc.id.goog"
  }
}

variables {
  project_id          = "persistence-test-project"
  evidence_project_id = "persistence-evidence-project"
  authorized_networks = [{ cidr = "203.0.113.7/32", display_name = "test" }]

  # A compliance posture needs distinct compliance telemetry keys (POAM-019).
  langfuse_compliance_public_key = "fake-compliance-public-key"
  langfuse_compliance_secret_key = "fake-compliance-secret-key"

  # The committed profiles' top-level string and boolean settings, read from the
  # files themselves. Indented lines belong to nested blocks and are skipped.
  dev                               = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("dev.tfvars")) : m[0] => trim(m[1], "\"") }
  us_dev                            = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("us-dev.tfvars")) : m[0] => trim(m[1], "\"") }
  eu_dev                            = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("eu-dev.tfvars")) : m[0] => trim(m[1], "\"") }
  apac_dev                          = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("apac-dev.tfvars")) : m[0] => trim(m[1], "\"") }
  prod                              = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("prod.tfvars")) : m[0] => trim(m[1], "\"") }
  eu_prod                           = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("eu-prod.tfvars")) : m[0] => trim(m[1], "\"") }
  apac_prod                         = { for m in regexall("(?m)^([a-z_][a-z0-9_]*)[[:space:]]*=[[:space:]]*(\"[^\"]*\"|true|false)", file("apac-prod.tfvars")) : m[0] => trim(m[1], "\"") }
  trusted_operator_identities       = ["risk-officer-1@hitl-test.internal", "risk-officer-2@hitl-test.internal"]
  operator_oidc_issuer              = "https://idp.hitl-test.internal"
  operator_oidc_audience            = "cage-compliance-bridge"
  operator_jwks_uri                 = "https://idp.hitl-test.internal/.well-known/jwks.json"
  operator_webauthn_rp_id           = "console.hitl-test.internal"
  operator_webauthn_allowed_origins = ["https://console.hitl-test.internal"]
  live_test_operator_principals     = ["user:qa-operator@hitl-test.internal"]
  cage_normative_provider           = "provider_01"
  cage_normative_endpoint           = "https://normative.hitl-test.internal/cage/validate"
  cage_normative_api_key_secret     = "fake-normative-api-key"
}

# ─── Staging: AOF, every write saved, as in prod ─────────────────────────────

# staging.tfvars as CI passes it.
run "staging_profile_persists_governance_state_on_every_write" {
  command = plan

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "staging must plan the governance instance with AOF and append_fsync = ALWAYS, as prod does, or it stops being a rehearsal of prod"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "the app instance must plan an explicit DISABLED"
  }
  assert {
    condition = (
      module.memorystore_governance.authorization_mode == "IAM_AUTH" &&
      module.memorystore_governance.transit_encryption_mode == "SERVER_AUTHENTICATION"
    )
    error_message = "staging must plan the governance instance with IAM_AUTH and SERVER_AUTHENTICATION TLS"
  }
  assert {
    condition = (
      module.memorystore_app.authorization_mode == "AUTH_DISABLED" &&
      module.memorystore_app.transit_encryption_mode == "TRANSIT_ENCRYPTION_DISABLED"
    )
    error_message = "staging must keep the app instance on AUTH_DISABLED and TRANSIT_ENCRYPTION_DISABLED: its one client, Langfuse, can do neither IAM auth nor TLS (see tests/memorystore_clients.tftest.hcl)"
  }
}

# The staging tier with enforce_in_dev forced off: AOF must not depend on it.
run "staging_without_nist_flag_keeps_aof_always" {
  command = plan

  variables {
    enforce_in_dev = false
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "staging must keep AOF with append_fsync = ALWAYS whatever enforce_in_dev says"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "the app instance must plan an explicit DISABLED"
  }
}

# ─── Prod: AOF, every write saved, in every committed prod profile ──────────

run "prod_profile_persists_governance_state_on_every_write" {
  command = plan

  variables {
    environment                   = var.prod["environment"]
    region                        = var.prod["region"]
    zone                          = var.prod["zone"]
    cage_deployment_region        = var.prod["cage_deployment_region"]
    enforce_in_dev                = lookup(var.prod, "enforce_in_dev", "false") == "true"
    live_test_operator_principals = []
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "prod.tfvars must plan the governance instance with AOF and append_fsync = ALWAYS"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "prod.tfvars must plan the app instance with an explicit DISABLED"
  }
}

run "eu_prod_profile_persists_governance_state_on_every_write" {
  command = plan

  variables {
    environment                   = var.eu_prod["environment"]
    region                        = var.eu_prod["region"]
    zone                          = var.eu_prod["zone"]
    cage_deployment_region        = var.eu_prod["cage_deployment_region"]
    enforce_in_dev                = lookup(var.eu_prod, "enforce_in_dev", "false") == "true"
    live_test_operator_principals = []
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "eu-prod.tfvars must plan the governance instance with AOF and append_fsync = ALWAYS"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "eu-prod.tfvars must plan the app instance with an explicit DISABLED"
  }
}

run "apac_prod_profile_persists_governance_state_on_every_write" {
  command = plan

  variables {
    environment                   = var.apac_prod["environment"]
    region                        = var.apac_prod["region"]
    zone                          = var.apac_prod["zone"]
    cage_deployment_region        = var.apac_prod["cage_deployment_region"]
    enforce_in_dev                = lookup(var.apac_prod, "enforce_in_dev", "false") == "true"
    live_test_operator_principals = []
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "apac-prod.tfvars must plan the governance instance with AOF and append_fsync = ALWAYS"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "apac-prod.tfvars must plan the app instance with an explicit DISABLED"
  }
}

# The tier alone enforces in prod; it does not wait for enforce_in_dev.
run "prod_tier_without_compliance_flags_keeps_aof_always" {
  command = plan

  variables {
    environment                   = "prod"
    enforce_in_dev                = false
    live_test_operator_principals = []
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "the prod tier must plan AOF with append_fsync = ALWAYS with enforce_in_dev = false"
  }
}

# ─── Dev, the default tier: AOF only under enforce_in_dev ───────────────────
# dev.tfvars sets neither region nor cage_deployment_region: deploy_all.sh takes
# them from .env, so these runs use US_FED's, which us-dev.tfvars names for the
# same cluster.

run "dev_profile_keeps_persistence_disabled" {
  command = plan

  variables {
    environment            = lookup(var.dev, "environment", "dev")
    region                 = lookup(var.dev, "region", "us-central1")
    zone                   = lookup(var.dev, "zone", "us-central1-a")
    cage_deployment_region = lookup(var.dev, "cage_deployment_region", "US_FED")
    enforce_in_dev         = lookup(var.dev, "enforce_in_dev", "false") == "true"
  }

  assert {
    condition     = module.memorystore_governance.persistence_mode == "DISABLED"
    error_message = "dev.tfvars sets enforce_in_dev = false, so the governance instance must plan an explicit DISABLED"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "dev.tfvars must plan the app instance with an explicit DISABLED"
  }
}

run "us_dev_profile_keeps_persistence_disabled" {
  command = plan

  variables {
    environment            = lookup(var.us_dev, "environment", "dev")
    region                 = lookup(var.us_dev, "region", "us-central1")
    zone                   = lookup(var.us_dev, "zone", "us-central1-a")
    cage_deployment_region = lookup(var.us_dev, "cage_deployment_region", "US_FED")
    enforce_in_dev         = lookup(var.us_dev, "enforce_in_dev", "false") == "true"
  }

  assert {
    condition     = module.memorystore_governance.persistence_mode == "DISABLED"
    error_message = "us-dev.tfvars sets enforce_in_dev = false, so the governance instance must plan an explicit DISABLED"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "us-dev.tfvars must plan the app instance with an explicit DISABLED"
  }
}

run "eu_dev_profile_persists_governance_state_on_every_write" {
  command = plan

  variables {
    environment            = lookup(var.eu_dev, "environment", "dev")
    region                 = var.eu_dev["region"]
    zone                   = var.eu_dev["zone"]
    cage_deployment_region = var.eu_dev["cage_deployment_region"]
    enforce_in_dev         = lookup(var.eu_dev, "enforce_in_dev", "false") == "true"
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "eu-dev.tfvars sets enforce_in_dev = true, so the governance instance must plan AOF with append_fsync = ALWAYS"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "eu-dev.tfvars must plan the app instance with an explicit DISABLED"
  }
}

run "apac_dev_profile_persists_governance_state_on_every_write" {
  command = plan

  variables {
    environment            = lookup(var.apac_dev, "environment", "dev")
    region                 = var.apac_dev["region"]
    zone                   = var.apac_dev["zone"]
    cage_deployment_region = var.apac_dev["cage_deployment_region"]
    enforce_in_dev         = lookup(var.apac_dev, "enforce_in_dev", "false") == "true"
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "apac-dev.tfvars sets enforce_in_dev = true, so the governance instance must plan AOF with append_fsync = ALWAYS"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "apac-dev.tfvars must plan the app instance with an explicit DISABLED"
  }
}

# enforce_in_dev = true on a US dev plan.
run "dev_tier_with_nist_flag_persists_governance_state_on_every_write" {
  command = plan

  variables {
    environment    = "dev"
    enforce_in_dev = true
  }

  assert {
    condition = (
      module.memorystore_governance.persistence_mode == "AOF" &&
      module.memorystore_governance.aof_append_fsync == "ALWAYS"
    )
    error_message = "enforce_in_dev = true on the dev tier must plan the governance instance with AOF and append_fsync = ALWAYS"
  }
  assert {
    condition     = module.memorystore_app.persistence_mode == "DISABLED"
    error_message = "the app instance must plan an explicit DISABLED under enforce_in_dev = true too"
  }
}

# ─── The module on its own ───────────────────────────────────────────────────
# Region and environment come from staging.tfvars, which CI passes to every run.

run "module_renders_an_explicit_disabled_by_default" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id = "default"
    clients    = {}
  }

  assert {
    condition     = google_memorystore_instance.instance.persistence_config[0].mode == "DISABLED"
    error_message = "with no persistence input the module must render mode = DISABLED, not leave persistence to a default"
  }
}

run "module_renders_aof_with_the_fsync_policy_it_is_given" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id       = "default"
    clients          = {}
    persistence_mode = "AOF"
    aof_append_fsync = "EVERY_SEC"
  }

  assert {
    condition = (
      google_memorystore_instance.instance.persistence_config[0].mode == "AOF" &&
      google_memorystore_instance.instance.persistence_config[0].aof_config[0].append_fsync == "EVERY_SEC"
    )
    error_message = "the module must render mode = AOF with the aof_config.append_fsync it is given"
  }
  assert {
    condition = (
      output.persistence_mode == "AOF" &&
      output.aof_append_fsync == "EVERY_SEC"
    )
    error_message = "the module's outputs must report the persistence the instance is planned with"
  }
}

run "module_refuses_rdb" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id       = "default"
    clients          = {}
    persistence_mode = "RDB"
  }

  expect_failures = [var.persistence_mode]
}

run "module_refuses_the_gcloud_fsync_spelling" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id       = "default"
    clients          = {}
    persistence_mode = "AOF"
    aof_append_fsync = "always"
  }

  expect_failures = [var.aof_append_fsync]
}

# AOF without a policy would run on the service's default fsync.
run "module_refuses_aof_without_a_fsync_policy" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id       = "default"
    clients          = {}
    persistence_mode = "AOF"
  }

  expect_failures = [google_memorystore_instance.instance]
}

# A policy without AOF would persist nothing while reading as if it did.
run "module_refuses_a_fsync_policy_without_aof" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id       = "default"
    clients          = {}
    aof_append_fsync = "ALWAYS"
  }

  expect_failures = [google_memorystore_instance.instance]
}

run "memorystore_valkey_selects_primary_connection_when_not_first" {
  command = plan

  module {
    source = "../../modules/memorystore_valkey"
  }

  variables {
    network_id = "default"
    clients    = {}
  }

  override_resource {
    target          = google_memorystore_instance.instance
    override_during = plan
    values = {
      endpoints = [{
        connections = [
          {
            psc_auto_connection = [{
              connection_type    = "CONNECTION_TYPE_READER"
              forwarding_rule    = "projects/persistence-test-project/regions/us-central1/forwardingRules/reader"
              ip_address         = "10.99.0.1"
              network            = "projects/persistence-test-project/global/networks/default"
              port               = 6380
              project_id         = "persistence-test-project"
              psc_connection_id  = "reader"
              service_attachment = "projects/persistence-test-project/regions/us-central1/serviceAttachments/reader"
            }]
          },
          {
            psc_auto_connection = [{
              connection_type    = "CONNECTION_TYPE_PRIMARY"
              forwarding_rule    = "projects/persistence-test-project/regions/us-central1/forwardingRules/primary"
              ip_address         = "10.99.0.2"
              network            = "projects/persistence-test-project/global/networks/default"
              port               = 6379
              project_id         = "persistence-test-project"
              psc_connection_id  = "primary"
              service_attachment = "projects/persistence-test-project/regions/us-central1/serviceAttachments/primary"
            }]
          },
        ]
      }]
    }
  }

  assert {
    condition = (
      output.primary_endpoint_ip == "10.99.0.2" &&
      output.primary_endpoint_port == 6379
    )
    error_message = "primary_endpoint_ip and primary_endpoint_port must select CONNECTION_TYPE_PRIMARY rather than connections[0] (F-14, DE-M3)"
  }
}
