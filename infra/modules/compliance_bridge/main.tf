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

terraform {
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.23"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.11"
    }
  }
}

locals {
  mount_redis_ca = var.enable_redis_tls ? true : (var.redis_ca_pem != "") # deterministic at plan time
}

resource "kubernetes_config_map_v1" "redis_ca" {
  count = local.mount_redis_ca ? 1 : 0

  metadata {
    name      = "compliance-bridge-redis-ca"
    namespace = var.namespace
    labels = {
      app = "compliance-bridge"
    }
  }

  data = {
    "ca.pem" = var.redis_ca_pem
  }
}

resource "kubernetes_deployment" "compliance_bridge" {
  lifecycle {
    precondition {
      condition     = !var.enable_redis_tls || trimspace(var.redis_ca_pem) != ""
      error_message = "CAGE Invariant (SC-8 / POAM-2026-086): when enable_redis_tls=true, redis_ca_pem must be non-empty so the pod mounts /etc/cage/tls/redis/ca.pem and sets REDIS_CA_CERT_PATH."
    }

    precondition {
      condition = !contains(["staging", "prod", "production"], lower(var.cage_env)) || (
        length([for id in var.trusted_operator_identities : trimspace(id) if trimspace(id) != ""]) > 0 &&
        alltrue([
          for id in var.trusted_operator_identities :
          !startswith(trimspace(id), "spiffe://") &&
          !startswith(trimspace(id), "principal://agents.") &&
          !strcontains(trimspace(id), ".serviceaccount.identity.linkerd.") &&
          !endswith(trimspace(id), ".svc.cluster.local") &&
          !endswith(lower(trimspace(id)), ".gserviceaccount.com") &&
          !can(regex("(?i)(?:@|\\.)example(?:\\.(?:com|org|net))?(?:$|[:/?#])", trimspace(id)))
        ]) &&
        startswith(trimspace(var.operator_oidc_issuer), "https://") &&
        !can(regex("(?i)(?:@|\\.)example(?:\\.(?:com|org|net))?(?:$|[:/?#])", trimspace(var.operator_oidc_issuer))) &&
        trimspace(var.operator_oidc_audience) != "" &&
        startswith(trimspace(var.operator_jwks_uri), "https://") &&
        !can(regex("(?i)(?:@|\\.)example(?:\\.(?:com|org|net))?(?:$|[:/?#])", trimspace(var.operator_jwks_uri))) &&
        (
          var.allow_uncommissioned_webauthn ? (
            !contains(["prod", "production"], lower(trimspace(var.cage_env))) &&
            trimspace(var.webauthn_rp_id) == "" &&
            length([for o in var.webauthn_allowed_origins : trimspace(o) if trimspace(o) != ""]) == 0
            ) : (
            trimspace(var.webauthn_rp_id) != "" &&
            !can(regex("(?i)(?:@|\\.)example(?:\\.(?:com|org|net))?(?:$|[:/?#])", trimspace(var.webauthn_rp_id))) &&
            length([for o in var.webauthn_allowed_origins : trimspace(o) if trimspace(o) != ""]) > 0 &&
            alltrue([
              for o in var.webauthn_allowed_origins :
              startswith(trimspace(o), "https://") &&
              !can(regex("(?i)(?:@|\\.)example(?:\\.(?:com|org|net))?(?:$|[:/?#])", trimspace(o)))
            ])
          )
        )
      )
      error_message = "CAGE Invariant (AC-6 / IA-2 / POAM-2026-196 / POAM-2026-275 / POAM-2026-281): under an enforcing posture, compliance-bridge requires non-empty human trusted_operator_identities (no workload SVIDs or .example placeholders), https:// non-example operator_oidc_issuer and operator_jwks_uri, non-empty operator_oidc_audience, and either non-example webauthn_rp_id / https:// webauthn_allowed_origins or (non-prod only) allow_uncommissioned_webauthn=true with both WebAuthn inputs empty."
    }

    precondition {
      condition     = !contains(["prod", "production"], lower(trimspace(var.cage_env))) || !var.allow_uncommissioned_webauthn
      error_message = "CAGE Invariant (IA-2 / POAM-2026-210 / POAM-2026-281): allow_uncommissioned_webauthn is an opt-in non-production switch for deployments without a browser approval UI / registered HTTPS domain and is refused when cage_env is prod or production."
    }

    precondition {
      condition     = !contains(["prod", "production"], lower(trimspace(var.cage_env))) || lower(trimspace(var.operator_oidc_audience)) != "32555940559.apps.googleusercontent.com"
      error_message = "CAGE Invariant (IA-2 / CM-6 / POAM-2026-275): the shared public gcloud CLI client ID (32555940559.apps.googleusercontent.com) provides no audience isolation against cross-service token replay and is refused when cage_env is prod or production; register a dedicated OAuth 2.0 client ID."
    }

    precondition {
      condition     = !contains(["prod", "production"], lower(var.cage_env)) || (!var.enable_e2e_mode && trimspace(var.operator_jwks_json) == "")
      error_message = "CAGE Invariant (POAM-2026-191 / POAM-2026-196): enable_e2e_mode and operator_jwks_json are non-production verification switches and are refused when cage_env is prod or production."
    }

    precondition {
      condition     = !contains(["staging", "prod", "production"], lower(var.cage_env)) || lower(trimspace(var.evidence_cold_store)) == "null" || trimspace(var.evidence_cold_store_location) != ""
      error_message = "CAGE Invariant (SC-7 / GDPR Art. 44 / MAS TRM §4.2 / POAM-2026-220): under an enforcing posture with durable cold storage, compliance-bridge requires a non-empty evidence_cold_store_location (the WORM bucket's immutable cloud location)."
    }

    precondition {
      condition     = !strcontains(var.webauthn_credentials_json, "PRIVATE KEY")
      error_message = "CAGE Invariant (IA-2 / POAM-2026-210): webauthn_credentials_json must contain only asymmetric public keys (never PRIVATE KEY material)."
    }

    precondition {
      condition = !contains(["staging", "prod", "production"], lower(var.cage_env)) || (
        contains(["pubsub", "webhook", "slack", "pagerduty"], lower(trimspace(var.alert_channel))) &&
        (lower(trimspace(var.alert_channel)) != "pubsub" || can(regex("^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/topics/[A-Za-z][A-Za-z0-9-_.~%+]{2,254}$", trimspace(var.alert_pubsub_topic)))) &&
        (!contains(["webhook", "slack"], lower(trimspace(var.alert_channel))) || var.alert_webhook_configured) &&
        (lower(trimspace(var.alert_channel)) != "pagerduty" || var.pagerduty_routing_key_configured)
      )
      error_message = "CAGE Invariant (IR-6 / AU-5 / CA-7 / POAM-2026-230): under an enforcing posture, compliance-bridge alert_channel must be 'pubsub', 'webhook', 'slack', or 'pagerduty' (never unset or 'console') with its destination configured. Set compliance_alert_channel = \"pubsub\" and alert_pubsub_topic = \"projects/<project-id>/topics/<topic>\" (or compliance_alert_webhook_url / pagerduty_routing_key) in gitignored infra/targets/gcp-gke/terraform.auto.tfvars (see terraform.auto.tfvars.example and AL-01 in docs/BREAKING_CHANGES.md)."
    }
  }

  metadata {
    name      = "compliance-bridge"
    namespace = var.namespace
    labels = {
      app                             = "compliance-bridge"
      "compliance.iso42001/component" = "evidence-bridge"
      "app.kubernetes.io/version"     = "0.1.0"
    }
  }

  wait_for_rollout = false

  spec {
    replicas               = var.replicas
    revision_history_limit = 3

    selector {
      match_labels = {
        app = "compliance-bridge"
      }
    }

    template {
      metadata {
        labels = {
          app = "compliance-bridge"
        }
        annotations = merge(
          {
            # TCP 9090 stays behind Linkerd Server/compliance-bridge-metrics.
          },
          local.mount_redis_ca ? {
            "cage.io/redis-ca-sha256" = sha256(var.redis_ca_pem)
          } : {},
        )
      }

      spec {
        service_account_name            = var.service_account_name
        automount_service_account_token = false

        security_context {
          run_as_non_root = true
          run_as_user     = 1000
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "compliance-bridge"
          image             = var.image
          image_pull_policy = "Always"

          port {
            container_port = 3001
            name           = "http"
          }

          port {
            container_port = 9090
            name           = "metrics"
          }

          env_from {
            secret_ref {
              name = "compliance-bridge-secrets"
            }
          }

          # Deployment jurisdiction: single source is the cage-deployment
          # ConfigMap (modules/deployment_config). optional = false: a pod
          # never starts without a declared region.
          env {
            name = "CAGE_DEPLOYMENT_REGION"
            value_from {
              config_map_key_ref {
                name     = var.deployment_config_map_name
                key      = "CAGE_DEPLOYMENT_REGION"
                optional = false
              }
            }
          }

          env {
            name  = "PORT"
            value = "3001"
          }

          env {
            name  = "CAGE_METRICS_PORT"
            value = "9090"
          }

          env {
            name  = "CAGE_ENV"
            value = var.cage_env
          }

          # K-3 / Track 6d (§5.2): EVIDENCE_KMS_KEY for asymmetric compliance evidence signing.
          # Separate from the gateway's KMS_GOVERNANCE_KEY and the reconciler's RECONCILER_KMS_KEY.
          env {
            name  = "EVIDENCE_KMS_KEY"
            value = var.evidence_kms_key
          }

          env {
            name  = "ENVIRONMENT"
            value = var.cage_env
          }

          env {
            name  = "STARTUP_GRACE_HOURS"
            value = tostring(var.startup_grace_hours)
          }

          env {
            name  = "LULA_AUDIT_MAX_AGE_SECONDS"
            value = tostring(var.lula_audit_max_age_seconds)
          }

          env {
            name  = "LULA_AUDIT_MIN_MANIFESTS"
            value = tostring(var.lula_audit_min_manifests)
          }

          env {
            name = "LANGFUSE_PUBLIC_KEY"
            value_from {
              secret_key_ref {
                name = "langfuse-secrets"
                key  = "public-key"
              }
            }
          }

          env {
            name = "LANGFUSE_SECRET_KEY"
            value_from {
              secret_key_ref {
                name = "langfuse-secrets"
                key  = "secret-key"
              }
            }
          }

          env {
            name = "LANGFUSE_COMPLIANCE_PUBLIC_KEY"
            value_from {
              secret_key_ref {
                name     = "langfuse-compliance-secrets"
                key      = "public-key"
                optional = true
              }
            }
          }

          env {
            name = "LANGFUSE_COMPLIANCE_SECRET_KEY"
            value_from {
              secret_key_ref {
                name     = "langfuse-compliance-secrets"
                key      = "secret-key"
                optional = true
              }
            }
          }

          env {
            name  = "LANGFUSE_HOST"
            value = var.langfuse_host
          }

          env {
            name  = "LANGCHAIN_TRACING_V2"
            value = "false"
          }

          env {
            name  = "LANGSMITH_TRACING"
            value = "false"
          }

          env {
            name  = "REMEDIATION_MODEL"
            value = var.remediation_model
          }

          env {
            name  = "REMEDIATION_MAX_TOKENS"
            value = var.remediation_max_tokens
          }

          env {
            name  = "REMEDIATION_TIMEOUT_MS"
            value = var.remediation_timeout_ms
          }

          env {
            # Empty is unset: the behaviour from before the setting existed.
            name  = "CAGE_INFERENCE_BACKEND"
            value = var.cage_inference_backend
          }

          env {
            name  = "VLLM_BASE_URL"
            value = var.vllm_base_url
          }

          env {
            name  = "VLLM_API_KEY"
            value = var.vllm_api_key
          }

          env {
            name  = "ALERT_CHANNEL"
            value = var.alert_channel
          }

          env {
            name  = "COMPLIANCE_ALERT_PUBSUB_TOPIC"
            value = var.alert_pubsub_topic
          }

          env {
            name  = "ALERT_HEARTBEAT_INTERVAL_SECONDS"
            value = tostring(var.alert_heartbeat_interval_seconds)
          }

          env {
            name = "COMPLIANCE_ALERT_WEBHOOK_URL"
            value_from {
              secret_key_ref {
                name     = "compliance-alert-secrets"
                key      = "webhook-url"
                optional = true
              }
            }
          }

          env {
            name = "PAGERDUTY_ROUTING_KEY"
            value_from {
              secret_key_ref {
                name     = "compliance-alert-secrets"
                key      = "pagerduty-routing-key"
                optional = true
              }
            }
          }

          env {
            name  = "OSCAL_S3_ENDPOINT"
            value = "https://storage.googleapis.com"
          }

          env {
            name  = "OSCAL_S3_BUCKET"
            value = var.oscal_s3_bucket
          }

          env {
            name  = "OSCAL_BUCKET_NAME"
            value = var.evidence_cold_store_bucket != "" ? var.evidence_cold_store_bucket : var.oscal_s3_bucket
          }

          # §2.6: Retention-locked GCS WORM bucket is the system of record
          env {
            name  = "EVIDENCE_COLD_STORE"
            value = var.evidence_cold_store
          }

          env {
            name  = "EVIDENCE_COLD_STORE_BUCKET"
            value = var.evidence_cold_store_bucket != "" ? var.evidence_cold_store_bucket : var.oscal_s3_bucket
          }

          env {
            name  = "EVIDENCE_COLD_STORE_LOCATION"
            value = var.evidence_cold_store_location
          }

          env {
            name  = "CMEK_KEY_RESOURCE_NAME"
            value = var.cmek_key_resource_name
          }

          # ─── Evidence custody & SLA Redis (Memorystore governance) ────────
          # Sets REDIS_URL explicitly in Terraform rather than teaching Layer 1
          # redis_client about EVIDENCE_STREAM_REDIS_URL, keeping Layer 1
          # generic while ensuring sla_monitor's fiscal:unverified_unknown
          # probe reaches governance Memorystore db 0 instead of localhost:6379.
          env {
            name  = "REDIS_URL"
            value = var.redis_url != "" ? var.redis_url : var.evidence_stream_redis_url
          }

          # Reads the gateway's evidence stream on the governance Memorystore
          # instance (same URL/db/key as the gateway, same TLS + IAM auth mode),
          # re-verifies the chain, signs per-batch attestations with
          # EVIDENCE_KMS_KEY and writes batches to EVIDENCE_COLD_STORE_BUCKET.
          env {
            name  = "EVIDENCE_STREAM_ENABLED"
            value = "true"
          }

          env {
            name  = "EVIDENCE_STREAM_REDIS_URL"
            value = var.evidence_stream_redis_url
          }

          env {
            name  = "EVIDENCE_STREAM_REDIS_DB"
            value = tostring(var.evidence_stream_redis_db)
          }

          env {
            name  = "EVIDENCE_STREAM_KEY"
            value = var.evidence_stream_key
          }

          env {
            name  = "EVIDENCE_CUSTODY_INTERVAL_S"
            value = tostring(var.evidence_custody_interval_s)
          }

          env {
            name  = "EVIDENCE_VERIFY_INTERVAL_S"
            value = tostring(var.evidence_verify_interval_s)
          }

          env {
            name  = "EVIDENCE_VERIFY_PREFIX"
            value = var.evidence_verify_prefix
          }

          env {
            name  = "OSCAL_REQUIRE_VERIFIED_CUSTODY"
            value = tostring(var.oscal_require_verified_custody != null ? var.oscal_require_verified_custody : contains(["staging", "prod", "production"], lower(var.cage_env)))
          }

          dynamic "env" {
            for_each = var.evidence_trust_anchors_file != "" ? [1] : []
            content {
              name  = "EVIDENCE_TRUST_ANCHORS_FILE"
              value = var.evidence_trust_anchors_file
            }
          }

          env {
            name  = "REDIS_TLS"
            value = tostring(var.enable_redis_tls)
          }

          dynamic "env" {
            for_each = local.mount_redis_ca ? [1] : []
            content {
              name  = "REDIS_CA_CERT_PATH"
              value = "/etc/cage/tls/redis/ca.pem"
            }
          }

          dynamic "env" {
            for_each = var.redis_auth_mode != "" ? [1] : []
            content {
              name  = "REDIS_AUTH_MODE"
              value = var.redis_auth_mode
            }
          }

          dynamic "env" {
            for_each = length([for id in var.trusted_infra_producers : trimspace(id) if trimspace(id) != ""]) > 0 ? [1] : []
            content {
              name  = "CAGE_TRUSTED_INFRA_PRODUCERS"
              value = join(",", [for id in var.trusted_infra_producers : trimspace(id) if trimspace(id) != ""])
            }
          }

          # ─── Human Operator OIDC Identity (POAM-2026-196) ──────────────────
          env {
            name  = "CAGE_OPERATOR_IDENTITY_ALLOW_OIDC"
            value = trimspace(var.operator_oidc_issuer) != "" ? "true" : "false"
          }

          env {
            name  = "CAGE_TRUSTED_OPERATOR_IDENTITIES"
            value = join(",", [for id in var.trusted_operator_identities : trimspace(id) if trimspace(id) != ""])
          }

          env {
            name  = "CAGE_OPERATOR_OIDC_ISSUER"
            value = var.operator_oidc_issuer
          }

          env {
            name  = "CAGE_OPERATOR_OIDC_AUDIENCE"
            value = var.operator_oidc_audience
          }

          env {
            name  = "CAGE_OPERATOR_JWKS_URI"
            value = var.operator_jwks_uri
          }

          dynamic "env" {
            for_each = trimspace(var.operator_jwks_json) != "" ? [1] : []
            content {
              name  = "CAGE_OPERATOR_JWKS_JSON"
              value = trimspace(var.operator_jwks_json)
            }
          }

          env {
            name  = "CAGE_WEBAUTHN_RP_ID"
            value = trimspace(var.webauthn_rp_id)
          }

          env {
            name  = "CAGE_WEBAUTHN_ALLOWED_ORIGINS"
            value = join(",", [for o in var.webauthn_allowed_origins : trimspace(o) if trimspace(o) != ""])
          }

          dynamic "env" {
            for_each = trimspace(var.webauthn_credentials_json) != "" ? [1] : []
            content {
              name  = "CAGE_WEBAUTHN_CREDENTIALS_JSON"
              value = trimspace(var.webauthn_credentials_json)
            }
          }

          env {
            name  = "OSCAL_S3_REGION"
            value = var.oscal_s3_region
          }

          env {
            name  = "CAGE_NORMATIVE_PROVIDER"
            value = trimspace(var.cage_normative_provider) != "" ? lower(trimspace(var.cage_normative_provider)) : "static"
          }

          env {
            name  = "CAGE_NORMATIVE_ENDPOINT"
            value = trimspace(var.cage_normative_endpoint)
          }


          env {
            name = "OSCAL_S3_ACCESS_KEY"
            value_from {
              secret_key_ref {
                name     = "oscal-artifact-secrets"
                key      = "hmac-access-key"
                optional = true
              }
            }
          }

          env {
            name = "OSCAL_S3_SECRET_KEY"
            value_from {
              secret_key_ref {
                name     = "oscal-artifact-secrets"
                key      = "hmac-secret-key"
                optional = true
              }
            }
          }

          env {
            name  = "INFRA_EVIDENCE_PREVIOUS_CHAIN_HEAD_HASH"
            value = trimspace(var.infra_evidence_previous_chain_head_hash)
          }

          env {
            name  = "INFRA_EVIDENCE_PREVIOUS_BATCH_ATTESTATION_DIGEST"
            value = trimspace(var.infra_evidence_previous_batch_attestation_digest)
          }

          env {
            name  = "TMPDIR"
            value = "/tmp"
          }

          env {
            name  = "PYTHONDONTWRITEBYTECODE"
            value = "1"
          }

          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }

          dynamic "volume_mount" {
            for_each = local.mount_redis_ca ? [1] : []
            content {
              name       = "redis-ca"
              mount_path = "/etc/cage/tls/redis"
              read_only  = true
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = 1000
            capabilities {
              drop = ["ALL"]
            }
            seccomp_profile {
              type = "RuntimeDefault"
            }
          }

          resources {
            requests = {
              cpu    = "100m"
              memory = "512Mi"
            }
            limits = {
              cpu    = "1000m"
              memory = "1Gi"
            }
          }

          liveness_probe {
            http_get {
              path = "/health"
              port = 3001
            }
            initial_delay_seconds = 120
            period_seconds        = 30
            timeout_seconds       = 5
            failure_threshold     = 3
          }

          readiness_probe {
            http_get {
              path = "/health"
              port = 3001
            }
            initial_delay_seconds = 120
            period_seconds        = 10
            timeout_seconds       = 5
            failure_threshold     = 3
          }
        }

        volume {
          name = "tmp"
          empty_dir {
            medium     = "Memory"
            size_limit = "64Mi"
          }
        }

        dynamic "volume" {
          for_each = local.mount_redis_ca ? [1] : []
          content {
            name = "redis-ca"
            config_map {
              name = kubernetes_config_map_v1.redis_ca[0].metadata[0].name
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_service" "compliance_bridge" {
  metadata {
    name      = "compliance-bridge"
    namespace = var.namespace
  }

  spec {
    type = "ClusterIP"

    port {
      port        = 80
      target_port = 3001
      protocol    = "TCP"
      name        = "http"
    }

    port {
      port        = 8085
      target_port = 3001
      protocol    = "TCP"
      name        = "infra-http"
    }

    port {
      port        = 9090
      target_port = 9090
      protocol    = "TCP"
      name        = "metrics"
    }

    selector = {
      app = "compliance-bridge"
    }
  }
}

resource "helm_release" "mesh_policy" {
  name            = "compliance-bridge-mesh-policy"
  chart           = "${path.module}/mesh-policy"
  namespace       = var.namespace
  upgrade_install = true
  atomic          = true
  cleanup_on_fail = true

  values = [yamlencode({
    trustedIdentities = var.trusted_mesh_identities
    auditorIdentity   = var.auditor_mesh_identity
    templateSha256    = filesha256("${path.module}/mesh-policy/templates/policy.yaml")
  })]
}

resource "helm_release" "metrics_monitors" {
  count           = var.enable_pod_monitoring ? 1 : 0
  name            = "compliance-bridge-metrics-monitors"
  chart           = "${path.module}/metrics-monitors"
  namespace       = var.namespace
  upgrade_install = true
  atomic          = true
  cleanup_on_fail = true

  values = [yamlencode({
    podMonitoring = {
      enabled = true
    }
  })]
}
