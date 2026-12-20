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

variable "namespace" {
  description = "Kubernetes namespace"
  type        = string
}

variable "image" {
  description = "Compliance bridge container image"
  type        = string
}

variable "image_pull_policy" {
  description = "Image pull policy"
  type        = string
  default     = "Always"
}

variable "replicas" {
  description = "Number of replicas"
  type        = number
  default     = 1
}

variable "langfuse_host" {
  description = "Langfuse host URL"
  type        = string
  default     = "http://langfuse-web:3000"
}

variable "env_vars" {
  description = "Additional environment variables"
  type        = map(string)
  default     = {}
}

variable "service_type" {
  description = "Kubernetes service type"
  type        = string
  default     = "ClusterIP"
}

variable "memory_request" {
  description = "Memory request"
  type        = string
  default     = "256Mi"
}

variable "cpu_request" {
  description = "CPU request"
  type        = string
  default     = "100m"
}

variable "memory_limit" {
  description = "Memory limit"
  type        = string
  default     = "1Gi"
}

variable "cpu_limit" {
  description = "CPU limit"
  type        = string
  default     = "500m"
}

variable "remediation_model" {
  type    = string
  default = "Qwen/Qwen2.5-1.5B-Instruct"
}

variable "remediation_max_tokens" {
  type    = string
  default = "2048"
}

variable "remediation_timeout_ms" {
  type    = string
  default = "30000"
}

variable "cage_inference_backend" {
  description = "CAGE_INFERENCE_BACKEND for the bridge: \"none\", \"stub\", \"external\", \"vllm\", or empty for unset (the behaviour from before the setting existed). Under \"none\" or \"stub\" no LLM remediation advisory is attempted."
  type        = string
  default     = ""

  validation {
    condition     = contains(["", "none", "stub", "external", "vllm"], var.cage_inference_backend)
    error_message = "cage_inference_backend must be empty, \"none\", \"stub\", \"external\" or \"vllm\"."
  }
}

variable "vllm_base_url" {
  type = string
}

variable "vllm_api_key" {
  type = string
}

variable "alert_channel" {
  description = "Compliance-bridge ALERT_CHANNEL ('pubsub', 'webhook', 'slack', 'pagerduty'; 'console' allowed only in non-enforcing dev/test/ci postures; POAM-2026-230)."
  type        = string
  default     = "console"
}

variable "alert_pubsub_topic" {
  description = "GCP Pub/Sub topic ('projects/<project>/topics/<topic>') injected as COMPLIANCE_ALERT_PUBSUB_TOPIC when alert_channel = 'pubsub' (POAM-2026-230)."
  type        = string
  default     = ""
}

variable "alert_webhook_configured" {
  description = "True when an https:// webhook URL is populated in Secret/compliance-alert-secrets ('webhook-url') for alert_channel = 'webhook' or 'slack' (POAM-2026-230)."
  type        = bool
  default     = false
}

variable "pagerduty_routing_key_configured" {
  description = "True when a non-empty PagerDuty Events API v2 routing key is populated in Secret/compliance-alert-secrets ('pagerduty-routing-key') for alert_channel = 'pagerduty' (POAM-2026-230)."
  type        = bool
  default     = false
}

variable "alert_heartbeat_interval_seconds" {
  description = "Interval in seconds between synthetic non-paging compliance-bridge notifier heartbeats (ALERT_HEARTBEAT_INTERVAL_SECONDS; 0 disables; POAM-2026-230)."
  type        = number
  default     = 21600

  validation {
    condition     = var.alert_heartbeat_interval_seconds >= 0 && floor(var.alert_heartbeat_interval_seconds) == var.alert_heartbeat_interval_seconds
    error_message = "alert_heartbeat_interval_seconds must be a non-negative integer."
  }
}

variable "oscal_s3_bucket" {
  type = string
}

variable "oscal_s3_region" {
  type = string
}

variable "cage_env" {
  description = "Runtime environment for the compliance bridge (development, staging, production). Controls KMS/Langfuse startup enforcement."
  type        = string
  default     = "development"
}

variable "startup_grace_hours" {
  description = "Hours after deployment start during which empty compliance metrics report startup_grace_active = true (STARTUP_GRACE_HOURS). Set to 0 during Gate W so all Lula API-domain controls evaluate in non-grace enforcing mode."
  type        = number
  default     = 6

  validation {
    condition     = var.startup_grace_hours >= 0 && floor(var.startup_grace_hours) == var.startup_grace_hours
    error_message = "startup_grace_hours must be a non-negative integer."
  }
}

variable "lula_audit_max_age_seconds" {
  description = "Maximum allowed age in seconds (2 x CronJob/lula-audit schedule) of the most recent auditor-healthy lula_audit custody record before the CA-7 dead-man's switch breaches (LULA_AUDIT_MAX_AGE_SECONDS)."
  type        = number
  default     = 43200

  validation {
    condition     = var.lula_audit_max_age_seconds > 0 && floor(var.lula_audit_max_age_seconds) == var.lula_audit_max_age_seconds
    error_message = "lula_audit_max_age_seconds must be a positive integer."
  }
}

variable "lula_audit_min_manifests" {
  description = "Per-region minimum evaluated Lula manifest floor for CronJob/lula-audit ingestion and dead-man alerting (LULA_AUDIT_MIN_MANIFESTS: 24 US_FED, 8 EU_ECB, 9 APAC_MAS; POAM-2026-317 and POAM-2026-318)."
  type        = number
  default     = 24

  validation {
    condition     = var.lula_audit_min_manifests > 0 && floor(var.lula_audit_min_manifests) == var.lula_audit_min_manifests
    error_message = "lula_audit_min_manifests must be a positive integer."
  }
}

# K-3 / Track 6d (§5.2): EVIDENCE_KMS_KEY for the compliance-bridge KMSBatchSigner.
# Separate from the gateway's KMS_GOVERNANCE_KEY and the reconciler's RECONCILER_KMS_KEY.
# There is no HMAC fallback: empty is allowed only in dev/test/ci postures, where
# evidence batches are written unsigned; enforcing postures refuse to start.
variable "evidence_kms_key" {
  description = "Full Cloud KMS key version resource name the EvidenceCustodian uses to sign per-batch evidence attestations (EVIDENCE_KMS_KEY). There is no HMAC fallback: an empty value is allowed only in dev/test/ci postures, where evidence batches are written unsigned; enforcing postures (staging/prod) refuse to start without it."
  type        = string
  default     = ""
  sensitive   = true
}

variable "service_account_name" {
  description = "Kubernetes ServiceAccount the pods run as. Must be this workload's own KSA, bound 1:1 to its own GSA (POAM-2026-079). No default: a missing identity fails the plan."
  type        = string

  validation {
    condition     = var.service_account_name != "" && var.service_account_name != "financial-advisor-sa"
    error_message = "service_account_name must name the workload's own KSA; the shared financial-advisor-sa is retired (POAM-2026-079)."
  }
}

# ─── Evidence WORM Cold Store (§2.6) ──────────────────────────────────────────

variable "evidence_cold_store" {
  description = "Evidence cold store backend ('gcs', 's3', or 'null'). System of record is the retention-locked GCS WORM bucket ('gcs')."
  type        = string
  default     = "gcs"
}

variable "evidence_cold_store_bucket" {
  description = "Retention-locked GCS WORM bucket name for durable evidence archival (defaults to oscal_s3_bucket when empty)."
  type        = string
  default     = ""
}

variable "evidence_cold_store_location" {
  description = "Immutable cloud location of the retention-locked WORM bucket (EVIDENCE_COLD_STORE_LOCATION, e.g. us-central1, europe-west1, asia-southeast1). Required under enforcing postures when evidence_cold_store != 'null'."
  type        = string
  default     = ""
}

variable "cmek_key_resource_name" {
  description = "Full Cloud KMS key resource name for CMEK encryption verification on the WORM bucket (POAM-014 / SC-28)."
  type        = string
  default     = ""
}

# ─── Evidence custody (EvidenceCustodian) ─────────────────────────────────────
# The bridge reads the gateway's evidence stream on the governance Memorystore
# instance, re-verifies the hash chain, signs a per-batch attestation with
# EVIDENCE_KMS_KEY and writes the batch to the WORM bucket. Its durable cursor
# lives in the Redis hash "<evidence_stream_key>:custody" on the same instance.

variable "redis_url" {
  description = "Governance Memorystore Valkey db 0 endpoint URL (REDIS_URL) read by generic Layer 1 redis_client callers (such as sla_monitor's fiscal:unverified_unknown check). Defaults to empty, which falls back to var.evidence_stream_redis_url in main.tf so Layer 1 redis_client stays decoupled from compliance-bridge's EVIDENCE_STREAM_REDIS_URL."
  type        = string
  default     = ""

  validation {
    condition     = var.redis_url == "" || can(regex("^rediss?://", var.redis_url))
    error_message = "redis_url must be empty or a redis:// or rediss:// URL."
  }
}

variable "evidence_stream_redis_url" {
  description = "Redis URL of the governance Memorystore instance holding the gateway's evidence stream (EVIDENCE_STREAM_REDIS_URL). Must equal the value passed to the gateway module."
  type        = string

  validation {
    condition     = can(regex("^rediss?://", var.evidence_stream_redis_url))
    error_message = "evidence_stream_redis_url must be a redis:// or rediss:// URL."
  }
}

variable "evidence_stream_redis_db" {
  description = "Redis logical database of the evidence stream (EVIDENCE_STREAM_REDIS_DB). Must equal the gateway module's value."
  type        = number
}

variable "evidence_stream_key" {
  description = "Redis Stream key of the evidence chain (EVIDENCE_STREAM_KEY). Must equal the gateway module's value."
  type        = string

  validation {
    condition     = var.evidence_stream_key != ""
    error_message = "evidence_stream_key must not be empty."
  }
}

variable "evidence_custody_interval_s" {
  description = "Seconds between EvidenceCustodian flush cycles (EVIDENCE_CUSTODY_INTERVAL_S)."
  type        = number
  default     = 60
}

variable "evidence_verify_interval_s" {
  description = "Seconds between CustodyVerifier read-back verification cycles (EVIDENCE_VERIFY_INTERVAL_S)."
  type        = number
  default     = 300
}

variable "evidence_verify_prefix" {
  description = "Cold-store object prefix verified by CustodyVerifier (EVIDENCE_VERIFY_PREFIX)."
  type        = string
  default     = "evidence"
}

variable "oscal_require_verified_custody" {
  description = "When true, GET /v1/oscal/assessment-results enforces CustodyVerifier.verify_for_citation() before emitting OSCAL artifacts (OSCAL_REQUIRE_VERIFIED_CUSTODY). Defaults to true when cage_env is staging, prod, or production."
  type        = bool
  default     = null
  nullable    = true
}

variable "evidence_trust_anchors_file" {
  description = "Optional path to a JSON file ({kid: pem}) containing additional public-key trust anchors for retired EVIDENCE_KMS_KEY versions (EVIDENCE_TRUST_ANCHORS_FILE)."
  type        = string
  default     = ""
}

variable "enable_redis_tls" {
  description = "Enable TLS for the governance Memorystore connection (REDIS_TLS). Must match the gateway module."
  type        = bool
  default     = false
}

variable "redis_ca_pem" {
  description = "PEM-encoded CA certificate bundle for Redis TLS server certificate pinning. When non-empty, mounted into the pod via a module-owned ConfigMap at /etc/cage/tls/redis/ca.pem and exported as REDIS_CA_CERT_PATH (public trust material, not a secret). Must match the gateway module."
  type        = string
  default     = ""
}

variable "redis_auth_mode" {
  description = "Redis authentication mode for the governance Memorystore instance ('iam', 'password', 'none'; REDIS_AUTH_MODE). Must match the gateway module."
  type        = string
  default     = ""
}

# Name of the cage-deployment ConfigMap (modules/deployment_config). Passing
# it (rather than hardcoding the name) makes the dependency explicit.
variable "deployment_config_map_name" {
  description = "ConfigMap holding CAGE_DEPLOYMENT_REGION (output of modules/deployment_config)."
  type        = string
}

variable "trusted_operator_identities" {
  description = "Allowlisted human OIDC operator sub claims permitted to approve HITL deferrals (CAGE_TRUSTED_OPERATOR_IDENTITIES; POAM-2026-196). Must be non-empty and contain no workload SVIDs under enforcing postures."
  type        = list(string)
  default     = []
}

variable "operator_oidc_issuer" {
  description = "Expected OIDC issuer URL for human HITL operator JWTs (CAGE_OPERATOR_OIDC_ISSUER; POAM-2026-196)."
  type        = string
  default     = ""
}

variable "operator_oidc_audience" {
  description = "Expected OIDC audience claim for human HITL operator JWTs (CAGE_OPERATOR_OIDC_AUDIENCE; POAM-2026-196 / POAM-2026-280). Must be set to a registered IdP OAuth client ID or API audience under enforcing postures."
  type        = string
  default     = ""
}

variable "operator_jwks_uri" {
  description = "Out-of-band HTTPS JWKS URI used to resolve kid-pinned public keys for human HITL operator JWTs (CAGE_OPERATOR_JWKS_URI; POAM-2026-196)."
  type        = string
  default     = ""
}

variable "operator_jwks_json" {
  description = "Optional non-production out-of-band public JWKS JSON ({kid: public_pem}) for E2E human HITL verification (CAGE_OPERATOR_JWKS_JSON; POAM-2026-191 / POAM-2026-196). Refused in prod/production."
  type        = string
  default     = ""
}

variable "enable_e2e_mode" {
  description = "True when deployed via opt-in non-production enable_e2e_advisor verification mode (POAM-2026-191). Refused in prod/production."
  type        = bool
  default     = false
}

variable "webauthn_rp_id" {
  description = "Relying Party ID for human HITL WebAuthn assertion verification (CAGE_WEBAUTHN_RP_ID; POAM-2026-210). Must be set to a real non-example host under enforcing postures."
  type        = string
  default     = ""
}

variable "webauthn_allowed_origins" {
  description = "Allowed HTTPS Relying Party origins for human HITL WebAuthn assertions (CAGE_WEBAUTHN_ALLOWED_ORIGINS; POAM-2026-210). Must be set to real non-example HTTPS origins under enforcing postures."
  type        = list(string)
  default     = []
}

variable "webauthn_credentials_json" {
  description = "Out-of-band public-key WebAuthn operator credential registry JSON (CAGE_WEBAUTHN_CREDENTIALS_JSON; POAM-2026-210). Must contain only public keys."
  type        = string
  default     = ""
}

variable "allow_uncommissioned_webauthn" {
  description = "Opt-in non-production switch (POAM-2026-281) allowing empty webauthn_rp_id and webauthn_allowed_origins in staging when no browser approval UI / registered HTTPS domain exists. Refused in prod/production; requires both WebAuthn inputs to be empty; leaves all OIDC inputs strictly required."
  type        = bool
  default     = false
}

variable "trusted_infra_producers" {
  description = "Optional explicit list of Linkerd/SPIFFE producer identities authorized to POST /v1/infra/events (CAGE_TRUSTED_INFRA_PRODUCERS). When empty, unset so compliance-bridge uses its built-in defaults."
  type        = list(string)
  default     = []
}

variable "trusted_mesh_identities" {
  type    = list(string)
  default = []
}

variable "auditor_mesh_identity" {
  type    = string
  default = ""
}

variable "enable_pod_monitoring" {
  description = "Deploy GKE Managed Prometheus PodMonitoring/compliance-bridge-metrics via the local metrics-monitors chart (CA-7, AU-12)."
  type        = bool
  default     = true
}

variable "cage_normative_provider" {
  description = "Configured NormativeProvider identifier (CAGE_NORMATIVE_PROVIDER; e.g. 'static', 'provider_01') exposed read-only for /v1/compliance/region-posture."
  type        = string
  default     = "static"
}

variable "cage_normative_endpoint" {
  description = "Configured NormativeProvider HTTPS base URL (CAGE_NORMATIVE_ENDPOINT) exposed without credentials for /v1/compliance/region-posture."
  type        = string
  default     = ""
}

variable "infra_evidence_previous_chain_head_hash" {
  description = "Optional 64-hex SHA-256 record_hash of the prior INFRA chain's final custodied record for bound genesis rotation across cluster rebuilds (INFRA_EVIDENCE_PREVIOUS_CHAIN_HEAD_HASH, POAM-2026-205). Must be paired with infra_evidence_previous_batch_attestation_digest."
  type        = string
  default     = ""

  validation {
    condition = (
      (trimspace(var.infra_evidence_previous_chain_head_hash) == "" && trimspace(var.infra_evidence_previous_batch_attestation_digest) == "") ||
      (
        can(regex("^[0-9a-f]{64}$", trimspace(var.infra_evidence_previous_chain_head_hash))) &&
        can(regex("^[0-9a-f]{64}$", trimspace(var.infra_evidence_previous_batch_attestation_digest)))
      )
    )
    error_message = "CAGE Invariant (F-94 / R-10 / POAM-2026-205): infra_evidence_previous_chain_head_hash and infra_evidence_previous_batch_attestation_digest must either both be empty or both be lowercase 64-character hex SHA-256 digests."
  }
}

variable "infra_evidence_previous_batch_attestation_digest" {
  description = "Optional 64-hex SHA-256 digest of the prior INFRA chain's final signed batch attestation for bound genesis rotation across cluster rebuilds (INFRA_EVIDENCE_PREVIOUS_BATCH_ATTESTATION_DIGEST, POAM-2026-205). Must be paired with infra_evidence_previous_chain_head_hash."
  type        = string
  default     = ""

  validation {
    condition     = trimspace(var.infra_evidence_previous_batch_attestation_digest) == "" || can(regex("^[0-9a-f]{64}$", trimspace(var.infra_evidence_previous_batch_attestation_digest)))
    error_message = "infra_evidence_previous_batch_attestation_digest must be empty or a lowercase 64-character hex SHA-256 digest."
  }
}

