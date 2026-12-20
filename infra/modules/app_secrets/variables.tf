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

variable "salt" {
  type      = string
  sensitive = true
}

variable "alphavantage_api_key" {
  type      = string
  sensitive = true
  default   = ""
}

variable "openai_api_key" {
  type      = string
  sensitive = true
  default   = "not-needed-for-local-vllm"
}

variable "langfuse_public_key" {
  type      = string
  sensitive = true
}

variable "langfuse_secret_key" {
  type      = string
  sensitive = true
}

variable "langfuse_host" {
  type = string
}

variable "database_url" {
  type      = string
  sensitive = true
}

variable "nextauth_secret" {
  type      = string
  sensitive = true
}

variable "nextauth_url" {
  type = string
}

variable "aws_access_key_id" {
  type      = string
  sensitive = true
  default   = ""
}

variable "aws_secret_access_key" {
  type      = string
  sensitive = true
  default   = ""
}

variable "s3_endpoint_url" {
  type    = string
  default = ""
}

variable "s3_bucket_name" {
  type    = string
  default = ""
}

variable "minio_root_user" {
  type      = string
  sensitive = true
  default   = ""
}

variable "minio_root_password" {
  type      = string
  sensitive = true
  default   = ""
}

variable "langfuse_compliance_public_key" {
  type      = string
  sensitive = true
  default   = ""
}

variable "langfuse_compliance_secret_key" {
  type      = string
  sensitive = true
  default   = ""
}

variable "model_fast" {
  type    = string
  default = "Qwen/Qwen2.5-1.5B-Instruct"
}

variable "model_reasoning" {
  type    = string
  default = "deepseek-ai/DeepSeek-R1-Distill-Llama-8B"
}

# DEP-09 (module): Remove "US_FED" default — the parent module (main.tf) must
# always pass cage_deployment_region explicitly. A missing value now causes a
# Terraform plan error rather than silently applying US_FED compliance posture.
variable "cage_deployment_region" {
  description = "CAGE deployment region compliance profile registered in config/jurisdictions.json (e.g. US_FED, EU_ECB, APAC_MAS). Must be passed explicitly from the parent module — no default to prevent silent US_FED posture on non-US deployments."
  type        = string

  validation {
    condition     = contains(keys(jsondecode(file("${path.module}/../../../config/jurisdictions.json")).jurisdictions), var.cage_deployment_region)
    error_message = "cage_deployment_region must be registered in config/jurisdictions.json (e.g. US_FED, EU_ECB, APAC_MAS)."
  }
}

variable "governance_salt" {
  description = "Salt value for governance HMAC operations"
  type        = string
  sensitive   = true
}

variable "cage_api_key" {
  description = "Bearer API key for governed-financial-advisor in non-dev environments (must be distinct from governance_salt)"
  type        = string
  sensitive   = true
  default     = ""
}

variable "cage_internal_token" {
  description = "Internal bearer token for compliance-bridge endpoints in non-dev environments (must be distinct from governance_salt)"
  type        = string
  sensitive   = true
  default     = ""
}

variable "otel_exporter_otlp_headers" {
  description = "OTLP Authorization header for Langfuse trace ingestion (Authorization=Basic <b64>)"
  type        = string
  sensitive   = true
  default     = ""
}

variable "redis_password" {
  description = "Redis authentication password when password auth is enabled"
  type        = string
  sensitive   = true
  default     = ""
}

variable "cage_env" {
  description = "Deployment posture for gateway-secrets credential-isolation guard (R-2, F-84)."
  type        = string
  default     = "development"
}

variable "gateway_langfuse_public_key" {
  description = "Dedicated telemetry public key for gateway-secrets (TELEMETRY_PUBLIC_KEY; never falls back to advisor-secrets langfuse_public_key)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "gateway_langfuse_secret_key" {
  description = "Dedicated telemetry secret key for gateway-secrets (TELEMETRY_SECRET_KEY; never falls back to advisor-secrets langfuse_secret_key)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "gateway_otel_exporter_otlp_headers" {
  description = "Dedicated OTLP exporter headers for gateway-secrets (OTEL_EXPORTER_OTLP_HEADERS; never falls back to advisor-secrets)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "gateway_redis_password" {
  description = "Dedicated governance Redis password for gateway-secrets (REDIS_PASSWORD; never falls back to advisor-secrets)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "compliance_alert_channel" {
  description = "Configured compliance-bridge ALERT_CHANNEL stored in Secret/compliance-alert-channel (POAM-2026-230)."
  type        = string
  default     = "console"
}

variable "compliance_alert_webhook_url" {
  description = "HTTPS webhook URL for SlackNotifier or WebhookNotifier stored in Secret/compliance-alert-secrets (POAM-2026-230)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "pagerduty_routing_key" {
  description = "PagerDuty Events API v2 routing key stored in Secret/compliance-alert-secrets (POAM-2026-230)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "cage_normative_api_key_secret" {
  description = "API key for external NormativeProvider stored exclusively in gateway-secrets (CAGE_NORMATIVE_API_KEY_SECRET; EU-001 / POAM-2026-318). Never added to advisor-secrets."
  type        = string
  sensitive   = true
  default     = ""
}
