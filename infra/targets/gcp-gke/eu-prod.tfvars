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

# ─── EU ECB Production Environment Configuration (GCP-GKE Target) ─────────────
#
# DEP-12: This file defines the EU_ECB production deployment posture.
# Previously absent — EU_ECB production deployments were architecturally
# undefined at the Terraform layer (only eu-dev.tfvars existed).
#
# Jurisdiction: European Union
# Primary framework: EU AI Act (Regulation (EU) 2024/1689) — High-Risk AI
#   classification under Art. 6 + Annex III §5(b)
# Co-frameworks: DORA Art. 10, GDPR Art. 32/44, EBA/GL/2023/02, ISO 42001
# Universal baseline: ISO 42001 (always active for all regions)
#
# Activate:
#   CAGE_DEPLOYMENT_REGION=EU_ECB ./deploy_all.sh --target gcp-gke --env prod \
#     --var-file=infra/targets/gcp-gke/eu-prod.tfvars
#
# Data residency: europe-west1 (Belgium, EEA) — GDPR Art. 44 compliance.
# The Terraform precondition on the langfuse_event_upload bucket (DEP-10) validates
# that region starts with "europe-" for EU_ECB deployments.
# DO NOT change region to a non-EEA location without a GDPR Art. 46 transfer
# mechanism (SCCs, adequacy decision, or BCRs).
#
# External legal requirements (not automated — must be completed separately):
#   1. GDPR Art. 35 Data Protection Impact Assessment (DPIA)
#   2. EU AI Act Art. 27 Fundamental Rights Impact Assessment (FRIA)
#   3. EU AI Office registration (High-Risk AI — Annex III §5(b))
#   4. DORA Art. 11 ICT Business Continuity Plan
#   5. EBA/GL/2023/02 independent model validation report

# ─── GCP Project ──────────────────────────────────────────────────────────────
# project_id is not committed (POAM-2026-131): set GOOGLE_CLOUD_PROJECT in .env
# (deploy_all.sh maps it to TF_VAR_project_id) or pass --var project_id=<project>.

# EEA data residency — GDPR Art. 44
# europe-west1 = Belgium (EEA) | europe-west4 = Netherlands (EEA)
region = "europe-west1"
zone   = "europe-west1-b"

# ─── Cluster ──────────────────────────────────────────────────────────────────
cluster_name = "cage-eu-prod"
environment  = "prod"
namespace    = "governance-stack"

# EU CIDR ranges — non-overlapping with US prod (10.100.0.0/14)
pod_cidr               = "10.108.0.0/14"
service_cidr           = "10.112.0.0/20"
master_ipv4_cidr_block = "172.16.1.0/28"

# ─── Jurisdiction (DEP-12: explicit EU_ECB scope) ─────────────────────────────
# This must always be set explicitly — no default in variables.tf (DEP-09).
# Activates EU_ECB_BASELINE.json compliance posture.
# The Terraform precondition on the langfuse_event_upload bucket (DEP-10) will validate
# that region starts with "europe-" for EU_ECB deployments.
cage_deployment_region = "EU_ECB"

# ─── Security Posture (EU_ECB Prod: EU AI Act + DORA + GDPR + ISO 42001) ──────
# POAM-2026-130, 181: environment = "prod" activates local.enforcing_posture in
# main.tf (retention lock, Valkey AOF, guards, allowlist, PITR);
# cage_deployment_region above selects the EU_ECB regulatory baseline.
# DORA Art. 10 HA and GDPR Art. 32 encryption are set directly below.
# The three enable_*_compliance variables had no per-jurisdiction effect
# and were removed under POAM-2026-130.
# POAM-024: HA decoupled from compliance — set explicitly true for production
regional_cluster               = true
enable_high_availability       = true
enable_deletion_protection     = true
enable_binary_authorization    = true
enable_audit_logging           = true # DORA Art. 10 — mandatory for EU
enable_cmek                    = true
enable_private_master_endpoint = true
enable_private_nodes           = true
enable_pod_security_standards  = true
pod_security_level             = "restricted"
enable_dataplane_v2            = true
enable_fqdn_network_policy     = true
kms_signing_protection_level   = "HSM"

# Prod: Lock down to corporate VPN only (REPLACE with your EU VPN CIDR)
authorized_networks = [
  {
    cidr         = "10.0.0.0/8"
    display_name = "Corporate EU VPN (restrict to actual VPN CIDR in prod)"
  }
]

# ─── High Availability (EU Prod: Regional Multi-Zone, DORA Art. 10 resilience) ─

# General pool: Production-grade nodes in europe-west1
primary_node_pool_machine_type  = "e2-standard-8"
primary_node_pool_min_count     = 3 # HA requires 3+ nodes (DORA Art. 10)
primary_node_pool_max_count     = 10
primary_node_pool_initial_count = 3
primary_node_pool_disk_type     = "pd-ssd"

# General-spot pool: disabled in prod (§3: 0 in dev & prod)
enable_general_spot_node_pool = false

# GPU pool: L4 + g2-standard-8 available only in europe-west1-b and europe-west1-c
# (POAM-2026-132). Pool-wide total counts; min = 0 until a live EU prod cluster sets a floor.
enable_gpu_node_pool        = true
gpu_type                    = "nvidia-l4"
gpu_count                   = 1
gpu_node_pool_machine_type  = "g2-standard-8"
gpu_node_pool_min_count     = 0
gpu_node_pool_max_count     = 5
gpu_node_pool_initial_count = 0
gpu_node_pool_name          = "gpu-l4"
gpu_node_pool_spot          = false # No spot VMs in EU prod (DORA Art. 10 availability)
gpu_node_locations          = ["europe-west1-b", "europe-west1-c"]

# ClickHouse pool: 3 nodes across 3 zones in EU prod (§3)
enable_clickhouse_node_pool        = true
clickhouse_node_pool_machine_type  = "n2-standard-4"
clickhouse_node_pool_min_count     = 3
clickhouse_node_pool_max_count     = 3
clickhouse_node_pool_initial_count = 3

# ─── Storage (EU Prod: EEA-resident, GDPR Art. 44) ────────────────────────────
storage_class           = "pd-ssd"
postgres_storage_size   = "50Gi"
redis_storage_size      = "10Gi"
clickhouse_storage_size = "20Gi"
model_bucket_name       = "" # Defaults to ${project_id}-models (created in europe-west1)

# ─── Container Registry ───────────────────────────────────────────────────────
registry_url = "" # Defaults to gcr.io/${project_id}

# ─── GCP Features ─────────────────────────────────────────────────────────────
enable_gcs_fuse_csi = true

# ─── Deployment ───────────────────────────────────────────────────────────────
force_redeploy = false

# ─── Services ─────────────────────────────────────────────────────────────────
inference_backend        = "vllm"
enable_compliance_bridge = true

model_fast             = "gs://cage-models/Qwen/Qwen2.5-1.5B-Instruct"
model_reasoning        = "gs://cage-models/deepseek-ai/DeepSeek-R1-Distill-Llama-8B"
served_model_fast      = "Qwen/Qwen2.5-1.5B-Instruct"
served_model_reasoning = "deepseek-ai/DeepSeek-R1-Distill-Llama-8B"
vllm_gpu_count         = 1
vllm_replicas          = 2 # HA for production (DORA Art. 10)

# ─── Langfuse (EU: NextAuth URL reflects EU cluster endpoint) ─────────────────
# Update langfuse_nextauth_url to the actual EU cluster ingress URL after deploy
langfuse_nextauth_url = "http://localhost:3000"

# ─── Langfuse event storage (EU: GCS bucket in europe-west1 via Workload Identity)
# Native GCS access uses google_service_account.langfuse Workload Identity when keys are empty.
# The bucket name is auto-generated: langfuse-event-upload-${project_id}-${random_hex}
langfuse_s3_endpoint   = "https://storage.googleapis.com"
langfuse_s3_bucket     = "" # Auto-generated from GCS bucket resource
langfuse_s3_access_key = "" # Empty selects native GCS Workload Identity (no HMAC key)
langfuse_s3_secret_key = "" # Empty selects native GCS Workload Identity (no HMAC key)

# ─── Human HITL Operator Identity (POAM-2026-196 / POAM-2026-275) ──────────────
# Supply real organization human OIDC allowlist and trust-anchor values plus
# non-example WebAuthn RP ID / origins in gitignored terraform.auto.tfvars or via
# TF_VAR_* before planning; .example placeholders are refused at plan time.

# ─── External Normative Provider (EU-001 / POAM-2026-318 / EU AI Act Art. 27) ─
# Enforcing EU_ECB postures refuse CAGE_NORMATIVE_PROVIDER=static at plan time.
# Supply cage_normative_provider, non-example https:// cage_normative_endpoint,
# and cage_normative_api_key_secret via TF_VAR_* or gitignored terraform.auto.tfvars,
# and add the provider hostname to gateway_egress_allowed_fqdns.
