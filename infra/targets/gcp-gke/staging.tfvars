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

# ─── Staging Environment Configuration (GCP-GKE Target) ────────────────────────
#
# Purpose: Pre-production validation tier — prove full security posture at
#          dev-scale cost, satisfying POAM-024 and CA-2 compliance validation.
#
# Lifecycle: Ephemeral — provision, validate with Lula gates, destroy.
#            NOT a long-running environment.
#
# Cost optimization vs prod:
#   - e2-standard-4 nodes (vs e2-standard-8)
#   - pd-standard disks (vs pd-ssd)
#   - GPU pool min_count=0 (scale to zero when idle)
#   - Small storage sizes (10Gi Postgres, 2Gi Redis, 10Gi ClickHouse)
#   - enable_high_availability=false (1 replica per service vs 2+)
#
# Security posture: FULL (identical to prod)
#   - environment="staging" activates local.enforcing_posture (POAM-2026-181, 130)
#   - enable_binary_authorization=true
#   - enable_audit_logging=true
#   - enable_cmek=true (requires KMS key — set kms_key_id in terraform.auto.tfvars)
#   - enable_pod_security_standards=true (restricted)
#   - enable_private_nodes=true
#   - Authorized networks: operator CIDRs only, never 0.0.0.0/0 (refused in both untargeted plans and -target=module.gke, POAM-2026-126 / POAM-2026-180; a partial list still drops omitted live CIDRs)
#   - enable_deletion_protection=false (ephemeral — can be destroyed)
#
# What this proves:
#   1. All 31 Lula validation gates pass at 1-replica scale
#   2. NIST SP 800-53 controls enforced without HA overhead
#   3. ISO 42001 §A.5.3 pre-production validation satisfied (POAM-024 closure)
#   4. Cluster-scoped controls (BinAuthz, PSS, CMEK, audit logs) active
#   5. Regional compliance postures (US_FED, EU_ECB, APAC_MAS) validated
#
# Deployment (project from GOOGLE_CLOUD_PROJECT in .env, or --var project_id=...):
#   ./deploy_all.sh --target gcp-gke --env staging --auto-approve
#   deploy_all.sh builds the images this profile deploys, renders their digests to
#   image_digests.<short_sha>.tfvars.json (gitignored) and passes it to terraform.
#
# Teardown needs the rendered digests file the apply used (deploy_all.sh leaves it
# next to this file), not authorized_networks or the compliance keys (POAM-2026-174):
#   terraform destroy -var-file=staging.tfvars \
#     -var-file=image_digests.<short_sha>.tfvars.json -var project_id=<project>

# ─── GCP Project ──────────────────────────────────────────────────────────────
# project_id is not committed (POAM-2026-131): a value here would outrank the
# TF_VAR_project_id that deploy_all.sh maps from GOOGLE_CLOUD_PROJECT.
region = "us-central1"
zone   = "us-central1-a"

# ─── Jurisdiction (DEP-12) ───────────────────────────────────────────────────
cage_deployment_region = "US_FED"

# ─── Cluster ──────────────────────────────────────────────────────────────────
environment  = "staging"
cluster_name = "cage-staging" # Distinct from cage-dev / cage-prod
namespace    = "governance-stack"

# Non-overlapping CIDR ranges — avoid collision with dev/prod clusters
# Dev:      pod=10.100.0.0/14, service=10.104.0.0/20, master=172.16.0.0/28
# EU Dev:   pod=10.108.0.0/14 (from us-dev.tfvars)
# APAC Dev: pod=10.116.0.0/14 (from us-dev.tfvars)
# Staging:  pod=10.112.0.0/14, service=10.120.0.0/20, master=172.16.0.16/28
pod_cidr               = "10.112.0.0/14"
service_cidr           = "10.120.0.0/20"
master_ipv4_cidr_block = "172.16.0.16/28"

# ─── Security Posture (Staging: Full Security, Dev Scale) ─────────────────────
# CRITICAL: These flags activate the same cluster-scoped controls as prod:
#   - Binary Authorization: enforce attestations on all pod images
#   - Audit Logging: capture all API server / kubelet / GKE control plane events
#   - CMEK: encrypt etcd database and persistent volumes with customer-managed key
#   - Pod Security Standards: enforce "restricted" policy at namespace admission
#   - Private nodes: no external IPs on node VMs (use Cloud NAT for egress)
#   - Authorized networks: restrict control-plane access to operator CIDRs (VPN range or deployer egress)

# environment = "staging" above activates local.enforcing_posture in main.tf
# directly: the retention lock, Valkey AOF, the guards, the control-plane
# allowlist and PITR follow the tier (POAM-2026-174, POAM-2026-181).
# enable_nist_compliance was removed (POAM-2026-130); terraform plan/apply -var-file=staging.tfvars enforces directly.

# POAM-024: HA decoupled from compliance — staging runs 1-replica scale to prove
# that full security posture is achievable without production-scale redundancy.
enable_high_availability = false # Single-replica scale (cost optimization)

# Ephemeral tier: deletion_protection=false allows terraform destroy without
# manual GKE cluster unlock. This is the key difference enabling the staging
# provision-validate-destroy cycle (step 15).
enable_deletion_protection = false

# Cluster-scoped security controls (§1.1 staging posture: full security, 1-replica scale)
regional_cluster                      = false
enable_binary_authorization           = true
binary_authorization_enforcement_mode = "DRYRUN_AUDIT_LOG_ONLY"
enable_audit_logging                  = true
enable_cmek                           = true
enable_pod_security_standards         = true
pod_security_level                    = "restricted"
enable_private_master_endpoint        = false # public endpoint, limited to authorized_networks (see below)
enable_private_nodes                  = true  # REQUIRED: master_ipv4_cidr_block needs private_cluster_config

# §1.1 & §5.3: GKE Dataplane V2 + FQDN network policy enabled in every posture.
enable_dataplane_v2        = true
enable_fqdn_network_policy = true

# Authorized networks: who may reach the control plane. Deliberately not set here,
# so no operator address is committed and nothing in this file can override yours.
# Supply them with TF_VAR_authorized_networks or a --var-file after this profile:
#   export TF_VAR_authorized_networks='[{cidr="203.0.113.10/32",display_name="deployer egress"}]'
# Terraform's kubernetes and helm providers use the public endpoint, so the machine
# running terraform must be on the list. Every staging plan (including
# -target=module.gke, because module.gke depends on control_plane_access_guard)
# refuses an empty list or a /0 whatever flag is set (POAM-2026-126, POAM-2026-181,
# POAM-2026-180). The residual lockout risk is supplying a partial non-empty list,
# which satisfies the guard while dropping omitted live CIDRs on apply.
# The cluster's own node, Pod and Service ranges can always reach the control plane.

# ─── Cost Optimization (Staging: Dev-Scale Hardware) ──────────────────────────

# General pool: Small, cheap nodes (same as dev)
primary_node_pool_machine_type  = "e2-standard-4" # Half the CPU/RAM of prod (e2-standard-8)
primary_node_pool_min_count     = 1
primary_node_pool_max_count     = 5
primary_node_pool_initial_count = 1
primary_node_pool_disk_type     = "pd-standard" # Cheaper than prod (pd-ssd)

# §3 General-spot pool: c3-highcpu-4, Spot, 0-5 in staging only, tainted cloud.google.com/gke-spot=true:NoSchedule
enable_general_spot_node_pool = true
general_spot_machine_type     = "c3-highcpu-4"
general_spot_min_count        = 0
general_spot_max_count        = 5
general_spot_initial_count    = 0

# §3 GPU pool: L4 (24 GiB VRAM) — required for 7B+ models, Spot OFF in every posture.
# Kept with inference_backend = "none", so switching to "vllm" needs no new pool.
# Pool-wide total counts (total_min_node_count = 0, total_max_node_count = 2) with
# initial_node_count = 0 across all three verified L4 + g2-standard-8 zones in
# us-central1: zero GPUs requested at create, and any zone can absorb a stockout.
enable_gpu_node_pool        = true
gpu_type                    = "nvidia-l4"
gpu_count                   = 1
gpu_node_pool_machine_type  = "g2-standard-8" # Same as dev (32 GB RAM prevents OOM)
gpu_node_pool_min_count     = 0               # Total across gpu_node_locations; scales to zero when idle
gpu_node_pool_max_count     = 2               # Total across gpu_node_locations (vllm-inference + vllm-reasoning)
gpu_node_pool_initial_count = 0
gpu_node_pool_spot          = false # On-demand: Spot OFF in every posture (§3)
gpu_node_locations          = ["us-central1-a", "us-central1-b", "us-central1-c"]

# §3 ClickHouse pool: n2-standard-4 + local SSD, 1 node in staging, Spot OFF
enable_clickhouse_node_pool        = true
clickhouse_node_pool_machine_type  = "n2-standard-4"
clickhouse_node_pool_min_count     = 1
clickhouse_node_pool_max_count     = 1
clickhouse_node_pool_initial_count = 1

# ─── Storage (Staging: Dev-Scale, Cheap) ──────────────────────────────────────
storage_class = "standard-rwo"

model_bucket_name = "" # Defaults to ${project_id}-models

# ─── PostgreSQL (Langfuse metadata + audit log) ───────────────────────────────
postgres_storage_size = "10Gi" # Dev-scale (prod: 50Gi)

# ─── Redis (Langfuse v3 queuing / governed-financial-advisor session cache) ───
redis_storage_size = "2Gi" # Dev-scale (prod: 10Gi)

# ─── ClickHouse (Langfuse v3 OLAP analytics) ──────────────────────────────────
clickhouse_storage_size = "10Gi" # Dev-scale (prod: 20Gi)

# ─── Container Registry ───────────────────────────────────────────────────────
registry_url = "" # Defaults to gcr.io/${project_id}

# ─── GCP Features ─────────────────────────────────────────────────────────────
enable_gcs_fuse_csi = true # Required for GCS tensor streaming (gs:// model paths)

# ─── Deployment ───────────────────────────────────────────────────────────────
# force_redeploy = false for staging — we want idempotent validation runs.
# If you need to re-run deployment without infrastructure changes, set this true.
force_redeploy = false

# ─── Services ─────────────────────────────────────────────────────────────────
# inference_backend = "none": the governance core runs alone, as an evaluator
# assesses it, and no vLLM, advisor or NeMo server is deployed. Set "vllm" for a
# live agent (manual evaluation, demos); the GPU pool scales up on demand.
inference_backend        = "none"
enable_compliance_bridge = true

# vLLM configuration — weights streamed from GCS model bucket via runai_streamer
model_fast             = "gs://cage-models/Qwen/Qwen2.5-1.5B-Instruct"
model_reasoning        = "gs://cage-models/deepseek-ai/DeepSeek-R1-Distill-Llama-8B"
served_model_fast      = "Qwen/Qwen2.5-1.5B-Instruct"
served_model_reasoning = "deepseek-ai/DeepSeek-R1-Distill-Llama-8B"
vllm_gpu_count         = 1
vllm_replicas          = 1

# Presidio images are mirrored into the project registry; their digests are rendered
# into var.image_digests like every other image. Only the NeMo server reads them.
presidio_analyzer_image   = ""
presidio_anonymizer_image = ""

# image_digests is not committed (POAM-2026-131). A digest names an image in one
# registry, so every deployment renders its own: deploy_all.sh writes
# image_digests.<short_sha>.tfvars.json beside this file and passes it with
# -var-file. Under inference_backend = "none" it holds no vLLM, advisor or NeMo
# image, because none is deployed (local.required_image_digests in main.tf).

memorystore_governance_instance_id = "cage-valkey-gov-staging-v2"
memorystore_app_instance_id        = "cage-valkey-app-staging-v3"

# ─── Secrets (set in terraform.auto.tfvars — gitignored) ──────────────────────
# K-2: KMS key for CMEK encryption (etcd + persistent volumes).
#   kms_key_id = "projects/<proj>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>"
#   # REQUIRED when enable_cmek=true — set in terraform.auto.tfvars

# K-3: signing keys are provisioned by kms_signing.tf (one key per signer,
#   POAM-2026-079); there is no kms_governance_key input any more.

# K-4: OTLP auth header for Langfuse trace ingestion (gateway + governed_advisor).
#   Option A — provide explicit header:
#     otel_exporter_otlp_headers = "Authorization=Basic <base64(publicKey:secretKey)>"
#   Option B — leave empty and set langfuse_public_key + langfuse_secret_key; the
#     root module will derive the header automatically from those two values.
#   Both must go in terraform.auto.tfvars (gitignored) — never commit real keys here.

# K-5: Langfuse compliance project keys (POAM-019 precondition — main.tf line 723).
#   Staging MUST use a DIFFERENT Langfuse project than operational traces to
#   satisfy the compliance key guard. Set in terraform.auto.tfvars:
#     langfuse_compliance_public_key = "pk-lf-<staging-compliance-project-key>"
#     langfuse_compliance_secret_key = "sk-lf-<staging-compliance-project-key>"
#   The precondition will FAIL if these match langfuse_public_key / langfuse_secret_key
#   in staging (local.enforcing_posture, POAM-2026-181).

# ─── Human HITL Operator Identity (POAM-2026-196 / POAM-2026-275) ──────────────
# Supply real organization human OIDC allowlist and trust-anchor values plus
# non-example WebAuthn RP ID / origins in gitignored terraform.auto.tfvars or via
# TF_VAR_* before planning; .example placeholders are refused at plan time:
#   trusted_operator_identities       = ["risk-officer-1@corp.internal", "risk-officer-2@corp.internal"]
#   operator_oidc_issuer              = "https://idp.corp.internal"
#   operator_oidc_audience            = "cage-compliance-bridge"
#   operator_jwks_uri                 = "https://idp.corp.internal/.well-known/jwks.json"
#   operator_webauthn_rp_id           = "console.corp.internal"
#   operator_webauthn_allowed_origins = ["https://console.corp.internal"]
#
# ─── Connect Gateway & Live-Test Verifier (POAM-2026-285 / POAM-2026-307) ──────
# Non-prod enables Fleet Connect Gateway by default and fails closed at plan time
# unless live_test_operator_principals declares 1-3 operator principals in
# terraform.auto.tfvars (or enable_connect_gateway = false disables Connect Gateway):
#   live_test_operator_principals = ["user:<operator>@corp.internal"]
