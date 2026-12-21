#!/usr/bin/env bash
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

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

# ─── Colour helpers ───────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { echo -e "${CYAN}ℹ️  $*${RESET}"; }
success() { echo -e "${GREEN}✅ $*${RESET}"; }
warn()    { echo -e "${YELLOW}⚠️  $*${RESET}"; }
error()   { echo -e "${RED}❌ $*${RESET}" >&2; }
header()  { echo -e "\n${BOLD}${CYAN}═══ $* ═══${RESET}\n"; }

# ─── Usage ────────────────────────────────────────────────────────────────────
usage() {
  cat <<EOF
${BOLD}Cybernetic Governance Engine - Deployment Script${RESET}

${BOLD}Usage${RESET}
  ./deploy_all.sh --target TARGET --env ENV [OPTIONS]

${BOLD}Targets${RESET}
  gcp-gke      Provision and deploy to Google Cloud GKE cluster

${BOLD}Environments${RESET}
  dev          Development (fast iteration, minimal security)
  staging      Staging (zonal cluster, enforcing compliance posture)
  prod         Production (regional cluster, ISO 42001 + jurisdictional compliance)
  --env names the profile infra/targets/TARGET/ENV.tfvars. The banner and NIST
  hardening follow the profile's environment and cage_deployment_region.

${BOLD}Options${RESET}
  --auto-approve          Skip Terraform confirmation prompts
  --var-file=PATH         Additional .tfvars file to load
  --skip-build            Skip container image builds; render digests for HEAD's
                          images, which must already exist
  --image-sha=SHA         Deploy the images built for an earlier commit (implies
                          --skip-build)
  --var KEY=VALUE         Override any Terraform variable
  --verify-e2e            After apply, run the live trade-governance e2e Job
                          (make test-gke-e2e; needs REGISTRY_URL and the
                          cage-e2e-credentials Secret)

  gcp-gke: images are built first, their digests rendered into
  infra/targets/gcp-gke/image_digests.<sha>.tfvars.json (gitignored), and only
  then planned. No digest or project is committed (POAM-2026-131): set
  GOOGLE_CLOUD_PROJECT in .env, or pass --var project_id=<project>.

${BOLD}Examples${RESET}
  # Deploy to GCP GKE (dev mode - fast iteration)
  ./deploy_all.sh --target gcp-gke --env dev --auto-approve

  # Deploy to GCP GKE (US_FED prod — ISO 42001 + NIST SP 800-53 hardening)
  CAGE_DEPLOYMENT_REGION=US_FED ./deploy_all.sh --target gcp-gke --env prod \
    --var-file=infra/targets/gcp-gke/prod.tfvars

  # Deploy to GCP GKE (EU_ECB prod — ISO 42001 + EU AI Act / GDPR / DORA)
  CAGE_DEPLOYMENT_REGION=EU_ECB ./deploy_all.sh --target gcp-gke --env prod \
    --var-file=infra/targets/gcp-gke/eu-prod.tfvars

  # Deploy to GCP GKE (APAC_MAS prod — ISO 42001 + MAS FEAT / Notice 655 / TRM)
  CAGE_DEPLOYMENT_REGION=APAC_MAS ./deploy_all.sh --target gcp-gke --env prod \
    --var-file=infra/targets/gcp-gke/apac-prod.tfvars

  # Override specific variables
  ./deploy_all.sh --target gcp-gke --env dev \
    --var project_id=my-test-project \
    --var gpu_type=nvidia-t4

EOF
  exit 0
}

# ─── .env loader ─────────────────────────────────────────────────────────────
# H-16: Load .env WITHOUT set -a / set -o allexport.
# Using allexport exports ALL variables (including secrets) to every child
# process spawned by this script.  Secrets then appear in /proc/<pid>/environ
# for terraform, gcloud, kubectl, etc., and may be logged in Cloud Build logs.
#
# Instead: source .env into a subshell, read only the variables we need, and
# export them selectively.  Secrets are mapped directly to TF_VAR_* names so
# they are never present as bare env vars in child process environments.
_read_env_var() {
  # Read a single variable from .env without exporting it to the environment.
  # Usage: _read_env_var VAR_NAME
  local var_name="$1"
  local value
  # grep for the line, strip comments, strip surrounding quotes
  value=$(grep -m 1 -E "^${var_name}=" "$REPO_ROOT/.env" 2>/dev/null \
    | sed "s/^${var_name}=//" \
    | sed "s/^['\"]//;s/['\"]$//" \
    | sed 's/[[:space:]]*#.*//' || true)
  printf '%s' "$value"
}

# Resolve a Terraform variable from command-line arguments the way terraform
# does: -var and -var-file are applied in order and the last one wins. The
# gcp-gke target names its remote state after the effective cluster_name, so
# this must agree with terraform about which value is in effect.
# Usage: _effective_tf_var NAME ARG...   (prints the value, or nothing)
_effective_tf_var() {
  local name="$1" value="" arg file found expect_var=false
  shift
  for arg in "$@"; do
    if [[ "$expect_var" == true ]]; then
      expect_var=false
      [[ "$arg" == "$name="* ]] && value="${arg#"$name="}"
      continue
    fi
    case "$arg" in
      -var) expect_var=true ;;
      "-var=$name="*) value="${arg#"-var=$name="}" ;;
      -var-file=*)
        file="${arg#-var-file=}"
        # A quoted string (\2) or an unquoted scalar such as true, false or 3 (\3).
        found=$(sed -nE "s/^[[:space:]]*${name}[[:space:]]*=[[:space:]]*(\"([^\"]*)\"|([^[:space:]#\"]+)).*/\2\3/p" "$file" | tail -n 1)
        [[ -n "$found" ]] && value="$found"
        ;;
    esac
  done
  printf '%s' "$value"
}

load_env() {
  if [[ -f "$REPO_ROOT/.env" ]]; then
    info "Loading environment from .env (selective export — H-16)"

    # ── Non-secret infrastructure variables (safe to export broadly) ──────
    local _env _namespace _registry _storage _cold_tier
    local _redis _s3_ep _s3_bkt
    local _model_reasoning _model_fast _model_consensus
    local _project _region

    _env=$(_read_env_var ENVIRONMENT)
    _namespace=$(_read_env_var K8S_NAMESPACE)
    _registry=$(_read_env_var REGISTRY_URL)
    _storage=$(_read_env_var STORAGE_BACKEND)
    _cold_tier=$(_read_env_var COLD_TIER_BUCKET)
    _redis=$(_read_env_var REDIS_URL)
    _s3_ep=$(_read_env_var S3_ENDPOINT_URL)
    _s3_bkt=$(_read_env_var S3_BUCKET_NAME)
    _model_reasoning=$(_read_env_var MODEL_REASONING)
    _model_fast=$(_read_env_var MODEL_FAST)
    _model_consensus=$(_read_env_var MODEL_CONSENSUS)
    # DEP-22: Propagate GOOGLE_CLOUD_PROJECT → TF_VAR_project_id.
    # variables.tf declares project_id with no default (DEP-08 data-residency
    # guard). Without this mapping the chain relies solely on terraform.auto.tfvars
    # or dev.tfvars, breaking programmatic use (e.g. CI without a tfvars file).
    _project=$(_read_env_var GOOGLE_CLOUD_PROJECT)
    # DEP-22: Propagate GOOGLE_CLOUD_LOCATION → TF_VAR_region.
    # Same rationale as project_id — region has no default in variables.tf.
    _region=$(_read_env_var GOOGLE_CLOUD_LOCATION)

    [[ -z "${TF_VAR_environment+x}" && -n "$_env" ]]       && export TF_VAR_environment="$_env"
    [[ -z "${TF_VAR_namespace+x}" && -n "$_namespace" ]]   && export TF_VAR_namespace="$_namespace"
    [[ -z "${TF_VAR_registry_url+x}" && -n "$_registry" ]] && export TF_VAR_registry_url="$_registry"
    [[ -z "${TF_VAR_storage_backend+x}" && -n "$_storage" ]] && export TF_VAR_storage_backend="$_storage"
    [[ -z "${TF_VAR_cold_tier_bucket+x}" && -n "$_cold_tier" ]] && export TF_VAR_cold_tier_bucket="$_cold_tier"
    [[ -z "${TF_VAR_redis_url+x}" && -n "$_redis" ]]       && export TF_VAR_redis_url="$_redis"
    [[ -z "${TF_VAR_minio_endpoint+x}" && -n "$_s3_ep" ]]  && export TF_VAR_minio_endpoint="$_s3_ep"
    [[ -z "${TF_VAR_minio_bucket+x}" && -n "$_s3_bkt" ]]   && export TF_VAR_minio_bucket="$_s3_bkt"
    if [[ -n "$_model_reasoning" ]]; then
      if [[ "$_model_reasoning" == gs://* ]]; then
        [[ -z "${TF_VAR_model_reasoning+x}" ]] && export TF_VAR_model_reasoning="$_model_reasoning"
      else
        [[ -z "${TF_VAR_served_model_reasoning+x}" ]] && export TF_VAR_served_model_reasoning="$_model_reasoning"
      fi
    fi
    if [[ -n "$_model_fast" ]]; then
      if [[ "$_model_fast" == gs://* ]]; then
        [[ -z "${TF_VAR_model_fast+x}" ]] && export TF_VAR_model_fast="$_model_fast"
      else
        [[ -z "${TF_VAR_served_model_fast+x}" ]] && export TF_VAR_served_model_fast="$_model_fast"
      fi
    fi
    [[ -z "${TF_VAR_model_consensus+x}" && -n "$_model_consensus" ]] && export TF_VAR_model_consensus="$_model_consensus"
    [[ -z "${TF_VAR_project_id+x}" && -n "$_project" ]]   && export TF_VAR_project_id="$_project"
    [[ -z "${TF_VAR_region+x}" && -n "$_region" ]]        && export TF_VAR_region="$_region"

    local _prev_chain_head _prev_batch_attest _prev_infra_head _prev_infra_attest
    _prev_chain_head=$(_read_env_var EVIDENCE_PREVIOUS_CHAIN_HEAD_HASH)
    _prev_batch_attest=$(_read_env_var EVIDENCE_PREVIOUS_BATCH_ATTESTATION_DIGEST)
    _prev_infra_head=$(_read_env_var INFRA_EVIDENCE_PREVIOUS_CHAIN_HEAD_HASH)
    _prev_infra_attest=$(_read_env_var INFRA_EVIDENCE_PREVIOUS_BATCH_ATTESTATION_DIGEST)
    [[ -z "${TF_VAR_evidence_previous_chain_head_hash:-}" && -n "$_prev_chain_head" ]] && export TF_VAR_evidence_previous_chain_head_hash="$_prev_chain_head"
    [[ -z "${TF_VAR_evidence_previous_batch_attestation_digest:-}" && -n "$_prev_batch_attest" ]] && export TF_VAR_evidence_previous_batch_attestation_digest="$_prev_batch_attest"
    [[ -z "${TF_VAR_infra_evidence_previous_chain_head_hash:-}" && -n "$_prev_infra_head" ]] && export TF_VAR_infra_evidence_previous_chain_head_hash="$_prev_infra_head"
    [[ -z "${TF_VAR_infra_evidence_previous_batch_attestation_digest:-}" && -n "$_prev_infra_attest" ]] && export TF_VAR_infra_evidence_previous_batch_attestation_digest="$_prev_infra_attest"

    # Propagate service account impersonation if configured in .env or gcloud
    local _impersonate
    _impersonate=$(_read_env_var GOOGLE_IMPERSONATE_SERVICE_ACCOUNT)
    if [[ -z "$_impersonate" ]] && command -v gcloud >/dev/null 2>&1; then
      _impersonate=$(gcloud config get-value auth/impersonate_service_account 2>/dev/null || true)
    fi
    [[ -n "$_impersonate" ]] && export GOOGLE_IMPERSONATE_SERVICE_ACCOUNT="$_impersonate"

    # ── DEP-02: Propagate CAGE_DEPLOYMENT_REGION to Terraform ─────────────
    # Without this, Terraform defaults cage_deployment_region to "US_FED"
    # silently, causing EU_ECB and APAC_MAS deployments to apply the wrong
    # compliance posture. R-7: deployment scripts MUST propagate the region.
    local _cage_region
    _cage_region=$(_read_env_var CAGE_DEPLOYMENT_REGION)
    [[ -n "$_cage_region" ]] && export TF_VAR_cage_deployment_region="$_cage_region"

    # ── Langfuse host (non-secret) ─────────────────────────────────────────
    local _lf_host
    _lf_host=$(_read_env_var LANGFUSE_HOST)
    [[ -n "$_lf_host" ]] && export TF_VAR_langfuse_host="$_lf_host"

    # ── Cloud KMS governance signing (CTRL_KMS_001) ───────────────────────
    # CAGE_KMS_PROVIDER in Terraform selects a Cloud KMS backend (gcp/aws/azure);
    # ignore local-dev software providers (ed25519/hmac) from .env so cloud
    # targets keep their Terraform default ("gcp") unless overridden with a
    # cloud provider.
    local _cage_kms_provider
    _cage_kms_provider=$(_read_env_var CAGE_KMS_PROVIDER)
    if [[ -n "$_cage_kms_provider" && "$_cage_kms_provider" != "ed25519" && "$_cage_kms_provider" != "hmac" ]]; then
      export TF_VAR_cage_kms_provider="$_cage_kms_provider"
    fi

    # ── Secrets — mapped directly to TF_VAR_* (never exported as bare vars) ─
    # These are read and immediately assigned to TF_VAR_* names.  The raw
    # secret values are never exported as standalone env vars, preventing them
    # from leaking into child process /proc/<pid>/environ entries under their
    # original names.
    local _secret_val
    _secret_val=$(_read_env_var AWS_ACCESS_KEY_ID)
    [[ -n "$_secret_val" ]] && export TF_VAR_aws_access_key="$_secret_val"
    unset _secret_val

    _secret_val=$(_read_env_var AWS_SECRET_ACCESS_KEY)
    [[ -n "$_secret_val" ]] && export TF_VAR_aws_secret_key="$_secret_val"
    unset _secret_val

    _secret_val=$(_read_env_var GOVERNANCE_SALT)
    [[ -n "$_secret_val" ]] && export TF_VAR_governance_salt="$_secret_val"
    unset _secret_val

    _secret_val=$(_read_env_var LANGFUSE_PUBLIC_KEY)
    [[ -n "$_secret_val" ]] && export TF_VAR_langfuse_public_key="$_secret_val"
    unset _secret_val

    _secret_val=$(_read_env_var LANGFUSE_SECRET_KEY)
    [[ -n "$_secret_val" ]] && export TF_VAR_langfuse_secret_key="$_secret_val"
    unset _secret_val

    _secret_val=$(_read_env_var LANGFUSE_COMPLIANCE_PUBLIC_KEY)
    [[ -n "$_secret_val" ]] && export TF_VAR_langfuse_compliance_public_key="$_secret_val"
    unset _secret_val

    _secret_val=$(_read_env_var LANGFUSE_COMPLIANCE_SECRET_KEY)
    [[ -n "$_secret_val" ]] && export TF_VAR_langfuse_compliance_secret_key="$_secret_val"
    unset _secret_val

    success "Environment loaded: ${TF_VAR_environment:-dev} | Namespace: ${TF_VAR_namespace:-governance-stack}"
  else
    warn ".env not found — relying on shell environment variables"
    info "Copy .env.example to .env: cp .env.example .env"
  fi
}

# ─── Terraform Target Deployment ─────────────────────────────────────────────

deploy_terraform_target() {
  local target="$1"
  local env="$2"
  shift 2
  
  local tf_dir="$REPO_ROOT/infra/targets/$target"; _ACTIVE_TF_DIR="$tf_dir"
  local var_file="$tf_dir/${env}.tfvars"
  local tf_args=()
  local backend_config_args=()
  
  # Validate target
  if [[ "$target" != "gcp-gke" || ! -d "$tf_dir" ]]; then
    error "Unknown target: $target"
    echo "Available targets: gcp-gke"
    echo "Run './deploy_all.sh --help' for usage."
    exit 1
  fi
  
  header "Infrastructure Deployment: $target ($env)"
  
  # Load environment variables
  load_env
  
  info "Target directory: $tf_dir"
  
  # Load environment-specific var file
  if [[ -f "$var_file" ]]; then
    tf_args+=("-var-file=$var_file")
    info "Using var file: $var_file"
  else
    # A gcp-gke environment is defined by its tfvars file, which names its
    # cluster. Never fall back to defaults.
    error "Var file not found: $var_file"
    exit 1
  fi
  
  # Parse remaining arguments
  local verify_e2e=false
  local image_sha=""
  local _vf=""
  
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --auto-approve)
        tf_args+=("-auto-approve")
        shift
        ;;
      --var-file=*)
        # terraform runs with -chdir="$tf_dir", which resolves a relative path
        # against $tf_dir rather than the repository root. Pin it first.
        _vf="${1#--var-file=}"
        if [[ ! -f "$_vf" ]]; then
          error "Var file not found: $_vf"
          exit 1
        fi
        tf_args+=("-var-file=$(cd "$(dirname "$_vf")" && pwd)/$(basename "$_vf")")
        shift
        ;;
      --var)
        tf_args+=("-var")
        tf_args+=("$2")
        shift 2
        ;;
      --skip-build)
        export SKIP_BUILD=true
        shift
        ;;
      --image-sha=*)
        image_sha="${1#--image-sha=}"
        if [[ ! "$image_sha" =~ ^[0-9a-f]{7,40}$ ]]; then
          error "--image-sha must be a git commit SHA, got: $image_sha"
          exit 1
        fi
        export SKIP_BUILD=true
        shift
        ;;
      --verify-e2e)
        verify_e2e=true
        shift
        ;;
      *)
        warn "Unknown option: $1 (ignored)"
        shift
        ;;
    esac
  done
  
  # Posture comes from the profile, not from the --env name: the tier is the
  # profile's `environment` and the jurisdiction its `cage_deployment_region`,
  # after --var-file / --var overrides (last value wins). The banner and the
  # jurisdiction log therefore describe what terraform will apply; --env only
  # selects the file.
  #
  # POAM-2026-181 & POAM-2026-130: staging and prod enforce in every
  # jurisdiction via local.enforcing_posture in main.tf (retention lock, Valkey
  # AOF, the guards, cluster allowlist, PITR and NeMo securityContext); dev
  # enforces only when the profile sets enforce_in_dev = true. The three
  # enable_*_compliance variables selected nothing per-jurisdiction and were
  # removed, so deploy_all.sh no longer injects -var=enable_nist_compliance.
  #
  # POAM-024 (closed 2026-08-29): Staging tier provisioned — full security posture
  # at dev-scale cost, with enable_high_availability=false and
  # enable_deletion_protection=false.
  local _tier _region _region_env
  _tier=$(_effective_tf_var environment ${tf_args[@]+"${tf_args[@]}"})
  _tier="${_tier:-$env}"
  _region=$(_effective_tf_var cage_deployment_region ${tf_args[@]+"${tf_args[@]}"})
  _region_env="${CAGE_DEPLOYMENT_REGION:-${TF_VAR_cage_deployment_region:-}}"
  if [[ -n "$_region" && -n "$_region_env" && "$_region" != "$_region_env" ]]; then
    warn "CAGE_DEPLOYMENT_REGION=$_region_env ignored: the profile sets cage_deployment_region=$_region"
  fi
  _region="${_region:-$_region_env}"

  # Set tier-specific banners and log the resolved jurisdiction posture
  if [[ "$_tier" == "prod" ]]; then
    echo ""
    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${GREEN}║  🔒  PROD MODE: ISO 42001 baseline hardening enabled.            ║${RESET}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
    # POAM-2026-181: prod enforces in every jurisdiction; cage_deployment_region
    # selects the regulatory baseline for OSCAL and runtime workloads.
    info "cage_deployment_region=${_region:-unset} — prod enforces (local.enforcing_posture)"
    #
    #
    #
  elif [[ "$_tier" == "staging" ]]; then
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}║  🧪  STAGING MODE: Full security posture at dev-scale cost.      ║${RESET}"
    echo -e "${CYAN}║      Ephemeral validation tier — provision, test, destroy.       ║${RESET}"
    echo -e "${CYAN}║      POAM-024: CA-2 pre-production validation satisfied.         ║${RESET}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
    # Staging mirrors prod posture at 1-replica scale (local.enforcing_posture).
    info "cage_deployment_region=${_region:-unset} — staging enforces (local.enforcing_posture)"
    #
    #
    #
  else
    echo ""
    echo -e "${YELLOW}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${YELLOW}║  ⚠️   DEV MODE: Reduced security posture.                        ║${RESET}"
    echo -e "${YELLOW}║      DO NOT use in production.                                   ║${RESET}"
    echo -e "${YELLOW}╚══════════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
  fi
  # POAM-2026-130: posture is declared in the profile (environment / enforce_in_dev);
  # no CLI -var=enable_nist_compliance injection is needed or valid.
  #
  
  # Target-specific backend configuration
  if [[ "$target" == "gcp-gke" ]]; then
    # Remote state in GCS, one state per cluster. main.tf declares the backend
    # without bucket or prefix; both are supplied here. Keying the state on the
    # effective cluster_name means a run can only plan against the state of the
    # cluster it names, so deploying one environment can never rename,
    # reconfigure or replace another environment's cluster.
    if ! command -v gcloud >/dev/null 2>&1; then
      error "gcloud is required for the gcp-gke target"
      exit 1
    fi
    local _cluster _project _bucket
    _cluster=$(_effective_tf_var cluster_name "${tf_args[@]}")
    if [[ -z "$_cluster" ]]; then
      error "No cluster_name set by $var_file or --var; refusing to choose a cluster."
      exit 1
    fi
    _project=$(_effective_tf_var project_id "${tf_args[@]}")
    _project="${_project:-${TF_VAR_project_id:-}}"
    _bucket="${TF_BACKEND_BUCKET:-${_project:+${_project}-tfstate}}"
    if [[ -z "$_bucket" ]]; then
      error "Cannot name the state bucket: set GOOGLE_CLOUD_PROJECT in .env"
      error "  (bucket <project>-tfstate) or export TF_BACKEND_BUCKET."
      exit 1
    fi
    # Fail closed while the pre-isolation shared state file still exists.
    if gcloud storage ls "gs://${_bucket}/cage/gcp-gke/default.tfstate" >/dev/null 2>&1; then
      error "Legacy shared state found: gs://${_bucket}/cage/gcp-gke/default.tfstate"
      error "  Every gcp-gke environment used to share this file. Move it to the"
      error "  prefix of the cluster it manages, then remove the old object:"
      error "    terraform -chdir=$tf_dir init -reconfigure -backend-config=bucket=${_bucket} -backend-config=prefix=cage/gcp-gke"
      error "    terraform -chdir=$tf_dir output -raw cluster_name"
      error "    terraform -chdir=$tf_dir init -migrate-state -backend-config=bucket=${_bucket} -backend-config=prefix=cage/gcp-gke/<that cluster_name>"
      error "    gcloud storage rm gs://${_bucket}/cage/gcp-gke/default.tfstate"
      exit 1
    fi
    # -reconfigure: switching clusters from one checkout must select the other
    # cluster's state, never offer to copy this one's state into it.
    backend_config_args+=("-reconfigure" "-backend-config=bucket=${_bucket}" "-backend-config=prefix=cage/gcp-gke/${_cluster}")
    info "Remote state: gs://${_bucket}/cage/gcp-gke/${_cluster}/"
  fi

  # ── Auto-generate terraform.auto.tfvars from .env (gitignored) ───────────
  # Reads OTEL_EXPORTER_OTLP_HEADERS (or derives it from LANGFUSE_PUBLIC_KEY +
  # LANGFUSE_SECRET_KEY) and writes infra/targets/gcp-gke/terraform.auto.tfvars.
  # The output file is gitignored — it must never be committed.
  if [[ "$target" == "gcp-gke" ]]; then
    local _tfvars_output="$tf_dir/terraform.auto.tfvars"
    if [[ -f "$REPO_ROOT/.env" ]]; then
      info "Generating terraform.auto.tfvars from .env..."
      uv run python "$REPO_ROOT/scripts/gen_tfvars.py" \
        --env "$REPO_ROOT/.env" \
        --output "$_tfvars_output"
      success "terraform.auto.tfvars written: $_tfvars_output"
    else
      warn ".env not found — skipping terraform.auto.tfvars generation."
      warn "  If secrets are not set via TF_VAR_* or another tfvars file,"
      warn "  terraform apply will fail on missing required variables."
      warn "  Copy .env.example to .env and fill in your values:"
      warn "    cp .env.example .env"
    fi
  fi

  # ── Images: build, render their digests, then plan (POAM-2026-131) ────────
  # No digest is committed: a digest names an image in one registry. The images
  # are built first and their digests rendered into a gitignored var file; only
  # then is the plan computed, so the saved plan pins exactly what was built.
  if [[ "$target" == "gcp-gke" ]]; then
    if [[ -z "$_project" ]]; then
      error "No project: set GOOGLE_CLOUD_PROJECT in .env, or pass --var project_id=<project>."
      exit 1
    fi
    local _image_sha="$image_sha"
    if [[ -z "$_image_sha" ]] && ! _image_sha="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null)"; then
      error "Cannot name the image build: $REPO_ROOT is not a git checkout. Pass --image-sha=<sha>."
      exit 1
    fi
    if [[ "${SKIP_BUILD:-false}" != "true" ]]; then
      if [[ -f "$REPO_ROOT/scripts/bootstrap_gcp_project.sh" ]]; then
        local _gcp_region _enable_binauthz
        local -a _bootstrap_flags=()
        _gcp_region="$(_effective_tf_var region "${tf_args[@]}")"
        _gcp_region="${_gcp_region:-${TF_VAR_region:-us-central1}}"
        _enable_binauthz="$(_effective_tf_var enable_binary_authorization "${tf_args[@]}")"
        [[ "$_enable_binauthz" == "true" ]] && _bootstrap_flags+=("--enable-binauthz")
        header "Bootstrapping GCP Project ($_project / $_tier)"
        bash "$REPO_ROOT/scripts/bootstrap_gcp_project.sh" \
          --project "$_project" \
          --env "$_tier" \
          --region "$_gcp_region" \
          --bucket "$_bucket" \
          ${_bootstrap_flags[@]+"${_bootstrap_flags[@]}"}
      fi
      # The images this profile deploys. Keep in step with
      # local.required_image_digests in infra/targets/gcp-gke/main.tf; a
      # mismatch fails closed at plan time (var.image_digests validation).
      local _images="gateway"
      if [[ ( "$(_effective_tf_var enable_compliance_bridge "${tf_args[@]}")" == "true" ||
              "$(_effective_tf_var enable_reconciliation_worker "${tf_args[@]}")" == "true" ) &&
            -z "$(_effective_tf_var compliance_bridge_image "${tf_args[@]}")" ]]; then
        _images+=" compliance-bridge"
      fi
      if [[ "$(_effective_tf_var enable_lula_cron "${tf_args[@]}")" != "false" &&
            -z "$(_effective_tf_var lula_image "${tf_args[@]}")" ]]; then
        _images+=" lula"
      fi
      local _inference_backend _enable_e2e_advisor
      _inference_backend="$(_effective_tf_var inference_backend "${tf_args[@]}")"
      _enable_e2e_advisor="$(_effective_tf_var enable_e2e_advisor "${tf_args[@]}")"
      if [[ "$_inference_backend" == "vllm" &&
            -z "$(_effective_tf_var vllm_image "${tf_args[@]}")" ]]; then
        _images+=" vllm-streamer"
      fi
      if [[ "$_inference_backend" == "vllm" || "$_enable_e2e_advisor" == "true" ]]; then
        _images+=" governed-financial-advisor"
      fi
      if [[ "$_enable_e2e_advisor" == "true" && "$_inference_backend" != "vllm" &&
            -z "$(_effective_tf_var inference_stub_image "${tf_args[@]}")" ]]; then
        _images+=" inference-stub"
      fi
      if [[ "$(_effective_tf_var enable_nemo_guardrails "${tf_args[@]}")" == "true" &&
            -z "$(_effective_tf_var nemo_image "${tf_args[@]}")" ]]; then
        _images+=" nemo-guardrails"
      fi
      header "Building Container Images ($_image_sha)"
      info "Images this profile deploys: $_images"
      local _build_kms_loc
      _build_kms_loc="$(_effective_tf_var region "${tf_args[@]}")"
      _build_kms_loc="${_build_kms_loc:-${TF_VAR_region:-us-central1}}"
      PROJECT_ID="$_project" ENVIRONMENT="$_tier" KMS_LOCATION="$_build_kms_loc" IMAGES="$_images" bash "$REPO_ROOT/scripts/build_images.sh"
    fi
    header "Rendering Image Digests ($_image_sha)"
    local _digests_file="$tf_dir/image_digests.${_image_sha}.tfvars.json"
    PROJECT_ID="$_project" bash "$REPO_ROOT/scripts/render_image_digests.sh" \
      --output "$_digests_file" "$_image_sha"
    tf_args+=("-var-file=$_digests_file")
  fi

  # Initialize Terraform
  info "Initializing Terraform..."
  if [[ ${#backend_config_args[@]} -gt 0 ]]; then
    terraform -chdir="$tf_dir" init "${backend_config_args[@]}"
  else
    terraform -chdir="$tf_dir" init
  fi

  if [[ "$target" == "gcp-gke" && ( "${SKIP_BUILD:-false}" != "true" || "${BOOTSTRAP_IMPORT_STATE:-false}" == "true" ) && -f "$REPO_ROOT/scripts/bootstrap_gcp_project.sh" ]]; then
    local _gcp_region _enable_binauthz
    local -a _bootstrap_flags=()
    _gcp_region="$(_effective_tf_var region "${tf_args[@]}")"
    _gcp_region="${_gcp_region:-${TF_VAR_region:-us-central1}}"
    _enable_binauthz="$(_effective_tf_var enable_binary_authorization "${tf_args[@]}")"
    [[ "$_enable_binauthz" == "true" ]] && _bootstrap_flags+=("--enable-binauthz")
    bash "$REPO_ROOT/scripts/bootstrap_gcp_project.sh" \
      --project "$_project" \
      --env "$_tier" \
      --region "$_gcp_region" \
      --tf-dir "$tf_dir" \
      --tf-var-file "$var_file" \
      --import-state \
      ${_bootstrap_flags[@]+"${_bootstrap_flags[@]}"}
  fi
  
  # Filter out -auto-approve from plan args (it's only for apply)
  plan_args=()
  auto_approve=false
  for arg in "${tf_args[@]}"; do
    if [[ "$arg" == "-auto-approve" ]]; then
      auto_approve=true
    else
      plan_args+=("$arg")
    fi
  done

  # EF4 / EF6 (POAM-2026-164, POAM-2026-307): When module.gke does not yet exist
  # in state (fresh project or post-destroy rebuild), provision the GCP cluster
  # foundation (and non-prod Fleet Connect Gateway membership, count=0 in prod)
  # first with bootstrap_without_cluster=true so Stage 2 can construct live
  # Kubernetes and Helm REST clients against Connect Gateway (non-prod) or
  # module.gke.cluster_endpoint (prod).
  if [[ "$target" == "gcp-gke" ]] && ! grep -q '^module\.gke\.' <<<"$(terraform -chdir="$tf_dir" state list 2>/dev/null || true)"; then
    header "Stage 1 Terraform Plan & Apply (GKE Cluster Foundation — EF4 / EF6)"
    local stage1_plan_args=(
      "${plan_args[@]}"
      "-var=bootstrap_without_cluster=true"
      "-target=module.gke"
      "-target=google_gke_hub_membership.primary"
      "-target=module.memorystore_governance"
      "-target=module.memorystore_app"
      "-target=module.evidence_domain"
      "-target=module.worm_bucket"
    )
    terraform -chdir="$tf_dir" plan "${stage1_plan_args[@]}" -out=tfplan.stage1
    if [[ "$auto_approve" == "true" ]]; then
      terraform -chdir="$tf_dir" apply tfplan.stage1
    else
      echo ""
      echo "Review the Stage 1 GKE foundation plan above. Press Enter to apply or Ctrl+C to cancel."
      read -r
      terraform -chdir="$tf_dir" apply tfplan.stage1
    fi
    rm -f "$tf_dir/tfplan.stage1"
  fi

  # Run Terraform plan
  header "Terraform Plan"
  terraform -chdir="$tf_dir" plan "${plan_args[@]}" -out=tfplan

  # Apply Terraform configuration
  if [[ "$auto_approve" == "true" ]]; then
    header "Terraform Apply (auto-approved)"
    if ! terraform -chdir="$tf_dir" apply tfplan; then
      rm -f "$tf_dir/tfplan"
      if [[ "$target" == "gcp-gke" ]]; then
        warn "Initial Terraform apply interrupted; reconciling any in-flight Cloud SQL LRO before single retry..."
        local _sql_suffix
        _sql_suffix="$(terraform -chdir="$tf_dir" state show -no-color random_id.cloudsql_suffix 2>/dev/null | awk '$1 == "hex" { gsub(/"/, "", $3); print $3 }')"
        if [[ -n "$_sql_suffix" ]] && ! grep -q '^module\.cloudsql_postgres\.google_sql_database_instance\.postgres$' <<<"$(terraform -chdir="$tf_dir" state list 2>/dev/null || true)"; then
          local _sql_inst="cage-postgres-${_tier}-${_sql_suffix}"
          local _sql_state=""
          local _sql_poll_sleep="${DEPLOY_CLOUDSQL_RETRY_SLEEP:-10}"
          for _ in $(seq 1 36); do
            _sql_state="$(gcloud sql instances describe "$_sql_inst" --project="$_project" --format='value(state)' 2>/dev/null || true)"
            if [[ -z "$_sql_state" || "$_sql_state" == "RUNNABLE" || "$_sql_state" == "FAILED" ]]; then
              break
            fi
            info "Waiting for in-flight Cloud SQL instance ${_sql_inst} (state=${_sql_state})..."
            sleep "$_sql_poll_sleep"
          done
          if [[ "$_sql_state" == "RUNNABLE" ]]; then
            info "Importing completed Cloud SQL instance ${_sql_inst} into Terraform state..."
            terraform -chdir="$tf_dir" import "${plan_args[@]}" \
              module.cloudsql_postgres.google_sql_database_instance.postgres \
              "projects/${_project}/instances/${_sql_inst}"
          fi
        fi
        header "Terraform Plan (retry 1/1)"
        terraform -chdir="$tf_dir" plan "${plan_args[@]}" -out=tfplan
        header "Terraform Apply (retry 1/1, auto-approved)"
        terraform -chdir="$tf_dir" apply tfplan
      else
        exit 1
      fi
    fi
    rm -f "$tf_dir/tfplan"
  else
    header "Terraform Apply"
    echo ""
    echo "Review the plan above. Press Enter to apply or Ctrl+C to cancel."
    read -r
    terraform -chdir="$tf_dir" apply tfplan
    rm -f "$tf_dir/tfplan"
  fi
  
  success "Infrastructure deployment complete!"
  
  # Show outputs
  echo ""
  header "Deployment Summary"
  terraform -chdir="$tf_dir" output deployment_summary
  
  echo ""
  info "To access the cluster:"
  echo "  gcloud container clusters get-credentials <CLUSTER_NAME> --zone=<ZONE> --project=<PROJECT>"
  echo "  Or run: terraform -chdir=$tf_dir output -raw kubectl_command | bash"

  if [[ "$verify_e2e" == "true" ]]; then
    header "Live Trade-Governance E2E Verification"
    if [[ -z "${REGISTRY_URL:-}" ]]; then
      REGISTRY_URL=$(_read_env_var REGISTRY_URL)
      export REGISTRY_URL
    fi
    make test-gke-e2e REGISTRY_URL="$REGISTRY_URL" || {
      error "Live trade-governance e2e verification failed"
      exit 1
    }
    success "Live trade-governance e2e verification passed"
  fi
}

# ─── Entry point ──────────────────────────────────────────────────────────────

# Clean up any plaintext Terraform plan files (which embed secret/state values)
# on normal exit, set -e failure, or operator Ctrl+C / SIGTERM (IC-07).
_ACTIVE_TF_DIR=""
_cleanup_tfplan_artifacts() {
  if [[ -n "${_ACTIVE_TF_DIR:-}" && -d "$_ACTIVE_TF_DIR" ]]; then
    rm -f "$_ACTIVE_TF_DIR"/tfplan "$_ACTIVE_TF_DIR"/tfplan.* "$_ACTIVE_TF_DIR"/*.tfplan 2>/dev/null || true
  fi
  rm -f "$REPO_ROOT"/infra/targets/*/tfplan "$REPO_ROOT"/infra/targets/*/tfplan.* "$REPO_ROOT"/infra/targets/*/*.tfplan 2>/dev/null || true
}
trap _cleanup_tfplan_artifacts EXIT INT TERM

main() {
  # Show help
  if [[ $# -eq 0 ]] || [[ "$1" == "-h" ]] || [[ "$1" == "--help" ]]; then
    usage
  fi
  
  # Require --target flag
  if [[ "$1" != "--target" ]]; then
    error "Missing required --target flag"
    echo ""
    echo "Usage: ./deploy_all.sh --target TARGET --env ENV [OPTIONS]"
    echo ""
    echo "Run './deploy_all.sh --help' for full documentation."
    exit 1
  fi
  
  local target="$2"
  shift 2
  
  local env="dev"  # Default to dev
  
  # Check for --env flag
  if [[ "$1" == "--env" ]]; then
    env="$2"
    shift 2
  fi
  
  deploy_terraform_target "$target" "$env" "$@"
}

main "$@"
