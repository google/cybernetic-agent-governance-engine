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

# Bootstrap a clean or recycled GCP project for CAGE GKE deployment.
#
# This is tooling, not Track A's Step A2. Step A2 is the clean-project walk: a
# person deploying a new project from infra/QUICK_START.md by hand and
# recording what fails (POAM-2026-164). The PF-numbered items below are the
# walk's predicted failures, handled here from code reading before any walk
# has confirmed them.
#
# Resolves the clean-project bootstrap prerequisites before `deploy_all.sh` runs
# Cloud Build or `terraform apply`:
#   PF1  Enable all required GCP APIs (GKE, Compute, Storage, Artifact Registry,
#        Cloud Build, Cloud KMS, Binary Authorization, Container Analysis,
#        Memorystore, Cloud SQL, Service Networking, Network Connectivity,
#        Private CA, Secret Manager, IAM, Cloud Resource Manager, Logging,
#        Monitoring, Cloud DNS, Access Context Manager).
#   PF2  Create the remote Terraform state GCS bucket (`gs://<project>-tfstate`)
#        with uniform bucket-level access and object versioning enabled.
#   PF3  Break the Cloud Build <-> Terraform bootstrap paradox: pre-create the
#        dedicated Cloud Build service account (`cage-cloudbuild-<env>`),
#        signing KMS keyring (`cage-signing-<env>`), `binauthz-attestor` EC P-256
#        key, Container Analysis note (`cage-build-attestor-note-<env>`), and
#        Binary Authorization attestor (`cage-build-attestor-<env>`) so
#        `scripts/build_images.sh` can build and attest images on a brand-new
#        project before the first `terraform apply`.
#   PF4  Ensure the `gcr.io` Artifact Registry Docker repository and
#        `gs://<project>_cloudbuild` staging bucket exist.
#   PF8  With `--import-state`, idempotently import pre-existing foundational
#        resources (Cloud Build SA, KMS keyrings/keys that survive `terraform destroy`
#        in GCP, Container Analysis note, and Binary Authorization attestor) into
#        Terraform state after `terraform init`.
#   PF10 / EF7c
#        Grant `roles/cloudkms.publicKeyViewer` (`PF10`, so
#        `data.google_kms_crypto_key_version.binauthz_attestor` succeeds during
#        `terraform plan`) and `roles/networkconnectivity.consumerNetworkAdmin`
#        (`EF7c`, so `module.vpc_network` can manage the `gcp-memorystore`
#        Service Connection Policy) to the deployer service account when
#        `--deployer-sa` is provided or active gcloud account is a GSA.
#
# Usage:
#   scripts/bootstrap_gcp_project.sh --project <project-id> [--env staging] [--region us-central1]
#   scripts/bootstrap_gcp_project.sh --project <project-id> --env staging --import-state

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PROJECT_ID="${PROJECT_ID:-}"
ENV="${ENVIRONMENT:-staging}"
REGION="${REGION:-us-central1}"
STATE_BUCKET="${STATE_BUCKET:-}"
DEPLOYER_SA="${DEPLOYER_SA:-}"
IMPORT_STATE="false"
TF_DIR="${TF_DIR:-$REPO_ROOT/infra/targets/gcp-gke}"
TF_VAR_FILE="${TF_VAR_FILE:-}"
ENABLE_BINAUTHZ="${ENABLE_BINAUTHZ:-}"
BOOTSTRAP_ALERTS="${BOOTSTRAP_ALERTS:-false}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Bootstrap a clean or recycled GCP project for CAGE GKE deployment.

Options:
  --project=<id>          GCP project ID (default: \$PROJECT_ID or active gcloud project)
  --env=<dev|staging|prod> Deployment environment (default: staging)
  --region=<region>       GCP region (default: us-central1)
  --bucket=<name>         Terraform state GCS bucket name (default: <project>-tfstate)
  --deployer-sa=<email>   Optional deployer service account email to grant
                          roles/cloudkms.publicKeyViewer (PF10),
                          roles/networkconnectivity.consumerNetworkAdmin (EF7c),
                          and non-prod Connect Gateway deployer roles (POAM-2026-307)
  --enable-binauthz       Create/import Container Analysis Note and BinAuthz Attestor
                          even when --env=dev (e.g. enforcing dev profiles like apac-dev)
  --bootstrap-alerts      Create Pub/Sub alert topic, verification subscription, and
                          Cloud Monitoring Pub/Sub notification channel if missing
  --tf-var-file=<path>    Optional profile .tfvars path for --import-state (e.g. apac-dev.tfvars)
  --import-state          Import existing foundational GCP resources into Terraform
                          state (run after 'terraform init') (PF3 / PF8)
  --tf-dir=<path>         Path to GKE Terraform target directory
                          (default: infra/targets/gcp-gke)
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project=*)
      PROJECT_ID="${1#*=}"
      shift
      ;;
    --project)
      PROJECT_ID="${2:-}"
      shift 2
      ;;
    --env=*)
      ENV="${1#*=}"
      shift
      ;;
    --env)
      ENV="${2:-}"
      shift 2
      ;;
    --region=*)
      REGION="${1#*=}"
      shift
      ;;
    --region)
      REGION="${2:-}"
      shift 2
      ;;
    --bucket=*)
      STATE_BUCKET="${1#*=}"
      shift
      ;;
    --bucket)
      STATE_BUCKET="${2:-}"
      shift 2
      ;;
    --deployer-sa=*)
      DEPLOYER_SA="${1#*=}"
      shift
      ;;
    --deployer-sa)
      DEPLOYER_SA="${2:-}"
      shift 2
      ;;
    --enable-binauthz)
      ENABLE_BINAUTHZ="true"
      shift
      ;;
    --bootstrap-alerts)
      BOOTSTRAP_ALERTS="true"
      shift
      ;;
    --tf-var-file=*)
      TF_VAR_FILE="${1#*=}"
      shift
      ;;
    --tf-var-file)
      TF_VAR_FILE="${2:-}"
      shift 2
      ;;
    --import-state)
      IMPORT_STATE="true"
      shift
      ;;
    --tf-dir=*)
      TF_DIR="${1#*=}"
      shift
      ;;
    --tf-dir)
      TF_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "❌ Error: Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$PROJECT_ID" ]]; then
  PROJECT_ID="$(gcloud config get-value project 2>/dev/null || true)"
fi

if [[ -z "$PROJECT_ID" ]]; then
  echo "❌ Error: --project or PROJECT_ID is required." >&2
  exit 1
fi

if [[ "$ENV" != "dev" && "$ENV" != "staging" && "$ENV" != "prod" ]]; then
  echo "❌ Error: --env must be one of: dev, staging, prod (got: '$ENV')." >&2
  exit 1
fi

if [[ -z "$STATE_BUCKET" ]]; then
  STATE_BUCKET="${PROJECT_ID}-tfstate"
fi

CB_SA_NAME="cage-cloudbuild-${ENV}"
CB_SA_EMAIL="${CB_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
SIGNING_KEYRING="cage-signing-${ENV}"
CMEK_KEYRING="cage-keyring-${ENV}"
CMEK_KEY="cage-cmek-${ENV}"
NOTE_ID="cage-build-attestor-note-${ENV}"
ATTESTOR_ID="cage-build-attestor-${ENV}"

if [[ "$ENV" == "dev" ]]; then
  KMS_PROTECTION_LEVEL="software"
else
  KMS_PROTECTION_LEVEL="hsm"
fi

if [[ -z "$ENABLE_BINAUTHZ" ]]; then
  if [[ "$ENV" != "dev" ]]; then
    ENABLE_BINAUTHZ="true"
  else
    ENABLE_BINAUTHZ="false"
  fi
fi

# ---------------------------------------------------------------------------
# Mode: --import-state (PF3 / PF8)
# ---------------------------------------------------------------------------
import_foundational_state() {
  echo "🔄 Inspecting Terraform state for pre-existing foundational GCP resources (project=${PROJECT_ID}, env=${ENV})..."

  local state_list
  state_list="$(terraform -chdir="$TF_DIR" state list 2>/dev/null || true)"

  local -a import_args=(
    "-var=project_id=${PROJECT_ID}"
    "-var=environment=${ENV}"
    "-var=region=${REGION}"
    "-var=bootstrap_without_cluster=true"
  )
  # POAM-2026-130, 181: enable_nist_compliance was removed; staging and prod
  # enforce via local.enforcing_posture directly from environment=${ENV} above,
  # and dev profiles declare enforce_in_dev in ${ENV}.tfvars below.
  if [[ -n "$TF_VAR_FILE" && -f "$TF_VAR_FILE" ]]; then
    local _abs_vf
    _abs_vf="$(cd "$(dirname "$TF_VAR_FILE")" && pwd)/$(basename "$TF_VAR_FILE")"
    import_args+=("-var-file=${_abs_vf}")
  elif [[ -f "$TF_DIR/${ENV}.tfvars" ]]; then
    import_args+=("-var-file=${ENV}.tfvars")
  fi
  if [[ -f "$TF_DIR/tests/fixtures/image_digests.tfvars" ]]; then
    import_args+=("-var-file=tests/fixtures/image_digests.tfvars")
  fi
  if [[ -f "$TF_DIR/terraform.auto.tfvars" ]]; then
    import_args+=("-var-file=terraform.auto.tfvars")
  fi
  if [[ -n "${CAGE_TF_IMPORT_EXTRA_VARS_FILE:-}" && -f "${CAGE_TF_IMPORT_EXTRA_VARS_FILE}" ]]; then
    import_args+=("-var-file=${CAGE_TF_IMPORT_EXTRA_VARS_FILE}")
  fi

  in_state() {
    local target="$1"
    grep -Fxq "$target" <<< "$state_list"
  }

  import_if_missing() {
    local tf_addr="$1"
    local gcp_id="$2"
    if in_state "$tf_addr"; then
      echo "  ✓ Already in state: ${tf_addr}"
      return 0
    fi
    echo "  📥 Importing ${tf_addr} <- ${gcp_id}..."
    terraform -chdir="$TF_DIR" import "${import_args[@]}" "$tf_addr" "$gcp_id"
    state_list="${state_list}"$'\n'"${tf_addr}"
  }

  # 1. Dedicated Cloud Build Service Account
  if gcloud iam service-accounts describe "$CB_SA_EMAIL" --project="$PROJECT_ID" >/dev/null 2>&1; then
    import_if_missing \
      "google_service_account.cloudbuild" \
      "projects/${PROJECT_ID}/serviceAccounts/${CB_SA_EMAIL}"
  fi

  # 2. Signing KMS KeyRing and CryptoKeys (survive terraform destroy in GCP)
  if gcloud kms keyrings describe "$SIGNING_KEYRING" --location="$REGION" --project="$PROJECT_ID" >/dev/null 2>&1; then
    import_if_missing \
      "google_kms_key_ring.signing" \
      "projects/${PROJECT_ID}/locations/${REGION}/keyRings/${SIGNING_KEYRING}"

    local -a signing_keys=(
      "binauthz_attestor:binauthz-attestor"
      "gateway_seal:gateway-seal"
      "reconciler_snapshot:reconciler-snapshot"
      "compliance_evidence:compliance-evidence"
      "benchmark_signing:benchmark-signing"
    )
    for pair in "${signing_keys[@]}"; do
      local tf_key="${pair%%:*}"
      local gcp_key="${pair##*:}"
      if gcloud kms keys describe "$gcp_key" --keyring="$SIGNING_KEYRING" --location="$REGION" --project="$PROJECT_ID" >/dev/null 2>&1; then
        import_if_missing \
          "google_kms_crypto_key.${tf_key}" \
          "projects/${PROJECT_ID}/locations/${REGION}/keyRings/${SIGNING_KEYRING}/cryptoKeys/${gcp_key}"
      fi
    done
  fi

  # 3. CMEK KeyRing and CryptoKey (when present in GCP from a prior lifecycle run)
  if gcloud kms keyrings describe "$CMEK_KEYRING" --location="$REGION" --project="$PROJECT_ID" >/dev/null 2>&1; then
    import_if_missing \
      "module.kms[0].google_kms_key_ring.keyring" \
      "projects/${PROJECT_ID}/locations/${REGION}/keyRings/${CMEK_KEYRING}"
    if gcloud kms keys describe "$CMEK_KEY" --keyring="$CMEK_KEYRING" --location="$REGION" --project="$PROJECT_ID" >/dev/null 2>&1; then
      import_if_missing \
        "module.kms[0].google_kms_crypto_key.cmek_key" \
        "projects/${PROJECT_ID}/locations/${REGION}/keyRings/${CMEK_KEYRING}/cryptoKeys/${CMEK_KEY}"
    fi
  fi

  # 4. Container Analysis Note and Binary Authorization Attestor
  if [[ "$ENABLE_BINAUTHZ" == "true" ]]; then
    local token
    token="$(gcloud auth print-access-token 2>/dev/null || true)"
    if [[ -n "$token" ]]; then
      local note_http
      note_http="$(curl -sS -o /dev/null -w '%{http_code}' \
        -H "Authorization: Bearer ${token}" \
        "https://containeranalysis.googleapis.com/v1/projects/${PROJECT_ID}/notes/${NOTE_ID}" || echo "000")"
      if [[ "$note_http" == "200" ]]; then
        import_if_missing \
          "google_container_analysis_note.build_attestor_note[0]" \
          "projects/${PROJECT_ID}/notes/${NOTE_ID}"
      fi
    fi

    if gcloud container binauthz attestors describe "$ATTESTOR_ID" --project="$PROJECT_ID" >/dev/null 2>&1; then
      import_if_missing \
        "google_binary_authorization_attestor.build_attestor[0]" \
        "projects/${PROJECT_ID}/attestors/${ATTESTOR_ID}"
    fi
  fi

  # 5. Workload Identity Pool & OIDC Provider (GCP IAM retains deleted pools/providers
  # in DELETED tombstone state for 30 days, blocking re-creation on rebuilds).
  local wif_pool_state
  wif_pool_state="$(gcloud iam workload-identity-pools describe "github-actions" --location="global" --project="$PROJECT_ID" --format='value(state)' 2>/dev/null || true)"
  if [[ "$wif_pool_state" == "DELETED" ]]; then
    echo "  ♻️  Undeleting tombstoned Workload Identity Pool 'github-actions'..."
    gcloud iam workload-identity-pools undelete "github-actions" --location="global" --project="$PROJECT_ID" --quiet >/dev/null
    for _ in {1..15}; do
      wif_pool_state="$(gcloud iam workload-identity-pools describe "github-actions" --location="global" --project="$PROJECT_ID" --format='value(state)' 2>/dev/null || true)"
      [[ "$wif_pool_state" == "ACTIVE" ]] && break
      sleep 1
    done
  fi
  if [[ -n "$wif_pool_state" ]]; then
    import_if_missing \
      "google_iam_workload_identity_pool.github_actions" \
      "projects/${PROJECT_ID}/locations/global/workloadIdentityPools/github-actions"

    local wif_prov_state
    wif_prov_state="$(gcloud iam workload-identity-pools providers describe "github" --workload-identity-pool="github-actions" --location="global" --project="$PROJECT_ID" --format='value(state)' 2>/dev/null || true)"
    if [[ "$wif_prov_state" == "DELETED" ]]; then
      echo "  ♻️  Undeleting tombstoned Workload Identity Provider 'github'..."
      gcloud iam workload-identity-pools providers undelete "github" --workload-identity-pool="github-actions" --location="global" --project="$PROJECT_ID" --quiet >/dev/null
      for _ in {1..15}; do
        wif_prov_state="$(gcloud iam workload-identity-pools providers describe "github" --workload-identity-pool="github-actions" --location="global" --project="$PROJECT_ID" --format='value(state)' 2>/dev/null || true)"
        [[ "$wif_prov_state" == "ACTIVE" ]] && break
        sleep 1
      done
    fi
    if [[ -n "$wif_prov_state" ]]; then
      import_if_missing \
        "google_iam_workload_identity_pool_provider.github" \
        "projects/${PROJECT_ID}/locations/global/workloadIdentityPools/github-actions/providers/github"
    fi
  fi

  import_evidence_domain_state
  echo "✅ Foundational state import pass complete."
}

if [[ "$IMPORT_STATE" == "true" ]]; then import_evidence_domain_state() {
  if [[ "${TF_VAR_external_evidence_domain_enabled:-false}" == "true" ]]; then
    return 0
  fi
  local ev_project="${TF_VAR_evidence_project_id:-$PROJECT_ID}"
  local ev_keyring="cage-evidence-custody-keyring-${ENV}"
  local ev_cmek="cage-evidence-cmek-key"
  local ev_worm_bucket="${ev_project}-evidence-worm-${ENV}"
  local ev_audit_bucket="${ev_project}-audit-logs-worm-${ENV}"

  if gcloud kms keyrings describe "$ev_keyring" --location="$REGION" --project="$ev_project" >/dev/null 2>&1; then
    import_if_missing       "module.evidence_domain.google_kms_key_ring.evidence_custody[0]"       "projects/${ev_project}/locations/${REGION}/keyRings/${ev_keyring}"
    if gcloud kms keys describe "$ev_cmek" --keyring="$ev_keyring" --location="$REGION" --project="$ev_project" >/dev/null 2>&1; then
      import_if_missing         "module.evidence_domain.google_kms_crypto_key.evidence_cmek[0]"         "projects/${ev_project}/locations/${REGION}/keyRings/${ev_keyring}/cryptoKeys/${ev_cmek}"
      import_if_missing         "module.evidence_domain.google_kms_crypto_key_iam_binding.evidence_cmek_crypto_operator[0]"         "projects/${ev_project}/locations/${REGION}/keyRings/${ev_keyring}/cryptoKeys/${ev_cmek} roles/cloudkms.cryptoKeyEncrypterDecrypter"
    fi
  fi

  if gcloud storage buckets describe "gs://${ev_worm_bucket}" --project="$ev_project" >/dev/null 2>&1; then
    import_if_missing       "module.worm_bucket.google_storage_bucket.bucket[0]"       "${ev_worm_bucket}"
    # Note: google_storage_bucket_object does not support `terraform import` in
    # hashicorp/google; signing_key_manifest sets deletion_policy = "ABANDON"
    # and writes a non-destructive versioned object on rebuilds.
  fi

  if gcloud storage buckets describe "gs://${ev_audit_bucket}" --project="$ev_project" >/dev/null 2>&1; then
    import_if_missing       "module.evidence_domain.google_storage_bucket.audit_logs_worm[0]"       "${ev_audit_bucket}"
  fi

    local lf_bucket
    lf_bucket="$(gcloud storage buckets list --project="$PROJECT_ID" --format='value(name)' 2>/dev/null | grep -E "^langfuse-event-upload-${PROJECT_ID}-[0-9a-f]{8}$" | sort | tail -n 1 || true)"
    if [[ -n "$lf_bucket" ]]; then
      local lf_hex="${lf_bucket##*-}"
      local lf_b64
      lf_b64="$(python3 -c 'import base64, sys; print(base64.urlsafe_b64encode(bytes.fromhex(sys.argv[1])).decode("ascii").rstrip("="))' "$lf_hex")"
      import_if_missing \
        "random_id.bucket_suffix" \
        "$lf_b64"
      import_if_missing \
        "google_storage_bucket.langfuse_event_upload" \
        "$lf_bucket"
    fi
}; import_foundational_state; exit 0; fi

# ---------------------------------------------------------------------------
# Default Mode: Project Bootstrap (PF1, PF2, PF3, PF4, PF10, EF8a)
# ---------------------------------------------------------------------------
echo "🚀 Bootstrapping GCP project '${PROJECT_ID}' (env=${ENV}, region=${REGION})..."

# --- PF1 / EF1: Enable all required GCP APIs ---
# Enable compute.googleapis.com first so Compute Engine is active before
# dependent APIs (container, servicenetworking, networkconnectivity, memorystore),
# and chunk remaining APIs into batches of <= 20 to respect Service Usage's
# hard 20-service batch limit (SU_MAX_BATCH_SIZE_EXCEEDED, EF1).
REQUIRED_APIS=(
  "compute.googleapis.com"
  "container.googleapis.com"
  "storage.googleapis.com"
  "artifactregistry.googleapis.com"
  "containerfilesystem.googleapis.com"
  "cloudbuild.googleapis.com"
  "cloudkms.googleapis.com"
  "binaryauthorization.googleapis.com"
  "containeranalysis.googleapis.com"
  "memorystore.googleapis.com"
  "redis.googleapis.com"
  "sqladmin.googleapis.com"
  "servicenetworking.googleapis.com"
  "networkconnectivity.googleapis.com"
  "privateca.googleapis.com"
  "secretmanager.googleapis.com"
  "iam.googleapis.com"
  "cloudresourcemanager.googleapis.com"
  "logging.googleapis.com"
  "monitoring.googleapis.com"
  "pubsub.googleapis.com"
  "dns.googleapis.com"
  "accesscontextmanager.googleapis.com"
)

MAX_SERVICES_BATCH_SIZE=20
echo "🔌 [PF1] Enabling ${#REQUIRED_APIS[@]} required GCP APIs on '${PROJECT_ID}' (compute.googleapis.com first, then batches of <=${MAX_SERVICES_BATCH_SIZE})..."
gcloud services enable "${REQUIRED_APIS[0]}" --project="$PROJECT_ID" --quiet
for ((i = 1; i < ${#REQUIRED_APIS[@]}; i += MAX_SERVICES_BATCH_SIZE)); do
  api_batch=("${REQUIRED_APIS[@]:i:MAX_SERVICES_BATCH_SIZE}")
  gcloud services enable "${api_batch[@]}" --project="$PROJECT_ID" --quiet
done

# POAM-2026-307: Fleet & Connect Gateway APIs widen project API surface and are
# strictly non-prod only (same boundary as cage-live-verifier).
if [[ "$ENV" != "prod" ]]; then
  NONPROD_CONNECT_GATEWAY_APIS=(
    "gkehub.googleapis.com"
    "gkeconnect.googleapis.com"
    "connectgateway.googleapis.com"
  )
  echo "🌐 [POAM-2026-307] Enabling ${#NONPROD_CONNECT_GATEWAY_APIS[@]} non-prod Connect Gateway APIs on '${PROJECT_ID}' (env=${ENV})..."
  gcloud services enable "${NONPROD_CONNECT_GATEWAY_APIS[@]}" --project="$PROJECT_ID" --quiet
else
  echo "🔒 [POAM-2026-307] Skipping Connect Gateway/Fleet APIs in prod (env=${ENV})."
fi

# Retry newly enabled GCP API resource creations and IAM policy bindings so
# global Service Usage / IAM propagation (~5-30s on brand-new projects) never
# aborts Phase 0 with transient PERMISSION_DENIED or INVALID_ARGUMENT errors.
retry_gcloud_iam() {
  local max_attempts=6
  local attempt=1
  local sleep_s="${BOOTSTRAP_IAM_RETRY_BASE_SLEEP:-3}"
  while true; do
    if "$@"; then
      return 0
    fi
    if (( attempt >= max_attempts )); then
      echo "❌ Bootstrap operation failed after ${max_attempts} attempts: $*" >&2
      return 1
    fi
    echo "⏳ Waiting ${sleep_s}s for GCP IAM service-account propagation (attempt ${attempt}/${max_attempts})..." >&2
    sleep "$sleep_s"
    attempt=$((attempt + 1))
    sleep_s=$((sleep_s * 2))
  done
}

# --- AC-6 / POAM-2026-165 / POAM-2026-187: De-privilege Compute Engine default service account ---
# On projects lacking `constraints/iam.automaticIamGrantsForDefaultServiceAccounts`,
# enabling `compute.googleapis.com` grants `<PROJECT_NUMBER>-compute@developer.gserviceaccount.com`
# automatic `roles/editor` (or legacy storage/registry/node roles). Revoke those grants
# idempotently while leaving benign logging/trace bindings intact.
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)' 2>/dev/null || true)"
if [[ -n "$PROJECT_NUMBER" ]]; then
  COMPUTE_DEFAULT_SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
  echo "🔒 [AC-6 / POAM-2026-187] Auditing IAM bindings on Compute Engine default service account '${COMPUTE_DEFAULT_SA}'..."
  DEFAULT_COMPUTE_ROLES="$(gcloud projects get-iam-policy "$PROJECT_ID" \
    --flatten="bindings[].members" \
    --filter="bindings.members:serviceAccount:${COMPUTE_DEFAULT_SA}" \
    --format="value(bindings.role)" 2>/dev/null || true)"
  DANGEROUS_DEFAULT_COMPUTE_ROLES=(
    "roles/editor"
    "roles/storage.admin"
    "roles/storage.objectViewer"
    "roles/artifactregistry.writer"
    "roles/artifactregistry.createOnPushWriter"
    "roles/container.defaultNodeServiceAccount"
  )
  removed_default_roles=0
  for dangerous_role in "${DANGEROUS_DEFAULT_COMPUTE_ROLES[@]}"; do
    if grep -Fxq "$dangerous_role" <<< "$DEFAULT_COMPUTE_ROLES"; then
      echo "  ✂️  [AC-6 / POAM-2026-187] Revoking '${dangerous_role}' from 'serviceAccount:${COMPUTE_DEFAULT_SA}'..."
      retry_gcloud_iam gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:${COMPUTE_DEFAULT_SA}" \
        --role="$dangerous_role" \
        --condition=None \
        --quiet >/dev/null
      removed_default_roles=$((removed_default_roles + 1))
    fi
  done
  if (( removed_default_roles == 0 )); then
    echo "  ✓ [AC-6 / POAM-2026-187] '${COMPUTE_DEFAULT_SA}' holds no dangerous automatic default roles."
  else
    echo "  ✅ [AC-6 / POAM-2026-187] Revoked ${removed_default_roles} dangerous automatic default role(s) from '${COMPUTE_DEFAULT_SA}'."
  fi
fi

# --- EF8a: Materialize Google-managed service agents (P4SAs) before CMEK / sink IAM bindings ---
echo "🤖 [EF8a] Materializing Google-managed service agents on '${PROJECT_ID}'..."
for p4sa_service in \
  "sqladmin.googleapis.com" \
  "memorystore.googleapis.com" \
  "redis.googleapis.com" \
  "container.googleapis.com" \
  "logging.googleapis.com"; do
  gcloud beta services identity create --service="$p4sa_service" --project="$PROJECT_ID" --quiet >/dev/null 2>&1 || true
done
if [[ "$ENV" != "prod" ]]; then
  gcloud beta services identity create --service="gkehub.googleapis.com" --project="$PROJECT_ID" --quiet >/dev/null 2>&1 || true
fi
gcloud storage service-agent --project="$PROJECT_ID" --quiet >/dev/null 2>&1 || true
gcloud logging settings describe --project="$PROJECT_ID" --quiet >/dev/null 2>&1 || true

# --- PF2: Ensure remote Terraform state GCS bucket exists ---
echo "🪣 [PF2] Ensuring Terraform state bucket 'gs://${STATE_BUCKET}' exists..."
if ! gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="$PROJECT_ID" >/dev/null 2>&1; then
  retry_gcloud_iam gcloud storage buckets create "gs://${STATE_BUCKET}" \
    --project="$PROJECT_ID" \
    --location="$REGION" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet
fi
retry_gcloud_iam gcloud storage buckets update "gs://${STATE_BUCKET}" \
  --project="$PROJECT_ID" \
  --versioning \
  --quiet

# --- PF4: Ensure Artifact Registry gcr.io repository & Cloud Build staging bucket exist ---
echo "📦 [PF4] Ensuring Artifact Registry 'gcr.io' Docker repository and Cloud Build staging bucket exist..."
if ! gcloud artifacts repositories describe "gcr.io" --location="us" --project="$PROJECT_ID" >/dev/null 2>&1; then
  retry_gcloud_iam gcloud artifacts repositories create "gcr.io" \
    --repository-format=docker \
    --location="us" \
    --description="Container Registry compatibility repository for gcr.io/${PROJECT_ID}" \
    --project="$PROJECT_ID" \
    --quiet
fi

CB_BUCKET="${PROJECT_ID}_cloudbuild"
if ! gcloud storage buckets describe "gs://${CB_BUCKET}" --project="$PROJECT_ID" >/dev/null 2>&1; then
  retry_gcloud_iam gcloud storage buckets create "gs://${CB_BUCKET}" \
    --project="$PROJECT_ID" \
    --location="$REGION" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet
fi

# --- PF3: Pre-create Cloud Build SA, KMS binauthz-attestor key, and BinAuthz attestor ---
echo "🔐 [PF3] Ensuring dedicated Cloud Build service account '${CB_SA_EMAIL}' exists..."
if ! gcloud iam service-accounts describe "$CB_SA_EMAIL" --project="$PROJECT_ID" >/dev/null 2>&1; then
  retry_gcloud_iam gcloud iam service-accounts create "$CB_SA_NAME" \
    --project="$PROJECT_ID" \
    --display-name="CAGE Cloud Build Service Account (${ENV})" \
    --description="Dedicated least-privilege Cloud Build identity for building, pushing, and attesting container images with the binauthz-attestor KMS key (SI-7 / CM-7 / AC-6 / POAM-2026-083)." \
    --quiet
fi

for role in \
  "roles/logging.logWriter" \
  "roles/artifactregistry.writer" \
  "roles/containeranalysis.occurrences.editor"; do
  retry_gcloud_iam gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${CB_SA_EMAIL}" \
    --role="$role" \
    --condition=None \
    --quiet >/dev/null
done

retry_gcloud_iam gcloud storage buckets add-iam-policy-binding "gs://${CB_BUCKET}" \
  --member="serviceAccount:${CB_SA_EMAIL}" \
  --role="roles/storage.objectViewer" \
  --quiet >/dev/null

echo "🔑 [PF3] Ensuring KMS KeyRing '${SIGNING_KEYRING}' and asymmetric key 'binauthz-attestor' exist..."
if ! gcloud kms keyrings describe "$SIGNING_KEYRING" --location="$REGION" --project="$PROJECT_ID" >/dev/null 2>&1; then
  retry_gcloud_iam gcloud kms keyrings create "$SIGNING_KEYRING" \
    --location="$REGION" \
    --project="$PROJECT_ID" \
    --quiet
fi

if ! gcloud kms keys describe "binauthz-attestor" \
  --keyring="$SIGNING_KEYRING" \
  --location="$REGION" \
  --project="$PROJECT_ID" >/dev/null 2>&1; then
  retry_gcloud_iam gcloud kms keys create "binauthz-attestor" \
    --keyring="$SIGNING_KEYRING" \
    --location="$REGION" \
    --project="$PROJECT_ID" \
    --purpose="asymmetric-signing" \
    --default-algorithm="ec-sign-p256-sha256" \
    --protection-level="$KMS_PROTECTION_LEVEL" \
    --labels="managed-by=terraform,component=cage-binauthz,environment=${ENV},nist-control=sa-10-si-7,poam=poam-2026-079,cage-key-purpose=asymmetric-signing,cage-signer=cloudbuild" \
    --quiet
fi

for kms_role in \
  "roles/cloudkms.signer" \
  "roles/cloudkms.publicKeyViewer" \
  "roles/cloudkms.viewer"; do
  retry_gcloud_iam gcloud kms keys add-iam-policy-binding "binauthz-attestor" \
    --keyring="$SIGNING_KEYRING" \
    --location="$REGION" \
    --project="$PROJECT_ID" \
    --member="serviceAccount:${CB_SA_EMAIL}" \
    --role="$kms_role" \
    --quiet >/dev/null
done

if [[ "$ENABLE_BINAUTHZ" == "true" ]]; then
  echo "🛡️  [PF3] Ensuring Container Analysis note '${NOTE_ID}' and Binary Authorization attestor '${ATTESTOR_ID}' exist..."
  ACCESS_TOKEN="$(gcloud auth print-access-token 2>/dev/null || true)"
  if [[ -n "$ACCESS_TOKEN" ]]; then
    NOTE_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' \
      -H "Authorization: Bearer ${ACCESS_TOKEN}" \
      "https://containeranalysis.googleapis.com/v1/projects/${PROJECT_ID}/notes/${NOTE_ID}" || echo "000")"
    if [[ "$NOTE_STATUS" != "200" ]]; then
      retry_gcloud_iam curl -sS -f -X POST \
        -H "Authorization: Bearer ${ACCESS_TOKEN}" \
        -H "Content-Type: application/json" \
        "https://containeranalysis.googleapis.com/v1/projects/${PROJECT_ID}/notes?noteId=${NOTE_ID}" \
        -d "{\"name\":\"projects/${PROJECT_ID}/notes/${NOTE_ID}\",\"attestation\":{\"hint\":{\"humanReadableName\":\"CAGE Cloud Build Attestor (${ENV})\"}}}" >/dev/null
    fi
    retry_gcloud_iam curl -sS -f -X POST \
      -H "Authorization: Bearer ${ACCESS_TOKEN}" \
      -H "Content-Type: application/json" \
      "https://containeranalysis.googleapis.com/v1/projects/${PROJECT_ID}/notes/${NOTE_ID}:setIamPolicy" \
      -d "{\"policy\":{\"bindings\":[{\"role\":\"roles/containeranalysis.notes.attacher\",\"members\":[\"serviceAccount:${CB_SA_EMAIL}\"]},{\"role\":\"roles/containeranalysis.notes.occurrences.viewer\",\"members\":[\"serviceAccount:${CB_SA_EMAIL}\"]}]}}" >/dev/null
  fi

  if ! gcloud container binauthz attestors describe "$ATTESTOR_ID" --project="$PROJECT_ID" >/dev/null 2>&1; then
    retry_gcloud_iam gcloud container binauthz attestors create "$ATTESTOR_ID" \
      --project="$PROJECT_ID" \
      --attestation-authority-note="$NOTE_ID" \
      --attestation-authority-note-project="$PROJECT_ID" \
      --quiet
  fi

  EXISTING_KEYS="$(gcloud container binauthz attestors describe "$ATTESTOR_ID" \
    --project="$PROJECT_ID" \
    --format='value(userOwnedGrafeasNote.publicKeys.id)' 2>/dev/null || true)"
  if [[ "$EXISTING_KEYS" != *"binauthz-attestor/cryptoKeyVersions/1"* ]]; then
    retry_gcloud_iam gcloud container binauthz attestors public-keys add \
      --attestor="$ATTESTOR_ID" \
      --project="$PROJECT_ID" \
      --keyversion-project="$PROJECT_ID" \
      --keyversion-location="$REGION" \
      --keyversion-keyring="$SIGNING_KEYRING" \
      --keyversion-key="binauthz-attestor" \
      --keyversion="1" \
      --quiet
  fi

  retry_gcloud_iam gcloud container binauthz attestors add-iam-policy-binding \
    "projects/${PROJECT_ID}/attestors/${ATTESTOR_ID}" \
    --member="serviceAccount:${CB_SA_EMAIL}" \
    --role="roles/binaryauthorization.attestorsViewer" \
    --quiet >/dev/null
fi

if [[ "$BOOTSTRAP_ALERTS" == "true" ]]; then
  ALERT_TOPIC_NAME="cage-${ENV}-alerts"
  ALERT_SUB_NAME="cage-${ENV}-alerts-verify"
  ALERT_CHANNEL_NAME="cage-${ENV}-alerts-pubsub"
  echo "📣 [POAM-2026-230] Ensuring Pub/Sub alert topic '${ALERT_TOPIC_NAME}' and Monitoring channel '${ALERT_CHANNEL_NAME}' exist..."
  if ! gcloud pubsub topics describe "$ALERT_TOPIC_NAME" --project="$PROJECT_ID" >/dev/null 2>&1; then
    retry_gcloud_iam gcloud pubsub topics create "$ALERT_TOPIC_NAME" --project="$PROJECT_ID" --quiet >/dev/null
  fi
  if ! gcloud pubsub subscriptions describe "$ALERT_SUB_NAME" --project="$PROJECT_ID" >/dev/null 2>&1; then
    retry_gcloud_iam gcloud pubsub subscriptions create "$ALERT_SUB_NAME" \
      --topic="$ALERT_TOPIC_NAME" \
      --project="$PROJECT_ID" \
      --quiet >/dev/null
  fi
  EXISTING_ALERT_CHANNEL="$(gcloud beta monitoring channels list \
    --project="$PROJECT_ID" \
    --filter="displayName=\"${ALERT_CHANNEL_NAME}\" AND type=\"pubsub\"" \
    --format='value(name)' 2>/dev/null | head -n 1 || true)"
  if [[ -z "$EXISTING_ALERT_CHANNEL" ]]; then
    retry_gcloud_iam gcloud beta monitoring channels create \
      --project="$PROJECT_ID" \
      --display-name="$ALERT_CHANNEL_NAME" \
      --type=pubsub \
      --channel-labels="topic=projects/${PROJECT_ID}/topics/${ALERT_TOPIC_NAME}" \
      --quiet >/dev/null
  fi
fi

# --- PF10 / EF7c: Ensure deployer SA has publicKeyViewer and consumerNetworkAdmin ---
if [[ -z "$DEPLOYER_SA" ]]; then
  ACTIVE_ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
  if [[ "$ACTIVE_ACCOUNT" == *.gserviceaccount.com ]]; then
    DEPLOYER_SA="$ACTIVE_ACCOUNT"
  fi
fi

if [[ -n "$DEPLOYER_SA" ]]; then
  echo "🔑 [PF10] Granting roles/cloudkms.publicKeyViewer to deployer SA '${DEPLOYER_SA}'..."
  retry_gcloud_iam gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${DEPLOYER_SA}" \
    --role="roles/cloudkms.publicKeyViewer" \
    --condition=None \
    --quiet >/dev/null

  echo "🔑 [EF7c] Granting roles/networkconnectivity.consumerNetworkAdmin to deployer SA '${DEPLOYER_SA}'..."
  retry_gcloud_iam gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${DEPLOYER_SA}" \
    --role="roles/networkconnectivity.consumerNetworkAdmin" \
    --condition=None \
    --quiet >/dev/null

  if [[ "$ENV" != "prod" ]]; then
    for cg_role in "roles/gkehub.gatewayAdmin" "roles/gkehub.viewer"; do
      echo "🔑 [POAM-2026-307] Granting ${cg_role} to non-prod deployer SA '${DEPLOYER_SA}'..."
      retry_gcloud_iam gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:${DEPLOYER_SA}" \
        --role="$cg_role" \
        --condition=None \
        --quiet >/dev/null
    done
  fi
fi

echo "✅ GCP project '${PROJECT_ID}' bootstrap complete (env=${ENV}, region=${REGION}, state_bucket=gs://${STATE_BUCKET})."
