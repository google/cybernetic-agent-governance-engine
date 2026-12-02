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

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
NAMESPACE="governance-stack"
PROJECT=""

# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --namespace)
      NAMESPACE="$2"
      shift 2
      ;;
    --project)
      PROJECT="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--namespace <ns>] [--project <project>]" >&2
      exit 1
      ;;
  esac
done

# Auto-detect project if not provided
if [[ -z "$PROJECT" ]]; then
  PROJECT=$(gcloud config get-value project 2>/dev/null || echo "")
  if [[ -z "$PROJECT" ]]; then
    echo "❌ Cannot determine GCP project. Set --project or configure gcloud." >&2
    exit 1
  fi
fi

echo "🔍 CAGE Deployment Verification"
echo "   Namespace : $NAMESPACE"
echo "   Project   : $PROJECT"
echo ""

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------
FAIL_COUNT=0
WARN_COUNT=0
RESULTS=()

record() {
  local status="$1"  # OK | WARN | FAIL
  local label="$2"
  local detail="$3"
  case "$status" in
    OK)   RESULTS+=("✅  $label — $detail") ;;
    WARN) RESULTS+=("⚠️   $label — $detail"); ((WARN_COUNT++)) || true ;;
    FAIL) RESULTS+=("❌  $label — $detail"); ((FAIL_COUNT++)) || true ;;
  esac
}

# ---------------------------------------------------------------------------
# Helper: get running image for a deployment
# ---------------------------------------------------------------------------
get_image() {
  local deployment="$1"
  kubectl get deployment "$deployment" \
    -n "$NAMESPACE" \
    -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || echo ""
}

# ---------------------------------------------------------------------------
# Helper: get latest Cloud Build image digest for a given image name
# ---------------------------------------------------------------------------
get_latest_build_digest() {
  local image_name="$1"
  local builds_json
  # Cloud Build `images` holds `:short_sha` tags, not `@sha256:` digests;
  # pushed digests live under `results.images[].digest`.
  builds_json=$(gcloud builds list \
    --project="$PROJECT" \
    --filter="status=SUCCESS" \
    --limit=50 \
    --format="json(createTime,results.images)" 2>/dev/null || echo "[]")

  python3 - "$image_name" "$builds_json" <<'PY'
import json
import sys

target = sys.argv[1]
raw = sys.argv[2].strip() or "[]"
try:
    builds = json.loads(raw)
except json.JSONDecodeError:
    builds = []

builds.sort(key=lambda b: str(b.get("createTime", "")), reverse=True)
for build in builds:
    images = (build.get("results") or {}).get("images") or []
    for img in images:
        name = str(img.get("name", ""))
        base = name.split("@", 1)[0].rsplit(":", 1)[0]
        digest = str(img.get("digest", ""))
        if base == target and digest.startswith("sha256:"):
            print(digest)
            sys.exit(0)
PY
}

# ---------------------------------------------------------------------------
# Check 1: Core deployment images
# ---------------------------------------------------------------------------
CORE_DEPLOYMENTS=("gateway" "compliance-bridge" "governed-financial-advisor")

for deployment in "${CORE_DEPLOYMENTS[@]}"; do
  image=$(get_image "$deployment")

  if [[ -z "$image" ]]; then
    if [[ "$deployment" == "governed-financial-advisor" ]] \
      && [[ -z "$(get_image "vllm-service")" ]] \
      && [[ -z "$(get_image "vllm-reasoning")" ]]; then
      record OK "Image check: $deployment" "not deployed (inference_backend=none)"
      continue
    fi
    record FAIL "Image check: $deployment" "deployment not found in namespace $NAMESPACE"
    continue
  fi

  echo "  📦 $deployment → $image"

  # Check for :latest tag
  if [[ "$image" == *":latest" ]]; then
    record WARN "Image check: $deployment" \
      "image uses :latest tag — digest comparison not possible for :latest"
    continue
  fi

  # Check for SHA digest in image reference
  if [[ "$image" == *"@sha256:"* ]]; then
    running_digest="${image##*@}"
    image_name="${image%%@*}"

    latest_digest=$(get_latest_build_digest "$image_name")

    if [[ -z "$latest_digest" ]]; then
      record WARN "Image check: $deployment" \
        "running digest $running_digest — no Cloud Build result found for comparison"
    elif [[ "$running_digest" == "$latest_digest" ]] || [[ "$image" == *"$latest_digest"* ]]; then
      record OK "Image check: $deployment" \
        "digest matches latest Cloud Build ($running_digest)"
    else
      record FAIL "Image check: $deployment" \
        "digest mismatch — running: $running_digest, latest build: $latest_digest"
    fi
  else
    # Tagged image without digest — warn that digest comparison is not possible
    record WARN "Image check: $deployment" \
      "image uses a mutable tag without SHA digest — cannot verify against Cloud Build"
  fi
done

echo ""

# ---------------------------------------------------------------------------
# Check 2: reconciler KMS key configured (secret or gateway env var)
# ---------------------------------------------------------------------------
echo "  🔑 Checking reconciler KMS key configuration..."

kms_key_val=$(kubectl get secret reconciliation-worker-secrets \
  -n "$NAMESPACE" \
  -o jsonpath='{.data.reconciler-kms-key}' 2>/dev/null | base64 -d 2>/dev/null || echo "")

if [[ -z "$kms_key_val" ]]; then
  kms_key_val=$(kubectl get deployment gateway \
    -n "$NAMESPACE" \
    -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="RECONCILER_KMS_KEY")].value}' 2>/dev/null || echo "")
fi

if [[ -z "$kms_key_val" ]]; then
  record FAIL "Config: reconciler-kms-key" \
    "key missing in reconciliation-worker-secrets and deploy/gateway RECONCILER_KMS_KEY"
else
  # Mask the value before logging (secret hygiene)
  masked="${kms_key_val:0:4}****"
  record OK "Config: reconciler-kms-key" "key present (value: $masked)"
fi

echo ""

# ---------------------------------------------------------------------------
# Check 3: reconciliation-worker Deployment has a ready replica
# ---------------------------------------------------------------------------
echo "  ⏰ Checking reconciliation-worker Deployment readiness..."

ready_replicas=$(kubectl get deployment reconciliation-worker \
  -n "$NAMESPACE" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true)
ready_replicas="${ready_replicas:-0}"

if [[ "$ready_replicas" -eq 0 ]]; then
  record WARN "Deployment: reconciliation-worker" \
    "no ready replica yet — may be expected on first deploy"
else
  record OK "Deployment: reconciliation-worker" \
    "$ready_replicas ready replica(s)"
fi

echo ""

# ---------------------------------------------------------------------------
# Summary table
# ---------------------------------------------------------------------------
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  CAGE Deployment Verification — Summary"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
for result in "${RESULTS[@]}"; do
  echo "  $result"
done
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

if [[ "$FAIL_COUNT" -gt 0 ]]; then
  echo "❌ Verification FAILED ($FAIL_COUNT failure(s), $WARN_COUNT warning(s))"
  exit 1
elif [[ "$WARN_COUNT" -gt 0 ]]; then
  echo "⚠️  Verification PASSED with $WARN_COUNT warning(s) — review above"
  exit 0
else
  echo "✅ Verification PASSED — all checks OK"
  exit 0
fi
