# Deployment Decision Record

> **Reference architecture only.** CAGE demonstrates governance patterns for AI systems;
> it is not deployed to production. The decisions below are illustrative patterns for
> adopters, not operational obligations for this repository.

## 1. Executive Summary

This document records key architectural decisions regarding the deployment of the
Cybernetic AI Governance Engine (CAGE). The canonical deployment entry point is
[`deploy_all.sh`](../../deploy_all.sh). Active infrastructure-as-code lives under
[`infra/`](../../infra/); the historical `deployment/terraform/` directory was
removed on 2026-03-15.

---

## 2. Infrastructure Platform

- **Platform:** Kubernetes — GKE on Google Cloud ([`infra/targets/gcp-gke/`](../../infra/targets/gcp-gke/main.tf)) is the sole shipped Kubernetes and Terraform reference deployment target (`POAM-2026-185`; the unvalidated `2bacc478:infra/targets/agnostic/` target was retired). Local and cloud-agnostic development runs via [`docker-compose.yml`](../../docker-compose.yml).
- **Reason:** Required for persistent GPU access (vLLM StatefulSets / Deployments)
  which Cloud Run and GKE Autopilot do not support for large model inference.
- **Regions (reference postures):**

| `CAGE_DEPLOYMENT_REGION` | GCP Region | Compliance Posture |
|--------------------------|------------|--------------------|
| `US_FED` | `us-central1` | ISO 42001 + NIST SP 800-53 |
| `EU_ECB` | `europe-west1` | ISO 42001 + EU AI Act / GDPR / DORA |
| `APAC_MAS` | `asia-southeast1` | ISO 42001 + MAS FEAT / Notice 655 / TRM |

---

## 3. Deployment Entry Point (Updated 2026-03-15)

### Decision: `deploy_all.sh` Replaces `deploy_sw.py`

- **Superseded:** The legacy Python deployer (`deploy_sw.py`, retired before repository consolidation) and `deployment/terraform/` (removed
  2026-03-15) are no longer the deployment entry point.
- **Current entry point:** [`deploy_all.sh`](../../deploy_all.sh) at the
  repository root.

```bash
# Approved commands — see DEPLOYMENT_RULES.md for the full matrix
./deploy_all.sh --target gcp-gke --env staging --var project_id=<PROJECT_ID> --auto-approve
CAGE_DEPLOYMENT_REGION=US_FED ./deploy_all.sh --target gcp-gke --env prod \
  --var-file=infra/targets/gcp-gke/prod.tfvars
```

`deploy_all.sh` performs the following steps in order:
1. Loads `.env` via selective export (H-16 security pattern — no `allexport`)
2. Merges the `.env`-derived `otel_exporter_otlp_headers` into
   gitignored `terraform.auto.tfvars` under [`infra/targets/gcp-gke/`](../../infra/targets/gcp-gke/) via
   [`scripts/gen_tfvars.py`](../../scripts/gen_tfvars.py), keeping every other
   assignment already in that file
3. Runs `terraform init` and `terraform plan` in the target directory
4. Pre-builds all container images via Cloud Build (`scripts/build_images.sh`)
   before `terraform apply` to eliminate race conditions
5. Runs `terraform apply` (Stage 1 cluster foundation first when `module.gke` is absent from state, followed by full Stage 2 apply)
6. Prints `terraform output deployment_summary`

### Terraform State Backends

| Target | Backend | Location |
|--------|---------|----------|
| `gcp-gke` | GCS (declared in `main.tf`; bucket and prefix supplied by `deploy_all.sh`) | `YOUR_PROJECT-tfstate/cage/gcp-gke/<cluster_name>` |

---

## 4. Configuration & Secrets Management (Updated 2026-01-27)

### Decision: No Secrets in `.env` — Kubernetes-Native Injection

- **Problem:** Storing secrets in `.env` files is insecure and hard to rotate.
- **Solution:** A tiered strategy managed by `ConfigManager`
  (`src/governed_financial_advisor/infrastructure/llm/config.py`).

> **ADR:** Google Secret Manager was removed in favour of Kubernetes-native
> secret injection (env vars from `Secret` objects). No runtime dependency on
> `google-cloud-secret-manager`. Secrets are resolved via env var → default
> (two-tier) only.

**Kubernetes `Secret` objects (primary path):**
- Secrets are injected as environment variables via `envFrom` / `secretRef` in
  Deployment manifests.
- Terraform manages `kubernetes_secret` resources in `infra/targets/gcp-gke/`.
- K8s manifests must use `secretKeyRef` / `secretRef` — never `value: <secret>`.

**Local / OSS development:**
- `.env` files are supported locally and for OSS deployments.
- `deploy_all.sh` reads `.env` via `_read_env_var()` (H-16: no `allexport`)
  and maps values selectively to `TF_VAR_*` names.

---

## 5. Compute Decisions

- **vLLM split architecture:**
  - `vllm-inference` (`vllm-service`): Fast path — `Qwen/Qwen2.5-7B-Instruct`
    on NVIDIA L4 Spot GPU nodes
  - `vllm-reasoning`: Reasoning plane — `casperhansen/deepseek-r1-distill-qwen-14b-awq`
    on NVIDIA L4 Spot GPU nodes
- **GPU node selection:** Uses the portable NVIDIA device plugin label
  `nvidia.com/gpu.product: NVIDIA-L4` (ADR-002), not the GKE-proprietary
  `cloud.google.com/gke-accelerator`.
- **Gateway:** FastAPI/gRPC service (port 8080 HTTP, 50051 gRPC). Not yet
  horizontally scalable: MCP SSE sessions, quarantine records and NeMo
  refinement proposals are pod-local. It runs a fixed replica count,
  `replicas = var.enable_high_availability ? 2 : 1` in
  [`infra/targets/gcp-gke/main.tf`](../../infra/targets/gcp-gke/main.tf),
  and has no autoscaler. With two replicas (the HA posture) an MCP
  session's SSE stream and its POSTs can land on different pods, so HA
  shares this limitation until the gateway is stateless. Autoscaling will
  then key on in-flight requests or event-loop lag, not CPU.

### Port-forward Map (Dev)

The [`scripts/port_forward_dev.sh`](../../scripts/port_forward_dev.sh) script
establishes auto-reconnecting port-forwards for all services. Default namespace:
`governance-stack` (override via `K8S_NAMESPACE` in `.env`).

| Service | Local port | Remote port |
|---------|-----------|-------------|
| OPA | 8181 | 8181 |
| Langfuse API | 3001 | 3000 |
| Langfuse UI | 3000 | 3000 |
| vLLM fast (primary) | 8001 | 8000 |
| vLLM fast (alt) | 18081 | 8000 |
| vLLM reasoning (primary) | 8000 | 8000 |
| vLLM reasoning (alt) | 18082 | 8000 |
| Gateway | 8080 | 8080 |
| Governed FA backend | 18080 | 80 |
| Redis | 6379 | 6379 |
| Compliance bridge | 3002 | 80 |

---

## 6. Observability Deployment (Updated 2026-05-31)

### Decision: Custom GKE Deployment over Official Langfuse Terraform Module

- **Against** using the generic Langfuse Terraform module (which provisions a
  dedicated GKE cluster, Cloud SQL, and Redis).
- **Reason:**
  - Co-locating Langfuse within the `governance-stack` namespace eliminates
    cross-cluster latency and GCP egress fees.
  - The standalone OpenTelemetry Collector sidecar was **deprecated 2026-05-31**.
    Telemetry now flows directly from the governed-advisor and gateway to
    Langfuse's native OTLP ingestion endpoint:
    `http://langfuse-web:3000/api/public/otel/v1/traces`
  - Unified `deploy_all.sh` pipeline orchestrates Langfuse alongside the
    inference stack.

---

## ADR-001: Replace GCS Fuse CSI with MinIO Tensorizer for vLLM Weight Streaming

**Date:** 2026-03-03  
**Status:** Accepted

**Context:** vLLM deployments previously mounted GCS buckets via the GCS Fuse
CSI driver (`gcsfuse.csi.storage.gke.io`), a GKE-proprietary extension requiring
the GCFS sidecar injector (`gke-gcsfuse/volumes: "true"` pod annotation). This
created a hard dependency on GKE and GCS-native APIs.

**Decision:** Replace GCS Fuse CSI with vLLM's native `--load-format tensorizer`
pointed at MinIO (in-cluster S3-compatible store, `governance-stack` namespace; superseded on `gcp-gke` by GCS `runai_streamer` in `infra/modules/vllm_inference/main.tf`).
A one-time GPU Job (`de5534ac:deployment/k8s/tensorize-job.yaml`, retired with `deployment/k8s/`)
serialises HuggingFace weights to TensorSerializer format and uploads them to the
MinIO `vllm-models` bucket.

```bash
# Historical one-time tensorization (de5534ac:deployment/k8s/tensorize-job.yaml, retired)
# Active gcp-gke target streams directly from gs:// via runai_streamer
kubectl wait --for=condition=complete job/tensorize-weights \
  --timeout=30m -n governance-stack
```

**Consequences:**
- Cloud-agnostic: works on EKS, AKS, bare-metal, or any Kubernetes distribution
- No GKE-proprietary CSI driver or GCFS sidecar injector required
- One-time tensorization step per model
- Cold-start time ~60–90 s vs ~20 min for a full HuggingFace download
- MinIO must be operational before vLLM pods start

> **Note:** GCS (`gs://`) is the **primary** model artifact store for initial
> upload. See ``deployment/scripts/upload_to_gcs.py``
> for artifact upload. MinIO is used for in-cluster vLLM streaming and
> Langfuse event storage.

---

## ADR-002: Portability Improvements (Gateway & Node Selectors)

**Date:** 2026-03-03  
**Status:** Accepted

**Context:** GKE-specific primitives in infrastructure manifests prevented
portability across cloud providers.

**Decision:** Replace proprietary extensions with portable equivalents:

- `gke-l7-gxlb` GatewayClass → `nginx`
  (`de5534ac:deployment/k8s/inference-gateway/gateway.yaml`, retired with `deployment/k8s/`)
- `kubernetes.io/ingress.class: gce` → `nginx` in AgentSight ingress
- `cloud.google.com/gke-accelerator: nvidia-l4` node selectors →
  `nvidia.com/gpu.product: NVIDIA-L4` across all vLLM manifests
- `deployment/terraform/` removed 2026-03-15; active IaC is
  `infra/targets/gcp-gke/`

**Consequences:**
- Inference gateway and AgentSight ingress are portable across any Kubernetes
  distribution with nginx
- GPU node selection uses the standard NVIDIA device plugin label
- Gateway API CRDs must be installed out-of-band via Helm
  (`kubernetes/ingress-nginx` chart)

---

## ADR-003: Region-Gated Compliance Hardening via `CAGE_DEPLOYMENT_REGION`

> **Amended by ADR-005 (2026-10-28):** the jurisdiction is read from the
> profile's `cage_deployment_region`; `CAGE_DEPLOYMENT_REGION` is the fallback.
>
> **Amended by POAM-2026-181 and POAM-2026-130 (2026-11-03):** there is no
> NIST-specific hardening for this gate to withhold. All three jurisdiction
> flags (`enable_nist_compliance`, `enable_eu_ecb_compliance`,
> `enable_apac_mas_compliance`) and `any_compliance_active` have been removed.
> The control-plane and POAM-019 guards, the cluster allowlist, PITR, retention
> lock, governance AOF, and the NeMo securityContext follow
> `local.enforcing_posture` (`environment == "prod" || environment == "staging" || var.enforce_in_dev`),
> and `deploy_all.sh` no longer injects `enable_nist_compliance`. The context
> and decision below are kept as recorded.

**Date:** 2026-04-01  
**Status:** Accepted

**Context:** `enable_nist_compliance` was previously activated by `--env prod`
alone, causing EU_ECB and APAC_MAS prod deployments to incorrectly activate
NIST SP 800-53 hardening (SC-7, AC-3, deletion protection, Redis replication).

**Decision (DEP-01/R-2):** Gate `enable_nist_compliance=true` on
`CAGE_DEPLOYMENT_REGION == "US_FED"` in `deploy_all.sh`. ISO 42001 baseline
hardening is always active in prod regardless of region; NIST-specific
infrastructure hardening is US_FED only.

```bash
# US_FED prod — ISO 42001 + NIST SP 800-53
CAGE_DEPLOYMENT_REGION=US_FED ./deploy_all.sh --target gcp-gke --env prod \
  --var-file=infra/targets/gcp-gke/prod.tfvars

# EU_ECB prod — ISO 42001 + EU AI Act / GDPR / DORA (no NIST hardening)
CAGE_DEPLOYMENT_REGION=EU_ECB ./deploy_all.sh --target gcp-gke --env prod \
  --var-file=infra/targets/gcp-gke/eu-prod.tfvars
```

**Consequences:**
- `TF_VAR_cage_deployment_region` is derived from `CAGE_DEPLOYMENT_REGION` via
  `.env` / `_read_env_var()` (DEP-02 / DEP-22)
- `staging` environment provisioned 2026-08-29 (POAM-024 closed) — ephemeral
  pre-production validation tier with full security posture at dev-scale cost

---

## ADR-004: Decouple Security Posture from High Availability

**Date:** 2026-08-29
**Status:** Accepted

**Context:** `enable_nist_compliance` was overloaded — controlling both
security controls (Binary Authorization, audit logging, CMEK) and redundancy
(replica counts, PDBs, Redis replication, resource limits). This prevented
testing full security posture at dev-scale cost, blocking POAM-024 (ISO 42001
§A.5.3 pre-production validation).

**Problem:**
- No Lula validation file asserts on replica counts (searched all 31 gates).
- Full security posture is provable at 1-replica scale.
- Dev cannot test production-equivalent security without production-scale spend.

**Decision:** Introduce two independent flags:

1. **`enable_high_availability`** (new) — controls redundancy:
   - Gateway, Advisor, OPA, NeMo, Langfuse, compliance bridge replica counts
   - PodDisruptionBudgets (min_available)
   - Redis architecture (`replication` vs `standalone`) and replica_count
   - Resource limits (CPU/memory) for prod-scale workloads
   - Defaults to `false`

2. **`enable_deletion_protection`** (new) — controls GKE cluster lifecycle:
   - Detached from `enable_nist_compliance`
   - Allows ephemeral staging to be destroyed
   - Defaults to `false`

3. **`enable_nist_compliance`** (unchanged) — still controls security posture:
   - Binary Authorization, audit logging, CMEK, PSS restricted
   - Langfuse project isolation (POAM-019 precondition)
   - Compliance bridge activation
   - No longer controls redundancy or deletion protection

**Implementation:**
- All prod tfvars: `enable_high_availability=true`, `enable_deletion_protection=true`
- All dev tfvars: `enable_high_availability=false`, `enable_deletion_protection=false`
- Staging tfvars: `enable_high_availability=false`, `enable_deletion_protection=false`,
  but full security flags enabled (Binary Authorization, audit, CMEK, PSS)
- Zero-diff terraform plan on existing dev/prod — refactor is behavior-preserving

**Staging Tier (POAM-024 Closure):**
- **Environment**: `staging.tfvars` — ephemeral pre-production validation tier
- **Lifecycle**: Provision → Validate (Lula + posture tests) → Destroy
- **Cost**: ~$2-4 per cycle (20-30 min runtime, sub-hour usage)
- **Hardware**: Dev-scale (e2-standard-4, pd-standard, GPU scale-to-zero)
- **Security**: Full prod posture (enable_nist_compliance=true for US_FED)
- **HA**: Decoupled (1 replica per service, no PDBs, standalone Redis)
- **Automation**: `scripts/staging_lifecycle.sh` (6-phase workflow)

**Validation:**
- Terraform plan against existing dev: zero infrastructure diff (validated 2026-08-29)
- All 31 Lula gates target cluster-scoped controls, not replica topology
- Staging proves ISO 42001 §A.5.3 CA-2 pre-production validation requirement

**Consequences:**
- Three-tier promotion path: dev → staging → prod
- Staging validates security posture at dev-scale cost before prod deploy
- `enable_nist_compliance` no longer implies high availability
- Prod retains exact same behavior (`enable_high_availability=true` by construction)
- Dev gains explicit HA control (currently false, can be overridden for testing)

---

## ADR-005: Profiles Define Posture

> **Amended by POAM-2026-130 (2026-11-03):** `enable_nist_compliance` has been
> removed, so `deploy_all.sh` no longer injects it. Reading the tier and
> jurisdiction from the effective inputs (`profile` + `--var-file` + `--var`)
> remains in place for the tier banner and `TF_VAR_cage_deployment_region`.

**Date:** 2026-10-28
**Status:** Accepted

**Context:** `deploy_all.sh` chose the banner and `enable_nist_compliance` from
the `--env` *name* (`prod`, `staging`, anything else treated as dev) and the
jurisdiction from `CAGE_DEPLOYMENT_REGION`. Terraform applied the profile file's
own `environment` and `cage_deployment_region`, because a `-var-file` value
overrides `TF_VAR_*`. The two could disagree: `--env staging` without
`CAGE_DEPLOYMENT_REGION` skipped NIST hardening although `staging.tfvars`
declares `US_FED`, and `--env eu-prod` printed "DEV MODE" for a production
profile.

**Decision:** `deploy_all.sh` reads the tier and jurisdiction from the effective
terraform inputs: the profile plus `--var-file` / `--var`, last value wins.
`CAGE_DEPLOYMENT_REGION` is a fallback when no profile sets a jurisdiction, and
is ignored with a warning when it disagrees. The NIST gate is unchanged from
ADR-003 (prod or staging tier, `US_FED`). The flag is injected ahead of the
profile, so an explicit `enable_nist_compliance` in a profile still wins.

**Consequences:** the banner and the NIST flag describe what terraform applies.
The documented commands, including the regional overlays on `--env prod`, are
unchanged. `tests/test_gke_state_isolation.py` pins the behaviour.
