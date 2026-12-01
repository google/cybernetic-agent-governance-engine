# CAGE Deployment Rules & Best Practices

> **Reference architecture only.** CAGE demonstrates governance patterns for AI systems;
> it is not deployed to production. The deployment rules below are **illustrative**
> patterns for adopters.

> **Critical Policy:** This document defines mandatory deployment rules that all
> contributors (human and AI agent) must follow. The canonical source for the
> summary of these rules is [`AGENTS.md`](../../AGENTS.md) §Deployment Rules.

---

## 🚨 GKE Deployment Policy — Cloud Build Mandatory

**When deploying to Google Kubernetes Engine (GKE), you MUST use Cloud Build.
Local `docker build` is prohibited for GKE-targeted images.**

### Why This Matters

| Issue | Local Docker Build | Cloud Build |
|-------|-------------------|-------------|
| **Platform consistency** | ❌ May produce ARM64 on M-series Macs; GKE nodes run AMD64 | ✅ Always AMD64 |
| **Build reproducibility** | ❌ Depends on local environment | ✅ Controlled environment |
| **Security scanning** | ❌ Manual/optional | ✅ Integrated via Cloud Logging |
| **Audit trail** | ❌ No automated logs | ✅ Full build provenance in GCP |
| **Team collaboration** | ❌ "Works on my machine" | ✅ Consistent across developers |

---

## 🌐 DNS & Custom Domain Lifecycle Separation (Architecture Invariant)

When provisioning custom domains and external load balancers across any deployment target:

- **Decoupled Zone Lifecycle**: DNS managed zones must be treated as foundational, persistent infrastructure managed independently from ephemeral application stacks. Never provision or destroy the parent managed zone within ephemeral application lifecycles.
- **Subdomain Takeover Prevention**: Deleting a managed zone while upstream parent delegations exist creates an orphaned zone vulnerability. Workload Terraform modules must only manage record sets (`A` / `AAAA` records), leaving the parent zone intact during teardown.
- **Sandbox & Staging Environments**: When deploying to managed cloud sandbox environments, configure upstream NS delegation against a persistent Cloud DNS managed zone before provisioning ingress certificates.

---

## Deployment Entry Point

All deployments are driven by [`deploy_all.sh`](../../deploy_all.sh) at the
repository root. Direct use of `terraform apply` or `gcloud builds submit` is
supported for advanced scenarios but `deploy_all.sh` is the approved entry point
for end-to-end deployment.

### ✅ Approved Methods for GKE

```bash
# Full deployment to GKE staging (the maintained GKE profile)
./deploy_all.sh --target gcp-gke --env staging --var project_id=<PROJECT_ID> --auto-approve

# Full deployment to GKE staging (background — survives terminal closure)
make deploy-bg TARGET=gcp-gke ENV=staging EXTRA_ARGS="--var project_id=<PROJECT_ID> --auto-approve"

# Direct Cloud Build submit (single service via generic template + dedicated SA)
gcloud builds submit \
  --config deployment/docker/cloudbuild.image.yaml \
  --service-account="projects/<PROJECT_ID>/serviceAccounts/cage-cloudbuild-staging@<PROJECT_ID>.iam.gserviceaccount.com" \
  --substitutions="_IMAGE_NAME=gateway,_DOCKERFILE=src/gateway/Dockerfile,_SHORT_SHA=$(git rev-parse --short HEAD)" .
```

### ❌ Prohibited for GKE

```bash
# NEVER — architecture mismatch crashes GKE pods
docker build -t gcr.io/PROJECT/image:tag .
docker push gcr.io/PROJECT/image:tag
kubectl apply -f deployment.yaml   # without a preceding Cloud Build step

# NEVER
docker-compose build && docker-compose push
--platform linux/amd64   # local/BuildKit cross-compilation
```

---

## `deploy_all.sh` Options

```
Usage: ./deploy_all.sh --target TARGET --env ENV [OPTIONS]

Targets:
  gcp-gke      Provision and deploy to Google Cloud GKE cluster

Environments:
  dev          Development (fast iteration, reduced security posture)
  staging      Staging (full security posture at 1-replica scale)
  prod         Production (ISO 42001 baseline hardening; jurisdiction-specific
               posture controlled by CAGE_DEPLOYMENT_REGION)

Options:
  --auto-approve          Skip Terraform confirmation prompts
  --var-file=PATH         Additional .tfvars file (e.g. prod.tfvars)
  --skip-build            Skip container image builds (Cloud Build step)
  --var KEY=VALUE         Override any Terraform variable
```

### `staging` environment

**Status**: Provisioned (POAM-024 closed 2026-08-29)

The `staging` environment is an ephemeral pre-production validation tier that
proves full security posture at dev-scale cost:

- **Purpose**: Validate all Lula gates, region postures, and cluster-scoped
  controls (Binary Authorization, PSS, CMEK, audit logs) at 1-replica scale
  before promoting to production.
- **Cost**: ~$2-4 per validation cycle (20-30 minutes runtime, sub-hour usage).
- **Lifecycle**: Provision → Validate → Destroy (automated via `scripts/staging_lifecycle.sh`).
- **Hardware**: Dev-scale (e2-standard-4 nodes, pd-standard disks, GPU scale-to-zero).
- **Security**: Full prod posture (`local.enforcing_posture` via `environment = "staging"`,
  Binary Authorization, audit logging, CMEK, PSS restricted, scoped authorized_networks).
- **HA**: Decoupled (`enable_high_availability=false`, 1 replica per service).
- **Deletion protection**: Disabled (`enable_deletion_protection=false`, allows teardown).

**Deployment** (project from `GOOGLE_CLOUD_PROJECT` in `.env`, or `--var project_id=<PROJECT_ID>`):
```bash
# Automated lifecycle (recommended)
./scripts/staging_lifecycle.sh

# Manual deployment: builds the images staging deploys, renders their digests, then plans
./deploy_all.sh --target gcp-gke --env staging --auto-approve

# Manual teardown: the same inputs as the plan, including the rendered digests file
cd infra/targets/gcp-gke
terraform destroy -var-file=staging.tfvars \
  -var-file=image_digests.<short_sha>.tfvars.json -var project_id=<PROJECT_ID> -auto-approve
```

`staging.tfvars` sets `environment = "staging"` (`local.enforcing_posture = true`), so a direct `terraform`
run with it plans the same compliance posture as `deploy_all.sh`. A direct `plan` or
`apply` stops unless you supply `authorized_networks` and distinct
`langfuse_compliance_*` keys (`POAM-2026-174`, `POAM-2026-126`, `POAM-019`). The
teardown above needs neither: those checks are resource preconditions, which
Terraform reports only as warnings while refreshing for a destroy. Because
`module.gke` declares `depends_on` on `terraform_data.control_plane_access_guard`
(and `terraform_data.enforcing_cluster_controls_guard`) and `module.app_secrets`
declares `depends_on` on `terraform_data.poam_019_empty_key_guard` and
`terraform_data.poam_019_shared_key_guard` in
[`main.tf`](../../infra/targets/gcp-gke/main.tf), targeted plans such as
`-target=module.gke` and `-target=module.app_secrets` still enforce those guards
([`posture_guards.tftest.hcl`](../../infra/targets/gcp-gke/tests/posture_guards.tftest.hcl),
`POAM-2026-180`). The residual lockout risk is supplying a **partial** non-empty
`authorized_networks` list, which satisfies the guard while dropping omitted live
CIDRs on apply.

See [`infra/targets/gcp-gke/staging.tfvars`](../../infra/targets/gcp-gke/staging.tfvars)
for full configuration and [`scripts/staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh)
for automated validation workflow.

#### Langfuse event bucket retention (POAM-2026-159)

The Langfuse event-upload bucket and the evidence WORM bucket take their retention
lock from one pair of locals in [`main.tf`](../../infra/targets/gcp-gke/main.tf),
`local.retention_period_seconds` and `local.retention_locked`, which the tier
(`environment`) selects:

| Tier | Retention period | Locked |
|---|---|---|
| `dev` (the variable default) | 220752000 s (2555 days) | Only while `enforce_in_dev = true` (`eu-dev`, `apac-dev`) |
| `staging` | 86400 s (1 day) | Always |
| `prod` | 220752000 s (2555 days) | Always |

Only the exact tier `staging` gets the short period.
[`retention_posture.tftest.hcl`](../../infra/targets/gcp-gke/tests/retention_posture.tftest.hcl)
plans every committed profile from its file and holds each prod profile to 2555
days. Locking a policy places a Cloud Storage lien on the project, and no object
in either bucket can be deleted before it is a day old.

**One-time migration for a staging project applied before this change.** Its
Langfuse bucket is `google_storage_bucket.langfuse_events`
(`langfuse-events-<project>-<suffix>`), locked at 220752000 s whenever a
compliance flag was set, which `deploy_all.sh` did for US_FED staging. GCS
refuses to shorten a locked retention period, so that bucket can never take the
one-day lock. On the live staging project it was locked on 2026-09-29 and holds
35,639 objects (read-only check, 2026-10-30): **the old bucket and the project's
storage lien stay until at least 2033-09-27**, the lock date plus 2555 days, and
the bucket stays longer if anything was written to it after the lock.

1. Before any teardown, plan and apply once with Terraform 1.7 or later, without
   `--auto-approve` so that `deploy_all.sh` stops for review after the plan:
   `./deploy_all.sh --target gcp-gke --env staging --var project_id=<PROJECT_ID>`.
   The plan shows
   `google_storage_bucket.langfuse_events will no longer be managed by Terraform,
   but will not be destroyed`; a new
   `google_storage_bucket.langfuse_event_upload`
   (`langfuse-event-upload-<project>-<suffix>`, 86400 s, locked); the three
   `google_storage_bucket_iam_member.langfuse_gcs_*` bindings replaced on the new
   bucket; and the Langfuse deployments and application secret updated to the new
   name. If it shows the old bucket destroyed or replaced, do not apply it.
2. Record the old bucket outside Terraform, which no longer tracks it:
   `gcloud storage buckets describe gs://langfuse-events-<project>-<suffix> --format="value(retention_policy)"`.
   Langfuse stops writing to it, and its lifecycle rule moves its objects to the
   ARCHIVE storage class after 365 days.

A destroy plan ignores the `removed` block (verified on Terraform 1.15.8): run
before step 1, it would try to delete the old bucket. The provider refuses to
delete a locked bucket whose objects are still under retention, so no data would
be lost, but the destroy would fail. After step 1, Terraform no longer knows the
old bucket and cannot try to destroy it.

The same apply moves every other deployment made before this change to a new
`langfuse-event-upload-*` bucket and leaves the old one in place. A prod
project's old bucket keeps its events under its 2555-day lock. A `dev` project's
old bucket is unlocked unless `enforce_in_dev = true` (`eu-dev`, `apac-dev`),
and can be removed by hand: `gcloud storage buckets update gs://<old-bucket> --clear-retention-period`,
then `gcloud storage rm --recursive gs://<old-bucket>`.

**Persistent Evidence Custody Domain (`infra/modules/evidence_domain/`, `F-66`, `F-94`, `F-97`) & Bound Genesis Rotation.**
Instead of waiting for a 24-hour staging retention floor or manually deleting WORM objects during workload teardown, long-lived evidence custody is isolated from the ephemeral workload stack:

- The retention-locked WORM evidence bucket (`module.worm_bucket`), the retention-locked Cloud Audit Logs bucket (`audit-logs-worm` in [`infra/modules/evidence_domain/main.tf`](../../infra/modules/evidence_domain/main.tf)), the dedicated 120-day evidence CMEK key (`google_kms_crypto_key.evidence_cmek`, `destroy_scheduled_duration = "10368000s"`), and the content-addressed signing public key (`kid`) manifest (`gs://<evidence-bucket>/trust-anchors/signing-key-manifest-<sha256>.json`, populated from `data.google_kms_crypto_key_version`) reside in the persistent evidence custody boundary (`evidence_project_id = coalesce(var.evidence_project_id, var.project_id)`, e.g. `<PROJECT_ID>-evidence`) with `lifecycle { prevent_destroy = true }`.
- The five signing keys in [`kms_signing.tf`](../../infra/targets/gcp-gke/kms_signing.tf) and the persistent evidence domain (`module.evidence_domain`, `module.worm_bucket`) set `prevent_destroy = true`. Ephemeral workload teardown (`W`, [`scripts/staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh)) detaches persistent KMS and evidence-domain state before destroying the GKE workload stack, and [`scripts/bootstrap_gcp_project.sh`](../../scripts/bootstrap_gcp_project.sh) `--import-state` re-imports surviving custody resources prior to rebuild (or `external_evidence_domain_enabled = true` adopts an external custody root read-only so `sa-cage-deployer` holds zero destroy path per `AU-9(4)`). Never run manual recursive object deletion against WORM evidence or audit-log buckets (`F-66`).
- When a rebuilt workload cluster starts a new Redis evidence stream at sequence `0`, bind its genesis record to the prior chain's last attested head and signed batch attestation in the persistent WORM bucket via `EVIDENCE_PREVIOUS_CHAIN_HEAD_HASH` and `EVIDENCE_PREVIOUS_BATCH_ATTESTATION_DIGEST` (or `EvidenceStreamSink.bind_genesis_rotation`). Both fields are stamped into the `cage-audit/3.0` header before `_link_hash()`, and `CustodyVerifier.verify_all` (`src.compliance_bridge.evidence_verifier.CustodyVerifier`) verifies `BOUND_CHAIN_ROTATION` against both `prior_tail.last_record_hash` and `prior_tail.attestation_sha256` (`F-94`).
- For in-place staging rebuilds where the legacy `2033-09-27` retention-locked `langfuse-events-*` bucket and its `storage.googleapis.com` lien remain in `<PROJECT_ID>`, pass `--allow-legacy-lien-survivor` to [`scripts/staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh) so `PF9` records them as explicit known survivors while still failing closed on any unexpected cluster, Cloud SQL, or workload bucket survivor (`F-95`).

---

## Deployment Target Matrix

> **Jurisdiction prerequisite:** Set `CAGE_DEPLOYMENT_REGION` in `.env` (or as
> an environment variable) before running any `prod` deployment. The script
> propagates it to `TF_VAR_cage_deployment_region`. Every `prod` and `staging`
> tier enforces the full deployment security posture (`local.enforcing_posture`)
> across all jurisdictions (`US_FED`, `EU_ECB`, `APAC_MAS`; POAM-2026-181, POAM-2026-130).

| `CAGE_DEPLOYMENT_REGION` | `--var-file` | GCP region |
|--------------------------|-------------|------------|
| `US_FED` | `infra/targets/gcp-gke/prod.tfvars` | `us-central1` |
| `EU_ECB` | `infra/targets/gcp-gke/eu-prod.tfvars` | `europe-west1` |
| `APAC_MAS` | `infra/targets/gcp-gke/apac-prod.tfvars` | `asia-southeast1` |

| Target | Env | Jurisdiction | Command |
|--------|-----|-------------|---------|
| `gcp-gke` | `prod` | US_FED | `CAGE_DEPLOYMENT_REGION=US_FED ./deploy_all.sh --target gcp-gke --env prod --var-file=infra/targets/gcp-gke/prod.tfvars` |
| `gcp-gke` | `prod` | EU_ECB | `CAGE_DEPLOYMENT_REGION=EU_ECB ./deploy_all.sh --target gcp-gke --env prod --var-file=infra/targets/gcp-gke/eu-prod.tfvars` |
| `gcp-gke` | `prod` | APAC_MAS | `CAGE_DEPLOYMENT_REGION=APAC_MAS ./deploy_all.sh --target gcp-gke --env prod --var-file=infra/targets/gcp-gke/apac-prod.tfvars` |
| `gcp-gke` | `staging` | US_FED (set by `staging.tfvars`) | `./deploy_all.sh --target gcp-gke --env staging --var project_id=<PROJECT_ID> --auto-approve` |

`deploy_all.sh` takes the jurisdiction from the profile's `cage_deployment_region` and ignores a `CAGE_DEPLOYMENT_REGION` that disagrees, with a warning. Staging is therefore US_FED unless a profile says otherwise. Whatever jurisdiction or compliance flag a staging or prod profile selects, including none, its plans keep the control-plane guard, the POAM-019 key guards, the cluster allowlist and Cloud SQL PITR: those follow the tier, and the flags decide only whether a dev plan enforces (POAM-2026-181).

---

## Cloud Build Configuration Files & Attestation Contract

All Cloud Build configs live under `deployment/docker/`.
[`scripts/build_images.sh`](../../scripts/build_images.sh) submits [`deployment/docker/cloudbuild.image.yaml`](../../deployment/docker/cloudbuild.image.yaml) in parallel across `name|dockerfile` pairs (`governed-financial-advisor`, `gateway`, `agentsight-ui`, `compliance-bridge`, `nemo-guardrails`) plus [`deployment/docker/cloudbuild.vllm.yaml`](../../deployment/docker/cloudbuild.vllm.yaml) (`E2_HIGHCPU_32`, 40-minute timeout) under the dedicated least-privilege service account `cage-cloudbuild-<env>@<PROJECT_ID>.iam.gserviceaccount.com` ([`infra/targets/gcp-gke/iam.tf`](../../infra/targets/gcp-gke/iam.tf)).

| Config / Script | Scope | Required Substitutions / Args |
|---------|------------|---------------|
| [`deployment/docker/cloudbuild.image.yaml`](../../deployment/docker/cloudbuild.image.yaml) | Generic build → push → attest template (`gateway`, `governed-financial-advisor`, `compliance-bridge`, `nemo-guardrails`, `agentsight-ui`, `cage-opa`) | `_IMAGE_NAME`, `_DOCKERFILE`, `_SHORT_SHA` (optional: `_ENVIRONMENT=staging`, `_KMS_LOCATION=us-central1`, `_KMS_KEY_VERSION=1`) |
| [`deployment/docker/cloudbuild.vllm.yaml`](../../deployment/docker/cloudbuild.vllm.yaml) | vLLM streamer (`E2_HIGHCPU_32`, `2400s` timeout) | `_SHORT_SHA` (optional: `_ENVIRONMENT`, `_KMS_LOCATION`, `_KMS_KEY_VERSION`) |
| [`deployment/docker/cloudbuild.lula.yaml`](../../deployment/docker/cloudbuild.lula.yaml) | Lula validation runner (`0.16.0`) | `_SHORT_SHA` (optional: `_ENVIRONMENT`, `_KMS_LOCATION`, `_KMS_KEY_VERSION`) |
| [`scripts/attest_image.sh`](../../scripts/attest_image.sh) | Canonical Binary Authorization attestation step | `<image:tag> [environment] [kms_location] [kms_key_version]` (`PROJECT_ID` env); runs `gcloud beta container binauthz attestations sign-and-create` and fails closed if `binauthz attestations list` returns no occurrence |
| [`scripts/render_image_digests.sh`](../../scripts/render_image_digests.sh) | Resolves each image built for a git SHA (and each mirrored third-party image) to its `@sha256:` digest and writes the `image_digests` var file Terraform reads. No fallback to another build's image: an image not built for that SHA is left out and named, and the plan refuses a map missing an image the profile deploys | `[--output PATH\|-] [short_sha]` (`PROJECT_ID` env); default output `infra/targets/gcp-gke/image_digests.<short_sha>.tfvars.json` (gitignored) |

`scripts/build_images.sh` builds and attests, in parallel via Cloud Build, the images named in `IMAGES` (default: all six). `deploy_all.sh` passes the images the profile deploys, so staging under `inference_backend = "none"` builds no vLLM, advisor or NeMo image:
1. `governed-financial-advisor` (root `Dockerfile`; consumed by the in-cluster `governed_advisor` GKE Deployment)
2. `gateway` (`src/gateway/Dockerfile`)
3. `agentsight-ui` (`src/agentsight-ui/Dockerfile`)
4. `compliance-bridge` (`src/compliance_bridge/Dockerfile`)
5. `nemo-guardrails` (`deployment/docker/Dockerfile.nemo`)
6. `vllm-streamer` (`deployment/docker/cloudbuild.vllm.yaml`)

All images are tagged strictly with immutable `:<short-sha>` tags (never `:latest` or fallback `"v1"`), pushed to `gcr.io/<PROJECT_ID>/<image-name>`, and attested via [`scripts/attest_image.sh`](../../scripts/attest_image.sh). No digest, registry path or project ID is committed (POAM-2026-131): a digest names an image in one registry, so `deploy_all.sh` builds, then renders the digests with [`scripts/render_image_digests.sh`](../../scripts/render_image_digests.sh), and only then plans. The saved plan pins exactly what was built. `var.image_digests` has no default, so a plan without the rendered file stops with `No value for required variable`, quoting the render command from the declaration line. To deploy an earlier build without rebuilding, pass `--image-sha=<sha>`. To reuse one image across builds (for example the 40-minute vLLM image), pass its digest-pinned reference through the matching override, such as `--var vllm_image=gcr.io/<PROJECT_ID>/vllm-streamer@sha256:<digest>`.

---

## Background Deployment (Makefile Targets)

For long-running deployments that must survive terminal/tool closure, use the
`scripts/deploy_bg.sh`-backed Makefile targets:

```bash
# Launch full deployment in background
make deploy-bg TARGET=gcp-gke ENV=staging EXTRA_ARGS="--var project_id=<PROJECT_ID> --auto-approve"

# Launch image builds only (no Terraform)
make build-bg

# Check status of in-progress deployment
make deploy-status

# Tail live log output
make deploy-logs

# Cancel in-progress deployment
make deploy-kill
```

Background deployments write logs to `/tmp/cage-deploy-*.log` and their PIDs to
`/tmp/cage-deploy.pid`.

---

## Terraform Rules

- `terraform plan` must **always** precede `terraform apply`. `deploy_all.sh`
  enforces this automatically.
- Never edit Terraform state directly.
- Secret values belong in `terraform.auto.tfvars` (gitignored via
  `scripts/gen_tfvars.py`) — never in committed `.tf` files.
- Active IaC lives under [`infra/targets/gcp-gke/`](../../infra/targets/gcp-gke/main.tf) and [`infra/modules/`](../../infra/modules/). The removed `deployment/terraform/` and `2bacc478:infra/targets/agnostic/` (`POAM-2026-185`) directories are historical reference only.

### Terraform state backend

| Target | Backend | State path |
|--------|---------|-----------|
| `gcp-gke` | GCS (configured in [`infra/targets/gcp-gke/main.tf`](../../infra/targets/gcp-gke/main.tf)) | `cage/gcp-gke/<cluster_name>` |

---

## Pre-Deployment Checklist

- [ ] `CAGE_DEPLOYMENT_REGION` set correctly (`US_FED` / `EU_ECB` / `APAC_MAS`)
- [ ] `.env` populated (copy `.env.example` to `.env` if needed)
- [ ] Gitignored `terraform.auto.tfvars` under [`infra/targets/gcp-gke/`](../../infra/targets/gcp-gke/) (see [`terraform.auto.tfvars.example`](../../infra/targets/gcp-gke/terraform.auto.tfvars.example)) will be created or merged by
      `scripts/gen_tfvars.py`, which rewrites only `otel_exporter_otlp_headers`
      and keeps every other assignment, such as `authorized_networks`
      (gcp-gke target only — do not commit this file)
- [ ] GCP credentials available: `gcloud auth application-default login`
- [ ] `kubectl` context correct: `kubectl config current-context`
- [ ] For GKE: Cloud Build API enabled, `google_service_account.cloudbuild` (`cage-cloudbuild-<env>`) provisioned by Terraform

---

## Post-Deployment Verification

```bash
# Check Cloud Build history
gcloud builds list --limit=5 --project=<PROJECT_ID>

# Check pod status (default namespace)
kubectl get pods -n governance-stack

# Verify key services
kubectl get deployments -n governance-stack

# Port-forward all dev services (auto-reconnecting)
bash scripts/port_forward_dev.sh
```

### Make targets for ongoing operations

```bash
# vLLM diagnostics
make vllm-status          # pod status for vLLM
make vllm-verify-models   # query /v1/models on each vLLM service

# Financial advisor diagnostics
make advisor-status        # pod status
make advisor-health        # curl /health via port-forward
make advisor-rollback      # kubectl rollout undo
make advisor-watch         # live pod watch
make advisor-verify-env    # env dump (no secrets)
make advisor-port-forward  # port-forward to localhost:8080

# Recovery checklist
make recovery             # prints ordered recovery steps
```

---

## Exception Process for Cloud Build Unavailability

If Cloud Build is unavailable:

1. **Do not** proceed with local Docker builds for GKE.
2. Investigate:
   - GCP Console → Cloud Build → History
   - Verify Cloud Build service account permissions
   - Check GCP quotas and billing status
3. Fix the Cloud Build issue.
4. Only if Cloud Build is permanently unavailable: escalate to a senior
   engineer for written approval before any local build path is used.

---

## Troubleshooting

### Cloud Build: "Permission denied"

Verify Terraform has provisioned `google_service_account.cloudbuild` (`cage-cloudbuild-<env>@<PROJECT_ID>.iam.gserviceaccount.com`) and its bindings in [`infra/targets/gcp-gke/iam.tf`](../../infra/targets/gcp-gke/iam.tf), [`infra/targets/gcp-gke/kms_signing.tf`](../../infra/targets/gcp-gke/kms_signing.tf), and [`infra/targets/gcp-gke/perimeter.tf`](../../infra/targets/gcp-gke/perimeter.tf):

```bash
cd infra/targets/gcp-gke && terraform plan -var-file=staging.tfvars
```

### Cloud Build: "Quota exceeded"

```bash
gcloud compute project-info describe --project=<PROJECT_ID>
# Request quota increase in GCP Console if needed
```

### Pods in CrashLoopBackOff after deployment

```bash
make advisor-rollback   # rolls back governed-financial-advisor
make advisor-watch      # monitors recovery
```

### Linkerd Network Validator CrashLoopBackOff (Mitigation vs. Root Cause)

If pods (e.g., `gateway`, `compliance-bridge`, or the advisor) stay in `Init:CrashLoopBackOff` because the `linkerd-network-validator` init container exits with code 95 (`Failed to validate networking configuration`):
- **Automatic repair**: [`infra/modules/service_mesh`](../../infra/modules/service_mesh/main.tf) runs the `linkerd2-cni` repair controller, which deletes meshed pods on its node whose validator last exited 95 so that their controllers recreate them. Each deletion is recorded as a `LinkerdCNINotConfigured` event (`kubectl get events -A --field-selector reason=LinkerdCNINotConfigured`) and logged by the controller (`kubectl -n linkerd-cni logs ds/linkerd-cni -c repair-controller`). It acts each time a validator attempt fails, so a pod is repaired within one crash-loop back-off interval. A `Pod deletion timed out` warning means a delete took longer than the controller's one-second limit; it retries on the pod's next failure. A cluster last applied before the controller was enabled does not run it until the module is applied again.
- **Repair scope**: The chart grants the controller's service account `delete` on pods cluster-wide, so the module also installs the [`cage-linkerd-cni-repair-scope`](../../infra/modules/service_mesh/charts/cni-repair-guard/templates/repair-scope-policy.yaml) admission policy, which lets that account delete only pods on its own node whose validator last exited 95. A refused deletion appears in the controller's log as `Error deleting pod`, naming the policy.
- **Repair can outrun the proxy injector**: In each of staging's October incidents, Linkerd's own pods were stuck with the rest, `linkerd-proxy-injector` among them, and the application pods' validators failed first (POAM-2026-167 in [`POAM.md`](../POAM.md)). The controller repairs pods in the order their validators fail, so it recreates application pods while the injector is still stuck. The injector's webhook fails open, so those replacements would run without the proxy. In `governance-stack`, the `cage-mesh-proxy-required` admission policy refuses them instead, and their controllers retry until the injector is Ready ([below](#governance-pods-refused-without-the-linkerd-proxy)).
- **Manual mitigation**: Delete the affected pods so their controllers reschedule them (`kubectl delete pod -l app=gateway -n governance-stack`; use `app=compliance-bridge` and so on for other workloads), and/or cordon and cycle the node pool. In staging, deleting the stuck pods ended each of the three October crash loops, the longest after about 65 hours. If Linkerd's own pods in the `linkerd` namespace are stuck too, delete them first and wait for `linkerd-proxy-injector` to be Ready: governance pods recreated before then are refused until it is ([below](#governance-pods-refused-without-the-linkerd-proxy)). Check where the replacements land: one bound to a node that has just joined can get stuck the same way.
- **Root cause: a startup race on new nodes**, reproduced twice on staging on 2026-11-01 and matched against the October incidents ([record](LINKERD_CNI_STARTUP_RACE.md)). `linkerd2-cni` (installed by [`infra/modules/service_mesh`](../../infra/modules/service_mesh/main.tf)) runs as an ordinary DaemonSet pod, so it can start only once the node's primary CNI is ready, which is also when the node turns Ready and pending pods are bound. A pod whose sandbox is created before `linkerd2-cni` has chained itself into `/etc/cni/net.d/10-gke-cni.conflist` gets no traffic redirect, and because the kubelet retries the validator in the same sandbox, it fails until the pod is deleted; pods created after the chain start normally. The three October incidents began when a GKE surge upgrade of the node pool moved every meshed pod to a new node; autoscaler scale-ups caused shorter episodes. The conflist is rewritten during control-plane upgrades, but `linkerd2-cni` restored its entry within a quarter second, and none of the stuck pods was created in that gap. **The repair controller is a mitigation, not a structural fix**: the race can recur whenever meshed pods reach a node that has just joined, and each victim waits up to one crash-loop back-off interval for repair. Auto-repair and node reboots were not tested.

### Governance Pods Refused Without the Linkerd Proxy

If a workload in `governance-stack` has no pods and its ReplicaSet records `FailedCreate` with `ValidatingAdmissionPolicy 'cage-mesh-proxy-required' ... denied request: pods in this namespace must run the Linkerd proxy`:
- **Why**: [`infra/modules/service_mesh`](../../infra/modules/service_mesh/main.tf) installs this admission policy for `proxy_required_namespaces`. The proxy injector's webhook fails open, so without the policy a pod created while the injector is down would run without a proxy. The gateway would then have no proxy to vouch for its callers' identities (POAM-2026-167 in [`POAM.md`](../POAM.md)).
- **Usual cause**: the proxy injector is not ready (`kubectl -n linkerd get pods -l linkerd.io/control-plane-component=proxy-injector`), or the namespace has lost its `linkerd.io/inject=enabled` annotation. A pod that sets `linkerd.io/inject: disabled` is always refused here.
- **Recovery**: once the injector is Ready, the controllers retry and create the pods with the proxy. In a staging test, a ReplicaSet did so 21 seconds after injection resumed. Do not remove the policy to get pods running: a governance pod without its proxy is what it exists to prevent.

### Deployer Service Account (`sa-cage-deployer`) and Partner Test Identity (`cage-partner-harness`)

Successful staging deployments have run under personal human credentials (Owner / ADC).
- **WIF, node GSA & default Compute SA partition (`POAM-2026-165`, `POAM-2026-187`)**: [`infra/targets/gcp-gke/wif.tf`](../../infra/targets/gcp-gke/wif.tf) (`#661`, `c58b0913`) defines the `github-actions` Workload Identity Federation pool, the `github` OIDC provider (projecting `attribute.ref` and `attribute.environment`), the `sa-cage-deployer` service account (restricted to `attribute.ref/refs/heads/main`, excluding `<PROJECT_NUMBER>-compute@developer.gserviceaccount.com`), and the separate low-privilege `cage-partner-harness` service account (bound to `attribute.repository/...` with only `roles/iam.serviceAccountTokenCreator` on `cage-gateway` and `roles/cloudkms.signer`/`publicKeyViewer`/`viewer` on `actuator-01-signing`); [`infra/modules/gcp_gke_cluster/main.tf`](../../infra/modules/gcp_gke_cluster/main.tf) (`#658`, `38e12586`, `POAM-2026-187`) binds every GKE node pool to a dedicated `cage-gke-nodes-<env>` service account (`roles/container.defaultNodeServiceAccount` + `roles/artifactregistry.reader` only); and [`scripts/bootstrap_gcp_project.sh`](../../scripts/bootstrap_gcp_project.sh) automatically strips dangerous default roles (`roles/editor`, `roles/storage.admin`, `roles/storage.objectViewer`, `roles/artifactregistry.writer`, `roles/artifactregistry.createOnPushWriter`, `roles/container.defaultNodeServiceAccount`) from `<PROJECT_NUMBER>-compute@developer.gserviceaccount.com` on fresh project bootstrap (verified live on `<PROJECT_ID>` on `2026-11-14`, [`POAM.md`](../POAM.md)). The headless, automated full `terraform apply` path under `sa-cage-deployer` remains unverified end-to-end.
- **Known blocker (remediated in staging project IAM; full apply still unverified)**: Terraform reads the attestor key's public key (`data.google_kms_crypto_key_version.binauthz_attestor` in [`perimeter.tf`](../../infra/targets/gcp-gke/perimeter.tf)), which needs `cloudkms.cryptoKeyVersions.viewPublicKey`. Neither `roles/cloudkms.admin` nor `roles/editor` includes `viewPublicKey` (whereas `roles/owner` does, which is why human Owner ADC succeeded while `sa-cage-deployer` failed). `roles/cloudkms.publicKeyViewer` has now been granted to `sa-cage-deployer` at the project level. Evaluators or CI pipelines deploying under a service account must grant `roles/cloudkms.publicKeyViewer` at the **project** (or keyring) level — **not** on the `binauthz-attestor` key itself, because `google_kms_crypto_key_iam_policy.signing_key["binauthz_attestor"]` in [`kms_signing.tf`](../../infra/targets/gcp-gke/kms_signing.tf) is authoritative on the key and will overwrite out-of-band key-level bindings on `terraform apply`. With **CP-6** (`POAM-2026-173` / `EF7c`), deploying with `create_vpc_network = true` also requires project-level `roles/networkconnectivity.consumerNetworkAdmin` (`networkconnectivity.serviceConnectionPolicies.*`, not included in `roles/compute.admin` or `roles/servicenetworking.networksAdmin`) so `module.vpc_network` can manage `google_network_connectivity_service_connection_policy.memorystore`; [`scripts/bootstrap_gcp_project.sh`](../../scripts/bootstrap_gcp_project.sh) `--deployer-sa=<SA_EMAIL>` grants both roles idempotently. Treat the service-account path as unverified until an automated CI deploy is proven end-to-end over the wire.

### Authorized Networks Lockout (POAM-2026-126)

In every staging and prod plan, and in a dev plan with a compliance flag (`local.enforcing_posture`, POAM-2026-181), `terraform_data.control_plane_access_guard` in [`infra/targets/gcp-gke/main.tf`](../../infra/targets/gcp-gke/main.tf) (POAM-2026-126, AC-3 / SC-7) refuses a plan whose `authorized_networks` list is empty or contains a `/0`. The GKE control plane's public endpoint then accepts only the listed CIDRs, plus the cluster's own node, Pod and Service ranges. Because `module.gke` declares `depends_on = [terraform_data.control_plane_access_guard, terraform_data.enforcing_cluster_controls_guard]`, a plan targeted at `module.gke` (`-target=module.gke`) **still enforces** the guard (verified by [`posture_guards.tftest.hcl`](../../infra/targets/gcp-gke/tests/posture_guards.tftest.hcl), `POAM-2026-180`). The residual lockout risk is supplying a **partial** non-empty `authorized_networks` list when populating `terraform.auto.tfvars`, which passes the guard while dropping omitted live CIDRs on apply — copy all existing `masterAuthorizedNetworksConfig` CIDRs plus your current deployer egress IP. Committed profiles such as `staging.tfvars` deliberately set no operator address.
- **Plan refused**: An empty list fails the plan with `[POAM-2026-126] AC-3 control-plane access: ...` before anything changes.
- **Lockout symptom**: From an address that is not on the list, `kubectl` and Terraform's `kubernetes` / `helm` providers cannot reach the endpoint; the connection typically times out (`dial tcp <endpoint>:443: i/o timeout`) rather than being refused or rejected as unauthorized. A deployer whose egress address has changed (new network, VPN on or off) hits this on the next apply.
- **Deploy prerequisite**: Pass the public egress CIDR of the deployer's workstation or CI runner to `deploy_all.sh`, which applies `--var` after the profile, or export it as `TF_VAR_authorized_networks`:
  ```bash
  ./deploy_all.sh --target gcp-gke --env staging \
    --var project_id=<PROJECT_ID> \
    --var 'authorized_networks=[{cidr="<DEPLOYER_EGRESS_IP>/32",display_name="deployer egress"}]'
  ```
- **Adopter operational responsibility — periodic allowlist review (`POAM-2026-179`, SC-7(4) / AC-3)**: Because CAGE is a reference architecture, it enforces owner attribution on `authorized_networks` entries at plan time (`display_name`), while periodic human review of who still needs control-plane access (at each provision and at least monthly for long-lived clusters, removing ephemeral deployer `/32` entries and any CIDR without a confirmed current need) is an adopter operational responsibility.

### POAM-019 Telemetry Isolation vs. Environment Loading Diagnostic

Under the enforcing posture (`local.enforcing_posture`: every `staging` and `prod` plan, or a `dev` plan with `enforce_in_dev = true`), the plan refuses missing or shared Langfuse compliance keys with one of two errors. Each headline names the condition detected, not a cause:

```text
[POAM-019] Compliance telemetry keys are empty under compliance hardening.
```

`langfuse_compliance_public_key` or `langfuse_compliance_secret_key` is empty (`terraform_data.poam_019_empty_key_guard`). Likely causes: the environment was not loaded (`terraform` run directly, without `deploy_all.sh`, which maps `LANGFUSE_COMPLIANCE_*` from `.env`, or `infra/load_env.sh`, which needs bash), or `.env` has no `LANGFUSE_COMPLIANCE_*` entries. The plan stops before anything is deployed. This error does **not** indicate a defect in CAGE's telemetry isolation.

```text
[POAM-019] Compliance telemetry keys equal the application project keys.
```

A compliance key is set and equal to its application-project counterpart (`terraform_data.poam_019_shared_key_guard`). This is the AU-9 dual-project isolation breach the guard exists to stop: supply the cage-compliance project's own keys. An empty compliance key is reported only by the first error, so unset variables (`"" == ""`) cannot pose as shared keys. [`poam_019.tftest.hcl`](../../infra/targets/gcp-gke/tests/poam_019.tftest.hcl) tests each guard on its own.

### Diagnostic Hygiene: The Misleading Error Pattern

Error messages and guard assertions must describe the mechanical condition detected rather than a speculative downstream root cause. Three investigations were prolonged by misleading diagnostics:
1. **POAM-019 Key Guard**: Unset variables (`"" == ""`) tripped a guard headlined as an AU-9 dual-project isolation breach when `.env` had simply not been loaded. The guard is now two resources, each headlined with the condition it detects ([above](#poam-019-telemetry-isolation-vs-environment-loading-diagnostic)).
2. **Linkerd Network Validator**: The exit-95 message (`Failed to validate networking configuration`) pointed investigators at iptables and network validation. The redirect rules were indeed missing, but because the pod's sandbox predated `linkerd2-cni`'s chain on a new node, a startup race reproduced on 2026-11-01 ([above](#linkerd-network-validator-crashloopbackoff-mitigation-vs-root-cause)). The message names the symptom, not the precondition that was unmet.
3. **Project ID Mismatches**: Applying against a placeholder or stale `project_id` returned GCP `403 Forbidden` API errors that appeared to indicate broken deployer IAM permissions rather than an invalid target project. (#594 removes the committed placeholders.)

Engineers adding validation guards must name the immediate unfulfilled precondition, not the highest-severity hypothetical failure mode. A likely cause belongs in the remediation text, labelled as likely.

---

## Assurance Status & Legal Boundaries

**CAGE is an illustrative reference architecture.** See [`docs/compliance/ASSURANCE_STATUS_GUIDE.md`](../compliance/ASSURANCE_STATUS_GUIDE.md) for:
- Four-stage assurance lifecycle (ILLUSTRATIVE_REFERENCE → THIRD_PARTY_ASSESSED)
- Regulatory disclaimers (no FedRAMP ATO, CE Mark, ISO/IEC 42001 certification, or MAS approval claimed)
- Attestation boundaries and compliance framework context

All GKE deployments via Cloud Build are automatically logged to Cloud Logging for audit trail purposes.

---

## Operational Incident Dependencies (`EC-1` / `POAM-2026-217`)

- **Governance Valkey Outage = Full Gateway Outage:** Under `EVIDENCE_CHAIN_BLOCKING=true` (enforcing default), a `memorystore_governance` DB `1` custody outage fails **all** governed traffic closed (`503 evidence_chain_unavailable` across permitted chat completions, `ALLOW`/`DENY`/`DEFER` verdicts, and single-use seal consumption — `"service down"`, not `"audit gap"`). Size, monitor, and maintain `memorystore_governance` (`replica_count >= 1` in `staging`, `>= 2` in `prod`, `noeviction`) as a Tier-0 hard availability dependency of `Deployment/gateway` (see [`GKE_TEST_RUNBOOK.md`](GKE_TEST_RUNBOOK.md#incident-blast-radius-governance-valkey-outage--full-gateway-outage-ec-1--poam-2026-217)).

---

## Related Documentation

- [`AGENTS.md`](../../AGENTS.md) — canonical source for deployment rules summary
- [`docs/operations/DEPLOYMENT_DECISION_RECORD.md`](DEPLOYMENT_DECISION_RECORD.md) — ADRs
- [`docs/operations/GKE_TEST_RUNBOOK.md`](GKE_TEST_RUNBOOK.md) — GKE incident triage & validation runbook
- [`infra/QUICK_START.md`](../../infra/QUICK_START.md) — 5-minute quick start
