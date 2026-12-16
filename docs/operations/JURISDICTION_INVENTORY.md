<!--
Copyright 2026 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Jurisdiction Inventory: US_FED, EU_ECB, APAC_MAS

> **What this is.** A record of what each jurisdictional posture actually configures, extracted from the code rather than designed. It is the evidence behind the GKE deployment profiles, and it is meant to outlive the people who know the wiring.
>
> **Provenance.** Extracted read-only on 2026-10-28 at `9109d914`, re-checked at `d830249c`. Between those commits, the only changes under `infra/`, `config/`, `compliance/`, `.github/` and `scripts/` are the POAM-2026-126 fix and five lines in a POA&M script.
>
> **Labels.**
> - **verified:** something was run and its output seen.
> - **read:** read in code or configuration.
> - **inferred:** reasoning, not observation.
>
> Nothing here was planned, applied or run against a cluster unless it says so.

## 1. How a process learns its jurisdiction

- **One key carries it:** `CAGE_DEPLOYMENT_REGION` in the `cage-deployment` ConfigMap ([`deployment_config`](../../infra/modules/deployment_config/main.tf)). It reaches the gateway, the advisor, the compliance bridge and the Lula cron (read).
- **In process,** `ControlRegistry` ([`constants.py`](../../src/gateway/governance/constants.py)) reads it and falls back to US_FED when it is unset or unknown. The threshold loader and `resolve_jurisdiction` ([`registry.py`](../../src/gateway/governance/jurisdiction/registry.py)) take the region from `ControlRegistry`. Thresholds are resolved once per process (read).
- **The regional overlay merges only `domains.*`** from `config/thresholds/<REGION>_BASELINE.json` ([`regional_overlay.py`](../../src/gateway/governance/schemas/regional_overlay.py)). Everything else in those files has no reader (section 7, read).
- **Hermetic tests run under US_FED** unless marked `us_fed`, `eu_ecb` or `apac_mas`; a marked test runs under its own region ([`conftest.py`](../../tests/conftest.py), read).

## 2. What changes with the jurisdiction at runtime

All values verified by loading them through the threshold loader, `ControlRegistry` and `resolve_jurisdiction`.

| | US_FED | EU_ECB | APAC_MAS |
|---|---|---|---|
| Consensus threshold (USD) | 10,000 | 7,500 | 8,500 |
| CBF gamma / drawdown limit | 0.5 / 0.05 | 0.5 / 0.04 | 0.5 / 0.045 |
| STPA: UCA-5 drawdown % / UCA-6 max order fraction | 4.5 / 0.01 | 3.5 / 0.005 | 4.0 / 0.008 |
| Min trade confidence | 0.95 | 0.97, warrant required | 0.96 |
| Jurisdiction tiers | none | `fria` (CTRL_FRIA_006); refuses an enforcing start on the stub provider | none |
| Kernel control IDs | 7 shared + `agentic_scope_statement` | 7 shared + CTRL_FRIA_006 | 7 shared |
| HITL SLA at runtime | 4.0 h internal SLA (`DeferQueue._DEFAULT_TTL`, `POAM-2026-129`) | 4.0 h internal SLA (`DeferQueue._DEFAULT_TTL`, `POAM-2026-129`) | 4.0 h internal SLA (`DeferQueue._DEFAULT_TTL`, `POAM-2026-129`) |
| OSCAL profile | NIST SP 800-53 | EU AI Act | MAS FEAT |
| Compliance-bridge control set | 14 | 8 | 7 |
| Plugin compliance overlays | finance (`{}`), healthcare, physical_ai | healthcare | healthcare |

- **Regional policy.** The only regional Rego is the US_FED test bundle under `compliance/postures/us_fed/opa/`. There is no EU or APAC Rego and no per-region OPA data (verified, `git ls-files`).
- **Plugin overlays compose additively (`POAM-2026-121`, `POAM-2026-123` closed).** [`ControlRegistry`](../../src/gateway/governance/constants.py) fails closed with `ControlOverlayCollisionError` on undeclared control collisions, protected-field writes, or `_`-prefixed metadata overrides (`#888`, `8a6167b7`), and `src/cage_finance/config/compliance/US_FED_OVERLAY.json` no longer redefines `CTRL_FTRA_001` (`{}`).

## 3. Deployment profiles (`infra/targets/gcp-gke/`)

| Profile | Jurisdiction | State prefix | Posture | In-cluster vLLM / GPU pool | Referenced by |
|---|---|---|---|---|---|
| `dev.tfvars` | none in the file; set at deploy time | `cage-dev`, shared with `us-dev` | dev | on; L4 total 0–2, initial 0, `us-central1-a/b/c` | `Makefile` default; deploy examples; tests |
| `us-dev.tfvars` | US_FED | `cage-dev` | dev | on; L4 total 0–2, initial 0, `us-central1-a/b/c` | PR template; GKE test runbook; tests |
| `eu-dev.tfvars` | EU_ECB | `cage-eu-dev` | dev (`enforce_in_dev = true`) | on; L4 total 0–2, initial 0, `europe-west1-b/c` | EU workflow (warning only); tests |
| `apac-dev.tfvars` | APAC_MAS | `cage-apac-dev` | dev (`enforce_in_dev = true`) | on; L4 total 0–2, initial 0, `asia-southeast1-a/b/c` | APAC workflow (warning only); tests |
| `staging.tfvars` | US_FED | `cage-staging` | full; zonal; Binary Authorization dry-run | off (`inference_backend = "none"`, from W6); L4 pool kept, total 0–2, initial 0, `us-central1-a/b/c` | staging scripts; tests |
| `prod.tfvars` | US_FED (DEP-12) | `cage-prod` | full; regional; HA; Binary Authorization enforced | on, 2 replicas; L4 total 0–5, initial 0, `us-central1-a/b/c` | deploy usage; tests |
| `eu-prod.tfvars` | EU_ECB | `cage-eu-prod` | as prod | on, 2; L4 total 0–5, initial 0, `europe-west1-b/c` | EU workflow (can fail); tests |
| `apac-prod.tfvars` | APAC_MAS | `cage-apac-prod` | as prod | on, 2; L4 total 0–5, initial 0, `asia-southeast1-a/b/c` | APAC workflow (can fail); tests |

- **Placeholders.**
  - Every profile except `dev.tfvars` carries a placeholder `project_id`.
  - Every profile except `staging.tfvars` inherits placeholder image digests (section 7).
- **Only tests read a profile's backend and GPU settings.** Since W6, [`test_inference_backend_gke.py`](../../tests/infrastructure/test_inference_backend_gke.py) reads every profile's `inference_backend`, GPU counts, and verified L4 zone list, and fails if a profile still sets `enable_vllm`. The `terraform-test` CI job plans the staging profile and GPU module preconditions with mock providers ([`w6.tftest.hcl`](../../infra/targets/gcp-gke/tests/w6.tftest.hcl), [`gpu_pool.tftest.hcl`](../../infra/targets/gcp-gke/tests/gpu_pool.tftest.hcl)). No other workflow or script reads them (verified, grep). That is not evidence that nothing outside the repository depends on them.
- **Control-plane access.** Every staging and prod profile, and every dev profile with `enforce_in_dev = true`, must name operator CIDRs and no `/0`; an untargeted plan refuses otherwise (POAM-2026-126, POAM-2026-181, POAM-2026-130, [`test_control_plane_access.py`](../../tests/infrastructure/test_control_plane_access.py)), and a plan targeted at `module.gke` skips the check (POAM-2026-180). `staging.tfvars` sets no list, so supply one with `TF_VAR_authorized_networks`.

## 4. Jurisdiction and geography: postures do not float

Read at `d830249c`; nothing was planned.

| Resource | Location comes from | Jurisdiction check |
|---|---|---|
| CMEK key ring ([`kms`](../../infra/modules/kms/main.tf)) | `var.region` | precondition: EU_ECB and APAC_MAS refused in `us-central1` only |
| Signing key ring ([`kms_signing.tf`](../../infra/targets/gcp-gke/kms_signing.tf)) | `var.region` | none |
| WORM evidence bucket ([`worm_bucket`](../../infra/modules/worm_bucket/main.tf)) | `var.region` | precondition: `europe-*`, `asia-*` or `us-*` must match the jurisdiction |
| Memorystore, both instances ([`memorystore_valkey`](../../infra/modules/memorystore_valkey/main.tf)) | `var.region` | none |
| Langfuse events and ClickHouse cold-tier buckets ([`main.tf`](../../infra/targets/gcp-gke/main.tf)) | `var.region` | the same prefix precondition |

- **Where the binding is.** No location is derived from `CAGE_DEPLOYMENT_REGION`, and none is a literal. Jurisdiction is bound to geography only through preconditions.
- **Every tier.** None of the preconditions depends on the environment, so `EU_ECB` outside `europe-*` fails at plan in dev and staging as well as prod.
- **Deliberate.** The binding cites GDPR Art. 44 and MAS TRM §4.2 (DEP-10).
- **Decided 2026-10-28: postures stay bound to their geography.** Residency is enforced in every tier, dev included, with no bypass. Assessing a posture therefore needs capacity in its region, and the GKE guide states this as a feature.
- **At runtime,** the evidence cold store refuses a location its jurisdiction doesn't allow ([`residency.py`](../../src/gateway/governance/evidence/residency.py), per-package `*_RUNTIME.json` `evidence.cold_store` replacing `035a75ba:config/compliance/residency.json`; read).
- **Elsewhere.** OPA has no residency assertion (verified, grep). The two APAC Lula manifests check `asia-southeast1` through their status endpoints.

## 5. Compliance artifacts

- **Lula:** 33 manifests in `compliance/lula/` (verified). By scope: all regions 8, US_FED 18, EU_ECB 4, APAC_MAS 3. Most are stubs; `eu-fria` is active.
- **Lula runs:**
  - [`lula-validate.yml`](../../.github/workflows/lula-validate.yml) loops over all 33 with `continue-on-error`.
  - The regional workflows only check YAML structure.
- **OSCAL:** the SSPs list 15 (US), 7 (EU) and 5 (APAC) control IDs (verified). The EU and APAC profiles import stub catalogs and select no controls (verified).
- **Region-specific POA&M files** exist under `docs/compliance/us_fed/`, `docs/compliance/eu_ecb/` and `docs/compliance/apac_mas/`.

## 6. CI per jurisdiction

- **Required checks:** the eight in [`.github/branch-protection-rules.md`](../../.github/branch-protection-rules.md) §3, which `repo-rules.yml` compares with the live ruleset in CI. This section listed six, verified 2026-10-28, until 2026-11-02 (POAM-2026-133).
- **Region-pinned tests in the required job:** US_FED 18, EU_ECB 48, APAC_MAS 7, plus about 150 region-parametrized items per region (verified, collection). The asymmetry is POAM-2026-122.
- **Regional workflows that cannot block a merge:**
  - [`regional-posture.yml`](../../.github/workflows/regional-posture.yml), hermetic, marker-pinned pytest runs that start only after a merge (path-filtered) or on dispatch;
  - `ci-integration.yml`, which runs on dispatch only (the former on-demand `385e502e^:.github/workflows/compliance-matrix.yml` and `385e502e^:scripts/run_matrix_tests.sh` were retired in favor of [`scripts/staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh) Phases 3–5).

  POAM-2026-121 and POAM-2026-150 record the `continue-on-error` masks these and other workflows carried until #602 (`319c702d`).
- **Regional Lula claims are evaluated against live deployments, not PR CI.** Before retirement, `385e502e^:.github/workflows/compliance-matrix.yml` was the only workflow that invoked the `lula` binary: before #636 it did not reach a regional phase on `main` (`git log -S setup-uv -- .github/workflows/compliance-matrix.yml`; POAM-2026-169, instance 6), in #636's first dispatch run `41482637392` (2026-11-02) every Lula gate printed `PASS` on a `not-satisfied` result, and with #664's assessment check every leg failed at Gate 0.4 (dispatch run `42332320807`, 2026-11-07). Live Kubernetes-domain and in-cluster API-domain Lula validations (`Job/lula-gate-w` from `CronJob/lula-audit`) plus regional posture checks now execute in Phases 3–5 of [`scripts/staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh).
- **Regional workflows that can fail:** [`eu-ecb-compliance.yml`](../../.github/workflows/eu-ecb-compliance.yml) and [`apac-mas-compliance.yml`](../../.github/workflows/apac-mas-compliance.yml) check the prod profiles' residency, jurisdiction and tier (`environment = "prod"`), and the dev profiles' `enforce_in_dev = true`.

## 7. Inference consumers

Read at `211f7155`, with routing verified by stubbing the model client. Every row describes the gcp-gke wiring.

| Consumer | Endpoint and model | Owner | Model text becomes | Behaviour when absent |
|---|---|---|---|---|
| Agent execution (tool calls) | `VLLM_FAST_API_BASE`, `MODEL_FAST`: Qwen2.5-1.5B-Instruct on `vllm-service` | agent | a proposal, gated by the gateway | node build raises |
| Agent reasoning | `VLLM_REASONING_API_BASE`, `MODEL_REASONING`: DeepSeek-R1-Distill-Llama-8B on `vllm-reasoning` | agent | a plan, dry-run by the gateway | the supervisor silently uses a mock model; other nodes raise |
| Graph input and output rails (advisor process) | the advisor's `MODEL_FAST` on `VLLM_FAST_API_BASE`: the agent's execution model | agent environment | a verdict | input: refuse on `none` or judge failure. Output: at `211f7155` did not put its question to a model and read safe (`POAM-2026-125`, later remediated in `#568`) |
| Gateway rails and `verify_content_safety` | `GUARDRAILS_MODEL_NAME` = `served_model_fast`, on `vllm-service` | gateway | a verdict | refuse (POAM-2026-124 fix) |
| Consensus critics | `CONSENSUS_<ROLE>_URL`, else the routed endpoint, else `VLLM_BASE_URL` (POAM-2026-127); model `CONSENSUS_<ROLE>_MODEL`, else `MODEL_*`, else `gemini-2.5-pro` | gateway | a verdict, parsed strictly | `none`: DENY at or above the threshold. No endpoint: ERROR, so escalate |
| Compliance-bridge advisory and AARM narratives | `VLLM_BASE_URL`, `REMEDIATION_MODEL` = `served_model_fast` | bridge | a governance artifact, unparsed | `NOT_PERFORMED` or a template |

- **No setting means "the model governance uses."** `VLLM_BASE_URL`, `VLLM_FAST_API_BASE` and `VLLM_REASONING_API_BASE` are named by model, not by consumer.
- **The judges are the agent's own model.** Every governance consumer that reaches a verdict uses the agent's execution model on the agent's execution endpoint, so correlated blind spots between judge and agent can't be measured on a shipped surface.
- **The advisor's graph rails can't be separated by configuration.** They read the advisor's own environment.
- **One tfvar sets five values.** `served_model_fast` sets the agent's model, the gateway's guardrail model, the bridge's remediation model, the standalone NeMo model and the name `vllm-service` serves.
- **The NeMo config's DeepSeek model is a label only.** Requests use `GUARDRAILS_MODEL_NAME`, else `MODEL_FAST` (verified).

## 8. Where the repository contradicts itself

Each has a one-line POA&M entry except the stale numbers. Several are one class: declared, never consumed. A mechanical detector (declaration sites minus usage sites) is a candidate gate; it is not scheduled.

- **Regional tier-1 keywords are not loaded (POAM-2026-128).** EU and APAC extras such as `BYPASS FRIA` are listed in the overlay files, but every region loads the same 14 global keywords (verified).
- **Two HITL SLA sets (`POAM-2026-129`, closed `2026-12-08`).** Superseded: neither `4/2/1` nor `4/8/12` had a statutory hour basis, and runtime [`DeferQueue._DEFAULT_TTL`](../../src/gateway/governance/defer_queue.py#L88) runs uniformly at `4.0` h. `_hitl` duplicates in `config/thresholds/*_BASELINE.json` and `a98ecbc0:src/cage_finance/constants.py` were removed; `config/compliance/*_BASELINE.json` now unifies `sla_hours` at `4.0` (internal operational SLA matching `_DEFAULT_TTL`) while preserving distinct per-region legal citations (`NIST AI 600-1 §2.7`, `EU AI Act Art. 14` / `GDPR Art. 22(3)`, and `MAS FEAT Principle 7` / `Principle 10` / `Principle 11`).
- **The EU and APAC compliance flags did in Terraform exactly what the NIST flag did (POAM-2026-130, remediated 2026-11-03 in #651),** although the EU flag's description claimed distinct effects (verified, grep) and the APAC flag's claimed Redis persistence that nothing set (POAM-2026-156 item 3). All three flags and `any_compliance_active` have been removed and replaced by `enforce_in_dev`, which decides only whether a `dev` plan turns on `local.enforcing_posture`; every `staging` and `prod` plan enforces by tier (POAM-2026-181).
- **Placeholder image digests (POAM-2026-131).** Every profile except staging inherits `sha256:e3b0c442…`, the hash of empty input. That includes the three Binary-Authorization-enforcing prod profiles (verified). *Update 2026-10-30:* staging's own committed digests named `gcr.io/cage-reference/`, a registry that does not resolve, so no profile was deployable from the repository. Remediated on `refactor/render-image-digests`: no profile commits digests or a project ID, and `var.image_digests` has no default (see POAM-2026-131).
- **No L4 in one EU zone (POAM-2026-132, closed 2026-10-29).** `europe-west1-d` offers neither L4 nor `g2-standard-8`, and `eu-dev` and `eu-prod` used to list it alongside per-zone `initial`/`min`/`max` counts that multiplied across zones. `eu-dev` and `eu-prod` now list only `europe-west1-b` and `-c`, every profile starts at `initial = 0` / `min = 0` with pool-wide `total_min_node_count` / `total_max_node_count` (`location_policy = "ANY"`), and `google_container_node_pool.gpu_nodes` refuses non-L4 zones at plan time.
- **The documented required-check lists disagreed with the ruleset (POAM-2026-133, closed 2026-11-02).** One list remains, in `.github/branch-protection-rules.md` §3, and CI compares it with the ruleset. See section 6.
- **Consensus on gcp-gke cannot produce an automated verdict as configured (POAM-2026-134).** The gateway pod has no `MODEL_*`, so both critics ask for `gemini-2.5-pro`, and every triggered consensus escalates. The 404 is inferred. The critics' prompt format also disagrees with their parser. `MODEL_CONSENSUS` and `CONSENSUS_<ROLE>_*` are set by no surface.
- **The default advisor runtime (GEAP) can't call a model (POAM-2026-135).** It has no `OPENAI_API_KEY`, and its endpoints are cluster-local names (verified for the key; reachability open).
- **Declared, never read (POAM-2026-136, closed 2026-10-29).** `vllm_fast_url`, `vllm_reasoning_url` and `vllm_gateway_url` were declared in `variables.tf` and filled by `deploy_all.sh`, but nothing read them. W6 removed them and their exports; on gcp-gke the vLLM endpoints now follow `inference_backend`.
- **Model output enters compliance records with its provenance suppressed (POAM-2026-137).** The remediation advisory is scored as a completed control in the compliance trace, and AARM narratives are written by a model told not to say so.
- **Correlated blind spots between judges and the agent can't be measured on any shipped surface (POAM-2026-139).** See section 7.
- **The advisor's supervisor falls back silently to a mock model (POAM-2026-138)** when its reasoning endpoint is unset or contains "mock"; other nodes raise (read).
- **Stale numbers.**
  - Three places say 31 Lula manifests.
  - The GKE test runbook names a GPU pool that staging doesn't use. Its `vllm_replicas` claim was corrected in W6.

## 9. Open questions

1. **Closed (`POAM-2026-129`, `2026-12-08`):** Neither DORA, EU AI Act Art. 14, GDPR Art. 22(3), Fed SR 26-2 / NIST AI 600-1 §2.7, nor MAS FEAT prescribes a numeric AI-HITL hour deadline; unified on a `4.0` h internal operational SLA matching `DeferQueue._DEFAULT_TTL` with per-region legal bases.
2. **Resolved (`PR 0 Item 5`, `2026-12-08`):** `feat.*`, `governance_controls.*`, `tier1_keywords`, and unread `fria.*` fields (`enabled`, `protected_characteristics`, bias thresholds) are non-runtime metadata and have been moved under `_documentation` across `config/thresholds/*_BASELINE.json`; only `fria.fria_reassessment_interval_days` stays top-level in `EU_ECB_BASELINE.json` because [`eu_ai_act.load_reassessment_interval_days()`](../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/__init__.py#L54-L73) reads it at runtime, while regional `tier1_keywords` enforcement stays tracked in `POAM-2026-128`.
3. Does any caller outside the repository use the standalone `nemo-guardrails` deployment? None inside it does.
