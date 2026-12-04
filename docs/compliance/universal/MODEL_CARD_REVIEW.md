# AI Model Card Review Procedure & Intellectual Property Policy (`CM-10` / `SA-4` / `SA-9`)

**Document ID:** POL-UNIV-MCR-001  
**Frameworks:** ISO/IEC 42001 §A.6, NIST AI RMF MAP 1.1 / MANAGE 2.1, NIST AI 600-1 §2.10 (*Intellectual Property*), NIST SP 800-53 `CM-10`, `SA-4`, `SA-9`  
**Assurance Posture:** ILLUSTRATIVE_REFERENCE (`POAM-2026-261` determination synced with [`config/model_hashes.json`](../../../config/model_hashes.json))  
**Status:** Active  

---

## 1. Scope and Purpose
This procedure defines the governance, supply-chain, software usage restriction (`CM-10`), and Intellectual Property (`§2.10`) verification criteria required prior to registering, mirroring, or deploying foundation models, inference endpoints, or safety-classifier components in CAGE.

CAGE is a **model-neutral reference architecture**: the Layer 1 Kernel (`src/gateway/`) bundles zero model weights, zero training datasets, and zero proprietary inference SDKs. Model artifacts and OpenAI-compatible inference endpoints are supplied out-of-band by the deploying operator via private Cloud Storage (`gs://<project_id>-models/...`, validated by [`infra/modules/vllm_inference/variables.tf`](../../../infra/modules/vllm_inference/variables.tf#L186-L194)) and tracked in [`config/model_hashes.json`](../../../config/model_hashes.json).

---

## 2. Review Gate Criteria
All candidate models registered in [`config/model_hashes.json`](../../../config/model_hashes.json) or configured in `infra/targets/gcp-gke/*.tfvars` must provide verified documentation and metadata covering:
1. **Intended Task Domain & Operational Boundaries:** Clear operational design domain (ODD) specifications (financial advisory decision support only; no autonomous fiduciary execution outside warranted governance envelopes).
2. **Attribution, Provenance & Training-Data Licensing:** Immutable 40-hex commit revision and SHA-256 digest verification for `.safetensors` shards and anchor files enforced fail-closed by [`deployment/scripts/mirror_models.py`](../../../deployment/scripts/mirror_models.py) (`ALLOW_NON_SAFETENSORS` disabled by default; `.bin`/`.pkl` blocked), paired with upstream model card attribution and training-data provenance summary.
3. **Safety Baseline:** Evaluated benchmark rates for toxic/jailbreak prompt injection and alignment with Control Barrier Function (CBF) and NeMo Guardrails constraints.
4. **Execution Route Compliance:** Explicit compatibility with `SubjectMetadata.consequence_ceiling` and deterministic Layer 1 `ActuatorRegistry` dispatch.
5. **Software Usage Restrictions & Intellectual Property (`CM-10` / `SA-4` / `SA-9`):** Documented SPDX license identifier, jurisdiction compatibility status (`_us_fed_cm10_status`), attribution/acceptable-use flowdown terms, and output-IP ownership boundary per §3 and §4 below.

---

## 3. Reference Model License & `CM-10` / `SA-4` Compatibility Matrix

Every model configured across `infra/targets/gcp-gke/*.tfvars` or cited in regional transparency documentation is tracked in [`config/model_hashes.json`](../../../config/model_hashes.json) (guarded continuously by [`tests/unit/test_poam_261_model_license_policy.py`](../../../tests/unit/test_poam_261_model_license_policy.py)). Because weight snapshot digests in [`config/model_hashes.json`](../../../config/model_hashes.json) remain `PLACEHOLDER_REQUIRES_SECURITY_REVIEW`, weight-artifact license determinations below are explicitly **`provisional_*`** (derived from upstream model cards, gated fail-closed by [`mirror_models.py`](../../../deployment/scripts/mirror_models.py), and finalized alongside signed digests and formal `US_FED` clearance under [`AI600-007`](../us_fed/POAM_US_FED.md#L133)):

| Artifact / Model ID | Role in Reference Architecture | License (`SPDX`) | Digest Binding | Provisional / Active `CM-10` Status (`_us_fed_cm10_status`) | Mandatory Terms & Operator Obligations |
|---|---|---|---|---|---|
| `Qwen/Qwen2.5-1.5B-Instruct` | Default fast/governance model (`model_fast` in `infra/targets/gcp-gke/*.tfvars`) | Apache License 2.0 (`Apache-2.0`) | `unpinned_placeholder_blocks_mirror` | `provisional_conditional_sa4_origin_review` | Permissive software license under `CM-10` (retain `LICENSE` / `NOTICE`); non-reference `US_FED` deployments must pin signed snapshot digests and pass AO `SA-4` / `SA-12` origin review under [`AI600-007`](../us_fed/POAM_US_FED.md#L133) (or swap to US-cleared weights). |
| `deepseek-ai/DeepSeek-R1-Distill-Llama-8B` | Default reasoning model (`model_reasoning` in `infra/targets/gcp-gke/*.tfvars`) | MIT + Meta Llama 3.1 Community License (`MIT AND Llama-3.1-Community`) | `unpinned_placeholder_blocks_mirror` | `provisional_blocked_pending_ao_legal_and_origin_review` | Retains `"Built with Llama"` attribution, §1.b acceptable-use & export terms, and `<700M` MAU limit; requires signed digests + formal AO/legal `SA-4` & `SA-12` origin review (or replacement with US-cleared Apache-2.0 weights) under [`AI600-007`](../us_fed/POAM_US_FED.md#L133) prior to non-reference `US_FED` ATO. |
| `deepseek-ai/DeepSeek-R1-Distill-Qwen-7B` | Causal reasoning illustration (`MAS_FEAT_T1_TRANSPARENCY_REPORT.md`) | MIT / Apache-2.0 (`MIT AND Apache-2.0`) | `unpinned_placeholder_blocks_mirror` | `provisional_blocked_pending_ao_legal_and_origin_review` | Requires signed snapshot digests, `US_FED` AO/legal origin review (`SA-4` / [`AI600-007`](../us_fed/POAM_US_FED.md#L133)), and `APAC_MAS` MAS TRM §6.3 third-party model review before production promotion. |
| `meta-llama/Meta-Llama-3.1-8B-Instruct` | Reference vLLM candidate (`config/model_hashes.json`) | Meta Llama 3.1 Community License (`Llama-3.1-Community`) | `unpinned_placeholder_blocks_mirror` | `provisional_requires_legal_and_attribution_review` | Requires signed snapshot digests (`AI600-007`), `"Built with Llama"` attribution notice (§1.b), Acceptable Use Policy adherence, `<700M` MAU verification, and agency legal sign-off under `CM-10`. |
| `google/gemma-3-27b-it` | Illustration advisory model (`MAS_FEAT_T1_TRANSPARENCY_REPORT.md`, `GDPR_DPIA.md`) | Gemma Terms of Use (`LicenseRef-Gemma-Terms-of-Use`) | `unpinned_placeholder_blocks_mirror` | `provisional_requires_legal_and_flowdown_review` | Requires signed snapshot digests (`AI600-007`) and Gemma Prohibited Use Policy (§3.2) flow-down in downstream notices under `CM-10` / `SA-4`. |
| `nvidia/NeMo-Guardrails` | Guardrails runtime (`pyproject.toml` / `uv.lock`) | Apache License 2.0 (`Apache-2.0`) | `uv_lock_pinned` | `approved_open_source` | Hash-pinned via `uv.lock` (`POAM-013`); Apache-2.0 license compatible across `US_FED`, `EU_ECB`, and `APAC_MAS` (`SA-9`: runtime package only, zero model weights bundled). |

> [!IMPORTANT]
> Placeholder SHA-256 values (`PLACEHOLDER_REQUIRES_SECURITY_REVIEW`) remain in [`config/model_hashes.json`](../../../config/model_hashes.json) for illustrative reference weights; [`deployment/scripts/mirror_models.py`](../../../deployment/scripts/mirror_models.py) fails closed (`verify_model_integrity() == False`) until an operator populates verified snapshot digests and clears AO review under [`AI600-007`](../us_fed/POAM_US_FED.md#L133).

---

## 4. NIST AI 600-1 §2.10 Intellectual Property Determination

1. **Training-Data Provenance & Corpus Licensing (`CM-10` / `SA-4`):**  
   CAGE neither pre-trains foundation models nor redistributes training corpora (`_training_data_provenance_status: upstream_model_card_only_no_corpus_redistribution`). Accordingly, upstream training-data licensing warranties rest with the model supplier and must be reviewed during operator procurement (`SA-4` / [`AI600-007`](../us_fed/POAM_US_FED.md#L133)) before promoting a model into `prod` (only self-hosted in-cluster vLLM GCS buckets or explicitly AO-approved `SA-9` endpoints may be used).
2. **Verbatim Copyrighted Output Risk (Scoped `CM-10-RA-01` + Open Unconstrained Paths — Corrected Same-Day After `f88bb4d1`):**  
   CAGE runtime guardrails ([`src/gateway/governance/text_filter.py`](../../../src/gateway/governance/text_filter.py) and NeMo Guardrails Colang flows) enforce deterministic PII, CBRN, prompt-injection, and financial-domain bounds — CAGE omits general web-corpus copyright-similarity or plagiarism scanning in runtime output rails, with no planned copyright scanner ([`CM-10-RA-01`](../../POAM.md#deliberate-no-change-decisions)). **Correction (`2026-12-04`, correcting `f88bb4d1` `#1044`):** `f88bb4d1` overclaimed that all CAGE LLM outputs are schema-constrained; static AST verification in [`tests/unit/test_cm10_schema_constrained_llm_guard.py`](../../../tests/unit/test_cm10_schema_constrained_llm_guard.py) shows `CM-10-RA-01` currently holds **only** for statically schema-constrained callers ([`consensus/engine.py`](../../../src/gateway/governance/consensus/engine.py#L480), [`execution_analyst/agent.py`](../../../src/governed_financial_advisor/agents/execution_analyst/agent.py#L225), and [`governance_client.py`](../../../src/governed_financial_advisor/infrastructure/governance_client.py#L214)), while `14` unconstrained runtime/wrapper sites remain explicitly tracked outside `CM-10-RA-01` under [`POAM-2026-294`](../../POAM.md#poam-2026-294-cage-owned-unconstrained-llm-prose-callers-in-compliance-evidence-and-advisor-paths-out-of-scope-under-cm-10-ra-01) (compliance-evidence prose emitters `aarm_report_generator.py` & `audit_workflow.py` plus advisor callers/wrappers), [`POAM-2026-295`](../../POAM.md#poam-2026-295-unconstrained-llm-governance-policy-synthesis-in-policytranspiler) (`transpiler.py` LLM policy synthesis), and [`POAM-2026-296`](../../POAM.md#poam-2026-296-pass-through-v1chatcompletions-proxy-lacks-mandatory-schema-constraint-policy) (`inference_proxy.py` pass-through `/v1/chat/completions` policy). Downstream adopters enabling open-ended prose must deploy an external `SA-4` copyright scanner as a Layer 3 rail before ATO.
3. **AI-Generated Output IP Ownership Policy (`§2.10` / `AI-Generated Financial Recommendations`):**  
   Outputs produced by CAGE (`AI-Generated Financial Recommendations`) are non-binding machine decision-support records routed through Layer 1 admissibility and human approval gates:
   - **Copyrightability Boundary:** Purely autonomous machine outputs without human creative authorship do not accrue independent US copyright protection under US Copyright Office guidance.
   - **Customer & Deployer Ownership Allocation:** Contractual ownership, confidentiality, and trade-secret rights in prompt inputs, grounded account/market records, and advisor recommendations (plus `CM-10` upstream model notice/acceptable-use obligations such as Meta Llama 3.1 or Gemma flow-down terms) are allocated explicitly in the deploying organization's customer agreement and `SA-4` / `SA-9` service terms; the CAGE reference codebase asserts no proprietary claim over generated outputs.

---

## 5. Model Retirement, Replacement & Relocation Criteria
*(Referenced by [`docs/compliance/universal/AI_FAIRNESS_ASSESSMENT.md`](AI_FAIRNESS_ASSESSMENT.md#L201) and MAS TRM §6.3)*

A model or safety classifier must be quarantined, replaced in `config/model_hashes.json` / `.tfvars`, or retired immediately via PR and re-mirrored GCS bucket (`gs://<project_id>-models/`) if any of the following conditions occur:
1. **License or Supply-Chain Incompatibility (`CM-10` / `SA-4` / `AI600-007`):** Upstream license changes create `US_FED` / organizational restriction conflicts, AO/legal denies origin clearance (e.g., PRC-origin weights in `US_FED` ATO transitions), upstream SBOM/provenance is retracted, or SHA-256 verification fails.
2. **Fairness or Accuracy Degradation:** Quarterly Algorithmic Fairness Impact Assessment (`AI_FAIRNESS_ASSESSMENT.md`) exceeds threshold (`DPD > 0.05` or `PSOR variation > 0.10`) or confabulation rate exceeds threshold (`> 0.02` over a 24 h window) across remediation cycles.
3. **Safety or Security Regression:** Red-team evaluation fails injection deflection thresholds, unmitigated training-data memorization/PII extraction is observed, or CVE/serialization integrity checks (`pickle` / unsafe weights) trigger fail-closed alerts.
4. **End-of-Support Lifecycle:** Upstream model card is deprecated without security maintenance; replacement candidates must pass all §2 gates and update [`config/model_hashes.json`](../../../config/model_hashes.json) before cluster cutover.
