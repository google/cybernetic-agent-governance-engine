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

Every model configured across `infra/targets/gcp-gke/*.tfvars` or cited in regional transparency documentation is tracked in [`config/model_hashes.json`](../../../config/model_hashes.json) (guarded continuously by [`tests/unit/test_poam_261_model_license_policy.py`](../../../tests/unit/test_poam_261_model_license_policy.py)):

| Artifact / Model ID | Role in Reference Architecture | License (`SPDX`) | `CM-10` / `SA-4` Determination (`_us_fed_cm10_status`) | Mandatory Terms & Operator Obligations |
|---|---|---|---|---|
| `Qwen/Qwen2.5-1.5B-Instruct` | Default fast/governance model (`model_fast` in `infra/targets/gcp-gke/*.tfvars`) | Apache License 2.0 (`Apache-2.0`) | `conditional_sa4_origin_review` | Permissive software license under `CM-10` (retain `LICENSE` / `NOTICE`); non-reference `US_FED` deployments must still pass AO `SA-4` / `SA-12` origin review or swap `model_fast` to a US-cleared weight set. |
| `deepseek-ai/DeepSeek-R1-Distill-Llama-8B` | Default reasoning model (`model_reasoning` in `infra/targets/gcp-gke/*.tfvars`) | MIT + Meta Llama 3.1 Community License (`MIT AND Llama-3.1-Community`) | `blocked_pending_ao_legal_and_origin_review` | Retains `"Built with Llama"` attribution, §1.b acceptable-use & export terms, and `<700M` MAU limit; requires formal AO/legal `SA-4` & `SA-12` origin review (or replacement with US-cleared Apache-2.0 weights) prior to non-reference `US_FED` production ATO. |
| `deepseek-ai/DeepSeek-R1-Distill-Qwen-7B` | Causal reasoning illustration (`MAS_FEAT_T1_TRANSPARENCY_REPORT.md`) | MIT / Apache-2.0 (`MIT AND Apache-2.0`) | `blocked_pending_ao_legal_and_origin_review` | Permissive OSS license only; requires `US_FED` AO/legal origin review (`SA-4`) and `APAC_MAS` MAS TRM §6.3 third-party model review. |
| `meta-llama/Meta-Llama-3.1-8B-Instruct` | Reference vLLM candidate (`config/model_hashes.json`) | Meta Llama 3.1 Community License (`Llama-3.1-Community`) | `requires_legal_and_attribution_review` | Requires `"Built with Llama"` attribution notice (§1.b), Acceptable Use Policy adherence, `<700M` MAU verification, and agency legal sign-off under `CM-10`. |
| `google/gemma-3-27b-it` | Illustration advisory model (`MAS_FEAT_T1_TRANSPARENCY_REPORT.md`, `GDPR_DPIA.md`) | Gemma Terms of Use (`LicenseRef-Gemma-Terms-of-Use`) | `requires_legal_and_flowdown_review` | Requires Gemma Prohibited Use Policy (§3.2) flow-down in downstream notices and modification markings under `CM-10` / `SA-4`. |
| `nvidia/NeMo-Guardrails` | Guardrails runtime (`pyproject.toml` / `uv.lock`) | Apache License 2.0 (`Apache-2.0`) | `approved_open_source` | Pinned via `uv.lock`; Apache-2.0 license compatible across `US_FED`, `EU_ECB`, and `APAC_MAS` (`SA-9`: runtime package only, zero model weights bundled). |

> [!IMPORTANT]
> Placeholder SHA-256 values (`PLACEHOLDER_REQUIRES_SECURITY_REVIEW`) remain in [`config/model_hashes.json`](../../../config/model_hashes.json) for illustrative reference weights; [`deployment/scripts/mirror_models.py`](../../../deployment/scripts/mirror_models.py) fails closed (`verify_model_integrity() == False`) until an operator populates verified snapshot digests and clears AO review (`AI600-007`).

---

## 4. NIST AI 600-1 §2.10 Intellectual Property Determination

1. **Training-Data Provenance & Corpus Licensing (`CM-10` / `SA-4`):**  
   CAGE neither pre-trains foundation models nor redistributes training corpora (`_training_data_provenance_status: upstream_model_card_only_no_corpus_redistribution`). Accordingly, upstream training-data licensing warranties rest with the model supplier and must be reviewed during operator procurement (`SA-4` / §3 above) before promoting a model into `prod` (only self-hosted in-cluster vLLM GCS buckets or explicitly AO-approved `SA-9` endpoints may be used).
2. **Verbatim Copyrighted Output Risk (Architectural Scope & Honest Boundary):**  
   CAGE runtime guardrails ([`src/gateway/governance/text_filter.py`](../../../src/gateway/governance/text_filter.py) and NeMo Guardrails Colang flows) enforce deterministic PII, CBRN, prompt-injection, and financial-domain bounds — **CAGE does not implement runtime copyright-similarity or plagiarism scanning over generated text**. In financial advisory workflows, memorization/verbatim reproduction risk is bounded operationally by strict structured JSON tool/recommendation schemas, grounding in internal market/account MCP responses rather than long-form creative prose generation, and mandatory HITL review on consequential actions. Any deployment requiring general free-text copyright filtering must add a dedicated `SA-4` output scanner as a Layer 3 rail before ATO.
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
