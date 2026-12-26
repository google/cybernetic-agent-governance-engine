---
poam_file: POAM_EU_ECB
region_scope: EU_ECB
primary_framework: "EU AI Act (Reg. 2024/1689) / DORA (Reg. 2022/2554) / GDPR (Reg. 2016/679)"
global_baseline: ISO 42001
version: "1.0"
date: 2026-06-24
see_also:
  - compliance/universal/POAM_ISO42001.md   # universal ISO 42001 AIMS weaknesses (all regions)
  - compliance/us_fed/POAM_US_FED.md     # NIST SP 800-53 / ATO track (US_FED only)
  - compliance/apac_mas/POAM_APAC_MAS.md   # MAS FEAT / Notice 655 / TRM weaknesses (APAC_MAS only)
  - compliance/cross-region/POAM_INDEX.md      # cross-region traceability matrix
---

# Plan of Action and Milestones (POA&M) — EU_ECB

**System:** Cybernetic AI Governance Engine (CAGE) — Governed Financial Advisor
**Reference:** EU AI Act (Reg. 2024/1689), DORA (Reg. 2022/2554), GDPR (Reg. 2016/679), EBA/GL/2023/02
**Region Scope:** `CAGE_DEPLOYMENT_REGION=EU_ECB` only
**Global Baseline:** ISO/IEC 42001:2023 (AI Management System Standard)
**Version:** 1.0
**Date:** 2026-06-08
**Status:** ACTIVE

> **Scope:** This document tracks weaknesses specific to **EU_ECB deployments** governed by the EU AI Act, DORA, and GDPR. Entries are anchored to EU AI Act articles or DORA articles as their primary identifier. ISO 42001 Annex A controls appear as co-framework citations. NIST SP 800-53 has **no legal force** in EU jurisdiction (see `EU_ECB_BASELINE.json` `_comment`).
>
> For universal ISO 42001 AIMS weaknesses (all regions), see [`compliance/universal/POAM_ISO42001.md`](../universal/POAM_ISO42001.md).
> For US_FED-specific NIST SP 800-53 weaknesses, see [`compliance/us_fed/POAM_US_FED.md`](../us_fed/POAM_US_FED.md).
> For APAC_MAS-specific weaknesses, see [`compliance/apac_mas/POAM_APAC_MAS.md`](../apac_mas/POAM_APAC_MAS.md).

---

## POA&M Summary

| Metric          | Count |
| --------------- | ----- |
| **Total Items** | 6     |
| **Critical**    | 1     |
| **High**        | 2     |
| **Moderate**    | 3     |
| **Low**         | 0     |
| **Open**        | 0     |
| **In Progress** | 5     |
| **Closed**      | 1     |

---

## POA&M Items

| POA&M ID | Primary Framework | ISO 42001 Co-ref | Regions | Weakness Description | Detection Method | Risk Level | Scheduled Completion | Resources Required | Status | Milestone |
| -------- | ----------------- | ---------------- | ------- | -------------------- | ---------------- | ---------- | -------------------- | ------------------ | ------ | --------- |
| EU-001 | EU AI Act Art. 27 — Fundamental Rights Impact Assessment | §A.6.1 | EU_ECB | FRIA gating in stub mode — external normative provider credentials not provisioned. Since `refactor/fria-jurisdiction` the `fria` jurisdiction tier ([`FriaTier`](../../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/fria_tier.py)) enforces `CTRL_FRIA_006` in every EU_ECB pipeline, and an enforcing EU_ECB posture refuses to start on the stub provider (`jurisdiction_requirements` posture check). `CAGE_NORMATIVE_PROVIDER=static` (default) therefore cannot run in EU_ECB production. Until credentials are provisioned no independent FRIA validation is available. Under Art. 27, deployers of High-Risk AI systems must perform a documented FRIA before deployment. The stub mode means CAGE cannot demonstrate independent FRIA validation to the EU AI Office or ECB supervisors. **NIST SA-9/CA-7 aspect tracked separately:** [`compliance/us_fed/POAM_US_FED.md#POAM-022`](../us_fed/POAM_US_FED.md). | Code review — `src/gateway/governance/normative_provider.py` | **Critical** | 2026-08-31 | 4 hrs | **In Progress** | ~~Coordinate with external provider team for API key provisioning~~ **🔄 In Progress** — `docs/compliance/eu_ecb/FRIA_ATTESTATION.md` created (2026-06-24); under `POAM-2026-318` Phase 2 (`69df20eb`, PR `#1166`), Terraform [`eu_ecb_normative_provider_guard`](../../../infra/targets/gcp-gke/main.tf) + `CAGE_NORMATIVE_*` wiring in [`infra/modules/gateway/main.tf`](../../../infra/modules/gateway/main.tf) and [`app_secrets`](../../../infra/modules/app_secrets/main.tf) fail closed at plan time when an enforcing `EU_ECB` posture points at `static`, and [`lula-validation-eu-fria.yaml`](../../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/lula/lula-validation-eu-fria.yaml) promoted to `Active` (`EU_ECB` evaluated floor remains `8`, regional `Active` `0 -> 1`). That `Active` rating is strictly an **authoring / IaC-gate milestone**: no live environment provisions external provider credentials yet, so `eu-fria` cannot pass on any cluster until live `EU-001` credentials, `eu-dev` CronJob proof (Phase 4), and DPO sign-off land. |
| EU-002 | DORA Art. 12 — Digital Operational Resilience Testing | §A.8.4 | EU_ECB | No DORA resilience testing performed. DORA Art. 12 requires financial entities to establish, maintain, and review a digital operational resilience testing programme. No DORA-compliant resilience testing has been performed for CAGE in the EU_ECB deployment profile. The WAL LIFO rollback mechanism satisfies DORA Art. 12 at the architectural level, but no formal testing programme with documented results exists. | Gap analysis — DORA Art. 12 | **High** | 2026-09-30 | 40 hrs | **In Progress** | **🔄 In Progress** — `docs/compliance/eu_ecb/DORA_RESILIENCE_TESTING_PROGRAMME.md` created (2026-06-24): 4 test scenarios defined (WAL rollback, Redis fail-closed, governance TLPT, HITL SLA); target Q3/Q4 2026 execution. Pending: test execution and ECB supervisor notification. |
| EU-003 | EU AI Act Art. 6 + Annex III §5(b) — High-Risk AI Registration | §A.5.2 | EU_ECB | EU AI Office registration pending. Under EU AI Act Art. 6 and Annex III Point 5(b), any AI system used by a financial institution to evaluate creditworthiness or gate access to financial resources is a High-Risk AI System. CAGE's governed financial advisor pipeline meets this definition. High-Risk AI systems must be registered in the EU AI Office database before deployment. No registration has been initiated. | Gap analysis — EU AI Act Art. 6, Annex III §5(b) | **High** | 2026-09-30 | 16 hrs | **In Progress** | **🔄 In Progress** — `docs/compliance/eu_ecb/EU_AI_OFFICE_REGISTRATION.md` created (2026-06-24): 5-step registration procedure documented, Art. 11 technical documentation checklist completed, Annex VI self-assessment path identified; pending legal designation of EU authorised representative and registration portal submission. |
| EU-004 | GDPR Art. 35 — Data Protection Impact Assessment | §A.6.2 | EU_ECB | DPIA not integrated with CAGE EU_ECB deployment. GDPR Art. 35 requires a Data Protection Impact Assessment (DPIA) for processing operations that are likely to result in a high risk to the rights and freedoms of natural persons. CAGE's automated creditworthiness evaluation pipeline meets the Art. 35(3)(a) threshold (systematic and extensive evaluation of personal aspects based on automated processing). No DPIA has been conducted or integrated with the EU_ECB deployment profile. | Gap analysis — GDPR Art. 35 | **Moderate** | 2026-09-30 | 24 hrs | **In Progress** | **🔄 In Progress** — `docs/compliance/eu_ecb/GDPR_DPIA.md` created (2026-06-24): processing description, data flow diagram, necessity/proportionality assessment, risk assessment, and GDPR Art. 22 automated decision-making safeguards documented; pending DPO sign-off. |
| EU-005 | EU AI Act Art. 12 — Record-Keeping and Logging Obligations | §A.9.4 | EU_ECB | GDPR-compliant audit log retention schedule not documented. EU AI Act Art. 12 mandates automatic logging of High-Risk AI system operations for the entire operational lifetime. GDPR Art. 5(1)(e) requires personal data to be kept in a form that permits identification of data subjects for no longer than necessary. Authoritative Art. 12 decision records must be retained in the KMS-signed `EvidenceStream` → persistent locked WORM evidence domain (`POAM-2026-197`, ≥ 2555-day lock, verified via `CustodyVerifier`; runtime OTel/Langfuse spans sit in advisor-shared `GOV_WRITABLE` telemetry only and have separate GDPR Art. 5(1)(e) minimisation TTLs). | Gap analysis — EU AI Act Art. 12, GDPR Art. 5(1)(e) | **Moderate** | 2026-08-31 | 8 hrs | **In Progress** | **🔄 In Progress** — `docs/compliance/universal/AUDIT_LOG_RETENTION_SCHEDULE.md` created (2026-06-24): retention periods defined separating authoritative locked WORM audit batches (`POAM-2026-197`) from operational Langfuse telemetry TTLs; closes on DPO sign-off and verified `CustodyVerifier` read-back against a locked ≥ 2555-day WORM bucket in `europe-west1`. |
| EU-006 | GDPR Art. 22(3) — Subject-Initiated Contest & Runtime Oversight Scope | §A.6.1 | EU_ECB | System-triggered human involvement for high-value (`>= EUR 7,500` in [`ConsensusTier`](../../../src/cage_finance/tiers/consensus_tier.py)) and medium-confidence (`[0.70, 0.95)` universal in [`ConfidenceStage`](../../../src/gateway/governance/governor/stages/confidence.py); `[0.70, 0.97)` EU_ECB trade floor in [`TradeConfidenceTier`](../../../src/cage_finance/tiers/trade_confidence_tier.py)) actions is active via `REQUIRE_APPROVAL` parked in [`DeferQueue`](../../../src/gateway/governance/defer_queue.py) for distinct-principal dual-control quorum (`DeferQueue.approve()` / `POST /v1/defer/{id}/escalate`) and single-use `POST_HITL` drift revalidation (`DeferQueue.consume_redemption()`, `SymbolicGovernor.revalidate_post_hitl()`), while sub-`0.70` `DEFER` and `WARRANT_INELIGIBLE` act as turn-terminal epistemic/reliance holds. Post-decision GDPR Art. 22(3) data-subject contestation intake lies at the deploying data controller rather than CAGE's reference runtime, while previously `planned` [`lula-validation-gdpr-art22.yaml`](../../../compliance/lula/lula-validation-gdpr-art22.yaml) lacked runtime-observable assertions against `/v1/compliance/region-posture`. | OSCAL / Lula audit — `compliance/oscal/system-security-plan-eu-ecb.yaml`, `compliance/lula/lula-validation-gdpr-art22.yaml` | **Moderate** | 2026-12-21 | 16 hrs | **Closed** | **✅ Closed (`2026-12-21`, `POAM-2026-318` Phase 3)** — Narrowed [`lula-validation-gdpr-art22.yaml`](../../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/lula/lula-validation-gdpr-art22.yaml) (`✅ Active` authoring milestone — zero live EU clusters exist with authenticated `/v1/compliance/region-posture` + internal token to pass it yet; live `eu-dev` CronJob proof tracked in `POAM-2026-318` Phase 4B) to assert CAGE's runtime-observable oversight configuration (`gateway` blocking evidence + `DeferQueue` not disabled + `EU_ECB` ConfigMap) and authenticated `GET /v1/compliance/region-posture` checks (`EUR 7,500` consensus ceiling, `0.97` trade confidence with `requires_warrant: true`, zero threshold digest drift, and verified `CustodyVerifier` WORM batches in `europe-west1`/`europe-west4`), verified in [`test_region_posture_endpoint.py`](../../../tests/unit/test_region_posture_endpoint.py) and [`test_check_lula_stub_count.py`](../../../tests/unit/test_check_lula_stub_count.py). Post-decision GDPR Art. 22(3) subject-initiated contestation intake is disposed as **adopter-controller responsibility** plugging into CAGE's recorded substrate: decision/`deferred_id` correlation IDs, [`DeferQueue`](../../../src/gateway/governance/defer_queue.py) `DeferToken` records, hash-chained `GOVERNANCE_TRACE` / `GOVERNANCE_DECISION` / `GOVERNANCE_REFUSAL` / `GOVERNANCE_DEFERRAL` records, and [`CustodyVerifier`](../../../src/compliance_bridge/evidence_verifier.py)-verified WORM batches. |

---

## POA&M Process

### Review Cadence

- **Monthly:** Review open items, update milestones, escalate slipped items
- **Quarterly:** ECB supervisor briefing on EU AI Act compliance posture; DORA resilience testing status
- **Annual:** Full EU AI Act Art. 61 post-market monitoring review

### Entry Criteria

New entries are created when:

- EU AI Act, DORA, or GDPR compliance assessments identify weaknesses specific to EU_ECB deployments
- ECB supervisor or EU AI Office feedback identifies gaps
- New EU regulatory guidance (EBA guidelines, EU AI Office decisions) creates new obligations
- Automated Lula validation identifies EU_ECB-specific compliance failures

### Closure Criteria

Items are closed when:

1. Remediation actions are fully implemented for EU_ECB deployment
2. Implementation is verified by the EU Data Protection Officer (DPO) or designated EU compliance officer
3. Supporting evidence (DPIA, FRIA attestation, DORA test results, EU AI Office registration) is archived
4. ECB supervisor is notified of closure for HIGH/CRITICAL items

---

_This document is a living record and must be updated within 5 business days of any status change. SR 26-2 has no legal force in EU jurisdiction — US Federal Reserve guidance is suppressed in EU_ECB OTel spans via the sentinel mechanism (§15.5). For the cross-region traceability matrix, see [`compliance/cross-region/POAM_INDEX.md`](../cross-region/POAM_INDEX.md)._
