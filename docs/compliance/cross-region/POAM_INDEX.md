---
poam_file: POAM_INDEX
region_scope: ALL
version: "1.0"
date: 2026-06-08
---

# POA&M Master Index — Legacy Per-Region Trackers

> **Authoritative Master Register:** All active `POAM-2026-NNN` items, live closure statuses, and verification evidence are tracked in [`docs/POAM.md`](../../POAM.md). The counts below summarize only the legacy per-region markdown trackers retained for cross-reference.

**System:** Cybernetic AI Governance Engine (CAGE) — Governed Financial Advisor
**Status:** LEGACY CROSS-REFERENCE INDEX (See [`docs/POAM.md`](../../POAM.md) for current authoritative status)

---

## File Registry

| File | Region Scope | Primary Framework | Entries | Open | In Progress | Closed |
|---|---|---|---|---|---|---|
| [`compliance/universal/POAM_ISO42001.md`](../universal/POAM_ISO42001.md) | ALL | ISO/IEC 42001:2023 | 8 | 4 | 1 | 3 |
| [`compliance/us_fed/POAM_US_FED.md`](../us_fed/POAM_US_FED.md) | US_FED | NIST SP 800-53 Rev. 5 + NIST AI 600-1 | 30 | 14 | 8 | 8 |
| [`compliance/eu_ecb/POAM_EU_ECB.md`](../eu_ecb/POAM_EU_ECB.md) | EU_ECB | EU AI Act / DORA / GDPR | 6 | 0 | 5 | 1 |
| [`compliance/apac_mas/POAM_APAC_MAS.md`](../apac_mas/POAM_APAC_MAS.md) | APAC_MAS | MAS FEAT / Notice 655 / TRM | 4 | 1 | 3 | 0 |
| **Raw Row Sum** | | | **48** | **19** | **17** | **12** |
| **Deduplicated Total** | | | **46** | **19** | **17** | **10** |

> **Note:** POAM-018 and POAM-019 appear in both `POAM_US_FED.md` (NIST AU-9/SC-7 aspect) and `POAM_ISO42001.md` (ISO 42001 §A.9.4 universal aspect). Both are High and Closed; the **Deduplicated Total** counts them once (under ISO42001), the **Raw Row Sum** counts every row. Both totals are checked against the trackers by `scripts/check_poam_lula_divergence.py`. POAM-022 appears in `POAM_US_FED.md` (NIST SA-9/CA-7 aspect) and is cross-referenced to `POAM_EU_ECB.md#EU-001` (EU AI Act Art. 27 aspect). `POAM_US_FED.md` v2.2 (2026-06-15) added 7 NIST AI 600-1 items (AI600-001 through AI600-007), raising the US_FED entry count from 23 to 30.

---

## Cross-Reference Matrix

Entries that appear in multiple files or have explicit `see-also` relationships:

| Entry | File | Cross-Reference | Relationship |
|---|---|---|---|
| POAM-018 | `POAM_US_FED.md` | `POAM_ISO42001.md#POAM-018` | Same weakness; NIST AU-9 aspect (US_FED) + ISO 42001 §A.9.4 aspect (ALL) |
| POAM-019 | `POAM_US_FED.md` | `POAM_ISO42001.md#POAM-019` | Same weakness; NIST AU-9/SC-7 aspect (US_FED) + ISO 42001 §A.9.4 aspect (ALL) |
| POAM-022 | `POAM_US_FED.md` | `POAM_EU_ECB.md#EU-001` | Split entry; NIST SA-9/CA-7 aspect (US_FED) + EU AI Act Art. 27 aspect (EU_ECB) |
| EU-001 | `POAM_EU_ECB.md` | `POAM_US_FED.md#POAM-022` | Split entry; EU AI Act Art. 27 aspect (EU_ECB) + NIST SA-9/CA-7 aspect (US_FED) |

---

## ISO 42001 Annex A Coverage Map

Which ISO 42001 Annex A controls and Clauses have POAM entries vs. which are untracked:

| ISO 42001 Control | Description | POAM Entries | Lula Manifest | Coverage |
|---|---|---|---|---|
| §4 (Clause) | Context of the organization | — | — | ⬜ Not tracked |
| §6.1 (Clause) | Risk treatment / STPA | ISO-002, POAM-008 (US_FED) | — | 🟡 Partial |
| §6.2 (Clause) | AI objectives | — | — | ⬜ Not tracked |
| §8 (Clause) | Operational planning | — | — | ⬜ Not tracked |
| §9.1 (Clause) | Performance evaluation | ISO-003 | — | 🟡 Partial |
| §9.3 (Clause) | Management review | ISO-003 | — | 🟡 Partial |
| §10.2 (Clause) | Corrective action | POAM-004, POAM-020 (US_FED) | — | 🟡 Partial |
| §A.4 | Resource Management | ISO-001 | — | 🟡 Partial |
| §A.5.2 | Social Impact Assessment / Bias Monitoring (`A.5.2` custody metric) | POAM-001 (US_FED), MAS-001 (APAC_MAS) | [`lula-validation-a52.yaml`](../../../compliance/lula/lula-validation-a52.yaml) | ✅ Active Lula (`/v1/metrics/A.5.2` custody verification) |
| §A.5.3 | System Lifecycle Telemetry (`A.5.3` custody metric) | — | [`lula-validation-a53.yaml`](../../../compliance/lula/lula-validation-a53.yaml) | ✅ Active Lula (`/v1/metrics/A.5.3` custody verification) |
| §A.6.1 | Policy Enforcement | POAM-012 (US_FED), EU-001 (EU_ECB), ISO-004 | [`lula-validation-sc4.yaml`](../../../compliance/lula/lula-validation-sc4.yaml) | 🔶 Stub (OPA config presence only; NIST SC-4 shared-resource isolation tracked in `POAM-2026-265`) |
| §A.6.2 | Data Governance | EU-004 (EU_ECB), MAS-003 (APAC_MAS) | — | 🟡 Partial |
| §A.8.3 | Supply Chain | POAM-006, POAM-013, POAM-017, POAM-023 (US_FED) | — | 🟡 Partial |
| §A.8.4 | WAL / Continuity | EU-002 (EU_ECB) | — | 🟡 Partial |
| §A.9.2 | Access Control | POAM-001, POAM-002 (US_FED) | [`lula-validation-ac2.yaml`](../../../compliance/lula/lula-validation-ac2.yaml), [`lula-validation-ac3.yaml`](../../../compliance/lula/lula-validation-ac3.yaml) | 🔶 Stub (`ac2`; `ac3` config presence only pending live `PUT /v1/policies` refusal probe under `POAM-2026-266`) |
| §A.9.3 | Network / Data Protection | POAM-007, POAM-011, POAM-014 (US_FED) | [`lula-validation-ia3.yaml`](../../../compliance/lula/lula-validation-ia3.yaml), [`lula-validation-sc8.yaml`](../../../compliance/lula/lula-validation-sc8.yaml) | ✅ Active Lula (`sc8` checks Memorystore CA pinning only, so it does not evidence POAM-011) |
| §A.9.4 | Telemetry / Monitoring | POAM-018→ISO, POAM-019→ISO, EU-005 (EU_ECB), MAS-002, MAS-004 (APAC_MAS) | [`lula-validation-a53.yaml`](../../../compliance/lula/lula-validation-a53.yaml) | ✅ Active Lula (see `A.5.3` custody verification above) |
| §A.9.2 (privacy) | Data Privacy / PII (`A.9.2` custody metric) | — | [`lula-validation-a92.yaml`](../../../compliance/lula/lula-validation-a92.yaml) | ✅ Active Lula (`/v1/metrics/A.9.2` custody verification) |

**Legend:** ✅ Active Lula = production-ready Lula manifest | 🔶 Stub Lula = manifest exists but requires cluster configuration | 🟡 Partial = POAM entry exists but no Lula manifest | ⬜ Not tracked = no POAM entry and no Lula manifest

---

## Severity Summary by Region

| Severity | ISO42001 (ALL) | US_FED SP800-53 | US_FED AI600-1 | EU_ECB | APAC_MAS | Total |
|---|---|---|---|---|---|---|
| **Critical** | 0 | 4 | 2 | 1 | 0 | 7 |
| **High** | 2 | 11 | 5 | 2 | 2 | 22 |
| **Moderate** | 5 | 6 | 0 | 3 | 2 | 16 |
| **Low** | 1 | 0 | 0 | 0 | 0 | 1 |
| **Total** | 8 | 21 | 7 | 6 | 4 | 46 |

> **Note:** POAM-012 (SC-12, High) closed 2026-06-08 — `routing_seal.py` fail-fast guard implemented (Sprint 1, BLOCKER-02) and `CAGE_SEAL_ENFORCEMENT=log` bypass guard added (BLOCKER-03). US_FED SP800-53 open count reduced from 12 to 11. Seven NIST AI 600-1 items (AI600-001 through AI600-007) added in POAM_US_FED v2.1 (2026-06-15).

---

## Status Summary by Region

| Status | ISO42001 (ALL) | US_FED SP800-53 | US_FED AI600-1 | EU_ECB | APAC_MAS | Total |
|---|---|---|---|---|---|---|
| **Open** | 4 | 12 | 2 | 1 | 1 | 20 |
| **In Progress** | 1 | 3 | 5 | 5 | 3 | 17 |
| **Closed** | 3 | 6 | 0 | 0 | 0 | 9 |
| **Total** | 8 | 21 | 7 | 6 | 4 | 46 |

> **Note:** Totals above reflect POAM-012 closure (2026-06-08), the addition of 7 NIST AI 600-1 items in POAM_US_FED v2.1 (2026-06-15), POAM-017 closure (2026-10-30), POAM-021 reopening (2026-11-05), POAM-024 (ISO42001) + POAM-023 (US_FED) closures (2026-11-12), and POAM-007 (US_FED) closure (2026-11-13). The File Registry table counts 30 entries for US_FED (23 SP 800-53 + 7 AI 600-1). Excluding POAM-018 and POAM-019 (counted once under ISO42001), the Status Summary reflects 21 SP 800-53 entries (12 Open, 3 In Progress, 6 Closed) plus 7 AI 600-1 entries. The 2026-11-08 closure-evidence audit withdrew six closures that cited no runnable evidence: POAM-003, POAM-007 and POAM-020 (US_FED, with POAM-007 re-closed on 2026-11-13 after `#733` + certified Gate W `8956f505` verification) and POAM-023 and POAM-024 (ISO42001, with POAM-024 re-closed on 2026-11-12 after certified clean-room Gate W verification), with POAM-021 (US_FED) already reopened; EU-006 is counted from its addition. Columns are deduplicated (POAM-018/019 under ISO42001).

---

## Lula Validation Linkage

Which POAM entries have a corresponding Lula validation manifest:

| Lula Manifest | Region | ISO 42001 Control | NIST Control | POAM Entries Covered |
|---|---|---|---|---|
| [`lula-validation-a52.yaml`](../../../compliance/lula/lula-validation-a52.yaml) | ALL | §A.5.2 | — | POAM-001 (US_FED), MAS-001 (APAC_MAS) |
| [`lula-validation-a53.yaml`](../../../compliance/lula/lula-validation-a53.yaml) | ALL | §A.5.3 | AU-12 | POAM-003 (US_FED, Open — operational telemetry only) |
| [`lula-validation-a92.yaml`](../../../compliance/lula/lula-validation-a92.yaml) | ALL | §A.9.2 | — | — |
| [`lula-validation-aarm-vectors.yaml`](../../../compliance/lula/lula-validation-aarm-vectors.yaml) | ALL | §A.5.2, §A.9.4 | — | — |
| [`lula-validation-sc4.yaml`](../../../compliance/lula/lula-validation-sc4.yaml) | US_FED | §A.6.1 | SC-4 | POAM-012 (US_FED); 🔶 Stub (`POAM-2026-265`: OPA config presence only) |
| [`lula-validation-ac2.yaml`](../../../compliance/lula/lula-validation-ac2.yaml) | US_FED | §A.9.2 | AC-2 | POAM-001 (US_FED) |
| [`lula-validation-ac3.yaml`](../../../compliance/lula/lula-validation-ac3.yaml) | US_FED | §A.9.2 | AC-3 | POAM-002 (US_FED); 🔶 Stub (`POAM-2026-266`: config presence only) |
| [`lula-validation-au12.yaml`](../../../compliance/lula/lula-validation-au12.yaml) | US_FED | §A.9.4 | AU-12 | POAM-003 (US_FED, Open) |
| [`lula-validation-metrics.yaml`](../../../compliance/lula/lula-validation-metrics.yaml) | US_FED | §A.9.4 | AU-12 | — (Prometheus GMP `PodMonitoring`, operational telemetry) |
| [`lula-validation-cm6.yaml`](../../../compliance/lula/lula-validation-cm6.yaml) | US_FED | §10.2 | CM-6 | — |
| [`lula-validation-ia3.yaml`](../../../compliance/lula/lula-validation-ia3.yaml) | US_FED | §A.9.3 | IA-3 | POAM-007 (US_FED, Closed; ✅ Active Lula) |
| [`lula-validation-ia5.yaml`](../../../compliance/lula/lula-validation-ia5.yaml) | US_FED | §A.9.3 | IA-5 | — |
| [`lula-validation-ir6.yaml`](../../../compliance/lula/lula-validation-ir6.yaml) | US_FED | §6.1 | IR-6 | POAM-008 (US_FED) |
| [`lula-validation-ra5.yaml`](../../../compliance/lula/lula-validation-ra5.yaml) | US_FED | §A.8.3 | RA-5 | POAM-010 (US_FED, Closed on `pip-audit` + Trivy/Syft; Python CycloneDX SBOM leg corrected 2026-11-15 under POAM-2026-221) |
| [`lula-validation-sc8.yaml`](../../../compliance/lula/lula-validation-sc8.yaml) | US_FED | §A.9.3 | SC-8 | POAM-2026-086 (Memorystore CA pinning; ✅ Active Lula). Not POAM-011 (US_FED, Open): its only check is `redis_ca_pinned` (POAM-2026-219) |
| [`lula-validation-si2.yaml`](../../../compliance/lula/lula-validation-si2.yaml) | US_FED | §A.8.3 | SI-2 | POAM-013, POAM-017, POAM-023 (US_FED; ✅ Active Lula) |
| `60de5c2f:compliance/lula/lula-validation-tqp007.yaml` (retired under `POAM-2026-317`) | ALL | §A.4 / §A.8.4 | SC-5 | — (🔶 Superseded stub: checked gateway readiness and `REDIS_URL`, not fail-closed quota enforcement, so it evidenced neither ISO-001 nor ISO-004; POAM-2026-219 / retired POAM-2026-317) |

---

## Architectural Invariants

| Invariant | Status |
|---|---|
| ISO 42001 is the universal baseline | ✅ `POAM_ISO42001.md` is the root document; all regional files declare `global_baseline: ISO 42001` |
| Regional postures are additive and modular | ✅ `POAM_EU_ECB.md` and `POAM_APAC_MAS.md` contain only region-specific entries; no NIST control IDs appear as primary IDs |
| Monorepo is single source of truth | ✅ All five POAM files live in `docs/`; no external tracking system |
| Audit trail continuity | ✅ All original POAM-NNN IDs retained; moved entries carry `originally-in` annotations |
| Lula validation alignment | ✅ Lula manifests use `cage.region` annotations (ALL / US_FED); POAM `Regions` column mirrors this pattern |
| Layered posture (`config/compliance/README.md`) | ✅ Universal checks remain ISO 42001-only; regional postures (`eu-ecb-compliance.yml`, `apac-mas-compliance.yml`, `us_fed`) are additive layers — POAM structure matches this architecture (missing `v<X.Y.Z>` tag release gate tracked in `POAM-2026-323`) |
| SR 26-2 suppression | ✅ US Federal Reserve guidance suppressed in EU_ECB and APAC_MAS OTel spans via sentinel mechanism; not referenced as primary framework in EU/APAC POAM files |

---

_This index is updated whenever any POAM file is modified. Last updated: 2026-11-15._
