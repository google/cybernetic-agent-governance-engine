# OSCAL Compliance Artifacts

This directory contains **OSCAL (Open Security Controls Assessment Language)** artifacts for the Cybernetic Governance Engine. OSCAL is a NIST-standardized machine-readable format for expressing security controls, component definitions, system security plans, and assessment results.

---

## What is OSCAL?

OSCAL provides a standardized, machine-readable framework for documenting and assessing security and privacy controls. Instead of static Word documents, OSCAL enables:

- **Automated assessment** via tools like [Lula](https://github.com/defenseunicorns/lula) and `oscal-cli`
- **Cross-framework traceability** between ISO 42001, NIST SP 800-53, FedRAMP, and CMMC
- **Continuous compliance** by linking control documentation to live Kubernetes assertions
- **ATO support** by generating Assessment Results in formats accepted by authorization officials

---

## OSCAL Artifacts in This Directory

| File                                                                         | Standard             | Purpose                                                                                                       | Status    |
| ---------------------------------------------------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------- | --------- |
| [`component-definition.yaml`](./component-definition.yaml)                   | ISO/IEC 42001:2023   | Maps ISO 42001 Annex A controls (A.5.2, A.5.3, A.9.2, SC-4) to gateway, OPA, and NeMo components              | ✅ Active |
| [`sp800-53-component-definition.yaml`](./sp800-53-component-definition.yaml) | NIST SP 800-53 Rev 5 | Maps 15 HIGH-baseline SP 800-53 controls across 7 system components (see table below)                         | ✅ Active |
| [`information-type-registry.yaml`](./information-type-registry.yaml)         | NIST SP 800-60       | Defines information types processed by the system with confidentiality/integrity/availability categorizations | ✅ Active |

---

## SP 800-53 Controls Mapped

The [`sp800-53-component-definition.yaml`](./sp800-53-component-definition.yaml) covers these 15 HIGH-baseline controls across 7 components (statuses kept in sync with [`sp800-53-component-definition.yaml`](./sp800-53-component-definition.yaml) and [`evidence_claim_census.jsonl`](./evidence_claim_census.jsonl) via [`scripts/check_oscal_claim_census.py`](../../scripts/check_oscal_claim_census.py)):

| Control | Title                                      | Component                                        | Status             |
| ------- | ------------------------------------------ | ------------------------------------------------ | ------------------ |
| AC-3    | Access Enforcement                         | Governance Gateway + OPA Policy Engine           | partial            |
| AC-6    | Least Privilege                            | OPA Policy Engine                                | partial            |
| AU-9    | Protection of Audit Information            | Compliance Bridge                                | partial (see POAM) |
| AU-12   | Audit Record Generation                    | Governance Gateway                               | partial            |
| CA-7    | Continuous Monitoring                      | Compliance Bridge                                | partial            |
| IA-2    | Identification and Authentication          | GCP/GKE Infrastructure                           | partial            |
| IA-3    | Device Identification and Authentication   | OPA Policy Engine                                | partial            |
| IR-6    | Incident Reporting                         | Compliance Bridge                                | partial            |
| RA-3    | Risk Assessment                            | STPA Safety Validator                            | partial            |
| SC-7    | Boundary Protection                        | GCP/GKE Infrastructure                           | partial            |
| SC-8    | Transmission Confidentiality and Integrity | GCP/GKE Infrastructure                           | partial            |
| SC-12   | Cryptographic Key Establishment            | Governance Gateway                               | implemented        |
| SI-3    | Malicious Code Protection                  | Deterministic Input Screening and PII Redaction  | partial            |
| SI-4    | System Monitoring                          | STPA Safety Validator                            | partial            |
| SI-10   | Information Input Validation               | Deterministic Input Screening and PII Redaction  | partial            |

---

## ISO 42001 Controls Mapped

The [`component-definition.yaml`](./component-definition.yaml) covers these ISO 42001 Annex A controls:

| Control | Title                      | Component                                 | Status                |
| ------- | -------------------------- | ----------------------------------------- | --------------------- |
| A.5.2   | Social Impact Assessment   | Python Governance Gateway                 | partially-implemented |
| A.5.3   | Logging and Monitoring     | Python Governance Gateway                 | partially-implemented |
| A.9.2   | Data Transfer to Suppliers | Deterministic PII Redaction (Presidio + regex) | partially-implemented |
| SC-4    | Fiscal Limits (custom)     | OPA Policy Engine                         | partially-implemented |

> **ISO 42001 `A.5.2` / `A.5.3` / `A.9.2` status note:** [`system-security-plan.yaml`](./system-security-plan.yaml) (`b4147fa0-1218-5bec-ac26-e865c97860bb`, `f6727939-02e8-5e7e-89ba-c8eca86b1328`, `2e49d4f3-0953-5b30-8140-207868d2645c`) records all three as `partially-implemented` (`WEAKER` in [`evidence_claim_census.jsonl`](./evidence_claim_census.jsonl)). Because CAGE is a non-operating reference architecture with no production deployment (`system-security-plan*.yaml` `metadata.remarks` / `assurance-posture`), these controls are permanently *demonstrated* in mechanism rather than continuously satisfied at rest (`not-satisfied` / `insufficient_traffic` on idle staging; permanent architectural acceptance [`POAM-2026-297`](../../docs/POAM.md#accepted-risks)).

---

## How to Validate OSCAL Files

### Using Lula (Kubernetes-native)

```bash
# Validate against a running cluster
lula validate --input compliance/oscal/component-definition.yaml

# Validate the SP 800-53 definition
lula validate --input compliance/oscal/sp800-53-component-definition.yaml

# Run all Lula validations and generate Assessment Results
lula validate \
  --input compliance/oscal/sp800-53-component-definition.yaml \
  --output compliance/oscal/assessment-results.yaml
```

### Using Lula schema linter (offline OSCAL schema validation, enforced in CI)

```bash
# Lint OSCAL YAML/JSON documents against embedded OSCAL schemas (comma-separated)
lula tools lint -l warn -f \
  compliance/oscal/component-definition.yaml,compliance/oscal/sp800-53-component-definition.yaml,compliance/oscal/common-controls-catalog.yaml,compliance/oscal/components/cage_client_sdk.yaml
```

### Using oscal-cli (offline schema validation)

```bash
# Install oscal-cli
brew install oscal-cli  # macOS
# or: https://github.com/usnistgov/oscal-cli/releases

# Validate component definition schema
oscal-cli component-definition validate compliance/oscal/component-definition.yaml
oscal-cli component-definition validate compliance/oscal/sp800-53-component-definition.yaml
```

### Python YAML syntax check

```bash
python3 -c "
import yaml
files = [
    'compliance/oscal/component-definition.yaml',
    'compliance/oscal/sp800-53-component-definition.yaml',
    'compliance/oscal/information-type-registry.yaml',
]
for f in files:
    try:
        yaml.safe_load(open(f))
        print(f'OK: {f}')
    except Exception as e:
        print(f'ERROR: {f}: {e}')
"
```

### Automated validation (Kubernetes CronJob)

Lula validations are invoked periodically (standalone Terraform CronJob tracked under `POAM-2026-195`, retiring `385e502e:src/compliance_bridge/lula_scheduler.py` and `de5534ac:deployment/k8s/lula-cron.yaml`) and store OSCAL Assessment Results ingested by the compliance bridge audit workflow.

---

## How ISO 42001 and SP 800-53 Definitions Relate

The two component definition files are **complementary, not redundant**:

```
component-definition.yaml          sp800-53-component-definition.yaml
(ISO 42001 controls)               (NIST SP 800-53 controls)
       │                                        │
       ▼                                        ▼
  A.5.2: Social Impact          AC-3: Access Enforcement
  A.5.3: Logging & Monitoring   AU-12: Audit Record Generation
  A.9.2: Data to Suppliers      SI-10: Input Validation
  SC-4:  Fiscal Limits          CA-7: Continuous Monitoring
       │                                        │
       └──────────────┬─────────────────────────┘
                      ▼
            Lula Validation Files
            (compliance/lula/)
                      │
                      ▼
            OSCAL Assessment Results
            (MinIO/GCS object storage)
```

The ISO 42001 definition (`component-definition.yaml`) has `props` linking to its SP 800-53 companion via `sp800-53-companion-definition`. Both files share the same Lula validation stubs in [`compliance/lula/`](../lula/).

---

## Related Documents

| Document                                                                                             | Purpose                                                                      |
| ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| [`compliance/ssp/SYSTEM_SECURITY_PLAN_OUTLINE.md`](../ssp/SYSTEM_SECURITY_PLAN_OUTLINE.md)           | System Security Plan (SSP) outline — full security posture narrative         |
| [`compliance/categorization/FIPS199_CATEGORIZATION.md`](../categorization/FIPS199_CATEGORIZATION.md) | FIPS 199 system categorization: **HIGH** (C), **HIGH** (I), **MODERATE** (A) |
| [`compliance/continuous-monitoring/ISCM_STRATEGY.md`](../continuous-monitoring/ISCM_STRATEGY.md)     | Information Security Continuous Monitoring (ISCM) strategy                   |
| [`compliance/lula/`](../lula/)                                                                       | Lula validation manifests for automated control assertions                   |
| [`docs/POAM.md`](../../docs/POAM.md)                                                                 | Plan of Action and Milestones — open findings and remediation timelines      |
| [`compliance/cross-region/GOVERNANCE_CROSSWALK.md`](../../docs/compliance/cross-region/GOVERNANCE_CROSSWALK.md)                                 | Cross-framework mapping: ISO 42001 ↔ NIST SP 800-53 ↔ NIST AI RMF            |

---

## OSCAL Control Origination Legend

| Value             | Meaning                                                     |
| ----------------- | ----------------------------------------------------------- |
| `system-specific` | Control is implemented entirely by this system's components |
| `inherited`       | Control is provided by an underlying platform (GCP/GKE)     |
| `hybrid`          | Control is partially implemented here, partially inherited  |

---

## Lula Validation Files

| File                                                             | Controls              | Type             |
| ---------------------------------------------------------------- | --------------------- | ---------------- |
| [`lula-validation-a52.yaml`](../lula/lula-validation-a52.yaml)   | ISO 42001 A.5.2       | ISO 42001        |
| [`lula-validation-a53.yaml`](../lula/lula-validation-a53.yaml)   | ISO 42001 A.5.3       | ISO 42001        |
| [`lula-validation-a92.yaml`](../lula/lula-validation-a92.yaml)   | ISO 42001 A.9.2       | ISO 42001        |
| [`lula-validation-sc4.yaml`](../lula/lula-validation-sc4.yaml)   | SC-4 Config (`Stub`)  | ISO 42001/Custom |
| [`lula-validation-au12.yaml`](../lula/lula-validation-au12.yaml) | SP 800-53 AU-12       | SP 800-53        |
| [`lula-validation-ac3.yaml`](../lula/lula-validation-ac3.yaml)   | SP 800-53 AC-3 (`Stub`) | SP 800-53      |
| [`lula-validation-ra5.yaml`](../lula/lula-validation-ra5.yaml)   | SP 800-53 RA-5        | SP 800-53        |
| [`lula-validation-cm6.yaml`](../lula/lula-validation-cm6.yaml)   | SP 800-53 CM-6 / CA-7 | SP 800-53        |
| [`lula-validation-ir6.yaml`](../lula/lula-validation-ir6.yaml)   | SP 800-53 IR-6        | SP 800-53        |
