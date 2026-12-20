# Regulatory Compliance Profiles

This directory contains regional control-mapping profiles for the CAGE Governance Engine.
Each profile is a JSON file that maps stable Internal Control IDs (`CTRL_*`) to the
authoritative regulatory framework citations for a specific jurisdiction.

## Directory Structure

```
config/
├── compliance/                      ← All regional compliance baselines externalized to packages/cage-jurisdiction-*/
│       (US_FED_BASELINE.json moved to packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/compliance/)
│       (EU_ECB_BASELINE.json moved to packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/compliance/)
│       (APAC_MAS_BASELINE.json moved to packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/compliance/)
└── thresholds/
        (US_FED_BASELINE.json moved to packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/thresholds/)
        (EU_ECB_BASELINE.json moved to packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/thresholds/)
        (APAC_MAS_BASELINE.json moved to packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/thresholds/)
```

## Activation

Set the `CAGE_DEPLOYMENT_REGION` environment variable before starting the gateway:

```bash
# US Federal Reserve deployment (default if unset)
export CAGE_DEPLOYMENT_REGION=US_FED

# European Central Bank / EBA deployment
export CAGE_DEPLOYMENT_REGION=EU_ECB

# MAS Singapore / APAC deployment
export CAGE_DEPLOYMENT_REGION=APAC_MAS
```

The `ControlRegistry` singleton reads this variable at instantiation time and loads
the corresponding `{REGION}_BASELINE.json` file. If the regional file is absent, it
falls back to `config/control_mappings.json` for backward compatibility.

For container deployments, set this in your `values.yaml` or Kubernetes ConfigMap:
```yaml
env:
  - name: CAGE_DEPLOYMENT_REGION
    value: "EU_ECB"
```

## Regional Summary

### US_FED — United States

| Control | Primary Framework |
|---|---|
| `CTRL_AGT_001` | ISO 42001 §A.8.4 (SR 26-2 agentic exclusion applies) |
| `CTRL_WAL_002` | ISO 42001 §A.8.4 |
| `CTRL_TEL_003` | ISO 42001 §A.9.4 |
| `CTRL_MRM_004` | **SR 26-2 §IV** — Model Risk Management |
| `CTRL_OPA_005` | ISO 42001 §A.6.1 |

### EU_ECB — European Union

| Control | Primary Framework |
|---|---|
| `CTRL_AGT_001` | **EU AI Act Art. 6 + Annex III §5(b)** — High-Risk AI Classification |
| `CTRL_WAL_002` | **DORA Art. 12** — Backup and Recovery |
| `CTRL_TEL_003` | **DORA Art. 10** — ICT Incident Detection + EU AI Act Art. 12 Logging |
| `CTRL_MRM_004` | **EBA/GL/2023/02** — Guidelines on Internal Models (replaces SR 26-2) |
| `CTRL_OPA_005` | **EU AI Act Art. 9(5)** + GDPR Art. 22 |
| `CTRL_FRIA_006` | **EU AI Act Art. 27** — Fundamental Rights Impact Assessment *(EU only)* |

> **Note:** `CTRL_FRIA_006` only exists in the EU_ECB profile. Use
> `registry.get_mapping_safe(GovernanceControl.FRIA_ASSESSMENT)` to handle
> regions where this control is absent without raising a `KeyError`.

### APAC_MAS — Singapore

| Control | Primary Framework |
|---|---|
| `CTRL_AGT_001` | **MAS FEAT** — Fairness Principle F1 |
| `CTRL_WAL_002` | **MAS TRM Guidelines §9.1** — Business Continuity |
| `CTRL_TEL_003` | **MAS TRM Guidelines §6.4** — Model Risk Monitoring |
| `CTRL_MRM_004` | **MAS TRM Guidelines §6.3** — AI/ML Controls |
| `CTRL_OPA_005` | **MAS FEAT** — Accountability Principle A1 |

## Adding a New Region

1. Create `config/compliance/{REGION_CODE}_BASELINE.json` using an existing profile as a template.
2. Create `config/thresholds/{REGION_CODE}_BASELINE.json` with regional quantitative values.
   Domain thresholds go under `domains.<section>` (e.g. `domains.finance.cbf.gamma`): the
   kernel deep-merges them onto the global section of `config/governance_thresholds.json`
   at load ([`regional_overlay.py`](../../src/gateway/governance/schemas/regional_overlay.py))
   and the domain's schema validates the result at governor assembly, so an unknown key
   fails startup. Keys starting with `_` are annotations.
3. Add the region code to `SUPPORTED_REGIONS` in
   [`src/gateway/governance/constants.py`](../../src/gateway/governance/constants.py).
4. Set `legacy_citation` inside packaged regional baselines (`_NO_LEGAL_FORCE_MARKER`
   for `EU_ECB` and `APAC_MAS`, consumed data-driven by
   [`oscal_ssp_exporter.py`](../../src/gateway/governance/oscal_ssp_exporter.py) and
   [`gatekeeper.py`](../../src/gateway/governance/causal/gatekeeper.py); the former
   `_EU_LEGACY_CITATION_OVERRIDE` dict in deleted `causal_gatekeeper.py` is retired).
5. Add UCA cross-walk tables to
   [`src/gateway/governance/oscal_ssp_exporter.py`](../../src/gateway/governance/oscal_ssp_exporter.py)
   if the region requires framework-specific OSCAL output.

## Schema

Each baseline JSON file must contain the following top-level keys:

```json
{
  "_comment": "Human-readable description",
  "_schema_version": "1.1.0",
  "_region": "REGION_CODE",
  "_jurisdiction": "Country or region name",
  "_primary_prudential_authority": "Regulator name",
  "_references": ["List of authoritative regulatory documents"],
  "CTRL_AGT_001": { ... },
  "CTRL_WAL_002": { ... },
  "CTRL_TEL_003": { ... },
  "CTRL_MRM_004": { ... },
  "CTRL_OPA_005": { ... }
}
```

Each control entry must contain:
- `internal_id` — stable `THR-*` identifier
- `primary_framework` — the authoritative regulatory citation for this region
- `co_frameworks` — list of supplementary framework citations
- `legacy_citation` — backward-compat citation for SIEM consumers (suppress SR 26-2 in non-US regions)
- `scope` — `"agentic"` or `"traditional_ml"`
- `description` — human-readable explanation including regional regulatory context

## Layered Compliance Architecture

CAGE uses a strictly layered compliance architecture:

### Global Baseline (ISO 42001)
The global baseline posture is **ISO 42001 only**. All deployments — regardless of region or jurisdiction — carry the universal ISO 42001 checks enforced statically on every PR in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (`Lint`, `Pytest Logic Tests`, `check_lula_stub_count.py`, and posture/OSCAL parity checks) and evaluated against a live cluster via `infra/modules/lula_cron/` and [`scripts/staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh). *(There is currently **no automated `v<X.Y.Z>` tag-creation release gate** blocking stable tags on live ISO 42001 `lula validate` execution, and ISO 42001 `A.5.2`, `A.5.3`, and `A.9.2` report `insufficient_traffic` on staging; see `POAM-2026-323` and `POAM-2026-297` in [`docs/POAM.md`](../../docs/POAM.md).)*

### Regional Additive Layers
Geographic- and jurisdiction-specific compliance postures are implemented as **strictly additive, independently configurable layers** on top of the ISO 42001 baseline. They are activated by the `CAGE_DEPLOYMENT_REGION` environment variable.

| File | Region | Activation | Frameworks |
|------|--------|------------|------------|
| `packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/compliance/US_FED_BASELINE.json` | US Federal | `CAGE_DEPLOYMENT_REGION=US_FED` | NIST SP 800-53, FedRAMP |
| `packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/compliance/EU_ECB_BASELINE.json` | EU/ECB | `CAGE_DEPLOYMENT_REGION=EU_ECB` | EU AI Act, GDPR, DORA, SR 26-2 |
| `packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/compliance/APAC_MAS_BASELINE.json` | APAC/MAS | `CAGE_DEPLOYMENT_REGION=APAC_MAS` | MAS FEAT, MAS TRM, MAS Notice 655, SR 26-2 |

### Non-Negotiable Rules
1. Regional postures **must never** be embedded in, required by, or merged into the global ISO 42001 posture.
2. Regional gates **must not** be treated as prerequisites for the global stable tag.
3. CI verifies universal ISO 42001 posture/schema checks in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml); **no automated `v<X.Y.Z>` tag-creation gate enforces live `lula validate` before tagging** (`POAM-2026-323`).
4. Regional compliance gates ([`eu-ecb-compliance.yml`](../../.github/workflows/eu-ecb-compliance.yml), [`apac-mas-compliance.yml`](../../.github/workflows/apac-mas-compliance.yml), and `US_FED` controls) scope region-specific posture checks independently.
5. All regional baseline files carry `"_baseline_type": "additive_regional_layer"` to make this relationship machine-readable and self-documenting.
