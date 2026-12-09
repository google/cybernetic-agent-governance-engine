# Post-PR-0 Golden Verification Baseline

**Date:** `2026-12-09`  
**Base Commit:** `5938d420f9a8accc87c8f0edd585ae4095dca0d5` (`main` after PR 0 `#1061`–`#1070`, Connect Gateway `#1071`–`#1078`, SC-4/UDS `#1079`–`#1080`, and dynamic-assembly guard `#1081`)  
**Purpose:** Reference parity snapshot taken against `main` before PR 1 starts so every subsequent jurisdiction-externalization PR measures regional posture scripts, `oscal_ssp_exporter export --check`, and regional test selections against live post-PR-0 behaviour. (The earlier `6047cd37` blast-radius relocation snapshot remains in [`JURISDICTION_RELOCATION_BASELINE.md`](JURISDICTION_RELOCATION_BASELINE.md).)

---

## 1. Summary Matrix

| Region | Posture Script(s) | `oscal_ssp_exporter export --check` | Regional `pytest` (`-m <marker>`) | Hermetic Subset (`(marker) and (local or unit)`) | `ControlRegistry.active_hash` |
|---|---|---|---|---|---|
| `US_FED` | [`check_ai600_lula_manifests.py`](../../scripts/check_ai600_lula_manifests.py) (`5` manifests, `rc=0`) + `opa test` with domain bundles (`44/44 PASS`, `rc=0`) | `3 file(s) current` (`rc=0`, default & `--ssp`) | `31/14,195`: `20 passed, 11 skipped` (`rc=0`) | `20/14,195`: `20 passed, 0 skipped` (`rc=0`) | `fbb07d62584bf74a` (`8` controls) |
| `EU_ECB` | [`check_eu_ecb_posture.py`](../../scripts/check_eu_ecb_posture.py) (`rc=0`, full & `--skip-universal`) | `1 file(s) current` (`rc=0`, default & `--ssp`) | `67/14,195`: `49 passed, 18 skipped` (`rc=0`) | `49/14,195`: `49 passed, 0 skipped` (`rc=0`) | `52531db3e8033c69` (`8` controls) |
| `APAC_MAS` | [`check_apac_mas_posture.py`](../../scripts/check_apac_mas_posture.py) (`rc=0`, full & `--skip-universal`) | `1 file(s) current` (`rc=0`, default & `--ssp`) | `14/14,195`: `8 passed, 6 skipped` (`rc=0`) | `8/14,195`: `8 passed, 0 skipped` (`rc=0`) | `f1ed10eab6f1a6c9` (`7` controls) |

---

## 2. Posture Script Outputs (All Three Regions)

- **`US_FED` (`check_ai600_lula_manifests.py` + `opa test`):**
  - `uv run --no-sync python scripts/check_ai600_lula_manifests.py` (`rc=0`): validates `5` manifests (`cbrn`, `confabulation`, `data-privacy`, `human-ai-config`, `prompt-injection`).
  - `opa test compliance/postures/us_fed/opa/ src/cage_finance/opa/ src/cage_healthcare/opa/ -v` (`rc=0`, matching [`.github/workflows/security-scan.yml`](../../.github/workflows/security-scan.yml)): `PASS: 44/44`. Invoking `compliance/postures/us_fed/opa/` without `src/cage_finance/opa/` fails `36/36` because `constraints_test.rego` evaluates the `trade.governance` OPA package's `allow` rule.
- **`EU_ECB` (`scripts/check_eu_ecb_posture.py`):**
  - Full run (`rc=0`): checks `2` EU Lula manifests (`lula-validation-eu-ai-act-art9.yaml`, `lula-validation-eu-fria.yaml`), `europe-west1` + `EU_ECB` + `prod` in `eu-prod.tfvars`, audit logging in `eu-dev.tfvars`, structured `SR 26-2` sentinel in `config/thresholds/EU_ECB_BASELINE.json`, and `4` universal Lula manifests (`a52`, `a53`, `a92`, `aarm-vectors`).
  - `--skip-universal` (`rc=0`): omits the `4` universal manifests.
- **`APAC_MAS` (`scripts/check_apac_mas_posture.py`):**
  - Full run (`rc=0`): checks `3` MAS Lula manifests (`lula-validation-mas-feat.yaml`, `lula-validation-mas-notice655.yaml`, `lula-validation-mas-trm-s6.yaml`), `asia-southeast1` + `APAC_MAS` + `prod` in `apac-prod.tfvars`, audit logging in `apac-dev.tfvars`, structured `SR 26-2` sentinel in `config/thresholds/APAC_MAS_BASELINE.json`, and `4` universal Lula manifests.
  - `--skip-universal` (`rc=0`): omits the `4` universal manifests.
- **Cross-Region Policy Drift (`scripts/check_policy_drift.py`, `rc=0`):**
  - Compiles `1` core STPA file, verifies `finance` OPA package `trade.governance`, and verifies `ControlRegistry.active_hash` against disk for all three regions (`APAC_MAS`: `f1ed10eab6f1a6c9`, `EU_ECB`: `52531db3e8033c69`, `US_FED`: `fbb07d62584bf74a`).

Verbatim normalized outputs are recorded in [`posture_checks.json`](post-pr0-golden-baseline/posture_checks.json).

---

## 3. `oscal_ssp_exporter export --check` Per Region

Each region was checked under `CAGE_DEPLOYMENT_REGION=<REGION>` both without `--ssp` and with `--ssp <regional-ssp>`. All `6` invocations exited `0`:

| Region | Profile & Framework Loaded | Domain Thresholds / Control Mappings / Router Sources | Checked Artifacts |
|---|---|---|---|
| `US_FED` | `compliance/oscal/sp800053-profile.yaml` (`framework=NIST SP 800-53 Rev 5 HIGH`) | `domains=['finance', 'healthcare', 'physical_ai']`; `8` controls (`hash: fbb07d62584b`); `NIST` (`13` UCA) + `ISO42001` (`13` UCA); `platform=gcp-gke` (`4` control blocks) | `system-security-plan.yaml`, `component-definition.yaml`, `stpa_compiler_ssp_patch.yaml` |
| `EU_ECB` | `compliance/oscal/eu-ai-act-profile.yaml` (`framework=EU AI Act (Reg 2024/1689) + GDPR`) | `domains=['finance', 'healthcare', 'physical_ai']`; `8` controls (`hash: 52531db3e803`); `EU_AI_ACT` (`12` UCA) + `ISO42001` (`13` UCA); `platform=agnostic` | `system-security-plan-eu-ecb.yaml` |
| `APAC_MAS` | `compliance/oscal/mas-feat-profile.yaml` (`framework=MAS FEAT Principles + MAS Notice 655`) | `domains=['finance', 'healthcare', 'physical_ai']`; `7` controls (`hash: f1ed10eab6f1`); `MAS_FEAT` (`12` UCA) + `ISO42001` (`13` UCA); `platform=agnostic` | `system-security-plan-apac-mas.yaml` |

Normalized outputs and log events are recorded in [`exporter_checks.json`](post-pr0-golden-baseline/exporter_checks.json).

---

## 4. Regional Test Selections (`pytest`)

Run with `PATH="$HOME/.local/bin:$PATH"`, `CAGE_ENV=test`, and `-p no:langsmith -p no:langsmith_plugin`:

- **`-m us_fed`:** `31/14,195` collected (`20 passed, 11 skipped, 0 failed`). The `11` skipped tests are live GKE `@integration` tests requiring `--run-integration` (`3` in `tests/infrastructure/test_data_residency.py`, `8` in `tests/test_compliance_bridge_integration.py`). Hermetic `-m "(us_fed) and (local or unit)"`: `20/14,195` collected, `20 passed`.
- **`-m eu_ecb`:** `67/14,195` collected (`49 passed, 18 skipped, 0 failed`). The `18` skipped tests are `6` live GKE `@integration` tests (`tests/infrastructure/test_data_residency.py`) and `12` `@live_external` partner tests requiring `--run-live-external` (`tests/integrations/provider_01/test_provider_01_live.py`). Hermetic `-m "(eu_ecb) and (local or unit)"`: `49/14,195` collected, `49 passed`.
- **`-m apac_mas`:** `14/14,195` collected (`8 passed, 6 skipped, 0 failed`). The `6` skipped tests are `APAC_MAS`-only live cluster residency checks in `tests/infrastructure/test_data_residency_apac_mas.py` (deployment ConfigMap configured for `US_FED`). Hermetic `-m "(apac_mas) and (local or unit)"`: `8/14,195` collected, `8 passed`.

Exact sorted node IDs and skip summaries are recorded in [`regional_tests.json`](post-pr0-golden-baseline/regional_tests.json).

---

## 5. Supporting Repository Gate Baseline (`5938d420`)

- [`check_oscal_claim_census.py`](../../scripts/check_oscal_claim_census.py) `--verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md`: `rc=0` (`214` census entries validated against `213` OSCAL claims, `0` errors)
- [`check_poam_lula_divergence.py`](../../scripts/check_poam_lula_divergence.py): `rc=0` (`340` POA&M rows audited: `233` closed, `107` open/in-progress; `214` detail sections; `10` active Lula manifests; `24` OSCAL implemented rows; `0` divergences)
- [`check_standard_citations.py`](../../scripts/check_standard_citations.py): `rc=0` (`139` standing violations vs baseline `139`)
- [`check_lula_stub_count.py`](../../scripts/check_lula_stub_count.py): `rc=0` (`33` manifests / `33` Rego bodies, `5` stubs vs baseline `5`; `7` planned, `26` active across `3` SSPs)
- [`check_yaml_unique_keys.py`](../../scripts/check_yaml_unique_keys.py) `--verbose`: `rc=0` (`78` YAML files, `6,192` mappings)
- [`check_mechanism_references.py`](../../scripts/check_mechanism_references.py) `--verbose`: `rc=0` (`51` metrics, `13` alert policies, `5` Lula bridge specs, `67` compliance-bridge surfaces)
- [`check_doc_references.py`](../../scripts/check_doc_references.py): `rc=0` (`187` doc files, `522` structural anchors)
- [`check_import_boundaries.py`](../../scripts/check_import_boundaries.py) `--verbose`: `rc=0` (`204` files in `src/gateway/`, `90` in `src/integrations/`)
- [`check_conformance_sync.py`](../../scripts/check_conformance_sync.py): `rc=0`
- [`check_model_free_install.py`](../../scripts/check_model_free_install.py): `rc=0`

---

## 6. Machine-Readable Snapshots

| File | Contents |
|---|---|
| [`posture_checks.json`](post-pr0-golden-baseline/posture_checks.json) | Normalized stdout/events and exit codes for all regional posture scripts, US OPA tests, and `check_policy_drift.py` |
| [`exporter_checks.json`](post-pr0-golden-baseline/exporter_checks.json) | Normalized `oscal_ssp_exporter export --check` outputs and key log events for `US_FED`, `EU_ECB`, and `APAC_MAS` (both default and `--ssp`) |
| [`regional_tests.json`](post-pr0-golden-baseline/regional_tests.json) | Exact collected node IDs (`all` and `(region) and (local or unit)`), serial outcomes, and skip summaries per region |
