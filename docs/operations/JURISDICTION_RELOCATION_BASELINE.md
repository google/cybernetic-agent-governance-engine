# Jurisdiction Relocation Blast-Radius Baseline (`APAC_MAS`, naive move)

**Date:** `2026-12-07`  
**Host:** `x86_64` Linux workstation (`24` CPUs), one `CPython 3.12.16` virtualenv per measured tree  
**Base Commit:** `6047cd3776f90482a9e7e1d8f50b740c24bad8d6` (`main` at measurement time)  
**Harness:** [`measure_jurisdiction_relocation.py`](../../scripts/measure_jurisdiction_relocation.py) with [`jurisdiction_relocation.py`](../../scripts/lib/jurisdiction_relocation.py) (unit tests: [`test_jurisdiction_relocation_harness.py`](../../tests/unit/test_jurisdiction_relocation_harness.py))  
**Headline:** `git mv`-ing the eight `APAC_MAS` jurisdiction artifacts into a package data directory, with no code change, turns **181** passing tests into **60 failures + 121 errors** across **34** test files. Only **7** of those 34 files name a moved file. Collection drops from **14,081** to **14,078** test IDs. **6** of the **37** gate scripts `.github/workflows/ci.yml` invokes fail outright, and **6** more still exit `0` but no longer open any moved artifact. At runtime, `APAC_MAS`'s PII-retention authority and prompt-injection citation silently fall back to `ISO 42001 A.9.2` (exit `0`). These numbers **reproduce exactly** the earlier throwaway measurement (`181` / `34`, `7` / `34`, `6` / `37`, `14,081 -> 14,078`, the same citation fallback); the only difference is the reduced-coverage gate count, which [§5](#5-gates) explains. **Planted defects** (one per artifact): **64** detector hits in the untouched tree, **0** in the relocated tree. 6 are lost by checks that keep passing (including the reviewer's 2/2 -> 0/2), 3 vanish with uncollected test IDs, 55 are masked by checks that already fail, and no artifact is unguarded before the move.

---

## 1. Verbatim Invocation

```bash
export PATH="$HOME/.local/bin:$PATH"   # wherever jq, opa, uv, helm, lula and terraform live
uv sync --frozen --offline --all-groups --all-extras   # the harness's own interpreter (needs defusedxml)
uv run --no-sync python scripts/measure_jurisdiction_relocation.py \
  --rev 6047cd3776f90482a9e7e1d8f50b740c24bad8d6 \
  --workdir /tmp/cage-relocation-6047cd37
```

**Notes on reproduction parameters:**
- **Defaults used:** `--workers 22` for whole-suite runs (as in the earlier measurement), `--restricted-workers 12` for re-runs, `--gate-jobs 6` per tree, `--rerun-timeout 900` (per-test timeout in re-runs), `--validate-artifact compliance_baseline` (masking check, [§6](#6-planted-defects)). `--workdir` defaults to a fresh temporary directory.
- **Fails closed** on a missing tool on `PATH` (it lists every missing one), a virtualenv whose `gateway` package does not resolve to its own tree's `src/`, a planted defect whose anchor text is absent or ambiguous, a tree that does not restore cleanly after a planted defect, and a `ci.yml` gate script the harness does not run (override: `--allow-gate-drift`).
- **Read-only for the source checkout:** both trees are `git clone --shared` checkouts under `<workdir>/trees/`. Results land in `<workdir>/results/` (`results.json`, `summary.json`, `summary.md`, `failures.tsv`, `gates.tsv`, `mutations.tsv`), raw logs in `<workdir>/logs/`. `--report-only` re-derives the comparison from those logs and re-renders the reports without running anything.
- **Offline:** each tree's virtualenv is built from the local `uv` cache (`--offline`); pass `--online` when the cache is cold.
- **Total wall clock:** `102` min on this host, `72` min of it in the planted-defect step.

---

## 2. Verified Host Toolchain

| Tool | Version | Notes |
|---|---|---|
| Python | `3.12.16` | One `uv sync --frozen --offline --all-groups --all-extras` virtualenv per tree: `311` packages, the same set as a developer `.venv`, with the editable install pointing at that tree's own `src/` |
| `uv` | `0.13.13` | Builds the per-tree virtualenvs from the local cache |
| `jq` / `opa` | `1.8.2` / `0.70.0` | Called by tests and gates |
| `helm` / `lula` / `terraform` | `3.17.3` / `0.16.0` / `1.15.8` | Same versions as [`LOCAL_TEST_BASELINE.md`](LOCAL_TEST_BASELINE.md) |
| `git` | `2.56.1` | `clone --shared`, `mv`, `status` |

---

## 3. What Moves

`<data>` is `packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data`. Each artifact keeps its legacy basename. Nothing else changes: no code, test, workflow or document is edited, so every failure below is a reader that still expects the old location.

| Key | Legacy path (untouched tree) | Relocated path |
|---|---|---|
| `thresholds_baseline` | [`config/thresholds/APAC_MAS_BASELINE.json`](../../config/thresholds/APAC_MAS_BASELINE.json) | `<data>/thresholds/APAC_MAS_BASELINE.json` |
| `compliance_baseline` | [`config/compliance/APAC_MAS_BASELINE.json`](../../config/compliance/APAC_MAS_BASELINE.json) | `<data>/compliance/APAC_MAS_BASELINE.json` |
| `framework_mapping` | [`config/oscal/framework_mappings/MAS_FEAT.json`](../../config/oscal/framework_mappings/MAS_FEAT.json) | `<data>/framework_mappings/MAS_FEAT.json` |
| `oscal_profile` | [`compliance/oscal/mas-feat-profile.yaml`](../../compliance/oscal/mas-feat-profile.yaml) | `<data>/oscal/mas-feat-profile.yaml` |
| `oscal_ssp` | [`compliance/oscal/system-security-plan-apac-mas.yaml`](../../compliance/oscal/system-security-plan-apac-mas.yaml) | `<data>/oscal/system-security-plan-apac-mas.yaml` |
| `lula_mas_feat` | [`compliance/lula/lula-validation-mas-feat.yaml`](../../compliance/lula/lula-validation-mas-feat.yaml) | `<data>/lula/lula-validation-mas-feat.yaml` |
| `lula_mas_notice655` | [`compliance/lula/lula-validation-mas-notice655.yaml`](../../compliance/lula/lula-validation-mas-notice655.yaml) | `<data>/lula/lula-validation-mas-notice655.yaml` |
| `lula_mas_trm_s6` | [`compliance/lula/lula-validation-mas-trm-s6.yaml`](../../compliance/lula/lula-validation-mas-trm-s6.yaml) | `<data>/lula/lula-validation-mas-trm-s6.yaml` |

---

## 4. Test Suite

### Headline Numbers

| Tree | Collected IDs | Files | Parallel run: passed / failed / errors / skipped | Effective, after serial re-runs | Whole-suite wall clock (s) |
|---|---:|---:|---|---|---:|
| `untouched` | 14,081 | 625 | 13,797 / 2 / 1 / 281 | 13,799 / 1 / 0 / 281 | 414 |
| `relocated` | 14,078 | 625 | 13,613 / 63 / 121 / 281 | 13,615 / 61 / 121 / 281 | 400 |

The parallel columns count collected tests after the harness re-ran the files a crashed xdist worker left unreported ([§8](#8-known-flakes-and-run-anomalies)). The effective columns judge every test that failed in the untouched run, or whose outcome differs between the trees, by its serial re-run in both trees. The effective numbers equal the earlier measurement's (`13,799 / 1 / 0 / 281` and `13,615 / 61 / 121 / 281`).

- **Collection (reproduced):** `14,081 -> 14,078`. The three IDs that vanish are the MAS parametrizations of `test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants` in [`tests/test_lula_v0160_schema.py`](../../tests/test_lula_v0160_schema.py), which builds its parameter list from `compliance/lula/lula-validation-*.yaml`. No test ID appears only in the relocated tree.
- **New failures (reproduced):** **181** (`60` failed, `121` errors) in **34** files. A new failure passes (or skips) in the untouched tree and fails or errors in the relocated tree, judged by its serial re-run where the trees differ ([§7](#7-method-notes)). No test passes after the move that failed before, and no test newly skips.
- **Names a moved file (reproduced):** **7 of 34** failing files contain a moved artifact's legacy basename or the `lula-validation-mas-` prefix shared by the three moved Lula manifests. The other 27 fail through code they call, not through a path they spell.

### Cause by Mechanism

| Mechanism | Tests | What fails |
|---|---:|---|
| Kernel loader | 149 | A runtime reader in `src/` still resolves the legacy path: the regional threshold overlay (`ThresholdsConfigurationError`, 132), `ControlRegistry` (8), `FrameworkRouter` and the SSP exporter (8), and the import-time HITL citation loader, which falls back to `ISO 42001 A.9.2` (3) |
| Kernel loader, then skips on missing legacy path | 2 | The same kernel error at setup today. Once kernel readers resolve the new path, these two tests in [`test_data_residency_apac_mas.py`](../../tests/infrastructure/test_data_residency_apac_mas.py) `pytest.skip` because `config/compliance/APAC_MAS_BASELINE.json` is missing: they become skips, not passes |
| Test-side legacy path | 14 | The test itself opens or lists a moved file by its legacy path |
| Lula discovery / counts | 8 | The test globs `compliance/lula/` and counts or parses manifests (`33` expected, `30` found) |
| Gate self-test | 8 | The test runs a gate on the live repository and the gate now fails: claim census (3), policy drift (2), POA&M/Lula divergence (1), the APAC workflow's Lula-structure step (1), standards-citation ratchet (1) |

The split is **149 + 2 + 30 = 181**, where 30 = 14 + 8 + 8 are test-side. The classifier is first-match over the junit failure text (`MECHANISM_RULES` in [`jurisdiction_relocation.py`](../../scripts/lib/jurisdiction_relocation.py)), with an innermost-frame fallback. The skip flag comes from parsing each kernel-failing test's own function body for `pytest.skip` plus a legacy path. Every row is in [`failures.tsv`](jurisdiction-relocation-baseline/failures.tsv).

### Per-Failing-File Table

| Test file | New failures | Mechanism(s) | Names a moved file |
|---|---:|---|---|
| [`tests/cage_finance/test_fin1_sell_fraction.py`](../../tests/cage_finance/test_fin1_sell_fraction.py) | 31 | kernel-loader | no |
| [`tests/cage_finance/test_trade_stpa_inputs.py`](../../tests/cage_finance/test_trade_stpa_inputs.py) | 24 | kernel-loader | no |
| [`tests/cage_finance/test_bounded_trade_server_inputs.py`](../../tests/cage_finance/test_bounded_trade_server_inputs.py) | 21 | kernel-loader | no |
| [`tests/cage_finance/test_trade_tool_sell_inputs.py`](../../tests/cage_finance/test_trade_tool_sell_inputs.py) | 17 | kernel-loader | no |
| [`tests/test_advisor_trade_preview_e2e.py`](../../tests/test_advisor_trade_preview_e2e.py) | 11 | kernel-loader | no |
| [`tests/test_framework_router.py`](../../tests/test_framework_router.py) | 9 | kernel-loader, test-legacy-path | no |
| [`tests/governor/test_regional_overlay.py`](../../tests/governor/test_regional_overlay.py) | 7 | kernel-loader, test-legacy-path | no |
| [`tests/cage_finance/test_trade_uca6_inputs.py`](../../tests/cage_finance/test_trade_uca6_inputs.py) | 6 | kernel-loader | no |
| [`tests/test_regional_hitl_constants.py`](../../tests/test_regional_hitl_constants.py) | 6 | test-legacy-path | yes |
| [`tests/cage_finance/test_trade_confidence_tier.py`](../../tests/cage_finance/test_trade_confidence_tier.py) | 5 | kernel-loader | no |
| [`tests/infrastructure/test_data_residency_apac_mas.py`](../../tests/infrastructure/test_data_residency_apac_mas.py) | 5 | kernel-loader, kernel-loader-then-skip | yes |
| [`tests/test_oscal_ssp_exporter.py`](../../tests/test_oscal_ssp_exporter.py) | 5 | kernel-loader, test-legacy-path | yes |
| [`tests/unit/test_check_lula_stub_count.py`](../../tests/unit/test_check_lula_stub_count.py) | 4 | lula-discovery | yes |
| [`tests/test_ci_gate_effectiveness.py`](../../tests/test_ci_gate_effectiveness.py) | 3 | gate-self-test, lula-discovery | yes |
| [`tests/governor/test_warrant_reliance_gate.py`](../../tests/governor/test_warrant_reliance_gate.py) | 2 | kernel-loader | no |
| [`tests/test_check_oscal_claim_census.py`](../../tests/test_check_oscal_claim_census.py) | 2 | gate-self-test | no |
| [`tests/test_deployment_region.py`](../../tests/test_deployment_region.py) | 2 | kernel-loader | no |
| [`tests/test_kernel_control_profile_contract.py`](../../tests/test_kernel_control_profile_contract.py) | 2 | kernel-loader, test-legacy-path | no |
| [`tests/test_regional_overlay_merge.py`](../../tests/test_regional_overlay_merge.py) | 2 | kernel-loader | no |
| [`tests/test_rego_policy_drift.py`](../../tests/test_rego_policy_drift.py) | 2 | gate-self-test | no |
| [`tests/unit/test_gateway_url_guard.py`](../../tests/unit/test_gateway_url_guard.py) | 2 | kernel-loader | no |
| [`tests/governor/test_jurisdiction_wiring.py`](../../tests/governor/test_jurisdiction_wiring.py) | 1 | kernel-loader | no |
| [`tests/governor/test_warrant_evidence_binding.py`](../../tests/governor/test_warrant_evidence_binding.py) | 1 | kernel-loader | no |
| [`tests/governor/test_warrant_reliance_e2e.py`](../../tests/governor/test_warrant_reliance_e2e.py) | 1 | kernel-loader | no |
| [`tests/infrastructure/test_data_residency_us_fed.py`](../../tests/infrastructure/test_data_residency_us_fed.py) | 1 | test-legacy-path | yes |
| [`tests/test_check_poam_lula_divergence.py`](../../tests/test_check_poam_lula_divergence.py) | 1 | gate-self-test | no |
| [`tests/test_governance_thresholds_pii_retention.py`](../../tests/test_governance_thresholds_pii_retention.py) | 1 | kernel-loader | no |
| [`tests/test_lula_v0160_schema.py`](../../tests/test_lula_v0160_schema.py) | 1 | lula-discovery | no |
| [`tests/test_pii_audit_log.py`](../../tests/test_pii_audit_log.py) | 1 | kernel-loader | no |
| [`tests/test_prompt_injection_detector.py`](../../tests/test_prompt_injection_detector.py) | 1 | kernel-loader | no |
| [`tests/unit/test_check_standard_citations.py`](../../tests/unit/test_check_standard_citations.py) | 1 | gate-self-test | no |
| [`tests/unit/test_control_attribution_parity.py`](../../tests/unit/test_control_attribution_parity.py) | 1 | test-legacy-path | yes |
| [`tests/unit/test_lula_rating_breakdown.py`](../../tests/unit/test_lula_rating_breakdown.py) | 1 | lula-discovery | no |
| [`tests/unit/test_oscal_idle_trace_remarks.py`](../../tests/unit/test_oscal_idle_trace_remarks.py) | 1 | lula-discovery | no |

---

## 5. Gates

The harness runs every Python gate script [`ci.yml`](../../.github/workflows/ci.yml) invokes, with `ci.yml`'s arguments: 36 directly, plus [`check_trace_conformance.py`](../../scripts/check_trace_conformance.py) on a synthetic good stream (expected exit `0`) and bad stream (expected exit `1`), because CI feeds it the compose job's live evidence stream. It also runs `ci.yml`'s inline Lula manifest/README count step, the SSP exporter's `export --check` for each region (the AGENTS.md POA&M guardrail), and the literal `--ssp` drift step of [`apac-mas-compliance.yml`](../../.github/workflows/apac-mas-compliance.yml). An audit hook loaded into every gate process records which moved artifacts it opens.

| Check | Source | Exit code (untouched -> relocated) | Moved artifacts opened (untouched -> relocated) | Output changed | Verdict |
|---|---|---|---|---|---|
| `check_apac_mas_posture` | ci.yml | `0` -> `1` | 4 -> 0 | yes | fails after the move |
| `check_doc_references` | ci.yml | `0` -> `1` | 7 -> 0 | yes | fails after the move |
| `check_ftra_registry_staleness` | ci.yml | `0` -> `0` | 1 -> 0 | no | passes with reduced coverage |
| `check_lula_rbac_parity` | ci.yml | `0` -> `0` | 3 -> 0 | no | passes with reduced coverage |
| `check_lula_stub_count` | ci.yml | `0` -> `0` | 4 -> 0 | yes | passes with reduced coverage |
| `check_mechanism_references` | ci.yml | `0` -> `0` | 5 -> 0 | no | passes with reduced coverage |
| `check_oscal_claim_census` | ci.yml | `0` -> `1` | 3 -> 0 | yes | fails after the move |
| `check_poam_lula_divergence` | ci.yml | `0` -> `1` | 4 -> 0 | yes | fails after the move |
| `check_policy_drift` | ci.yml | `0` -> `2` | 1 -> 0 | yes | fails after the move |
| `check_standard_citations` | ci.yml | `0` -> `1` | 6 -> 0 | yes | fails after the move |
| `check_stpa_freshness` | ci.yml | `0` -> `0` | 1 -> 0 | no | passes with reduced coverage |
| `check_yaml_unique_keys` | ci.yml | `0` -> `0` | 5 -> 0 | yes | passes with reduced coverage |
| `ci_inline_lula_readme_count` | ci.yml (inline step) | `0` -> `1` | 3 -> 0 | yes | fails after the move |
| `exporter_check_APAC_MAS` | AGENTS.md guardrail | `0` -> `1` | 4 -> 0 | yes | fails after the move |
| `exporter_check_EU_ECB` | AGENTS.md guardrail | `0` -> `0` | 1 -> 0 | no | passes with reduced coverage |
| `exporter_check_US_FED` | AGENTS.md guardrail | `0` -> `0` | 1 -> 0 | no | passes with reduced coverage |
| `exporter_check_apac_ssp_step` | `apac-mas-compliance.yml` | `0` -> `1` | 4 -> 0 | yes | fails after the move |

Unchanged in both trees (exit code, normalized output and artifacts opened): 26 checks (`check_advisory_traces`, `check_agents_size`, `check_ai600_lula_manifests`, `check_client_sdk_sync`, `check_command_payload_hygiene`, `check_conformance_sync`, `check_daemon_lifespans`, `check_domain_literals`, `check_eu_ecb_posture`, `check_fail_closed_coverage`, `check_import_boundaries`, `check_k8s_terraform_parity`, `check_model_free_install`, `check_partner_headers`, `check_poam_sha_citations`, `check_posture_guard_integrity`, `check_producer_consumer_keys`, `check_project_id_hygiene`, `check_scan_normalization`, `check_telemetry_literals`, `check_trace_conformance_bad_stream`, `check_trace_conformance_good_stream`, `check_vendor_brands`, `check_violation_quarantine_ledger`, `check_write_only_state`, `generate_agent_state_schema`).

- **Fail outright (reproduced):** 6 of the 37 `ci.yml` scripts (`check_apac_mas_posture`, `check_doc_references`, `check_oscal_claim_census`, `check_poam_lula_divergence`, `check_policy_drift`, `check_standard_citations`), plus `ci.yml`'s inline Lula count, the APAC_MAS exporter check and the APAC workflow's `--ssp` step.
- **Still exit `0` but no longer open the moved artifacts they opened before:** 6 `ci.yml` scripts (`check_ftra_registry_staleness`, `check_lula_rbac_parity`, `check_lula_stub_count`, `check_mechanism_references`, `check_stpa_freshness`, `check_yaml_unique_keys`), plus the US_FED and EU_ECB exporter checks. Only `check_lula_stub_count` and `check_yaml_unique_keys` print visibly smaller scans. The earlier measurement counted 3 silently reduced gates by comparing outputs; output comparison flags the same 2 here, and the open trace adds 4 whose output does not change. Opening a file is not the same as checking it: [§6](#6-planted-defects) measures which of these gates actually catch a defect in the files they stop opening.

### Runtime Citation Probe

What the import-time HITL loader resolves per region. The probe exits `0` in both trees.

| Region | Value | Untouched | Relocated |
|---|---|---|---|
| US_FED | `pii_retention_authority` | FISMA AU-11 | FISMA AU-11 |
| US_FED | `injection_citation` | AI 600-1 §3.2.1 (input validation and prompt injection defense) | AI 600-1 §3.2.1 (input validation and prompt injection defense) |
| US_FED | `hitl_sla_hours_entry` | 4.0 | 4.0 |
| EU_ECB | `pii_retention_authority` | GDPR Art. 5(1)(e) | GDPR Art. 5(1)(e) |
| EU_ECB | `injection_citation` | EU AI Act Article 15 (accuracy, robustness and cybersecurity) | EU AI Act Article 15 (accuracy, robustness and cybersecurity) |
| EU_ECB | `hitl_sla_hours_entry` | 8.0 | 8.0 |
| APAC_MAS | `pii_retention_authority` | MAS Notice 655 §4.3 | **ISO 42001 A.9.2** |
| APAC_MAS | `injection_citation` | MAS FEAT §4.2 (robustness of AI systems) | **ISO 42001 A.9.2** (`INJECTION_CITATION_DEFAULT`, [`constants.py#L711-L713`](../../src/gateway/governance/constants.py#L711-L713)) |
| APAC_MAS | `hitl_sla_hours_entry` | 12.0 | **None** |

Reproduced: after the move, `APAC_MAS` silently falls back to `ISO 42001 A.9.2` for both citations and drops out of `HITL_SLA_HOURS` (`None`), with no error.

---

## 6. Planted Defects

Some checks keep passing after the move but stop checking the moved files: the vacuous-test pattern. To measure it, the harness plants one realistic defect per artifact that an existing check is meant to catch. It applies each defect at the legacy path in the untouched tree and at the relocated path in the relocated tree, then diffs every detector (the whole pytest suite, every check in [§5](#5-gates), the citation probe) against that tree's own unmutated results. A detector *detects* a defect when a passing or skipped test fails or errors, or a check's exit code turns non-zero, only because of the defect.

### The Defects

| Artifact | Planted defect | Check meant to catch it | Why it is representative |
|---|---|---|---|
| `thresholds_baseline` | Misspelt regional override key: `domains.finance.stpa.max_sell_portfolio_fraction` -> `max_sell_portfolo_fraction` | finance threshold schema (`extra="forbid"`, src/cage_finance/thresholds.py) at governor assembly | A misspelt key in a deep-merged regional overlay would silently inherit the global FIN-1 sell limit instead of the MAS 9% limit; the finance schema forbids unknown keys precisely so that a misspelt regional override fails. |
| `compliance_baseline` | Orphan control key `CTRL_BOGUS_999` (no `GovernanceControl` member) | control-registry/enum parity tests (every regional `CTRL_*` key must have a `GovernanceControl` member) | A regional profile entry that no code can reference: the classic drift between a jurisdiction's control profile and the kernel's control enum. |
| `framework_mapping` | UCA-13 routed to an undefined principle (`Accountability A3` -> `Accountability A4`) | FrameworkRouter mapping tests (every referenced principle has a control description) | A typo in a UCA-to-principle route makes the SSP narrative cite a principle the mapping does not define. |
| `oscal_profile` | Duplicate YAML mapping key (`metadata.version` declared twice) | scripts/check_yaml_unique_keys.py (duplicate-key rejection) | PyYAML's SafeLoader silently keeps the last duplicate key; the YAML unique-key gate exists to reject exactly this in compliance artifacts. |
| `oscal_ssp` | Control-id typo in the APAC_MAS SSP (`sa-11` -> `sa-999`) | SSP drift checks (exporter `--check`, OSCAL claim census, committed-SSP tests, standards-citation gate) | The same edit ci.yml plants in the US_FED SSP as its red-before-green canary, applied to the APAC_MAS SSP: a hand-edited SSP citing a control that does not exist. |
| `lula_mas_feat` | Lula domain type Gate W cannot evaluate (`type: api` -> `type: file`) | Lula manifest tests (every manifest targets a `kubernetes` or `api` domain; Lula v0.16.0 schema) | A manifest whose domain cannot read a live deployment never produces evidence in Gate W; the Lula tests pin the domain types and the schema. |
| `lula_mas_notice655` | Rego `validate` rule replaced by a bare `validate := true` stub | Lula Rego invariants (no bare `validate := true`, exactly one `validate if {...}`) and scripts/check_lula_stub_count.py (stub ratchet) | Short-circuiting a validation to always pass is the stub pattern the Lula invariant test and the downward-only stub ratchet exist to refuse. |
| `lula_mas_trm_s6` | Non-empty-evidence guard `count(input.mas_trm_s6_status) > 0` removed | Lula Rego invariant test (every declared request asserts `count(input.<request>) > 0`) | Dropping the explicit guard removes the refusal of an empty evidence payload; the Lula invariant test requires the guard for every declared request. |

### Results

| Artifact | Detectors, untouched | Detectors, relocated | Lost, still passing | Lost, no longer collected | Lost, already failing | Verdict |
|---|---:|---:|---:|---:|---:|---|
| `thresholds_baseline` | 42 | 0 | 0 | 0 | 42 | detection lost by the move |
| `compliance_baseline` | 2 | 0 | 1 | 0 | 1 | detection lost by the move |
| `framework_mapping` | 5 | 0 | 0 | 0 | 5 | detection lost by the move |
| `oscal_profile` | 3 | 0 | 2 | 0 | 1 | detection lost by the move |
| `oscal_ssp` | 4 | 0 | 0 | 0 | 4 | detection lost by the move |
| `lula_mas_feat` | 2 | 0 | 1 | 1 | 0 | detection lost by the move |
| `lula_mas_notice655` | 5 | 0 | 2 | 1 | 2 | detection lost by the move |
| `lula_mas_trm_s6` | 1 | 0 | 0 | 1 | 0 | detection lost by the move |
| **Total** | **64** | **0** | **6** | **3** | **55** |  |

- **Every defect is detected in the untouched tree, and none in the relocated tree.** 64 detector hits before the move, 0 after. No artifact is unguarded before the move (each has at least one detector), and after it none of the eight defects is caught.
- **Lost while still passing (6 hits, the vacuous pattern):** the detector keeps passing in the relocated tree because it globs or scans the legacy directory, which now simply holds fewer files. This reproduces the reviewer's two cases, 2/2 detected before and 0/2 after: `test_governance_control_enum_covers_all_registry_keys` (orphan `CTRL_BOGUS_999`) and `test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w` (`domain.type: file` in the MAS FEAT manifest). The full set adds `test_live_repository_yaml_scan_passes_with_zero_violations` and `check_yaml_unique_keys` for the duplicate profile key, and `test_live_baseline_file_is_five_and_all_stubs_resolve_poam_ids` and `check_lula_stub_count` for the stubbed Rego rule.
- **Lost because no longer collected (3 hits):** the three MAS parametrizations of `test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants` catch their manifest's defect before the move and vanish with it. For `lula_mas_trm_s6` that parametrization is the only detector.
- **Lost because already failing (55 hits):** the detector already fails in the unmutated relocated tree, so it cannot report the defect. They can detect again only once the reader they depend on resolves the new location. Of the 132 tests the missing thresholds file breaks, only 40 catch the misspelt overlay key before the move.
- **Narrow coverage, even before the move:** the APAC SSP control-id typo is caught only by the exporter's drift check (both invocations) and two committed-SSP tests; `check_oscal_claim_census` and `check_standard_citations` pass with it (both unchanged in the combined run). The undefined FEAT principle is caught by one `FrameworkRouter` test, the same two SSP tests and the exporter checks, not by `check_standard_citations`. The runtime citation probe output does not change under any of the eight defects (none touches `_hitl`).

### Detectors per Artifact

| Artifact | Lost, still passing (vacuous after the move) | Lost, no longer collected | Lost, already failing |
|---|---|---|---|
| `thresholds_baseline` | - | - | 40 tests in 9 files (`test_bounded_trade_server_inputs.py` 21, `test_fin1_sell_fraction.py` 5, `test_trade_confidence_tier.py` 5, `test_regional_overlay.py` 3, `test_warrant_reliance_gate.py` 2, `test_trade_tool_sell_inputs.py` 1, `test_jurisdiction_wiring.py` 1, `test_warrant_evidence_binding.py` 1, `test_warrant_reliance_e2e.py` 1); `exporter_check_APAC_MAS`; `exporter_check_apac_ssp_step` |
| `compliance_baseline` | `tests/test_governance_architecture.py::test_governance_control_enum_covers_all_registry_keys` | - | `tests/unit/test_control_attribution_parity.py::test_every_baseline_and_enum_control_maps_in_compliance_aggregator` |
| `framework_mapping` | - | - | `tests/test_framework_router.py::test_all_referenced_controls_have_descriptions[MAS_FEAT]`<br>`tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck::test_committed_regional_ssps_carry_stpa_impl_uuid_and_pass_check`<br>`tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck::test_planted_divergence_in_apac_mas_ssp_detected_by_export_check`<br>`exporter_check_APAC_MAS`<br>`exporter_check_apac_ssp_step` |
| `oscal_profile` | `tests/unit/test_yaml_unique_keys.py::test_live_repository_yaml_scan_passes_with_zero_violations`<br>`check_yaml_unique_keys` | - | `check_doc_references` |
| `oscal_ssp` | - | - | `tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck::test_committed_regional_ssps_carry_stpa_impl_uuid_and_pass_check`<br>`tests/test_oscal_ssp_exporter.py::TestRegionalSspExportAndCheck::test_planted_divergence_in_apac_mas_ssp_detected_by_export_check`<br>`exporter_check_APAC_MAS`<br>`exporter_check_apac_ssp_step` |
| `lula_mas_feat` | `tests/test_ci_gate_effectiveness.py::test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w` | `tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-feat.yaml]` | - |
| `lula_mas_notice655` | `tests/unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate::test_live_baseline_file_is_five_and_all_stubs_resolve_poam_ids`<br>`check_lula_stub_count` | `tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-notice655.yaml]` | `tests/unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate::test_live_corpus_extracts_33_domains_and_33_rego_bodies`<br>`tests/unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate::test_live_repo_gate_passes_with_exact_5_ai600_stubs` |
| `lula_mas_trm_s6` | - | `tests/test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-trm-s6.yaml]` | - |

### Method and Masking Caveat

Whole-suite runs per defect and tree (16 suites plus 16 gate runs) would have pushed the total past two hours, so the harness combines and then attributes:

1. **Combined:** all eight defects at once per tree, then the whole suite, every check and the probe. Every test or check whose result changed in either tree becomes a candidate: 58 test IDs (two of them non-test junit rows, which are never run) and 6 checks (`check_doc_references`, `check_lula_stub_count`, `check_policy_drift`, `check_yaml_unique_keys`, `exporter_check_APAC_MAS`, `exporter_check_apac_ssp_step`).
2. **Attributed:** each defect alone, re-running only the candidates (12 workers, 900 s per-test timeout) against an unmutated reference run of the same candidates, plus the candidate checks and the probe. Every test detection was then re-run alone, with and without the defect, and every one reproduced (`flaky_unconfirmed` is empty for all eight defects in [`summary.json`](jurisdiction-relocation-baseline/summary.json)). Checks are deterministic and are not re-run.
3. **Masking caveat:** a detector that the combined run hides is never a candidate, so attribution cannot find it. That happens when one defect stops a test before it reaches another defect's check, makes it skip, or undoes another defect in a shared count. By construction no defect adds or removes a file and none reverts another's edit, but the first two cases cannot be ruled out in general.
4. **Masking check:** the whole suite re-run with `compliance_baseline`'s defect alone found 3 detectors and none outside the candidate set. Two are the attributed ones. The third, `test_gate_oscal_claim_census_rejects_drifted_hash_and_stale_register`, is the slow census self-test whose xdist worker the 120 s timeout killed, as in the unmutated whole-suite run; re-run alone after the run (`-n 0`, with and without the defect), it passes both ways, so it is a timeout casualty, not a detector. Only one of the eight defects was checked this way.

---

## 7. Method Notes

- **Each tree runs its own code.** Every tree gets its own `uv sync --frozen --offline --all-groups --all-extras` virtualenv, whose editable install points at that tree's `src/`, and the harness refuses to continue unless `gateway` resolves there. A shared virtualenv would import the source checkout's `src/` through its editable `.pth` file instead. Every tree process runs with `VIRTUAL_ENV` set and the tree's `.venv/bin` first on `PATH` (what `uv run` does), and with `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `VIRTUAL_ENV`, `UV_PROJECT_ENVIRONMENT` and `CONDA_PREFIX` removed from the caller's environment.
- **Collection** is serial (`pytest --collect-only -q -n 0 -p no:cacheprovider`), so the node-ID list is complete and stable.
- **Whole suite:** `pytest -q -n 22 -p no:cacheprovider -rfE --junitxml=...` with the `pytest.ini` defaults (`testpaths = tests packages/cage-client/tests`, `--dist loadscope`, `--timeout=120`). There is no marker filter, so opt-in tests skip as usual.
- **Unreported tests:** a collected ID missing from the junit report (an xdist worker crash) has its whole file re-run in both trees (`-n 12 --timeout=900`), and those results replace the parallel ones.
- **Serial re-run:** every test that fails in the untouched run, or whose outcome differs between the trees, is re-run alone (`-n 0 --timeout=900`) in both trees, and the serial outcomes decide. That separates flakes from regressions.
- **Names a moved file** is a substring check of each failing test file (untouched tree) for the tokens in `MOVED_NAME_TOKENS`.
- **Gate verdicts** compare exit codes, outputs normalized for tree paths, timestamps, durations and temp directories, and the set of moved artifacts each gate process opened. The audit hook is a `sitecustomize` module put on `PYTHONPATH` for gate processes only; it records `open` events whose basename is a moved artifact's. Non-Python subprocesses (`opa`, `lula`, `helm`) are not traced.
- **Scope:** the harness measures this blast radius only. It does not probe packaging recipes, `importlib` lookups, citation-ratchet recomputation or `PATH` effects.

---

## 8. Known Flakes and Run Anomalies

- **`SIGHUP` runner artifact:** `tests/infrastructure/test_gke_load_test_script.py::test_hangup_restores_the_original_count` fails in both trees, in parallel and alone, because the run inherited `SIGHUP=SIG_IGN` from a non-interactive runner ([`LOCAL_TEST_BASELINE.md`](LOCAL_TEST_BASELINE.md) documents it). It never enters the differential.
- **Parallel-only failures that pass alone:** `tests/infrastructure/test_workload_boot_contract.py::test_gateway_canary_runtime_boot_contract_in_enforcing_posture` (both trees) and `tests/test_actuator_03_live_contract.py::test_mutant_m4_require_live_fails_closed_when_endpoint_missing_and_passes_when_set` (relocated tree only). The serial re-run classifies both as flakes.
- **Slow live-repo gate tests under 22 workers:** `tests/test_check_poam_lula_divergence.py::test_live_repository_passes_all_four_checks` hit the 120 s per-test timeout in the untouched parallel run and passes alone. `tests/test_ci_gate_effectiveness.py::test_gate_oscal_claim_census_rejects_drifted_hash_and_stale_register` hit it too; its worker died and xdist stopped with an `INTERNALERROR` (`assert not crashitem`), leaving 49 tests in 3 files unreported (`tests/infrastructure/test_staging_lifecycle.py`, `tests/test_check_oscal_claim_census.py`, `tests/test_ci_gate_effectiveness.py`). The harness re-ran those files in both trees: 149 passed in the untouched tree; 144 passed and 5 failed in the relocated tree.
- **Non-test junit rows:** the crashed session also wrote a `pytest::internal error` row and an empty row to the untouched junit report. The harness counts them apart (`junit_rows_not_collected`), never as tests.

---

## 9. Machine-Readable Results

Compact, path-free outputs of this run (no raw logs). They were re-rendered with `--report-only` from the run's own logs after three reporting fixes (non-test junit rows kept out of the test totals, effective outcomes, `summary.json`); the measurement itself was not re-run.

| File | Contents |
|---|---|
| [`failures.tsv`](jurisdiction-relocation-baseline/failures.tsv) | The 181 new failures: node ID, outcome, mechanism, signature, innermost frame, whether the file names a moved file, whether the test skips on a missing legacy path |
| [`gates.tsv`](jurisdiction-relocation-baseline/gates.tsv) | Every check: exit codes, moved artifacts opened in each tree, output change, verdict |
| [`mutations.tsv`](jurisdiction-relocation-baseline/mutations.tsv) | Every detector of every planted defect, with its category and outcomes in both trees |
| [`summary.json`](jurisdiction-relocation-baseline/summary.json) | Headline numbers, toolchain, per-file counts, serial re-run notes, gate rows, probe values, planted-defect verdicts and phase timings |
