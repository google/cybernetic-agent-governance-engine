# Externalizing CAGE Jurisdiction Modules — Synthesized Implementation Plan

> [!IMPORTANT]
> **Verification Status — Sub-Threshold Draft (`48/100` vs `96/100` acceptance gate; un-rescored after edits)**
>
> - **Score history:** Synthesized from inputs scoring `54/53/52` (`[A]`) and `54/62/46` (`[B]`). Across four deep-review rounds, this plan scored `52 → 34 → 46 → 48` against a `96/100` threshold. Planning halted intentionally after Round 4: no fifth scoring round was executed because several items below cannot be verified cleanly inside this environment.
> - **The three open problems at `48/100` and their current disposition:**
>   1. **PR 2 smoke-check arithmetic (`151` vs `149 passed + 2 skipped` in `test_data_residency_apac_mas.py`):** updated in place (§1, §4.3, §7 PR 2, §8); **unscored after edit**.
>   2. **Silent loss via vacuous passing tests (`test_governance_control_enum_covers_all_registry_keys`, `test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w`, etc.):** planted-defect measurement landed in [`scripts/measure_jurisdiction_relocation.py`](../scripts/measure_jurisdiction_relocation.py) (`#1062` `f9444ef6`, recorded in [`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md): `64` detections before move → `0` after, including `6` lost while tests still pass); **PR 4 test/parity remediation remains unimplemented**.
>   3. **PR 2 sizing metric (59 region-literal lines vs four path-construction sites):** updated in place (§3 C1, §7 PR 2); **unscored after edit**.
> - **Unverified surfaces (§10):** Docker builds (`podman` cannot start inside the agent sandbox), Dockerfile-pinned `uv 0.12.2` / `0.13.8`, workflows outside `.github/workflows/ci.yml` (`regional-posture`, `lula-validate`, `lula2-pr-compliance`, `poam-drift`, `sbom`, `test-hermetic`), Gate W, Terraform, and `check_trace_conformance.py` Docker Compose invocation.
> - **Tracked state against `main` (`8cd2fc39`):**
>   - **Landed:** Live safety/hygiene defects opened in [`docs/POAM.md`](../docs/POAM.md) (`#1061` `738865f7`: `POAM-2026-304`, `POAM-2026-305`, `POAM-2026-306`); relocation & planted-defect harness and baseline landed in [`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md) (`#1062` `f9444ef6`); **`POAM-2026-304` closed** with `EU_ECB` and `APAC_MAS` `cbf.gamma` aligned to `0.50 / 0.50` plus an executable direction gate and SSP parity test (`#1063` `8cd2fc39`).
>   - **Open / not started:** `POAM-2026-305` (`physical_ai` velocity/torque limits acting as floors) and `POAM-2026-306` (import-time HITL loader fail-open to `ISO 42001 A.9.2`) remain **Open** in [`docs/POAM.md`](../docs/POAM.md); PR 0 items 4–8 and architectural PRs 1–8 have not started.

| | |
|---|---|
| **Inputs** | **[A]** `implementation_plan_(1).md`: Phases 0–6; its deepagent rounds scored 54/53/52. **[B]** `ip_3.rtf`: PR 0–7; rounds scored 54/62/46. **[C]** `cage_jurisdiction_externalization_synthesis_copy.md`: an earlier A+B synthesis with conflict register C1–C6. |
| **Repository** | `main` (initially measured at `6047cd3776f90482a9e7e1d8f50b740c24bad8d6`; PR 0 prerequisites and baseline updated through `#1063` `8cd2fc39`). |
| **Method** | Numbers in this plan were derived from `HEAD` (`6047cd37`). The cutover was **simulated** in throwaway `git clone --shared` trees, leaving the source checkout untouched. Two layouts were simulated: B's renamed layout and this plan's D2 layout with legacy basenames. Each relocated tree got the 8 `git mv`s that A, B and C plan for the canary, and nothing else. Both trees and the untouched baseline ran:<ul><li>all 37 Python gate scripts that `ci.yml` invokes;</li><li>the inline Lula count and the exporter checks;</li><li>a runtime citation probe;</li><li>the **whole** pytest suite (`14,081` tests in the initial Round-3 sweep; subsequently codified in [`scripts/measure_jurisdiction_relocation.py`](../scripts/measure_jurisdiction_relocation.py)).</li></ul>Runs require `~/.local/bin` on `PATH` (supplying `jq`, `opa`, and `uv`; Round 2's runs lacked it, §5.3, #1). Reproduce the relocation measurement and planted-defect checks with [`scripts/measure_jurisdiction_relocation.py`](../scripts/measure_jurisdiction_relocation.py) against [`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md) and [`docs/operations/jurisdiction-relocation-baseline/`](../docs/operations/jurisdiction-relocation-baseline/summary.json). |
| **Tracked Artifacts** | The three live defects (`POAM-2026-304` closed in `#1063` `8cd2fc39`, plus open `POAM-2026-305` and `POAM-2026-306`) are tracked in [`docs/POAM.md`](../docs/POAM.md) (`#1061` `738865f7`). The blast-radius measurement, repo harness ([`scripts/measure_jurisdiction_relocation.py`](../scripts/measure_jurisdiction_relocation.py), [`scripts/lib/jurisdiction_relocation.py`](../scripts/lib/jurisdiction_relocation.py), [`scripts/lib/run_exporter_check.sh`](../scripts/lib/run_exporter_check.sh), [`tests/unit/test_jurisdiction_relocation_harness.py`](../tests/unit/test_jurisdiction_relocation_harness.py)), and baseline with planted-defect results ([`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md), [`failures.tsv`](../docs/operations/jurisdiction-relocation-baseline/failures.tsv), [`gates.tsv`](../docs/operations/jurisdiction-relocation-baseline/gates.tsv), [`mutations.tsv`](../docs/operations/jurisdiction-relocation-baseline/mutations.tsv), [`summary.json`](../docs/operations/jurisdiction-relocation-baseline/summary.json)) landed on `main` in `#1062` (`f9444ef6`). One-off scratch probes (`uv_recipe_probe.txt`, `citation_recompute_probe.txt`, `dist_overlay_demo.txt`, `importlib_side_effects_demo.sh`, `compare_suites_synth.txt`, `path_effect_probe.txt`, `runtime_citations_movedD2.log`, `environment.txt`, `compare_suites_gamma.txt`, `compare_gates_gamma.txt`) remain noted inline only as non-committed provenance from the synthesis session. |
| **Status** | **Tracked Sub-Threshold Plan (`48/100`, un-rescored locally after final edits).** Held as a planning reference rather than an approved implementation spec; only PR 0 defects (`#1061`, `#1063`) and the baseline harness (`#1062`) have executed. |
| **Tags** | `[A]` `[B]` `[C]`: the idea comes from that input. `[V]`: re-verified in this session. `[New]`: in none of the inputs. |

---

## 1. Bottom line

1. **The direction is right, and all three inputs agree on it** [A+B+C]. Externalization is a refactor of artifacts, gates, packaging and trust boundaries; very little of it is writing tiers. `APAC_MAS` is the right canary. An explicit, digest-pinned registry with no entry-point discovery is the right trust model.
2. **Ship the canary as a data-only package and defer the SPI wheel** [A]. B and C put an SPI wheel in PR 1 instead, but `APAC_MAS` registers zero runtime tiers: [`registry.py#L57-L63`](../src/gateway/governance/jurisdiction/registry.py#L57-L63) maps it to `_no_obligations` [V]. The wheel has three hard problems: nominal-`isinstance` identity, the Gate G3 `LAYER_2_CAGE_PATTERN` exemption, and the transitive-closure split (B's R3-DEFECT-2/3). Solving them buys the canary nothing, so they become entry criteria for `EU_ECB` (PR 8).
3. **For every digest-pinned artifact, the cutover must be a pure rename** [A, generalized]. A already proposes keeping two digests stable across the `git mv` (A §6):
   - resolved-href normalization for the census `description_sha256`;
   - canonical artifact IDs for citation keys.

   PR 4 generalizes this into one logical-path artifact resolver that every gate uses [New]. The census, the rendered register, all three SSPs and the citation baseline then stay byte-identical when the files move. That removes the contradiction in the Round-1 draft (§5.1, #1).

   For the move, one baseline does change, once, in PR 4, before anything moves. The citation ratchet fingerprints its own detector code, so PR 4's scope edit needs a single `--recompute-baseline`, which is A's timing (A L247). Measured, that recompute rewrites only the fingerprint and history, and the later move passes without touching the baseline (§6, D3).
4. **The naive move breaks a lot, measured rather than estimated** [V] (§4). Results are identical in both layouts:
   - 6 of the 37 gate scripts fail outright: G9 (52 issues), census (74 errors), POA&M↔Lula divergence (75 violations), policy drift, APAC posture, and the standards-citation ratchet.
   - The inline Lula count in `ci.yml`, the matching pre-commit hook, the APAC workflow's SSP drift step and the `APAC_MAS` exporter check also fail.
   - **181 tests in 34 files** fail, out of 14,081. Only 7 of the 34 files name a moved file; the other 27 reach it through region parametrization, kernel loaders and directory globs. Of the 181, 151 fail in kernel readers and 30 in tests and gates that read legacy paths themselves. PR 2's reader fix turns 149 of the 151 into passes. The other 2 turn into skips, because their tests also read the legacy path, and PR 4 fixes them along with the 30: **149 + 2 + 30 = 181**.
   - **Silent losses (exit 0):** 3 gates still pass but scan less. 3 schema-conformance test cases stop being collected. `APAC_MAS`'s PII-retention and prompt-injection citations quietly fall back to `ISO 42001 A.9.2`. Tests also keep passing while no longer checking the moved files, and only a planted defect reveals it (§4.2).
5. **B's two CRITICAL safety findings reproduce, and both exist regardless of externalization** [B][V]:
   - `cbf.gamma` polarity was inverted (`APAC_MAS` `0.55` and `EU_ECB` `0.60` *relaxed* the `0.50` base rather than tightening it); **remediated on `main` (`#1063` `8cd2fc39`, `POAM-2026-304` closed)** by setting both to `0.50` with an executable direction gate and SSP parity test in [`tests/governor/test_regional_overlay.py`](../tests/governor/test_regional_overlay.py).
   - The `physical_ai` velocity and torque "max" thresholds behave as floors (**open** in `POAM-2026-305`).
6. **Which fallbacks are live** [V]:
   - **Dormant:** the "silent 4.0 h HITL fallback". That claim came from the Round-1 draft, not from the inputs. `HITL_SLA_HOURS_DEFAULT` has had no reader since #673.
   - **Latent:** the Terraform `"us-east-1"` fallback. C lists it as a live data-residency violation, following B. It can't be reached while `app_secrets/variables.tf#L128-L131` validates the closed region list. B's own catalog-driven region validation would make it reachable, so PR 0 still fixes it.
   - **Live:** the citation fallback above. The import-time HITL loader silently skips a missing baseline. A's fail-closed loader fixes it, now in PR 0 (item 9, POAM-2026-306).

---

## 2. How the three inputs compare

| | Strongest contributions (kept) | Errors and gaps (corrected here) |
|---|---|---|
| **[A]** | <ul><li>Exact census coupling: 53 missing-path errors (SSP 40, thresholds 7, Lula 6), and 14 of 20 claims hash `../../` hrefs [V].</li><li>The separate `--ssp` workflow step (R3-D2).</li><li>`--render` and `--verify-rendered` need a path argument (R3-D6).</li><li>**Data-only first package** (A §6).</li><li>**Registry hash pin**: `manifest_sha256` plus `CAGE_EXPECTED_JURISDICTIONS_SHA256`, mirroring `FTRA_EXPECTED_MANIFEST_SHA256`.</li><li>**Digest parity across the `git mv`** for two gates: normalized href resolution and canonical citation keys (A §6). D3 generalizes it.</li><li>**Fail-closed HITL loader** instead of silently skipping a missing baseline (A Phase 1). This is the fix for the citation fallback in §4.2.</li><li>**Anti-self-waiver** (A §3D.1, L122; exit test L267).</li><li>**One `--recompute-baseline`, before the move** (A L247): the only timing that avoids the ratchet deadlock (D3) [V].</li><li>The YAML-scan drop (78→73 files), the Lula floor's zero margin and the idle-trace `7 → 4` (A L109) [V].</li></ul> | <ul><li>Misses both CBF polarity defects, the `enabled_contracts: []` bypass, and threshold-model hardening.</li><li>Its `src/` count (23 files, 69 lines) doesn't reproduce (§3, C1).</li><li>Its `--find-links` remedy doesn't fix the `--no-build` Dockerfile (C2).</li><li>Sizes G9 as "59 docs / 411 lines". That counts mentions, not breakage; the measured figure is 50 refs in 18 files, plus 2.</li><li>Expects 53 census errors. There are 74, because the orphaned rows and the rollup drift that B predicted also appear.</li><li>Schedules the 3 warrant test files for Step 5b, but they already fail at the move (§4.3).</li><li>Step 5b (warrants on `APAC_MAS`) makes `assemble_governor()` require a `warrant_source` that nobody can issue yet.</li></ul> |
| **[B]** | <ul><li>`cbf.gamma` and `physical_ai` polarity, both reproduced [V].</li><li>`enabled_contracts` must be `superset_required`; strict threshold models.</li><li>Domain plugins own the `NormBinding`s. Anti-self-waiver for `external` packages (B L401), which A raised first (§3D.1).</li><li>Portable `content_tree_sha256` digest, never `RECORD`. It is computed from `dist.locate_file()` **before any module import** (B §3.3). Trust tiers.</li><li>**The fullest census coupling map** (B §2.2 row 2), covering all three failure modes measured in §4.1.</li><li>**The ratchet fingerprint** (B §2.2 row 9): any edit inside L248-L1226 flips `detector_sha256`, so a recompute is mandatory [V].</li><li>**The gamma-pin list, test files included** (B §5 PR 0, R3-DEFECT-5) [V]. The only pin it misses is `README.md:195`.</li><li>"Strip or explicitly quarantine" for the unread keys, noting that the SR 26-2 sentinel is only substring-checked (B §1, defect 4).</li><li>The shape of the `compliance_bridge` build recipe.</li><li>The 188/175/30 `src/` counts [V].</li><li>The **freeze option** for `physical_ai`: `higher_is_stricter` or `immutable_or_warrant` while the engine is unpatched.</li><li>PR 7's synthetic external tier.</li></ul> | <ul><li>The SPI wheel in PR 1 puts B's riskiest, unverified Round-3 amendments on the canary's critical path.</li><li>Presents `--skip-universal` as an existing flag, but neither posture script parses arguments [V].</li><li>Treats the `us-east-1` fallback as a defect to remove without noting that it can't be reached today [V].</li><li>**Resolves the census coupling by rewriting it.** B uses `pkg:<dist>:<relpath>` anchors, per-package census fragments (B §3.1, §4 item 2) and renamed files (`ssp.yaml`, `profile.yaml`). The renames change all 20 claim IDs (`system-security-plan-apac-mas.yaml#…`) and the `SA11-SYSTEMIC` rollup [V]. The cutover PR then re-keys evidence instead of proving parity (D3).</li><li>Times the recompute "in PR 2 / PR 6" (B L432), i.e. at the move as well. There the fingerprint hasn't changed, so `--recompute-baseline` is refused unless the move PR also edits the detector (D3) [V].</li></ul> |
| **[C]** | <ul><li>Takes the union of A and B as the finding set.</li><li>Identifies the census as the mechanical blocker.</li><li>A useful conflict register.</li></ul> | <ul><li>Adopts B's SPI-first PR 1.</li><li>C3 is not a real conflict.</li><li>Lists the `_hitl` drift and the `us-east-1` fallback as live defects (§3 items 5 and 7).</li><li>Copies B's "strip or quarantine" (§3 item 9) but drops B's sentinel caveat. Stripping `governance_controls` would fail `check_apac_mas_posture.py` [V].</li><li>Never mentions G9, and puts the census rewrite and `--recompute-baseline` inside the move PR (§4, PR 6).</li></ul> |

---

## 3. Conflict register — resolved

| # | Question | Ruling | Evidence |
|---|---|---|---|
| **C1** | Size of the `src/` region-literal surface | **B is right; A's 23 files / 69 lines doesn't reproduce.** | `git grep -nE 'US_FED\|EU_ECB\|APAC_MAS' -- src/` gives **188 lines in 34 files**: **175 Python lines in 30 files** plus **13 non-Python lines in 4 files** (`nemo/README.md` 3, `cbrn_rails.co` 1, `provider_07/README.md` 3, `provider_08/README.md` 6). 2 of the 175 are in `eu_ai_act/__init__.py`. |
| | Why "69" looks plausible | **It's a coincidence.** The closest literal-only query is `["'](US_FED\|EU_ECB\|APAC_MAS)["']`. Over `src/*.py` it gives **74 lines in 20 files**; over all of `src/` it gives 76 lines in 21 files, because `provider_08/README.md` adds 2. Of the 74, **20** are docstrings (18) or comments (2), leaving 54 code lines in 13 files. No query I tried produces 69. | Tokenizing the 175 Python lines gives **59** executable string lines (15 files), **64** docstring lines (22 files), **52** comment lines (11 files), and 0 identifiers. |
| | What actually sizes PR 2 | **Not a literal count.** The literal lines (59 executable, 64 docstring, 52 comment) show where region *names* appear. PR 2's work is where artifact *paths* are built from a region variable, and those sites contain no region literal: [`regional_overlay.py`](../src/gateway/governance/schemas/regional_overlay.py#L63) L63, behind 132 of the 151 cause-K failures; [`constants.py`](../src/gateway/governance/constants.py#L515) L515 and L739; and [`oscal_ssp_exporter.py`](../src/gateway/governance/oscal_ssp_exporter.py#L786) L786 (`FrameworkRouter`). | Final review, problem 3 (§5.5); the four sites re-read at `6047cd37`. |
| **C2** | Remedy for `src/compliance_bridge/Dockerfile` | **Use B's recipe shape; A's `--find-links` doesn't touch the actual problem.**<ul><li>Under `--frozen`, uv installs a path dependency from its locked `directory` source, and that source has to be built.</li><li>`--no-build` (L73) forbids the build, and `--find-links` only feeds registry resolution, so it can't help.</li></ul>**Fix:**<ul><li>Exclude the package from the `--no-build` sync with `--no-install-package`.</li><li>Build it separately, one `[SRC]` per `uv build` call.</li><li>Install it with `--python /app/.venv`. Otherwise `ENV UV_PYTHON=/usr/bin/python3.12` (L52) points `uv pip install` at the system interpreter.</li></ul>A data-only canary needs only **one** `uv build`, not B's two. | L48 `uv:0.12.2`, L52 `UV_PYTHON`, L73 `uv sync --frozen --no-dev --no-install-project --no-build …`, and L91 copies only `/app/.venv` [V]. **The uv half now runs** with your uv 0.13.13, offline, on a project whose `[project].dependencies` hold the real canary as a non-editable path package (`uv_recipe_probe.txt` *(uncommitted synthesis probe)*):<ul><li>`--no-build` refuses it ("marked as `--no-build` but has no binary distribution"), with or without `--find-links`;</li><li>the three steps work, and the wheel's content-tree digest equals the source tree's;</li><li>without `--python`, `UV_PYTHON` sends `uv pip install` to the other interpreter.</li></ul>**Not run:** uv 0.12.2 and the Docker builds. `podman`, which `docker` wraps here, can't start inside the agent sandbox. PR 6a's CI image builds prove those (§10). |
| **C3** | CODEOWNERS: B's `#L26` vs A's `#L33` | **Not a conflict; each is right about a different rule.** L26 `/config/` already covers `config/jurisdictions.json` (B's point). L33 `/packages/cage-client/` is where a `/packages/cage-jurisdiction-*/` rule belongs (A's point). | [`.github/CODEOWNERS`](../.github/CODEOWNERS#L20-L33) L20 `*`, L26, L33 [V]. **[New]** Every rule maps to the single owner `@lahlfors`, so CODEOWNERS gives no separation of duties. Branch protection should require a second approver for `config/jurisdictions.json`. |
| **C4** | Phase structure | B's PR granularity with A's data-only canary, plus a 6a/6b split that separates the packaging seam from the move [New]. | §7 |
| **C5/C6** | Round scores and finding counts | Not evidence, so ignored (as C also concluded). | — |

---

## 4. Measured blast radius of the naive cutover [V]

**Setup:** the 8 artifacts were `git mv`'d into `packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/`, with no other edits, in two layouts:
- **B's layout:** files renamed, e.g. `thresholds_baseline.json` and `oscal/ssp.yaml`.
- **D2's layout:** legacy basenames under `data/<subdir>/`.

Every number below is identical in both layouts unless a row says otherwise.

**Baseline before the move:**
- G9 reported 0 issues across 186 docs.
- The census validated 214 rows against 213 claims with 0 errors.
- The 36 gate scripts that read the repo exited 0. `check_trace_conformance.py` returned its expected 0 and 1 on its good and bad test streams (§4.2).

### 4.1 Hard failures

| Surface | After the move | Predicted by |
|---|---|---|
| **G9** `check_doc_references.py` (`ci.yml:335`) | **52 issues: 50 broken path refs in 18 files, plus 2 knock-on line-reference misattributions.** In `docs/POAM.md:3033`, "lines 809–1029" and "444–643" get re-bound to the EU SSP.<br>The 18 files:<ul><li>15 markdown files with 47 refs, one of which is the generated register (1 ref, L12).</li><li>**3 compliance artifacts:** `system-security-plan.yaml:39`, `system-security-plan-eu-ecb.yaml:37` and `evidence_claim_census.jsonl:68`.</li></ul>By target: APAC SSP 21, the two `APAC_MAS_BASELINE.json` files 15, `MAS_FEAT.json` 4, Lula manifests 10. | A, which sized it as "59 docs / 411 lines" (a mention count, A §3A), and B (§2.2 row 16). |
| **Census** `check_oscal_claim_census.py` (`ci.yml:394`) | **74 errors:**<ul><li>53 missing paths (SSP 40, thresholds 7, Lula 6).</li><li>20 orphaned rows: the extractor only globs `compliance/oscal/`, so every APAC claim disappears.</li><li>1 drift in the `SA11-SYSTEMIC` rollup digest.</li></ul> | B named all three causes (§2.2 row 2: flat scan, path regexes, the 20 rows, the rollup digest). A counted the 53 exactly. |
| `check_poam_lula_divergence.py` (`ci.yml:400`) | 75 violations; its Check 4 re-runs the census. | A, B |
| `check_policy_drift.py` (`ci.yml:435`) | Exit code 2: `ControlRegistry: regional profile not found …/config/compliance/APAC_MAS_BASELINE.json`. | A, B |
| `check_apac_mas_posture.py` (`ci.yml:441`) | `no MAS FEAT Lula manifests found` and `No APAC threshold files found — SR 26-2 sentinel check failed`. | A (Phase 5), B (§2.2 row 21) |
| `check_standard_citations.py` (`ci.yml:341`) | `ratchet slack (140 -> 138, 2 cleared); run --update-baseline`.<br>**[New] trap:** following that advice would *ratify* a coverage loss. The two violations (MAS Notice 655 manifest, APAC SSP) weren't fixed; they just left the scan roots. | A predicted a path-hash deadlock, B a mandatory `--recompute-baseline`. Both are right once PR 4 widens the scan, and both are measured in D3. The naive move drops the files from the scan instead. |
| Inline Lula count in `ci.yml:801-812`, plus `setup_git_hooks.sh:387-400` | `disk=30 readme=33`, so both exit 1. | A, B |
| SSP drift step in `apac-mas-compliance.yml:68-72`, and the exporter | Both the step and `CAGE_DEPLOYMENT_REGION=APAC_MAS … export --check` fail at startup with the same `ControlRegistry` `RuntimeError`; the workflow sets `CAGE_DEPLOYMENT_REGION=APAC_MAS` at job level. Behind that error, the step's literal `--ssp compliance/oscal/system-security-plan-apac-mas.yaml` no longer exists. Both pass on the baseline. | A (R3-D2) for the step; A and B for `ControlRegistry`'s hardcoded path. |

### 4.2 Silent losses (exit 0, so nothing alerts)

| Gate or surface | Observed |
|---|---|
| `check_yaml_unique_keys.py` | 78 → **73** files (6,197 → 5,986 mappings). |
| `check_lula_stub_count.py` | 33 → **30** manifests and Rego bodies.<ul><li>That is exactly the floor: `_LIVE_CORPUS_MIN_MANIFESTS = 30` and `_LIVE_CORPUS_MIN_REGO_BODIES = 30` (L101-L102).</li><li>SSP status parity drops from 7 to 4 planned.</li><li>Moving `EU_ECB`'s 4 manifests later would take it to 26, below the floor.</li></ul> |
| `check_mechanism_references.py` | Output is byte-identical. The 5 moved YAML files leave its `compliance/oscal` and `compliance/lula` roots. They contain no `cage_*` mechanism reference today, so nothing is missed yet, but any reference added inside the package later would go unchecked. |
| G9 itself | Reports nothing inside the relocated YAML. The APAC SSP has 35 local hrefs: 29 `../../`, 1 `./` and 5 repo-root-relative.<ul><li>In B's layout, all 35 dangle.</li><li>In D2's layout, 34 dangle; the `./mas-feat-profile.yaml` sibling still resolves.</li></ul>G9's OSCAL/Lula audit only looks under `compliance/`. |
| **pytest collection** | 14,081 → **14,078** tests. Three cases stop existing: `test_lula_v0160_schema.py::test_lula_manifest_conforms_to_v0160_schema_and_rego_invariants[lula-validation-mas-{feat,notice655,trm-s6}.yaml]`. The 3 MAS manifests lose their schema and Rego-invariant checks, and no failure count can show it. |
| **Runtime citations** | [`_load_hitl_constants_from_baselines()`](../src/gateway/governance/constants.py#L716-L773) skips a missing baseline at `logger.debug` level (L740-L742). The probe of the moved tree shows `APAC_MAS` changing:<ul><li>PII-retention authority: `MAS Notice 655 §4.3` → `ISO 42001 A.9.2`.</li><li>Injection citation: `MAS FEAT §4.2 (robustness of AI systems)` → the ISO default.</li></ul>Only 3 unit tests notice (§4.3). `ControlRegistry` still fails closed when it is instantiated, as the exporter and several governor tests show. But anything that only imports `constants` would emit the ISO default silently. So would a half-converted PR 2 that serves the registry from the new location. |
| **Tests that still pass but stop checking** [final review + repo harness] | Tests and gates globbing legacy roots pass without reading the moved `APAC_MAS` files. With one realistic defect planted per artifact in both trees (`#1062` / `f9444ef6` in `docs/operations/JURISDICTION_RELOCATION_BASELINE.md`), **64** detectors fire before the move and **0** after (**6** lost while still passing: `test_governance_architecture.py::test_governance_control_enum_covers_all_registry_keys`, `test_ci_gate_effectiveness.py::test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w`, `tests/unit/test_yaml_unique_keys.py::test_live_repository_yaml_scan_passes_with_zero_violations`, `check_yaml_unique_keys`, `tests/unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate::test_live_baseline_file_is_five_and_all_stubs_resolve_poam_ids`, and `check_lula_stub_count`; **3** vanish with uncollected IDs; **55** are masked by checks that already fail in the unmutated relocated tree). Outcomes, IDs, skips and (for 4 gates) normalized outputs match when content is unchanged, so only an open-trace or a planted defect exposes them. |

**Six gates are unaffected by moving `APAC_MAS` but hardcode the same roots.** They need package roots before `EU_ECB` or `US_FED` move:
- `check_stpa_freshness.py`: US SSP, component definition and patch, L75-L77.
- `check_ai600_lula_manifests.py`: L38.
- `check_lula_rbac_parity.py`: L40 and L438.
- `check_k8s_terraform_parity.py`: L124.
- `check_fail_closed_coverage.py`: census path, L113.
- [`check_eu_ecb_posture.py`](../scripts/check_eu_ecb_posture.py#L36-L44): `compliance/lula/lula-validation-eu-*.yaml` (L40), and `config/thresholds/*` filtered to names containing `eu` (L109-L112). That filter never matched `APAC_MAS_BASELINE.json`, so its output is byte-identical after this move. It is the `EU_ECB` move that will hit it.

**The remaining 22 gate scripts are unaffected by the move.**
- Some of them still need the new package added to their scan scope in PR 4 (A, B): `check_import_boundaries`, `check_vendor_brands`, `check_domain_literals`, `check_violation_quarantine_ledger` and `check_model_free_install`.
- One of the 22 is `check_trace_conformance.py` (`ci.yml:1267`).
  - It checks the compose job's exported live evidence stream, which needs `docker compose`. That can't run here: `docker` is a `podman` shim, and `podman` can't start inside the agent sandbox (`/run/user` is read-only).
  - It reads only its stream argument and `proof/`, and the compose stack defaults to `US_FED` (`docker-compose.yml:83`).
  - On the good and bad streams that its CLI test builds, it exits 0 and 1 in every tree.

### 4.3 Tests

**What was run:** the whole suite in the untouched tree and both relocated trees, with your login `PATH`. That is 14,081 tests in 625 files under `pytest.ini`'s testpaths (`tests/` and `packages/cage-client/tests/`). Per-test outcomes came from `--junitxml`, alongside a whole-suite `--collect-only`.

**Untouched tree:** 3 tests fail in the 22-worker run.
- `infrastructure/test_gke_load_test_script.py::test_hangup_restores_the_original_count` (`assert 0 == 129`) also fails when run alone, in every tree. It is excluded below.
- The other 2 are slow live-repo gate tests that exceed the 120 s per-test timeout at 22 workers:
  - `test_check_poam_lula_divergence.py::test_live_repository_passes_all_four_checks`;
  - `test_ci_gate_effectiveness.py::test_gate_oscal_claim_census_rejects_drifted_hash_and_stale_register`.

  Run alone, both pass in the untouched tree and fail after the move, so they are counted.
- Round 2 counted 59 failures here because its runs lacked `~/.local/bin` on `PATH`. Re-running those 59 tests without the tools gives 56 failures and 1 error, mostly `opa`-driven Rego tests and Lula audit-script tests that need `jq`. With your `PATH`, 58 pass (`path_effect_probe.txt` *(uncommitted synthesis probe)*). One of them hid a regression: A's idle-trace test, below.

**After the move: 181 new failures (60 failed, 121 errors) in 34 files**, identical in both layouts (the same 181 test IDs).
- No test newly skips, and no pre-existing failure starts passing.
- † marks 11 files with 117 failures that the Round-2 draft's 42-file subset never ran. None of A, B or C names any of them.
- **Cause:** K = a kernel reader can't find the file (PR 2 fixes the reader; 2 of these tests then skip until PR 4, see *Masked today*). T = the test opens or lists a legacy path itself. L = Lula manifest discovery or counts. G = a gate's self-test against the live repo. T, L and G are fixed in PR 4.
- Paths are under `tests/`. Per-test detail: [`failures.tsv`](../docs/operations/jurisdiction-relocation-baseline/failures.tsv).

| File | New | Cause | File | New | Cause |
|---|---:|---|---|---:|---|
| `cage_finance/test_fin1_sell_fraction.py` † | 31 | K | `test_kernel_control_profile_contract.py` | 2 | K 1, T 1 |
| `cage_finance/test_trade_stpa_inputs.py` † | 24 | K | `test_regional_overlay_merge.py` | 2 | K |
| `cage_finance/test_bounded_trade_server_inputs.py` † | 21 | K | `test_rego_policy_drift.py` | 2 | G |
| `cage_finance/test_trade_tool_sell_inputs.py` † | 17 | K | `unit/test_gateway_url_guard.py` † | 2 | K |
| `test_advisor_trade_preview_e2e.py` † | 11 | K | `governor/test_jurisdiction_wiring.py` | 1 | K |
| `test_framework_router.py` | 9 | K 8, T 1 | `governor/test_warrant_evidence_binding.py` | 1 | K |
| `governor/test_regional_overlay.py` | 7 | K 6, T 1 | `governor/test_warrant_reliance_e2e.py` | 1 | K |
| `cage_finance/test_trade_uca6_inputs.py` † | 6 | K | `infrastructure/test_data_residency_us_fed.py` | 1 | T |
| `test_regional_hitl_constants.py` | 6 | T | `test_check_poam_lula_divergence.py` | 1 | G |
| `cage_finance/test_trade_confidence_tier.py` | 5 | K | `test_governance_thresholds_pii_retention.py` † | 1 | K |
| `infrastructure/test_data_residency_apac_mas.py` | 5 | K | `test_lula_v0160_schema.py` | 1 | L |
| `test_oscal_ssp_exporter.py` | 5 | K 2, T 3 | `test_pii_audit_log.py` † | 1 | K |
| `unit/test_check_lula_stub_count.py` | 4 | L | `test_prompt_injection_detector.py` † | 1 | K |
| `test_ci_gate_effectiveness.py` | 3 | L 1, G 2 | `unit/test_check_standard_citations.py` | 1 | G |
| `governor/test_warrant_reliance_gate.py` | 2 | K | `unit/test_control_attribution_parity.py` | 1 | T |
| `test_check_oscal_claim_census.py` | 2 | G | `unit/test_lula_rating_breakdown.py` | 1 | L |
| `test_deployment_region.py` † | 2 | K | `unit/test_oscal_idle_trace_remarks.py` | 1 | L |

**Root causes:**

| Root cause | Tests | Fixed in |
|---|---:|---|
| **K:** `regional_overlay` can't read `config/thresholds/APAC_MAS_BASELINE.json`, so threshold loading raises `ThresholdsConfigurationError`. Most are setup errors in region-parametrized finance and governor tests. | 132 | PR 2 |
| **K:** `ControlRegistry` raises `RuntimeError`: `config/compliance/APAC_MAS_BASELINE.json` not found. | 8 | PR 2 |
| **K:** `FrameworkRouter`, also reached through the exporter, can't find `MAS_FEAT.json`. | 8 | PR 2 |
| **K: silent citation fallback.** The `APAC_MAS` PII-retention authority and prompt-injection citation become the `ISO 42001 A.9.2` default. Caught by `test_pii_audit_log`, `test_prompt_injection_detector` and `test_governance_thresholds_pii_retention`. | 3 | PR 2 |
| **T:** the test opens or lists a legacy path itself: thresholds baseline 7, APAC SSP 3, compliance baseline 2, `MAS_FEAT.json` 1, and 1 listing of `config/thresholds/`. | 14 | PR 4 (resolver) |
| **L:** Lula discovery globs only `compliance/lula`: 30 manifests on disk vs 33 in the README and the corpus floors (7), and the idle-trace audit's `4 >= 7` (1). | 8 | PR 4 |
| **G:** gate self-tests against the live repo: census 3, policy drift 2, citation ratchet 1, POA&M↔Lula 1, and the APAC workflow's Lula-structure step 1. | 8 | PR 4 (gates) |

**Masked today** [New]: `infrastructure/test_data_residency_apac_mas.py` L237-L265 has two tests that read `config/compliance/APAC_MAS_BASELINE.json` and call `pytest.skip` when it is missing. A kernel setup error hides them today. Once PR 2 fixes the kernel they would turn into silent skips, so PR 4's list includes the file and the dry-run forbids new skips. They are 2 of the 151 cause-K failures, so the split by fixing PR is **149 (PR 2) + 2 (masked until PR 4) + 30 (PR 4) = 181**.

**Why a text-selected subset can't serve as the regression set:**
- 27 of the 34 failing files never name a moved file. They reach it through region lists such as `("US_FED", "EU_ECB", "APAC_MAS")`, kernel loaders and directory globs.
- The 42-file subset caught 64 of the 181 failures.
- It can't see vanished tests at all (§4.2).

**[New] correction to A (R3-D4):** the three warrant test files already fail at the **move** (PR 6b), not only at warrant activation. Their captured cause is `regional_overlay` failing to open the thresholds baseline. The fix is PR 2's catalog wiring, not test edits.

**Confirmed: A's idle-trace prediction** (A L109). `test_oscal_idle_trace_remarks.py` asserts `len(repo_skipped) >= 7` (L913). After the move it fails with `assert 4 >= 7`, exactly A's `7 → 4`. It passes in the untouched tree once `jq` is on `PATH`, which is why Round 2 couldn't check it.

**Listed by A or B but still passing after the move:** `test_governance_architecture.py`, `test_lula_description_parity.py`, `test_lula_selector_parity.py`, `test_poam_274_ci_gates.py`, `test_evidence_residency.py`. `test_governance_architecture.py` passes vacuously, because it no longer reads the `APAC_MAS` baseline (§4.2).

---

## 5. Corrections log

### 5.1 Round-1 draft → Round-2 draft

| # | The Round-1 draft said | Corrected | Evidence |
|---|---|---|---|
| 1 | PR 6 keeps the census and register byte-identical **and** passes G9. | That contradicts itself. G9 flags both files (census L68, register L12) and two sibling SSPs (§4.1). **Fix:** PR 4's logical-path resolver (D3) teaches G9, the census, the citation gate and the counters to resolve relocated artifacts *before* the move. | `/tmp` simulation |
| 2 | Risk: a "silent 4.0 h HITL fallback". | **Not live.**<ul><li>[`HITL_SLA_HOURS_DEFAULT`](../src/gateway/governance/constants.py#L702-L703) has no code readers at all.</li><li>Its only consumer was `get_hitl_sla_hours()` in `hitl_escalator.py`, deleted in `e050dde3` (#673, −352 lines).</li><li>`HITL_SLA_HOURS` and `HITL_CITATIONS` have no `src/` reader outside `constants.py`; only tests read them.</li></ul> | `git grep`, `git show e050dde3` |
| 3 | PR 0 reconciles "SLA hours", including in `compliance_bridge`. | **A units mix-up.**<ul><li>[`_UNIVERSAL_SLA` (L619) and `_JURISDICTIONAL_SLA` (L626)](../src/compliance_bridge/types.py#L619-L663) are **per-control evidence-freshness limits in seconds**, e.g. `APAC_MAS: {"MAS-FEAT-1": 86_400}`.</li><li>`sla_monitor.py` reads them through `get_sla_seconds()`.</li><li>They are not HITL escalation hours, so PR 0 must leave them alone.</li></ul> | `types.py` L604-L663, `sla_monitor.py:76` |
| 4 | The registry hash pin and the data-only first package were presented as new, and so was the freeze option. | **Credit:** the registry hash pin and the data-only first package come from **A**. The `physical_ai` freeze (`immutable_or_warrant` / `higher_is_stricter` under the unpatched engine) comes from **B**. | A §4, §6; B §1.2, §3.4 |
| 5 | SSP link breakdown. | **39 hrefs = 22 + 13 + 4:**<ul><li>**22** point to in-tree targets that stay put: `stpa_validator.py` ×9, `config/stpa/core_system.yaml` ×9, plus one each to `regional_overlay.py`, `trade_confidence_tier.py`, `test_regional_overlay.py` and `test_trade_confidence_tier.py`.</li><li>**13** point to artifacts that move with the SSP: the 3 Lula manifests ×3 each, `APAC_MAS_BASELINE.json` ×2 and `mas-feat-profile.yaml` ×2. These use a mix of `../../`, `./` and repo-root-relative forms.</li><li>**4** are external `https://` links (3 MAS, 1 ISO).</li></ul> | Scan of SSP `href:` entries |
| 6 | C1: 74 quoted lines minus 5 docstring/comment lines equals A's 69. | 20 of the 74 are docstrings or comments, so the match is a coincidence (§3). | Tokenizer |
| 7 | The gate inventory skipped some checks. | Replaced by the measured inventory in §4. Every Python gate script in `ci.yml` is now classified as hard-fail, silent-loss, unaffected-but-hardcoded, or unaffected. That is 37 scripts; the Round-2 draft said 36 (§5.2, #5). | §4 |
| 8 | Review disputed "50 broken refs in 18 files". | **Upheld:** 50 refs in 18 files. 3 of the 18 are compliance artifacts (the two sibling SSPs and the census), not docs. | §4.1 |

### 5.2 Round-2 draft → previous version (verifier findings, re-measured then)

| # | The Round-2 draft said | Corrected | Evidence |
|---|---|---|---|
| 1 | "63 tests in 22 files" fail, from 42 test files "that name a moved artifact". | 180 tests in 33 files, measured on the whole suite in both layouts (181 in 34 once the tools are on `PATH`; §5.3, #1). The 42 files were selected by text search, and only 9 of them name a moved artifact. The subset missed 117 failures in 11 files. | §4.3, [`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md) + [`summary.json`](../docs/operations/jurisdiction-relocation-baseline/summary.json) |
| 2 | PR 4's dry-run runs "the 42 artifact-reading test files" and counts failures (63 → 0). | The dry-run now covers the whole suite. It also requires identical collected IDs, gate outputs, digests and runtime citations. A failure count can't detect vanished tests. | §7 PR 4 |
| 3 | §4.2 listed gates only. | Added the 3 vanished schema-conformance cases (14,081 → 14,078 collected) and the silent `ISO 42001 A.9.2` citation fallback. | [`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md#headline-numbers), `runtime_citations_movedD2.log` *(recorded in `summary.json` probe / `POAM-2026-306`)* |
| 4 | `check_eu_ecb_posture.py` "quietly covers fewer files", making 4 silent-loss gates. | Its filters never matched `APAC_MAS` files: `lula-validation-eu-*` at L40, and names containing `eu` at L112. Its output is byte-identical. It now sits with the hardcoded-root gates, so there are **3** silent-loss gates. | [`gates.tsv`](../docs/operations/jurisdiction-relocation-baseline/gates.tsv) |
| 5 | Claimed that 36 Python gate scripts ran in both trees. | `ci.yml` invokes **37**. `check_trace_conformance.py` (`ci.yml:1267`) was missing; it is now run on its test streams and classified as unaffected (§4.2). | [`measure_jurisdiction_relocation.py`](../scripts/measure_jurisdiction_relocation.py) |
| 6 | B "leaves out the census path coupling entirely", and the census prediction was credited to A alone. | B §2.2 row 2 names all three measured causes. | B §2.2, §4 item 2 |
| 7 | Quarantining the unread keys was listed as a new correction of B and C. | B (§1, defect 4) and C (§3 item 9) both offer "strip or quarantine", and B flags the substring-checked sentinel. This plan only picks the quarantine branch. | B, C text |
| 8 | "Two risks the inputs call live", the first being the 4.0 h fallback. | The 4.0 h claim was the Round-1 draft's own. Only the `us-east-1` claim comes from the inputs (C, after B). | A, B and C contain no `HITL_SLA_HOURS_DEFAULT` |
| 9 | PR 0 item 2 touches "every place B says quotes gamma", but its list dropped B's test pins. | Added `test_regional_overlay.py` L181/L193 and `test_trade_confidence_tier.py` L228. A value-only edit fails exactly those 4 tests while every gate stays green. Also found one pin B misses: `README.md:195`. | `compare_suites_gamma.txt` / `compare_gates_gamma.txt` *(uncommitted synthesis probe; superseded by `#1063` `POAM-2026-304` closure and [`test_regional_overlay.py`](../tests/governor/test_regional_overlay.py))* |
| 10 | D1: the kernel reads through `importlib.resources` and "never imports the package". | `importlib.resources.files()` imports the package and runs its `__init__.py`. D1 now uses B's step of digesting via `dist.locate_file()` before any import. | `importlib_side_effects_demo.sh` *(uncommitted synthesis probe)* |
| 11 | C1: the literal query gives "74 lines in 20 files". | That count is over `src/*.py`. Over all of `src/` it is 76 lines in 21 files. | `git grep` |
| 12 | D3 and the pure-rename idea were tagged as entirely new. | A already proposes digest parity across the `git mv` for census hrefs and citation keys (A §6). Credit added; only the generalization is new. | A §6 |

### 5.3 Previous version → this version (Round-3 verifier findings, re-measured here)

| # | The previous version said | Corrected | Evidence |
|---|---|---|---|
| 1 | "180 tests in 33 files" fail; `uv` and `docker` "aren't installed here"; A's idle-trace assertion "couldn't be checked". | Its runs lacked `~/.local/bin` on `PATH`. uv 0.13.13, jq, opa, helm, lula and terraform are installed there, on your login `PATH`. With them: **181 tests in 34 files**. The extra one is A's idle-trace `assert 4 >= 7`, and the untouched tree fails 3 tests, not 59. `docker` is a `podman` shim, and `podman` can't start inside the agent sandbox. | [`failures.tsv`](../docs/operations/jurisdiction-relocation-baseline/failures.tsv) + [`summary.json`](../docs/operations/jurisdiction-relocation-baseline/summary.json), `path_effect_probe.txt` *(uncommitted synthesis probe)*, [`summary.json`](../docs/operations/jurisdiction-relocation-baseline/summary.json) *(toolchain metadata)* |
| 2 | D3: "no baseline has to be recomputed, not even once". | **Wrong.** PR 4's scope edit lands inside the citation ratchet's fingerprinted detector (L248-L1226), so PR 4 must run one `--recompute-baseline`, as A (L247), B (L192, L432) and C (L153) all say. Measured: it changes only the fingerprint and history, and the move then needs no baseline edit. | `citation_recompute_probe.txt` *(uncommitted synthesis probe)* |
| 3 | PR 4's dry-run adds "a synthetic fixture region" to the relocated tree, yet requires identical node IDs and no worse tests. | **Self-contradictory.** Registering one region adds 9 node IDs and breaks 4 tests. The fixture now runs in a separate extension leg with an expected-delta rule (§7, PR 4). | `compare_suites_synth.txt` *(uncommitted synthesis probe)* |
| 4 | PR 2's exit is checked "by running §4's simulation by hand". | **Unworkable.** That simulation never flips the registry, and the package can't be installed before PR 6a. PR 2 now has its own `kernel-relocation-smoke`: a scratch registry flip plus a throwaway `.dist-info` overlay, so nothing has to be built. | `dist_overlay_demo.txt` *(uncommitted synthesis probe)* |
| 5 | PR 4's resolver test list. | It missed `governor/test_regional_overlay.py` (the direct read at L155) and `unit/test_oscal_idle_trace_remarks.py` (L911-L913). The list is now derived from the classified failures: 12 measured files plus 1 masked one. | [`failures.tsv`](../docs/operations/jurisdiction-relocation-baseline/failures.tsv) |
| 6 | Anti-self-waiver was credited to B alone. | A raised it first (A §3D.1, L122; exit test L267). | A text |
| 7 | §10: the uv recipe was "reasoned rather than run". | The uv half now runs offline at uv 0.13.13 (C2). uv 0.12.2 and the Docker builds remain unverified. | `uv_recipe_probe.txt` *(uncommitted synthesis probe)* |

### 5.4 Corrections to the inputs

- **`--skip-universal`** [B/C] doesn't exist: `check_apac_mas_posture.py` and `check_eu_ecb_posture.py` have no argument parser. PR 0 adds the flag.
- **The `us-east-1` fallback is latent.** C calls it a live data-residency violation (§3 item 7), following B's "silent fallback".
  - `lookup(…, "us-east-1")` at [`app_secrets/main.tf#L39`](../infra/modules/app_secrets/main.tf#L34-L39) is unreachable, because [`variables.tf#L128-L131`](../infra/modules/app_secrets/variables.tf#L124-L132) rejects unknown regions first.
  - B's own §4.12 regex relaxation would make it reachable.
- **Unread keys: a refinement, not a correction.** B and C offer "strip or quarantine".
  - Stripping `governance_controls` would fail [`check_apac_mas_posture.py#L107-L124`](../scripts/check_apac_mas_posture.py#L107-L124). Its SR 26-2 check is a whole-file substring match (thresholds file L83-L99, sentinel at L93-L95).
  - PR 0 therefore takes the quarantine branch.
  - B states the substring check; C drops it.
- **The citation-ratchet trap** [New] (§4.1): the tool's own advice ratifies a coverage loss.
- **B and C time the citation recompute at the move** (B L432: "PR 2 / PR 6"; C L153: PR 6). In the move PR the fingerprint hasn't changed, so `--recompute-baseline` is refused unless that PR edits the detector too. With physical-path keys, the move also surfaces 6 "new" violations that it can't absorb (D3). A's single recompute before the move (A L247) is the timing that works.
- **A/B dispute about standing citation violations:** both are right.
  - `iso_control.py` carries 12 standing violations: EU AI Act 5, MAS FEAT 3, NIST 2, MAS Notice 655 1, MAS TRM 1.
  - A's "7" counts MAS violations only: 5 + the Notice 655 manifest's 1 + the SSP's 1.
  - B's "14" counts everything in moved or refactored files: 12 + 1 + 1.
  - The baseline has 140 weighted entries and 138 unique keys.
- **Keep legacy basenames** inside the package, rejecting B's `ssp.yaml` / `profile.yaml` renames. Census claim IDs embed `system-security-plan-apac-mas.yaml`.
- **All three inputs miss 11 failing test files** (117 failures, §4.3). They include the 3 tests that expose the citation fallback.

### 5.5 Final review → this version

The final review scored the previous version 48/100. Its three open items are resolved here; there are no further planning rounds.

| # | The final review found | Resolution |
|---|---|---|
| 1 | PR 2's smoke check and §8 required all 151 cause-K tests to pass, but 2 of them skip. | **Fixed in place.** PR 2 now requires 149 passes plus exactly those 2 skips, and the split reads 149 + 2 + 30 = 181 (§1, §4.3, PR 2, §8). |
| 2 | The parity leg can't see tests that keep passing but stop checking the moved files. | **Kept and implemented.** The class is added to §1 and §4.2, PR 4 covers the vacuous tests, and the planted-defect step is implemented in `scripts/measure_jurisdiction_relocation.py` and landed on `main` in `#1062` (`f9444ef6`; 64 detections before vs 0 after, including 6 lost while still passing). |
| 3 | PR 2 was sized by region-literal lines, but `regional_overlay.py`, behind 132 of its 151 failures, has none. | **Fixed in place.** PR 2 is now sized by its four path-construction sites (§3 C1, PR 2). |

---

## 6. Target design decisions

**D1 — The canary is a data-only package that executes no package code.** [A] + [B's load order] + [New]
- Layout: `packages/cage-jurisdiction-apac-mas/`, containing `pyproject.toml` (`build-backend = "uv_build"`), `LICENSE`, an empty `src/cage_jurisdiction_apac_mas/__init__.py`, and `data/`.
- `data/` holds the artifacts under their **legacy basenames**.
- Wired the way `cage-client` is: a non-editable path source ([`pyproject.toml#L349-L350`](../pyproject.toml#L349-L350)), listed in `[project].dependencies` [B]. `poam-drift.yml` and the `--no-dev` images both need it there.
- **No factory, and the package is never imported.** For `kind: "data"` entries the kernel:
  1. locates the files with `importlib.metadata.distribution(<dist>).locate_file(...)` (`importlib.util.find_spec()` on the top-level package also works);
  2. verifies `content_tree_sha256`;
  3. only then reads bytes.

  This is B's digest-before-import order (B §3.3, step 4).
- **Don't use `importlib.resources.files(<pkg>)`.** B proposes it for the exporter (B §4 item 1), but it imports the package and runs its `__init__.py` (verified on the repo's Python 3.12.16).
- **Belt and braces:** the empty `__init__.py` is inside the content tree, so the digest pins it empty.
- **[New]** This no-factory rule tightens A's and B's factory model: installing a data package grants no authority, and loading it runs no package code.

**D2 — The registry, `config/jurisdictions.json`.** [A+B] + [New]
- A JCS `manifest_sha256` over all entries, computed with `jcs_canonicalize_plan` (`jcs_canonicalizer.py:43`) and pinned by `CAGE_EXPECTED_JURISDICTIONS_SHA256` [A].
- `content_tree_sha256`: a digest over payload files only (POSIX relpath plus file SHA-256). It excludes `*.dist-info/`, `__pycache__/`, `*.pyc` and `.pth` [B].
- Trust tiers `core`, `first_party_pinned` and `external`, plus a `warrant_policy` [A/B].
- An **`artifacts` map from `logical` (the legacy repo path) to `resource` (the package-relative path)** [New].
- `SUPPORTED_REGIONS` comes from the registry keys. `resolve_deployment_region()` stays the only reader of `CAGE_DEPLOYMENT_REGION` [A/B].

```json
{
  "schema_version": "cage-jurisdictions/1",
  "manifest_sha256": "<64-hex JCS digest of 'jurisdictions'; must equal CAGE_EXPECTED_JURISDICTIONS_SHA256 when set>",
  "jurisdictions": {
    "US_FED": { "origin": "in_tree", "trust_tier": "core", "framework_key": "NIST", "target_governing_version": "cage-policy-2.1.0" },
    "EU_ECB": { "origin": "in_tree", "trust_tier": "core", "framework_key": "EU_AI_ACT", "target_governing_version": "cage-policy-2.1.0" },
    "APAC_MAS": {
      "origin": "package", "kind": "data", "trust_tier": "first_party_pinned",
      "distribution": "cage-jurisdiction-apac-mas", "version": "0.1.0",
      "content_tree_sha256": "<64-hex>", "framework_key": "MAS_FEAT",
      "target_governing_version": "cage-policy-2.1.0", "warrant_policy": "per_norm_declaration",
      "artifacts": [
        { "logical": "config/thresholds/APAC_MAS_BASELINE.json",            "resource": "data/thresholds/APAC_MAS_BASELINE.json" },
        { "logical": "config/compliance/APAC_MAS_BASELINE.json",            "resource": "data/compliance/APAC_MAS_BASELINE.json" },
        { "logical": "config/oscal/framework_mappings/MAS_FEAT.json",       "resource": "data/framework_mappings/MAS_FEAT.json" },
        { "logical": "compliance/oscal/mas-feat-profile.yaml",              "resource": "data/oscal/mas-feat-profile.yaml" },
        { "logical": "compliance/oscal/system-security-plan-apac-mas.yaml", "resource": "data/oscal/system-security-plan-apac-mas.yaml" },
        { "logical": "compliance/lula/lula-validation-mas-feat.yaml",       "resource": "data/lula/lula-validation-mas-feat.yaml" },
        { "logical": "compliance/lula/lula-validation-mas-notice655.yaml",  "resource": "data/lula/lula-validation-mas-notice655.yaml" },
        { "logical": "compliance/lula/lula-validation-mas-trm-s6.yaml",     "resource": "data/lula/lula-validation-mas-trm-s6.yaml" }
      ]
    }
  }
}
```

**D3 — Logical-path artifact resolution.** [New, generalizing A §6] This is the fix for the Round-1 contradiction.
- **Prior art.** A §6 already proposes two parity mechanisms:
  - normalizing resolved hrefs inside `compute_description_sha256`;
  - canonical artifact IDs in `Violation.key`, with one `--recompute-baseline` in A's Phase 2 so the later `git mv` never deadlocks the ratchet (A L247).

  B asks only that the `SA11` rollup stay deterministically hashed across core and package rows (B §4 item 2). With B's `pkg:` anchors and renames, the rollup's value still changes. D3 applies one rule to every gate and uses the legacy repo path as the canonical ID, so nothing is re-keyed or re-hashed at the move.
- **One recompute, in PR 4, never at the move** [A L247 for the timing; B L192 and C L153 also require a recompute] [V]. `check_standard_citations` fingerprints its detector code (`# BEGIN/END STANDARD_CITATION_DETECTOR`, L248-L1226). `SCAN_DIRS` (L266), `Violation.key` (L465), `iter_scan_files` (L1170) and `scan_repo` (L1193) all sit inside it. Any PR 4 scope edit therefore flips `detector_sha256`: the gate fails, and `--update-baseline` is refused. Measured in scratch clones (`citation_recompute_probe.txt` *(uncommitted synthesis probe)*):
  - one `--recompute-baseline --reason` keeps all 140 entries (138 keys) and changes only `detector_sha256` and the append-only history;
  - moving the 8 files afterwards leaves the gate green, with no baseline edit;
  - with a naive physical scan root instead (`SCAN_DIRS` plus the data directory), the move surfaces 6 "new" violations. 5 are in the two `APAC_MAS_BASELINE.json` files, which the gate never scanned before, and 1 is the Notice 655 manifest's violation, re-keyed. The APAC SSP's standing violation silently disappears, because the OSCAL slot checks key off the `compliance/oscal/` prefix (L1217). The move PR then deadlocks: `--update-baseline` can't raise counts, and `--recompute-baseline` is refused because the fingerprint is unchanged.

  No other ratchet needs a recompute. `check_fail_closed_coverage`'s `SHADOW_EXCEPT_DETECTOR` (L1201-L1738) already scans `packages/*/src/` (L1338), and PR 4's edits to that script (L113, L187-L192) fall outside it [static reading].
- **One resolver.** A single stdlib-only module (`json`, `hashlib`, `pathlib`, `importlib.metadata`) that the kernel and every gate import. It must not pull in gateway dependencies.
- **Two modes:**
  - `source_tree`, for gates and CI: the physical path is `packages/<dist>/src/<pkg>/<resource>`. Nothing has to be installed, so the three `uv sync --locked --only-group dev` jobs (`ci.yml:793`, `lula-validate.yml:60`, `lula2-pr-compliance.yml:67`) keep working unchanged.
  - `installed`, for runtime: `importlib.metadata` file location, plus the digest and non-editable checks (D1).
- **Read physical, report logical.** Gates *read* bytes from the physical path but *report, key and hash* by the logical path. Relative hrefs inside a relocated artifact resolve against its logical directory. Scope follows the logical path too: a relocated artifact is in a gate's scope exactly when its logical path is, so scope neither shrinks nor grows at the move (the physical-root counterexample above shows why). The following therefore don't change when a file moves:
  - census claim IDs and paths;
  - `description_sha256`, which is `sha256(text + links)`;
  - the rendered register;
  - narrative paths in the sibling SSPs;
  - `Violation.key`, which is `sha256(path\0norm)[:16]`.
- **Discovery.** Any gate **or test** that globs `compliance/lula`, `compliance/oscal`, `config/thresholds`, `config/compliance` or `config/oscal/framework_mappings` also takes the union with the registry's artifacts. That removes:
  - the census orphans;
  - the count drift;
  - the 3 vanished `test_lula_v0160_schema` cases (their IDs are basenames, which D2 keeps);
  - the silent losses in §4.2.
- **No loophole.** G9 accepts a logical path only inside machine artifacts: the census JSONL, the generated register, and OSCAL/Lula YAML. Hand-written markdown must link the physical path or a `<sha>^:<path>` pin, which G9 already supports. That keeps docs clickable.
- **Why not rewrite in place?** A's fallback (re-hash the 14 rows, A §6), B's `pkg:` anchors and C's in-PR census rewrite all share these problems:
  - Rewriting the SSP's hrefs changes `description_sha256` for 14 of 20 claims.
  - Renaming files changes 20 claim IDs and the rollup.
  - Re-rendering the register would make the cutover PR the place where evidence changes, which is the opposite of a parity proof.

**D4 — The SPI wheel waits for `EU_ECB`.** [A] Entry criteria come from [B]:
- single-source re-export of the full transitive closure (B's R3-DEFECT-3 list);
- tests for nominal `isinstance` identity;
- a G3 exemption for `cage_jurisdiction_spi` only, never `cage_jurisdiction_*`;
- `MutatingTier` stays in-tree.

**D5 — Thresholds and warrants.** [B]
- Strict models for all 3 threshold schemas.
- Typed leaf gating driven by B's polarity matrix.
- `enabled_contracts` is `superset_required` with `min_length=1`. Today `overlay_domains` replaces lists wholesale ([`regional_overlay.py#L107`](../src/gateway/governance/schemas/regional_overlay.py#L100-L108)).
- Anti-self-waiver [A §3D.1 + B L401], and `NormBinding`s owned by the domain plugins [B].
- **`APAC_MAS` stays `first_party_pinned` with `requires_warrant: false`** [B] until a MAS warrant authority exists. A's Step 5b would make `assemble_governor()` refuse to start without a `warrant_source` (A §3D.3).
- Warrant enforcement is proven on the synthetic external package instead (PR 7) [B].

**D6 — Polarity.** [B][V]
- `cbf.gamma` is `lower_is_stricter`. The engine admits only if `h(balance − cost) ≥ (1 − γ)·h(balance)`, i.e. `cost ≤ γ·h` ([`cbf_engine.py#L1662-L1666`](../src/gateway/governance/safety/cbf_engine.py#L1662-L1666), Lua L485-L487).
  - Counterexample, reproduced: h = $100,000, cost $54,000. γ 0.50 blocks; γ 0.55 and 0.60 admit.
- `physical_ai.max_velocity_mm_s` and `max_joint_torque_nm` are **frozen** (`immutable_or_warrant`) until the engine gets upper-bound barrier semantics. This is B's freeze option.
  - The engine computes `state_scalar − threshold` ([`cbf_engine.py#L693-L695`](../src/gateway/governance/safety/cbf_engine.py#L693-L695)), but the docstrings say `max − current`.
  - Reproduced: lowering velocity from 250 to 100 loosens admission by 33.3% (55.6% at 0.01). Lowering torque from 50 to 20 loosens it by 30.0% (50.0% at 0.01).
  - Freezing changes no behaviour today: no regional baseline overrides either field; only `config/governance_thresholds.json:105-108` sets them [V].

---

## 7. Implementation plan

**Order:** PR 0 → PR 1 → PR 2 → {PR 3 ∥ PR 4 ∥ PR 5} → PR 6a → PR 6b → PR 6c → PR 7 → PR 8.

Every PR follows `AGENTS.md`: branch off `main` and squash-merge, Apache 2.0 headers, selection markers on every test, and zero Bandit HIGH/MEDIUM findings.

### PR 0 — Pre-flight safety and hygiene (`fix(compliance)`)

No structural change.

1. **Golden snapshots** [A/B]. Capture the output of:
   - every gate in §4;
   - `oscal_ssp_exporter export --check` for all 3 regions;
   - `check_oscal_claim_census.py --verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md` [A R3-D6];
   - `pytest -m apac_mas`;
   - the whole-suite `--junitxml` and `--collect-only` baseline, plus the runtime citation probe (§4.3) [New]. Take it with `jq`, `opa` and `uv` on `PATH`, or 57 tests fail for environmental reasons and hide regressions (§10).
2. **`cbf.gamma`** [B][V] — **CLOSED on `main` (`2026-12-07`, `#1063` `8cd2fc39`, `POAM-2026-304`):** owner chose **`0.50 / 0.50`** (`APAC_MAS` `0.55 -> 0.5`, `EU_ECB` `0.60 -> 0.5`) rather than inventing an uncalibrated differential, synchronized all config/OSCAL/doc/test pins below, and added the direction gate + SSP parity test in `test_regional_overlay.py`. Historical options from synthesis:
   - *Recalibrate* `APAC_MAS` 0.55 → 0.45 (thresholds L19) and `EU_ECB` 0.60 → 0.40 (L20). Also fix both rationale comments: APAC L20, and EU L21, whose "Higher gamma = more aggressive" is inverted. B's file list (B §5 PR 0; R3-DEFECT-5) checks out, with one addition:
     - **Tests that pin the old values** (otherwise they fail): [`tests/governor/test_regional_overlay.py`](../tests/governor/test_regional_overlay.py#L177-L203) L181 (EU) and L193 (APAC), and [`tests/cage_finance/test_trade_confidence_tier.py`](../tests/cage_finance/test_trade_confidence_tier.py#L226-L229) L228. A clone with only the two value edits fails exactly 4 whole-suite tests, all in these files: `test_effective_finance_values_per_region[EU_ECB|APAC_MAS]` and `test_plugin_wires_the_effective_floor_and_gamma[EU_ECB|APAC_MAS]`.
     - **Documentation pins that no gate checks.** With only the value edits, all 37 gates still pass with unchanged output, so these go stale silently unless edited in the same PR:
       - the SSP `cbf-gamma` props (APAC SSP L288-L289, EU SSP L329-L330) and narratives (APAC L435, EU L694);
       - `docs/POAM.md:3588`;
       - `docs/operations/JURISDICTION_INVENTORY.md:44`;
       - `infra/targets/gcp-gke/{apac,eu}-dev.tfvars:27` (comments);
       - `README.md:195`, which B's list misses [V].
     - **Evidence that changes with the SSP narratives:** census rows L68/L70 are re-hashed, and the register is re-rendered at L113/L115.
     - **[New]** Add a parity test asserting that each regional SSP's `cbf-gamma` prop equals the effective overlay value, so the documentation can't drift silently again.
   - *Or grandfather* both regions under an expiring POA&M pin, so PR 3's guard can switch on for everyone else.
3. **Freeze `physical_ai`** [B's freeze option]. Tracked as POAM-2026-305:
   - Make `max_velocity_mm_s` and `max_joint_torque_nm` non-overridable by regional overlays. Nothing changes today, because nothing overrides them.
   - Correct the `invariants.py` docstrings to the engine's actual semantics.
   - The upper-bound engine fix is a separate safety change that owners approve.
4. **Dedupe `_hitl`**. The canonical copy is A's (A Phase 0). B's drift finding is reclassified [V].
   - **Canonical copy:** the `_hitl` block in `config/compliance/*_BASELINE.json`. It is the only copy with live readers:
     - `pii_retention_authority` → `pii_sanitizer.py:949-954` and `schemas/thresholds.py:89-94`;
     - `injection_citation` → `prompt_injection_detector.py:126-131`.
   - **Delete the dead copies:**
     - `_hitl` in `config/thresholds/*_BASELINE.json` (APAC L100, EU L103, US L46). `regional_overlay` only reads `domains` (L84).
     - The dictionaries in `src/cage_finance/constants.py:19-41`, which nothing imports.
   - **`sla_hours` values** (APAC 12.0 vs 1.0; EU 8.0 vs 2.0) are an owner decision. Nothing reads them, so the choice has no runtime effect.
   - Optionally delete `HITL_SLA_HOURS_DEFAULT`, dead since #673.
   - **Don't touch** `compliance_bridge`'s seconds tables.
   - Update both blocks of `tests/test_regional_hitl_constants.py` [A].
   - Census anchors `…/APAC_MAS_BASELINE.json:19-44` and `:38-39` sit inside `domains` (L15-L48), so these deletions don't shift them [V].
5. **Quarantine the unread keys** [B's quarantine option]. Move `feat` (L49), `tier1_keywords` (L65) and `governance_controls` (L83) under a `_documentation` key.
   - `check_apac_mas_posture.py:107-124` substring-checks the SR 26-2 sentinel (L93-L95), as B notes. The whole-file substring check still passes after the move, but stripping the keys would fail it.
   - All three keys sit below `domains`, so no line anchors shift.
6. **Dedupe the posture checks.** The dedupe is A's and B's; B/C's flag has to be added first:
   - Add `--skip-universal` to both posture scripts; the flag doesn't exist yet.
   - Point the heredocs in `apac-mas-compliance.yml` (L74-L175) and `eu-ecb-compliance.yml` at the scripts.
   - Keep the intentional ISO 42001 omission (L176-L182) and the separate `--ssp` step (L68-L72) [A].
7. **Terraform** [B, reclassified as latent]. Replace `lookup(…, "us-east-1")` at `app_secrets/main.tf:39` with a strict index that fails on an unknown key. This must land before PR 4 opens up region validation.
8. *(Optional; required only before PR 6c)* **Citation hygiene** [A].
   - Fix the 7 standing MAS violations and ratchet 140 → 133 with `--update-baseline`. That's a legitimate tightening because they're fixed, not moved.
   - If the SSP fix lands inside a claim's text, re-hash that row and re-render the register in the same PR.
9. **Fail-closed HITL loader** [A]. Tracked as POAM-2026-306, and moved here from PR 2 because the defect is live today and independent of the move.
   - `_load_hitl_constants_from_baselines()` raises, at `ERROR` level, on a missing or malformed baseline or a missing `_hitl` key for any supported region. This replaces the `DEBUG` skip (L740-L742), the silent key skip (L751-L758) and the `WARNING` skip (L761-L766).
   - `pii_audit_log()`, `get_injection_citation()` and `_resolve_pii_retention()` drop their `.get(region, DEFAULT)` fallbacks for supported regions.
   - Add planted-defect tests, one per failure mode. `test_regional_hitl_constants.py` reads `config/compliance/` (item 4) and asserts an entry for every region; today it checks `config/thresholds/` and never calls the loader.

**Exit:** every gate is green, no test regresses against the PR 0 baseline, and the snapshot diffs contain only the intended value changes.

### PR 1 — Registry and loader, every region `in_tree` (`feat(governance)`)

No behaviour change.
- Add `config/jurisdictions.json` and `schemas/jurisdictions.schema.json`, with the fields in D2 [A/B].
- Add `src/gateway/governance/jurisdiction/catalog.py`, a loader that fails closed on [A+B]:
  - schema violations or unknown keys;
  - `manifest_sha256` mismatches, including against the env pin;
  - duplicate regions or `framework_key`s;
  - a version mismatch;
  - editable installs (detected through PEP 610 `direct_url.json`);
  - a `content_tree_sha256` mismatch, checked before any read;
  - symlinks or path escapes;
  - a `target_governing_version` mismatch.
- Derive `SUPPORTED_REGIONS` from the registry ([`env_posture.py#L167`](../src/gateway/governance/env_posture.py#L167)), keeping the `test_deployment_region_reader.py` contract [A/B].
- Add `scripts/check_jurisdiction_registry.py`, modelled on `check_client_sdk_sync.py` [A/B].
- Add a dynamic-import rule to G3 [B]. Today it only visits `ast.Import` and `ast.ImportFrom` (L217, L224), so dynamic imports go unchecked. The rule keeps any future factory loading confined to `catalog.py`.

**Exit:** `make test-fast` behaves identically, and every fail-closed path has a negative test.

### PR 2 — De-hardcode the runtime readers (`refactor(governance)`)

Scope: the kernel sites that build an artifact path from a region value, plus the table readers below. Those sites are `regional_overlay.py` L63, `constants.py` L515 and L739, and `oscal_ssp_exporter.py` L786 (`FrameworkRouter`). The 59 executable region-literal lines (§3, C1) don't measure this work: `regional_overlay.py`, behind 132 of the 151 cause-K failures, contains none.
- **`constants.py`:** route `ControlRegistry` and the import-time HITL loader (`_load_hitl_constants_from_baselines()`, [L716-L773](../src/gateway/governance/constants.py#L716-L773), called at L773) through the catalog **in the same PR**.
  - The loader already fails closed (PR 0 item 9, POAM-2026-306). Keep that behaviour when it reads through the catalog [A].
  - Converting only one of the two reproduces the silent citation fallback in §4.2.
- **Other kernel readers:**
  - `regional_overlay.py`, `residency.py`, `iso_control.py`, `uca_logger.py` and `privacy.py`.
  - `normative_provider.py`: split the read-only baselines from the writable cache [A].
  - The profile tables in `oscal_ssp_exporter.py`, and `FrameworkRouter`'s framework-mapping lookup.
  - `cage_finance/ontology.py`.
  - `jurisdiction/registry.py`'s `JURISDICTIONS` table, where data-only regions map to `_no_obligations`. With the exporter's `REGIONAL_PROFILES` and the residency table, it must derive from the registry; PR 4's extension leg checks this (§7, PR 4).
- **`compliance_bridge/{types,cmek_guard,governance_webhook}.py`:** back `_JURISDICTIONAL_CONTROLS` and `_JURISDICTIONAL_SLA` with registry metadata, **keeping their seconds semantics**.
- In-tree providers wrap the existing tables. No data moves in this PR, so no citation keys change.

**Exit:** the 151 kernel-path failures in §4.3 (cause K) no longer depend on where files live. 149 of them pass; the 2 masked residency tests skip until PR 4 (§4.3):
- the 132 `ThresholdsConfigurationError`s;
- the 8 `ControlRegistry` errors;
- the 8 `FrameworkRouter` and exporter reads;
- the 3 citation tests.

That includes all three warrant test files. **[New] A `kernel-relocation-smoke` CI job checks it.** §4's simulation alone can't: it never flips the registry, and the package can't be installed before PR 6a.
1. In a scratch clone, move the 8 files to their D2 locations. In the scratch copy of `config/jurisdictions.json`, replace the `APAC_MAS` entry with D2's `origin: package` entry, artifact map included, and recompute `content_tree_sha256` and `manifest_sha256`. The committed registry stays `in_tree` until PR 6b.
2. Make the distribution resolvable without building or installing it. Add a throwaway `cage_jurisdiction_apac_mas-0.1.0.dist-info/` (`METADATA` and `RECORD`, no `direct_url.json`) in `packages/cage-jurisdiction-apac-mas/src/`, and put that directory first on `PYTHONPATH`. Verified: `importlib.metadata` finds it, the bytes match the legacy files, the package isn't imported, and its content-tree digest equals the built wheel's (`dist_overlay_demo.txt` *(uncommitted synthesis probe)*, `uv_recipe_probe.txt` *(uncommitted synthesis probe)*).
3. Run the 151 cause-K tests listed in [`failures.tsv`](../docs/operations/jurisdiction-relocation-baseline/failures.tsv) (`fixed_in = PR 2`). Pass rule: exactly 149 pass and exactly two skip. The two are `test_apac_mas_baseline_config_is_loadable` and `test_apac_mas_baseline_config_references_asia_southeast1` in `infrastructure/test_data_residency_apac_mas.py`, which read the legacy path themselves and `pytest.skip` when it is missing. Any other skip, failure or error fails the job. Measured in a PR-2 stand-in tree: 149 passed and 2 skipped, the same on two runs.

Expected remainder in that tree: the 30 PR 4 failures (causes T, L and G). With the 2 expected skips that makes 149 + 2 + 30 = 181. PR 4's dry-run reuses this machinery.

### PR 3 — Threshold schemas, monotonicity and warrant gating (`feat(warrant)`) [B]

- Strict models for all 3 schemas: `extra="forbid"`, `frozen=True`, `allow_inf_nan=False`, and `bool` rejected.
- Seed `healthcare.gamma = 0.4` and `healthcare.toxic_ceiling_concentration = 20.0` into `config/governance_thresholds.json`.
- Diff overrides against a default-hydrated base, and gate each typed leaf according to B's polarity matrix with D6 applied.
- `enabled_contracts` must be a superset of the base, with `min_length=1`.
- Domain plugins own the `NormBinding`s [B]. Self-waivers are rejected for `external` packages: the anti-self-waiver rule that A raised first (A §3D.1, L122) and B specifies (B L401). `external` requires Warrant Contract v0.2 [B].

**Must merge before PR 6b**, the first overlay that comes from a package.

### PR 4 — Resolver, gates and tests learn the registry (`feat(compliance)`)

This is the PR that fixes the cutover contradiction.
- **The D3 resolver.**
- **Gate changes**, covering every row of §4.1 and §4.2 plus the six hardcoded-root gates:
  - **Census:** validation, extraction, the `SA11` rollup, and the register heading.
  - **G9:** census HOLDS paths, OSCAL file paths, the register, the YAML audit roots, and the `L3044`/`L3050` regexes [A].
  - **`check_poam_lula_divergence`:** the POA&M stays in-tree.
  - **`check_policy_drift` and both posture scripts.**
  - **`check_standard_citations`:** scope and keys by logical path (D3), plus the move's **only** `--recompute-baseline --reason`, committed in this PR [A L247] [V]. Review rule: the recompute may change only `detector_sha256` and append one history entry, and the 140 violation entries must stay identical, as measured. The move (PR 6b) then needs no baseline edit.
  - **Lula counting:** `check_lula_stub_count`, `ci.yml:801-812` and the pre-commit hook share one counting helper. The floors count registry manifests too, which also keeps `EU_ECB` from dropping to 26.
  - **Scan-root gates:** `check_yaml_unique_keys`, `check_mechanism_references`, `check_lula_rbac_parity`, `check_k8s_terraform_parity`, `check_fail_closed_coverage`, `check_stpa_freshness`, `check_ai600_lula_manifests` and `check_eu_ecb_posture`. Each one prints its scanned-file count, so a scope change becomes visible even when nothing else in the output changes [New].
  - **Exporter:** `oscal_ssp_exporter --ssp` accepts the logical path.
  - **Gate W:** `verify_lula_assessment_results.py`, `lula_rating_breakdown.py` and `staging_lifecycle.sh`.
  - **`lula_cron` Terraform:** the manifests directory becomes a `list(string)` [A/B].
- **Plumbing** [A/B]:
  - workflow `paths:` filters;
  - Bandit, mypy, pytest, Makefile and hook roots;
  - scan roots for `check_vendor_brands`, `check_domain_literals` and `check_violation_quarantine_ledger`;
  - Terraform region validation from the registry, only after PR 0 item 7.
- **Leave `--only-group dev` alone** [New]. In `source_tree` mode the gates don't need the wheel installed. A's dual placement and B's dropping of `--only-group` stay available as fallbacks.
- **Point the tests that read legacy paths themselves at the resolver.** The list comes from the classified failures ([`failures.tsv`](../docs/operations/jurisdiction-relocation-baseline/failures.tsv), causes T and L in §4.3), not from text search:
  - opens or lists a moved file (T): `test_regional_hitl_constants.py`, `governor/test_regional_overlay.py` (the `REGIONAL_THRESHOLDS_DIR` read at L155), `test_oscal_ssp_exporter.py`, `test_kernel_control_profile_contract.py`, `unit/test_control_attribution_parity.py`, `test_framework_router.py` and `infrastructure/test_data_residency_us_fed.py`;
  - globs `compliance/lula` (L): `test_lula_v0160_schema.py`, whose parametrization must discover through the resolver so the 3 MAS cases keep their IDs; `unit/test_check_lula_stub_count.py`; `test_ci_gate_effectiveness.py`; `unit/test_lula_rating_breakdown.py`; and `unit/test_oscal_idle_trace_remarks.py` (`discover_active_lula_manifests(LULA_DIR)` at L911-L913, which also needs Gate W's multi-directory discovery);
  - masked today: `infrastructure/test_data_residency_apac_mas.py` L237-L265 (§4.3);
  - passes but no longer checks the moved files. Found with planted defects, then confirmed by a text search for globs over the relocated data roots: `test_governance_architecture.py` (`_COMPLIANCE_DIR.glob("*_BASELINE.json")`, L230), `test_ci_gate_effectiveness.py::test_retired_compliance_matrix_folded_into_staging_lifecycle_gate_w` (the `compliance/lula` glob, L1435), `unit/test_yaml_unique_keys.py`, and `unit/test_check_lula_stub_count.py::TestLiveRepositoryStubGate::test_live_baseline_file_is_five_and_all_stubs_resolve_poam_ids` (§4.2).

  The 4 files whose only failures are gate self-tests (G) need no edit. They pass once their gates change.

**Exit [New]: a `relocation-dry-run` CI job with two legs.** It turns §4 into a regression test and reuses PR 2's scratch registry flip and `.dist-info` overlay. B tests PR 4 only against a synthetic wheel fixture.

*Parity leg.* This is the gate on every PR from here through PR 6b.
1. Clone `HEAD` twice into scratch directories and leave one untouched. In the other, apply exactly the planned `APAC_MAS` relocation (D2's artifact map, the registry flip and the overlay), **and nothing else**.
2. In both trees, run:
   - every gate in §8, the inline count and hook, and the SSP step;
   - the runtime citation probe;
   - the **whole** pytest suite with `--junitxml`, plus a whole-suite `--collect-only`;
   - the **mutation step**: for each relocated artifact, plant the same defect in both trees (at the legacy path in one, at the relocated path in the other) and re-run the detectors above.
3. The job fails unless **all** of the following hold:
   - No test does worse in the relocated tree, i.e. fails or errors where the untouched tree passed or skipped. Today: 181. No test newly skips, which also catches the 2 masked residency tests.
   - The collected node IDs are identical. Today: 3 vanish.
   - Every gate's exit code, normalized output and scanned-file count match. Today: 6 hard failures and 3 scope losses.
   - The census, the register, the SSPs and the citation baseline are byte-identical.
   - The per-region runtime citations match. Today: `APAC_MAS` falls back to `ISO 42001 A.9.2`.
   - Every planted defect is detected by the same tests and gates in both trees. A detector that fires only in the untouched tree is a test that stopped checking the file. An artifact that nothing detects, even in the untouched tree, is reported as unguarded. Today (measured in `#1062`): 64 of 64 detections are lost (6 while still passing, 3 uncollected, 55 masked by already-failing checks; §4.2).
   - The untouched tree is green apart from an explicit allowlist (today only `test_gke_load_test_script.py::test_hangup_restores_the_original_count`). A test that already fails there can hide a regression, as the idle-trace test did in Round 2.
   - Before failing, any outcome difference is re-run serially, because 2 slow live-repo tests time out under heavy parallelism. If the junit report has fewer tests than were collected (an xdist worker crash, seen in 1 of 5 runs here), the unreported files are re-run first.

*Extension leg.* This proves that registering a region needs no code edits. PR 7 extends it to the `external` tier.
1. Build a third tree: the relocated tree plus a minimal data-only fixture region, `ZZ_SYNTH`, added to its scratch registry only. The fixture ships a compliance baseline, a thresholds baseline, a residency slice and a profile.
2. Pass rule: every node ID that differs from the parity tree is an **addition** whose ID names the fixture region. Every addition passes, no pre-existing test does worse, and every gate exits 0.
3. Measured by registering one bare region today (`compare_suites_synth.txt` *(uncommitted synthesis probe)*): +9 IDs in 2 files, of which 7 pass and 2 fail for lack of a compliance baseline. 4 pre-existing tests break:
   - `test_evidence_residency.py`: `residency.json` must cover exactly the supported regions;
   - `unit/test_deployment_region_reader.py`: so must `JURISDICTIONS` and `REGIONAL_PROFILES`;
   - `test_rego_policy_drift.py` ×2: `check_policy_drift` exits 2 without a baseline.

   These stay as invariants. PR 2 derives those tables from the registry, PR 4 routes `check_policy_drift` through it, and a complete fixture then passes them.

**Why the whole suite:** 27 of the 34 failing files never name a moved file (§4.3).

**Cost:** about 5.5–6.5 minutes per tree at 22 workers on the machine used here, plus a minute of collection. The three trees can run as parallel jobs.

### PR 5 — `cage-conformance` `jurisdiction-v1` (`feat(conformance)`) [A/B]

Can run in parallel with PRs 3 and 4.
- **Bump the version to 0.5.0 in both places:** `pyproject.toml:7` and `__init__.py:27` both say 0.4.2 today [V]. Set `status="unreleased"`, update `parties.json`, and add `MODE_PROFILES["jurisdiction"]`.
- **Add a `--jurisdiction` mode.** `--profile` is endpoint-only today (`cli.py:172-176`, `259-260`) [B][V].
- **Stay stdlib-only** by validating a JSON bundle [B]. A's optional `PyYAML` extra is the fallback.
- **In `proof/model.py`,** remove the hardcoded `region_results["APAC_MAS"][0]` and keep the `SYNC_PAIRS` files byte-identical [B].

### PR 6a — Packaging seam only (`build(packaging)`) [New split]

- Add the package skeleton with an empty `data/`. Register it in `[project].dependencies`, with `[tool.uv.sources]` `editable = false`, and run `uv lock`.
- In all 6 Dockerfiles, copy the package before `uv sync`, using separate `COPY` lines because Dockerfile `COPY` doesn't expand braces [B]. The six `uv sync` lines are `Dockerfile:75`, `Dockerfile.nemo:62`, `Dockerfile.local-dev:55`, `src/gateway/Dockerfile:78`, `inference_stub/Dockerfile:38` and `compliance_bridge/Dockerfile:73`.
- In the 3 images that `COPY --from=builder /app /app`, add `rm -rf /app/packages` (`Dockerfile.nemo:103`, `src/gateway/Dockerfile:118`, `inference_stub/Dockerfile:52`) [B][V].
- Apply the C2 recipe to `compliance_bridge`. Set `requires = ["uv_build>=0.12.2,<0.14"]`, because the Dockerfiles run both uv 0.12.2 and uv 0.13.8. At uv 0.13.13 the package builds offline from an empty cache, so no isolated build environment has to be downloaded [V]:

```dockerfile
COPY packages/cage-jurisdiction-apac-mas ./packages/cage-jurisdiction-apac-mas
RUN uv sync --frozen --no-dev --no-install-project --no-build \
      --no-install-package cage-jurisdiction-apac-mas \
      --extra compliance --extra langfuse --extra inference
RUN uv build --wheel --out-dir /wheels packages/cage-jurisdiction-apac-mas \
 && uv pip install --no-deps --python /app/.venv /wheels/*.whl \
 && rm -rf /wheels /app/packages
```

**Exit:**
- The CI image builds pass. Per B, `security-scan.yml` builds the root, `compliance_bridge` and gateway images.
- `docker run … test ! -d /app/packages` succeeds.
- The package's files can be located from `/app/.venv` through `importlib.metadata` (D1).

### PR 6b — The move (`refactor(apac-mas)`)

- **Move the files:** `git mv` the 8 artifacts into `data/`, keeping their legacy basenames.
- **Flip the registry entry:** `origin: package`, `kind: data`, `first_party_pinned`, plus `content_tree_sha256` and the artifact map.
- **Unchanged by design (D3):**
  - the census, the register and all SSPs;
  - the citation baseline, whose only recompute happened in PR 4;
  - the Lula README count (still 33);
  - the literal `--ssp` path in `apac-mas-compliance.yml`.
- **Changed:**
  - 46 refs in the 14 hand-written docs. Each becomes a physical path, or a `<sha>^:` pin for historical records.
  - The links at `compliance/lula/README.md` L64-L66.
- **Stays in-tree** [A+B]: `POAM_APAC_MAS.md`, `compliance/standards/mas_*.json`, the `*.tfvars` files, and `src/cage_healthcare/config/compliance/APAC_MAS_OVERLAY.json`.

**Exit:**
- `git diff -M --name-status` shows `R100` for all 8 files.
- The golden snapshots are identical, apart from the documented doc-link edits.
- The `relocation-dry-run` comparison against the PR's own parent is empty: same collected test IDs, no worse outcomes, same gate output and runtime citations.
- `cage-conformance verify --jurisdiction …` is green.

### PR 6c — Runtime metadata (`refactor(apac-mas)`) [New split]

- Move `APAC_MAS`'s runtime tables into `data/runtime_metadata.json`, along with B's residency slice of `config/compliance/residency.json`. The runtime tables are `MAS_MAP`, the span map, the CMEK/erasure citations, the webhook suffixes, the SLA seconds and the ontology map.
- Do this only after PR 0 item 8, so no standing citation violation gets re-keyed.
- `MAS_MAP` is one of the `*_MAP` literals that the citation detector reads through `ISO_CONTROL_MAPS` (L287-L291), inside the fingerprinted section. If moving it changes what the detector reads, PR 6c needs its own `--recompute-baseline`, under PR 4's review rule: only the fingerprint and history may change.

### PR 7 — Synthetic `external` package and v0.2 warrants (`test(jurisdiction)`) [B]

A fixture wheel that proves the `external` tier. It covers:
- `trust_tier: external`;
- one dynamic `ReadOnlyTier`;
- the `healthcare` and `physical_ai` domains;
- rejection of `enabled_contracts: []`;
- rejection of `"requires_warrant": false`;
- Ed25519 v0.2 warrants: missing, stale, revoked or wrong-version warrants give `RELIANCE_INELIGIBLE` and then `DEFER`, and never mask a `HARD` deny.

It runs as the extension leg of PR 4's `relocation-dry-run`, with the same pass rule: only additions that name the fixture, all passing, nothing pre-existing worse.

PR 8 is gated on this PR.

### PR 8 — Milestone: SPI wheel and `EU_ECB` [A Phase 6 + B's design]

- Satisfy the D4 entry criteria.
- `EU_ECB`'s 4 Lula manifests are safe because PR 4's floors count registry manifests.
- `check_eu_ecb_posture.py`'s hardcoded roots (§4.2) move to the resolver before its files do.
- Extend `check_violation_quarantine_ledger.py`'s scan to the package roots before moving `fria_tier.py`. The ledger hardcodes the `FRIA_*` codes.

---

## 8. Verification matrix (run on each PR before merge)

```bash
uv run python scripts/check_jurisdiction_registry.py --verbose            # PR 1+
uv run python scripts/check_import_boundaries.py --verbose
uv run python scripts/check_doc_references.py                             # G9
uv run python scripts/check_oscal_claim_census.py --verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md
uv run python scripts/check_poam_lula_divergence.py
uv run python scripts/check_policy_drift.py
uv run python scripts/check_standard_citations.py                         # never --update-baseline to absorb a move; for the move, only PR 4 recomputes (D3)
uv run python scripts/check_lula_stub_count.py
uv run python scripts/check_yaml_unique_keys.py --verbose                 # file count must not drop
uv run python scripts/check_mechanism_references.py --verbose
uv run python scripts/check_apac_mas_posture.py && uv run python scripts/check_eu_ecb_posture.py
uv run python scripts/check_conformance_sync.py && uv run python scripts/check_model_free_install.py
for r in US_FED EU_ECB APAC_MAS; do CAGE_DEPLOYMENT_REGION=$r uv run python -m src.gateway.governance.oscal_ssp_exporter export --check; done
CAGE_DEPLOYMENT_REGION=APAC_MAS uv run python -m src.gateway.governance.oscal_ssp_exporter export --check --ssp compliance/oscal/system-security-plan-apac-mas.yaml
make test-fast && uv run pytest tests/ -m apac_mas --no-cov -q
# PR 2:  kernel-relocation-smoke (§7, PR 2 exit): of the 151 cause-K tests, 149 pass and the 2 masked residency tests skip
# PR 4+: relocation-dry-run (§7, PR 4 exit): parity leg (whole suite, collected IDs, gate output, digests,
#        runtime citations and planted-defect detections match the untouched tree) and extension leg
#        (fixture region adds only passing IDs)
```

---

## 9. Decisions owners must make

| # | Decision | Recommendation |
|---|---|---|
| 1 | `cbf.gamma`: recalibrate `APAC_MAS` 0.55 / `EU_ECB` 0.60 to `0.50 / 0.50` vs `0.45 / 0.40`, or grandfather under POA&M | **Decided & landed (`#1063` `8cd2fc39`, `POAM-2026-304` closed):** set both to **`0.50 / 0.50`** with direction gate + SSP parity test; never tag gamma `higher_is_stricter`. |
| 2 | When to fix the `physical_ai` barrier in the engine | Freeze now in PR 0 (no behaviour change) [B]. Do the engine fix as a separate safety PR. |
| 3 | Canonical `sla_hours`: `config/compliance` (12 / 8 / 4) or the thresholds copies (1 / 2 / 4) | Keep the `config/compliance` block and delete the others. Choose the *values* on regulatory grounds; nothing reads them at runtime. |
| 4 | Activate warrants on `APAC_MAS`? [A Step 5b vs B] | Defer until a MAS warrant authority can issue a `warrant_source`, and prove enforcement in PR 7. |
| 5 | Second approver for `config/jurisdictions.json` | Yes, through branch protection; CODEOWNERS can't express it with a single owner. |
| 6 | `uv_build` as the backend for jurisdiction packages | Yes. It keeps `compliance_bridge` at zero C toolchain and `--no-build`. |

---

## 10. Residual risks and what wasn't verified here

- **Docker and uv 0.12.2 are unproven here.** The uv half of C2 now runs offline with your uv 0.13.13, including `uv_build`'s direct build (C2). Still not run: the Docker image builds (`podman` can't start inside the agent sandbox, and the builds pull base images), and uv 0.12.2 and 0.13.8 themselves. PR 6a exists to prove them before anything moves.
- **Gamma pins were found by search.** All of B's locations were confirmed, plus `README.md:195`. The search covered lines that pair gamma/γ with 0.55 or 0.6, and the SSP props. A table that names the column only in its header could still be missed, which is why PR 0 item 2 adds a parity test.
- **Only `ci.yml` was executed.** Other workflows (`regional-posture`, `lula-validate`, `lula2-pr-compliance`, `poam-drift`, `sbom`, `test-hermetic`) were inventoried from A and B but not run. Gate W and Terraform were not exercised either. `check_trace_conformance.py`'s compose-job invocation needs `docker compose`; it was run on its CLI test streams and analysed statically.
- **Timing sensitivity.** The whole-suite numbers come from one 24-core machine at 22 workers. Two slow tests needed serial re-runs, and slower CI runners may time out others. In 1 of 5 runs an xdist worker crashed on a timeout (INTERNALERROR) and 49 tests went unreported; re-run, they passed in both trees. The dry-run therefore compares against the untouched tree in the same job, re-runs any difference serially, and re-runs unreported files.
- **Environment sensitivity.** The suite needs `jq`, `opa` and `uv` on `PATH`. Without them, 57 tests fail in the untouched tree and one regression hides (§5.3, #1). CI images must provide these tools, and the dry-run's allowlist rule for the untouched tree turns a missing tool into a visible failure instead of hidden coverage.
- **Synthesis-run side effects (at `6047cd37`, prior to `#1061`/`#1062`/`#1063`):**
  - Initial simulation runs wrote under `/tmp/cage_r3` and the synthesis session's scratch folder (`MPLCONFIGDIR`, uv cache, throwaway venvs); nothing was installed into the CAGE `.venv`.
  - Round 1's run of `check_policy_drift.py` regenerated matplotlib's user font cache once.
- **uv rebuild caching (advisory).** With uv 0.13.13 a non-editable path package is not rebuilt after a data-only change while `pyproject.toml`'s modification time is unchanged. On a long-lived local checkout, PR 6a then 6b can leave the installed `data/` stale or empty until `uv sync --reinstall-package <package>` runs, or until `[tool.uv] cache-keys` covers the data files. Fresh CI checkouts rebuild and are unaffected.
