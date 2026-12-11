# Externalizing CAGE Jurisdiction Modules — Synthesized & Extended Implementation Plan

> [!NOTE]
> **Baseline Status — Updated to `main` @ `666e7b15` (PRs `#1061`–`#1097` landed)**
>
> - **Synthesis provenance:** Synthesized from inputs scoring `54/53/52` (`[A]`) and `54/62/46` (`[B]`). Across four deep-review rounds prior to implementation, the original pre-code draft scored `52 → 34 → 46 → 48` against a `96/100` simulation benchmark at `6047cd37`. §§ 2–5 below retain those historical pre-cutover measurements verbatim for provenance.
> - **Resolved & landed through `main` @ `666e7b15` (`2026-12-10`):**
>   1. **PR 0 (`#1061`–`#1070`, `d5042a73`):** Closed `POAM-2026-304` (`cbf.gamma` aligned at `0.50 / 0.50`), `POAM-2026-305` (`physical_ai` upper-bound guard), `POAM-2026-306` (fail-closed HITL loader), and `POAM-2026-129` (unified `4.0` h SLA + verified legal citations); quarantined unread threshold keys under `_documentation`; deduped regional posture workflows; and hardened `app_secrets` Terraform indexing.
>   2. **Operational & baseline unblockers (`#1071`–`#1082`, `7980d673`, plus `#1084`, `#1086`, `#1088`):** Landed Connect Gateway non-prod access (`POAM-2026-307`/`308`), live SC-4 / AC-3 staging verification (`POAM-2026-265`/`266`), dynamic-assembly bijection (`POAM-2026-257`), post-PR-0 golden verification baseline ([`docs/operations/POST_PR0_GOLDEN_BASELINE.md`](../docs/operations/POST_PR0_GOLDEN_BASELINE.md)), `POAM-2026-309` (`cgr.dev`/`apk.cgr.dev`), [RFC 0001](../docs/rfcs/0001-modularizing-jurisdictional-content.md), and Gate G3 Layer-2 retirement anchors (`POAM-2026-310`).
>   3. **Phase 1 — `APAC_MAS` Canary Extraction (`PR 1`–`PR 6c`, `#1083`–`#1096`, `195099a7`):** Catalog (`D2` separated `provenance` / `attestation` / `endorsement`), de-hardcoded runtime path readers, threshold monotonicity + `overridden_paths` `NormBinding` enforcement (`PR 3`), per-region runtime metadata + single citation recompute (`PR 4a`), D3 logical resolver + CI `relocation-dry-run` (`PR 4b`), `cage-conformance` `jurisdiction-v1` (`PR 5`), pipeline/hook speedup (`#1092`), packaging seam + Docker image strip verification (`PR 6a` + `#1094`), `APAC_MAS` data relocation (`PR 6b`), and `APAC_MAS` cold-store residency + strict-subset webhook narrowing (`PR 6c`).
>   4. **DEP-22 Option A (`#1097`, `666e7b15`):** Reclassified `DEP-22` as `🟡 RECLASSIFIED` in [`JURISDICTIONAL_SEPARATION_ANALYSIS.md`](../docs/compliance/cross-region/JURISDICTIONAL_SEPARATION_ANALYSIS.md), landing Option A truthfulness fixes while scoping **Option C** (chosen to implement) as a focused follow-up (`PR 9a`) ahead of `US_FED` relocation (`PR 9c`).
> - **Active plan sequence (`§7`):**
>   - **First-party extractions proceed first (`trust_tier: "first_party_pinned"`):** **`PR 8a` (`#1099`, ahead of `PR 7`):** `cage-jurisdiction-spi` (`D4`) + `eu_ai_act/` SPI decoupling + `EU_ECB` packaging seam $\to$ **`PR 8b+8c`:** `EU_ECB` code/data relocation atomically with `EU_ECB_RUNTIME.json` (`evidence.cold_store` / `residency.json` per `#1096`) $\to$ **`PR 9a`–`PR 9d`:** Option C CBRN reconciliation (`PR 9a`), `US_FED` gate/exporter decoupling & `cage-jurisdiction-us-fed` seam (`PR 9b`), `US_FED` data relocation (`PR 9c`), and `US_FED_RUNTIME.json` + cold-store residency / `residency.json` finalization (`PR 9d`).
>   - **Gated Phase 2 (`PR 7`, independent branch after RFC 0001 Part 2):** Open `trust_tier: "external"` with **`kind: "data"` only** + v0.2 Ed25519 warrants over `overridden_paths` (`external` + `kind: "spi"` remains closed without an out-of-process RPC runner per [RFC 0001](../docs/rfcs/0001-modularizing-jurisdictional-content.md)).

| | |
|---|---|
| **Inputs** | **[A]** `implementation_plan_(1).md`: Phases 0–6; its deepagent rounds scored 54/53/52. **[B]** `ip_3.rtf`: PR 0–7; rounds scored 54/62/46. **[C]** `cage_jurisdiction_externalization_synthesis_copy.md`: an earlier A+B synthesis with conflict register C1–C6. |
| **Repository** | `main` @ `666e7b15` (originally measured at `6047cd3776f90482a9e7e1d8f50b740c24bad8d6`; `PR 0` landed at `d5042a73`; Phase 1 `APAC_MAS` landed at `195099a7`; `DEP-22` Option A landed at `666e7b15`). |
| **Method** | Original blast-radius numbers were measured on `HEAD` (`6047cd37`) by simulating the `APAC_MAS` cutover in throwaway `git clone --shared` trees across both layouts against 37 CI gates, inline counts, exporter checks, runtime citation probes, and all 14,081 tests (`PATH` including `~/.local/bin` for `jq`, `opa`, `uv`), subsequently codified in [`scripts/measure_jurisdiction_relocation.py`](../scripts/measure_jurisdiction_relocation.py) (`#1062` `f9444ef6`), captured post-PR-0 in [`POST_PR0_GOLDEN_BASELINE.md`](../docs/operations/POST_PR0_GOLDEN_BASELINE.md) (`#1082` `7980d673`), and promoted to CI regression gates in [`scripts/check_relocation_dry_run.py`](../scripts/check_relocation_dry_run.py) (`#1090` `2c88cb91`, extended to live relocated verification in `#1095` `b88b9d0a`). |
| **Tracked Artifacts** | Live pre-flight defects (`POAM-2026-304`, `305`, `306`) and operational/architecture rows (`POAM-2026-115`, `129`, `307`, `308`, `309`, `310`) are tracked in [`docs/POAM.md`](../docs/POAM.md); relocation baseline in [`JURISDICTION_RELOCATION_BASELINE.md`](../docs/operations/JURISDICTION_RELOCATION_BASELINE.md) and [`POST_PR0_GOLDEN_BASELINE.md`](../docs/operations/POST_PR0_GOLDEN_BASELINE.md); stewardship RFC in [`0001-modularizing-jurisdictional-content.md`](../docs/rfcs/0001-modularizing-jurisdictional-content.md); and CBRN/DEP-22 status in [`JURISDICTIONAL_SEPARATION_ANALYSIS.md`](../docs/compliance/cross-region/JURISDICTIONAL_SEPARATION_ANALYSIS.md). |
| **Status** | **PR 0, Phase 1 (`PR 1`–`PR 6c`), and `#1097` (Option A) LANDED on `main` (`666e7b15`); Plan Extended (`PR 7`, `PR 8a–8c`, `PR 9a–9d` / Option C chosen).** |
| **Tags** | `[A]` `[B]` `[C]`: synthesis input provenance. `[V]`: verified against repo at measurement time or `666e7b15`. `[New]`: added during synthesis or post-`#1063` extension. |

---

## 1. Bottom line

1. **The direction held cleanly through `APAC_MAS` extraction** [A+B+C][V]. An explicit, digest-pinned registry ([`config/jurisdictions.json`](../config/jurisdictions.json)) with zero entry-point discovery and D3 logical-path resolution enabled full relocation of `APAC_MAS` (`#1095`, `#1096`) with zero census or citation-baseline churn.
2. **Data-only canary succeeded; SPI wheel begins with `EU_ECB` (`PR 8a`)** [A][V]. Keeping `APAC_MAS` data-only (`origin: "package"`, `kind: "data"`, `obligation_factory: "none"`) avoided delaying Phase 1 behind nominal-`isinstance`, Gate G3 `cage_jurisdiction_spi`, and transitive-closure problems. Those enter explicitly at `PR 8a` for [`eu_ai_act/`](../src/gateway/governance/jurisdiction/eu_ai_act/__init__.py) (`FriaTier`) under `first_party_pinned` — per [RFC 0001](../docs/rfcs/0001-modularizing-jurisdictional-content.md), `external` packages remain restricted to `kind: "data"`.
3. **Pure-rename logical resolution works across `git mv` (`D3`, `#1089`–`#1090`)** [A, generalized][V]. Recomputing `check_standard_citations.py` once in PR 4a (`#1089` `6b49214a`, holding the `139`-entry baseline unchanged and placing `_resolve_scan_relpath()` outside the fingerprinted block) plus wiring `resolve_logical_artifact` / `iter_resolved_artifacts` across gates in PR 4b (`#1090` `2c88cb91`) allowed `PR 6b` and `PR 6c` to relocate `APAC_MAS` without touching census keys, the rendered register, or the citation baseline. Remaining `EU_ECB` and `US_FED` direct-disk readers (`eu_ai_act/__init__.py:49`, `test_data_residency.py:240`, `check_stpa_freshness.py:75`, `ci.yml:586-596`, etc.) follow the exact same pattern in `PR 8a` and `PR 9b`.
4. **Historical baseline of naive cutover remains preserved in §4 (`6047cd37`)** [V]: `181` failing tests in `34` files, `6` hard-failing gates + `6` silent-coverage drops (`64` $\to$ `0` planted-defect hits), now turned into a permanent CI regression gate in `scripts/check_relocation_dry_run.py`.
5. **Both CRITICAL safety defects and fallback defects closed in PR 0 (`d5042a73`)** [B][V]: `POAM-2026-304` (`#1063`), `POAM-2026-305` (`#1068`–`#1069`), `POAM-2026-129` (`#1070`), strict `AWS_REGION` indexing (`#1070`), and `POAM-2026-306` (`#1066`).
6. **Three-way control stratification & Phase 1 / Phase 2 boundary (`2026-12-08`, RFC 0001 `#1086`)** [V]: Controls divide into: (a) explicit bound scalar overrides (`overridden_paths` $\to$ `NormBinding`) via institutional warrants (`#1087`); (b) structural validity via `cage-conformance` `jurisdiction-v1` (`#1091`); and (c) substantive legal/regulatory accuracy via `D2` disclosure (`provenance`, `attestation`, `endorsement.legal_warranty: false`, `#1083`). Crucially, continuing first-party extraction (`trust_tier: "first_party_pinned"`) for `EU_ECB` (`PR 8a–8c`) and `US_FED` (`PR 9a–9d`) does **not** require waiting on `PR 7` (`trust_tier: "external"` OSPO/stewardship decision).
7. **`DEP-22` / CBRN scoping split (`#1097` Option A landed; Option C chosen for `PR 9a`)** [New][V]: `#1097` (`666e7b15`) landed Option A truthfulness fixes (`text_filter.py` Tier-1 CBRN keyword screening active in all regions; `cbrn_rails.co` unwired pending Cat-M AO approval) and deferred Option C because naively tagging `lula-validation-ai600-cbrn.yaml` as universal splits the 5-manifest `ai600-*` bundle right before `PR 9c` (`US_FED` relocation) and drags Cat-M onto `EU_ECB`/`APAC_MAS`. Option C is the chosen design for `PR 9a`: classify `ac_cbrn_keyword_scan()` universally under ISO 42001 `A.5.2` while keeping `lula-validation-ai600-cbrn.yaml` + `system-security-plan.yaml#g7000021` intact in `US_FED` for `PR 9c`.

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
| **C3** | CODEOWNERS: B's `#L26` vs A's `#L33` | **Not a conflict; each is right about a different rule.** L26 `/config/` already covers `config/jurisdictions.json` (B's point). L33 `/packages/cage-client/` is where `/packages/cage-jurisdiction-*/` rules belong (now wired at L34 in [`.github/CODEOWNERS`](../.github/CODEOWNERS#L20-L35) `#1093`). **Single-maintainer caveat (`POAM-2026-115`):** `@lahlfors` is the sole maintainer in `CODEOWNERS` and ruleset `19769096` sets `require_code_owner_review: false`, so enforcing a second-approver gate would block every change or route every `config/jurisdictions.json` edit through `--admin` onto `review-bypass-ledger.yml`; second-approver enforcement stays contingent on a second maintainer, while ruleset `25966171`, Sigstore `review-bypass-attestation.yml`/`review-bypass-ledger.yml`, and `CAGE_EXPECTED_JURISDICTIONS_SHA256` remain the interim controls. | [`.github/CODEOWNERS`](../.github/CODEOWNERS#L20-L35) L20 `*`, L26, L33; [`docs/POAM.md`](../docs/POAM.md) (`POAM-2026-115`) [V]. |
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

### 5.5 Final review & post-`#1063` amendments (`main` @ `666e7b15`)

The Round-4 pre-implementation review scored the static draft `48/100`. Its three open items were resolved directly (table below), and all subsequent architectural amendments from `2026-12-08` through `2026-12-10` — `D2` separated `provenance` / `attestation` / `endorsement` (`legal_warranty: false`) schema, three-way control stratification, `D5` `overridden_paths` $\to$ `NormBinding` enforcement, `POAM-2026-115` single-maintainer correction, `D6` Option B `UpperBoundEnvelopeGuard`, `Option B` residency branching (`#1096`), and `DEP-22` Option A + chosen Option C split (`#1097`) — are now grounded in landed code at `666e7b15`.

| # | The final review found | Resolution |
|---|---|---|
| 1 | PR 2's smoke check and §8 required all 151 cause-K tests to pass, but 2 of them skip. | **Fixed & landed (`#1085` / `#1090`).** The two `test_data_residency_apac_mas.py` legacy-path tests were migrated to `resolve_artifact` alongside PR 4b's resolver, eliminating the silent-skip gap permanently. |
| 2 | The parity leg can't see tests that keep passing but stop checking the moved files. | **Implemented & landed (`#1062`, `#1090`, `#1095`).** Planted-defect parity (`8/8` moved `APAC_MAS` artifacts + `ZZ_SYNTH` extension leg) runs continuously in CI `relocation-dry-run`. |
| 3 | PR 2 was sized by region-literal lines, but `regional_overlay.py`, behind 132 of its 151 failures, has none. | **Resolved (`#1085` / `#1089`).** Path construction moved in `PR 2` and behaviour/runtime dispatch moved in `PR 4a`. |

---

## 6. Target design decisions (Verified at `666e7b15`)

**D1 — Data-only jurisdiction packages execute no package code (`APAC_MAS` landed `#1093`/`#1095`; applies to `US_FED` `PR 9b`/`9c`).** [A] + [B's load order] + [New]
- Layout: `packages/cage-jurisdiction-<slug>/`, containing `pyproject.toml` (`build-backend = "uv_build"`), `LICENSE`, an empty `src/<pkg>/__init__.py`, and `data/`.
- `data/` holds artifacts under **legacy basenames**, wired in root [`pyproject.toml`](../pyproject.toml) as non-editable workspace path sources (`[tool.uv.sources]` `editable = false`).
- **No factory, never imported:** for `kind: "data"` entries, [`catalog.py`](../src/gateway/governance/jurisdiction/catalog.py) locates files via `importlib.metadata.distribution(<dist>).locate_file(...)` (never `importlib.resources.files()`, which executes `__init__.py`), verifies `content_tree_sha256` before reading bytes, refuses editable installs (`direct_url.json`), and refuses symlinks or path escapes.

**D2 — The registry, [`config/jurisdictions.json`](../config/jurisdictions.json), & separated disclosure fields (`#1083`, `#1089`, `#1095`, `#1096`).** [A+B] + [New]
- JCS `manifest_sha256` computed via `jcs_canonicalizer.py`, pinned by `CAGE_EXPECTED_JURISDICTIONS_SHA256`; `SUPPORTED_REGIONS` derives strictly from the catalog keys in [`env_posture.py`](../src/gateway/governance/env_posture.py).
- **Four separated fields replace overloaded `trust_tier`:**
  - `trust_tier`: `"core" | "first_party_pinned"` in Phase 1 (and first-party `EU_ECB` / `US_FED` extraction); `"external"` stays forbidden until `PR 7`.
  - `provenance`: `author`, `publisher`, `maintainer_standing` (`"first_party" | "partner" | "community"`).
  - `attestation`: `mode` (`"in_tree_git" | "repo_sha256_pin" | "signed_manifest" | "institutional_warrant" | "self_attested" | "none"`), `trust_anchor_ref`, and `evidence_basis` (`"primary" | "mixed" | "knowledge_unverified" | "secondary_only"`).
  - `endorsement`: `level` (`"reference_only" | "maintainer_curated" | "unendorsed_third_party"`) and `legal_warranty: false` — load-bearing disclosure covering non-warrantable OSCAL/Lula/citation prose.
- **Per-region runtime metadata & Option B residency (`#1089`, `#1096`):** `runtime_metadata_path` points to `<REGION>_RUNTIME.json` (`schemas/jurisdiction_runtime.schema.json`), moving per-region crosswalks (`iso_control.py`), `compliance_bridge` metadata/SLAs/CMEK citations, erasure citations, WORM bucket env vars, `webhook_residency.allowed_region_suffixes`, and (for packaged regions) `evidence.cold_store` out of kernel dicts and `config/compliance/residency.json`. [`residency.py`](../src/gateway/governance/evidence/residency.py) keeps `load_residency_config()` strictly reading `residency.json` (`allow_in_tree_fallback=False`) and branches `get_regional_rule()` by `origin` (failing closed if both or neither exist), while [`check_jurisdiction_registry.py`](../scripts/check_jurisdiction_registry.py) and `catalog.py` enforce `set(webhook_allowed_region_suffixes) < set(cold_store.allowed_locations)`.

**D3 — Logical-path artifact resolution (`#1089`, `#1090`).** [New, generalizing A §6]
- [`catalog.py`](../src/gateway/governance/jurisdiction/catalog.py) exposes `resolve_logical_artifact()`, `iter_resolved_artifacts()`, and `logical_path_for_physical()` supporting `source_tree` (CI/gates under `--only-group dev` without installing `.venv`) and `installed` (runtime site-packages with digest + non-editable checks).
- **Read physical, report logical:** gates/tests read physical bytes while keying census IDs, `description_sha256`, the rendered register, and `Violation.key` by the legacy logical path. [`_resolve_scan_relpath()`](../scripts/check_standard_citations.py#L1292-L1320) sits outside `# BEGIN/END STANDARD_CITATION_DETECTOR`, so the single PR 4a `--recompute-baseline` (`detector_sha256 = e8940518...`, `baseline = 139`) holds across `APAC_MAS` (`#1095`/`#1096`) and requires **no further baseline recomputation** for `EU_ECB` (`PR 8`) or `US_FED` (`PR 9`).
- **Pre-move residual gaps for `EU_ECB` & `US_FED` at `666e7b15`:**
  - `EU_ECB`: [`eu_ai_act/__init__.py:49`](../src/gateway/governance/jurisdiction/eu_ai_act/__init__.py#L49) reads `_REPO_ROOT / "config" / "thresholds" / f"{REGION}_BASELINE.json"` directly instead of `resolve_artifact("EU_ECB", ...)`, and [`tests/infrastructure/test_data_residency.py:240`](../tests/infrastructure/test_data_residency.py#L240) reads `Path("config/compliance/EU_ECB_BASELINE.json")` directly on disk.
  - `US_FED`: [`scripts/check_stpa_freshness.py:75`](../scripts/check_stpa_freshness.py#L75) hardcodes `_OSCAL_SSP = _REPO_ROOT / "compliance" / "oscal" / "system-security-plan.yaml"`, [`.github/workflows/ci.yml:586-596`](../.github/workflows/ci.yml#L586-L596) mutates/restores `Path("compliance/oscal/system-security-plan.yaml")` directly on disk, and [`tests/unit/test_check_standard_citations.py:174,277,318`](../tests/unit/test_check_standard_citations.py#L174) / [`tests/test_jurisdiction_conformance.py:320-321`](../tests/test_jurisdiction_conformance.py#L320-L321) reference `compliance/oscal/system-security-plan.yaml`, `sp800053-profile.yaml`, and `sp800-53-component-definition.yaml`.

**D4 — The SPI wheel starts at `EU_ECB` (`PR 8a`).** [A][B][V]
Unlike data-only `APAC_MAS` and `US_FED`, `EU_ECB` executes [`eu_ai_act/`](../src/gateway/governance/jurisdiction/eu_ai_act/__init__.py) (`FriaTier`, `CTRL_FRIA_006`, `require_real_provider`), which is imported via [`registry.py#L47-L58`](../src/gateway/governance/jurisdiction/registry.py#L47-L58) and tested by `tests/governor/test_jurisdiction_wiring.py`, `tests/integrations/provider_01/`, `tests/test_consequence_magnitude_enforcement.py`, and `scripts/verify_provider_01_wire_and_hostile.py`. Moving `eu_ai_act` out of `src/gateway/governance/jurisdiction/` requires:
1. `packages/cage-jurisdiction-spi/` exporting a single-source transitive closure of [`ReadOnlyTier`](../src/gateway/governance/contracts.py), `Violation`, `ViolationKind`, `JurisdictionContribution`, `PostureRequirement`, `ConsequenceMagnitudes`, `GovernanceControl`, `NormativeProvider`, `get_normative_provider`, `is_stub_provider`, and `current_client_identity` (`B R3-DEFECT-3`);
2. nominal `isinstance(tier, ReadOnlyTier)` identity tests across the SPI boundary (avoiding split-class `TypeError` inside `JurisdictionContribution.__post_init__`);
3. updating [`scripts/check_import_boundaries.py`](../scripts/check_import_boundaries.py) (`G3`) to allow importing `cage_jurisdiction_spi` strictly — never `cage_jurisdiction_*` or Layer 2 — while [`scripts/check_violation_quarantine_ledger.py`](../scripts/check_violation_quarantine_ledger.py) already scans `packages/*/src/**/*.py` (`FRIA_*` codes);
4. replacing `registry.py`'s hardcoded `_eu_ai_act` import with a catalog-driven `obligation_factory` entrypoint verified under `DYNAMIC_IMPORT_ALLOWLIST` + `content_tree_sha256`;
5. keeping `MutatingTier` in-tree (kernel/domain only — never exported in SPI).

**D5 — Thresholds, `overridden_paths` warrant coverage, & external-authority boundaries (`#1087`, PR 7).** [B] + [New]
- Strict models (`extra="forbid"`, `frozen=True`, `allow_inf_nan=False`, `StrictBool` rejection), `superset_required` on `enabled_contracts` (`min_length=1`), default-hydrated `overridden_paths` diffing, and canonical dotted `threshold_path` on `NormBinding` landed in `#1087`.
- `APAC_MAS` (`#1095`), `EU_ECB` (`#1083`), and `US_FED` operate under `per_norm_declaration` until institutional warrant issuers exist; `mandatory_all_overrides` (`trust_tier: "external"` failing closed in `assemble_governor()` on any un-bound overridden scalar, `healthcare`/`physical_ai` override without `NormBinding`, self-waiver, or format drift) is proven when `PR 7` enables `"external"`.

**D6 — Polarity (`#1063`, `#1068`–`#1069`).** [B][V]
- `cbf.gamma` is `lower_is_stricter`, aligned at `0.50` across all regions (`#1063`).
- `physical_ai.max_velocity_mm_s` and `max_joint_torque_nm` are `lower_is_stricter` upper bounds enforced by [`UpperBoundEnvelopeGuard`](../src/cage_physical_ai/upper_bound_guard.py#L15-L28) (`#1069`), with strict model validation landed in `#1087`.

**D7 — Single-posture Docker build conditionals (`1 domain + 1 jurisdiction`) deferred from `#1094`.** [New]
Untested `CAGE_BUILD_DOMAIN` Dockerfile conditionals were removed in `#1094` (`1eba935f`, pinned by `test_apac_mas_packaging_seam.py`) because CI builds multi-posture `all` images only. Instead, `#1094` enforces live built-image verification in `sbom.yml`: `/app/packages` absent in runtime layers and `cage-jurisdiction-*` present as non-editable site-packages data (`direct_url.json`). Single-posture pruning (`Dockerfile` + `lula_cron`) can only be re-introduced in a dedicated post-extraction PR that tests each pruned target end-to-end in CI.

---

## 7. Implementation plan & Extension (`main` @ `666e7b15`)

**Landed sequence through `666e7b15`:**
`PR 0` (`#1061`–`#1070`) $\to$ Ops/Probe Unblockers (`#1071`–`#1082`) $\to$ Phase 1 `PR 1`–`PR 6c` (`#1083`–`#1096`) $\to$ `DEP-22` Option A (`#1097`)

**Actual execution order taken (`#1097` onward):**
`PR 8a` (`#1099`: `cage-jurisdiction-spi` + `EU_ECB` seam, **executed ahead of `PR 7`**) $\to$ `PR 8b+8c` (`EU_ECB` code/data + cold-store residency relocation) $\to$ `PR 9a` (Option C CBRN split) $\to$ `PR 9b` $\to$ `PR 9c` (`US_FED` relocation) $\to$ `PR 9d` (`US_FED_RUNTIME.json` + `residency.json` finalization).
- *Gated Phase 2 external trust (`PR 7`, independent track):* `external` $\Rightarrow$ `kind: "data"` + `v0.2` warrants — gated on RFC 0001 Part 2 OSPO/stewardship sign-off, decoupled from `PR 8a`'s in-process `D4` SPI per [RFC 0001](../docs/rfcs/0001-modularizing-jurisdictional-content.md).
- *Ordering note:* Rather than waiting for RFC 0001 Part 2 sign-off (`6d -> PR 7 -> PR 8a`), execution intentionally inverted `PR 8a` ahead of `PR 7`: `EU_ECB` (`first_party_pinned` + `D4` SPI) and `US_FED` (`first_party_pinned`, `kind: "data"`) do not open `"external"`, while `PR 7` now tests a `kind: "data"` external wheel independently and leaves `external` + `kind: "spi"` closed until an out-of-process runner exists. Option C (`PR 9a`) still **must** land before `PR 9c` (`US_FED` relocation), and `PR 8b` must fold `PR 8c`'s `residency.json` $\to$ `EU_ECB_RUNTIME.json` cold-store move atomically because `#1096` enforces that every `origin == "package"` entry already owns `evidence.cold_store`.

Every PR follows [`AGENTS.md`](../AGENTS.md): branch off `main` and squash-merge, Apache 2.0 headers, selection markers on every test, and zero Bandit HIGH/MEDIUM findings.

---

### Part A — Landed Baseline (`#1061`–`#1097`, `main` @ `666e7b15`)

| PR / Step | Merge Commit | Scope Landed |
|---|---|---|
| **PR 0** (`#1061`, `#1062`, `#1063`, `#1066`, `#1068`–`#1070`) | `738865f7`–`d5042a73` | Opened `POAM-2026-304`/`305`/`306`, landed relocation harness & baseline (`6047cd37`), aligned `cbf.gamma = 0.50` (`304`), enforced `physical_ai` upper bounds (`305`), made HITL baseline loader fail closed (`306`), closed `POAM-2026-129`, quarantined `_documentation` keys, deduped posture scripts with `--skip-universal`, and replaced Terraform `app_secrets` `"us-east-1"` lookup fallback. *(PR 0 Item 8 standing citation cleanup carried forward independently as non-blocking debt burn-down.)* |
| **Ops, Probes & Golden Baseline** (`#1071`–`#1082`, `#1084`, `#1086`, `#1088`) | `651ad18e`–`2c28da11` | Landed `POAM-2026-307`/`308` Connect Gateway + `fmt -check -recursive`, `POAM-2026-265`/`266` staging SC-4/AC-3 probes, `POAM-2026-257` dynamic assembly bijection, post-PR-0 golden verification baseline (`#1082` `7980d673`), `POAM-2026-309` (`#1084`), [RFC 0001](../docs/rfcs/0001-modularizing-jurisdictional-content.md) (`#1086`), and Gate G3 Layer-2 retirement anchors (`#1088`). |
| **PR 1 — Catalog & Loader** (`#1083`) | `701e2117` | Added [`config/jurisdictions.json`](../config/jurisdictions.json), [`schemas/jurisdictions.schema.json`](../schemas/jurisdictions.schema.json) (`D2` separated schema), fail-closed [`catalog.py`](../src/gateway/governance/jurisdiction/catalog.py), lockstep [`check_jurisdiction_registry.py`](../scripts/check_jurisdiction_registry.py), dynamic-import rule in G3, and catalog-derived `SUPPORTED_REGIONS`. |
| **PR 2 — De-hardcode Runtime Path Readers** (`#1085`) | `e25da407` | Routed `constants.py`, `regional_overlay.py`, `residency.py`, `normative_provider.py` (cache split), and `oscal_ssp_exporter.py` (`FrameworkRouter` / `REGIONAL_PROFILES`) through `catalog.py` with golden-baseline parity. |
| **PR 3 — Thresholds & Warrant Gating** (`#1087`) | `cbe0ba41` | Added strict schema hardening across all 3 domain schemas, `overridden_paths` default-hydrated diffing, polarity + `superset_required` gating, `threshold_path` on `NormBinding`, and three-vector warrant-binding tests in `assembly.py`. |
| **PR 4a — Runtime Metadata & Recompute** (`#1089`) | `6b49214a` | Added `config/jurisdictions/*_RUNTIME.json` (`schemas/jurisdiction_runtime.schema.json`), catalog-driven `registry.py` `JURISDICTIONS`, `_comment` narrowing note for webhook suffixes, and single `--recompute-baseline` (`baseline = 139`, `detector_sha256 = e8940518...`) with `_resolve_scan_relpath()` outside the fingerprinted block. |
| **PR 4b — D3 Resolver, Gates, & CI Dry-Run** (`#1090`) | `2c88cb91` | Implemented `resolve_logical_artifact` / `iter_resolved_artifacts` / `logical_path_for_physical`, updated gates/tests/Terraform `lula_cron`, and added [`check_relocation_dry_run.py`](../scripts/check_relocation_dry_run.py) (`parity` + `extension` legs). |
| **PR 5 — `cage-conformance` `jurisdiction-v1`** (`#1091`) | `edec0fdc` | Bumped `cage-conformance` to `0.5.0`, added stdlib `--jurisdiction` verifier (`D2`/OSCAL/Lula/AST/digest checks while deferring kernel threshold/warrant rules to `assembly.py`), and synced `proof/model.py`. |
| **Pipeline & Test Hygiene** (`#1092`) | `a2820602` | Expanded `relocation-dry-run` path filters (`tests/`, `packages/cage-conformance/`, `proof/`, `scripts/lib/`), memoized `check_doc_references.py` with failure-parity test, deduped git hooks, fixed `otel_tracer_provider` teardown, added `physical_ai` marker. |
| **PR 6a — `APAC_MAS` Packaging Seam** (`#1093`, `#1094`) | `04a17bbf`, `1eba935f` | Added `packages/cage-jurisdiction-apac-mas/` (`uv_build`, `editable = false`), 6-Dockerfile support (`compliance_bridge` three-step build + `/app/packages` strip), live image strip + `direct_url.json` verification in `sbom.yml`, and dropped untested D7 conditionals (`#1094`). |
| **PR 6b — `APAC_MAS` Relocation** (`#1095`) | `b88b9d0a` | `git mv` of all 8 `APAC_MAS` artifacts into `packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/`, catalog flipped to `origin: "package"` (`kind: "data"`, `first_party_pinned`), `46` doc links updated, census/register/citation baseline byte-identical, `relocation-dry-run` green. |
| **PR 6c — `APAC_MAS` Cold-Store Residency** (`#1096`) | `195099a7` | Moved `APAC_MAS_RUNTIME.json` + `regions.APAC_MAS` cold-store rule (`EVIDENCE_COLD_STORE_BUCKET_APAC`) into package (`content_tree_sha256` `fe0549b0...`, `manifest_sha256` `56e5c831...`), kept `load_residency_config()` strictly reading `residency.json` (`allow_in_tree_fallback=False`) with Option B branching + fail-closed shadow checks in `get_regional_rule()`, and gated strict-subset webhook narrowing (`set(webhook) < set(cold_store)`) with inverse-narrowing & disjoint mutations. |
| **PR #1097 — `DEP-22` CBRN Option A** (`#1097`) | `666e7b15` | Aligned comments, docstrings, `.github/workflows/ci.yml:913-935` (`L932-L933`), Colang/README notes, docs, and tests to actual runtime behavior (`text_filter.py` Tier-1 CBRN keyword screening active across all regions; `cbrn_rails.co` unwired pending Cat-M AO approval); marked `DEP-22` `🟡 RECLASSIFIED` with Option C open follow-up. |

---

### Part B — PR #1097 Decision Record: Option A Landed, Option C Chosen for Dedicated Follow-Up (`PR 9a`)

**Status:** **Option A landed** in `#1097` (`666e7b15`, branch `fix/dep-22-cbrn-scoping-claims` @ `fec2b424`, 13 files); **Option C is the chosen option to implement** in its own dedicated compliance PR (`PR 9a`) before `US_FED` relocation (`PR 9c`).

- **Verification recorded on `fec2b424` / pre-amend `953372db` (`#1097` Option A):**
  - Pre-commit audit log: `2026-12-10T23:16:03Z	branch=fix/dep-22-cbrn-scoping-claims	tree=2c4ee26d3805a3614a18adfec61274df3e5324eb	status=pass	exit_code=0	gates=44/44	leak_guard=pass`
  - Post-edit `check_standard_citations.py`: `OK: 139 standing standards-citation violations (baseline 139); no new violations.`
  - Post-edit `check_doc_references.py`: `190` files valid (`structural_anchors=527`)
  - `pytest tests/test_nemo_cbrn_rails.py tests/test_text_filter_cbrn.py tests/test_ci_gate_effectiveness.py`: `175` passed (`ruff`, `mypy` `604` files, `bandit` `0` M/H across `186,231` lines)
  - `DEP-22` in [`docs/compliance/cross-region/JURISDICTIONAL_SEPARATION_ANALYSIS.md`](../docs/compliance/cross-region/JURISDICTIONAL_SEPARATION_ANALYSIS.md): marked `🟡 RECLASSIFIED` (`.github/workflows/ci.yml:913-935`, `L932-L933`), recording Option A complete and Option C (`lula-validation-ai600-cbrn.yaml`, `g7000021`, `evidence_claim_census.jsonl`, universal tables) as open follow-up.

- **Why Option C was kept out of `#1097` (four verified coupling points at `666e7b15`):**
  1. **It would split the 5-manifest `ai600-*` bundle right before `PR 9c` (`US_FED` relocation):** [`tests/unit/test_check_lula_stub_count.py`](../tests/unit/test_check_lula_stub_count.py#L33-L41) groups all five `lula-validation-ai600-*.yaml` manifests under `EXPECTED_AI600_STUBS`, and [`scripts/check_ai600_lula_manifests.py`](../scripts/check_ai600_lula_manifests.py#L50-L57) scans `lula-validation-ai600-*.yaml` via `iter_resolved_artifacts`. Retagging [`compliance/lula/lula-validation-ai600-cbrn.yaml`](../compliance/lula/lula-validation-ai600-cbrn.yaml) as `Universal` leaves one `ai600-*` manifest stranded in-tree when `PR 9c` moves the other four into `cage-jurisdiction-us-fed`.
  2. **It conflates the active keyword scan with the unapproved Cat-M NeMo rail stub:** [`lula-validation-ai600-cbrn.yaml`](../compliance/lula/lula-validation-ai600-cbrn.yaml) (`AI600-007`, [`POAM-2026-025`](../docs/POAM.md#L74), evaluated Stub in [`compliance/gate_w_certification.json`](../compliance/gate_w_certification.json)) is a Phase-0 Stub bundling both the keyword list (`text_filter.py`) and the undeployed Cat-M NeMo rail (`cbrn_rails.co`). Making that manifest universal drags the Cat-M AO-approval requirement onto `EU_ECB` and `APAC_MAS`.
  3. **OSCAL SSP & census reach (`g7000021` / `ring1_usfed`):** [`system-security-plan.yaml`](../compliance/oscal/system-security-plan.yaml#L1683-L1697) (`g7000021-0000-4000-8000-000000000021`, `ai600-cbrn`) is a `US_FED` SSP entry (`slice: "ring1_usfed"` in [`evidence_claim_census.jsonl`](../compliance/oscal/evidence_claim_census.jsonl), pinned by `description_sha256: "364c7711..."`). Neither [`system-security-plan-eu-ecb.yaml`](../compliance/oscal/system-security-plan-eu-ecb.yaml) nor [`system-security-plan-apac-mas.yaml`](../packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/oscal/system-security-plan-apac-mas.yaml) declares `ai600-cbrn` or `ac_cbrn_keyword_scan` today, and [`oscal_ssp_exporter.py`](../src/gateway/governance/oscal_ssp_exporter.py#L188-L194) only mentions `ac_keyword_scan` in its FTRA/gateway seed text (overridden by [`config/oscal/narratives/component-definition.json`](../config/oscal/narratives/component-definition.json)).
  4. **Chosen Option C architecture (`PR 9a`):** Rather than making `lula-validation-ai600-cbrn.yaml` universal, split the two concerns cleanly: classify the active `ac_cbrn_keyword_scan()` ([`text_filter.py`](../src/gateway/governance/text_filter.py)) control as **universal** under ISO 42001 ([`component-definition.yaml`](../compliance/oscal/component-definition.yaml#L48-L67) `A.5.2` + narrative JSON / `oscal_ssp_exporter.py` + universal table in [`COMPLIANCE.md`](../COMPLIANCE.md)), while leaving `lula-validation-ai600-cbrn.yaml` + `system-security-plan.yaml#g7000021` as the `US_FED` AI 600-1 mapping/stub (covering the unapproved Cat-M NeMo rail) so all 5 `ai600-*` manifests relocate cleanly together in `PR 9c`. That touches `oscal_ssp_exporter.py`, OSCAL YAMLs, and `evidence_claim_census.jsonl`, so it executes in its own focused PR (`PR 9a`).

---

### Part C — Phase 2 External Point (`PR 7`) & Jurisdiction Package Extensions (`PR 8a–8c`, `PR 9a–9d`)

#### PR 7 — Phase 2: Enable `external` tier, synthetic external package and v0.2 warrants (`feat(jurisdiction)`) [B] *(Gated on RFC 0001 Part 2)*

Requires Phase 2 Entry Gate sign-off (OSPO/stewardship decision on third-party `"external"` authorship per [RFC 0001](../docs/rfcs/0001-modularizing-jurisdictional-content.md), institutional `WarrantTrustAnchor` issuers, and runtime `endorsement` / `provenance` disclosure in `GovernanceEnvelope` and compliance outputs). Extends [`schemas/jurisdictions.schema.json`](../schemas/jurisdictions.schema.json) and [`catalog.py`](../src/gateway/governance/jurisdiction/catalog.py) to permit `trust_tier: "external"` with **`kind: "data"` only** (`external` + `kind: "spi"` rejected fail-closed until an out-of-process capability RPC runner exists) and `warrant_policy: "mandatory_all_overrides"`, backed by a `kind: "data"` fixture wheel proving:
- `trust_tier: "external"`, `kind: "data"`, `obligation_factory: "none"`, with explicit `provenance`, `attestation`, and `endorsement.level: "unendorsed_third_party"` (`legal_warranty: false`) surfaced in evidence outputs;
- fail-closed schema/loader rejection when `(trust_tier: "external", kind: "spi")` or non-`"none"` `obligation_factory` is attempted (no third-party in-process Python execution);
- `healthcare` and `physical_ai` domains (adding domain-owned `NormBinding`s + `threshold_path` mappings for overridden scalars, or proving un-bound overrides in zero-binding domains fail closed);
- rejection of `enabled_contracts: []`;
- three-vector `overridden_paths` warrant coverage: (1) un-bound scalar override omission & unmounted/zero-binding domain override fail closed (`GovernorAssemblyError`), (2) `"requires_warrant": false` self-waiver fails closed, and (3) positive join over canonical dotted `threshold_path` (`domains.<section>...`) passes while deliberate format drift fails loudly;
- Ed25519 v0.2 warrants: missing, stale, revoked, or wrong-version warrants yield `RELIANCE_INELIGIBLE_*` and then `DEFER`, never masking a `HARD` deny.

Runs as the `extension` leg of [`check_relocation_dry_run.py`](../scripts/check_relocation_dry_run.py): only additions naming the fixture region, all passing, zero regressions on pre-existing tests or gates.

---

#### PR 8 — Extension Milestone 1: `cage-jurisdiction-spi` (`D4`) & `EU_ECB` Package Extraction (`PR 8a` $\to$ `PR 8b` $\to$ `PR 8c`)

Unlike data-only `APAC_MAS`, `EU_ECB` owns Python runtime obligation code ([`src/gateway/governance/jurisdiction/eu_ai_act/`](../src/gateway/governance/jurisdiction/eu_ai_act/__init__.py): `FriaTier`, `CTRL_FRIA_006`, `require_real_provider`) plus `9` regional data artifacts, `EU_ECB_RUNTIME.json`, and `residency.json`'s `EU_ECB` cold-store slice. Keeping `trust_tier: "first_party_pinned"` and `warrant_policy: "per_norm_declaration"`, `EU_ECB` decomposes cleanly into three reviewable PRs matching `APAC_MAS` (`6a`/`6b`/`6c`):

##### PR 8a — `cage-jurisdiction-spi`, `eu_ai_act` decoupling, & `EU_ECB` packaging seam (`feat(jurisdiction)` / `build(packaging)`)
- **SPI package (`packages/cage-jurisdiction-spi/`, `uv_build`, `editable = false`):**
  - Re-exports the single-source D4 transitive closure (`ReadOnlyTier`, `Violation`, `ViolationKind`, `GovernanceControl`, `ConsequenceMagnitudes`, `describe`, `magnitude_violations`, `JurisdictionContribution`, `PostureRequirement`, `NormativeProvider`, `get_normative_provider`, `is_stub_provider`, `current_client_identity`, etc.) and typed plugin contribution contract; `src/gateway/` consumes or re-exports from `cage-jurisdiction-spi` so there is never a split class definition breaking `isinstance(tier, ReadOnlyTier)`. Keep `MutatingTier` in-tree (`D4`).
  - Add cross-package `isinstance` identity + transitive-closure completeness tests (verifying every class identity holds across `cage-jurisdiction-spi` and `JurisdictionContribution.__post_init__`).
- **Gate G3 & catalog factory seam:**
  - Update [`scripts/check_import_boundaries.py`](../scripts/check_import_boundaries.py): permit `cage_jurisdiction_spi` strictly as an explicit shared contract allowlist — never `cage_jurisdiction_*` or Layer 2 (`src/cage_*/`).
  - Replace hardcoded `from src.gateway.governance.jurisdiction.eu_ai_act import contribution` in [`registry.py#L47-L58`](../src/gateway/governance/jurisdiction/registry.py#L47-L58) with catalog-backed `obligation_factory` resolution confined to `catalog.py` / `registry.py` under `DYNAMIC_IMPORT_ALLOWLIST` and verified by `content_tree_sha256` before loading. (`scripts/check_violation_quarantine_ledger.py` already scans `packages/*/src/**/*.py` for `FRIA_*` codes.)
- **Pre-move `EU_ECB` direct-disk reader fixes (observed at `666e7b15`):**
  - [`src/gateway/governance/jurisdiction/eu_ai_act/__init__.py#L49`](../src/gateway/governance/jurisdiction/eu_ai_act/__init__.py#L49): replace hardcoded `_REPO_ROOT / "config" / "thresholds" / f"{REGION}_BASELINE.json"` in `THRESHOLDS_PATH` / `load_reassessment_interval_days()` with `resolve_artifact("EU_ECB", "config/thresholds/EU_ECB_BASELINE.json")`.
  - [`tests/infrastructure/test_data_residency.py#L240`](../tests/infrastructure/test_data_residency.py#L240): replace direct `pathlib.Path("config/compliance/EU_ECB_BASELINE.json")` with `resolve_artifact("EU_ECB", "config/compliance/EU_ECB_BASELINE.json")`.
  - Audit all `jurisdiction.eu_ai_act` test/script imports (`tests/governor/test_jurisdiction_wiring.py`, `tests/integrations/provider_01/*.py`, `tests/test_consequence_magnitude_enforcement.py`, `scripts/verify_provider_01_wire_and_hostile.py`) so compatibility imports resolve identically when `eu_ai_act/` relocates in `PR 8b`.
- **Packaging seam (`packages/cage-jurisdiction-eu-ecb/`) & Dockerfiles:**
  - Add `packages/cage-jurisdiction-eu-ecb/` skeleton (`uv_build`, `LICENSE`, `data/.gitkeep`), register both `cage-jurisdiction-spi` and `cage-jurisdiction-eu-ecb` (`editable = false`) in root `pyproject.toml`, `uv.lock`, `.github/CODEOWNERS`, and all 6 Dockerfiles (using the `compliance_bridge/Dockerfile` C2 three-step build recipe and `/app/packages` strip); generalize packaging-seam tests & `sbom.yml` container verification (`/app/packages` absent, non-editable `direct_url.json`, `cage-jurisdiction-spi` + `eu-ecb` inspectable); extend `scripts/check_relocation_dry_run.py` to support `--region EU_ECB`.

##### PR 8b — Move `EU_ECB` code & 9 data artifacts (`refactor(eu-ecb)`)
- **Move via `git mv` (`R100`) into `packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/`:**
  - *Code module:* `src/gateway/governance/jurisdiction/eu_ai_act/` (`__init__.py`, `fria_tier.py`, rewritten onto `cage_jurisdiction_spi`).
  - *Nine data artifacts (keeping legacy basenames under `data/`):*
    1. `config/thresholds/EU_ECB_BASELINE.json` $\to$ `data/thresholds/EU_ECB_BASELINE.json`
    2. `config/compliance/EU_ECB_BASELINE.json` $\to$ `data/compliance/EU_ECB_BASELINE.json`
    3. `config/oscal/framework_mappings/EU_AI_ACT.json` $\to$ `data/framework_mappings/EU_AI_ACT.json`
    4. `compliance/oscal/eu-ai-act-profile.yaml` $\to$ `data/oscal/eu-ai-act-profile.yaml`
    5. `compliance/oscal/system-security-plan-eu-ecb.yaml` $\to$ `data/oscal/system-security-plan-eu-ecb.yaml`
    6. `compliance/lula/lula-validation-eu-fria.yaml` $\to$ `data/lula/lula-validation-eu-fria.yaml`
    7. `compliance/lula/lula-validation-eu-ai-act-art9.yaml` $\to$ `data/lula/lula-validation-eu-ai-act-art9.yaml`
    8. `compliance/lula/lula-validation-gdpr-art22.yaml` $\to$ `data/lula/lula-validation-gdpr-art22.yaml`
    9. `compliance/lula/lula-validation-dora-art10.yaml` $\to$ `data/lula/lula-validation-dora-art10.yaml`
- **Stays in-tree:** `docs/compliance/eu_ecb/*` (`POAM_EU_ECB.md`, `FRIA_ATTESTATION.md`, `GDPR_DPIA.md`, `DORA_RESILIENCE_TESTING_PROGRAMME.md`, `EU_AI_OFFICE_REGISTRATION.md`), `compliance/standards/{eu_ai_act_2024_1689,gdpr_2016_679,dora_2022_2554}.json`, `compliance/postures/eu_ecb/`, `infra/targets/gcp-gke/eu-{dev,prod}.tfvars`, and domain compliance overlays (`src/cage_*/config/compliance/EU_ECB_OVERLAY.json`).
- **Flip registry & update doc links:** set `EU_ECB` to `origin: "package"`, `kind: "code"`, `trust_tier: "first_party_pinned"`, `distribution: "cage-jurisdiction-eu-ecb"`, `content_tree_sha256`, updated `manifest_sha256`; update hand-written Markdown references across `docs/`, `COMPLIANCE.md`, `compliance/lula/README.md`, `docs/compliance/eu_ecb/`, and historical `<sha>^:` pins so G9 (`check_doc_references.py`) passes cleanly.
- **Exit:** Zero changes to census, rendered register, or citation baseline (`139`, zero `--recompute-baseline` needed per `D3`), `check_eu_ecb_posture.py --skip-universal` and `oscal_ssp_exporter export --check --ssp compliance/oscal/system-security-plan-eu-ecb.yaml` pass, `check_violation_quarantine_ledger.py` discovers all `FRIA_*` codes across `packages/`, `pytest -m eu_ecb` and `relocation-dry-run` (`EU_ECB` + `APAC_MAS`) pass with all planted mutations caught.

##### PR 8c — Externalize `EU_ECB` cold-store residency & `EU_ECB_RUNTIME.json` (`feat(jurisdiction)`)
- Move `config/jurisdictions/EU_ECB_RUNTIME.json` and `regions.EU_ECB` (`EVIDENCE_COLD_STORE_BUCKET_EU`, 8 European locations) from [`config/compliance/residency.json`](../config/compliance/residency.json#L23-L36) into `packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/jurisdictions/EU_ECB_RUNTIME.json` (`evidence.cold_store`), mirroring `#1096`.
- Preserve `webhook_residency.allowed_region_suffixes` (`["europe-west1", "europe-west3", "europe-west4"]`) strictly narrower than the 8 `cold_store.allowed_locations`, update `EU_ECB` `content_tree_sha256` & `manifest_sha256`, and add Option B shadow/fallback + negative cold-store-only webhook + inverse cold-store narrowing mutation tests (`EU_ECB`). After `PR 8c`, `residency.json` holds `US_FED` only.

---

#### PR 9 — Extension Milestone 2: Option C & `US_FED` Package Extraction (`PR 9a` $\to$ `PR 9b` $\to$ `PR 9c` $\to$ `PR 9d`)

##### PR 9a — Chosen Option C: Reconcile `DEP-22` CBRN universal keyword classification (`fix(compliance)`)
*(Prerequisite before `PR 9c` so the 5-manifest `ai600-*` bundle stays intact.)*
- Classify active `ac_cbrn_keyword_scan()` ([`src/gateway/governance/text_filter.py`](../src/gateway/governance/text_filter.py)) as **universal** under ISO 42001 `A.5.2`:
  - Update [`config/oscal/narratives/component-definition.json`](../config/oscal/narratives/component-definition.json) + `A.5.2` narrative/seed text in [`src/gateway/governance/oscal_ssp_exporter.py`](../src/gateway/governance/oscal_ssp_exporter.py) $\to$ regenerate [`compliance/oscal/component-definition.yaml`](../compliance/oscal/component-definition.yaml);
  - Update the universal control tables in [`COMPLIANCE.md`](../COMPLIANCE.md) and corresponding [`compliance/oscal/evidence_claim_census.jsonl`](../compliance/oscal/evidence_claim_census.jsonl) + [`OSCAL_EVIDENCE_CLAIM_REGISTER.md`](../docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md) entries;
  - Leave [`compliance/lula/lula-validation-ai600-cbrn.yaml`](../compliance/lula/lula-validation-ai600-cbrn.yaml) (`AI600-007`, [`POAM-2026-025`](../docs/POAM.md#L74), Cat-M NeMo rail `cbrn_rails.co`) and `system-security-plan.yaml#g7000021` (`ring1_usfed`) strictly `US_FED`-scoped so `EXPECTED_AI600_STUBS` (all 5 `ai600-*` manifests) and [`compliance/gate_w_certification.json`](../compliance/gate_w_certification.json) stay intact without imposing Cat-M AO pre-approval on `EU_ECB` or `APAC_MAS`.
  - Close `DEP-22` (`🟡 RECLASSIFIED` $\to$ `✅ REMEDIATED`) in [`JURISDICTIONAL_SEPARATION_ANALYSIS.md`](../docs/compliance/cross-region/JURISDICTIONAL_SEPARATION_ANALYSIS.md), preserving safety enforcement unchanged across all regions.

##### PR 9b — `US_FED` gate/exporter decoupling & `cage-jurisdiction-us-fed` packaging seam (`chore(packaging)` / `feat(compliance)`)
- **Pre-move `US_FED` direct-disk reader fixes (observed at `666e7b15`):**
  - [`scripts/check_stpa_freshness.py#L75`](../scripts/check_stpa_freshness.py#L75): replace direct `_REPO_ROOT / "compliance" / "oscal" / "system-security-plan.yaml"` with `resolve_logical_artifact("compliance/oscal/system-security-plan.yaml", ...)` (`_OSCAL_COMP_DEF` and `_OSCAL_PATCH` stay in `compliance/oscal/`).
  - [`.github/workflows/ci.yml#L584-L596`](../.github/workflows/ci.yml#L584-L596) (`stpa-freshness-check` red-before-green canary): resolve the physical path of `compliance/oscal/system-security-plan.yaml` via `resolve_logical_artifact` when planting/reverting the `sa-11` $\to$ `sa-999` canary instead of assuming an in-tree `Path("compliance/oscal/system-security-plan.yaml")` and `git checkout -- compliance/oscal/system-security-plan.yaml`.
  - Audit [`oscal_ssp_exporter.py`](../src/gateway/governance/oscal_ssp_exporter.py) (`_DEFAULT_SSP`, `REGIONAL_PROFILES`, `--ssp` default fallback) so `US_FED` resolves strictly without in-tree fallback once `origin: "package"`.
  - Audit direct-path references to `system-security-plan.yaml`, `sp800053-profile.yaml`, and `sp800-53-component-definition.yaml` in [`tests/unit/test_check_standard_citations.py#L174,L277,L318`](../tests/unit/test_check_standard_citations.py#L174) and [`tests/test_jurisdiction_conformance.py#L320-L321`](../tests/test_jurisdiction_conformance.py#L320-L321) plus `scripts/run_staging_validation_once.sh:411`.
  - Verify `scripts/check_lula_stub_count.py` + `tests/unit/test_check_lula_stub_count.py` (`EXPECTED_AI600_STUBS` + `.stub-baseline` remaining in `compliance/lula/`) and `scripts/check_ai600_lula_manifests.py` (`--only-group dev`) resolve all `18` `US_FED` Lula manifests (including all `5` `ai600-*` stubs) cleanly in `source_tree` mode once relocated.
- **Packaging seam (`packages/cage-jurisdiction-us-fed/`, `kind: "data"`, `uv_build`, `editable = false`):**
  - Add package skeleton (`data/.gitkeep`), wire into root `pyproject.toml`, `uv.lock`, `.github/CODEOWNERS`, all 6 Dockerfiles (`compliance_bridge` C2 three-step recipe + `/app/packages` strip), `sbom.yml` built-image checks, and extend `scripts/check_relocation_dry_run.py` to support `--region US_FED`.

##### PR 9c — `US_FED` Data Relocation (`refactor(us-fed)`)
- **Move via `git mv` (`R100`) into `packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/` (legacy basenames):**
  - *Thresholds, compliance baseline, framework mapping (`3`):* `config/thresholds/US_FED_BASELINE.json`, `config/compliance/US_FED_BASELINE.json`, `config/oscal/framework_mappings/NIST_SP800_53.json`.
  - *`US_FED` OSCAL artifacts (`3`):* `compliance/oscal/system-security-plan.yaml`, `compliance/oscal/sp800053-profile.yaml`, `compliance/oscal/sp800-53-component-definition.yaml`.
  - *All `18` `US_FED` Lula manifests intact (`6` Active: `ia3`, `cilium-dpv2`, `sc8`, `si2`, `au12`, `metrics`; `7` SP 800-53 Stubs/Planned: `sc4`, `ac2`, `ac3`, `cm6`, `ia5`, `ir6`, `ra5`; and all `5` AI 600-1 Stubs kept together per Option C: `ai600-confabulation`, `ai600-data-privacy`, `ai600-prompt-injection`, `ai600-human-ai-config`, `ai600-cbrn`).*
- **Explicitly stays in-tree (universal / cross-region shared):**
  - *Lula directory core:* all `8` `ALL`-scoped universal manifests (`a52`, `a53`, `a92`, `aarm-vectors`, `tqp007`, `iso001-token-quota`, `ftra`, `flowsignal`), plus [`compliance/lula/README.md`](../compliance/lula/README.md), `.stub-baseline`, `drafts/`, `schemas/`.
  - *Shared OSCAL core:* `component-definition.yaml`, `common-controls-catalog.yaml`, `components/cage_client_sdk.yaml`, `information-type-registry.yaml`, `evidence_claim_census.jsonl`, and `stpa_compiler_ssp_patch.yaml`.
  - *Regional standards, postures, docs, Terraform, and domain overlays:* `docs/compliance/us_fed/*`, `compliance/standards/nist_*.json`, `compliance/postures/us_fed/`, `infra/targets/gcp-gke/*.tfvars`, and `src/cage_*/config/compliance/US_FED_OVERLAY.json`.
- **Flip registry & update doc links:** set `US_FED` to `origin: "package"`, `kind: "data"`, `trust_tier: "first_party_pinned"`, `distribution: "cage-jurisdiction-us-fed"`, `content_tree_sha256`, updated `manifest_sha256`; update Markdown links (and `<sha>^:` historical pins where applicable) so G9 passes cleanly.
- **Exit:** Census (`214` rows, including `55` `ring1_usfed` + `34` `sp800-53-component-definition.yaml` entries), rendered register, generated STPA patch parity, and citation baseline (`139`, zero recompute) hold unchanged; `check_ai600_lula_manifests.py`, `check_lula_stub_count.py`, `check_stpa_freshness.py`, `oscal_ssp_exporter export --check`, `pytest -m us_fed`, and `US_FED` `relocation-dry-run` (all planted mutations across moved `US_FED` artifacts) pass.

##### PR 9d — `US_FED` Cold-Store Residency, `US_FED_RUNTIME.json`, & `residency.json` Finalization (`feat(jurisdiction)`)
- Move `config/jurisdictions/US_FED_RUNTIME.json` and `regions.US_FED` (`EVIDENCE_COLD_STORE_BUCKET_US`, 11 US locations) from [`config/compliance/residency.json`](../config/compliance/residency.json#L6-L22) into `packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/jurisdictions/US_FED_RUNTIME.json` (`evidence.cold_store`).
- Preserve `webhook_residency.allowed_region_suffixes` (`["us-central1", "us-east1", "us-east4", "us-west1"]`) strictly narrower than the 11 `cold_store.allowed_locations` and update digests.
- Finalize `config/compliance/residency.json` once `in_tree` regions reach `0` (either retaining an empty `"regions": {}` schema-valid in-tree anchor verified by `check_jurisdiction_registry.py`, or retiring `load_residency_config()` in-tree reads gracefully with zero silent fallbacks), and add Option B shadow + negative cold-store-only webhook + inverse cold-store narrowing mutation tests for `US_FED`.

---

## 8. Verification matrix (run on each PR before merge)

```bash
export PATH="$HOME/.local/bin:$PATH"
uv run python scripts/check_jurisdiction_registry.py --verbose
uv run python scripts/check_import_boundaries.py --verbose
uv run python scripts/check_violation_quarantine_ledger.py
uv run python scripts/check_doc_references.py                             # G9
uv run python scripts/check_oscal_claim_census.py --verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md
uv run python scripts/check_poam_lula_divergence.py
uv run python scripts/check_policy_drift.py
uv run python scripts/check_standard_citations.py                         # PR 4a recomputed once for D3; zero further recomputes for PR 6b/6c/8b/8c/9c/9d
uv run python scripts/check_lula_stub_count.py
uv run python scripts/check_lula_stub_count.py --check-readme-count
uv run python scripts/check_ai600_lula_manifests.py
uv run python scripts/check_yaml_unique_keys.py --verbose                 # file count must match resolved corpus
uv run python scripts/check_mechanism_references.py --verbose
uv run python scripts/check_stpa_freshness.py --verbose                   # PR 9b+: resolves moved US_FED SSP via D3
uv run python scripts/check_apac_mas_posture.py && uv run python scripts/check_eu_ecb_posture.py
uv run python scripts/check_conformance_sync.py && uv run python scripts/check_model_free_install.py
for r in US_FED EU_ECB APAC_MAS; do CAGE_DEPLOYMENT_REGION=$r uv run python -m src.gateway.governance.oscal_ssp_exporter export --check; done
make test-fast && uv run pytest tests/ -m "apac_mas or eu_ecb or us_fed" --no-cov -p no:langsmith -q
# PR 4b+: scripts/check_relocation_dry_run.py (parity + extension legs; extended per region in PR 8a / PR 9b)
```

---

## 9. Decisions — settled through `666e7b15` vs. open

| # | Decision | Status & Resolution |
|---|---|---|
| 1 | `cbf.gamma`: align `APAC_MAS` / `EU_ECB` to `0.50` vs recalibrate | **CLOSED (`POAM-2026-304`, `#1063` `8cd2fc39`):** set both to **`0.50 / 0.50`** behind executable direction gate + SSP parity test. |
| 2 | When and how to fix the `physical_ai` velocity/torque barrier | **CLOSED (`POAM-2026-305`, `#1068`–`#1069` `a855e4eb`/`a98ecbc0`):** enforced genuine upper-bound ceilings via [`UpperBoundEnvelopeGuard`](../src/cage_physical_ai/upper_bound_guard.py#L15-L28) + strict threshold validation (`#1087`). |
| 3 | Canonical `sla_hours` and regional HITL citations | **CLOSED (`POAM-2026-129`, `#1070` `d5042a73`):** unified `HITL_SLA_HOURS = 4.0` matching `DeferQueue`, corrected regional legal citations, deleted dead copies; fail-closed loader closed in `#1066` (`POAM-2026-306`). |
| 4 | Activate warrants on `APAC_MAS` / Phase 1 regions? | **Settled:** keep `first_party_pinned` with `per_norm_declaration` until institutional issuers exist; enforce `mandatory_all_overrides` when Phase 2 opens in `PR 7`. |
| 5 | Second approver for `config/jurisdictions.json` | **Settled with `POAM-2026-115` constraint:** cannot enforce via `CODEOWNERS` / ruleset with a single maintainer (`@lahlfors`); contingent on a second maintainer, backed interim by zero-bypass ruleset `25966171`, `review-bypass-attestation.yml`/`ledger`, and `CAGE_EXPECTED_JURISDICTIONS_SHA256`. |
| 6 | `uv_build` as the backend for jurisdiction packages | **Accepted & proven (`#1093`–`#1096`):** three-step `uv build` recipe keeps `compliance_bridge` at zero C toolchain and `--no-build`. |
| 7 | Execution order of `EU_ECB` / `US_FED` first-party extraction vs. Phase 2 `"external"` (`PR 7`) | **Inverted intentionally (`PR 8a` `#1099` executed ahead of `PR 7`):** continuing `first_party_pinned` extraction (`PR 8a` $\to$ `PR 8b+8c` $\to$ `PR 9a–9d`) does **not** open `trust_tier: "external"` and proceeds while `RFC 0001` Part 2 stays open; `PR 7` is constrained to `kind: "data"` only per RFC 0001. |
| 8 | `DEP-22` CBRN classification split (`Option A` vs **`Option C`**) | **`Option A` LANDED (`#1097` `666e7b15`); `Option C` CHOSEN (`PR 9a`):** classify active `ac_cbrn_keyword_scan()` universally under ISO 42001 `A.5.2` while keeping `lula-validation-ai600-cbrn.yaml` + `g7000021` (Cat-M NeMo rail stub) intact inside `US_FED`'s 5-manifest `ai600-*` bundle ahead of `PR 9c`. |
| 9 | Single-posture container builds (`D7`) | **Deferred (`#1094` `1eba935f`):** untested Dockerfile domain conditionals removed; runtime images verify `/app/packages` absent + non-editable site-packages install in `sbom.yml`. Any future single-posture pruning requires dedicated CI build/boot coverage per pruned target. |

---

## 10. Residual risks and what wasn't verified here

- **Docker and uv packaging are CI-proven through `APAC_MAS` (`PR 6a–6c`, `#1096`), while upstream `cgr.dev` availability remains tracked separately.** Runtime container strip enforcement (`test ! -d /app/packages`), non-editable `direct_url` wheel installation, and bit-for-bit `content_tree_sha256` matching are covered by `Pytest Logic Tests` contract tests and `sbom.yml` image verification. Local agent-sandbox environments still cannot run `podman`/Docker daemon builds directly and require `$HOME/.local/bin` on `PATH` plus `BypassSandbox: true` for network/registry operations. Upstream two-stage supply-chain availability risk on `cgr.dev` and `apk.cgr.dev` R2 redirects (observed during `#1083`) is tracked under `POAM-2026-309`; `WOLFI_BASE` pins remain intact.
- **US_FED Option C (`PR 9a`) ordering risk.** Because `system-security-plan.yaml` (`g7000021`, `description_sha256: "364c7711..."` in `evidence_claim_census.jsonl`) and the five-manifest `lula-validation-ai600-*.yaml` bundle (`EXPECTED_AI600_STUBS`) are currently `US_FED`-scoped while active `ac_cbrn_keyword_scan()` (`text_filter.py`) is universal, `PR 9a` must land before `PR 9c` (`US_FED` relocation). Moving `US_FED` first would either split the `ai600-*` bundle prematurely or drag the unapproved Cat-M NeMo rail stub (`cbrn_rails.co`) onto `EU_ECB` and `APAC_MAS`.
- **Non-default workflows and runtime gates require explicit exercise on `PR 7–9`.** `ci.yml`, `lula-validate.yml`, `lula2-pr-compliance.yml`, `poam-drift.yml`, and `sbom.yml` run on PR/`main` triggers (note `sbom.yml` is intentionally not in the 11 required branch-protection checks because container builds are matrix-gated). `eu-ecb-compliance.yml`, `regional-posture.yml`, Terraform apply, Gate W AO certification, and live `docker compose` / cluster checks are not exercised by every docs or packaging PR and must be explicitly scoped when `PR 8a–8c` (`EU_ECB`) and `PR 9a–9d` (`US_FED`) modify SPI, runtime, or posture surfaces.
- **Timing sensitivity in `relocation-dry-run`.** Whole-suite numbers remain sensitive to worker contention and test timeouts under parallel xdist execution; the dry-run harness continues to compare against an untouched baseline tree in the same job and re-run mismatches and unreported files serially.
- **Environment and OPA posture coupling sensitivity.** Suites continue to require `jq`, `opa`, and `uv` on `PATH` (including `export PATH="$HOME/.local/bin:$PATH"` in non-interactive shells). In addition, `us_fed/opa/` posture tests still depend on including `src/cage_finance/opa/` and `src/cage_healthcare/opa/`, which `PR 9c` must preserve cleanly when externalizing `US_FED`.
- **Historical synthesis-run side effects (at `6047cd37`, prior to `#1061`–`#1063`).** Initial dry-run simulations wrote to `/tmp/cage_r3` and scratch storage and regenerated matplotlib's user font cache once during `check_policy_drift.py`; nothing polluted the CAGE `.venv` or repo tree.
- **uv rebuild caching on local checkouts (advisory).** On a long-lived local checkout, a non-editable path dependency is not automatically rebuilt after a data-only edit while `pyproject.toml`'s mtime is unchanged. During `PR 8b–8c` and `PR 9b–9c`, local testing after data moves may require `uv sync --reinstall-package <package>` (or `[tool.uv] cache-keys` covering data files); fresh CI checkouts rebuild cleanly.
