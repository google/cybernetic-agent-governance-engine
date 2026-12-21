# RFC 0001: Modularizing Jurisdictional Content, and a Question About External Authorship

**Status:** Part 1 Implemented / Part 2 Draft — Part 1 (modularization) is landed on `main`; Part 2 (governance/stewardship authorization for publishing third-party external jurisdiction modules) remains a request for comment. No decision has been made to ship or authorize external publishers.
**Target:** `google/cybernetic-agent-governance-engine`
**Author:** @lahlfors
**Baseline:** `main` @ `238dcbe3`

---

## Summary

CAGE modularized all three jurisdictional postures (`US_FED`, `EU_ECB`, `APAC_MAS`) out of shared tree paths into first-party distribution packages (`cage-jurisdiction-us-fed`, `cage-jurisdiction-eu-ecb`, `cage-jurisdiction-apac-mas`) plus a shared SPI contract (`cage-jurisdiction-spi`) governed by an explicit catalog ([`config/jurisdictions.json`](../../config/jurisdictions.json)), and implemented the technical `trust_tier: "external"` (`kind: "data"` only) runtime/conformance/v0.2-warrant mechanism behind fail-closed schema gates.

Part 1 is implemented on `main`. Part 2 remains an open stewardship question this project has not answered: **whether external jurisdiction modules should ever be authorable or published outside this repository, and under what governance/trust-anchor model.** They are deliberately separated so that commenting on or declining Part 2 does not reopen Part 1.

---

## Background: what a "jurisdiction" spans in CAGE

A jurisdiction is not one artifact. Each jurisdictional posture spans:

- Threshold overrides (`data/thresholds/{REGION}_BASELINE.json`) — numeric overrides (confidence floors, CBF gamma, drawdown limits, consensus thresholds)
- Compliance baselines and runtime metadata (`data/compliance/{REGION}_BASELINE.json`, `data/jurisdictions/{REGION}_RUNTIME.json`, including `evidence.cold_store` residency rules; the shared `035a75ba:config/compliance/residency.json` was retired in `#1107` `04c43983`)
- Control-to-framework mappings (`data/framework_mappings/*.json`)
- Regional OSCAL System Security Plans ([`system-security-plan.yaml`](../../packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/oscal/system-security-plan.yaml) for `US_FED`, [`system-security-plan-eu-ecb.yaml`](../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/oscal/system-security-plan-eu-ecb.yaml) for `EU_ECB`, [`system-security-plan-apac-mas.yaml`](../../packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/oscal/system-security-plan-apac-mas.yaml) for `APAC_MAS`) and regional profiles ([`sp800053-profile.yaml`](../../packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/oscal/sp800053-profile.yaml), [`eu-ai-act-profile.yaml`](../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/oscal/eu-ai-act-profile.yaml), [`mas-feat-profile.yaml`](../../packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/oscal/mas-feat-profile.yaml)), alongside shared cross-region OSCAL core files that stay in-tree under `compliance/oscal/`
- Regional Lula validation manifests (`data/lula/lula-validation-*.yaml` in packages, alongside `7` universal manifests in `compliance/lula/`)
- Regional posture checks and workflows ([`scripts/check_eu_ecb_posture.py`](../../scripts/check_eu_ecb_posture.py),
  [`scripts/check_apac_mas_posture.py`](../../scripts/check_apac_mas_posture.py),
  [`scripts/check_ai600_lula_manifests.py`](../../scripts/check_ai600_lula_manifests.py),
  [`.github/workflows/eu-ecb-compliance.yml`](../../.github/workflows/eu-ecb-compliance.yml),
  [`.github/workflows/apac-mas-compliance.yml`](../../.github/workflows/apac-mas-compliance.yml),
  and [`.github/workflows/regional-posture.yml`](../../.github/workflows/regional-posture.yml))
- Runtime region references and dispatch (originally spanning ~34 files in `src/`, plus `EU_ECB`'s Python obligation logic now packaged in [`packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/fria_tier.py`](../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/fria_tier.py))

Measured at `6047cd37` (prior to `#1083` and `#1085`), naively moving the `APAC_MAS` artifacts out
of their fixed paths broke **181 tests (60 failures, 121 errors) across 34 test files**—only 7 of
which named a moved file—and affected **12 of the 37 Python gate scripts** invoked by
[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (6 failing outright and 6 silently
losing artifact coverage), alongside inline CI checks, regional workflows, and SSP exporter checks
(17 affected checks in total; [`docs/operations/JURISDICTION_RELOCATION_BASELINE.md`](../operations/JURISDICTION_RELOCATION_BASELINE.md)).

---

## Motivation

The honest motivation is not maintainer bandwidth. It is **standing**.

Jurisdictional content encodes regulatory interpretation. The three regimes currently in-tree were
authored by maintainers who do not practise in those jurisdictions, and the results are on the
public record in [`docs/POAM.md`](../POAM.md):

- **POAM-2026-304** (closed, `#1063` `8cd2fc39`) — `domains.finance.cbf.gamma` was set to `0.55`
  for `APAC_MAS` and `0.60` for `EU_ECB` against a global `0.50`, with comments asserting that
  higher gamma meant more conservative intervention. The discrete-time CBF enforces
  `h(S(t+1)) >= (1 - gamma) * h(S(t))` (per-commit cost bounded by `gamma * h(S(t))`), meaning
  both regional values were *looser* than the global base. Two regions ran a relaxed safety
  posture for as long as those values stood.
- **POAM-2026-129** (closed, `#1070` `d5042a73`) — HITL SLA hours existed in two conflicting copies
  (`4/2/1` and `4/8/12`). Git history shows both sets originated as internal estimates rather than
  legal research (`DeferQueue` enforced `4.0` h uniformly), and the accompanying citations were
  wrong across all three regimes: `NIST AI 600-1 §3.2.1` does not exist, `SR 26-2` lacks
  `§3.2`/`§IV.D` and excludes generative and agentic AI in Footnote 3, `DORA Art. 10` concerns
  detection rather than human review, and `MAS FEAT §3.2`/`§3.4`/`§4.2` were ungrounded section
  references against a document organized by Principles (`Principles 7, 10–11` for
  accountability, `Principle 4` for intended behavior).
- **POAM-2026-305** (closed, `#1069` `a98ecbc0`) — `physical_ai` maximum velocity and torque
  thresholds were evaluated under floor-headroom CBF semantics (`h(x) = state - threshold`) rather
  than upper-bound ceilings, so lowering a "maximum" relaxed admission.

None of these are carelessness. They are what happens when people author content they are not
competent to author. Three regimes produced this; a project that wanted to cover thirty would
produce more.

Modularization does not fix that by itself. It is a precondition for any arrangement that might.

---

## Part 1 — Modularization (implemented through `238dcbe3`)

Goal: make every jurisdiction a discrete, addressable distribution unit under an explicit catalog
without changing institutional authorship (`US_FED`, `EU_ECB`, and `APAC_MAS` run under
`trust_tier: "first_party_pinned"`).

Landed rollout sequence on `main`:

1. **Catalog & fail-closed loader (`#1083` `701e2117`):** Explicit catalog
   ([`config/jurisdictions.json`](../../config/jurisdictions.json)), separated `D2` schema
   ([`schemas/jurisdictions.schema.json`](../../schemas/jurisdictions.schema.json),
   `cage-jurisdictions/1`), fail-closed loader
   ([`src/gateway/governance/jurisdiction/catalog.py`](../../src/gateway/governance/jurisdiction/catalog.py)),
   lockstep gate ([`scripts/check_jurisdiction_registry.py`](../../scripts/check_jurisdiction_registry.py)),
   and catalog-derived `SUPPORTED_REGIONS` in
   [`src/gateway/governance/env_posture.py`](../../src/gateway/governance/env_posture.py).
2. **Runtime readers, threshold validation, & `*_RUNTIME.json` (`#1085` `e25da407`, `#1087` `cbe0ba41`, `#1089` `6b49214a`):**
   Routed `constants.py`, `residency.py`, `normative_provider.py`, `oscal_ssp_exporter.py`, and
   `regional_overlay.py` through `catalog.py`; enforced monotonicity direction per field,
   superset list constraints, strict rejection of `NaN`/`Infinity`/`bool` coercion, and
   `overridden_paths` `NormBinding` warrant verification; externalized per-region runtime dispatch
   into `*_RUNTIME.json` (`schemas/jurisdiction_runtime.schema.json`).
3. **D3 logical resolution & CI relocation integrity (`#1090` `2c88cb91`, `#1111` `f4c89266`, `#1112` `3f54709c`):**
   Added `resolve_logical_artifact()` / `iter_resolved_artifacts()` across Python gates, pytest
   suites, and Terraform `lula_cron`, keeping OSCAL claim census and the `139`-violation citation
   baseline intact across `git mv`; promoted relocation verification into
   [`scripts/check_relocation_dry_run.py`](../../scripts/check_relocation_dry_run.py) (`integrity`
   across all three packaged regions plus `extension`).
4. **`cage-conformance` `jurisdiction-v1` profile (`#1091` `edec0fdc`):** Standalone stdlib
   `--jurisdiction` verifier (`0.5.0`) + `proof/model.py` sync enforcing `D2` fields, OSCAL/Lula
   envelopes, non-vacuous Rego invariants, AST checks, and `content_tree_sha256` verification.
5. **`APAC_MAS` data-only canary (`#1093` `04a17bbf`, `#1094` `1eba935f`, `#1095` `b88b9d0a`, `#1096` `195099a7`):**
   Extracted [`packages/cage-jurisdiction-apac-mas`](../../packages/cage-jurisdiction-apac-mas)
   (`kind: "data"`, `obligation_factory: "none"`, `8` data artifacts + `APAC_MAS_RUNTIME.json`
   cold-store residency + strict-subset webhook narrowing) and added container `/app/packages`
   strip + non-editable `direct_url.json` verification across shipped images.
6. **`EU_ECB` SPI contract & relocation (`#1099` `eb04409f`, `#1103` `0c1be951`, `#1104` `61a7fd9e`):**
   Created [`packages/cage-jurisdiction-spi`](../../packages/cage-jurisdiction-spi) (`D4`), gated
   `load_obligation_module()` with `content_tree_sha256` + pre-import AST purity, and atomically
   relocated `eu_ai_act/` (`kind: "spi"`, `FriaTier`) + `9` data artifacts + `EU_ECB_RUNTIME.json`
   cold-store residency into [`packages/cage-jurisdiction-eu-ecb`](../../packages/cage-jurisdiction-eu-ecb).
7. **`US_FED` extraction & `residency.json` retirement (`#1106` `035a75ba`, `#1107` `04c43983`, `#1123` `9821516c`):**
   Relocated `23` `US_FED` data artifacts + `US_FED_RUNTIME.json` cold-store residency into
   [`packages/cage-jurisdiction-us-fed`](../../packages/cage-jurisdiction-us-fed) (`kind: "data"`),
   retired `035a75ba:config/compliance/residency.json`, retained universal OSCAL/Lula shared files
   (`component-definition.yaml`, `sp800-53-component-definition.yaml`, `information-type-registry.yaml`,
   `8` universal Lula manifests) in-tree, and reconciled `DEP-22` CBRN classification (`#1097`
   `666e7b15`, `#1123` `9821516c`) with the 5-manifest `ai600-*` bundle intact in `US_FED`.
8. **`external` (`kind: "data"`) schema, conformance, & v0.2 warrant mechanism (`#1100` `707e26e4`, `#1118` `2389d367`, `#1119` `30f788d3`):**
   Implemented `trust_tier: "external"` restricted strictly to `kind: "data"` (`obligation_factory: "none"`,
   `warrant_policy: "mandatory_all_overrides"` over `overridden_paths`, Ed25519 v0.2 warrants, and
   `provenance`/`endorsement` envelope disclosure) exercised on synthetic fixtures in
   [`tests/governor/test_external_data_jurisdiction.py`](../../tests/governor/test_external_data_jurisdiction.py)
   while rejecting `(trust_tier: "external", kind: "spi")` fail closed.

Measured blast radius for a naive relocation without steps 1–3 (originally measured at `6047cd37`):
**181 tests across 34 files**, only 7 of which named a moved file
([`docs/operations/JURISDICTION_RELOCATION_BASELINE.md`](../operations/JURISDICTION_RELOCATION_BASELINE.md)).

### Deployment-topology assumption (`D7` deferred — all three wheels installed)

Single-region image pruning (`D7`, removing unneeded region wheels per container build) was
intentionally deferred in `#1094` (`1eba935f`) so Phase 1 could modularize ownership without
multiplying unverified container topologies. Every environment installs all three first-party
wheels (`us-fed`, `eu-ecb`, `apac-mas`), giving **`34` Lula manifests** (`7` universal in
`compliance/lula/` + `18` `US_FED` + `4` `EU_ECB` + `5` `APAC_MAS`): per [`compliance/lula/README.md`](../../compliance/lula/README.md),
**`28` are evaluated** (`14` README-rated `Active` + `14` evaluated `Stub` — i.e., omitting the `6`
`# cage-status: planned | not-applicable` specs, split across the corpus as `7` universal + `17` `US_FED` + `2`
`EU_ECB` + `2` `APAC_MAS` after `tqp007` retirement and regional scoping under `POAM-2026-317` / `POAM-2026-318` Phases 1–3, distinct from the **`14` README-rated `Active`** allowlist enforced by
`check_poam_lula_divergence.py` for POA&M closures).

Four corpus/evaluated gates plus `compliance_bridge`'s runtime ratchet encode that
all-wheels-installed posture:

- `_LIVE_CORPUS_MIN_MANIFESTS = 32` and `_LIVE_CORPUS_MIN_REGO_BODIES = 32` in [`scripts/check_lula_stub_count.py`](../../scripts/check_lula_stub_count.py) (whole-corpus floor across `34` manifests)
- `len(manifests) >= 30` in [`tests/test_ci_gate_effectiveness.py`](../../tests/test_ci_gate_effectiveness.py) (whole-corpus floor)
- [`LULA_AUDIT_MIN_MANIFESTS_BY_REGION`](../../src/compliance_bridge/types.py) (`types.py`) and [`resolve_lula_audit_min_manifests`](../../src/compliance_bridge/metrics.py) (`metrics.py`, with `LULA_AUDIT_MIN_MANIFESTS` env override honored by [`src/compliance_bridge/main.py`](../../src/compliance_bridge/main.py)) — the **authoritative per-region runtime floor** (`US_FED = 24`, `EU_ECB = 9`, `APAC_MAS = 9`, an intentional `0`-margin ratchet matching each region's evaluated specs)
- `length(local.evaluated_lula_specs) >= local.evaluated_spec_floor` in [`infra/modules/lula_cron/main.tf`](../../infra/modules/lula_cron/main.tf) — Terraform plan-time precondition matching each region's evaluated count (`US_FED = 24`, `EU_ECB = 9`, `APAC_MAS = 9`, verified across all three regions in `lula_cron.tftest.hcl`)

Omitting `US_FED` (`16` total / `9` `EU_ECB` or `9` `APAC_MAS` evaluated) or `EU_ECB` (`30` total) under a future
`D7` single-region build breaks the whole-corpus `>= 32` / `>= 30` checks; any future `D7` change must parameterize the whole-corpus floor by
installed region set rather than relaxing them.

**Nothing in Part 1 changes the wire contract, the SDK, or any partner adapter.**

---

## Part 2 — The open question

Should third-party external jurisdiction modules actually be solicited or published in production (authorizing outside publishers to ship `trust_tier: "external"` modules)?

While `#1118` (`2389d367`) landed the technical `trust_tier: "external"` (`kind: "data"`, `mandatory_all_overrides` + Ed25519 v0.2 warrants, and envelope disclosure) mechanism behind synthetic test fixtures, **the governance and stewardship decision has not been made**.

Arguments for: there are far more regulatory regimes than any single maintainer set can cover
competently, and the people who *can* author a given regime's content generally do not work on
this repo.

Arguments against, and the reason Part 2 remains an RFC rather than an approved posture:

**The trust model covers scalars, not legal prose.** CAGE accepts third-party normative authority —
partner warrant sources (`CAGE_WARRANT_SOURCE`) and normative providers (`CAGE_NORMATIVE_PROVIDER`,
currently used on `EU_ECB`'s `eu_ai_act` path), plus `trust_tier: "external"`'s `mandatory_all_overrides`
v0.2 warrant mechanism (`#1118`). Warrants bind deployer reliance on scalar thresholds (and in
production today, `EU_ECB`'s `domains.finance.confidence.min_trade_confidence = 0.97` remains the
sole warranted binding). A jurisdiction module is mostly *not* bound scalars: it is OSCAL claims,
Lula validations, framework mappings, and citations. For that majority there is no cryptographic
mechanism, and there cannot be one — no signature establishes that a given clause is the correct
clause.

**The authorizing institution mostly does not exist.** The design's answer to "why trust an
external threshold" is an institutional warrant. No regulator issues machine-verifiable warrants
over threshold baselines. Both `US_FED` and `APAC_MAS` currently set `requires_warrant: false` on
`min_trade_confidence` (and `in_tree_git` attestation in [`config/jurisdictions.json`](../../config/jurisdictions.json))
for exactly this reason.

So the available controls stratify three ways, and only the first two are mechanical:

| Control | Covers |
|---|---|
| Warrants | Deployer reliance on explicitly bound scalar overrides |
| `jurisdiction-v1` conformance | Structural validity — OSCAL shape, Lula envelopes, no allow-all stubs, `kind: "data"` packaging checks |
| Disclosure | Everything else: clause selection, interpretation, OSCAL prose |

If external authorship happens, disclosure is the primary control for most of a module's content.
That is a weaker position than this project usually accepts, and it is the crux of the question.

### Execution boundary: `external` ⇒ `kind: "data"`

If Phase 2 opens `trust_tier: "external"`, **external packages are restricted strictly to
declarative data (`kind: "data"`, `obligation_factory: "none"`)**:

- **Static data, Rego, and `NormativeProvider` already partition the third-party problem.**
  Overridden threshold scalars (`overridden_paths` backed by `NormBinding`s and institutional
  warrants), `jurisdiction-v1` validation, OSCAL and Lula manifests, runtime crosswalk/residency
  metadata, and `D2` disclosure fields are all static data (`kind: "data"`) resolved via
  `locate_file()` without executing package Python (`importlib.import_module()`). Predicates over
  host-supplied facts run out-of-process in **OPA / Rego over a Unix domain socket** (`OpaStage`).
  What Rego cannot do is initiate an external synchronous determination mid-evaluation — the exact
  capability `FriaTier` uses Python for via `NormativeProvider.validate_fria()`. That external-call
  gap is already served by **`NormativeProvider`**, an external-facing, allowlisted seam with live
  implementations running today. Keeping `(trust_tier: "external", kind: "spi")` closed is
  therefore not merely a sandboxing cost-to-risk trade: the external-determination capability is
  already reachable through `NormativeProvider`, and no requirement has been identified that needs
  both third-party executable code and in-kernel execution.
- **In-process Python sandboxing fails against untrusted code.** CPython exposes object internals
  (`__class__`, `__subclasses__()`, frame inspection, `gc`, C extensions, `ctypes`) inside the host
  process, so AST and builtin checks cannot serve as a security boundary against an adversarial
  `external` module executing inside the gateway alongside `KMS_GOVERNANCE_KEY` and Valkey
  credentials. Pre-import AST checks (`first_party_pinned` + `kind: "spi"`) guard against
  accidental coupling when maintainers own both source and `content_tree_sha256` — they do not
  make `external` code safe.
- **`external` + `kind: "spi"` remains closed and carries concrete runtime prerequisites.** Any
  future out-of-process `spi` runner would have to run outside `importlib.import_module()` inside a
  credential-isolated, empty-egress boundary over a Unix domain socket with typed schema-validated
  verdicts, strict per-call timeouts, fail-closed fault handling, and brokered host RPC for
  callbacks such as `NormativeProvider` / `AssessmentLookup`. Under CAGE's target `2,000 ms` soft /
  `3,000 ms` hard per-turn governance latency budget across all stages (plus `POST_HITL`
  revalidation via `revalidate_post_hitl()` in
  [`LATENCY_STRATEGY.md`](../architecture/LATENCY_STRATEGY.md)), `100–200 ms` per-invocation
  MicroVM cold starts do not fit the synchronous turn path; the viable shape is a long-lived
  isolated sidecar (matching the existing `gateway` ↔ `opa` UDS pattern in
  [`infra/modules/gateway/main.tf`](../../infra/modules/gateway/main.tf)). As recorded under
  control `SC-39` in
  [`system-security-plan.yaml`](../../packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/oscal/system-security-plan.yaml),
  GKE Sandbox (`gVisor` / `runsc`) is not yet wired in Terraform today (`enable_gvisor_sandbox` sets
  only `COS_CONTAINERD` and a node label; `sandbox_config` and `runtimeClassName: gvisor` remain
  unconfigured in [`infra/modules/gcp_gke_cluster/main.tf`](../../infra/modules/gcp_gke_cluster/main.tf)),
  so closing `SC-39`'s `gVisor` wiring is an explicit prerequisite alongside the UDS brokered-RPC
  runner before `(trust_tier: "external", kind: "spi")` could ever be opened.

---

## What publishing a jurisdiction module would mean

This is worth stating plainly for anyone considering it.

Writing a CAGE **adapter** is an integration task: translating between your system and a
documented wire contract. Being wrong produces an integration bug.

Writing a CAGE **jurisdiction module** asserts that specific numeric thresholds and control
mappings implement a named regulatory regime, with deployers relying on that assertion. That is a
regulatory-interpretation posture, not an integration one, and it carries correspondingly
different responsibility.

Several existing partners will not want that, and should not be encouraged into it by a schema
that makes it look like another adapter.

---

## Specific questions for comment

1. Should external jurisdiction authorship be supported at all, or should jurisdictional content
   remain first-party with external contribution via pull request?
2. If supported, is the Phase-1 catalog split in [`schemas/jurisdictions.schema.json`](../../schemas/jurisdictions.schema.json) —
   **`provenance`** (`author`, `publisher`, `maintainer_standing`), **`attestation`** (`mode`,
   `trust_anchor_ref`, `evidence_basis`), and **`endorsement`** (`level`, `legal_warranty: false`)
   — sufficient for external modules, and is it legible to a deployer?
3. What would a publisher need from the contract that is not in the `jurisdiction-v1` profile
   sketch above?
4. Is there a workable notion of an authorizing institution for jurisdictional content, short of
   regulators issuing signing keys?
5. For existing partners: is this a thing you would want to do, and for which regimes?

---

## Explicit non-commitments

- No stewardship or authorization decision has been made to publish or endorse third-party `trust_tier: "external"` jurisdiction modules in production (only the fail-closed technical mechanism landed in `#1118` `2389d367`).
- External modules are restricted to `kind: "data"` (`obligation_factory: "none"`); executable `external` + `kind: "spi"` remains rejected fail-closed until an out-of-process capability runner exists.
- Nothing here commits the project to publish external modules or a timeline, and Part 1's implemented modularization does not depend on Part 2.
- Any move to authorize external third-party authorship would require a separate stewardship decision with its own announcement.
- Please do not publish or deploy third-party external jurisdiction modules assuming project endorsement based on this RFC.

---

## How to respond

Leave inline comments on the RFC Pull Request (`docs/rfcs/0001-modularizing-jurisdictional-content.md`)
or open a GitHub Discussion or Issue referencing RFC 0001. Design objections to Part 1 are as
welcome as answers to Part 2 — the registry schema in particular is easier to change now than
after a region package depends on it.
