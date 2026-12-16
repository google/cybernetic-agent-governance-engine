# RFC 0001: Modularizing Jurisdictional Content, and a Question About External Authorship

**Status:** Draft — request for comment. No decision has been made and nothing here is a
commitment to ship.
**Target:** `google/cybernetic-agent-governance-engine`
**Author:** @lahlfors
**Baseline:** `main` @ `e25da407`

---

## Summary

CAGE currently carries three jurisdictional postures in-tree: `US_FED`, `EU_ECB`, and
`APAC_MAS`. This RFC describes modularization work already underway to make that content
modular, and asks a separate question the project has not answered: **whether jurisdiction
modules should ever be authorable outside this repository, and if so, under what trust model.**

Part 1 is engineering that proceeds regardless. Part 2 is an open question. They are deliberately
separated so that comment on the second does not imply the first is contingent on it.

---

## Background: what a "jurisdiction" is in CAGE today

A jurisdiction is not one artifact. Adding or changing one touches:

- `config/thresholds/{REGION}_BASELINE.json` — numeric overrides (confidence floors, CBF gamma,
  drawdown limits, consensus thresholds)
- `config/compliance/{REGION}_BASELINE.json` and `035a75ba:config/compliance/residency.json` — control
  registry content, HITL citations, and residency rules
- `config/oscal/framework_mappings/*.json` — control-to-framework mappings
- [`compliance/oscal/system-security-plan.yaml`](../../packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/oscal/system-security-plan.yaml) (`US_FED`),
  `compliance/oscal/system-security-plan-{region}.yaml` (`EU_ECB`, `APAC_MAS`), and regional
  OSCAL profiles ([`sp800053-profile.yaml`](../../packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/oscal/sp800053-profile.yaml),
  [`eu-ai-act-profile.yaml`](../../packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data/oscal/eu-ai-act-profile.yaml),
  [`mas-feat-profile.yaml`](../../packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data/oscal/mas-feat-profile.yaml))
- `compliance/lula/lula-validation-*.yaml` — regional validation manifests
- Regional posture checks and workflows ([`scripts/check_eu_ecb_posture.py`](../../scripts/check_eu_ecb_posture.py),
  [`scripts/check_apac_mas_posture.py`](../../scripts/check_apac_mas_posture.py),
  [`scripts/check_ai600_lula_manifests.py`](../../scripts/check_ai600_lula_manifests.py),
  [`.github/workflows/eu-ecb-compliance.yml`](../../.github/workflows/eu-ecb-compliance.yml),
  [`.github/workflows/apac-mas-compliance.yml`](../../.github/workflows/apac-mas-compliance.yml),
  and [`.github/workflows/regional-posture.yml`](../../.github/workflows/regional-posture.yml))
- Runtime region references and dispatch across ~34 files in `src/`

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

## Part 1 — Modularization (proceeding)

Goal: make a jurisdiction a discrete, addressable unit rather than content scattered across the
tree, **without changing who authors it** (Phase 1 restricts `trust_tier` to `core` and
`first_party_pinned` and fails closed on `external`).

Rollout sequence:

1. **Landed (`#1083` `701e2117`):** Explicit catalog ([`config/jurisdictions.json`](../../config/jurisdictions.json)),
   schema ([`schemas/jurisdictions.schema.json`](../../schemas/jurisdictions.schema.json),
   `cage-jurisdictions/1`), fail-closed loader
   ([`src/gateway/governance/jurisdiction/catalog.py`](../../src/gateway/governance/jurisdiction/catalog.py)),
   lockstep gate ([`scripts/check_jurisdiction_registry.py`](../../scripts/check_jurisdiction_registry.py)),
   and catalog-derived `SUPPORTED_REGIONS` in
   [`src/gateway/governance/env_posture.py`](../../src/gateway/governance/env_posture.py).
2. **Landed for artifact readers (`#1085` `e25da407`) / dispatch in progress:** Runtime artifact
   readers (`constants.py`, `residency.py`, `normative_provider.py`, `oscal_ssp_exporter.py`,
   `regional_overlay.py`) now resolve paths via the catalog; remaining per-region dispatch
   (`JURISDICTIONS`, `REGIONAL_PROFILES`) is moving behind a uniform catalog/provider interface.
3. Strict threshold overlay validation: monotonicity direction per field, superset constraints on
   list overrides, and rejection of `NaN`/`Infinity`/`bool` coercion.
4. Teaching the CI gates to resolve jurisdictional artifacts by logical reference rather than
   fixed path.
5. A `jurisdiction-v1` conformance profile in [`packages/cage-conformance`](../../packages/cage-conformance).
6. Extracting one region (`APAC_MAS`, the least entangled) into a first-party pinned package as a
   canary.

Measured blast radius for a naive relocation without steps 1–4 (at `6047cd37`): **181 tests
across 34 files**, only 7 of which name a moved file
([`docs/operations/JURISDICTION_RELOCATION_BASELINE.md`](../operations/JURISDICTION_RELOCATION_BASELINE.md)).

**Nothing in Part 1 changes the wire contract, the SDK, or any partner adapter.**

---

## Part 2 — The open question

Should jurisdiction modules be authorable outside this repository (Phase 2: `external` modules)?

Arguments for: there are far more regulatory regimes than any single maintainer set can cover
competently, and the people who *can* author a given regime's content generally do not work on
this repo.

Arguments against, and the reason this is an RFC rather than a plan:

**The trust model is incomplete.** CAGE already accepts third-party normative authority — partner
warrant sources (`CAGE_WARRANT_SOURCE`) and normative providers (`CAGE_NORMATIVE_PROVIDER`,
currently used on `EU_ECB`'s `eu_ai_act` path) are existing, deliberate extension points. But
warrants cover deployer reliance on explicitly bound scalar thresholds, and today exactly one such
binding exists (`EU_ECB`'s `domains.finance.confidence.min_trade_confidence = 0.97`). A
jurisdiction module is mostly *not* bound scalars: it is OSCAL claims, Lula validations,
framework mappings, and citations. For that majority there is no cryptographic mechanism, and
there cannot be one — no signature establishes that a given clause is the correct clause.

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

- **Static data covers Phase 2's full contract.** Overridden threshold scalars (`overridden_paths`
  backed by `NormBinding`s and institutional warrants), `jurisdiction-v1` validation, OSCAL and
  Lula manifests, runtime crosswalk/residency metadata, and `D2` disclosure fields are all static
  data resolved via `locate_file()` without executing package Python (`importlib.import_module()`).
- **In-process Python sandboxing fails against untrusted code.** CPython exposes object internals
  (`__class__`, `__subclasses__()`, frame inspection, `gc`, C extensions) inside the host process,
  so AST and builtin checks cannot serve as a security boundary against an adversarial `external`
  module executing inside the gateway alongside `KMS_GOVERNANCE_KEY` and Valkey credentials.
  Pre-import AST checks (`first_party_pinned` + `kind: "spi"`) guard against accidental coupling when
  maintainers own both source and `content_tree_sha256` — they do not make `external` code safe.
- **`external` + `kind: "spi"` remains closed until out-of-process isolation exists.** Executable
  third-party tiers cannot be permitted unless moved out of `importlib.import_module()` into a
  credential-isolated, empty-egress out-of-process boundary (for example, a hardened worker or
  `gVisor` sidecar over a Unix domain socket with brokered host RPC, matching how OPA Rego policies
  already run outside the gateway Python process).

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

- No decision has been made to support external jurisdiction modules (`trust_tier: external`).
- Even if `trust_tier: external` is enabled, external modules are restricted to `kind: "data"` (`obligation_factory: "none"`); executable `external` + `kind: "spi"` remains closed until an out-of-process capability runner exists.
- Nothing here commits the project to a timeline, and Part 1 is not contingent on Part 2.
- Any move to external authorship would require a separate decision with its own announcement.
- Please do not begin work on an external jurisdiction module in reliance on this RFC.

---

## How to respond

Leave inline comments on the RFC Pull Request (`docs/rfcs/0001-modularizing-jurisdictional-content.md`)
or open a GitHub Discussion or Issue referencing RFC 0001. Design objections to Part 1 are as
welcome as answers to Part 2 — the registry schema in particular is easier to change now than
after a region package depends on it.
