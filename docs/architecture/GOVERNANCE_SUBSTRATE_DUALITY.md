# CAGE — Governance Layer vs. Enforcement Substrate: Architectural Analysis

**Document type:** Architectural Analysis & Strategic Positioning
**Status:** INTERNAL — For engineering and executive review
**Date:** 2026-07-18
**Last Updated:** 2026-10-22
**Authority:** Supplements `docs/architecture/SUBSTRATE_MOAT_STRATEGY.md` and
`docs/project/CAGE_ONE_PAGER.md`

> **Framing note:** This document analyses the "Governance Layer vs. Enforcement
> Substrate" duality as a new conceptual framework for positioning CAGE in
> enterprise AI conversations. It maps the duality directly to CAGE's existing
> codebase, identifies where CAGE already instantiates the substrate, and
> specifies the engineering work required to make the handshake between the two
> layers machine-readable and bidirectional.

---

## 1. The Duality Defined

The conversation framing introduces a two-layer model for enterprise AI
governance:

| Layer | Alias | Role | Industry examples |
|---|---|---|---|
| **Governance Layer** | The Specification | Defines policy, risk posture, and institutional intent | NIST RMF, OSCAL, ISO/IEC 42001, SR 26-2, EU AI Act |
| **Enforcement Substrate** | The Execution | Translates high-level policy declarations into machine-readable, out-of-process invariants that physically gate the runtime | CAGE |

The thesis is that the industry has spent years perfecting the Specification
Layer while leaving the Substrate Layer as a manual, post-hoc activity. The
most effective enterprise architectures will be those where **policy-as-code
(OSCAL/Lula) feeds directly into infrastructure-as-code (CAGE-style substrate
boundaries)**.

This is not a new claim for CAGE — it is the central thesis of
[`SUBSTRATE_MOAT_STRATEGY.md`](SUBSTRATE_MOAT_STRATEGY.md). What the framing
adds is a **vocabulary** that is legible to governance architects and compliance
officers who do not read Rego or Redis Lua scripts. This document maps that
vocabulary onto CAGE's concrete implementation.

---

## 2. Where CAGE Already Is the Substrate

The following table maps each substrate property claimed in the framing to the
specific CAGE implementation that instantiates it. Every claim is grounded in
committed code.

### 2.1 "Machine-readable, out-of-process invariants"

| Substrate property | CAGE implementation | File |
|---|---|---|
| Compiled hazard model (not interpreted at runtime) | STPA UCAs are compiled at build time by `stpa_compiler.py` into OPA Rego, NeMo Colang, Python UCA rules, LangGraph saga compensators and an FTRA terminal registry. Compilation is per domain: the kernel source is [`config/stpa/core_system.yaml`](../../config/stpa/core_system.yaml), and each domain plugin's source compiles into its own package (finance: [`trade_hazards.yaml`](../../src/cage_finance/config/stpa/trade_hazards.yaml) → [`src/cage_finance/stpa/`](../../src/cage_finance/stpa/)). The plugin hands the generated rules to the kernel as `PluginContribution.uca_rules`, and `assemble_governor()` passes them to the `STPAValidator` behind the STPA stage. The compiled artifacts are immutable at runtime — an agent cannot modify its own invariants even during a full container compromise | [`src/gateway/governance/stpa_compiler.py`](../../src/gateway/governance/stpa_compiler.py) |
| Math-backed safety certificate | Discrete-time CBF: `h(S(t+1)) >= (1-γ)*h(S(t))` — a theorem, not a policy rule | [`src/gateway/governance/safety/cbf_engine.py`](../../src/gateway/governance/safety/cbf_engine.py) |
| Out-of-process policy engine | OPA runs as a separate process; CAGE calls it over HTTP — the agent cannot tamper with the policy evaluator | [`src/gateway/governance/governor/stages/opa.py`](../../src/gateway/governance/governor/stages/opa.py) |
| Multi-jurisdiction compliance registry | `ControlRegistry` resolves `CTRL_*` IDs to jurisdiction-specific regulatory citations at runtime from `config/compliance/{REGION}_BASELINE.json` | [`src/gateway/governance/constants.py`](../../src/gateway/governance/constants.py) |

### 2.2 "Physically gate the runtime"

| Substrate property | CAGE implementation | File |
|---|---|---|
| Zero-TOCTOU database commit gate | `atomic_verify_and_commit()` collapses CBF check and state commit into a single Redis Lua script — no Python round-trip between check and write | [`src/gateway/governance/safety/cbf_engine.py`](../../src/gateway/governance/safety/cbf_engine.py) |
| Cryptographic routing seal | Asymmetric KMS-signed JWT seal (with a `kid` header) issued only after a clean governor run, inside that run's `ReservationScope` ([`sealing.py`](../../src/gateway/governance/governor/sealing.py)); an HMAC-SHA256 seal is used only when no KMS signer is active (development and tests). Downstream actuators cannot execute without verifying the seal | [`src/gateway/governance/routing_seal.py`](../../src/gateway/governance/routing_seal.py) |
| Fail-closed startup assertion | `bootstrap_governor()` runs the table-driven posture check. Under an enforcing posture the gateway refuses to start if, among other checks, a tier's runtime requirement (e.g. the causal tier's `dowhy`) is missing, `RECONCILIATION_PROVIDER=stub`, an invariant that needs external ground truth has no provider, the governance signer is in HMAC fallback mode (no KMS signer active), or `RECONCILER_KMS_KEY` does not resolve to a reconciler trust anchor. The CBF tier has no bypass flag to guard. | [`src/gateway/governance/governor/posture.py`](../../src/gateway/governance/governor/posture.py) |
| DEFER state machine | 4-state machine (PARK → HYDRATE → REPLAY) prevents binary forced decisions on incomplete context; parked in Redis `db=1` with 4-hour TTL | [`src/gateway/governance/defer_queue.py`](../../src/gateway/governance/defer_queue.py) |
| Human-gated HITL interrupt | `approval_node` calls the LangGraph dynamic `interrupt()` primitive, suspending the graph; it resumes only on an explicit `Command(resume=...)` carrying reviewer identity and rationale | [`src/governed_financial_advisor/graph/nodes/approval_node.py`](../../src/governed_financial_advisor/graph/nodes/approval_node.py) |

### 2.3 "Policy-as-code feeds into infrastructure-as-code"

This is the **handshake** the framing describes. CAGE already implements the
right half of this handshake (substrate enforcement). The left half — ingesting
OSCAL/Lula policy declarations and compiling them into CAGE enforcement
artifacts — is proposed future work (previously tracked as "Phase A" in a
now-removed implementation plan; see §9 for the current action items).

Current state of the handshake:

```
[OSCAL/Lula policy-as-code]
        │
        │  ← GAP: ingress adapters exist; no CI/CD-callable ingestion endpoint (Gap 1)
        ▼
[config/stpa/core_system.yaml + per-domain STPA YAML]  ← manual authoring today
        │
        │  stpa_compiler.py (per domain)  ← IMPLEMENTED
        ▼
[OPA Rego + NeMo Colang + UCA rules + LangGraph saga compensators + FTRA registry]
        │
        │  PluginContribution → assemble_governor() → SymbolicGovernor  ← IMPLEMENTED
        ▼
[Redis atomic Lua commit gate]  ← IMPLEMENTED
        │
        │  routing_seal.py  ← IMPLEMENTED
        ▼
[Tool execution / actuator endpoint]
```

**Update (v2.1.0):** The OSCAL and Lula ingress adapters are now implemented:
- [`src/gateway/governance/ingress/oscal_adapter.py`](../../src/gateway/governance/ingress/oscal_adapter.py) — `translate_oscal()` maps OSCAL implemented-requirements to CAGE UCAs via `_OSCAL_STATUS_TO_UCA_TYPE`
- [`src/gateway/governance/ingress/lula_adapter.py`](../../src/gateway/governance/ingress/lula_adapter.py) — `translate_lula()` extracts OPA Rego modules and Kubernetes resource specs from Lula validation manifests
- [`src/gateway/governance/ingress/aaif_adapter.py`](../../src/gateway/governance/ingress/aaif_adapter.py) — `translate_aaif()` maps AAIF stage names to CAGE tiers

The offline ingress adapters (OSCAL, Lula, ACS, AAIF) and [`policy_translator.py`](../../src/gateway/governance/ingress/policy_translator.py) translate external policy artifacts prior to CI compilation (`stpa_compiler.py`), while a draft `POST /governance/ingest-policy` runtime HTTP route was **rejected** (see [`SUBSTRATE_CONTRACT.md` §1.1](../SUBSTRATE_CONTRACT.md#11-offline-compilation-surface-supersedes-draft-post-governanceingest-policy)); bidirectional evidence push webhooks to external governance consumers remain future work.

---

## 3. The Handshake Architecture — What Needs to Be Built

To make the "policy-as-code feeds into infrastructure-as-code" claim
technically complete, three new components are required — see the action
items in §9.

### 3.1 OSCAL Policy Ingestion Adapter ✅ IMPLEMENTED

**Status:** Implemented in v2.1.0. See [`src/gateway/governance/ingress/oscal_adapter.py`](../../src/gateway/governance/ingress/oscal_adapter.py).

**What it does:** `translate_oscal()` accepts an OSCAL component definition and translates `implemented-requirements` to CAGE UCA format via `_OSCAL_STATUS_TO_UCA_TYPE` mapping. `oscal_to_control_structure_patch()` produces a partial `ControlStructureModel` dict from an OSCAL document.

### 3.2 Lula Validation Manifest Adapter ✅ IMPLEMENTED

**Status:** Implemented in v2.1.0. See [`src/gateway/governance/ingress/lula_adapter.py`](../../src/gateway/governance/ingress/lula_adapter.py).

**What it does:** `translate_lula()` extracts inline Rego from OSCAL-wrapped Lula back-matter and Kubernetes resource specs from Lula validation manifests. `lula_to_opa_bundle_patch()` produces an OPA bundle patch for the policy engine.

### 3.3 Policy Compilation Boundary (Draft `POST /governance/ingest-policy` Rejected)

**Status:** **Rejected / Offline-Only** (supersedes draft HTTP endpoint design; see [`SUBSTRATE_CONTRACT.md` §1.1](../SUBSTRATE_CONTRACT.md#11-offline-compilation-surface-supersedes-draft-post-governanceingest-policy) and [`CONFORMANCE_VERIFIER_SPEC.md`](CONFORMANCE_VERIFIER_SPEC.md) §4).

Because [`stpa_compiler.py`](../../src/gateway/governance/stpa_compiler.py) emits executable Python modules (`uca_rules.py`, `saga_nodes.py`) alongside OPA Rego and FTRA registries, runtime HTTP policy ingestion was rejected as an unsafe remote code-generation surface. External specs (ACS, AAIF, OSCAL, Lula) are translated offline via [`src/gateway/governance/ingress/policy_translator.py`](../../src/gateway/governance/ingress/policy_translator.py) and [`stpa_compiler.py`](../../src/gateway/governance/stpa_compiler.py), gated in CI by `scripts/check_stpa_freshness.py`, and inspected at runtime via read-only `GET /governance/policy-version` (`thresholds_digest`).

---

## 4. The Bidirectional Feedback Loop

The framing describes a one-way flow: Governance Layer → Enforcement Substrate.
CAGE's existing architecture already implements a **bidirectional** feedback
loop that the framing does not yet articulate. This is a differentiation
opportunity.

```
[Governance Layer: OSCAL/Lula/NIST RMF]
        │                        ▲
        │  policy-as-code        │  compliance evidence
        │  ingestion (Gap 1)     │  (IMPLEMENTED)
        ▼                        │
[CAGE Enforcement Substrate]     │
        │                        │
        ├─ OPA Rego AST          │
        ├─ CBF invariants        │
        ├─ NeMo Colang rails     │
        ├─ LangGraph Saga nodes  │
        │                        │
        ▼                        │
[Runtime enforcement]            │
        │                        │
        ├─ KMS-signed audit trail ──────────────────────────────────┐
        ├─ OSCAL Assessment Results export ─────────────────────────┤
        ├─ CSA AARM Conformance Report ─────────────────────────────┤
        ├─ SSE governance event stream ─────────────────────────────┤
        └─ Lula validation re-run trigger ──────────────────────────┘
                                                                    │
                                                                    ▼
                                              [compliance_bridge: oscal_exporter.py,
                                               aarm_report_generator.py,
                                               audit_workflow.py]
```

The right side of this diagram — compliance evidence flowing back to the
Governance Layer — is **already implemented** in `src/compliance_bridge/`:

| Evidence output | Implementation | File |
|---|---|---|
| OSCAL 1.1.2 Assessment Results | `GET /v1/oscal/assessment-results` | [`src/compliance_bridge/oscal_exporter.py`](../../src/compliance_bridge/oscal_exporter.py) |
| CSA AARM Conformance Report | `GET /v1/aarm/conformance-report` | [`src/compliance_bridge/aarm_report_generator.py`](../../src/compliance_bridge/aarm_report_generator.py) |
| Lula validation scheduling | Standalone meshed CronJob (`POAM-2026-195`, retiring `385e502e:src/compliance_bridge/lula_scheduler.py`) | [`compliance/lula/README.md`](../../compliance/lula/README.md) |
| KMS-signed audit trail | `audit:state_ledger` Redis list | [`src/gateway/governance/kms_signer.py`](../../src/gateway/governance/kms_signer.py) |
| Real-time governance events | SSE stream | [`src/compliance_bridge/sse_events.py`](../../src/compliance_bridge/sse_events.py) |

This bidirectional loop is the correct answer to the "why do you need both
layers?" question: the Governance Layer authors policy; the Substrate enforces
it and generates machine-readable evidence; the evidence feeds back into the
Governance Layer to close the audit cycle. Neither layer is complete without
the other, and CAGE is the only component that can generate the evidence the
Governance Layer needs to satisfy regulators.

---

## 5. Positioning Implications — What This Framing Enables

### 5.1 The "Handshake" Narrative

The framing positions CAGE not as an opponent of governance frameworks but as
the **essential infrastructure that makes governance actionable**. The
"handshake" metaphor is technically precise:

- The Governance Layer (NIST RMF/OSCAL/Lula) produces a **specification** —
  a machine-readable declaration of what controls are required.
- CAGE's substrate consumes that specification and produces **enforcement
  artifacts** — compiled OPA Rego AST, CBF parameters, NeMo Colang rails —
  that physically gate the runtime.
- The substrate then produces **compliance evidence** — KMS-signed audit
  trails, OSCAL Assessment Results, AARM Conformance Reports — that the
  Governance Layer consumes to close the audit cycle.

This is not a metaphor. It is a concrete data flow that CAGE already
implements on the right side (enforcement → evidence) and is building on the
left side (specification → enforcement, Phase A).

### 5.2 The "Commit Boundary" Claim

The framing uses the phrase "substrate engines to enforce the physics of
compliance at the commit boundary." This is technically precise for CAGE:

- [`atomic_verify_and_commit()`](../../src/gateway/governance/safety/cbf_engine.py) enforces
  the CBF invariant at the Redis commit boundary — the invariant is checked and
  the state is written in a single Lua script execution with zero TOCTOU window.
- The routing seal ([`routing_seal.py`](../../src/gateway/governance/routing_seal.py))
  enforces the governance pipeline approval at the actuator call boundary —
  the seal must be verified before any tool execution.
- The HITL interrupt enforces the human approval boundary — once routing sends a
  thread into `approval_node`, the graph cannot proceed past that node's
  `interrupt()` call without an explicit human decision.

These are three distinct "commit boundaries" at three distinct layers of the
stack. The Governance Layer (OSCAL/Lula) can specify which boundaries apply to
which controls; CAGE enforces them.

### 5.3 The CISO Narrative — Technical Substantiation

The suggested response positions CAGE as the "missing piece" of enterprise AI
governance. The following table maps each claim in the suggested response to
its technical substantiation in the CAGE codebase:

| Suggested response claim | Technical substantiation | File |
|---|---|---|
| "machine-readable, out-of-process invariants" | OPA Rego compiled from STPA UCAs; OPA runs out-of-process | [`stpa_compiler.py`](../../src/gateway/governance/stpa_compiler.py) |
| "physically gate the runtime" | Redis atomic Lua CBF check+commit; KMS-signed routing seal | [`cbf.py`](../../src/gateway/governance/safety/cbf_engine.py), [`routing_seal.py`](../../src/gateway/governance/routing_seal.py) |
| "policy-as-code feeds into infrastructure-as-code" | OSCAL, Lula, ACS and AAIF ingress adapters are implemented in `src/gateway/governance/ingress/`; `stpa_compiler.py` compiles STPA YAML to enforcement artifacts; the CI/CD-callable ingestion endpoint is not yet exposed | See §9 action items |
| "governance frameworks to manage the logic of risk" | `ControlRegistry` resolves CTRL_* IDs to NIST SP 800-53 / ISO 42001 / SR 26-2 citations | [`constants.py`](../../src/gateway/governance/constants.py) |
| "substrate engines to enforce the physics of compliance" | Discrete-time CBF (Ames et al. IEEE TAC 2017) — a mathematical theorem, not a policy rule | [`cbf.py`](../../src/gateway/governance/safety/cbf_engine.py) |
| "at the commit boundary" | `atomic_verify_and_commit()` — single Lua hop, zero TOCTOU | [`cbf.py`](../../src/gateway/governance/safety/cbf_engine.py) |

### 5.4 What the Framing Does NOT Yet Cover — IP Protection Boundary

The suggested response deliberately stays at the "why" and "where" level,
avoiding the "how." The following CAGE implementation details are the
proprietary "how" that should not be disclosed in external positioning:

| Implementation detail | Why it is proprietary |
|---|---|
| Redis Lua script for atomic CBF check+commit | The specific Lua implementation of `h(S(t+1)) >= (1-γ)*h(S(t))` at the database commit tier is the core substrate moat — it is not replicable without understanding the CBF formulation and the Redis WATCH/MULTI/EXEC interaction |
| 4-state DEFER router thresholds (0.95 / 0.70) | The specific confidence band thresholds and the PARK → HYDRATE → REPLAY state machine are implementation IP |
| Opt-in DoWhy causal gatekeeper (placebo refutation, 50 sims, p < 0.05) | Optional world-model validation (`CAGE_CAUSAL_TIER_ENABLED=false` by default; `POAM-2026-094` / `-114`) |
| Production startup assertions | The specific fail-closed posture checks run by `bootstrap_governor()` before the gateway serves are an implementation detail that should not be disclosed to adversaries |
| `ControlRegistry.active_hash` policy version pinning | The version pinning mechanism that detects runtime policy drift is implementation IP |

The framing correctly keeps the public narrative at the architectural level:
"CAGE translates high-level policy declarations into machine-readable,
out-of-process invariants that physically gate the runtime." This is accurate
and defensible without disclosing the implementation.

---

## 6. New Functionality Implied by the Framing

The framing implies three categories of new functionality that are not yet
fully implemented in CAGE. These are ordered by strategic priority.

### 6.1 Category 1: Specification Ingestion (Offline Translation — HTTP Route Rejected)

**What the framing implies:** "policy-as-code (OSCAL/Lula) feeds directly into
infrastructure-as-code (CAGE-style substrate boundaries)"

**Current state:** The OSCAL and Lula ingress adapters alongside the ACS and
AAIF adapters (§3.1, §3.2) and
[`policy_translator.py`](../../src/gateway/governance/ingress/policy_translator.py)
provide offline multi-format normalization, feeding build-time compilation via
[`stpa_compiler.py`](../../src/gateway/governance/stpa_compiler.py). The draft
runtime `POST /governance/ingest-policy` HTTP endpoint was **rejected** because
`stpa_compiler.py` emits executable Python (see [`SUBSTRATE_CONTRACT.md` §1.1](../SUBSTRATE_CONTRACT.md#11-offline-compilation-surface-supersedes-draft-post-governanceingest-policy)).

| Module / Surface | Status | Location |
|---|---|---|
| `oscal_adapter.py` | ✅ Implemented (offline) — parse OSCAL component definitions → CAGE UCA YAML | [`src/gateway/governance/ingress/oscal_adapter.py`](../../src/gateway/governance/ingress/oscal_adapter.py) |
| `lula_adapter.py` | ✅ Implemented (offline) — parse Lula validation manifests → OPA constraints | [`src/gateway/governance/ingress/lula_adapter.py`](../../src/gateway/governance/ingress/lula_adapter.py) |
| `POST /governance/ingest-policy` | ❌ **Rejected / Retired** — offline compilation only (`stpa_compiler.py` + `stpa-freshness-check`) | [`SUBSTRATE_CONTRACT.md` §1.1](../SUBSTRATE_CONTRACT.md#11-offline-compilation-surface-supersedes-draft-post-governanceingest-policy) |

**Change category:** Cat-N (Normal) — Python modules only, no new
infrastructure.

**Compliance note:** Adding `oscal_adapter.py` touches NIST SP 800-53 control
implementations. OSCAL component update in `compliance/oscal/` required within
2 business days of PR merge. Adding `lula_adapter.py` adds a new Kubernetes
resource reference; Lula validation update in `compliance/lula/` must be
included in the same PR or flagged for a follow-on PR.

### 6.2 Category 2: Bidirectional Evidence API (Phase A extension — Q3 2026)

**What the framing implies:** The Governance Layer needs machine-readable
evidence from the Substrate to close the audit cycle. The framing does not
articulate this explicitly, but it is the logical completion of the handshake.

**What is already implemented:** OSCAL Assessment Results export, AARM
Conformance Report, KMS-signed audit trail, SSE governance event stream — all
in `src/compliance_bridge/`.

**What is missing:** A **push notification** from CAGE to the Governance Layer
when a substrate enforcement event occurs (e.g., a CBF violation, a DEFER
parking, a HITL interrupt). The SSE stream (`GET /v1/events/stream`) provides
pull-based access; a webhook push would allow the Governance Layer to react
in real time without polling.

**New work implied:**

| New module | Purpose | Proposed location |
|---|---|---|
| `governance_webhook.py` | Push governance events to registered Governance Layer endpoints | `src/compliance_bridge/governance_webhook.py` |
| `POST /v1/webhooks/register` | Register a Governance Layer endpoint for push notifications | Extend `src/compliance_bridge/main.py` |

**Change category:** Cat-N (Normal).

### 6.3 Category 3: Substrate Contract Specification (Phase A — Q3 2026)

**What the framing implies:** Enterprise architects need a versioned,
documented contract for the handshake between the Governance Layer and the
Enforcement Substrate. Without this, the "handshake" is a narrative, not an
integration.

**What is missing:** A **Substrate Contract Specification** — a versioned
document (and corresponding OpenAPI schema) that defines:
1. The ingress surface: what policy formats CAGE accepts and what compiled
   artifacts it returns.
2. The egress surface: what compliance evidence CAGE produces and in what
   format.
3. The version pinning mechanism: how a Governance Layer author pins their
   policy to a specific CAGE baseline.

**New work implied:**

| New document | Purpose | Proposed location |
|---|---|---|
| `SUBSTRATE_CONTRACT.md` | Versioned substrate contract specification | `docs/SUBSTRATE_CONTRACT.md` |
| Interop spec §11 | Offline compilation contract (`POST /governance/ingest-policy` rejected; read-only `GET /governance/policy-version`) | [`CAGE_OPEN_INTEROP_SPEC.md`](../CAGE_OPEN_INTEROP_SPEC.md) §11 |

**Change category:** Cat-S (Standard) — documentation only.

---

## 7. Relationship to Existing Architecture Documents

| Document | Relationship to this analysis |
|---|---|
| [`SUBSTRATE_MOAT_STRATEGY.md`](SUBSTRATE_MOAT_STRATEGY.md) | Parent document — this analysis extends the substrate moat framing with the Governance Layer / Enforcement Substrate vocabulary and maps it to new functionality |
| [`CAGE_OPEN_INTEROP_SPEC.md`](../CAGE_OPEN_INTEROP_SPEC.md) | The external API surface that exposes the substrate contract; needs §11 (Policy Ingestion API) and §12 (Governance Webhook) added |
| [`CAGE_ONE_PAGER.md`](../project/CAGE_ONE_PAGER.md) | The CISO-facing summary; the "Governance Layer vs. Enforcement Substrate" vocabulary should be incorporated into the Problem/Solution framing |
| [`VENDOR_NEUTRALITY_CONTRACT.md`](VENDOR_NEUTRALITY_CONTRACT.md) | Formalizes the Layer 1 zero-vendor-SDK kernel and Layer 3 protocol seams (`BaseKMSProvider`, `EvidenceColdStore`, `NormativeProvider`, `CredentialBrokerAdapter`), while scoping Kubernetes/Terraform IaC to the sole shipped GKE target ([`infra/targets/gcp-gke/`](../../infra/targets/gcp-gke/main.tf), `POAM-2026-185`) and local/cloud-agnostic container execution to [`docker-compose.yml`](../../docker-compose.yml) |
| [`SUBSTRATE_MOAT_STRATEGY.md` §9.6](SUBSTRATE_MOAT_STRATEGY.md#96-gap-6-mesh-workload-identity--cryptographic-routing-seal-enforcement) | *Updated in parent.* Section 9.6 originally proposed an AGW Service Extension (Phase B) as the network-layer instantiation of the substrate and now documents the shipped Linkerd mTLS + cryptographic routing seal enforcement. The Envoy ext_authz Agent Gateway adapter, the AGW/Cloud Run targets, and the unvalidated `2bacc478:infra/targets/agnostic/` target (`POAM-2026-185`) have since been deleted; the sole shipped Kubernetes reference deployment is GKE with Linkerd mTLS workload identity ([`infra/targets/gcp-gke/`](../../infra/targets/gcp-gke/main.tf)), where the mesh owns caller identity and CAGE owns the state and invariant boundary |

---

## 8. Summary — What CAGE Is, Precisely

The "Governance Layer vs. Enforcement Substrate" framing provides a vocabulary
that maps precisely onto CAGE's architecture:

**CAGE is the Enforcement Substrate.** It is not a governance framework. It
does not define policy. It does not manage risk posture. It does not produce
institutional intent. Those are the responsibilities of NIST RMF, OSCAL, Lula,
ISO/IEC 42001, SR 26-2, and the governance architects who author them.

**What CAGE does:** It takes the output of the Governance Layer — machine-
readable policy declarations — and compiles them into enforcement artifacts
that physically gate the runtime at three distinct commit boundaries:

1. **The database commit boundary** — Redis atomic Lua CBF check+commit
   ([`cbf.py`](../../src/gateway/governance/safety/cbf_engine.py))
2. **The actuator call boundary** — KMS-signed routing seal (HMAC only in development and tests)
   ([`routing_seal.py`](../../src/gateway/governance/routing_seal.py))
3. **The human approval boundary** — LangGraph HITL interrupt
   ([`graph.py`](../../src/governed_financial_advisor/graph/graph.py))

And it produces compliance evidence that flows back to the Governance Layer to
close the audit cycle:

- OSCAL 1.1.2 Assessment Results
  ([`oscal_exporter.py`](../../src/compliance_bridge/oscal_exporter.py))
- CSA AARM Conformance Report
  ([`aarm_report_generator.py`](../../src/compliance_bridge/aarm_report_generator.py))
- KMS-signed audit trail
  ([`kms_signer.py`](../../src/gateway/governance/kms_signer.py))
- Real-time SSE governance event stream
  ([`sse_events.py`](../../src/compliance_bridge/sse_events.py))

The gap — the left side of the handshake — is the ingestion path from
Governance Layer outputs (OSCAL, Lula, ACS, AAIF) into CAGE enforcement
artifacts. Closing this gap (see the action items in §9) would complete the
handshake and technically substantiate the "policy-as-code feeds into
infrastructure-as-code" claim end-to-end.

---

## 9. Recommended Next Steps

| Action | Priority |
|---|---|
| Offline policy translation (`policy_translator.py`) + STPA compilation (`stpa_compiler.py`) validated in CI (`stpa-freshness-check`); runtime `POST /governance/ingest-policy` **rejected** ([`SUBSTRATE_CONTRACT.md` §1.1](../SUBSTRATE_CONTRACT.md#11-offline-compilation-surface-supersedes-draft-post-governanceingest-policy)) | N/A (resolved offline) |
| Incorporate "Governance Layer vs. Enforcement Substrate" vocabulary into `CAGE_ONE_PAGER.md` Problem/Solution framing | MEDIUM |
| Add `governance_webhook.py` and `POST /v1/webhooks/register` | MEDIUM |
| Update `CAGE_OPEN_INTEROP_SPEC.md` §12 with Governance Webhook specification | MEDIUM |

See [`SUBSTRATE_CONTRACT.md`](../SUBSTRATE_CONTRACT.md) for the current
versioned substrate contract specification, which already exists and
partially supersedes the ingestion-gap analysis above.

---

## 10. Warrant Reliance — An Institutional Warrant Through the Handshake

The warrant reliance path is the handshake of §3–§4 for a single norm. The
Governance Layer (an issuing authority, via VEIP) issues a warrant that
authorises CAGE to rely on a threshold. CAGE checks the warrant at the commit
boundary and records the reliance decision in its evidence chain. This section
traces the EU_ECB trade-confidence floor from configuration to actuation, as
exercised by
[`test_warrant_reliance_e2e.py`](../../tests/governor/test_warrant_reliance_e2e.py).

### 10.1 Declaration and assembly

1. **Norm.** [`EU_ECB_BASELINE.json`](../../config/thresholds/EU_ECB_BASELINE.json)
   declares `domains.finance.confidence.min_trade_confidence` as value 0.97,
   `requires_warrant: true`, `governing_version: cage-policy-2.1.0`. The
   finance plugin turns it into one `NormBinding`
   ([`trade_confidence_tier.py`](../../src/cage_finance/tiers/trade_confidence_tier.py)).
   That binding is both enforced by `TradeConfidenceTier` and declared to the
   kernel, so the gated value is the enforced value. APAC_MAS (0.96) and
   US_FED (0.95) declare no warrant.
2. **Source.** `CAGE_WARRANT_SOURCE` names the adapter
   ([`source_factory.py`](../../src/gateway/governance/warrant/source_factory.py)).
   `provider_05` is the VEIP warrant source
   ([`warrant_source.py`](../../src/integrations/provider_05/warrant_source.py)),
   behind the kernel `WarrantSource` seam
   ([`WarrantSource`](../../src/gateway/governance/seams/warrant.py)), supporting
   both live HTTP (`GET /v0.2/warrants/{norm_id}` + `GET /.well-known/veip/key-manifest.json`)
   and seeded hermetic mode.
3. **Assembly.** [`bootstrap_governor()`](../../src/gateway/governance/governor/bootstrap.py)
   resolves the source and calls
   [`assemble_governor()`](../../src/gateway/governance/governor/assembly.py).
   Assembly refuses a warranted norm with no source or with DEFER disabled.
   Otherwise it appends one `WarrantStage`
   ([`WarrantStage`](../../src/gateway/governance/governor/stages/warrant.py))
   that reads through one `WarrantCache` per governor
   ([`cache.py`](../../src/gateway/governance/warrant/cache.py), 60 s window).
   Both read time from the `WarrantClock` the composition root passes in (the
   process clocks by default).

### 10.2 One request, end to end

1. **Preview.** `POST /governance/validate-action`
   ([`governance_middleware.py`](../../src/gateway/server/governance_middleware.py))
   runs the DRY_RUN profile. `WarrantStage` observes the warrant through the
   cache and evaluates its standing with `WarrantStandingVerifier`
   ([`verifier.py`](../../src/gateway/governance/warrant/verifier.py)) against
   the deployment jurisdiction, the action and the binding's
   `governing_version`. It emits a `RelianceRecord`
   ([`reliance.py`](../../src/gateway/governance/warrant/reliance.py)) for
   the norm. The record carries the seven Warrant Contract v0.1 evidence
   fields (`warrant_id`, `norm_id`, the declared digest as `warrant_digest`,
   `reliance_status`, the warrant's `governing_version` as
   `warrant_governing_version`, the opaque `residual_risk_ref`, and
   `attested_at`, when CAGE evaluated standing), plus `issuing_authority`,
   `authority_basis`, `revocation_ref` and `required_governing_version`
   (the binding's version, kept apart from the warrant's). With no warrant
   every warrant-declared field is `""`.
2. **Admit.** If the warrant is eligible and nothing else objects, the
   response is a signed envelope carrying a `WARRANT` attestation derived from
   the same `RelianceRecord` (its metadata is the record's evidence form), so
   the envelope and the evidence chain agree. Under VEIP v0.2,
   [`WarrantStandingVerifier`](../../src/gateway/governance/warrant/verifier.py)
   verifies the warrant's Ed25519 signature against `warrant.kid` in the
   out-of-band [`VerifiedKeyManifest`](../../src/gateway/governance/warrant/trust_anchor.py)
   before emitting `verification_status: VERIFIED` (or `UNVERIFIED` for unsigned
   seeded v0.1 vectors).
3. **Commit.** The trade tool
   ([`tool_provider.py`](../../src/cage_finance/tools/tool_provider.py))
   runs the FULL profile. The seal's evidence record carries the reliance
   record under `record_hash`
   ([`routing_seal.py`](../../src/gateway/governance/routing_seal.py)), so
   runtime consumption fails if the record is altered or dropped
   (`_index_evidence_binding()` + `verify_and_consume_seal()` in
   `routing_seal.py`, checked across the stream by
   [`proof/stream_invariants.py`](../../proof/stream_invariants.py); offline
   single-record helper: `verify_seal_against_evidence()`). The tool verifies
   and consumes the seal, then dispatches through
   the `ActuatorRegistry`.
4. **Refuse without fabricating.** An ineligible warrant (revoked, expired,
   out of scope, version mismatch, tampered digest, missing, or stale past
   60 s with a failing source) is a `RELIANCE_INELIGIBLE` finding. The
   governor answers DEFER `WARRANT_INELIGIBLE`
   ([`defer_queue.py`](../../src/gateway/governance/defer_queue.py)), never
   DENY: ineligibility is not an institutional verdict. The DEFER token and
   the `GOVERNANCE_DEFERRAL` record carry the reliance record, and nothing is
   sealed. This holds on every path: the dry-run preview, the committing
   run of `govern()` (including its narrowed re-run) and POST_HITL all defer
   on a warrant failure, and `execute_trade_action()` reports `DEFERRED:`,
   never `BLOCKED:`, with no `GOVERNANCE_REFUSAL` record (POAM-2026-110). An
   independent HARD finding still denies: the classifier ranks HARD above
   `RELIANCE_INELIGIBLE`, so a co-occurring safety violation wins. DENY
   receipts carry
   reliance when the warrant stage ran: a HARD finding from a domain tier
   (which runs after `WarrantStage`) is refused with the reliance record
   inside the receipt's `proof_hash`. Kernel-stage HARD findings that precede
   it (FTRA, STPA, OPA, confidence) short-circuit before any reliance is
   formed: the pipeline stops at the first HARD finding, no warrant is
   fetched, and the receipt carries no reliance record. A warrant that was
   not evaluated was not relied upon.
5. **After a human.** `WarrantStage` re-runs under POST_HITL. A warrant
   revoked while the request waited for approval, once the cached state
   expires (at most 60 s), defers at `revalidate_post_hitl()` with no seal
   and no phase-2 commit. The human approval is not spent. The governor
   receives it unspent as a
   [`PostHitlApproval`](../../src/gateway/governance/governor/approval.py)
   and spends it (`DeferQueue.consume_redemption()`, an atomic
   `RESOLVED → CONSUMED` swap) through the `admit` hook of
   [`run_sealed()`](../../src/gateway/governance/governor/sealing.py): after
   every stage has passed, inside the `ReservationScope`, before the seal is
   minted. A deferral therefore never reaches the spend, and the approval
   token itself stays the resolvable record. It is still single-use, still
   bound to the same action and parameters, and still expires with its own
   TTL. The `GOVERNANCE_DEFERRAL` record for the failed attempt
   (`profile: POST_HITL`, `approval_retained: true`) carries the reliance
   record. Once the warrant is eligible again, the same approval redeems
   once. Of two concurrent redemptions only one spend succeeds; the other
   seals nothing, rolls back its phase-2 commits and is refused
   `APPROVAL_NOT_REDEEMABLE`. A DENY at revalidation (barrier drift, a HARD
   finding) still spends the approval.

### 10.3 What the evidence does and does not show

[`test_warrant_reliance_e2e.py`](../../tests/governor/test_warrant_reliance_e2e.py)
runs every step above hermetically against the seeded `Provider05WarrantSource`
with deterministic fault injection (`inject_fault()` with the kernel
`FaultMode`: timeout, connection error, malformed payload, fields rewritten in
transit) to drive every source-side fail-closed path (`INELIGIBLE_UNRESOLVED`
with no trusted state, `INELIGIBLE_STALE` past the window, both DEFER). Live
Tier 1 over-the-wire conformance against the VEIP v0.2 sandbox
(`GET /v0.2/warrants/{norm_id}` and `GET /.well-known/veip/key-manifest.json`
with `kid`-resolved Ed25519 signature verification) is exercised separately in
[`test_provider_05_live.py`](../../tests/integrations/provider_05/test_provider_05_live.py)
(see POAM-2026-104 / POAM-2026-107 in [`POAM.md`](../POAM.md)).

---

*End of CAGE — Governance Layer vs. Enforcement Substrate: Architectural Analysis*
