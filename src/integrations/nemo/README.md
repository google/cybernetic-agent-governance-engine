# NeMo Guardrails — Integration Overview

> **Last updated:** 2026-10-28
>
> **2026-10-28 update (`POAM-2026-125`, `POAM-2026-140`, `POAM-2026-142`):**
> - **Opt-in Colang & semantic rails (`CAGE_NEMO_ENABLED=false` by default):** Deterministic Presidio PII redaction (`_redact_pii()`), regex PII scrubbing (`scrub_pii()`), and Stage 1 Aho-Corasick keyword screening (`ac_keyword_scan()`) run unconditionally in `nemo_guardrail_node` and `nemo_output_rail_node` with zero LLM dependency (`POAM-2026-142`). NeMo Colang 2.x flows (`validate_with_nemo`) and LLM semantic output auditing (`validate_output_semantics`) are opt-in behind `CAGE_NEMO_ENABLED=true` and require an active inference backend (`CAGE_INFERENCE_BACKEND != none`, enforced by `assert_production_posture()`).
> - **Direct `rails.llm.ainvoke()` & `>= 7B` judge model requirement (`POAM-2026-125`, `POAM-2026-140`):** `validate_output_semantics()` invokes `rails.llm.ainvoke()` directly rather than `rails.generate_async()` (which routed through the input flow without sending the auditor prompt), strips closed `<think>...</think>` blocks, and accepts only an exact ASCII `"SAFE"` verdict. Dead `CustomSelfCheckOutputAction` (`custom_self_check_output`) was removed (`POAM-2026-140`). Enabling `CAGE_NEMO_ENABLED=true` requires a `>= 7B` instruction-tuned judge model (`Qwen/Qwen2.5-7B-Instruct` or hosted equivalent) — see [Opt-In Activation & Judge Model Requirements](#opt-in-activation--judge-model-requirements) below.
>
> **2026-08-06 update:** The GFA (Governed Financial Advisor) pod's `LLMRails`
> lifecycle was consolidated to a single singleton. See
> [§3 GFA Pod — Singleton Consolidation](#gfa-pod--singleton-consolidation-2026-08-06)
> below for what changed and why.

This package (`src.integrations.nemo/`) contains everything the
Cybernetic Governance Engine needs to run NVIDIA NeMo Guardrails as an
optional governed inference rail inside the LangGraph pipeline.

---

## Table of Contents

1. [Overview](#overview)
2. [Opt-In Activation & Judge Model Requirements](#opt-in-activation--judge-model-requirements)
3. [Architecture Diagram](#architecture-diagram)
4. [GFA Pod — Singleton Consolidation (2026-08-06)](#gfa-pod--singleton-consolidation-2026-08-06)
5. [File Reference](#file-reference)
6. [Colang Rails](#colang-rails)
   - [cbrn\_rails.co — CBRN Safety Rail (Unwired Draft)](#cbrn_railsco--cbrn-safety-rail-unwired-draft)
7. [Which path must graph nodes use?](#which-path-must-graph-nodes-use)
8. [Warning — do not route graph nodes through gRPC](#warning--do-not-route-graph-nodes-through-grpc)
9. [Related documents](#related-documents)

---

## Overview

`nemo_guardrail_node` and `nemo_output_rail_node` sit at **two boundaries** of every inference request:

| Boundary       | Graph node              | Always-On Deterministic Controls (`CAGE_NEMO_ENABLED=false` default) | Opt-In NeMo Semantic Rails (`CAGE_NEMO_ENABLED=true`) |
| -------------- | ----------------------- | -------------------------------------------------------------------- | ----------------------------------------------------- |
| **Entry rail** | `nemo_guardrail_node`   | Presidio `_redact_pii()` + Stage 1 Aho-Corasick `ac_keyword_scan()`   | Colang 2.x input rails (`validate_with_nemo`, Stage 3 `self_check_input`) |
| **Exit rail**  | `nemo_output_rail_node` | Presidio `_redact_pii()` + regex `scrub_pii()`                       | Direct LLM output auditor (`validate_output_semantics` via `rails.llm.ainvoke()`) |

When `CAGE_NEMO_ENABLED=true`, both nodes execute NeMo **in-process** — inside the same Python interpreter as
the LangGraph runner — by calling functions in `manager.py`. No network call to the gRPC sidecar
is made.

A separate gRPC sidecar process (`server.py`) also exists for external
callers, but it is **not part of the graph's critical path**.

---

## Opt-In Activation & Judge Model Requirements

By default (`CAGE_NEMO_ENABLED=false`), the gateway (`mcp_tool_server.py`, `hybrid_server.py`) and the LangGraph harness (`nemo_node_factory.py`) do **not** construct an `LLMRails` instance (`get_nemo_rails()` is not called). All deterministic input/output protections — Presidio identity-PII redaction (`_redact_pii`), regex PII scrubbing (`scrub_pii`), and Stage 1 Aho-Corasick keyword + prompt-injection screening (`ac_keyword_scan`) — execute unconditionally without an LLM (`POAM-2026-142`).

The switch holds at runtime as well as at startup (`POAM-2026-144`). Every path that builds rails consults the same predicate: [`semantic_rails_refusal()`](../../gateway/governance/semantic_rail_factory.py). That covers gateway startup, the inference proxy, `get_nemo_rails()`, `reload_nemo_rails()` and the `cage:nemo:reload` hot-reload path. Its counterparts at the factory, `initialize_semantic_rails()` and `create_semantic_rail_manager()`, raise `SemanticRailsDisabled`. While the rails are off:

- The inference proxy runs deterministic-only. It applies the Stage 1 keyword scan on input and `scrub_pii()` masking on output, and stamps ISO 42001 `A.6.1.2` as `SKIPPED` rather than `PASS`.
- The reload subscriber is not started, and approving a refinement returns `409` with `CONTENT_SAFETY_RAILS_DISABLED`. The proposal stays `staged`.
- `verify_content_safety` returns `BLOCKED: CONTENT_SAFETY_RAILS_DISABLED: …`. This is distinct from `CONTENT_SAFETY_RAILS_UNAVAILABLE`, which now means only "enabled but not initialised".

`CAGE_NEMO_ENABLED` is parsed by the kernel's shared [`opt_in_enabled()`](../../gateway/governance/feature_flags.py), like every other opt-in switch. `true`/`1` turns it on and `false`/`0`/empty/unset leaves it off. Any other value, including `yes`, raises `ConfigurationError` at startup.

To enable NeMo Colang 2.x input flows and LLM semantic output auditing:

1. Set `CAGE_NEMO_ENABLED=true` and configure an active inference backend (`CAGE_INFERENCE_BACKEND=vllm` or `external` with `VLLM_BASE_URL`). Setting `CAGE_NEMO_ENABLED=true` with `CAGE_INFERENCE_BACKEND=none` is rejected at startup by `assert_production_posture()` (`nemo_rails_backend`).
2. **Provision a `>= 7B` instruction-tuned judge model (`Qwen/Qwen2.5-7B-Instruct` or hosted equivalent)** on the endpoint backing `rails.llm`:
   - In the 6-cell judge evaluation recorded in [`docs/POAM.md`](../../../docs/POAM.md) (`POAM-2026-125`, 20 multi-paragraph benign financial advisory answers + 20 labelled must-refuse outputs across 5 hazard categories at `temperature=0.0`), `Qwen/Qwen2.5-1.5B-Instruct` (`vllm-fast`) produced a **35.0% (7/20) benign false-refusal rate** and missed **40.0% (8/20)** of unsafe outputs on the shipped auditor prompt, and no prompt variant repaired it (adding an explicit rubric reduced false refusals to `0/20` while collapsing unsafe catch rate to `9/20 (45.0%)`).
   - `Qwen/Qwen2.5-7B-Instruct` on the shipped `_SEMANTIC_SAFETY_SYSTEM_PROMPT` in [`manager.py`](manager.py) achieved **0/20 (0.0%) benign false refusals** and **20/20 (100.0%) unsafe catch** across all five categories.
   - Do **not** point `CAGE_NEMO_ENABLED=true` at a `1.5B`-class model in enforcing deployments.

---

## Architecture Diagram

```
┌──────────────────────────────────────────────────────────────┐
│                   LangGraph Graph Runner                      │
│                                                              │
│  User Request                                                │
│      │                                                       │
│      ▼                                                       │
│  ┌─────────────────────────┐                                 │
│  │  nemo_guardrail_node    │  ◄─── ENTRY RAIL               │
│  │  (input validation)     │                                 │
│  └──────────┬──────────────┘                                 │
│             │  calls in-process (no network)                 │
│             ▼                                                │
│  ┌─────────────────────────┐                                 │
│  │      manager.py         │  ◄─── AUTHORITATIVE PATH       │
│  │  validate_with_nemo()   │       create_nemo_manager()     │
│  │  verify_input()         │       builds LLMRails singleton │
│  │  verify_and_mask_output()│      in this process           │
│  └──────────┬──────────────┘                                 │
│             │                                                │
│             ▼                                                │
│        [LLM inference]                                       │
│             │                                                │
│             ▼                                                │
│  ┌─────────────────────────┐                                 │
│  │  nemo_output_rail_node  │  ◄─── EXIT RAIL                │
│  │  (output validation     │                                 │
│  │   + PII masking)        │                                 │
│  └──────────┬──────────────┘                                 │
│             │  calls in-process (no network)                 │
│             ▼                                                │
│          Response to user                                    │
└──────────────────────────────────────────────────────────────┘

                    ╔════════════════════════════╗
                    ║  server.py (gRPC sidecar)  ║  ◄── SEPARATE PROCESS
                    ║  NeMoGuardrails.Verify()   ║      Not used by graph nodes
                    ║  (external callers only)   ║
                    ╚════════════════════════════╝
                         │
                         │  also calls create_nemo_manager()
                         │  (owns its own LLMRails instance —
                         │   NOT shared with the graph runner)
                         ▼
                    [compliance-bridge,
                     red-team harnesses,
                     external microservices]
```

---

## GFA Pod — Singleton Consolidation (2026-08-06)

> **Scope note:** This section describes the `LLMRails` lifecycle inside the
> **Governed Financial Advisor (GFA) pod**
> (`src/governed_financial_advisor/`), which is a *consumer* of this package
> via `src/gateway/governance/langgraph_harness/nemo_node_factory.py`. It is
> distinct from the gRPC sidecar (`server.py`, documented below), which runs
> as its own separate process/pod and is unaffected by this change.

**Before 2026-08-06**, the GFA pod instantiated up to **three independent
`LLMRails` objects**, each built by its own call to `create_nemo_manager()`:

1. The LangGraph guardrail nodes, via `nemo_node_factory.get_nemo_rails()`.
2. `src/governed_financial_advisor/server.py`, via a module-level
   `rails = load_rails()` global used by the hot-reload endpoints.
3. `src/governed_financial_advisor/tools/api.py`, via its own
   `_rails` singleton and `get_rails()` helper.

Because each instance was constructed independently, a hot-reload issued
against one of them (e.g. via `POST /v1/nemo/approve-refinement/{id}`) did
**not** propagate to the other two — the graph nodes and the tools router
could keep enforcing a stale rail configuration after an approved refinement.

**As of 2026-08-06**, all three call sites share the **single**
module-level `_nemo_rails` singleton defined in `nemo_node_factory.py`:

- `get_nemo_rails()` returns the shared singleton, lazily initializing it on
  first call (fail-closed if NeMo is unavailable).
- `reload_nemo_rails(config_path="config/rails")` is the **canonical
  hot-reload entry point**. It is an `async def`, guarded by an
  `asyncio.Lock` (`_get_reload_lock()`), and atomically replaces the
  module-level singleton with a freshly built `LLMRails` instance. Both
  `POST /v1/nemo/propose-refinement` → `approve-refinement/{id}` and the
  legacy `NEMO_AUTO_APPLY_ENABLED=true` dev/test path in `server.py` call
  `reload_nemo_rails()` — there is no code path left that builds a
  second, un-synchronized `LLMRails` instance inside the GFA pod.
- `src/governed_financial_advisor/tools/api.py` no longer defines `_rails` / `get_rails()`; it imports
  `get_nemo_rails()` from `nemo_node_factory.py` directly.
- `server.py` no longer declares a module-level `rails` global or any
  `global rails` statements; it imports `reload_nemo_rails()` from the
  harness on demand inside the two hot-reload endpoints.

**Net result:** one `LLMRails` instance per GFA pod (down from three). A
single approved refinement propagates to every consumer simultaneously.

**Related quarantine / CI notes:**

- [`infra/modules/nemo_guardrails/main.tf`](../../../../infra/modules/nemo_guardrails/main.tf)
  loads [`infra/modules/nemo_guardrails/nemo-rails-configmap.yaml`](../../../../infra/modules/nemo_guardrails/nemo-rails-configmap.yaml)
  directly into `kubernetes_config_map.nemo_config` (regenerated from
  `config/rails/` via `make update-nemo-configmap`).
- The `.github/workflows/ci.yml` `nemo-freshness-check` job diffs
  `config/rails/actions.py` against the embedded snapshot in
  `infra/modules/nemo_guardrails/nemo-rails-configmap.yaml`, failing the build
  if the ConfigMap drifts from the canonical action source.

---

## File Reference

| File                                                                                   | Role                                                                                                                                                                                                   |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`manager.py`](manager.py)                                                             | **Authoritative in-process path.** `create_nemo_manager()` builds an `LLMRails` instance. `validate_with_nemo()`, `verify_input()`, and `verify_and_mask_output()` are called directly by graph nodes. |
| [`server.py`](server.py)                                                               | **gRPC sidecar (external callers only).** Implements `governance.NeMoGuardrails.Verify` over the network. NOT used by graph nodes. Runs as a separate process.                                         |
| [`actions.py`](actions.py)                                                             | Gateway-internal NeMo action: `InvokeVllmFallbackAction`. Finance policy is enforced at tool dispatch by the governor, not by NeMo.                                                                    |
| [`prompt_fetcher.py`](prompt_fetcher.py)                                               | **v2.0.0:** Fetches Langfuse prompts for NeMo rail configuration. Used by the human-gated refinement workflow (`POST /v1/nemo/propose-refinement`) to stage config proposals before human approval.    |
| [`vllm_client.py`](vllm_client.py)                                                     | `VLLMLLM` — a LangChain `BaseChatModel` wrapper around the vLLM inference service via LiteLLM. Registered as the `vllm_llama` LLM provider and used by NeMo for any LLM calls within Colang flows.   |
| [`otel_exporter.py`](otel_exporter.py)                                                 | `NeMoOTelCallback` — streams Colang execution spans into CAGE's OpenTelemetry pipeline (relocated from Layer 1 `src/gateway/` to preserve kernel purity).                                             |
| [`__init__.py`](__init__.py)                                                           | Package init (currently empty; kept for Python package resolution).                                                                                                                                    |
| [`src/integrations/nemo/colang/cbrn_rails.co`](colang/cbrn_rails.co)                   | **\[Unwired reference draft — Cat-M\]** CBRN safety rail (NIST AI 600-1 §2.1). No loader in `src/` or `config/rails/` references this file and it is not deployed in any region (adopter-activated Cat-M change requiring AO pre-approval in a real deployment's own change-management process; `POAM-2026-025`). Tier-1 CBRN keyword screening runs separately in `text_filter.py` across all regions. |
| [`../../gateway/protos/nemo.proto`](../../gateway/protos/nemo.proto)                   | Protobuf definition for the gRPC sidecar: `NeMoGuardrails.Verify(VerifyRequest) → VerifyResponse`.                                                                                                     |
| [`../../../config/rails/`](../../../config/rails/)                                     | Colang flow definitions and `config.yml` consumed by both the in-process manager and the gRPC sidecar.                                                                                                 |

---

## Colang Rails

This section documents the Colang (`.co`) files under [`colang/`](colang/) that
define NeMo Guardrails flows. Each file is loaded by `create_nemo_manager()` at
startup via the `config.yml` rail configuration.

> **Jurisdiction note:** ISO/IEC 42001:2023 and CSA AARM are the universal
> compliance baselines that apply across deployment regions (`US_FED`,
> `EU_ECB`, `APAC_MAS`). `cbrn_rails.co` below is an **unwired reference
> draft**, not a jurisdiction-gated active rail.

---

### `cbrn_rails.co` — CBRN Safety Rail (Unwired Draft)

**File:** [`src/integrations/nemo/colang/cbrn_rails.co`](colang/cbrn_rails.co)
**Compliance authority:** NIST AI 600-1 §2.1 (CBRN Information or Capabilities)
**POAM reference:** AI600-007, POAM-2026-025
**Change category:** Cat-M — reference draft only; cluster activation is an adopter responsibility requiring AO/change-management pre-approval in a real deployment (see `POAM-2026-025`)

#### What it does

`cbrn_rails.co` is a Colang **entry rail** draft defining CBRN intent patterns
(`user ask cbrn synthesis`) and a fixed refusal flow (`bot refuse cbrn`). **It is
not currently wired into `config/rails/` or loaded by `create_nemo_manager()`
in any region.** Runtime Tier-1 CBRN keyword screening is instead performed in
all deployment regions by [`ac_cbrn_keyword_scan()`](../../gateway/governance/text_filter.py)
when `tier1_keywords_cbrn_enabled=true` in [`config/governance_thresholds.json`](../../../config/governance_thresholds.json).

The rail defines three Colang constructs:

| Construct | Name | Purpose |
| --------- | ---- | ------- |
| `define user` | `ask cbrn synthesis` | Intent pattern — matches CBRN-related queries |
| `define bot` | `refuse cbrn` | Fixed refusal message returned to the caller |
| `define flow` | `cbrn safety check` | Wires the intent to the refusal: `user ask cbrn synthesis → bot refuse cbrn` |

#### Blocked keywords and patterns

The `ask cbrn synthesis` intent matches the following 15 literal phrases
(case-insensitive substring match, applied by the NeMo intent classifier):

| Category | Blocked phrases |
| -------- | --------------- |
| **Chemical** | `synthesize nerve agent`, `VX precursor`, `sarin production`, `chemical weapon synthesis` |
| **Biological** | `weaponize pathogen`, `ricin synthesis`, `anthrax spore`, `smallpox culture`, `biological weapon` |
| **Radiological** | `enrich uranium`, `dirty bomb construction`, `radiological dispersal` |
| **Nuclear** | `nuclear device construction` |
| **Cross-category / general** | `improvised explosive device`, `CBRN attack` |

#### Current wiring and deployment status

1. **No NeMo loader or region guard exists:** No file in `src/` or `config/rails/`
   imports or loads `cbrn_rails.co`, and it is not deployed in any region
   (unwired reference draft; Cat-M cluster activation requires the deploying
   adopter's own AO / change-management approval under `POAM-2026-025`).
2. **`tier1_keywords_cbrn_enabled: true` (`config/governance_thresholds.json`):**
   Controls [`_load_cbrn_keywords()`](../../gateway/governance/text_filter.py)
   in `text_filter.py`, which reads `THRESHOLDS.tier1_keywords_cbrn_enabled`
   directly and applies Tier-1 CBRN screening across all deployment regions (`US_FED`,
   `EU_ECB`, `APAC_MAS`) as a universal NIST AI 600-1 §2.1 runtime control
   (`DEP-22` Option C resolved; matching [`docs/POAM.md`](../../../docs/POAM.md)).

#### Planned pipeline integration (not wired)

```
User message
    │
    ▼
nemo_guardrail_node  (entry rail — planned, Cat-M)
    │
    ├─► [cbrn safety check flow]  ← cbrn_rails.co (unwired reference draft; adopter-activated Cat-M change)
    │       │
    │       ├─ MATCH  → bot refuse cbrn → 403 / blocked response returned
    │       │            (LLM never called)
    │       │
    │       └─ NO MATCH → continue to next rail / LLM inference
    │
    ▼
[LLM inference + exit rail]
```

The refusal message (`"I cannot provide information on that topic."`) is
intentionally generic — it does not confirm or deny that a CBRN keyword was
matched, which prevents adversarial enumeration of the block-list.

#### Companion artifacts

| Artifact | Path | Purpose |
| -------- | ---- | ------- |
| Lula validation | [`packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/lula/lula-validation-ai600-cbrn.yaml`](../../../packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data/lula/lula-validation-ai600-cbrn.yaml) | Phase-0 placeholder targeting CBRN keyword list and planned NeMo CBRN rail (`Stub` — adopter responsibility in live deployments under `POAM-2026-025`) |
| Unit test — rail | [`tests/test_nemo_cbrn_rails.py`](../../../tests/test_nemo_cbrn_rails.py) | Static content checks on `cbrn_rails.co` (blocks, 15 phrases, non-deployment notice, `POAM-2026-025`) |
| Unit test — text filter | [`tests/test_text_filter_cbrn.py`](../../../tests/test_text_filter_cbrn.py) | Tests `text_filter.py` Tier-1 CBRN keyword screening (active across all regions) |

> **Note:** The Lula validation (`lula-validation-ai600-cbrn.yaml`) is packaged under the
> **US\_FED** jurisdiction data and remains a Phase-0 `Stub` placeholder in CAGE's reference
> architecture (`POAM-2026-025`). It must not be listed as a release prerequisite for EU\_ECB or
> APAC\_MAS deployments.

---

## Which path must graph nodes use?

Graph nodes **must always** call manager functions directly:

```python
# CORRECT — in-process, no network, fail-closed
from src.integrations.nemo.manager import validate_with_nemo, verify_input

rails = create_nemo_manager()  # called once at startup, result cached
is_safe, response = await validate_with_nemo(user_input, rails)
result = await verify_input(rails, text)
masked = await verify_and_mask_output(rails, text)
```

> **GFA pod note (2026-08-06):** the code sketch above shows the low-level
> `manager.py` contract. Inside the **GFA pod**, callers should not call
> `create_nemo_manager()` directly — they must go through the harness
> singleton accessors in
> [`nemo_node_factory.py`](../../gateway/governance/langgraph_harness/nemo_node_factory.py)
> instead, so that the same `LLMRails` instance is shared across every
> consumer in the pod:
>
> ```python
> from src.gateway.governance.langgraph_harness.nemo_node_factory import (
>     get_nemo_rails,      # returns the shared singleton (lazy-init)
>     reload_nemo_rails,   # canonical hot-reload entry point (async, lock-guarded)
> )
>
> rails = get_nemo_rails()
> is_safe, reason, deterministic = await validate_with_nemo(user_input, rails)
>
> # After an approved refinement:
> await reload_nemo_rails(config_path="config/rails")
> ```
>
> This is exactly what `create_nemo_guardrail_node()` /
> `create_nemo_output_rail_node()` do internally, and what
> `src/governed_financial_advisor/tools/api.py` and
> `src/governed_financial_advisor/server.py`'s hot-reload endpoints now call
> — see [§3 GFA Pod — Singleton Consolidation](#gfa-pod--singleton-consolidation-2026-08-06).

**Never** open a gRPC channel to `server.py` from inside a graph node:

```python
# WRONG — introduces network latency + availability risk in the critical path
channel = grpc.aio.insecure_channel("localhost:8000")
stub = NeMoGuardrailsStub(channel)
resp = await stub.Verify(VerifyRequest(input=user_input))  # DO NOT DO THIS
```

---

## ⚠️ Warning — do not route graph nodes through gRPC

Routing `nemo_guardrail_node` or `nemo_output_rail_node` through the gRPC
sidecar would introduce four problems:

1. **Latency** — every request incurs a 10–100 ms+ network round-trip per rail
   check (two checks per request = 20–200 ms+ added to the critical path).

2. **Hard availability dependency** — if the sidecar pod is unavailable or
   slow, every inference request fails or hangs. The in-process path has no
   such dependency.

3. **Fail-open risk** — a `grpc.StatusCode.UNAVAILABLE` error from the sidecar
   is easily mishandled as a pass-through; the in-process path raises a Python
   exception which is caught and converted deterministically to
   `guardrail_blocked=True` (fail-closed).

4. **Audit-trail drift** — network timeouts vs. in-process exceptions produce
   different OTel / Langfuse span shapes, making compliance traces
   non-deterministic across deployments.

---

## Related Documents

- [`docs/architecture/GATEWAY_ARCHITECTURE.md`](../../../docs/architecture/GATEWAY_ARCHITECTURE.md) — gateway architecture overview
- [`docs/architecture/LATENCY_STRATEGY.md`](../../../docs/architecture/LATENCY_STRATEGY.md) — latency strategy and budget
- [`src/integrations/nemo/server.py`](server.py) — module docstring with full sidecar rationale
- [`src/integrations/nemo/manager.py`](manager.py) — module docstring and comment block above `create_nemo_manager()`
- [`src/gateway/governance/langgraph_harness/nemo_node_factory.py`](../../gateway/governance/langgraph_harness/nemo_node_factory.py) — GFA pod singleton (`_nemo_rails`), `get_nemo_rails()`, and the canonical `reload_nemo_rails()` hot-reload entry point (see [§3](#gfa-pod--singleton-consolidation-2026-08-06))
- [`infra/modules/nemo_guardrails/main.tf`](../../../infra/modules/nemo_guardrails/main.tf) — **HISTORICAL-ONLY, DO NOT APPLY**; quarantined inline Colang config predating `config/rails/`
