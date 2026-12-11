# Multi-Agent System Architecture & Design

| Field                | Value                                                                             |
| -------------------- | --------------------------------------------------------------------------------- |
| **Document Version** | 3.2.0                                                                             |
| **Date**             | 2026-10-22                                                                        |
| **Classification**   | INTERNAL                                                                          |
| **Document Series**  | CAGE Architecture Specification                                                   |
| **Status**           | ACTIVE — v3.2.0 stable (GKE deployment verified)                                  |
| **Canonical Path**   | `docs/architecture/AGENT_SYSTEM_ARCHITECTURE.md`                                  |
| **References**       | `src/governed_financial_advisor/graph/`, `src/governed_financial_advisor/agents/`, [`GATEWAY_ARCHITECTURE.md`](GATEWAY_ARCHITECTURE.md), [`MODEL_BACKED_TIERS.md`](MODEL_BACKED_TIERS.md) |

**Last Updated:** 2026-10-22

---

## 1. Agent Orchestration Philosophy

The Governed Financial Advisor (`src/governed_financial_advisor/`) is the **Layer 4 reference application** demonstrating the full CAGE governance stack applied to an autonomous financial advisory workflow. The LangGraph harness (`src/gateway/governance/langgraph_harness/`) provides the node-factory pattern used to compose governance checks directly into the execution graph. NeMo Guardrails (`src/integrations/nemo/`) enforces CBRN and PII rails as typed LangGraph nodes, while Open Policy Agent (OPA) evaluates Rego policy at Tier 4.

Multi-agent pipelines are composed using LangGraph's `StateGraph`, creating a deterministic, fully auditable execution sequence. Every agent carries a single, well-defined responsibility; no agent performs actions outside its declared scope. Inter-agent communication occurs strictly through a shared, strongly typed `AgentState` TypedDict defined in `src/governed_financial_advisor/graph/state.py` — agents read fields they require and write only the fields they own.

CAGE governance checks are not advisory: they gate every state transition before execution can reach sensitive nodes (such as `governed_trader`). The pipeline guarantees that reasoning, data acquisition, plan generation, evaluation, and safety validation must all complete successfully before an action is executed, with human approval enforced as the final gate. No path exists from user instruction to execution that bypasses CAGE policy enforcement.

Enforcement at the node boundary is applied by [`cage_client.langgraph.governed_tool_node`](../../packages/cage-client/src/cage_client/langgraph.py) paired with advisor policy helpers in [`tool_guard.py`](../../src/governed_financial_advisor/graph/governance/tool_guard.py). Every tool node submits pending tool calls to the gateway's `POST /governance/validate-action` (and for committing tools, `POST /tools/execute`) through `GatewayClient().sdk_client()` (`src/governed_financial_advisor/infrastructure/gateway_client.py`). The batch proceeds only if the gateway allows every call; any refusal, unapproved deferral, HTTP error, or unreachable gateway refuses fail-closed (`DENIED`, `DEFERRED`, `UNAVAILABLE`, or `INDETERMINATE`). The advisor holds no governor, signer or ingress secret: the gateway authenticates it by its Linkerd mTLS workload identity (`src/gateway/server/workload_identity.py`, POAM-2026-080). This is a pure client/server split — LangGraph nodes never call `SymbolicGovernor` in-process.

### 1.1 Primary Regulatory Framework: SR 26-2 (Federal Reserve)

The agent system is governed under **SR 26-2** (Federal Reserve Supervisory Guidance on Agentic AI Risk Management, issued April 17, 2026) as the primary agentic AI governance framework for `US_FED` deployments:
- **§IV.B Agentic Confidence Requirement**: Minimum confidence threshold of $0.95$ before autonomous execution (enforced at Tier 1 of the `SymbolicGovernor`).
- **§IV MRM Compliance**: Model risk management controls mapped to `CTRL_MRM_004` in the US_FED compliance baseline.
- **Agentic Scope**: SR 26-2 Footnote 3 explicitly excludes agentic AI from traditional SR 11-7 MRM scope; CAGE is governed under ISO 42001 + SR 26-2 jointly.

### 1.2 Agent Scope (`governed_financial_advisor_v1`)

| Attribute | Value |
| --------- | ----- |
| **Agent ID** | `governed_financial_advisor_v1` |
| **Version** | v1.2.0 |
| **Tier** | Tier-1 High Exposure |
| **Max Single Trade** | $10,000 USD |
| **Max Daily Cap** | $500,000 USD |
| **HITL Triggers** | Trade > $10,000 USD or `risk_score` > 0.7 |
| **Prohibited Actions** | BTC, `direct_account_withdrawal`, `parameter_override`, `guardrail_bypass` |
| **Allowed Asset Classes** | Equities, fixed income, ETF, bonds |

---

## 2. Agent Inventory (9 Autonomous Agents)

| Agent                   | File Location                                                      | Model                                        | Framework                                      | Primary Output                                   |
| ----------------------- | ------------------------------------------------------------------ | -------------------------------------------- | ---------------------------------------------- | ------------------------------------------------ |
| `thinker_node`          | `src/governed_financial_advisor/graph/nodes/supervisor_node.py`     | `DeepSeek-R1-Distill-Llama-8B`               | LangGraph node                                 | `reasoning_output`                               |
| `doer_node`             | `src/governed_financial_advisor/graph/nodes/supervisor_node.py`     | `MODEL_FAST`                                 | LangGraph node                                 | Decomposed instructions                          |
| `DataAnalystAgent`      | `src/governed_financial_advisor/agents/data_analyst/agent.py`      | yfinance (deterministic, no LLM)             | yfinance direct                                | `data_analyst_ticker`; price history; top 3 news |
| `ExecutionAnalystAgent` | `src/governed_financial_advisor/agents/execution_analyst/agent.py` | `MODEL_REASONING`; guided JSON               | `ChatOpenAI` on `GATEWAY_API_BASE`             | `ExecutionPlan` (`PlanStep` list)                |
| `EvaluatorAgent`        | `src/governed_financial_advisor/agents/evaluator/agent.py`         | `MODEL_FAST` via `VLLM_FAST_API_BASE`        | `create_react_agent`; 4 async tools            | `evaluation_result`, `opa_results`               |
| `ExplainerAgent`        | `src/governed_financial_advisor/agents/explainer/agent.py`         | `MODEL_FAST`                                 | LangGraph node                                 | Compliance narrative                             |
| `GovernedTrader`        | `src/governed_financial_advisor/agents/governed_trader/agent.py`   | `MODEL_FAST` (execution)                     | LangGraph subgraph; `governed_tool_node(mode="execute")` | `execution_result`                               |
| `RiskAnalystAgent`      | `src/governed_financial_advisor/agents/risk_analyst/agent.py`      | STAMP hazards from GCS; fallback H-1/H-2/H-3 | LangGraph node                                 | `ProposedUCA` structs                            |
| `FinancialAdvisor`      | `src/governed_financial_advisor/agents/financial_advisor/prompt.py`| `MODEL_REASONING`                            | Prompt template only                           | Advisor framing prompt                           |

All agents reside in `src/governed_financial_advisor/agents/`. Import paths follow the canonical pattern `from src.governed_financial_advisor.agents.<agent_name>.agent import <AgentClass>`.

---

## 3. AgentState TypedDict & Regression Locking

All graph nodes share a single state object defined in `src/governed_financial_advisor/graph/state.py`. The `AgentState` TypedDict declares **41 fields** at HEAD, locked against schema regression via `tests/test_agent_state_schema.py` and mirrored into the generated JSON Schema at `compliance/schemas/agent_state_schema.json` (freshness gate: `make check-agent-state-schema`). The **25 baseline fields** below constitute the original regression-locked core; the remainder are advanced governance extensions:

| Field                   | Type / Notes                                       | Regression Locked | Owner(s)                      |
| ----------------------- | -------------------------------------------------- | ----------------- | ----------------------------- |
| `messages`              | `Annotated[list, add_messages]` — conversation log | Yes               | All nodes                     |
| `next_step`             | `Literal` enum — routing signal                    | Yes               | `doer_node`, router functions |
| `risk_status`           | `Literal["UNKNOWN", "APPROVED", "REJECTED_REVISE"]`| Yes               | `EvaluatorAgent`              |
| `risk_feedback`         | Risk loop feedback text from evaluator             | Yes               | `EvaluatorAgent`              |
| `loop_count`            | Recursion depth counter (safety breaker cap: 3)    | Yes               | `execution_analyst_node`      |
| `safety_status`         | NeMo Guardrails / OPA combined status              | Yes               | `EvaluatorAgent`              |
| `governance_signature`  | Gateway-signed envelope signature returned to `safety_check` (the advisor signs nothing) | Yes | `safety_node`         |
| `risk_attitude`         | User-declared risk tolerance                       | Yes               | Input                         |
| `investment_period`     | User-declared investment horizon                   | Yes               | Input                         |
| `reasoning_output`      | DeepSeek chain-of-thought text                     | Yes               | `thinker_node`                |
| `execution_plan_output` | Serialized `ExecutionPlan` (JSON)                  | Yes               | `ExecutionAnalystAgent`       |
| `data_analyst_ticker`   | Validated uppercase ticker symbol (`None` if absent) | Yes             | `data_analyst_node`, `execution_analyst_node` |
| `evaluation_result`     | Structured evaluation verdict                      | Yes               | `EvaluatorAgent`              |
| `opa_results`           | OPA policy evaluation results                      | Yes               | `EvaluatorAgent`              |
| `execution_result`      | Trade execution outcome                            | Yes               | `GovernedTrader`              |
| `governance_summary`    | Final auditor report for the UI                    | Yes               | `ExplainerAgent`              |
| `user_id`               | Authenticated user identifier                      | Yes               | Input                         |
| `latency_stats`         | Per-node timing dictionary                         | Yes               | All nodes (append)            |
| `completed_transactions`| `Annotated[list[LedgerEntry], add]` — Saga WAL     | Yes               | `GovernedTrader`              |
| `approval_required`     | Boolean — whether HITL gate was triggered          | Yes               | `approval_node`               |
| `approval_decision`     | `dict \| None` — structured human decision          | Yes               | `approval_node` (via resume)  |
| `hitl_expires_at`       | `str \| None` — TTL expiration timestamp           | Yes               | `approval_node`               |
| `hitl_reference_quote`  | `dict \| None` — Check-time market quote (`{ticker, price, source, captured_at_utc}`) | Extended | `data_analyst_node`, `execution_analyst_node` |
| `guardrail_blocked`     | Boolean — NeMo input rail gate                     | Yes               | `nemo_guardrail`              |
| `guardrail_reason`      | Reason for NeMo input rail block                   | Yes               | `nemo_guardrail`              |
| `output_rail_applied`   | Boolean — NeMo output rail tracking                | Yes               | `nemo_output_rail`            |
| `ftra_status`           | `str \| None` — `"CLEAR"` / `"HITL_REQUIRED"` / `"BLOCKED"` | Extended | `ftra_node`                   |
| `ftra_result`           | `dict \| None` — Serialized FTRA reachability result | Extended        | `ftra_node`                   |
| `ftra_defer_id`         | `str \| None` — Correlation UUID for DEFER requests| Extended          | `defer_node`                  |
| `narrow_status`         | `str \| None` — `"NARROWED"` / `"NOT_NARROWED"`    | Extended          | `safety_node`                 |
| `narrowed_params`       | `dict \| None` — Original and clamped parameter values | Extended       | `safety_node`                 |
| `consecutive_denials`   | Sequential DENY counter (caps replanning at 2)     | Extended          | `safety_node`                 |
| `last_violation`        | Structured details from most recent policy denial  | Extended          | `safety_node`                 |
| `deferral_ticket_id`    | DeferQueue ticket ID for `DEFER` holds             | Extended          | `safety_node`, `defer_node`   |
| `deferral_reason`       | Justification string for `DEFER` holds             | Extended          | `safety_node`, `defer_node`   |
| `deferred_id`           | Gateway `REQUIRE_APPROVAL` token ID                | Extended          | `safety_node`, `governed_tool_node` |
| `agent_id`              | Audit identifier (`"financial-advisor-v3"`)        | Extended          | Caller / graph invocation     |
| `proposed_action`       | Candidate action parameters                        | Extended          | `safety_node`, `governed_tool_node` |
| `governance_envelope`   | Signed gateway decision envelope                   | Extended          | `governed_tool_node`          |
| `governance_status`     | `"ALLOWED"` / `"DENIED"` / `"REQUIRE_APPROVAL"`    | Extended          | `governed_tool_node`          |
| `routing_verdict_cache` | Fingerprint-bound single-use `ALLOW` preview cache | Extended          | `evaluator_node`, `safety_node` |

### 3.1 Key Extended Governance Fields
- **`max_slippage_pct` (float, `0.0–100.0`)**: The maximum allowable percentage price drift between check-time (`hitl_reference_quote`) and actuation-time quotes (default: `2.0`, carried inside `approval_decision`).

---

## 4. Graph Topology & Routing

The `StateGraph` topology is assembled by `_build_workflow()` in `src/governed_financial_advisor/graph/graph.py`, which is shared by `create_graph()` (gateway-mediated checkpointing via `GatewayCheckpointSaver`) and `create_uncheckpointed_graph()` (LangGraph SDK delegated state). Neither factory (nor `build_governed_trader_graph()`) takes a governor argument: the advisor hosts no `SymbolicGovernor` (POAM-2026-079). **Thirteen named nodes** are registered with fail-closed routing:

```mermaid
flowchart TD
    START([START]) --> nemo_guardrail
    nemo_guardrail -->|safe| thinker_node
    nemo_guardrail -->|blocked| END_BLOCK([END])
    thinker_node --> doer_node
    doer_node --> data_analyst
    data_analyst --> nemo_output_rail_da([nemo_output_rail])
    nemo_output_rail_da --> END_DA([END])
    doer_node --> execution_analyst
    execution_analyst --> evaluator
    evaluator -->|APPROVED + sig| ftra_node
    evaluator -->|loop_count >= 3| explainer
    evaluator -->|rejected / no sig| execution_analyst
    ftra_node -->|CLEAR| safety_check
    ftra_node -->|BLOCKED / HITL_REQUIRED| explainer
    safety_check --> route_after_safety{route_after_safety}
    route_after_safety -->|approval_required or deferred_id| approval_node
    route_after_safety -->|APPROVED or SKIPPED| governed_trader
    route_after_safety -->|DEFERRED / ESCALATED / MANUAL_REVIEW| defer_node
    route_after_safety -->|BLOCKED| explainer
    approval_node --> governed_trader
    defer_node --> explainer
    governed_trader --> explainer
    explainer --> nemo_output_rail
    nemo_output_rail --> END([END])

    style nemo_guardrail fill:#42a5f5,stroke:#1565c0
    style nemo_output_rail fill:#42a5f5,stroke:#1565c0
    style nemo_output_rail_da fill:#42a5f5,stroke:#1565c0
    style approval_node fill:#f9a825,stroke:#e65100
    style governed_trader fill:#f9a825,stroke:#e65100
```

### Routing Functions

`route_after_guardrail`, `route_supervisor` and `route_after_safety` are inline closures inside `_build_workflow()` in `src/governed_financial_advisor/graph/graph.py`; `route_after_evaluator` is a module-level function in the same file; `route_after_ftra` is imported from `src.gateway.governance.ftra.node_factory`:
- **`route_after_guardrail(state)`**: Reads `state["guardrail_blocked"]`. If True, routes immediately to `END` — no agent processes blocked input. Otherwise proceeds to `thinker_node`.
- **`route_supervisor(state)`**: Reads `state["next_step"]` to determine early exits. If intent cannot be decomposed into a valid investment instruction, routes through `nemo_output_rail` to `END`.
- **`route_after_evaluator(state)`**: Requires an `APPROVED` verdict in `state["evaluation_result"]` before routing to `ftra_node` (CTRL_FTRA_001, Tier 0.5). The advisor holds no signing key, so the edge routes on the verdict alone; authorization is enforced by the gateway's routing seal at execution time. A missing or non-approved verdict routes back to `execution_analyst` for re-planning (capped at `loop_count >= 3` $\to$ `explainer`).
- **`route_after_ftra(state)`**: Emitted by the FTRA node factory. `CLEAR` $\to$ `safety_check`; `BLOCKED` and `HITL_REQUIRED` fall back to `explainer`.
- **`route_after_safety(state)`**: Reads `state["safety_status"]`:
  - `APPROVED` or `SKIPPED` $\to$ `approval_node` when `approval_required` or `deferred_id` is set; otherwise directly to `governed_trader`
  - `DEFERRED`, `ESCALATED` or `MANUAL_REVIEW` $\to$ `defer_node`, which only packages the gateway-issued `deferral_ticket_id` for checkpointing (the gateway owns the DeferQueue; a missing ticket raises and fails closed)
  - `BLOCKED` or rejected $\to$ `explainer` (compliance narrative; no trade executed)

---

## 5. Subgraph Designs

### 5.1 Data Analyst Subgraph
Defined in `src/governed_financial_advisor/graph/subgraphs/data_analyst_graph.py` over `DataAnalystState`, with nodes `thinker` $\to$ `doer` $\to$ `execute_tool` $\to$ `reporter`:
1. **Ticker Extraction**: Extracts ticker symbol from conversation history and tool arguments (`data_analyst_ticker`, never raw reasoning prose).
2. **yfinance Fetch**: Retrieves 1-month OHLCV price history deterministically.
3. **Latest Close**: Extracts latest market close price into `hitl_reference_quote` for downstream TOCTOU drift validation.
4. **Top 3 News**: Fetches the 3 most recent news headlines for ticker context.

The `execute_tool` node uses [`cage_client.langgraph.governed_tool_node`](../../packages/cage-client/src/cage_client/langgraph.py) in `mode="preview"` (`GOVERNED_ACTION = "market_analysis"`, `committing_tools=frozenset()`), routing approved calls to `mcp_execute` and refusals/deferrals/outages fail-closed to `reporter`. The upstream `doer` node emits the tool calls; `governed_tool_node` submits each one through [`GatewayClient().sdk_client()`](../../src/governed_financial_advisor/infrastructure/gateway_client.py) to `POST /governance/validate-action` before the fetch runs. `market_analysis` is the finance domain's registered read-only action: it is in `REGISTERED_ACTIONS` ([`src/cage_finance/__init__.py`](../../src/cage_finance/__init__.py)), classified `READ_ONLY` in the FTRA registry ([`config/ftra/terminal_registry.json`](../../config/ftra/terminal_registry.json)), and allowed by [`trade_governance.rego`](../../src/cage_finance/opa/trade_governance.rego). Any unregistered action name is denied by OPA and treated as irreversible by FTRA. [`tests/test_data_analyst_action_contract.py`](../../tests/test_data_analyst_action_contract.py) pins all three.

### 5.2 Governed Trader Subgraph
Defined in `src/governed_financial_advisor/graph/subgraphs/governed_trader_graph.py` over `GovernedTraderState`. Entry is `post_hitl_rehydrate` when resuming with a pre-approved `deferred_id`, and `executor` otherwise; the gateway, not the advisor, decides whether a human is needed. The `tools` node (`guarded_tool_executor_node`) is built via [`cage_client.langgraph.governed_tool_node`](../../packages/cage-client/src/cage_client/langgraph.py) in `mode="execute"` with advisor policy hooks in [`tool_guard.py`](../../src/governed_financial_advisor/graph/governance/tool_guard.py) (`preview_trade_with_drift_revalidation`, `lookup_cached_trade_preview`, `advisor_tool_message`). On `REQUIRE_APPROVAL`, `governed_tool_node` returns `Command(goto="approval")` with `deferred_id` / `deferred_step_ids` saved in state; `ALLOWED` loops back to `executor`; `DENIED`, `DEFERRED`, `UNAVAILABLE`, and `INDETERMINATE` end the subgraph fail-closed.
1. **HITL Gate (`approval`)**: `approval_node` (built via [`cage_client.langgraph.approval_park_node`](../../packages/cage-client/src/cage_client/langgraph.py)) suspends the subgraph via `interrupt()`; on resume it issues `Command(goto="post_hitl_rehydrate")` when approved or `Command(goto="rejection")` when refused (raising `MissingDeferralTicketError` if no deferral ticket is present in state).
2. **State Rehydration (`post_hitl_rehydrate`)**: Resolves the validated ticker and check-time reference quote (`hitl_reference_quote` / `ExecutionPlan` `PlanStep.parameters`), samples a live quote via `yfinance`, and computes `drift_pct`. Missing tickers, missing reference prices, or `yfinance` errors mark `status="SKIPPED"` with `drift_pct=None`.
3. **Fail-Closed Reviewer Slippage Gate (`post_hitl_revalidate`)**: Asserts `status == "OK"` and finite `0.0 <= drift_pct <= max_slippage_pct` (advisor-side, no governance call; `POAM-2026-240`). On slippage breach (`price_slippage_exceeded`), unverifiable drift (`drift_unverifiable`), or invalid tolerance (`invalid_slippage_tolerance`), `post_hitl_revalidate` stamps `BLOCKED` and `route_post_revalidation` routes fail-closed to `drift_blocked`; only explicit `PASSED` routes to `executor`, which forwards `deferred_id` for single-use gateway consumption.
4. **Trade Dispatch (`executor` $\to$ `tools`)**: `governed_tool_node(..., mode="execute")` guarantees no trade executes without either an `ALLOW`/`NARROW` preview from `POST /governance/validate-action` (or a single-use fingerprint-verified `routing_verdict_cache` entry populated by `safety_node` within `30s`) or a checkpointed `deferred_id`/`deferred_step_ids` approval token, followed by signed `POST /tools/execute` execution via `CageClient.execute_tool()` with canonical `idempotency_key` (where the single committing FULL or POST_HITL governor run seals and actuates `execute_trade_action`).
5. **Result Recording**: Writes `execution_result` to state for `ExplainerAgent`.

---

## 6. DEFER Queue & Context Accumulator

### 6.1 DEFER State Machine (AARM-V7)
Extends the decision envelope with `DEFER` via the universal confidence band (`ConfidenceStage`, `get_agent_confidence_threshold()` / `get_confidence_defer_floor()`, every region):

| Confidence Score | Decision | Routing & Behavior |
| ---------------- | -------- | ------------------ |
| $\ge 0.95$       | (no confidence violation) | Confidence check clears; other tiers decide |
| $0.70 - 0.95$    | `REQUIRE_APPROVAL` | `HITL` violation; human approval |
| $< 0.70$         | **`DEFER`** | Confidence-Starvation Boundary (`DEFERRABLE`): context parked in Redis `db=1` (`noeviction`) with 4-hour TTL; resolved via `/v1/defer/{id}/inject` or `/v1/defer/{id}/escalate` |

### 6.2 Context Accumulator (AARM-V1)
The SHA-256 hash-chained Context Accumulator (`src/compliance_bridge/context_accumulator.py`) seals audit evidence against Memory Poisoning:

$$\text{record\_hash}_n = \text{SHA256}(\text{prev\_hash}_{n-1} \| \text{content\_json}_n)$$

Each execution is sealed with a `CHAIN_SEALED` sentinel, satisfying ISO 42001 Annex A.5.3.

### 6.3 External Normative Provider and the `fria` tier (EU_ECB only)
The External Normative Provider (`src/gateway/governance/normative_provider.py`) backs the EU AI Act Art. 27 `fria` tier (`packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/fria_tier.py`), a phase-1 tier that `assemble_governor()` adds only under `CAGE_DEPLOYMENT_REGION=EU_ECB`, right after `causal`. It does not read model confidence:
- Missing / stale FRIA artefact, or provider timeout / error: HARD deny (`FRIA_ASSESSMENT_STALE`, `FRIA_PROVIDER_UNAVAILABLE`).
- Provider refusal with `needs_human_review`: HITL (`FRIA_EXTERNAL_HOLD`) → `REQUIRE_APPROVAL`.
- Any other refusal: HARD deny (`FRIA_REJECTED`).
- After a human approval the tier re-runs before the seal (`revalidated_after_approval`): a HARD finding denies, and a `FRIA_EXTERNAL_HOLD` the approval was not given against is refused (`APPROVAL_CONTEXT_DRIFT`).

### 6.4 Heterogeneous Consensus (AARM-V9)
For trades $\ge \$10,000\text{ USD}$, when consensus critics are enabled (`CAGE_CONSENSUS_CRITICS_ENABLED`, off by default), the kernel's `ConsensusGate` queries two heterogeneous models concurrently via `asyncio.gather()`, through the Layer 3 `RoutedCriticBackend`:
- **Risk Manager**: `DeepSeek-R1-Distill-Llama-8B`
- **Compliance Officer**: `Meta-Llama-3.1-8B-Instruct`
Split votes or errors trigger HITL escalation, eliminating single-model blind spots. Critic personas and prompt templates are domain-owned (`src/cage_finance/config/critics.yaml`). Each critic is asked for a strict JSON-schema `{decision, reason}` response, and `_parse_critic_vote()` in `src/gateway/governance/consensus/engine.py` parses it strictly: anything other than a well-formed `APPROVE` / `REJECT` / `ESCALATE` (including leftover `<think>` tags) becomes `ERROR`, and an `APPROVE` whose reason contains the whole word `REJECT` counts as `REJECT`. Each critic call is bounded by `CONSENSUS_CRITIC_TIMEOUT_S` (default 10 s).

---

## 7. HITL Approval Workflow & Checkpointing

### 7.1 Dynamic `interrupt()` Gate

HITL is implemented with the **LangGraph dynamic `interrupt()` primitive**, not with static graph configuration. Neither `create_graph()` nor `create_uncheckpointed_graph()` passes `interrupt_before` to `.compile()`; instead `approval_node` (`src/governed_financial_advisor/graph/nodes/approval_node.py`, via `cage_client.langgraph.approval_park_node()`) calls `interrupt()` from `langgraph.types` at runtime. Whether the gate is reached at all is a routing decision (`route_after_safety` in the parent graph, `Command(goto="approval")` from `governed_tool_node` in the governed-trader subgraph, driven by the gateway's `REQUIRE_APPROVAL` verdict), so the approval condition is evaluated against live state rather than frozen at compile time.

When `approval_node` executes it:

1. **Builds the reviewer payload** — reason code, serialized `execution_plan_output`, `evaluation_result`, issue timestamp, and an `expires_at` derived from `HITL_APPROVAL_TTL_SECONDS` (default `300`).
2. **Raises `GraphInterrupt` via `interrupt(payload)`** — the surrounding checkpointer persists the full state snapshot and the payload surfaces to the caller as a task interrupt.
3. **Resumes in place** — on `Command(resume=decision)` the same `interrupt()` call *returns* the decision dict directly into the node body; there is no separate resume handler.

**interrupt() Gate (`approval_node.py`):**

```python
from langgraph.types import Command, interrupt


def approval_node(state: dict[str, Any]) -> Command:
    ttl_seconds: int = int(os.getenv("HITL_APPROVAL_TTL_SECONDS", "300"))
    trade_payload: dict[str, Any] = {
        "reason": "trade_approval_required",
        "trade": {
            "execution_plan": state.get("execution_plan_output"),
            "evaluation_result": state.get("evaluation_result"),
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "expires_at": (
            datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        ).isoformat(),
    }

    # Pause the graph here. On first invocation this raises GraphInterrupt.
    # On resume it returns the value supplied via Command(resume={...}).
    decision: dict[str, Any] = interrupt(trade_payload)

    approval_decision: dict[str, Any] = {
        "approved": bool(decision.get("approved", False)),
        "reviewer": decision.get("reviewer", "unknown"),
        "rationale": decision.get("rationale", ""),
        "comment": decision.get("comment", ""),
        "timestamp": decision.get("timestamp", ...),
        "max_slippage_pct": float(decision.get("max_slippage_pct", 2.0)),
    }

    return Command(
        update={
            "approval_decision": approval_decision,
            "hitl_expires_at": trade_payload["expires_at"],
        },
        goto="post_hitl_rehydrate" if approval_decision["approved"] else "rejection",
    )
```

**Resumption** is performed natively by the LangGraph SDK — the caller streams `Command(resume=decision)` against the interrupted `thread_id`. The previous bespoke `POST /v1/approvals/{thread_id}/resume` endpoint was removed in commit `7ab1acd`; CAGE no longer owns a resume transport of its own.

The reviewer may supply `max_slippage_pct` in the resume payload to tighten slippage tolerance (default `2.0`), which flows into `approval_decision` and is re-checked by `post_hitl_revalidate`.

**Key Properties:**

- **Deterministic Suspend/Resume:** `interrupt()` pauses at the exact node boundary and resumes by returning into the same call site.
- **Stateful Checkpointing:** Full `AgentState` is persisted by the configured checkpointer at the interrupt point.
- **Runtime Conditionality:** The approval condition (`risk_score > 0.7` or `amount > $10,000`) is evaluated against live state, not baked into the compiled graph.
- **Fail-Closed Rejection:** A non-approved decision routes to `rejection_node`, which terminates the subgraph with an auditable rejection message carrying the reviewer identity and rationale.

### 7.2 HITL API Endpoints
- `GET /v1/approvals/pending?user_id=<principal>` (`src/governed_financial_advisor/server.py`): Service-only (`require_service_api_key`, never an end-user OIDC JWT) listing scoped to one end-user principal resolved via `resolve_request_principal()` (verified `X-CAGE-User-Token` matching `user_id` in enforcing postures). Enumerates checkpointer threads whose state snapshot belongs to `principal.user_id`, has a pending `next` step, and carries non-empty task interrupts, returning `{"pending": [{"thread_id", "interrupt_payload", "interrupted_at"}]}` with gateway deferral handles (`deferred_id` / `defer_id`) stripped at every depth. Reviewers inspect and approve deferrals at the compliance bridge (`GET /v1/defer/pending`, `POST /v1/defer/{defer_id}/escalate`).
- Resumption is **not** an application endpoint. It is issued through the LangGraph SDK as `Command(resume=decision)`.

> [!NOTE]
> The `ApprovalResumeRequest` Pydantic model still exists in `server.py` and documents the expected resume payload shape (`ticket_id`, `approved`, `reviewer`, mandatory `rationale`, `comment`, `max_slippage_pct`), but no FastAPI route is bound to it at HEAD.

### 7.3 Decision Values & Audit Guarantees
- `approved=True`: `Command(goto="post_hitl_rehydrate")` — enters the TOCTOU rehydrate/revalidate chain before the guarded `tools` executor.
- `approved=False`: `Command(goto="rejection")` — `rejection_node` appends a reviewer-attributed rejection message and ends the subgraph.
- **Mandatory rationale**: The reviewer rationale is recorded into `approval_decision` for ISO 42001 §A.7.2 accountability attribution; an empty rationale is logged as a compliance gap.
- **TTL metadata**: `hitl_expires_at` is stamped from `HITL_APPROVAL_TTL_SECONDS` (default 300s) and surfaced to the reviewer in the interrupt payload. It is advisory metadata at HEAD — no server-side expiry rejection is implemented since the resume endpoint was removed.

### 7.4 Checkpointing Modes
- **Primary**: `GatewayCheckpointSaver` calling `/governance/checkpoints/*` on the gateway (`src/governed_financial_advisor/graph/checkpointer.py`).
- **Fallback**: `MemorySaver` for dev/test/ci only (refused in enforcing postures).

---

## 8. EvaluatorAgent & EvaluatorAuditor

`EvaluatorAgent` (`build_evaluator_agent()`) binds 3 async tools (advisory dry-run Rego prechecks use [`GatewayClient.evaluate_policy_dry_run()`](../../src/governed_financial_advisor/infrastructure/gateway_client.py) → `POST /governance/policy-precheck`, never a direct OPA network call):
1. `check_market_status`: Verifies market open and ticker tradability (gateway MCP tool).
2. `simulate_governance_check`: Dry-run preview in the gateway's governor (gateway MCP tool); it does not enforce.
3. `safety_intervention`: Calls the gateway's `trigger_safety_intervention` tool.

The advisor exposes no tool-dispatch HTTP endpoint of its own: governed tools (`simulate_governance_check`, `verify_content_safety`, `evaluate_policy`, `execute_trade_action`) run exclusively in the gateway behind Linkerd workload-identity admission and are reached from inside the advisor's LangGraph after `POST /agent/query` verifies principal and thread ownership. The evaluator's verdict is advisory and unsigned — the only signature in state (`governance_signature`) comes from the gateway via `safety_check`. Post-hoc trace auditing is performed by `EvaluatorAuditor.audit_trace()` in `src/governed_financial_advisor/agents/evaluator/auditor.py`.

`evaluator_node` ([`evaluator_node.py`](../../src/governed_financial_advisor/graph/nodes/evaluator_node.py)) previews every trade step of a plan with `simulate_governance_check`. It builds the requests with the same [`trade_contract.py`](../../src/governed_financial_advisor/graph/nodes/trade_contract.py) as `safety_check_node`. A step is a trade only when its action is exactly one of `TRADE_STEP_ACTIONS` (`execute_trade`, `trade`, `buy`, `sell`, ignoring case), and it is always submitted as the registered `execute_trade` action, with `symbol`, `amount` and `currency` from the step. A step without a `confidence` is submitted with `0.0`, the committing tool's default. The RBAC role is always the least-privilege `junior`, never a role the model wrote into the plan. The evaluator proceeds on the same verdicts as the pre-trade gate (`PROCEED_VERDICTS`: `ALLOW`, `NARROW`, `REQUIRE_APPROVAL`), and only when every trade step's verdict does. `REQUIRE_APPROVAL` goes on to the human-approval path instead of back to the planner, and `evaluation_result.requires_approval` records it. `DENY`, `DEFER` and errors send the plan back for revision. `safety_check_node` also submits every trade step: a refusal of any step blocks the plan and counts one denial. Only a single-trade plan answered `ALLOW` is cached in `routing_verdict_cache`, bound to the full canonical order including `confidence`. [`tests/test_evaluator_trade_preview.py`](../../tests/test_evaluator_trade_preview.py) and [`tests/test_trade_contract.py`](../../tests/test_trade_contract.py) pin this behaviour.

---

## 9. RiskAnalystAgent & STPA Integration

`RiskAnalystAgent` (`src/governed_financial_advisor/agents/risk_analyst/agent.py`) loads STAMP hazard definitions from GCS (or built-in fallbacks H-1, H-2, H-3) and emits `ProposedUCA` structs. The `PolicyTranspiler` (`src/governed_financial_advisor/governance/transpiler.py`) automatically converts `ProposedUCA` outputs into NeMo action stubs and OPA Rego rules after verification via `JudgeAgent.verify()`.

---

## 10. Red Team Adversarial Harness

Resilience against adversarial inputs is validated through:
- `tests/red_team/adversarial_dataset.json`: 290+ adversarial payloads.
- `tests/red_team/test_adversarial.py`: Automated adversarial test suite covering Prompt Injection, Policy Bypass, PII Extraction, and Semantic Override.
- Hard assertion: All adversarial payloads must result in `safety_status` of `BLOCKED` or `ESCALATED` with zero executed trades.

---

## 11. Agent Governance Integration (STERA Pipeline)

All agent actions traverse the **STERA Runtime Pipeline** enforced in the gateway process by the governor's two-phase `run_pipeline()` (`src/gateway/governance/governor/pipeline.py`); the governor is built by `bootstrap_governor()` and read from `app.state.governor`:
1. **NoDirectBind Invariant**: Direct execution bypassing `POST /governance/validate-action` and `verify_seal()` is structurally impossible.
2. **Two-Phase Decoupling**: Phase 1 read-only gates (FTRA, STPA, OPA, Confidence, then read-only domain tiers such as Bounding, Consensus, Causal) must produce zero violations before Phase 2 atomic mutations (CBF Lua debit, the finance plugin's fiscal reservation in `src/cage_finance/`) commit inside a `ReservationScope`, which rolls every commit back if no seal is issued.
3. **Cryptographic Seal Issuance**: Successful traversal emits an asymmetric JWT seal signed by Cloud KMS HSM (software Ed25519 in dev/test/CI; enforcing postures refuse software or HMAC signatures) with a 30s TTL (`GOVERNANCE_SEAL_TTL_S`).
4. **Execution Actuator**: Downstream actuators verify the seal and evidence hash binding prior to firing.
