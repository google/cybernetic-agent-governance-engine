# LangGraph Integration Guide

Status of integrating LangGraph applications with the CAGE governance gateway via [`packages/cage-client/`](../../packages/cage-client/).

## Current Surface (`cage-client` `0.6.0`)

- **Preview (`POST /governance/validate-action` via `CageClient.validate_action()` / `CageClient.preview()`):** Evaluates policy and safety tiers in dry-run preview mode (with optional `policy_version_id` pinning and custom headers) and returns a JWKS-verified `GovernanceEnvelope` (or, via `preview()`, a non-raising `PreviewResult` over the five `GovernanceDecision` outcomes: `ALLOWED`, `NARROWED`, `DENIED`, `DEFERRED`, `UNAVAILABLE`). **Preview is preview-only:** it reserves no budget, mints no routing seal, and attests to no side effect. Do not wrap a side-effecting function behind a preview `ALLOW` check.
- **Committing execution (`POST /tools/execute` via `CageClient.execute_tool()` and MCP `/mcp/`):** Committing runs execute on the gateway (`enforce_governance()` / `enforce_approved_governance()` -> single-use routing seal verification -> `ExecutionLedger` idempotency claim/settlement -> `ActuatorRegistry` dispatch) and return a structured `CommitOutcome` (`src/gateway/governance/commit_outcome.py`, parsed client-side by `cage_client.outcomes.CommitOutcome`). `CageClient.execute_tool()` enforces out-of-band `kid` JWKS/PEM signature and binding verification (`tool_name`, `idempotency_key`, `request_hash`) on every `200`, `202`, and `403` response via `enforce_verification_posture()`, rejecting opt-outs in enforcing postures and emitting a `WARNING` log when permitted under `dev`/`test`. Deterministic plan-step keys can be derived with `derive_plan_step_key()` / `derive_idempotency_key()`.
- **LangGraph SDK node factories (`cage_client.langgraph`, `langgraph>=1.0.0`, `langchain-core>=1.0.0`):** The earlier `@cage_guard` node decorator (`a71d6a6b:packages/cage-client/src/cage_client/adapters/langgraph.py`) was removed in `cage-client` `0.5.0` because it gated arbitrary node bodies behind preview-only `validate_action()`, raised exceptions across `DEFER` before LangGraph could checkpoint `deferred_id`, and silently fabricated `"unknown"` principals / `{}` parameters when state keys were absent. Three composable replacement factories live in [`packages/cage-client/src/cage_client/langgraph.py`](../../packages/cage-client/src/cage_client/langgraph.py):
  - `governed_node` — single-action preview or committing mediation over `CageClient.preview()` / `CageClient.execute_tool()` with explicit `principal_extractor` and `action_extractor` and `Command(goto=...)` routing.
  - `approval_park_node` — checkpoints `deferred_id` before invoking `interrupt()`, validates reviewer resume payloads, and routes approved/rejected resumes.
  - `governed_tool_node` — `1..N` batch `AIMessage.tool_calls` mediation with deterministic `derive_plan_step_key()` idempotency keys, stripping of model-supplied `deferred_id` / `approval_token` fields, retryable vs. terminal `ApprovalRedemptionRefusal` handling, and guaranteed `ToolMessage(tool_call_id=...)` pairing on every exit.

## Worked Reference Application (`POAM-2026-251` Migrated)

[`src/governed_financial_advisor/`](../../src/governed_financial_advisor/) runs directly on `cage_client.langgraph` (`governed_tool_node` and `approval_park_node`; [`POAM-2026-251`](../POAM.md) closed `2026-11-26`), verified end-to-end with real LangGraph checkpointing in [`test_advisor_sdk_checkpointer_e2e.py`](../../tests/unit/test_advisor_sdk_checkpointer_e2e.py) (remaining legacy transport cleanup in `gateway_client.py` / `safety_node.py` is tracked under follow-up Issue `#924`):

- **Verified gateway client:** [`gateway_client.py`](../../src/governed_financial_advisor/infrastructure/gateway_client.py) (exposes `CageClient` via `GatewayClient.sdk_client()` from the built `cage-client` wheel).
- **Advisor policy hooks & drift revalidation:** [`tool_guard.py`](../../src/governed_financial_advisor/graph/governance/tool_guard.py) (supplies trade-specific canonical intent extractors, `policy_version_id` drift revalidation, and allowlisted `describe_trade()` formatting to `governed_tool_node`).
- **HITL approval park node:** [`approval_node.py`](../../src/governed_financial_advisor/graph/nodes/approval_node.py) (wraps `cage_client.langgraph.approval_park_node` with `ApprovalDecision` validation after `deferred_id` is durably checkpointed).
- **Governed subgraphs:** [`governed_trader_graph.py`](../../src/governed_financial_advisor/graph/subgraphs/governed_trader_graph.py) and [`data_analyst_graph.py`](../../src/governed_financial_advisor/graph/subgraphs/data_analyst_graph.py) (dispatch committing tool batches through `governed_tool_node`, with `post_hitl_rehydrate` -> `post_hitl_revalidate` TOCTOU revalidation before ticket redemption).

## Related References

- **Client SDK package & verification contract:** [`packages/cage-client/README.md`](../../packages/cage-client/README.md)
- **In-monorepo kernel node factories (domain plugins only):** [`src/gateway/governance/langgraph_harness/`](../../src/gateway/governance/langgraph_harness/)
- **HITL TOCTOU architecture:** [`docs/security/HITL_TOCTOU_REMEDIATION.md`](../security/HITL_TOCTOU_REMEDIATION.md)
- **Local development postures:** [`docs/guides/LOCAL_DEVELOPMENT_POSTURES.md`](LOCAL_DEVELOPMENT_POSTURES.md)
