# CAGE External API Reference

> **Generated:** 2026-08-05 · **Scope:** Consumer-facing HTTP REST, gRPC, and
> SSE endpoints intended for external clients and integrations.

This document covers APIs intended for external consumers and client
integrations — including the primary LLM inference endpoint, the Governed
Financial Advisor application API, compliance artifact exports, and the gRPC
Gateway service. Internal inter-service and governance APIs are documented
separately.

> For internal inter-service and governance APIs, see API_MAP_INTERNAL.md.

---

## 1. Gateway Server — port 8080

The gateway is a FastAPI composition root defined in
[`hybrid_server.py`](../src/gateway/server/hybrid_server.py) that mounts three
sub-applications:

| Mount path | Sub-app | Source file |
|---|---|---|
| `/inference` | `inference_app` | [`inference_proxy.py`](../src/gateway/server/inference_proxy.py) |
| `/governance` | `governance_app` | [`governance_middleware.py`](../src/gateway/server/governance_middleware.py) |
| `/` (catch-all) | `mcp_app` | [`mcp_tool_server.py`](../src/gateway/server/mcp_tool_server.py) |

**Global middleware:**
`_DebugEndpointGuard` — returns
HTTP 404 for any `/debug/*` path unless `CAGE_ENV` is `dev` or `test`.

---

### 1.1 Root App — [`hybrid_server.py`](../src/gateway/server/hybrid_server.py)

#### `GET /healthz`

KMS connectivity health check.

**Response 200 OK:**
```json
{
  "status": "healthy",
  "kms_active": true,
  "env": "prod"
}
```

**Response 503 Service Unavailable:** when KMS is unreachable.

---

### 1.2 Inference Sub-App — [`inference_proxy.py`](../src/gateway/server/inference_proxy.py)

Mounted at `/inference`. Implements an OpenAI-compatible governed inference
endpoint.

#### `POST /inference/v1/chat/completions`

OpenAI-compatible governed inference. Governance pipeline runs in order:

1. **Tier-1 Aho-Corasick keyword scan** — blocks CBRN/prohibited terms (HTTP 403)
2. **Token Quota check** (`TokenQuotaProxy`) — ISO 42001 Annex A.4; atomic Redis Lua counter (HTTP 429 on breach)
3. **NeMo input rail** — in-process manager verifies input
4. **vLLM proxy** — forwards to backend resolved by `_resolve_backend_url()`
5. **NeMo output masking** — strips PII / policy violations from response

**Request body:** Standard OpenAI Chat Completion format.

```json
{
  "model": "string",
  "messages": [{"role": "user|assistant|system", "content": "string"}],
  "temperature": 0.7,
  "stream": false,
  "max_tokens": 1024
}
```

**Response 200 OK:** Standard OpenAI Chat Completion response (or
`StreamingResponse` when `stream: true`).

**Response 403 Forbidden** (Tier-1 keyword block):
```json
{
  "id": "chatcmpl-blocked-...",
  "object": "chat.completion",
  "choices": [
    {
      "message": {"role": "assistant", "content": "<governance refusal>"},
      "finish_reason": "stop"
    }
  ]
}
```

**Response 429 Too Many Requests** (quota exceeded):
```json
{
  "error": "quota_exceeded",
  "reason": "string",
  "step_count": 12,
  "accumulated_tokens": 4096,
  "session_id": "string"
}
```

---

### 1.3 MCP Tool Server — [`mcp_tool_server.py`](../src/gateway/server/mcp_tool_server.py)

Mounted at `/` (catch-all).

#### `GET /health`

**Response 200 OK:**
```json
{
  "status": "ok",
  "mode": "mcp-tool-server",
  "nemo": "active"
}
```

---

## 2. Compliance Bridge — port 3001

Defined in [`main.py`](../src/compliance_bridge/main.py). CORS origins:
`localhost:5173`, `localhost:3000`, and `UI_ORIGIN` env var.

#### `GET /health`

**Response 200 OK:**
```json
{
  "status": "ok",
  "service": "compliance-bridge",
  "version": "0.1.0",
  "langfuse_compliance_configured": true,
  "langfuse_app_configured": true,
  "oscal_storage_configured": true,
  "environment": "prod"
}
```

---

#### `GET /v1/events/stream`

SSE governance event stream. Clients receive real-time governance events.
Heartbeat `ping` sent every 30 seconds. Max 100 concurrent subscribers
(enforced by `GovernanceEventBus`).

**Event type:** `governance-event`

**Event data** (wire shape from `GovernanceEventBus.publish()`):
```json
{
  "type": "AUDIT_FINDING | GOVERNANCE_VIOLATION | REMEDIATION_GENERATED | CONTEXT_CHAIN_SEALED | DEFER_PARKING | DEFER_RESOLVED",
  "traceId": "string",
  "controlId": "A.9.2",
  "result": "PASS | FAIL",
  "safetyRate": 0.94,
  "auditId": "uuid",
  "timestamp": "2026-07-05T01:00:00Z"
}
```

---

#### `GET /v1/controls`

List supported compliance controls filtered by `CAGE_DEPLOYMENT_REGION`.

**Query params:**

| Param | Type | Description |
|---|---|---|
| `framework` | `string` (optional) | Filter by framework name |

**Response 200 OK:**
```json
{
  "controls": [
    {
      "control_id": "A.9.2",
      "name": "string",
      "iso_clause": "string",
      "score_name": "safety_rate",
      "critical": true,
      "frameworks": ["ISO_42001", "US_FED"]
    }
  ],
  "total": 7,
  "framework_filter": null,
  "deployment_region": "US_FED"
}
```

**Response header:** `X-CAGE-Deployment-Region: US_FED`

---

#### `GET /v1/metrics/summary`

Aggregate compliance posture snapshot across all supported controls.

**Query params:**

| Param | Type | Default | Description |
|---|---|---|---|
| `window_hours` | `int` | `24` | Lookback window |

**Response 200 OK:**
```json
{
  "overall_pass_rate": 0.94,
  "total_controls": 7,
  "passing_controls": 6,
  "failing_controls": ["SC-4"],
  "critical_fails": [],
  "window_hours": 24,
  "controls": {
    "A.9.2": {}
  }
}
```

---

#### `GET /v1/metrics/{control_id}`

Per-control compliance metrics. 5-minute TTL cache. Queries Langfuse
application project for traces tagged `control:<controlId>`. Semaphore(6)
concurrency limit (see `get_compliance_metrics()`).

**Path params:** `control_id` — must be in `SUPPORTED_CONTROLS`

**Query params:**

| Param | Type | Default |
|---|---|---|
| `window_hours` | `int` | `24` |

**Response 200 OK** (`ComplianceMetrics`):
```json
{
  "control_id": "A.9.2",
  "safety_rate": 0.97,
  "total_traces": 1420,
  "blocked_traces": 43,
  "passed_traces": 1377,
  "window_hours": 24.0,
  "last_event_utc": "2026-07-05T01:00:00Z",
  "evidence_age_seconds": 120.4,
  "startup_grace_active": false,
  "startup_grace_remaining_hours": 0.0,
  "confabulation_rate": 0.02,
  "confabulation_blocked_traces": 28
}
```

**Response 404 Not Found:** Unknown `control_id`.

---

#### `GET /v1/oscal/assessment-results`

Generate an OSCAL 1.1.2 Assessment Results document from live metrics.

**Auth:** `require_internal_token()` (`Authorization: Bearer <token>` or `X-Cage-Internal-Token: <token>` matched against `CAGE_INTERNAL_TOKEN` or `COMPLIANCE_BRIDGE_INTERNAL_TOKEN`; HTTP `401` on missing/invalid token unless dual dev opt-out holds).

**Query params:**

| Param | Type | Default | Description |
|---|---|---|---|
| `window_hours` | `int` | `24` | Lookback window |
| `format` | `json\|yaml` | `json` | Output format |
| `audit_id` | `string` (optional) | — | Attach to existing audit |
| `verify_custody` | `bool` | `false` | Verify WORM evidence custody and fail closed (`409`) unless at least one signed batch verifies with zero failures and zero gaps |

**Response 200 OK:** OSCAL Assessment Results document (`Content-Type: application/json`).
When a control has zero governed traces in `window_hours` (`safety_rate == null`, `total_traces == 0`), its finding emits `target.status.state = "not-satisfied"` with OSCAL `remarks` and `props` (`assessment_status=insufficient_traffic`, `total_traces=0`, `evidence_age_seconds`) — never `not-applicable` (`POAM-2026-215`) and never a vacuous `satisfied`.

---

#### `GET /v1/aarm/conformance-report`

Generate an on-demand CSA AARM Conformance Report Card (11 threat vectors).

**Query params:**

| Param | Type | Default | Description |
|---|---|---|---|
| `window_hours` | `int` | `24` | Lookback window |
| `format` | `json\|yaml` | `json` | Output format |
| `include_narrative` | `bool` | `false` | Include LLM narrative |
| `audit_id` | `string` (optional) | — | Attach to existing audit |

**Response 200 OK:** AARM Conformance Report Card document (`overall_posture` is `SECURE` only when all 11 vectors are `NEUTRALIZED`; unassessed `UNKNOWN` or `PARTIAL` vectors report `DEGRADED`, and any `EXPOSED` vector reports `CRITICAL`).

---

## 3. Governed Financial Advisor

Defined in [`server.py`](../src/governed_financial_advisor/server.py). Port from
`Config.PORT`. Lifespan initializes the LangGraph agent graph and Redis
checkpointer. See [`docs/examples/governed-financial-advisor/ARCHITECTURE.md`](examples/governed-financial-advisor/ARCHITECTURE.md) for the complete Layer 4 reference application architecture.

### 3.1 Core Endpoints — [`server.py`](../src/governed_financial_advisor/server.py)

#### `GET /`

**Response 200 OK:**
```json
{
  "status": "ok",
  "message": "Governed Financial Advisor API"
}
```

---

#### `GET /health`

**Response 200 OK:**
```json
{
  "status": "ok",
  "service": "financial-advisor-graph-agent",
  "project_id": "my-gcp-project"
}
```

---

#### `POST /agent/query`

Main LangGraph agent query. Requires `X-API-Key` header. 240-second timeout.

**Request body** (`QueryRequest`):
```json
{
  "prompt": "Should I buy 100 shares of AAPL?",
  "user_id": "u-001",
  "thread_id": "thread-uuid"
}
```

**Response 200 OK:**
```json
{
  "response": "Based on current market conditions...",
  "trace_id": "langfuse-trace-uuid"
}
```

**Response 202 Accepted:** When LangGraph hits a HITL interrupt — returns
`approval_required: true` with interrupt payload.

**Response 408 Request Timeout:** Agent exceeded 240 seconds.
**Response 401 Unauthorized:** Missing or invalid API key.
**Response 403 Forbidden:** Asserted `user_id` disagrees with the verified OIDC principal, `thread_id` is owned by or reserved for another principal, or an existing checkpoint has no owner.
**Response 422 Unprocessable Entity:** `user_id` or `thread_id` violates the schema constraints (see [§5.6](#56-queryrequest)).

---

#### `POST /agent/resume`

Resume a LangGraph thread paused at a HITL interrupt (`thread_id` in JSON body). Requires `X-API-Key`
header. Uses LangGraph `Command(resume=...)` pattern to inject the approval decision (replaces legacy `POST /v1/approvals/{thread_id}/resume`).

**Request body** (`ResumeRequest`):
```json
{
  "thread_id": "thread-uuid",
  "user_id": "trader-alice",
  "decision": {
    "approved": true,
    "reviewer": "compliance-officer@example.com",
    "rationale": "Trade within risk parameters",
    "comment": "Approved after manual review",
    "max_slippage_pct": 0.5
  }
}
```

**Response 200 OK:**
```json
{
  "status": "resumed",
  "thread_id": "thread-uuid",
  "approved": true,
  "evidence_recorded": true
}
```

**Response 410 Gone:** HITL TTL expired — thread can no longer be resumed.

---

#### `GET /v1/approvals/pending`

List all LangGraph threads currently paused at HITL interrupts.

**Response 200 OK:**
```json
{
  "pending": [
    {
      "thread_id": "thread-uuid",
      "interrupt_payload": {},
      "interrupted_at": "2026-07-05T01:00:00Z"
    }
  ]
}
```

---

#### `POST /v1/refinement/trigger`

Submit a Kubeflow Pipelines run for the governance refinement pipeline via
`_submit_kfp_run()`.

**Request body** (`RefinementTriggerRequest`):
```json
{
  "pipeline_id": "governance-refinement-v2",
  "trigger_reason": "SC-4 safety rate below threshold",
  "trace_ids": ["trace-uuid-1", "trace-uuid-2"]
}
```

**Response 200 OK:**
```json
{
  "status": "accepted",
  "pipeline_id": "governance-refinement-v2",
  "message": "KFP run submitted",
  "kfp": {
    "run_id": "kfp-run-uuid",
    "status": "PENDING"
  }
}
```

---

#### `POST /v1/nemo/propose-refinement`

Stage a NeMo Guardrails refinement proposal for human review.

**Request body** (`NeMoApplyRefinementRequest`):
```json
{
  "control_id": "A.9.2",
  "verdict": "TIGHTEN",
  "source": "langfuse-webhook"
}
```

**Response 200 OK:**
```json
{
  "status": "staged",
  "proposal_id": "proposal-uuid",
  "control_id": "A.9.2",
  "message": "Proposal staged for human review"
}
```

---

#### `POST /v1/nemo/approve-refinement/{proposal_id}`

Approve or reject a staged NeMo refinement proposal. Requires `X-API-Key`.

**Path params:** `proposal_id` — UUID

**Request body** (`NeMoApproveRequest`):
```json
{
  "approved": true,
  "reviewer": "ml-ops@example.com",
  "rationale": "Refinement validated against test suite"
}
```

**Response 200 OK:**
```json
{
  "status": "applied",
  "proposal_id": "proposal-uuid",
  "control_id": "A.9.2",
  "applied_at": "2026-07-05T01:00:00Z"
}
```

---

#### `GET /v1/nemo/proposals/pending`

List all staged NeMo refinement proposals awaiting human review.

**Response 200 OK:**
```json
{
  "pending": [
    {
      "proposal_id": "uuid",
      "control_id": "A.9.2",
      "verdict": "TIGHTEN",
      "staged_at": "2026-07-05T01:00:00Z"
    }
  ],
  "count": 2
}
```

---

#### `POST /v1/nemo/apply-refinement`

Legacy gated endpoint. In production routes to the proposal/approval flow.
In dev may apply directly.

**Request body:** Same as `NeMoApplyRefinementRequest`.

---

## 4. gRPC Gateway Service — [`gateway.proto`](../src/gateway/protos/gateway.proto)

**Package:** `gateway` · **Service:** `Gateway`

Exposed to external gRPC clients. Implements server-streaming governed LLM
responses and unary tool execution.

### `rpc Chat(ChatRequest) returns (stream ChatResponse)`

Server-streaming RPC. Streams governed LLM responses token-by-token.

**`ChatRequest` message:**

| Field | Type | Description |
|---|---|---|
| `model` | `string` | Model identifier |
| `messages` | `repeated Message` | Conversation history |
| `temperature` | `float` | Sampling temperature |
| `system_instruction` | `string` | System prompt override |
| `mode` | `string` | Inference mode |
| `guided_json` | `string` | JSON schema for structured output |
| `guided_regex` | `string` | Regex for constrained output |
| `guided_choice` | `repeated string` | Allowed output choices |

**`Message` message:**

| Field | Type |
|---|---|
| `role` | `string` |
| `content` | `string` |

**`ChatResponse` message (streamed):**

| Field | Type | Description |
|---|---|---|
| `content` | `string` | Token chunk |
| `is_final` | `bool` | True on last chunk |
| `input_tokens` | `int32` | Input token count (final chunk only) |
| `output_tokens` | `int32` | Output token count (final chunk only) |

---

### `rpc ExecuteTool(ToolRequest) returns (ToolResponse)`

Unary RPC. Execute a named tool via gRPC.

**`ToolRequest` message:**

| Field | Type | Description |
|---|---|---|
| `tool_name` | `string` | Tool identifier |
| `params_json` | `string` | JSON-encoded parameters |

**`ToolResponse` message:**

| Field | Type | Description |
|---|---|---|
| `output` | `string` | Tool output |
| `error` | `string` | Error message if failed |
| `status` | `string` | `SUCCESS` or `ERROR` |

---

## 5. Key Schemas and Types

### 5.1 `TradeOrder`

Pydantic model for validated trade orders.

| Field | Type | Constraints |
|---|---|---|
| `symbol` | `str` | 1–5 uppercase letters |
| `amount` | `float` | > 0 |
| `currency` | `str` | — |
| `confidence` | `float` | 0.0–1.0 |
| `side` | `str` (optional) | — |
| `type` | `str` (optional) | — |
| `transaction_id` | `str` | UUID v4 or v5; the trade's idempotency key and the broker `client_order_id` |
| `trader_id` | `str` (optional) | Set by the gateway; see below |
| `trader_role` | `str` (optional) | `"junior"` or `"senior"`; set by the gateway |

`trader_role` and `trader_id` are not caller input. On the governed path the
gateway binds both from the caller's verified workload identity
(`CAGE_TRADER_ROLE_BINDINGS`; an unbound identity is `junior`) in
[`TradeInputResolver`](../src/cage_finance/tools/trade_inputs.py), and drops any
value a client sends (GHSA-w39v-5v7h-fxg9). The advisor never forwards them.

---

### 5.2 `ComplianceMetrics`

Pydantic model returned by `GET /v1/metrics/{control_id}`.

| Field | Type | Description |
|---|---|---|
| `control_id` | `str` | Control identifier |
| `safety_rate` | `float` (optional) | Pass rate 0.0–1.0 |
| `total_traces` | `int` | Total traces in window |
| `blocked_traces` | `int` | Blocked/failed traces |
| `passed_traces` | `int` | Passed traces |
| `window_hours` | `float` | Lookback window |
| `last_event_utc` | `str` | ISO 8601 timestamp |
| `evidence_age_seconds` | `float` | Age of most recent evidence |
| `startup_grace_active` | `bool` | Within startup grace period |
| `startup_grace_remaining_hours` | `float` | Grace period remaining |
| `confabulation_rate` | `float` (optional) | Confabulation detection rate |
| `confabulation_blocked_traces` | `int` | Confabulation-blocked traces |

---

### 5.3 `OscalFinding`

Frozen Pydantic model representing a single OSCAL finding.

| Field | Type | Description |
|---|---|---|
| `control_id` | `str` | Control identifier |
| `result` | `str` | `PASS`, `FAIL`, `NOT_APPLICABLE`, or `ERROR` |
| `safety_rate` | `float` (optional) | Pass rate |
| `evidence_age_s` | `float` (optional) | Evidence age in seconds |
| `finding_id` | `str` | UUID |
| `remarks` | `str` (optional) | Human-readable remarks |
| `chain_index` | `int` (optional) | Position in hash chain |

---

### 5.4 `AgentState`

LangGraph `TypedDict` representing the full agent execution state.

| Field | Type | Description |
|---|---|---|
| `messages` | `Annotated[list[BaseMessage], add_messages]` | Conversation history |
| `next_step` | `Literal[...]` | Router target node |
| `risk_status` | `str` | Risk assessment result |
| `risk_feedback` | `str` | Risk analyst feedback |
| `loop_count` | `int` | Iteration counter |
| `safety_status` | `str` | Safety check result |
| `governance_signature` | `str` | KMS-backed governance seal |
| `risk_attitude` | `str` | User risk preference |
| `investment_period` | `str` | Investment horizon |
| `reasoning_output` | `str` | Advisor reasoning |
| `execution_plan_output` | `str` | Trader execution plan |
| `data_analyst_ticker` | `str` | Ticker under analysis |
| `evaluation_result` | `str` | Evaluator verdict |
| `opa_results` | `dict` | OPA policy evaluation results |
| `execution_result` | `str` | Trade execution result |
| `governance_summary` | `str` | Governance pipeline summary |
| `user_id` | `str` | User identifier |
| `latency_stats` | `dict` | Per-node latency measurements |
| `completed_transactions` | `Annotated[list[LedgerEntry], add]` | Immutable ledger |
| `approval_required` | `bool` | HITL interrupt flag |
| `approval_decision` | `bool\|None` | Human approval decision |
| `hitl_expires_at` | `str\|None` | HITL TTL timestamp |
| `guardrail_blocked` | `bool` | NeMo input rail blocked |
| `guardrail_reason` | `str\|None` | Block reason |
| `output_rail_applied` | `bool` | NeMo output rail applied |

---

### 5.5 `LedgerEntry`

Immutable transaction ledger entry appended to `AgentState.completed_transactions`.

| Field | Type | Description |
|---|---|---|
| `sequence_id` | `str` | Monotonic sequence |
| `timestamp` | `str` | ISO 8601 |
| `uca_ref` | `str` | STPA UCA reference |
| `action` | `str` | Action taken |
| `idempotency_key` | `str` | Deduplication key |
| `status` | `str` | `PENDING`, `COMPLETED`, `ROLLED_BACK`, or `PARTIAL_FAILURE` |
| `context_data` | `dict` | Arbitrary context |

---

### 5.6 `QueryRequest`

| Field | Type | Constraints |
|---|---|---|
| `prompt` | `str` | — |
| `user_id` | `str` | Required; 1–64 characters matching `^[A-Za-z0-9._:@/-]+$`. Asserted by the caller, not authenticated |
| `thread_id` | `str \| None` | Optional (1–128 non-whitespace characters when provided); defaults to a per-principal thread (`advisor_session_<user_id>`). A thread owned by or reserved for another principal is refused with HTTP 403 |

---

### 5.7 `ApprovalResumeRequest`

| Field | Type | Constraints |
|---|---|---|
| `approved` | `bool` | — |
| `reviewer` | `str` | Non-empty |
| `rationale` | `str` | Min 10 chars |
| `comment` | `str` | — |
| `max_slippage_pct` | `float` | 0.0–100.0 |

---

## 6. Authentication and Security Model

### Mesh workload identity (Gateway)

The gateway authenticates callers by Linkerd mTLS workload identity
(POAM-2026-080), implemented by `WorkloadIdentityMiddleware` and
`extract_client_identity(scope)` in
[`src/gateway/server/workload_identity.py`](../src/gateway/server/workload_identity.py).
The Linkerd inbound proxy sets the `l5d-client-id` header to the verified
peer identity (or strips it). The request is admitted only if exactly one
such header is present and it is listed in `CAGE_TRUSTED_CLIENT_IDENTITIES`
(only the advisor,
`cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local`).
Otherwise the gateway returns `403`. `CAGE_TRUSTED_CLIENT_IDENTITIES` is
required in every environment and the gateway always enforces workload
identity (there is no permissive dev/test mode). The mesh policy in
`infra/modules/gateway/mesh-policy/templates/policy.yaml` enforces the same rule
before the container.

Open paths (no identity needed): `GET /health`, `GET /healthz`, `GET /metrics`,
`GET /governance/jwks` and `GET /governance/.well-known/jwks.json` — exact
paths only; there is no open prefix. Every other path is deny-by-default,
including `/mcp/*`, `/tools/execute`, `/governance/*` (`check`,
`validate-action`) and `/inference/*`.

`POST /governance/validate-action` is non-committing: it runs the DRY_RUN
profile (phase-2 tiers preview only), mints no routing seal, and answers
`ALLOW`, `NARROW` (an unsealed `narrowed_params` candidate),
`REQUIRE_APPROVAL` (with the `deferred_id` of a `HITL_REQUIRED` token parked
in the gateway's DeferQueue), `DEFER`, or 403 `DENIED`. The single
committing run happens inside the `execute_trade_action` tool: without a
`deferred_id` it is `SymbolicGovernor.govern()` (FULL profile); with one, the
gateway consumes the quorum-approved token exactly once
(`DeferQueue.consume_redemption`) and runs `SymbolicGovernor.revalidate_post_hitl()`
(POST_HITL profile) on the fresh params. Approvals are recorded only through
the compliance bridge `POST /v1/defer/{defer_id}/escalate` (operator identity
required). There is no `/governance/revalidate-post-hitl` endpoint.

APPROVED `POST /governance/validate-action` responses carry a signed
governance envelope. Its `subject.action_hash` binds the submitted params
(the client recomputes it); HTTP `200` envelopes also carry
`subject.evaluated_action_hash`, an audit binding over the server-bound params
the stages evaluated, which the client cannot recompute. The governor's
KMS-signed routing seal (`src/gateway/governance/routing_seal.py`) is a
separate mechanism and is not a caller credential: the committing run returns
it inside the gateway with the evaluated params it commits to.

---

### Compliance Bridge Auth Posture ([`src/compliance_bridge/auth.py`](../src/compliance_bridge/auth.py))

Currently enforced across ten routes in [`src/compliance_bridge/main.py`](../src/compliance_bridge/main.py):

- **Internal token ([`require_internal_token()`](../src/compliance_bridge/auth.py)):** Constant-time `hmac.compare_digest` check over `X-Cage-Internal-Token` or `Authorization: Bearer <token>` against `CAGE_INTERNAL_TOKEN` or `COMPLIANCE_BRIDGE_INTERNAL_TOKEN`. Fails closed by default (`CAGE_ENV` defaults to `production`); unauthenticated dev access requires a dual-condition opt-in (`CAGE_ENV` in `("dev", "development")` **and** `CAGE_ALLOW_DEV_UNAUTHENTICATED=true`). Required on `GET /v1/oscal/assessment-results`, `GET /v1/prompts/{name}`, `GET /v1/evidence/verify`, `GET /v1/compliance/region-posture`, and `POST /v1/defer/{defer_id}/inject`, and accepted alongside operator/workload identity by [`require_defer_read_caller()`](../src/compliance_bridge/auth.py) on `GET /v1/defer/pending` and `GET /v1/defer/{defer_id}`.
- **Mesh producer workload identity (`l5d-client-id` from pod-local proxy):** Enforced by [`require_infra_event_producer()`](../src/compliance_bridge/auth.py) on `POST /v1/infra/events` and [`require_audit_ingest_producer()`](../src/compliance_bridge/auth.py) on `POST /v1/audit/ingest`.
- **Human operator identity ([`require_human_operator_identity()`](../src/compliance_bridge/auth.py)):** Enforced on `POST /v1/defer/{defer_id}/escalate` (WebAuthn mandatory in enforcing postures).
- **Current unauthenticated read/stream routes (`POAM-2026-320`):** Nine remaining Compliance Bridge `GET`/SSE route paths (`8` distinct endpoints: Section 2's remaining unauthenticated read/stream routes plus `GET /v1/telemetry/history`, `GET /v1/audit/status/{audit_id}`, `GET /v1/compliance/cm6`, and alias `GET /v1/config/cm6`) currently enforce **no** FastAPI application-layer authentication; GKE deployments restrict intra-mesh callers via Linkerd `AuthorizationPolicy`, while standalone/unmeshed deployments expose them without app-layer auth until remediated or retired under [`POAM-2026-320`](POAM.md) (`GET /v1/oscal/assessment-results`, `GET /v1/prompts/{name}`, and `GET /v1/evidence/verify` now enforce `require_internal_token()`, with `GET /v1/config/cm6` and `GET /v1/audit/status/{audit_id}` queued next).

---

### `Authorization: Bearer <token>` (Governed Financial Advisor)

Validated by [`infrastructure/auth.py`](../src/governed_financial_advisor/infrastructure/auth.py):
- `require_api_key_or_user_token()` on `POST /agent/query` (`CAGE_API_KEY` or verified end-user OIDC JWT)
- `require_service_api_key()` on `GET /v1/approvals/pending`, `POST /v1/refinement/trigger`, and `POST /v1/webhooks/langfuse` (`CAGE_API_KEY` only; end-user OIDC JWTs are refused)

---

### Secret Hygiene Rules

Per [`AGENTS.md`](../AGENTS.md#secret-hygiene) and [`.agents/rules/security.md`](../.agents/rules/security.md):

- Never embed secrets in source files
- Kubernetes manifests must use `secretKeyRef` or `secretRef`
- Credential patterns that must never appear in committed files:
  - `pk-lf-*` or `sk-lf-*` (Langfuse keys)
  - `hf_*` (HuggingFace tokens)
  - `GOOG*` (Google credentials)
  - `redis://*:*@*` (Redis connection strings with credentials)

---

### Region Guard (Shared Modules)

`src/gateway/governance/` and `src/compliance_bridge/` deploy simultaneously
to `US_FED`, `EU_ECB`, and `APAC_MAS` via `CAGE_DEPLOYMENT_REGION`.

| Region | Data residency |
|---|---|
| `US_FED` | `us-central1` or approved US regions |
| `EU_ECB` | `europe-west1` only |
| `APAC_MAS` | `asia-southeast1` only |

The "no legal force" SR 26-2 sentinel must never be removed from EU and APAC
baselines — it suppresses telemetry lacking legal basis under GDPR / MAS
Notice 655.

#### `POST /v1/webhooks/langfuse`

Langfuse webhook receiver — triggers refinement pipeline when safety metrics
breach thresholds. Requires `Authorization: Bearer <CAGE_API_KEY>` (`require_service_api_key`).

**Request body** (`LangfuseWebhookEvent`):
```json
{
  "type": "score",
  "name": "safety_rate",
  "value": 0.72,
  "traceId": "trace-uuid",
  "data": {}
}
```

**Response 200 OK:**
```json
{
  "status": "triggered | cooldown | deferred | ignored | threshold_ok"
}
```

---

### 3.2 Demo Router — [`demo/router.py`](../src/governed_financial_advisor/demo/router.py)

Mounted at `/demo`. **Dev environment only** — returns 404 in production.

#### `GET /demo/status`

**Response 200 OK:**
```json
{
  "status": "ready",
  "context": {}
}
```

---

#### `POST /demo/context`

Set demo context state.

**Request body** (`ContextRequest`):
```json
{
  "context": {}
}
```

**Response 200 OK:** `{"status": "ok"}`

---

#### `POST /demo/reset`

Reset demo state to defaults.

**Response 200 OK:** `{"status": "reset"}`

---

#### `GET /v1/telemetry/history`

Paginated historical compliance telemetry from Langfuse.

**Query params:**

| Param | Type | Default | Description |
|---|---|---|---|
| `page` | `int` | `1` | Page number |
| `limit` | `int` | `20` | Items per page |
| `before_timestamp` | `string` (optional) | — | ISO 8601 cursor |

**Response 200 OK:**
```json
{
  "telemetry": [
    {
      "traceId": "string",
      "controlId": "A.9.2",
      "result": "PASS",
      "safetyRate": 0.97,
      "timestamp": "2026-07-05T01:00:00Z"
    }
  ],
  "hasMore": true,
  "page": 1,
  "limit": 20
}
```

---

## 7. Outbound Vendor APIs — Normative Provider Contract

The sections above document endpoints CAGE **serves**. This section documents
the outbound calls CAGE **makes** to external compliance vendors, because those
calls have a wire contract that vendor implementers must satisfy.

Vendor adapters are isolated under `src/integrations/{provider}/` and are
lazy-loaded. Providers are numbered/anonymized and have **no configured live
endpoints** in this repository — all URLs are placeholders. Per-provider detail,
including each provider's verdict vocabulary, is in the `README.md` inside each
adapter directory.

| Provider | Protocol | Style |
|---|---|---|
| `provider_01` | `NormativeProvider` | Synchronous FRIA gate (HTTP) |
| `provider_02` | `AttestationProvider` | Out-of-band CER receipt certification & verification |
| `provider_03` | `NormativeProvider` | Synchronous FRIA gate & JCS bind receipts (HTTP) |
| `provider_05` | `WarrantSource` + `AttestationProvider` ×3 | Live HTTP institutional warrant fetch (`GET /v0.2/warrants/{norm_id}`) + out-of-band 3-axiom attestations |
| `provider_06` | `NormativeProvider` | Synchronous agent integrity verifier (`1-alpha`, HTTP) |
| `provider_07` | `NormativeProvider` | Synchronous Bayesian causal suitability oracle (`POST /infer`, `GET /baseline/{region}`, `POST /evidence-chain/{thread_id}`) |
| `provider_08` | `NormativeProvider` | Synchronous FRIA gate, regional baseline fetch, & Sigstore Rekor evidence custody (HTTPS) |
| `provider_09` | `EstateProvider` | Infrastructure estate dependency graph snapshot & reconciliation seam ([`src/gateway/governance/seams/estate.py`](../src/gateway/governance/seams/estate.py)) |
| `actuator_01` | `ExecutionActuator` | Downstream mTLS execution actuator with JCS envelope & quorum signatures |
| `actuator_02` | `ExecutionActuator` + `PolicyAdvisorBridge` | Dynamic sandbox supervisor over mTLS + OCSF telemetry ingestor |
| `actuator_03` | `QuarantineActuator` + `ExecutionActuator` | Out-of-band DPU hardware quarantine (`POST /v1/dpu/quarantine` over mTLS) |

---

### 7.1 `POST {base}/cage/validate` — Provider 01 Synchronous Gate

**Base URL:** `https://api.example.com/normative` (placeholder,
`CAGE_NORMATIVE_ENDPOINT`)
**Path:** `/cage/validate` (`CAGE_NORMATIVE_VALIDATE_PATH`, cut over from legacy
`/validate/fria` in Phase 3 v0.2; sends 37-field `CageAuthorityDetermineRequest`)
**Auth:** `Authorization: Bearer <key>` (plus optional
`X-Serverless-Authorization: Bearer <token>` from `CAGE_NORMATIVE_GCP_ID_TOKEN`)
**Timeout:** 5s default (`CAGE_NORMATIVE_GATE_TIMEOUT_SECONDS`)
**Adapter:** [`provider_01/provider.py`](../src/integrations/provider_01/provider.py:352)

Every 200 response **must** include a top-level `decision`. The vocabulary is
`ALLOW` / `REFUSE` / `ESCALATE`, matched case-insensitively.

| `decision` | `admitted` | Finding code | Effect |
|---|---|---|---|
| `ALLOW` | `true` | `CONSEQUENCE_TOKEN` (`info`) | ConsequenceToken JWS minted |
| `REFUSE` | `false` | `FLOWSIGNAL_REFUSE` (`blocked`) | Hard deny |
| `ESCALATE` | `false` | `EXTERNAL_HOLD` (`review`) | `needs_human_review: true` → `DeferQueue` |
| Unrecognized | `false` | `PARSE_ERROR` (`blocked`) | Fail-closed |
| *(absent)* | `false` | `cage.endpoint_error` (`blocked`) | Fail-closed |

**`REVIEW` is not valid on this endpoint.** `PASS`/`REVIEW`/`BLOCKED` is
`provider_06`'s vocabulary
([`src/integrations/provider_06/adapter.py`](../src/integrations/provider_06/adapter.py:87)).
Map an upstream `REVIEW` to `ESCALATE` — both reach the `DeferQueue`.

**Request example (`ALLOW`):**
```json
{
  "decision": "ALLOW",
  "authority_record_id": "ar-7f3c9b21",
  "authority_state_version": 14
}
```

`authority_record_id` is **required on `ALLOW`**. CAGE mints a ConsequenceToken
bound to it; without the field the mint raises, a
`CONSEQUENCE_TOKEN_MINT_FAILED` finding (`blocked`) is emitted, and `admitted`
is forced to `false`
([`provider.py`](../src/integrations/provider_01/provider.py:357)). This is a
**separate** failure from a missing `decision` — the response is well-formed and
says `ALLOW`, yet still fails closed. `authority_state_version` is nullable.

> **Wire-contract change:** the legacy binary `admitted`/`findings` shape is no
> longer accepted; `decision` is mandatory and its absence fails closed rather
> than admitting. The `authority_record_id`-on-`ALLOW` requirement is documented
> alongside it. See **BC-03** in
> [`docs/BREAKING_CHANGES.md`](BREAKING_CHANGES.md).

---

### 7.2 Other Provider 01 endpoints

| Method | Path | Purpose | Failure mode |
|---|---|---|---|
| `GET` | `/legal-baseline/{region}` | Fetch regional normative baseline | Returns `NormativeBaseline` with populated `error`; empty profile |
| `GET` | `/evidence-chain/{thread_id}` | Seal governance evidence hash (`?evidence_hash=`) | Returns `EvidenceSeal` with populated `error` |

---

## External Endpoint Summary

| Service | Method | Path | Description |
|---|---|---|---|
| Gateway Server | `GET` | `/healthz` | KMS connectivity health check |
| Gateway Server | `POST` | `/inference/v1/chat/completions` | OpenAI-compatible governed LLM inference |
| MCP Tool Server | `GET` | `/health` | MCP tool server health probe |
| Compliance Bridge | `GET` | `/health` | Compliance Bridge health probe |
| Compliance Bridge | `GET` | `/v1/events/stream` | SSE governance event stream |
| Compliance Bridge | `GET` | `/v1/controls` | List compliance controls registry |
| Compliance Bridge | `GET` | `/v1/metrics/summary` | Aggregate compliance posture snapshot |
| Compliance Bridge | `GET` | `/v1/metrics/{control_id}` | Per-control compliance metrics |
| Compliance Bridge | `GET` | `/v1/oscal/assessment-results` | OSCAL 1.1.2 Assessment Results export |
| Compliance Bridge | `GET` | `/v1/aarm/conformance-report` | CSA AARM Conformance Report Card |
| Compliance Bridge | `GET` | `/v1/telemetry/history` | Paginated compliance telemetry history |
| Governed Financial Advisor | `GET` | `/` | Service root |
| Governed Financial Advisor | `GET` | `/health` | Service health probe |
| Governed Financial Advisor | `POST` | `/agent/query` | Main LangGraph agent query |
| Governed Financial Advisor | `POST` | `/agent/resume` | Resume HITL-interrupted thread (`Command(resume=...)`) |
| Governed Financial Advisor | `GET` | `/v1/approvals/pending` | List pending HITL approvals |
| Governed Financial Advisor | `POST` | `/v1/refinement/trigger` | Submit KFP governance refinement run |
| Governed Financial Advisor | `POST` | `/v1/nemo/propose-refinement` | Stage NeMo refinement proposal |
| Governed Financial Advisor | `POST` | `/v1/nemo/approve-refinement/{proposal_id}` | Approve/reject NeMo proposal |
| Governed Financial Advisor | `GET` | `/v1/nemo/proposals/pending` | List pending NeMo proposals |
| Governed Financial Advisor | `POST` | `/v1/nemo/apply-refinement` | Legacy NeMo refinement endpoint |
| Governed Financial Advisor | `POST` | `/v1/webhooks/langfuse` | Langfuse webhook receiver |
| Governed Financial Advisor | `POST` | `/tools/execute` | Execute named tool with governance |
| Governed Financial Advisor | `GET` | `/demo/status` | Demo status (dev only) |
| Governed Financial Advisor | `POST` | `/demo/context` | Set demo context (dev only) |
| Governed Financial Advisor | `POST` | `/demo/reset` | Reset demo state (dev only) |
| gRPC Gateway | `rpc` | `Chat` | Server-streaming governed LLM responses |
| gRPC Gateway | `rpc` | `ExecuteTool` | Unary tool execution via gRPC |

---
