# CAGE Open Interoperability Specification — Developer Preview Spec

> **Version:** 1.1-preview (1.0-preview published `/v1/pause/*` and a `PAUSE` verdict; both were removed — a transient fault is a `DENY` with a refusal receipt)
> **Audience:** External software publishers and integration partners
> **Status:** Developer Preview — subject to change before general availability
> **Distribution:** Cleared for external distribution — sanitized per security review 2026-07-05

---

## Table of Contents

1. [Platform Overview](#1-platform-overview)
2. [Authentication and Security Model](#2-authentication-and-security-model)
3. [Gateway Service — Governed Inference API](#3-gateway-service--governed-inference-api)
4. [Compliance Artifact Service](#4-compliance-artifact-service)
5. [Governed Agentic Workflow Service (Financial Advisory Reference Implementation)](#5-financial-advisory-service)
6. [Real-Time Event Streams](#6-real-time-event-streams)
7. [gRPC Services](#7-grpc-services)
8. [Schema Reference](#8-schema-reference)
9. [Error Reference](#9-error-reference)
10. [Rate Limits and Quotas](#10-rate-limits-and-quotas)
11. [Policy Ingestion (Offline Compilation — Draft HTTP Route Rejected)](#11-policy-ingestion-offline-compilation--draft-http-route-rejected)
12. [Governance Webhook](#12-governance-webhook)
13. [Normative Provider Contract (Outbound)](#13-normative-provider-contract-outbound)

---

## 1. Platform Overview

CAGE (Cybernetic Agent Governance Engine) is a domain-agnostic governed AI platform
that provides policy-enforced, auditable, and compliance-ready AI inference and
high-reliability agentic workflow capabilities for any regulated or
safety-critical industry. The first production vertical is a governed financial
advisory workflow; the governance kernel applies equally to pharmaceutical,
critical infrastructure, and other high-reliability agentic deployments.

### Functional Topology

The platform is composed of three externally addressable services and one gRPC
endpoint, each with a distinct governance responsibility:

| Service | Role |
|---|---|
| **Gateway Service** | Core composition and platform ingestion root layer. Hosts the governed inference pipeline and the MCP tool server. |
| **Compliance Artifact Service** | Compliance posture monitoring, OSCAL artifact export, CSA AARM conformance reporting, and real-time governance event streaming. |
| **Governed Agentic Workflow Service** | Multi-agent orchestration layer for governed agentic workflows, consequential action execution, and human-in-the-loop (HITL) approval workflows. The reference implementation provides governed financial analysis and trade execution; the same orchestration pattern applies to any high-reliability agentic domain. |
| **gRPC Gateway** | Server-streaming and unary gRPC interface for governed LLM responses and tool execution. |

### Governance Pipeline

Every inference request passes through a multi-tier governance pipeline before
reaching the high-throughput inference backend:

1. **Tier-1 keyword scan** — blocks prohibited terms (CBRN and related categories); returns HTTP 403 on breach
2. **Token quota enforcement** — ISO 42001 Annex A.4 compliant atomic counter via distributed cache layer; returns HTTP 429 on breach
3. **AI safety guardrails layer (input)** — verifies input against active safety rails
4. **Governed inference** — forwards to the high-throughput inference backend
5. **AI safety guardrails layer (output)** — strips PII and policy violations from the response before delivery

### Deployment Regions

The platform deploys simultaneously across three regulatory regions, each with
strict data residency requirements:

| Region token | Data residency |
|---|---|
| `US_FED` | United States federal-approved regions |
| `EU_ECB` | `europe-west1` only |
| `APAC_MAS` | `asia-southeast1` only |

The active region is reflected in the `X-CAGE-Deployment-Region` response
header on applicable endpoints.

---

## 2. Authentication and Security Model

CAGE uses three distinct authentication mechanisms, each scoped to a specific
service. All transport must use TLS.

---

### 2.1 Mesh workload identity — Gateway Service

The Gateway Service authenticates callers by Linkerd mTLS workload identity
(POAM-2026-080), not by a request header secret. The Linkerd inbound proxy
sets `l5d-client-id` to the peer identity it verified (or strips the header).
The gateway admits a request only if exactly one such header carries an
identity listed in `CAGE_TRUSTED_CLIENT_IDENTITIES`; otherwise it returns
`403`. `CAGE_TRUSTED_CLIENT_IDENTITIES` is required in every environment and
the gateway always enforces workload identity (`WorkloadIdentityMiddleware`
and `extract_client_identity(scope)`). Only the advisor identity is trusted:

```
cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local
```

**Open paths (no identity):** `GET /health`, `GET /healthz`, `GET /metrics`,
`GET /governance/jwks`, `GET /governance/.well-known/jwks.json` — exact paths
only, no prefixes.

**Every other path requires a trusted identity**, including `/mcp/*`,
`/tools/execute`, `/governance/*` and `/inference/*`. Callers through Agent Gateway / Envoy or a plain ingress have
no trusted identity and are refused.

**Implementation:** [`src/gateway/server/workload_identity.py`](../src/gateway/server/workload_identity.py)

---

### 2.2 Compliance Artifact Service (`compliance-bridge`) — Descriptive Current Posture

Implementation in [`src/compliance_bridge/auth.py`](../src/compliance_bridge/auth.py) and [`src/compliance_bridge/main.py`](../src/compliance_bridge/main.py) currently enforces application-layer authentication on ten routes across three mechanisms:

- **Internal token ([`require_internal_token()`](../src/compliance_bridge/auth.py)):** Constant-time `hmac.compare_digest` check over `X-Cage-Internal-Token` or `Authorization: Bearer <token>` against `CAGE_INTERNAL_TOKEN` or `COMPLIANCE_BRIDGE_INTERNAL_TOKEN` (fails closed by default; unauthenticated dev opt-out requires both `CAGE_ENV` in `("dev", "development")` and `CAGE_ALLOW_DEV_UNAUTHENTICATED=true`). Enforced on `GET /v1/oscal/assessment-results`, `GET /v1/prompts/{name}`, `GET /v1/evidence/verify`, `GET /v1/compliance/region-posture`, and `POST /v1/defer/{defer_id}/inject`, and accepted alongside operator/workload identity by [`require_defer_read_caller()`](../src/compliance_bridge/auth.py) on `GET /v1/defer/pending` and `GET /v1/defer/{defer_id}`.
- **Mesh producer workload identity (`l5d-client-id` from pod-local Linkerd proxy):** Enforced via [`require_infra_event_producer()`](../src/compliance_bridge/auth.py) on `POST /v1/infra/events` and [`require_audit_ingest_producer()`](../src/compliance_bridge/auth.py) on `POST /v1/audit/ingest`. *(Note: `POST /v1/audit/ingest` authenticates via Linkerd mTLS workload identity rather than a Bearer header.)*
- **Human operator identity ([`require_human_operator_identity()`](../src/compliance_bridge/auth.py)):** Enforced on `POST /v1/defer/{defer_id}/escalate` (workload SVIDs rejected with HTTP `403`; W3C WebAuthn assertion mandatory in enforcing postures).

**Header formats (token-gated routes):**
```
Authorization: Bearer <token>
X-Cage-Internal-Token: <token>
```

> **Current unauthenticated read/stream routes (`POAM-2026-320`):** Nine remaining read/SSE route paths (`8` distinct endpoints) documented in Section 4 and Section 6 (`GET /v1/events/stream`, `GET /v1/controls`, `GET /v1/metrics/summary`, `GET /v1/metrics/{control_id}`, `GET /v1/aarm/conformance-report`, and `GET /v1/telemetry/history`, plus `GET /v1/audit/status/{audit_id}`, `GET /v1/compliance/cm6`, and alias `GET /v1/config/cm6`) currently enforce **no** FastAPI application-layer authentication in [`src/compliance_bridge/main.py`](../src/compliance_bridge/main.py). In CAGE's GKE topology they are mediated only by Linkerd L7 `Server`/`AuthorizationPolicy` narrowing (`#1137`); unmeshed or standalone `uvicorn` deployments expose them without app-layer auth until remediated or retired under `POAM-2026-320` (`GET /v1/oscal/assessment-results`, `GET /v1/prompts/{name}`, and `GET /v1/evidence/verify` now enforce `require_internal_token()`, with `GET /v1/config/cm6` and `GET /v1/audit/status/{audit_id}` queued next).

---

### 2.3 `X-API-Key` — Financial Advisory Service

API key validated by the Financial Advisory Service authentication layer.

**Required on:**
- `POST /agent/query`
- `POST /agent/resume`
- `POST /v1/nemo/approve-refinement/{proposal_id}`
- `POST /tools/execute`

**Header format:**
```
X-API-Key: <api-key>
```

---

## 3. Gateway Service — Governed Inference API

The Gateway Service acts as the core composition and platform ingestion root
layer. It is an HTTP/1.1 and HTTP/2 compliant REST service that mounts three
functional sub-applications:

| Mount path | Sub-application |
|---|---|
| `/inference` | Governed Inference Pipeline |
| `/governance` | Governance Middleware |
| `/` (catch-all) | MCP Tool Server |

> **Security note:** Any request to a `/debug/*` path returns HTTP 404 in
> production environments.

---

### 3.1 Health Check

#### `GET /healthz`

Key management service connectivity health check.

**Response 200 OK:**
```json
{
  "status": "healthy",
  "kms_active": true,
  "env": "prod"
}
```

**Response 503 Service Unavailable:** Returned when the key management service
is unreachable.

---

### 3.2 MCP Tool Server Health

#### `GET /health`

MCP Tool Server health probe.

**Response 200 OK:**
```json
{
  "status": "ok",
  "mode": "mcp-tool-server",
  "nemo": "active"
}
```

---

### 3.3 Governed Inference Endpoint

#### `POST /inference/v1/chat/completions`

OpenAI-compatible governed inference endpoint. Every request passes through
the full five-tier governance pipeline described in Section 1 before a
response is returned.

**Required headers:**

| Header | Description |
|---|---|
| `Content-Type` | `application/json` |
| `traceparent` | W3C trace context (recommended) |

**Request body** — Standard OpenAI Chat Completion format:

```json
{
  "model": "string",
  "messages": [{"role": "user|assistant|system", "content": "string"}],
  "temperature": 0.7,
  "stream": false,
  "max_tokens": 1024
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `model` | `string` | Yes | Model identifier |
| `messages` | `array` | Yes | Conversation history |
| `temperature` | `float` | No | Sampling temperature |
| `stream` | `bool` | No | Enable streaming response |
| `max_tokens` | `int` | No | Maximum output tokens |

**Response 200 OK:** Standard OpenAI Chat Completion response object. When
`stream: true`, returns a streaming response using server-sent events in
OpenAI streaming format.

**Response 403 Forbidden** — Tier-1 keyword governance block:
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

**Response 429 Too Many Requests** — Token quota exceeded:
```json
{
  "error": "quota_exceeded",
  "reason": "string",
  "step_count": 12,
  "accumulated_tokens": 4096,
  "session_id": "string"
}
```

See [Section 10](#10-rate-limits-and-quotas) for quota semantics.

---

## 4. Compliance Artifact Service

The Compliance Artifact Service provides compliance posture monitoring, OSCAL
artifact export, CSA AARM conformance reporting, and real-time governance event
streaming. It is an HTTP/1.1 and HTTP/2 compliant REST service.

---

### 4.1 Health Check

#### `GET /health`

**Response 200 OK:**
```json
{
  "status": "ok",
  "service": "compliance-bridge",
  "version": "2.1.0",
  "langfuse_compliance_configured": true,
  "langfuse_app_configured": true,
  "oscal_storage_configured": true,
  "environment": "prod"
}
```

---

### 4.2 Compliance Controls Registry

#### `GET /v1/controls`

List all compliance controls supported by the platform, filtered by the active
deployment region (`CAGE_DEPLOYMENT_REGION`).

**Query parameters:**

| Parameter | Type | Required | Description |
|---|---|---|---|
| `framework` | `string` | No | Filter by framework name (e.g., `ISO_42001`, `US_FED`) |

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

### 4.3 Aggregate Compliance Posture

#### `GET /v1/metrics/summary`

Aggregate compliance posture snapshot across all supported controls.

**Query parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `window_hours` | `int` | `24` | Lookback window in hours |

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

## 5. Financial Advisory Service

The Financial Advisory Service provides a multi-agent orchestration layer for
governed financial analysis, trade execution, and human-in-the-loop (HITL)
approval workflows. It is an HTTP/1.1 and HTTP/2 compliant REST service.

---

### 5.1 Service Root

#### `GET /`

**Response 200 OK:**
```json
{
  "status": "ok",
  "message": "Governed Financial Advisor API"
}
```

---

### 5.2 Health Check

#### `GET /health`

**Response 200 OK:**
```json
{
  "status": "ok",
  "service": "financial-advisor-graph-agent"
}
```

---

### 5.3 Agent Query

#### `POST /agent/query`

Main multi-agent orchestration query. Submits a natural-language prompt to the
governed financial advisor agent graph. Requires `X-API-Key` header.
Request timeout: 240 seconds.

**Required headers:**

| Header | Description |
|---|---|
| `X-API-Key` | Service API key |
| `Content-Type` | `application/json` |

**Request body** — see [`QueryRequest`](#86-queryrequest) schema:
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
  "trace_id": "trace-uuid"
}
```

**Response 202 Accepted:** Returned when the agent graph reaches a
human-in-the-loop (HITL) interrupt. The response body includes
`approval_required: true` along with the interrupt payload. Use
`POST /agent/resume` to continue.

**Response 401 Unauthorized:** Missing or invalid API key.

**Response 403 Forbidden:** Asserted `user_id` disagrees with the verified OIDC
principal, `thread_id` is owned by or reserved for another principal, or an
existing checkpoint has no owner.

**Response 422 Unprocessable Entity:** `user_id` or `thread_id` violates the
constraints in [`QueryRequest`](#86-queryrequest).

**Response 408 Request Timeout:** Agent exceeded the 240-second timeout.

---

### 5.4 HITL Approval — Resume Thread

#### `POST /agent/resume`

Resume a thread paused at a HITL interrupt (`thread_id` supplied in request body). Injects the human approval
decision (`Command(resume=...)`) into the agent graph to continue execution. Requires `X-API-Key`
(replaces legacy `POST /v1/approvals/{thread_id}/resume`).

**Required headers:** `X-API-Key`

**Request body** — see [`ResumeRequest`](#87-resumerequest) schema:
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

**Response 410 Gone:** HITL TTL expired — the thread can no longer be resumed.

---

### 5.5 HITL Approval — List Pending

#### `GET /v1/approvals/pending?user_id=<principal>`

Service-only (`Authorization: Bearer <CAGE_API_KEY>`, paired with verified
`X-CAGE-User-Token` in enforcing postures). Lists the single specified
principal's agent threads currently paused at HITL interrupts awaiting human
review, omitting gateway deferral handles (`deferred_id` / `defer_id`).

**Response 200 OK:**
```json
{
  "pending": [
    {
      "thread_id": "advisor_session_u-001",
      "interrupt_payload": {},
      "interrupted_at": "2026-07-05T01:00:00Z"
    }
  ]
}
```

---

### 5.6 Governance Refinement Pipeline

#### `POST /v1/refinement/trigger`

Submit a governance refinement pipeline run. Triggers the refinement workflow
when compliance metrics breach configured thresholds.

**Request body:**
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

### 5.7 AI Safety Guardrails Refinement — Propose

#### `POST /v1/nemo/propose-refinement`

Stage an AI safety guardrails layer refinement proposal for human review.

**Request body:**
```json
{
  "control_id": "A.9.2",
  "verdict": "TIGHTEN",
  "source": "observability-webhook"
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

### 5.8 AI Safety Guardrails Refinement — Approve

#### `POST /v1/nemo/approve-refinement/{proposal_id}`

Approve or reject a staged AI safety guardrails refinement proposal. Requires
`X-API-Key`.

**Path parameters:**

| Parameter | Description |
|---|---|
| `proposal_id` | Proposal UUID |

**Required headers:** `X-API-Key`

**Request body:**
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

### 5.9 AI Safety Guardrails Refinement — List Pending

#### `GET /v1/nemo/proposals/pending`

List all staged AI safety guardrails refinement proposals awaiting human
review.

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

### 5.10 AI Safety Guardrails Refinement — Legacy Apply

#### `POST /v1/nemo/apply-refinement`

Legacy gated endpoint. In production, routes to the proposal/approval flow
described in Sections 5.7–5.8.

**Request body:** Same as `POST /v1/nemo/propose-refinement`.

---

### 5.11 Observability Webhook Receiver

#### `POST /v1/webhooks/langfuse`

Webhook receiver that triggers the governance refinement pipeline when safety
metrics breach configured thresholds.

**Request body:**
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

### 5.12 Tool Execution

#### `POST /tools/execute`

Execute a named tool with full governance enforcement. For `execute_trade`,
the Gateway Service validates the action and verifies the routing seal before
actuation. The caller must present a trusted mesh workload identity
(see [§2.1](#21-mesh-workload-identity--gateway-service)).

**Required identity:** trusted `l5d-client-id` (set by the Linkerd proxy)

**Request body:**
```json
{
  "tool_name": "execute_trade",
  "params": {
    "symbol": "AAPL",
    "amount": 5000.0,
    "currency": "USD",
    "confidence": 0.91
  }
}
```

The request names no trader. The Gateway Service binds `trader_role` (which
sets the trade's policy limits) and `trader_id` from the caller's verified
workload identity, and drops any value a client sends.

**Supported `tool_name` values:**

| Tool name | Description | Governance |
|---|---|---|
| `check_market_status` | Market data lookup | None |
| `get_market_sentiment` | Sentiment analysis | None |
| `simulate_governance_check` | Dry-run governance simulation; returns a `GovernanceDecision` `verdict` (`ALLOW` iff no violations) | None |
| `trigger_safety_intervention` | Lock system | None |
| `verify_content_safety` | AI safety guardrails content check | None |
| `evaluate_policy` | Policy evaluation engine assessment | None |
| `execute_trade` | Governed trade execution | Full 8-tier pipeline (FTRA + 7 in-pipeline tiers) via Gateway Service |

**Response 200 OK:**
```json
{
  "status": "SUCCESS",
  "output": "string",
  "trace_id": "otel-trace-id"
}
```

---

## 6. Real-Time Event Streams

### 6.1 Governance Event Stream

#### `GET /v1/events/stream`

Server-Sent Events (SSE) stream of real-time governance events from the
Compliance Artifact Service. A heartbeat `ping` event is emitted every 30
seconds to keep the connection alive. The platform supports a maximum of 100
concurrent subscribers.

**SSE event type:** `governance-event`

**Event `data` field** (JSON-encoded):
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

| Field | Type | Description |
|---|---|---|
| `type` | `string` | Event classification |
| `traceId` | `string` | Observability trace identifier |
| `controlId` | `string` | Compliance control identifier |
| `result` | `string` | `PASS` or `FAIL` |
| `safetyRate` | `float` | Safety pass rate at time of event |
| `auditId` | `string` | UUID of the associated audit record |
| `timestamp` | `string` | ISO 8601 UTC timestamp |

**Connection management:**
- Reconnect using the standard SSE `Last-Event-ID` header to resume from the
  last received event.
- The server closes the connection after 100 concurrent subscribers are
  reached; clients should implement exponential back-off on reconnect.

---

## 7. gRPC Services

**Package:** `gateway`
**Service:** `Gateway`

The gRPC Gateway service exposes server-streaming governed LLM responses and
unary tool execution to external gRPC clients.

---

### 7.1 `rpc Chat(ChatRequest) returns (stream ChatResponse)`

Server-streaming RPC. Streams governed LLM response tokens as they are
generated. The full governance pipeline (Section 1) applies before the first
token is streamed.

**`ChatRequest` message fields:**

| Field | Type | Description |
|---|---|---|
| `model` | `string` | Model identifier |
| `messages` | `repeated Message` | Conversation history |
| `temperature` | `float` | Sampling temperature |
| `system_instruction` | `string` | System prompt override |
| `mode` | `string` | Inference mode |
| `guided_json` | `string` | JSON schema for structured output |
| `guided_regex` | `string` | Regex pattern for constrained output |
| `guided_choice` | `repeated string` | Allowed output choices |

**`Message` message fields:**

| Field | Type |
|---|---|
| `role` | `string` |
| `content` | `string` |

**`ChatResponse` message fields (streamed):**

| Field | Type | Description |
|---|---|---|
| `content` | `string` | Token chunk |
| `is_final` | `bool` | `true` on the last chunk |
| `input_tokens` | `int32` | Input token count (final chunk only) |
| `output_tokens` | `int32` | Output token count (final chunk only) |

---

### 7.2 `rpc ExecuteTool(ToolRequest) returns (ToolResponse)`

Unary RPC. Execute a named tool via gRPC with governance enforcement.

**`ToolRequest` message fields:**

| Field | Type | Description |
|---|---|---|
| `tool_name` | `string` | Tool identifier |
| `params_json` | `string` | JSON-encoded parameters |

**`ToolResponse` message fields:**

| Field | Type | Description |
|---|---|---|
| `output` | `string` | Tool output |
| `error` | `string` | Error message if failed |
| `status` | `string` | `SUCCESS` or `ERROR` |

---

### 7.3 `rpc Check(CheckRequest) returns (CheckResponse)` — Agent Gateway Adapter *(Retired in `#304` `05267cf9`)*

> **Removed (`#304`, `05267cf9`):** The Envoy `ext_authz` / GCP Agent Gateway gRPC adapter (`05267cf9^:src/gateway/server/agent_gateway_adapter.py`) and the Cloud Run Terraform target were deleted when CAGE consolidated on GKE + Linkerd mTLS (`POAM-2026-079` / `POAM-2026-080`). The Gateway authenticates callers strictly via pod-local Linkerd mTLS workload identity (`WorkloadIdentityMiddleware`), so requests forwarded through Envoy or Agent Gateway are rejected with `403`. Retained below solely as a historical wire reference.

Previously exposed `envoy.service.auth.v3.Authorization` (`rpc Check(CheckRequest) returns (CheckResponse)`) over mTLS, mapping the four canonical [`GovernanceDecision`](../src/gateway/governance/decisions.py) verdicts (`ALLOW` → `OkHttpResponse` `200`, `DENY` → `403`, `REQUIRE_APPROVAL` → `202` with `thread_id`, `DEFER` → `202` with `decision`/`defer_token`/`classification_reason`) without injecting upstream credentials or leaving routing seals outside the gateway.

---

## 8. Schema Reference

All schemas below are JSON Schema Invariant Payload Definitions — the
canonical wire shapes for request and response bodies across all CAGE services.

---

### 8.1 `ComplianceMetrics`

Returned by `GET /v1/metrics/{control_id}`.

| Field | Type | Required | Description |
|---|---|---|---|
| `control_id` | `string` | Yes | Control identifier |
| `safety_rate` | `float` | No | Pass rate 0.0–1.0 |
| `total_traces` | `integer` | Yes | Total traces in window |
| `blocked_traces` | `integer` | Yes | Blocked/failed traces |
| `passed_traces` | `integer` | Yes | Passed traces |
| `window_hours` | `float` | Yes | Lookback window in hours |
| `last_event_utc` | `string` | Yes | ISO 8601 timestamp of most recent event |
| `evidence_age_seconds` | `float` | Yes | Age of most recent evidence in seconds |
| `startup_grace_active` | `boolean` | Yes | Whether within startup grace period |
| `startup_grace_remaining_hours` | `float` | Yes | Grace period remaining in hours |
| `confabulation_rate` | `float` | No | Confabulation detection rate |
| `confabulation_blocked_traces` | `integer` | Yes | Confabulation-blocked traces |

---

### 8.2 `OscalFinding`

Represents a single OSCAL finding within an Assessment Results document.

| Field | Type | Required | Description |
|---|---|---|---|
| `control_id` | `string` | Yes | Control identifier |
| `result` | `string` | Yes | `PASS`, `FAIL`, `NOT_APPLICABLE`, or `ERROR` |
| `safety_rate` | `float` | No | Pass rate 0.0–1.0 |
| `evidence_age_s` | `float` | No | Evidence age in seconds |
| `finding_id` | `string` | Yes | UUID |
| `remarks` | `string` | No | Human-readable remarks |
| `chain_index` | `integer` | No | Position in the cryptographic hash chain |

---

### 8.3 `TradeOrder`

JSON Schema Invariant Payload Definition for validated trade orders submitted
through the governed trade execution pipeline.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `symbol` | `string` | Yes | 1–5 uppercase letters |
| `amount` | `float` | Yes | Must be > 0 |
| `currency` | `string` | Yes | — |
| `confidence` | `float` | Yes | 0.0–1.0 |
| `side` | `string` | No | — |
| `type` | `string` | No | — |
| `transaction_id` | `string` | Yes | UUID v4 or v5 |
| `trader_id` | `string` | No | Server-bound; never caller input |
| `trader_role` | `string` | No | `"junior"` or `"senior"`; server-bound, never caller input |

`trader_role` and `trader_id` are bound by the Gateway Service from the
caller's verified workload identity (`CAGE_TRADER_ROLE_BINDINGS`, an unbound
identity is `junior`) on every evaluation of a trade. A value in a request is
dropped, so a caller cannot raise its own limits (GHSA-w39v-5v7h-fxg9).

---

### 8.4 `AgentState`

System Protocol Data Contract representing the full agent execution state
within the multi-agent orchestration layer. This is the internal state
propagated across agent nodes; fields are surfaced in API responses where
noted.

| Field | Type | Description |
|---|---|---|
| `messages` | `array` | Conversation history (append-only) |
| `next_step` | `string` | Router target node |
| `risk_status` | `string` | Risk assessment result |
| `risk_feedback` | `string` | Risk analyst feedback |
| `loop_count` | `integer` | Iteration counter |
| `safety_status` | `string` | Safety check result |
| `governance_signature` | `string` | Key management service-backed governance seal |
| `risk_attitude` | `string` | User risk preference |
| `investment_period` | `string` | Investment horizon |
| `reasoning_output` | `string` | Advisor reasoning |
| `execution_plan_output` | `string` | Trader execution plan |
| `data_analyst_ticker` | `string` | Ticker under analysis |
| `evaluation_result` | `string` | Evaluator verdict |
| `opa_results` | `object` | Policy evaluation engine results |
| `execution_result` | `string` | Trade execution result |
| `governance_summary` | `string` | Governance pipeline summary |
| `user_id` | `string` | User identifier |
| `latency_stats` | `object` | Per-node latency measurements |
| `completed_transactions` | `array` of `LedgerEntry` | Immutable append-only ledger |
| `approval_required` | `boolean` | HITL interrupt flag |
| `approval_decision` | `boolean\|null` | Human approval decision |
| `hitl_expires_at` | `string\|null` | HITL TTL timestamp (ISO 8601) |
| `guardrail_blocked` | `boolean` | AI safety guardrails input rail blocked |
| `guardrail_reason` | `string\|null` | Block reason |
| `output_rail_applied` | `boolean` | AI safety guardrails output rail applied |

---

### 8.5 `LedgerEntry`

Immutable transaction ledger entry appended to `AgentState.completed_transactions`.
Entries are never modified after creation.

| Field | Type | Required | Description |
|---|---|---|---|
| `sequence_id` | `string` | Yes | Monotonic sequence identifier |
| `timestamp` | `string` | Yes | ISO 8601 timestamp |
| `uca_ref` | `string` | Yes | STPA Unsafe Control Action reference |
| `action` | `string` | Yes | Action taken |
| `idempotency_key` | `string` | Yes | Deduplication key |
| `status` | `string` | Yes | `PENDING`, `COMPLETED`, `ROLLED_BACK`, or `PARTIAL_FAILURE` |
| `context_data` | `object` | Yes | Arbitrary context payload |

---

### 8.6 `QueryRequest`

Request body for `POST /agent/query`.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `prompt` | `string` | Yes | — |
| `user_id` | `string` | Yes | 1–64 characters matching `^[A-Za-z0-9._:@/-]+$`. Asserted by the caller, not authenticated |
| `thread_id` | `string \| null` | No | 1–128 non-whitespace characters when provided; defaults to a per-principal thread (`advisor_session_<user_id>`). A thread owned by or reserved for another principal is refused with HTTP 403 |

---

### 8.7 `ResumeRequest`

Request body for `POST /agent/resume` (replaces legacy `ApprovalResumeRequest` on removed `POST /v1/approvals/{thread_id}/resume`).

| Field | Type | Required | Constraints |
|---|---|---|---|
| `thread_id` | `string` | Yes | LangGraph thread UUID |
| `user_id` | `string` | Optional | Verified caller principal ID |
| `decision` | `object` | Yes | Decision object (`approved`, `reviewer`, `rationale`, `comment`, `max_slippage_pct`) |

---

## 9. Error Reference

All CAGE services return errors as JSON objects. The following error shapes
and status codes apply across the platform.

---

### 9.1 HTTP 400 Bad Request

Returned when the request body fails schema validation.

```json
{
  "detail": [
    {
      "loc": ["body", "field_name"],
      "msg": "field required",
      "type": "value_error.missing"
    }
  ]
}
```

---

### 9.2 HTTP 401 Unauthorized

Returned when the `X-API-Key` header is missing or invalid.

```json
{
  "detail": "Unauthorized"
}
```

---

### 9.3 HTTP 403 Forbidden — Governance Block

Returned by the Governed Inference endpoint when a Tier-1 keyword governance
rule is triggered.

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

**Sub-type: untrusted workload identity (POAM-2026-080)**

Returned by the Gateway Service (`WorkloadIdentityMiddleware`,
[`workload_identity.py`](../src/gateway/server/workload_identity.py)) when a
request to a non-open path carries no trusted `l5d-client-id` identity.

```
HTTP/1.1 403 Forbidden
Content-Type: application/json
```

```json
{
  "detail": "Forbidden: caller workload identity is not authorized for this route."
}
```

**Sub-type: OIDC validation failure (Phase B / Work Stream E)**

Returned by the Governance Middleware when `CAGE_OIDC_JWKS_URI` is configured
and the `Authorization: Bearer <jwt>` token is invalid or expired.

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token"
Content-Type: application/json

{"error": "invalid_token", "message": "<reason>"}
```

**Sub-type: Agent catalog denial (Phase B / Work Stream F)**

Returned by the ext_authz adapter when the caller is not in the approved agent
catalog or is not authorized to call the requested tool.

```json
{
  "verdict": "DENY",
  "violations": ["caller 'spiffe://...' is not authorized to call tool 'execute_trade'"],
  "tool_name": "execute_trade"
}
```

---

### 9.4 HTTP 404 Not Found

Returned when a path parameter references an unknown resource (e.g., unknown
`control_id`).

```json
{
  "detail": "Not found"
}
```

---

### 9.5 HTTP 408 Request Timeout

Returned by `POST /agent/query` when the agent graph exceeds the 240-second
timeout.

```json
{
  "detail": "Agent timeout"
}
```

---

### 9.6 HTTP 410 Gone

Returned by `POST /agent/resume` when the HITL TTL has
expired and the thread can no longer be resumed.

```json
{
  "detail": "HITL TTL expired"
}
```

---

### 9.7 HTTP 429 Too Many Requests — Quota Exceeded

Returned by the Governed Inference endpoint when the token quota is breached.

```json
{
  "error": "quota_exceeded",
  "reason": "string",
  "step_count": 12,
  "accumulated_tokens": 4096,
  "session_id": "string"
}
```

See [Section 10](#10-rate-limits-and-quotas) for retry guidance.

---

### 9.8 HTTP 500 Internal Server Error

Returned when an unhandled error occurs within the platform.

```json
{
  "detail": "Internal server error"
}
```

Clients should implement exponential back-off with jitter when retrying after
a 500 response.

---

### 9.9 HTTP 503 Service Unavailable

Returned by `GET /healthz` when the key management service is unreachable.

```json
{
  "detail": "KMS unreachable"
}
```

---

## 10. Rate Limits and Quotas

### 10.1 Token Quota — Governed Inference

The Governed Inference endpoint enforces ISO 42001 Annex A.4 compliant token
quotas via an atomic counter in the distributed cache layer.

| Quota dimension | Behaviour on breach |
|---|---|
| Per-session token accumulation | HTTP 429 with `quota_exceeded` body |
| Per-session step count | HTTP 429 with `quota_exceeded` body |

**Retry guidance:** When a 429 is received, inspect the `reason` field in the
response body. Do not retry immediately. Implement exponential back-off
starting at 1 second, doubling up to a maximum of 60 seconds.

**Response fields on 429:**

| Field | Type | Description |
|---|---|---|
| `error` | `string` | Always `"quota_exceeded"` |
| `reason` | `string` | Human-readable reason |
| `step_count` | `integer` | Current step count for the session |
| `accumulated_tokens` | `integer` | Tokens accumulated in the session |
| `session_id` | `string` | Session identifier |

---

### 10.2 SSE Subscriber Limit

The governance event stream (`GET /v1/events/stream`) supports a maximum of
**100 concurrent subscribers**. Connections beyond this limit are rejected.
Clients should implement reconnect logic with exponential back-off.

---

### 10.3 Compliance Metrics Cache

`GET /v1/metrics/{control_id}` results are cached with a **5-minute TTL**.
Clients polling for real-time posture should use the SSE stream
(`GET /v1/events/stream`) instead of polling this endpoint at intervals shorter
than 5 minutes.

---

### 10.4 Agent Query Concurrency

`POST /agent/query` enforces a per-request timeout of **240 seconds**. Clients
should not submit a new query for the same `thread_id` while a prior query is
in flight.

---

### 10.5 ext_authz Callout Rate Limit (Phase B / Work Stream D)

The Agent Gateway Adapter (`grpc://<host>:50051`) enforces a per-client,
per-region callout rate limit to prevent governance pipeline saturation.

| Limit dimension | Default | Behaviour on breach |
|---|---|---|
| Per-client concurrent Check RPCs | 10 | gRPC `RESOURCE_EXHAUSTED` (status 8) |
| Per-region Check RPCs/second | 1000 | gRPC `RESOURCE_EXHAUSTED` (status 8) |
| Body size per CheckRequest | 64KB | `DeniedHttpResponse(403)` fail-closed |

**Retry guidance:** On `RESOURCE_EXHAUSTED`, implement exponential back-off
starting at 100ms, doubling up to a maximum of 5 seconds (respecting the
ext_authz proxy timeout).

**Region guard:** Rate limit counters are per-region and never shared across
`CAGE_DEPLOYMENT_REGION` boundaries (EU_ECB, APAC_MAS, US_FED).

---

## 11. Policy Ingestion (Offline Compilation — Draft HTTP Route Rejected)

CAGE compiles external and native policy specifications (ACS, AAIF, OSCAL, Lula, or native CAGE YAML) **offline** via [`src/gateway/governance/ingress/policy_translator.py`](../src/gateway/governance/ingress/policy_translator.py) and [`src/gateway/governance/stpa_compiler.py`](../src/gateway/governance/stpa_compiler.py) and enforces parity in CI (`stpa-freshness-check`), rather than exposing unauthenticated runtime HTTP policy ingestion (`POST /governance/ingest-policy` was rejected). Runtime clients inspect the active compiled policy digest via `GET /governance/policy-version`.

### 11.1 Offline Compilation Input / Output Shape

```json
{
  "spec": { ... }   // ACS, AAIF, OSCAL, Lula, or native CAGE YAML document
}
```

**Response:**

```json
{
  "policy_version_id": "a1b2c3d4e5f6a7b8",
  "format_detected": "acs | aaif | oscal | lula | cage_yaml",
  "artifacts": {
    "opa_content": "...",
    "nemo_content": "...",
    "python_content": "...",
    "langgraph_content": "..."
  },
  "warnings": [],
  "errors": []
}
```

**Supported formats:**

| Format key | Detection signal | Adapter |
|---|---|---|
| `acs` | `behaviorDeclarations` key present | [`acs_adapter.py`](../src/gateway/governance/ingress/acs_adapter.py) |
| `aaif` | `governedRunLoop` key present | [`aaif_adapter.py`](../src/gateway/governance/ingress/aaif_adapter.py) |
| `oscal` | `oscal-version` key present | [`oscal_adapter.py`](../src/gateway/governance/ingress/oscal_adapter.py) |
| `lula` | `kind: LulaValidation` | [`lula_adapter.py`](../src/gateway/governance/ingress/lula_adapter.py) |
| `cage_yaml` | (fallback) | Direct STPA compiler input |

### 11.2 Get Policy Version

```
GET /governance/policy-version
```

**Response:**

```json
{
  "policy_version_id": "a1b2c3d4e5f6a7b8",
  "active_region": "US_FED",
  "active_hash": "sha256-hex-of-active-registry"
}
```

The `policy_version_id` is a 16-character hex prefix of the SHA-256 hash of the
compiled OPA policy content. It can be used to pin a specific policy version in
`validate_action()` calls.

---

## 12. Governance Webhook

The Governance Webhook API allows Governance Layer endpoints to receive push
notifications when substrate enforcement events occur, without maintaining a
persistent SSE connection.

**Implementation:** [`src/compliance_bridge/governance_webhook.py`](../src/compliance_bridge/governance_webhook.py)

### 12.1 Register Webhook

```
POST /v1/webhooks/register
Content-Type: application/json

{
  "endpoint_url": "https://governance-layer.example.com/cage-events",
  "event_types": ["CBF_VIOLATION", "DEFER_PARKING", "HITL_INTERRUPT", "OPA_DENY"],
  "secret": "<hmac-signing-secret>"
}
```

**Response:**

```json
{
  "webhook_id": "550e8400-e29b-41d4-a716-446655440000",
  "registered_at": "2026-07-18T01:00:00Z"
}
```

**Event types:**

| Event type | Trigger |
|---|---|
| `CBF_VIOLATION` | Control Barrier Function invariant violated |
| `DEFER_PARKING` | Execution context parked in DEFER queue |
| `HITL_INTERRUPT` | Human-in-the-loop escalation triggered |
| `OPA_DENY` | OPA policy evaluation returned DENY |

### 12.2 Deregister Webhook

```
DELETE /v1/webhooks/{webhook_id}
```

**Response:** `204 No Content`

### 12.3 List Webhooks

```
GET /v1/webhooks
```

**Response:**

```json
{
  "webhooks": [
    {
      "webhook_id": "550e8400-e29b-41d4-a716-446655440000",
      "endpoint_url": "https://governance-layer.example.com/cage-events",
      "event_types": ["CBF_VIOLATION", "OPA_DENY"],
      "registered_at": "2026-07-18T01:00:00Z",
      "region": "US_FED"
    }
  ]
}
```

Webhook secrets are never returned in list or get responses.

### 12.4 Webhook Payload Schema

Webhook payloads use the same shape as SSE `governance-event` data, plus `webhook_id`:

```json
{
  "type": "CBF_VIOLATION | DEFER_PARKING | HITL_INTERRUPT | OPA_DENY",
  "traceId": "string",
  "controlId": "A.9.2",
  "result": "FAIL",
  "safetyRate": 0.87,
  "auditId": "uuid",
  "timestamp": "2026-07-18T01:00:00Z",
  "webhook_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

### 12.5 `X-CAGE-Webhook-Signature` Header

Every webhook POST includes an `X-CAGE-Webhook-Signature` header containing the
HMAC-SHA256 signature of the JSON payload body, hex-encoded:

```
X-CAGE-Webhook-Signature: <hex-encoded-hmac-sha256>
```

**Verification (Python example):**

```python
import hashlib, hmac


def verify_signature(payload_bytes: bytes, secret: str, signature: str) -> bool:
    expected = hmac.new(secret.encode(), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
```

Receiving endpoints **must** verify the signature before processing the payload.

### 12.6 Retry Policy

Failed deliveries are retried with exponential backoff:

- Maximum retries: 3
- Base delay: 1 second (doubles each retry: 1s, 2s, 4s)
- Timeout per attempt: 30 seconds
- After all retries exhausted: event is logged and dropped (fire-and-forget)

### 12.7 Region Guard

Cross-region webhook endpoints are rejected with HTTP 422:

| Region | Allowed endpoint geography |
|---|---|
| `EU_ECB` | `europe-west1` only |
| `APAC_MAS` | `asia-southeast1` only |
| `US_FED` | No geographic restriction |

Localhost and private IP ranges are always allowed (for testing).

---

## 13. Normative Provider Contract (Outbound)

Sections 3–12 describe endpoints CAGE **exposes**. This section describes the
contract CAGE **calls** — the outbound HTTP interface an external compliance
vendor must implement to act as a synchronous FRIA gate.

Providers are numbered and anonymized in this repository (`provider_01` …
`provider_09`, `actuator_01` … `actuator_03`) and ship with **no configured live
endpoints** in kernel defaults. All URLs below are placeholders. Adapter sources
live under `src/integrations/{provider}/`; each directory carries a `README.md`
with its own verdict vocabulary.

> **Reference architecture note:** this contract is an illustrative integration
> pattern for adopters to adapt, not a hosted service offered by this
> repository.

**Protocol:** [`NormativeProvider`](../src/gateway/governance/normative_provider.py:273)
— three methods, three endpoints.

| Method | Endpoint (Provider 01 shape) | Returns |
|---|---|---|
| `fetch_baseline(region)` | `GET {base}/legal-baseline/{region}` | `NormativeBaseline` |
| `validate_fria(payload)` | `POST {base}/validate/fria` | `ValidationResult` |
| `submit_evidence(thread_id, hash)` | `GET {base}/evidence-chain/{thread_id}` | `EvidenceSeal` |

**Base URL:** `https://api.example.com/normative` (placeholder)
**Auth:** `Authorization: Bearer <key>`
**Timeout:** 5 seconds (default)

---

### 13.1 `POST /validate/fria` — Synchronous Gate

This call sits on the request hot path. Every 200 response body **must**
carry a top-level `decision` field.

**Valid `decision` values** (matched case-insensitively,
[`provider.py`](../src/integrations/provider_01/provider.py:74)):

| `decision` | `admitted` | Finding code | Severity | CAGE behavior |
|---|---|---|---|---|
| `ALLOW` | `true` | `CONSEQUENCE_TOKEN` | `info` | Admitted; a ConsequenceToken JWS is minted and travels with the execution plan |
| `REFUSE` | `false` | `FLOWSIGNAL_REFUSE` | `blocked` | Hard deny |
| `ESCALATE` | `false` | `FLOWSIGNAL_HOLD` | `review` | Carries `needs_human_review: true`; parks in the `DeferQueue` for human approval rather than hard-denying |

> **`REVIEW` is not valid here.** `PASS` / `REVIEW` / `BLOCKED` is the
> vocabulary of a *different* adapter
> ([`src/integrations/provider_06/adapter.py`](../src/integrations/provider_06/adapter.py:87)).
> An endpoint emitting `REVIEW` on this contract is rejected as unrecognized.
> If your upstream engine returns `REVIEW`, map it to `ESCALATE` before
> responding — both mean "hold for a human", and `ESCALATE` reaches the same
> `DeferQueue` outcome.

**Fail-closed cases.** All produce `admitted: false`:

| Condition | Finding code |
|---|---|
| `decision` field absent | `cage.endpoint_error` |
| `decision` present but unrecognized | `PARSE_ERROR` |
| Non-2xx status, timeout, transport failure | `ENDPOINT_ERROR` |

> **Wire-contract change:** the legacy binary `admitted`/`findings` response
> shape is no longer accepted — `decision` is mandatory, and a response
> lacking it fails closed rather than being admitted. Endpoints emitting
> `decision: "ALLOW"` must additionally emit `authority_record_id`, or the
> `ALLOW` is downgraded to a denial. See **BC-03** and the companion
> `authority_record_id` section in
> [`docs/BREAKING_CHANGES.md`](BREAKING_CHANGES.md).

**Example — `ALLOW`:**

```json
{
  "decision": "ALLOW",
  "authority_record_id": "ar-7f3c9b21",
  "authority_state_version": 14
}
```

`authority_record_id` is **required** whenever `decision` is `ALLOW`. CAGE
mints a ConsequenceToken bound to it before admitting the action; without it
the mint raises, a `CONSEQUENCE_TOKEN_MINT_FAILED` finding is emitted, and
`admitted` is forced back to `false`. This is a distinct failure from a missing
`decision`: the response parses cleanly and says `ALLOW`, but CAGE will not
admit a consequential action it cannot bind to an authority record.
`authority_state_version` is nullable and does not block.

**Example — `ESCALATE`:**

```json
{
  "decision": "ESCALATE",
  "message": "Counterparty jurisdiction requires manual sign-off"
}
```

The optional `message` string is surfaced in the finding. On `REFUSE` and
`ESCALATE` it defaults to a generic string if omitted.

---

## Endpoint Summary

| Service | Method | Path | Auth | Description |
|---|---|---|---|---|
| Gateway Service | `GET` | `/healthz` | None | Key management service connectivity health check |
| Gateway Service | `POST` | `/inference/v1/chat/completions` | Mesh identity | OpenAI-compatible governed LLM inference |
| Gateway Service | `GET` | `/health` | None | MCP tool server health probe |
| Gateway Service | `POST` | `/tools/execute` | Mesh identity | Execute named tool with governance (MCP tool server) |
| Compliance Artifact Service | `GET` | `/health` | None | Service health probe |
| Compliance Artifact Service | `GET` | `/v1/events/stream` | `None` *(planned: auth or retirement under `POAM-2026-320`)* | SSE governance event stream |
| Compliance Artifact Service | `GET` | `/v1/controls` | `None` *(planned: `Bearer` under `POAM-2026-320`)* | List compliance controls registry |
| Compliance Artifact Service | `GET` | `/v1/metrics/summary` | `None` *(planned: `Bearer` under `POAM-2026-320`)* | Aggregate compliance posture snapshot |
| Compliance Artifact Service | `GET` | `/v1/metrics/{control_id}` | `None` *(planned: Lula CLI auth check under `POAM-2026-320`)* | Per-control compliance metrics |
| Compliance Artifact Service | `GET` | `/v1/oscal/assessment-results` | `Bearer` (`CAGE_INTERNAL_TOKEN` or `COMPLIANCE_BRIDGE_INTERNAL_TOKEN` via `Authorization: Bearer` or `X-Cage-Internal-Token`) | OSCAL 1.1.2 Assessment Results export |
| Compliance Artifact Service | `GET` | `/v1/aarm/conformance-report` | `None` *(planned: Lula CLI auth check under `POAM-2026-320`)* | CSA AARM Conformance Report Card |
| Compliance Artifact Service | `GET` | `/v1/telemetry/history` | `None` *(planned: auth or retirement under `POAM-2026-320`)* | Paginated compliance telemetry history |
| Financial Advisory Service | `GET` | `/` | None | Service root |
| Financial Advisory Service | `GET` | `/health` | None | Service health probe |
| Financial Advisory Service | `POST` | `/agent/query` | `Bearer` (`CAGE_API_KEY` or user OIDC JWT) | Main multi-agent orchestration query |
| Financial Advisory Service | `GET` | `/v1/approvals/pending` | `Bearer` (`CAGE_API_KEY` service-only) | List one principal's pending HITL approvals (`?user_id=<id>`) |
| Financial Advisory Service | `POST` | `/v1/refinement/trigger` | `Bearer` (`CAGE_API_KEY` service-only) | Submit governance refinement pipeline run |
| Financial Advisory Service | `POST` | `/v1/webhooks/langfuse` | `Bearer` (`CAGE_API_KEY` service-only) | Observability webhook receiver |
| gRPC Gateway | `rpc` | `Chat` | — | Server-streaming governed LLM responses |
| gRPC Gateway | `rpc` | `ExecuteTool` | — | Unary tool execution via gRPC |

---

*End of CAGE Open Interoperability Specification — Developer Preview Spec v1.0-preview*

