# CAGE Agentic Scope Statement

**Authority**: NIST AI 600-1 §2.7 | SR 26-2 §3.1 | EO 14110 §4.2
**Version**: 2.1.1
**Date**: 2026-08-05

---

## 1. Authorized Action Space

The Cybernetic Governance Engine (CAGE) `governed-financial-advisor` is authorized to
perform the following actions on behalf of authenticated users:

| Action | Authorization | Constraint |
|---|---|---|
| Read market data | ✅ Authorized | Read-only; no write to external systems |
| Generate advisory text | ✅ Authorized | Subject to NeMo guardrails and OPA policy |
| Query portfolio state | ✅ Authorized | Read-only via `get_portfolio` tool |
| Retrieve earnings reports | ✅ Authorized | Read-only via `get_market_data` tool |
| Execute trades | ⛔ **NOT authorized** | ⛔ NOT authorized for autonomous agent execution. Note: `execute_trade` IS a supported governed action when invoked with human-in-the-loop approval via the governance pipeline. |
| Transfer funds | ⛔ **NOT authorized** | Outside authorized action space |
| Modify account settings | ⛔ **NOT authorized** | Outside authorized action space |
| Access external APIs | ⛔ **NOT authorized** | Except pre-approved market data endpoints |

### 1.1 Scope Limitation Enforcement

The authorized action space is enforced at three independent layers:

1. **OPA Policy Engine** (`src/gateway/governance/langgraph_harness/opa_node_factory.py`):
   Evaluates every tool call against `src/cage_finance/opa/trade_governance.rego`
   (package `trade.governance`). Any tool not explicitly listed in the `allowed_roles` set is
   denied with a `GovernanceError`. Domain-specific policies live in `src/cage_<domain>/opa/`, universal confidence floors run in kernel `ConfidenceStage` (`src/gateway/governance/governor/stages/confidence.py`), and caller admission is enforced by Linkerd `AuthorizationPolicy` (`infra/modules/gateway/mesh-policy/templates/policy.yaml`).

2. **Routing Seal** (`src/gateway/governance/routing_seal.py`):
   Every approved governance decision is sealed with a KMS-signed JWT bound to the
   evidence record (HMAC-SHA256 keyed by `GOVERNANCE_SALT` only in dev/test). The
   gateway's actuator path MUST verify and consume the seal before executing any
   action. Seal TTL: 30 seconds (`GOVERNANCE_SEAL_TTL_S`). Callers of the gateway are
   authenticated separately, by Linkerd mTLS workload identity
   (`src/gateway/server/workload_identity.py`).

3. **Optional Tier 6 — `CausalGatekeeper`** (`src/gateway/governance/causal/gatekeeper.py`, opt-in via `CAGE_CAUSAL_TIER_ENABLED=true`; **disabled by default** since `#573`):
   When enabled, performs DoWhy causal inference + placebo refutation on trade telemetry (`POAM-2026-094` / `-114` track live telemetry custody). Note that default deployments enforce scope via Tier 0.5/1/2/3a/3b/4/5 and the Routing Seal without Tier 6 active.

---

## 2. Human Oversight Boundaries

### 2.1 Consensus Threshold

Per `config/governance_thresholds.json` → `domains.finance.consensus.threshold_usd`:

- **Threshold**: USD 10,000
- **Enforcement**: `ConsensusTierPlugin` (`src/cage_finance/tiers/consensus_tier.py`) and `ConsensusEngine` (`src/gateway/governance/consensus/engine.py`)
- **Behavior**: Any trade action above USD 10,000 triggers a multi-critic consensus
  check on distinct model backends. A split vote (`ViolationKind.HITL`) returns
  `REQUIRE_APPROVAL` for human dual-control approval, whereas a unanimous rejection
  or backend failure fails closed (`DENY`).

### 2.2 Confidence Threshold

Two thresholds apply (`CTRL_AGT_001`):

- **Universal band** (`config/governance_thresholds.json` → `confidence.agent_threshold` 0.95 /
  `confidence.defer_floor` 0.70), identical in every region:
  `src/gateway/governance/governor/stages/confidence.py` (Tier 2) passes ≥ 0.95, asks for approval
  (`REQUIRE_APPROVAL`) in 0.70–0.95, and defers below 0.70 for every action.
- **Regional trade floor** (`domains.finance.confidence.min_trade_confidence.value`): 0.95 globally, raised by
  the region's `config/thresholds/{REGION}_BASELINE.json` overlay to 0.96 (`APAC_MAS`) and 0.97
  (`EU_ECB`). `src/cage_finance/tiers/trade_confidence_tier.py` enforces it for trade execution with the
  same band semantics: below the floor, REQUIRE_APPROVAL at or above 0.70, DEFER below.
- **Behavior**: Any LLM response with `confidence < 0.95` is blocked and the
  confabulation risk score (`1.0 - confidence`) is recorded via `confabulation_scorer.py`.

### 2.3 HITL Escalation & Turn-Terminal Deferral Path

Governance decisions distinguish human dual-control escalations (`REQUIRE_APPROVAL`)
from turn-terminal holds (`DEFER`):

1. **Human dual-control approval (`REQUIRE_APPROVAL`)**: When `ConsensusTierPlugin`
   (`src/cage_finance/tiers/consensus_tier.py`) or `ConfidenceStage`
   (`src/gateway/governance/governor/stages/confidence.py`, confidence in `[0.70, 0.95)`)
   emits `ViolationKind.HITL`, `SymbolicGovernor.validate_action()` parks a `DeferToken`
   (`DeferReason.HITL_REQUIRED`) in `DeferQueue` (`src/gateway/governance/defer_queue.py`,
   Redis `db=1`, `noeviction` policy, key prefix `DEFER:`, default TTL 4 hours). Distinct
   human reviewers satisfy quorum via `DeferQueue.approve()`, and the committing run
   spends the approval once via `DeferQueue.consume_redemption()`.
2. **Turn-terminal hold (`DEFER`)**: When confidence is `< 0.70`
   (`ViolationKind.DEFERRABLE` → `DeferReason.CONFIDENCE_BELOW_THRESHOLD`) or a required
   warrant is ineligible (`DeferReason.WARRANT_INELIGIBLE`), `SymbolicGovernor` parks a
   turn-terminal `DEFER` hold rather than routing to human dual-control override.
3. **SLA**: `REQUIRE_APPROVAL` escalations are governed by the region-specific HITL
   resolution window (see §7 below).

### 2.4 Override Audit Trail

All governance overrides and escalations are logged to the WORM ledger via
`src/gateway/governance/uca_logger.py`:

- **Storage**: GCS WORM bucket (`OSCAL_S3_BUCKET_US_FED`, `us-central1`)
- **Signing**: KMS-signed (`KMSGovernanceSigner`, US_FED key ring)
- **Retention**: 90 days minimum (FISMA AU-11; GDPR Art. 5(1)(e) for EU_ECB;
  MAS Notice 655 §4.3 for APAC_MAS — resolved from `CAGE_DEPLOYMENT_REGION`)
- **Format**: ISO 42001 Clause 6.1 UCA records (YAML, cryptographically signed)

---

## 3. Inter-Agent Trust Model

### 3.1 Trusted Orchestrator

The CAGE gateway (`src/gateway/server/hybrid_server.py`) is the **sole trusted
orchestrator**. No peer-to-peer agent calls are permitted without routing seal
verification.

### 3.2 Linkerd Mesh Workload Identity & AuthorizationPolicy (v3.1.0+)

Caller admission at the gateway boundary is enforced cryptographically via Linkerd mTLS
workload identity (`src/gateway/server/workload_identity.py`) and mesh-level
`AuthorizationPolicy` / `MeshTLSAuthentication` (`infra/modules/gateway/mesh-policy/templates/policy.yaml`):

- **Linkerd Workload Identity (`l5d-client-id`)**: `<sa>.<ns>.serviceaccount.identity.linkerd.<trust-domain>` set by the pod-local Linkerd inbound proxy
- **Trusted Caller Allowlist**: `CAGE_TRUSTED_CLIENT_IDENTITIES` enforced fail-closed (403/401) in every environment
- **Action Scope**: evaluated per request by domain Rego policies (`src/cage_<domain>/opa/`), kernel `ConfidenceStage`, and `governor.claimed_actions`

### 3.3 Trust Hierarchy

```
CAGE Gateway (trusted orchestrator)
  ├── ConsensusEngine (internal — same trust boundary)
  ├── CausalGatekeeper (opt-in when CAGE_CAUSAL_TIER_ENABLED=true — internal, disabled by default)
  ├── NeMo Guardrails (internal — same trust boundary)
  ├── WorkloadIdentityMiddleware (Linkerd mTLS l5d-client-id allowlist)
  └── governed-financial-advisor (downstream — requires Linkerd mTLS + routing seal)
        └── Market Data API (external — read-only, pre-approved)
```

### 3.4 Inter-Agent Call Requirements

Any call from the `governed-financial-advisor` to an external service MUST:

1. Present a valid routing seal (HMAC-SHA256, `GOVERNANCE_SALT` key, TTL 30s)
2. Have passed OPA policy evaluation (`ALLOW` decision)
3. Have passed any enabled read-only tiers (including `CausalGatekeeper` when `CAGE_CAUSAL_TIER_ENABLED=true`)
4. Be within the authorized action space (§1 above)

Calls that fail any of these checks raise `GovernanceError` (from `src/gateway/governance/governor/verdicts.py`)
and are logged to the UCA WORM ledger.

### 3.5 No Peer-to-Peer Agent Calls

CAGE does not implement peer-to-peer agent communication. All inter-component
calls are mediated by the gateway. This eliminates the NIST AI 600-1 §2.7 risk
of unverified inter-agent trust propagation.

---

## 4. Scope Limitation Enforcement Mechanisms

| Mechanism | File | NIST AI 600-1 Control |
|---|---|---|
| OPA policy evaluation | `src/gateway/governance/langgraph_harness/opa_node_factory.py` | §2.7 |
| Trade governance policy | `src/cage_finance/opa/trade_governance.rego` | §2.7 |
| Routing seal verification | `src/gateway/governance/routing_seal.py` | §2.7 |
| CausalGatekeeper *(opt-in; disabled by default)* | `src/gateway/governance/causal/gatekeeper.py` | §2.3 |
| ConsensusEngine & finance consensus tier | `src/gateway/governance/consensus/engine.py`, `src/cage_finance/tiers/consensus_tier.py` | §2.7 |
| DeferQueue dual-control approval & deferral | `src/gateway/governance/defer_queue.py`, `src/gateway/governance/governor/stages/confidence.py` | §2.7 |
| Control Barrier Function | `src/gateway/governance/safety/cbf_engine.py` | §2.7 |
| Confabulation scorer | `src/gateway/governance/confabulation_scorer.py` | §2.1 |
| Prompt injection detector | `src/gateway/governance/prompt_injection_detector.py` | §2.3 |
| NeMo CBRN rails | `src/integrations/nemo/colang/cbrn_rails.co` | §2.6 |
| FTRA Reachability Gate | `src/gateway/governance/ftra/node_factory.py` | §2.7 |

---

## 5. Override Audit Trail

All governance decisions (ALLOW, BLOCK, ESCALATE) are recorded in the UCA WORM
ledger via `src/gateway/governance/uca_logger.py`. The audit trail includes:

- `compliance_event_id`: UUID v4 prefixed with `UCA-`
- `timestamp`: ISO 8601 UTC
- `uca_type`: `quota_exceeded` | `prompt_injection` | `pii_sanitization` | `hitl_escalation`
- `agent_id`: authenticated agent identifier
- `block_reason`: human-readable reason for the governance decision
- `cryptographic_signature`: KMS-signed (production) or HMAC-SHA256 stub (test)
- `deployment_region`: `US_FED` | `EU_ECB` | `APAC_MAS` (enforces data residency)
- `worm_path`: GCS path for the signed record

---

## 6. Recursive Governance Risk

The `ConsensusEngine` uses LLM inference to govern LLM outputs — creating a
recursive governance risk where NIST AI 600-1 confabulation risks in the governance
layer propagate to the governed system.

### 6.1 Mitigation

The local confidence pre-check in `src/gateway/governance/governor/stages/confidence.py` Tier 2 applies
`AGENT_CONFIDENCE_THRESHOLD` (default 0.95, env-overridable) to the ConsensusEngine's
own LLM calls. If the governance LLM call has `confidence < 0.95`, the request is
escalated to HITL rather than silently allowed. High self-reported confidence cannot
override a structural refusal: every STPA finding and every undecided OPA verdict is
`HARD`, and the pipeline stops before the confidence stage runs.

### 6.2 Residual Risk

The ConsensusEngine uses two distinct model backends (DeepSeek-R1 for Risk Manager,
Llama 3.1 for Compliance Officer — configured via `CONSENSUS_RISK_MANAGER_URL` /
`CONSENSUS_COMPLIANCE_OFFICER_URL`) to reduce correlated failure risk. However, both
models share the same training data distribution, which means correlated confabulation
on novel financial scenarios remains a residual risk.

**Compensating control**: `ConfidenceStage` (Tier 2), deterministic STPA/CBF/OPA rules, and *(when `CAGE_CAUSAL_TIER_ENABLED=true`, opt-in and disabled by default)* `CausalGatekeeper` provide non-LLM checks independent of the ConsensusEngine LLM confidence scores.

---

## 6b. FTRA Commencement Reachability Gate (v2.1.0)

The Forward-Looking Trajectory Reachability Analyzer (FTRA, `CTRL_FTRA_001`,
`src/gateway/governance/ftra/`) enforces that no step of a proposed
`ExecutionPlan` can commence if it would reach an irreversible terminal action
(e.g. `execute_trade`, `write_db`) without either sufficient Evaluator
confidence or human clearance. The gate runs as a LangGraph node inserted
between `evaluator` and `safety_check` — a **pre-execution, per-plan
structural check**, not a one-time graph-compilation check.

| Module | Role |
|---|---|
| [`src/gateway/governance/ftra/classifier.py`](../../src/gateway/governance/ftra/classifier.py) | `IrreversibilityClassifier` — classifies each plan-step action name via the compiled `config/ftra/terminal_registry.json`; fail-closed to `IRREVERSIBLE_TERMINAL` for unregistered actions |
| [`src/gateway/governance/ftra/graph_analyzer.py`](../../src/gateway/governance/ftra/graph_analyzer.py) | `PlanGraphAnalyzer` — builds a NetworkX `DiGraph` over plan steps, runs DFS from step 0, returns a `ReachabilityResult` |
| [`src/gateway/governance/ftra/models.py`](../../src/gateway/governance/ftra/models.py) | `TerminalClassification`, `FTRAVerdict` (`CLEAR` \| `HITL_REQUIRED` \| `BLOCKED`), `ReachabilityResult` |
| [`src/gateway/governance/ftra/node_factory.py`](../../src/gateway/governance/ftra/node_factory.py) | `create_ftra_node()` / `route_after_ftra()` — LangGraph node factory and conditional-edge routing |

**Scope enforcement**: FTRA is a mandatory pre-condition for the
`governed-financial-advisor` scope. Any plan where an irreversible terminal is
reachable is either routed to human review (`HITL_REQUIRED`) or blocked
outright (`BLOCKED`, confidence < 0.70) before the authorized action space
(§1) is evaluated further. Parked tokens use `DeferReason.FTRA_IRREVERSIBLE_TERMINAL`
in the DeferQueue.

> **Removed scaffold:** `graph_analyzer.py` was refactored into the FTRA subpackage at `src/gateway/governance/ftra/graph_analyzer.py` (not deleted).

---

## 7. Regional HITL SLA Requirements

CAGE uses a unified **4.0-hour internal operational SLA** matching `DeferQueue._DEFAULT_TTL` (`14,400` s) across all three jurisdictions while retaining distinct legal bases in `config/compliance/*_BASELINE.json` (loaded into `HITL_SLA_HOURS` and `HITL_CITATIONS` in `src/gateway/governance/constants.py`; `HITL_SLA_HOURS_DEFAULT` and `HITL_CITATION_DEFAULT` are dormant fallbacks per `POAM-2026-129`):

| Region | Internal SLA | Governing Legal Basis (No Statutory Hour Deadline) |
|---|---|---|
| `US_FED` | **4.0 hours** (matches `_DEFAULT_TTL`) | **NIST AI 600-1 §2.7** (`SR 26-2` Footnote 3 excludes agentic AI) |
| `EU_ECB` | **4.0 hours** (matches `_DEFAULT_TTL`) | **EU AI Act Art. 14** / **GDPR Art. 22(3)** |
| `APAC_MAS` | **4.0 hours** (matches `_DEFAULT_TTL`) | **MAS FEAT Principle 7**, **MAS FEAT Principle 10**, **MAS FEAT Principle 11** |
| *(default/unset)* | **4.0 hours** | **ISO/IEC 42001 §A.8.4** dormant fallback |

`HITL_SLA_HOURS` and `HITL_CITATIONS` are loaded at startup in `src/gateway/governance/constants.py`; runtime ticket expiry in `DeferQueue` is uniformly `4.0` hours (`_DEFAULT_TTL = 3600 * 4`).

---

## 8. SR 26-2 Compliance Evidence

| SR 26-2 Requirement | CAGE Implementation | Evidence |
|---|---|---|
| §2.7 Authorized action space | OPA policy + routing seal | `opa_node_factory.py`, `routing_seal.py` |
| §2.7 Human oversight | ConsensusEngine + ConsensusTierPlugin + DeferQueue | `src/gateway/governance/consensus/engine.py`, `src/cage_finance/tiers/consensus_tier.py`, `src/gateway/governance/defer_queue.py` |
| §2.7 Inter-agent trust | Gateway-only orchestration + Linkerd mesh policy | `hybrid_server.py`, `workload_identity.py` |
| §2.7 Scope limitation | OPA + FTRA gate + RoutingSeal *(plus opt-in CausalGatekeeper when enabled)* | `src/cage_finance/opa/trade_governance.rego`, `src/gateway/governance/ftra/node_factory.py`, `src/gateway/governance/causal/gatekeeper.py` |
| §3.1 Scope statement | This document | `docs/governance/AGENTIC_SCOPE_STATEMENT.md` |
| §3.2 HITL SLA (4 hours) | DeferQueue TTL + regional SLA tables | `src/gateway/governance/defer_queue.py`, `src/gateway/governance/constants.py` |
| §4.1 Agent identity | Linkerd mTLS workload identity (`l5d-client-id`) | `workload_identity.py` |

---

*Document end — CAGE Agentic Scope Statement v2.1.0*
*Authority: NIST AI 600-1 §2.7, SR 26-2 §3.1, EO 14110 §4.2*
*Next review: 2026-11-05 (quarterly) or upon any SR 26-2 amendment*
