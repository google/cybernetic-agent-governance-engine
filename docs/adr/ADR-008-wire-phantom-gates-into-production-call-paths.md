# ADR-008: Wire Phantom Gates Into Production Call Paths (Two-Stage Execution Boundaries)

**Status:** Implemented  
**Date:** 2026-09-14  
**Decision Makers:** CAGE Core Architecture Team  
**Supersedes:** N/A  
**Compliance Mapping:** NIST SP 800-53 CA-7, AC-3 | ISO 42001 §A.8.4 | CSA AARM Deferral Service  

---

## Context

Prior to this ADR, CAGE's governance engine evaluated Financial Risk Impact Assessments (FRIA) and immediately authorized action execution in a single atomic phase. This created three critical security vulnerabilities:

1. **Time-of-Check-Time-of-Use (TOCTOU) Gap**: The action payload could be modified between governance evaluation and execution, bypassing policy checks entirely.
2. **Replay Attack Surface**: A valid governance decision could be captured and replayed for a different action without re-validation.
3. **Missing Fail-Closed Path**: When confidence scores fell below the Confidence-Starvation Boundary (0.70), the system lacked a formal deferral mechanism, forcing brittle binary ALLOW/DENY choices on fundamentally ambiguous context.

The CSA AI Agent Risk Matrix (AARM) v1.0 specifies a "Deferral Service" primitive for situational ambiguity. NIST SP 800-53 AC-3 requires cryptographically binding access decisions to the exact resource being accessed. ISO 42001 §A.8.4 mandates formal pause mechanisms when operating conditions change.

---

## Decision

We implement a **two-stage execution boundary** with cryptographic binding and a fail-closed deferral path:

### Phase 1: Governance Decision (FRIA Evaluation)
The [`SymbolicGovernor`](../../src/gateway/governance/governor/governor.py) evaluates the action through domain-specific governance tiers and consensus scoring:

1. **Input**: Action name, parameters, optional result preview
2. **Evaluation**: Execute domain tiers (STPA, CBF, OPA, FRIA, Bounding Contracts)
3. **Confidence Routing**:
   - `confidence >= 0.95` → **ALLOW** (autonomous clearance)
   - `0.70 <= confidence < 0.95` → **MANUAL_REVIEW** (human sign-off via `/v1/approvals/pending`)
   - `confidence < 0.70` → **DEFER** (data-hydration loop via DeferQueue)
   - Hard failures → **DENY** (immediate block)

4. **Output**: If ALLOW, generates a signed **ConsequenceToken** (compact JWS with `act` = SHA-256 digest of JCS-canonicalized action payload, `rec` = evidence record hash, `iat`/`exp` timestamps). If DEFER, parks the decision in DeferQueue and returns `defer_id`.

### Phase 2: Consequence Authorization (ConsequenceGateway)

> **Correction (2026-10-02, POAM-2026-089, decision D2):** `ConsequenceGateway` is the single-use boundary for normative-provider `ConsequenceToken`s and is **not** on the governor ALLOW path; no production caller constructs it (see [CONSEQUENCE_GATEWAY.md](../architecture/CONSEQUENCE_GATEWAY.md)). On the ALLOW path the execution boundary is the routing seal: [`verify_and_consume_seal()`](../../src/gateway/governance/routing_seal.py) verifies the seal and only then atomically consumes its nonce, followed by `ActuatorRegistry` dispatch. The sequence below describes the gateway primitive itself.

The [`ConsequenceGateway`](../../src/gateway/governance/consequence_gateway.py) verifies the consequence authority before execution:

1. **Input**: ConsequenceToken (compact JWS), current action payload
2. **6-Step Verification Sequence**:
   - **Step 1-2**: JWS signature + TTL verification (via [`ConsequenceToken.verify()`](../../src/gateway/governance/consequence_token.py))
   - **Step 3-4**: Recompute SHA-256 digest of JCS-canonicalized action payload; compare to `act` claim (TOCTOU protection)
   - **Step 5**: Atomic single-use consumption via [`ConsequenceAuthorityStore`](../../src/gateway/governance/consequence_authority_store.py) (replay protection)
   - **Step 6**: Emit `EXECUTE` / `HOLD` / `BLOCK` decision

3. **Output**: `ConsequenceEvaluation` with decision and reason code

### Supporting Infrastructure

#### GovernanceEnvelopeBuilder
[`GovernanceEnvelopeBuilder`](../../src/gateway/governance/governance_envelope.py) constructs RFC 8785 JCS-canonicalized, cryptographically signed envelopes for:
- **Compliance Evidence**: Long-term archival with provenance chain
- **Cross-Service Attestation**: Gateway → Actuator trust boundary
- **Audit Trail**: Deterministic hashing for tamper-evident logging

Envelope structure (v2.1):
```json
{
  "envelope_version": "2.1",
  "envelope_type": "cage_governance_decision",
  "issued_at": "2026-09-14T00:00:00.000Z",
  "expires_at": "2026-09-14T00:00:30.000Z",
  "issuer": {
    "service": "cage-gateway",
    "instance_id": "gke-cluster-abc123",
    "region": "us-central1"
  },
  "subject": {
    "action": "execute_trade",
    "action_hash": "sha256:...",
    "evaluated_action_hash": "sha256:...",
    "record_hash": "sha256:...",
    "agent_id": "advisor-prod-v3"
  },
  "governance_context": {
    "policy_version": "sha256:...",
    "tiers_passed": ["stpa", "cbf", "opa", "consensus"],
    "deployment_region": "US_FED",
    "controls_satisfied": ["CTRL_OPA_001", "CTRL_CBF_002"]
  },
  "payload": { ... },
  "signature": {
    "algorithm": "ES256",
    "kid": "...",
    "value": "base64url(...)"
  }
}
```

> **Update (`EP-1`):** Dry-run preview envelopes emitted by `POST /governance/validate-action` (`GovernanceEnvelope` v3.0) no longer declare `subject.record_hash` or `governance_context.controls_satisfied` because dry-run previews neither append an evidence-chain record nor compute satisfied control IDs. Committing runs bind `record_hash` on the routing seal and `ExecutionGrant`.

> **Update (`SE-03`, 2026-11-20):** HTTP `200` validate-action envelopes also carry `subject.evaluated_action_hash`, an audit binding over the server-bound params the stages evaluated, beside the client-verifiable request binding `subject.action_hash` (see [Envelope Subject Bindings](#envelope-subject-bindings)). HTTP `403` refusal envelopes do not carry it.

#### DeferQueue Fail-Closed Path
[`DeferQueue`](../../src/gateway/governance/defer_queue.py) provides a Redis-backed (db=1, `noeviction` maxmemory policy) state machine for parking ambiguous decisions:

**Data Structures**:
- `DEFER:{defer_id}` — Redis Hash containing full `DeferToken` JSON
- `DEFER:expiry_index` — Redis ZSet with `member=defer_id, score=expiry_unix_ts`

**Resolution Paths**:
1. **Human-in-the-loop escalation**: `POST /v1/defer/{defer_id}/escalate` — dual-approval step-up with operator URN tracking
2. **Automated data injection**: `POST /v1/defer/{defer_id}/inject` — confidence re-evaluation after context enrichment
3. **Status polling**: `GET /v1/defer/{defer_id}` — client-side status check (PARKED, PARTIALLY_APPROVED, RESOLVED)
4. **Batch listing**: `GET /v1/defer/pending` — list all pending tokens with pagination

**Confidence-Starvation Boundary** (UCA-7 in [`ontology.py`](../../src/gateway/governance/ontology.py)):
```
confidence >= 0.95        → ALLOW (autonomous clearance)
0.70 <= confidence < 0.95 → MANUAL_REVIEW (human sign-off)
confidence < 0.70         → DEFER (data-hydration, NOT human triage)
```

**TTL Defaults**:
- Standard deferral: 4 hours (`_DEFAULT_TTL = 3600 * 4`)
- External validation hold: 5 minutes (`_DEFAULT_HOLD_TTL = 300`)

### Committing Runs Seal What They Evaluate

> **Added 2026-11-20 (revision 1.1).** Committing runs sealed and evidenced the caller's pre-binding params instead of the params the stages evaluated. On the ALLOW path the routing seal is the execution boundary, so it must commit to exactly what the stages evaluated, and the caller must actuate exactly what was sealed.

The committing runs are [`SymbolicGovernor.govern()`](../../src/gateway/governance/governor/governor.py) (`FULL` profile) and [`SymbolicGovernor.revalidate_post_hitl()`](../../src/gateway/governance/governor/governor.py) (`POST_HITL` profile, after a human approval). Each run:

1. **Binds server inputs exactly once.** The run snapshots the caller's params and binds the action's server inputs into the snapshot once, through [`bind_server_inputs()`](../../src/gateway/governance/governor/server_inputs.py): caller values for server-owned keys (for a trade: quote age, drawdown, portfolio NAV, the trader's role and id) are dropped and resolved server-side. The result is the run's **evaluated params**. Callers do not bind before governance, and the run makes no second server-input lookup.
2. **Seals exactly the params the stages evaluated.** Every stage evaluates its own copy of the evaluated params, and [`run_sealed()`](../../src/gateway/governance/governor/sealing.py) seals the same params: the seal's `action_hash` and the `params_hash` of the hash-chained `GOVERNANCE_DECISION` record ([`generate_seal_with_evidence()`](../../src/gateway/governance/routing_seal.py)) commit to them. A NARROW seals the clamped params with their server inputs re-bound, which is what its re-run evaluated, and its NARROW receipt names the same params.
3. **Returns the evaluated params with the seal.** The run returns a [`SealedAction`](../../src/gateway/governance/governor/sealing.py) `(action, seal, params)` whose `params` are the evaluated params. [`enforce_governance()`](../../src/gateway/server/governance_middleware.py) and [`enforce_approved_governance()`](../../src/gateway/server/governance_middleware.py) return it unchanged; no tool name is exempt from `enforce_governance()`.
4. **Names the evaluated params on every other outcome.** DENY refusal receipts (their `params_hash` and bounded `evaluated_params` projection), DEFER snapshots and their `GOVERNANCE_DEFERRAL` records, and `INFRASTRUCTURE_BLOCK` records name the evaluated params. Only when a server input cannot be bound, so that no evaluated params exist, does the `INFRASTRUCTURE_BLOCK` record name the unbound params: the snapshot of the caller's params, or a NARROW's unbound proposal.

Callers verify the seal against `SealedAction.params` and actuate exactly those params, never their own input: [`verify_and_consume_seal()`](../../src/gateway/governance/routing_seal.py) fails closed on a seal verified against the caller's dict whenever a server input replaced a caller value. [`execute_trade_action()`](../../src/cage_finance/tools/tool_provider.py) verifies and actuates `SealedAction.params`, burns a NARROW receipt only as a cross-check (a receipt that names other params refuses the trade), and fails closed on any result that is not a `SealedAction`. [`administer_dose_action()`](../../src/cage_healthcare/tools/tool_provider.py) verifies, digests and actuates `SealedAction.params`.

#### Envelope Subject Bindings

`POST /governance/validate-action` is non-committing, but its signed envelope carries two subject hashes. Both are computed by [`envelope_action_hash()`](../../src/gateway/governance/governance_envelope.py): `"sha256:"` plus the seal recipe's [`compute_action_hash()`](../../src/gateway/governance/routing_seal.py), the SHA-256 of the RFC 8785 JCS form of `{"action", "params"}`, with non-JSON-native leaves stringified first.

| Subject field | Binding | Over | Verifiable by |
|---|---|---|---|
| `subject.action_hash` | Request binding | The params the caller submitted | The client: [`CageClient`](../../packages/cage-client/src/cage_client/core.py) recomputes it from its own request and refuses a mismatched envelope |
| `subject.evaluated_action_hash` | Audit binding | The params the stages evaluated, with the action's server inputs bound | An auditor holding the evaluated params; not the client, because server inputs are not disclosed to it |

[`SymbolicGovernor.validate_action()`](../../src/gateway/governance/governor/governor.py) returns `evaluated_action_hash` with every verdict, and [`validate_action_endpoint()`](../../src/gateway/server/governance_middleware.py) moves it out of the payload into the subject of every HTTP `200` envelope (`ALLOW`, `NARROW`, `REQUIRE_APPROVAL`, `DEFER`). The field is optional and additive. It binds the preview's evaluation; a later committing run binds its server inputs afresh and commits to its own evaluated params through its seal and `GOVERNANCE_DECISION` record. HTTP `403` refusal envelopes are unchanged and do not carry the field: their signed refusal receipt already carries `params_hash` over the evaluated params.

#### Approval Binding Invariant

> An approval is consumed only by a run that seals exactly the params it covers. Coverage is evaluated against the evaluated (sealed) params, before any stage runs and again inside the compare-and-swap that consumes the approval. There is no second server-input lookup.

The invariant is realised in three steps:

1. **State-only pre-check.** [`enforce_approved_governance()`](../../src/gateway/server/governance_middleware.py) calls [`DeferQueue.check_redemption()`](../../src/gateway/governance/defer_queue.py) (which takes no `covers` argument): the `HITL_REQUIRED` token must be quorum-approved, unspent, parked for this action and carry approved params. The pre-check binds no server inputs, decides no coverage and spends nothing.
2. **Coverage before any stage runs.** `revalidate_post_hitl()` binds the evaluated params and asks [`PostHitlApproval.covers`](../../src/gateway/governance/governor/approval.py) whether the approval covers them (for a trade: the same instrument, currency, side, trader id and role, and an amount no larger than approved). If it does not, because the request or a server-bound input differs from what was approved, the run is refused `[APPROVAL_NOT_REDEEMABLE]` with a receipt naming the evaluated params: no stage runs, nothing is committed or sealed, and the approval is not spent.
3. **Coverage again inside the spend.** A clean run calls `PostHitlApproval.spend(evaluated)` through the `admit` hook of `run_sealed()`, after every stage and before the seal is minted. The gateway binds `spend` to [`DeferQueue.consume_redemption()`](../../src/gateway/governance/defer_queue.py), whose `RESOLVED -> CONSUMED` compare-and-swap re-checks coverage of the same evaluated params, so of concurrent redemptions at most one is sealed. A DENY spends the approval through the same `spend()`, passing the params its refusal names, so an approval that does not cover them is not consumed; a warrant-ineligible DEFER and an `INFRASTRUCTURE_BLOCK` leave it unspent.

---

## Consequences

### Positive

1. **TOCTOU Gap Eliminated**: The `act` claim in the ConsequenceToken binds the authorization to the exact byte-for-byte payload via SHA-256(JCS-canonicalized-action). Any modification between Phase 1 and Phase 2 causes digest mismatch → `BLOCK` with `ACTION_BINDING_MISMATCH` reason code.

2. **Replay Attack Prevention**: Atomic single-use consumption in `ConsequenceAuthorityStore` (Redis `WATCH`/`MULTI`/`EXEC` transaction) ensures each ConsequenceToken can only authorize execution once. Second attempt returns `HOLD` with `ALREADY_CONSUMED` reason code.

3. **Formal Deferral Primitive**: DEFER state satisfies CSA AARM specification and prevents operational fatigue from forcing human operators to triage fundamentally corrupted context (confidence < 0.70). Data-hydration loop at `POST /v1/defer/{defer_id}/inject` enables automated resolution.

4. **Compliance Evidence Chain**: `GovernanceEnvelopeBuilder` produces RFC 8785 canonical JSON with deterministic SHA-256 hashes, enabling:
   - NIST SP 800-53 AU-10 (Non-repudiation)
   - ISO 42001 §9.3 (Management Review)
   - OSCAL SSP evidence bundle generation

5. **Cross-Service Trust Boundary**: Signed governance envelopes enable zero-trust actuator validation — actuators independently verify the JWS signature and TTL without trusting the gateway transport layer (defense-in-depth).

### Negative

1. **Latency Overhead**: Two-stage evaluation adds ~15-25ms median latency:
   - Phase 1: FRIA evaluation + ConsequenceToken signing (~10-15ms)
   - Phase 2: JCS canonicalization + SHA-256 digest + Redis consumption (~5-10ms)
   - Mitigation: Latency is acceptable for financial advisory workflows (multi-second user think time). Not suitable for sub-10ms HFT scenarios.

2. **Redis Dependency**: DeferQueue requires Redis availability for DEFER path. Failure modes:
   - Redis unreachable → fallback to local `defer_id` UUID (DEFER verdict still enforced, but token NOT persisted — HITL API cannot resolve it)
   - Redis eviction → tokens lost (mitigated by `noeviction` maxmemory policy on db=1)

3. **Operational Complexity**: DEFER state machine introduces three new HTTP endpoints (`/v1/defer/pending`, `/v1/defer/{defer_id}`, `/v1/defer/{defer_id}/inject`, `/v1/defer/{defer_id}/escalate`) requiring documentation, monitoring, and SLO tracking.

4. **Breaking Change for Legacy Clients**: Pre-ADR-008 clients expect synchronous ALLOW/DENY decisions. DEFER returns HTTP 202 with `defer_id` — clients must implement polling loop or fail-closed timeout.

### Neutral

1. **ConsequenceToken TTL**: Default 30-second TTL may be too aggressive for high-latency external FRIA providers (e.g., cross-region normative APIs). Configurable via `GovernanceEnvelopeBuilder(ttl_s=...)`.

2. **JCS Canonicalization Dependency**: RFC 8785 JCS guarantees deterministic serialization but requires strict adherence to Unicode normalization and lexicographic key ordering. Any deviation breaks digest binding.

---

## Implementation Status

**Fully Implemented** (as of 2026-09-14):

- ✅ [`ConsequenceGateway`](../../src/gateway/governance/consequence_gateway.py:82) — 6-step verification sequence (library primitive for normative-provider tokens; not on the governor ALLOW path)
- ✅ [`GovernanceEnvelopeBuilder`](../../src/gateway/governance/governance_envelope.py:251) — RFC 8785 JCS envelope builder
- ✅ [`DeferQueue`](../../src/gateway/governance/defer_queue.py:298) — Redis-backed defer state machine
- ✅ [`ConsequenceToken`](../../src/gateway/governance/consequence_token.py) — JWS compact serialization with KMS signing
- ✅ [`ConsequenceAuthorityStore`](../../src/gateway/governance/consequence_authority_store.py) — Redis single-use consumption
- ✅ [`POST /v1/defer/{defer_id}/inject`](../../src/compliance_bridge/main.py:1449) — automated data injection endpoint
- ✅ [`POST /v1/defer/{defer_id}/escalate`](../../src/compliance_bridge/main.py:1651) — dual-approval escalation endpoint
- ✅ [`GET /v1/defer/{defer_id}`](../../src/compliance_bridge/main.py:1308) — status polling endpoint (ADR-008 Phase 4)
- ✅ [`GET /v1/defer/pending`](../../src/compliance_bridge/main.py:1262) — batch listing endpoint
- ✅ FTRA integration: [`_park_in_defer_queue()`](../../src/gateway/governance/ftra/node_factory.py:814) — parks HITL_REQUIRED verdicts
- ✅ LangGraph defer node: [`defer_node()`](../../src/governed_financial_advisor/graph/nodes/defer_node.py:39) — parks ambiguous transactions in DeferQueue
- ✅ Tool execution integration: [`execute_trade_action()`](../../src/cage_finance/tools/tool_provider.py) — `verify_and_consume_seal()` (verify, then consume the nonce) followed by `ActuatorRegistry` dispatch. *(Corrected 2026-10-02: this line previously claimed a `BoundedToolExecutor` performing ConsequenceGateway evaluation; neither exists on this path.)*
- ✅ Committing runs seal what they evaluate (2026-11-20): `govern()` and `revalidate_post_hitl()` return a [`SealedAction`](../../src/gateway/governance/governor/sealing.py) whose `params` are exactly the params the stages evaluated and the seal commits to ([Committing Runs Seal What They Evaluate](#committing-runs-seal-what-they-evaluate))

**Test Coverage**:
- Unit tests: `tests/test_consequence_gateway.py`, `tests/test_defer_queue.py`, `tests/test_governance_envelope.py`
- Integration/E2E tests: `tests/test_defer_e2e_flow.py`, `tests/test_defer_polling_endpoint.py`
- Marker: `pytestmark = [pytest.mark.unit, pytest.mark.local]`

---

## Alternatives Considered

### Alternative 1: Single-Stage Authorization with Action Hash Validation
**Rejected Reason**: Combining governance evaluation and execution authorization in a single phase preserves the TOCTOU gap. Even with action hash validation, there's no enforcement boundary between decision and execution.

### Alternative 2: Inline DEFER Logic in SymbolicGovernor
**Rejected Reason**: Embedding deferral state management in the governor violates Layer 1 (Kernel) domain-agnostic invariant. DeferQueue belongs in Layer 3 (Integrations & Rails) per v3.0.1 architecture.

### Alternative 3: Synchronous Human Review for All confidence < 0.70
**Rejected Reason**: Creates operational fatigue. When context is fundamentally corrupted (missing required fields, NaN confidence scores), human operators cannot make informed decisions. DEFER → automated data-hydration is the correct fail-closed path per AARM specification.

### Alternative 4: PostgreSQL-Backed Defer Queue
**Rejected Reason**: Redis sorted sets (`ZADD`/`ZRANGEBYSCORE`) provide O(log N) TTL-based expiry lookups with atomic `WATCH`/`MULTI`/`EXEC` transactions. PostgreSQL would require advisory locks and polling-based expiry cleanup, increasing operational complexity.

---

## References

- **NIST SP 800-53 Rev. 5**:
  - AC-3 (Access Enforcement) — cryptographic binding of decisions to resources
  - CA-7 (Continuous Monitoring) — defer queue audit trail
  - AU-10 (Non-repudiation) — signed governance envelopes

- **ISO/IEC 42001:2023**:
  - §A.8.4 (AI System Operation Controls) — formal pause mechanisms

- **CSA AI Agent Risk Matrix (AARM) v1.0**:
  - Deferral Service Primitive — situational ambiguity handling

- **CAGE Internal References**:
  - [`src/gateway/governance/decisions.py`](../../src/gateway/governance/decisions.py) — GovernanceDecision enumeration (ALLOW, DENY, DEFER, MANUAL_REVIEW)
  - [`src/gateway/governance/ontology.py`](../../src/gateway/governance/ontology.py) — UCA-7 (Confidence-Starvation Boundary)
  - [`src/gateway/governance/governor/verdicts.py`](../../src/gateway/governance/governor/verdicts.py) — DeferQueue integration for DEFER path
  - [`src/compliance_bridge/aarm_mapper.py`](../../src/compliance_bridge/aarm_mapper.py:251) — AARM compliance mapping

- **Related ADRs**:
  - ADR-001: MinIO Tensorizer for vLLM Weight Streaming
  - ADR-002: Portability Improvements (Gateway & Node Selectors)
  - ADR-003: Region-Gated Compliance Hardening
  - ADR-004: Decouple Security Posture from High Availability

---

## Revision History

| Version | Date       | Author                     | Changes                                           |
|---------|------------|----------------------------|---------------------------------------------------|
| 1.0     | 2026-09-14 | CAGE Core Architecture Team | Initial formalization of implemented design      |
| 1.1     | 2026-11-20 | CAGE Core Architecture Team | Committing runs seal and return the evaluated params (`SealedAction`); envelope `subject.evaluated_action_hash`; approval binding invariant |

---

**End of ADR-008**
