# Neuro-Symbolic Governance Architecture

## 1. Architectural Role & Domain Boundary

The Neuro-Symbolic Governance layer implements the "Cybernetic" control system for CAGE. It fuses probabilistic AI (Neural capabilities like semantic routing and confabulation detection) with deterministic logic (Symbolic constraints like Control Barrier Functions and OPA policies) to ensure safety and compliance.

**Trust Boundaries**:
- **Bifurcated Governance (Goal-Directed Persistence Mitigation)**: CAGE isolates soft planning boundaries from hard governance black boxes. If an internal evaluator rejects a proposed plan, the error is fed back to the LLM for correction (System 3). However, if the final plan hits the hard graph edge (NeMo Guardrails or OPA Policy Engine) and triggers a block, the agent's context window is physically severed. The error payload is never returned to the LLM, preventing the agent from negotiating or reasoning about how to circumvent the safety rule.

## 2. Data & Execution Flow

The governance integration relies on the LangGraph Harness, which composes neural and symbolic checks into typed `StateGraph` nodes.

```mermaid
flowchart TD
    subgraph Neural Layer
        NeMo[NeMo Guardrails Input Rail]
        Confab[Confabulation Scorer]
    end
    
    subgraph Composition Harness
        Graph[LangGraph StateGraph]
        NodeFac[Node Factories\nopa_node_factory.py / nemo_node_factory.py]
    end
    
    subgraph Symbolic Layer
        STPA[GeneratedSTPAValidator]
        OPA[OPA Rego Policies]
        CBF[Control Barrier Function]
        Causal[DoWhy Causal Gatekeeper opt-in]
    end
    
    Client --> NeMo
    NeMo --> Graph
    Graph --> NodeFac
    NodeFac --> STPA
    STPA --> OPA
    OPA --> CBF
    CBF --> Causal
    Causal --> Actuator
```

## 3. State Machine & Lifecycle

- **Neural Pre-Screening (NeMo)**: Ingress payloads are screened for PII and topical alignment using Colang 2.x rails.
- **Symbolic Verification**:
  - *STPA*: Deterministic ontology checks ensure parameters don't violate static hazard bounds.
  - *Causal Refutation (opt-in Tier 6, disabled by default)*: When `CAGE_CAUSAL_TIER_ENABLED=true` is explicitly enabled, the DoWhy Causal Gatekeeper conducts a 50-simulation placebo refutation. If the system's internal world-model fails to predict the structural effect of a decision against live telemetry ($p < 0.05$ or $|\text{effect}| > 0.2$), the action is blocked. Default deployments since `#573` (`db73f40b`) register `DisabledTier` (`CAGE_CAUSAL_TIER_ENABLED=false`).
- **Composition**: The LangGraph Harness ensures that both neural and symbolic gates participate in the same typed state machine, converting internal rejections into terminal states (ALLOW, DENY, DEFER, REQUIRE_APPROVAL).

## 4. Operational Guarantees & Edge Cases

- **NeMo Fail-Closed in Enforcing Postures**: In enforcing postures (`production`, `staging`, `local`), Colang/Presidio initialization or screening errors fail closed (`PresidioUnavailableError` / `BLOCK`). Only explicit dev/test postures may substitute the transparent dev fallback while stamping `stpa_hazard=UCA-1_SEMANTIC_BYPASS`.
- **Telemetry-Gated Causal Inference (when enabled)**: When `CAGE_CAUSAL_TIER_ENABLED=true` in production, the DoWhy Causal Gatekeeper strictly fails closed if live telemetry is unavailable (`CAUSAL_TELEMETRY_UNAVAILABLE`). Default posture has the finance causal tier disabled (`CAGE_CAUSAL_TIER_ENABLED=false`).
- **Anti-Re-entrance**: NeMo rails feature injected pre-checks to break recursive loops, preventing the LLM from triggering nested governance evaluations on its own outputs.

## 5. Configuration Contracts & Runtime Matrix

- **Jurisdictional Overlay**: 
  - *US_FED / APAC_MAS*: Causal Gatekeeper is opt-in (`CAGE_CAUSAL_TIER_ENABLED=false` default; when enabled, evaluates Model Risk Management causal validation against live telemetry, `POAM-2026-094` / `-114`).
  - *EU_ECB*: Causal Gatekeeper is suppressed per GDPR telemetry restrictions; the phase-1 `fria` tier (EU AI Act Art. 27, `packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/fria_tier.py`) is added after `causal`.
- **KMS Trust Anchor & Dev Fallback**: In enforcing postures (`production`, `staging`, `local`), startup requires asymmetric Cloud KMS signing (`CAGE_KMS_PROVIDER=gcp` with `KMS_GOVERNANCE_KEY`, verified out-of-band by `kid`); there is no HMAC-SHA256 fallback in production (`assert_production_posture()`). Dev and CI unit harnesses use in-memory `SoftwareEd25519Provider` (`src/gateway/governance/kms_signer.py`).
