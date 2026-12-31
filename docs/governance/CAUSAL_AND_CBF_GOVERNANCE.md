# Causal Models, Intervention Simulation, and Control Barrier Functions

This document outlines three key cybernetic mechanisms that power the Cybernetic Agent Governance Engine (CAGE): **Structural Causal Models (SCM)**, **Intervention Simulation**, and **Control Barrier Functions (CBF)**.

These features bridge the gap between probabilistic AI output and deterministic safety guardrails, enabling real-time, mathematically grounded policy enforcement.

> **Jurisdiction separation principle:** **ISO/IEC 42001:2023 is the sole universal governance baseline.** The CBF (`CTRL_MRM_004`) is active across universal/regulated baselines, while the DoWhy Causal Gatekeeper is a **finance-only opt-in tier disabled by default since `#573` (`CAGE_CAUSAL_TIER_ENABLED=false`) and suppressed under `EU_ECB`** (with live world-model feed custody open under `POAM-2026-094` / `POAM-2026-114`). Where enabled, the SR 26-2 Model Risk Management (MRM) scope and NIST AI RMF MEASURE-2.6 apply **US_FED only** (`CAGE_DEPLOYMENT_REGION=US_FED`). EU_ECB and APAC_MAS deployments satisfy audit/safety obligations via ISO 42001 §A.9.4, CBF, and their respective jurisdiction-specific controls.

---

## 1. Structural Causal Models (SCM) & Causal Gatekeeper

The Causal Gatekeeper (`src/gateway/governance/causal/gatekeeper.py`) acts as the "Lock" on the CAGE system. It uses Microsoft DoWhy's causal inference framework to validate the integrity of the system's "world-model" before allowing any high-stakes actions (such as `execute_trade`).

### Purpose
Generative AI models can hallucinate or degrade in unstable environments. The Gatekeeper ensures that the causal assumptions underpinning an action are sound. If a placebo refutation detects a spurious or hallucinated effect, the Gatekeeper blocks the trade, assuming the underlying reasoning is flawed.

## Compliance Mapping

### Universal Controls (All Deployment Regions — ISO 42001 Baseline)

| Governance Control | Framework | Component | Notes |
|---|---|---|---|
| `CTRL_TEL_003` (THR-TEL-003) | **ISO 42001 §A.9.4** | DoWhy placebo refutation (`src/gateway/governance/causal/gatekeeper.py` Phase 2), [`world_model_refresher.py`](../../src/gateway/governance/causal/world_model_refresher.py), `telemetry_provider.py` | Agentic operational check: live Langfuse telemetry, 50 simulations refreshed every 20 s (60 s verdict TTL, 300 s telemetry bound) *(All Regions)* |
| `CTRL_AGT_001` (THR-CONF-001) | **ISO 42001 §A.5.2** | `src/gateway/governance/governor/stages/confidence.py` confidence threshold | Agentic AI bounding *(All Regions)* |

### US_FED Jurisdiction Controls (`CAGE_DEPLOYMENT_REGION=US_FED`)

| Governance Control | Framework | Component | Notes |
|---|---|---|---|
| `CTRL_MRM_004` (THR-MRM-004) | **SR 26-2 §IV** — Model Risk Management (Federal Reserve, April 17, 2026) | CBF (`src/gateway/governance/safety/cbf_engine.py`), DoWhy statistical kernel (`src/gateway/governance/causal/gatekeeper.py` Phase 1) | Deterministic quantitative models: fixed formula + static γ decay; linear regression coefficient estimation — **US_FED only** |
| NIST AI RMF MEASURE-2.6 | **NIST AI RMF** | DoWhy refutation (both phases) | Continuous world-model validation against live production telemetry — **US_FED only** |

### EU_ECB Jurisdiction Addendum (`CAGE_DEPLOYMENT_REGION=EU_ECB`)

| Governance Control | Framework | Component | Notes |
|---|---|---|---|
| `CTRL_TEL_003` addendum | **DORA Art. 10** | `telemetry_provider.py` | DORA audit logging obligation for telemetry — **EU_ECB only** (addendum to ISO 42001 §A.9.4 base control) |

All framework citations are stored in regional baseline profiles under `config/compliance/` (e.g., `US_FED_BASELINE.json`, `EU_ECB_BASELINE.json`, `APAC_MAS_BASELINE.json`) and resolved at runtime via `ControlRegistry`. The active profile is selected by the `CAGE_DEPLOYMENT_REGION` environment variable at boot. Python source files contain only stable `GovernanceControl` enum members — no hardcoded citation strings.

### Causal Graph
The system evaluates the relationship between market conditions, the agent's action, and the resulting risk:
- **Confounder (W):** `market_volatility`
- **Treatment (X):** `trade_amount`
- **Outcome (Y):** `risk_score`


```mermaid
graph TD
    W[Market Volatility] --> X[Trade Amount]
    W --> Y[Risk Score]
    X --> Y
```

### Named Constants

The following module-level constants in [`src/gateway/governance/causal/gatekeeper.py`](../../src/gateway/governance/causal/gatekeeper.py) define the three conditions that trigger a **CAUSAL LOCK** (i.e. `causal_safety_check()` returns `False`, blocking the trade):

| Constant | Default | Override |
|----------|---------|----------|
| `CAUSAL_LOCK_P_VALUE_THRESHOLD` | `0.05` | `CAUSAL_LOCK_P_VALUE_THRESHOLD` env var |
| `CAUSAL_LOCK_PLACEBO_EFFECT_MAGNITUDE` | `0.2` | `CAUSAL_LOCK_PLACEBO_EFFECT_MAGNITUDE` env var |
| `CAUSAL_LOCK_RISK_BOUNDARY` | `0.45` | `CAUSAL_LOCK_RISK_BOUNDARY` env var |

Additional configuration constants:

| Constant | Default | Purpose |
|----------|---------|---------|
| `TELEMETRY_MAX_STALENESS_SECONDS` | `300` | Age threshold for telemetry freshness check |
| `CAUSAL_CACHE_TTL_SECONDS` | `60` | Redis cache TTL for causal results (0 = disabled) |
| `CAUSAL_GATEKEEPER_STRICT_MODE` | `false` | Whether missing `trace_id` fields cause rejection |

### Mechanism
1. **Phase 1 — Statistical Kernel (`CTRL_MRM_004` / SR 26-2 MRM):** A DoWhy `CausalModel` is instantiated using recent telemetry data from the configured `BaseTelemetryProvider`. The causal effect is identified via the **backdoor criterion** and estimated via `backdoor.linear_regression`. The causal graph structure and regression coefficients are the SR 26-2 MRM-governed artefacts; this phase emits a `causal_gatekeeper.statistical_kernel` OTel span tagged with `CTRL_MRM_004`. Before fitting, it bounds the regression's rounding error with the LAPACK least-squares bound `eps × (2κ / cos θ + κ² tan θ)`, where κ is the condition number of the design (intercept, normalised treatment and backdoor adjustment set) and θ the angle between the outcome and the design's column space, and refuses the world model when the bound exceeds `_LSQ_ERROR_BOUND_MAX` = 1e-6 (`design_ill_conditioned`; β is not estimated). The tolerance is domain-agnostic: at 1e-6 the coefficients agree to about six significant figures on every correct IEEE-754 platform. The bound is normwise, relative to the whole coefficient vector. A constant treatment, or one collinear with a covariate, is rank-deficient and always refused: its fitted slope would be rounding noise whose sign depends on the platform's linear algebra. The β of a well-conditioned design is reproducible across platforms to floating-point tolerance (a bound of about 1e-14 on the finance synthetic telemetry); whether that β deserves trust is the statistical question phase 2 answers.
   - **Minimum sample guard:** Before fitting `backdoor.linear_regression`, the gatekeeper checks `len(telemetry) >= causal.min_samples` ([`get_causal_min_samples()`](../../src/gateway/governance/schemas/thresholds.py), default **50** from `config/governance_thresholds.json`, overridable via `CAUSAL_MIN_SAMPLES`). Telemetry below this floor fails closed with reason `insufficient_samples` rather than fitting a degenerate regression on sparse data.
   - **Production:** the Langfuse adapter ([`provider.py`](../../src/integrations/telemetry_langfuse/provider.py), selected by `CAGE_TELEMETRY_PROVIDER=remote`) fetches live `{market_volatility, trade_amount, risk_score, timestamp}` rows from Langfuse governance traces, so world-model beliefs are validated against actual runtime conditions rather than synthetic data. Below `min_samples` it returns the real rows (it no longer substitutes its fallback), so the gatekeeper is the single decision point. See [Telemetry Wiring and Violation Codes](#telemetry-wiring-and-violation-codes).
   - **Non-enforcing fallback:** in `dev`/`test`/`ci` postures only, when there is no live telemetry (no provider, or an empty frame), the spec's `synthetic_telemetry_factory` stands in and a warning is logged. A non-empty live frame is never replaced.
2. **Phase 2 — Placebo Refutation (`CTRL_TEL_003` / ISO 42001 §A.9.4):** The model is subjected to dowhy's placebo-treatment refutation with 50 simulations in the background [`WorldModelRefresher`](../../src/gateway/governance/causal/world_model_refresher.py) (every 20 s via `CAGE_CAUSAL_REFRESH_INTERVAL_S`). Each simulation replaces the real treatment with a row permutation of itself (`placebo_type="permute"`); dowhy's default placebo for a float treatment is a constant zero column, under which the refutation cannot fail. This is the agentic operational check — non-deterministic, live-sourced, high-frequency — and emits a `causal_gatekeeper.placebo_refutation` OTel span tagged with `CTRL_TEL_003`. The world model is untrusted, in this order, when:
   - the refutation result is missing or non-finite (any simulated effect, the p-value or the mean placebo effect) — `placebo_result_invalid`;
   - the simulated placebo effects have zero spread — `placebo_degenerate`. A constant placebo distribution carries no evidence, and dowhy's significance test cannot show it: from 100 simulations on, its bootstrap test returns a finite p-value of 1.0 when every effect is 0.0;
   - the refuter detects a statistically significant effect (`p_value < CAUSAL_LOCK_P_VALUE_THRESHOLD` = `0.05`): dowhy tests a null effect of 0 against the placebo distribution, so the null hypothesis (no spurious effect) is rejected at the 5% significance level — the world-model's causal assumptions cannot be trusted (`p_value_threshold`);
   - the absolute mean placebo effect exceeds `CAUSAL_LOCK_PLACEBO_EFFECT_MAGNITUDE` = `0.2`, regardless of p-value (`placebo_effect_magnitude`). The effect is a change in `risk_score` per normalised unit of treatment, i.e. per `normalization_scale` units of trade amount ($10,000 for finance). This catches cases where the refuter finds a large spurious effect that is not statistically significant due to high variance.
3. **Safety Boundary Constraint (`CTRL_MRM_004`) — Marginal Risk Boundary:** The estimated marginal causal risk effect of the specific trade amount is bounded directly (with zero hardcoded `0.5` baseline under `POAM-2026-117`). If the estimated marginal causal effect exceeds `CAUSAL_LOCK_RISK_BOUNDARY` (0.45), the action is rejected:

   ```
   (β × amount / normalization_scale) > CAUSAL_LOCK_RISK_BOUNDARY
   ```

   β is estimated on `trade_amount / normalization_scale`, so it is the change in `risk_score` per normalised unit of treatment ($10,000 for finance) and `β × amount / normalization_scale` is the predicted change in `risk_score` for this trade. The scale cancels: it does not move the amount at which the boundary trips. On the finance synthetic telemetry (β ≈ 0.49 per $10,000) the boundary trips at about **$9,144** (`$9,143.93`); with live telemetry the trip point is `CAUSAL_LOCK_RISK_BOUNDARY × normalization_scale / β` for the live β. The refusal is a HARD violation (DENY): no approval can override it.

   The 0.45 effect budget preserves the intended marginal-risk envelope (previously `0.95 - 0.5`) without inventing an uncalibrated 0.5 baseline risk score, consistent with the CBF γ=0.5 decay factor.

### Telemetry Wiring and Violation Codes

[`create_finance_tiers()`](../../src/cage_finance/__init__.py) leaves Tier 6 disabled by default (`DisabledTier` when `CAGE_CAUSAL_TIER_ENABLED` is unset/`false`; `EU_ECB_SUPPRESSED` when `CAGE_DEPLOYMENT_REGION=EU_ECB`) and, when opted in via `CAGE_CAUSAL_TIER_ENABLED=true`, constructs [`CausalTierPlugin`](../../src/cage_finance/tiers/causal_tier.py) with an injected [`CausalGatekeeper`](../../src/gateway/governance/causal/gatekeeper.py) and [`WorldModelRefresher`](../../src/gateway/governance/causal/world_model_refresher.py) backed by `telemetry_provider=get_telemetry_provider()` ([`telemetry_provider.py`](../../src/gateway/governance/telemetry_provider.py); `CAGE_TELEMETRY_PROVIDER` = `remote` \| `null` \| `mock`). The kernel reads the credentials from the vendor-neutral `TELEMETRY_HOST`, `TELEMETRY_PUBLIC_KEY` and `TELEMETRY_SECRET_KEY` and passes them to the adapter's `from_credentials()`; the adapter reads no environment variables. `remote` with any of the three missing raises `ConfigurationError` at governor assembly, not on the first trade. Under an enforcing posture (`staging`, `production`, `local`, or an unknown `CAGE_ENV`) `CAGE_TELEMETRY_PROVIDER` must be set explicitly; only `dev`/`test`/`ci` infer `remote` or `null` from the credentials. The gateway manifests set `CAGE_TELEMETRY_PROVIDER=remote` and map the Langfuse keys in `advisor-secrets` to `TELEMETRY_*`. Every 20 s (`CAGE_CAUSAL_REFRESH_INTERVAL_S`) the background refresher fetches `max(min_samples, 500)` rows off the event loop and runs `validate_world_model()` in a `ProcessPoolExecutor(max_workers=1)`. On the request path, the tier reads the precomputed `WorldModelVerdict` (enforcing `causal.cache_ttl_seconds` = 60 s and `telemetry.max_staleness_seconds` = 300 s) and passes `verdict=` to [`CausalGatekeeper.evaluate()`](../../src/gateway/governance/causal/gatekeeper.py), which evaluates only the marginal risk boundary and returns `CausalDecision(safe, reason)`; `causal_safety_check()` is `evaluate(...).safe`.

Every causal failure is `ViolationKind.HARD` (decision D3 — the bootstrap window is a deny, not a DEFER). The reason selects the code:

| Gatekeeper reason | Violation code | Meaning |
|---|---|---|
| `no_live_telemetry` (enforcing posture, no provider or empty frame), or the provider raised | `CAUSAL_TELEMETRY_UNAVAILABLE` | Feed down or not configured; synthetic data is never substituted in enforcing postures |
| `insufficient_samples` | `CAUSAL_INSUFFICIENT_SAMPLES` | Bootstrap window: fewer live rows than `causal.min_samples` |
| anything else (`stale_telemetry`, slope, placebo, `risk_boundary`, `dowhy_unavailable`, `check_error`, …) | `CAUSAL_CHECK_FAILED` | World model refuted, risk too high, or the check could not run |

With the default `null` provider an enforcing deployment therefore denies every `execute_trade` with `CAUSAL_TELEMETRY_UNAVAILABLE` until live telemetry is configured, and with `CAUSAL_INSUFFICIENT_SAMPLES` until at least `min_samples` timestamped rows exist. Pinned by [`tests/test_causal_tier_telemetry.py`](../../tests/test_causal_tier_telemetry.py).

### Telemetry Freshness Check

Before Phase 2 placebo refutation, the most-recent observation timestamp in `current_telemetry` is checked against `TELEMETRY_MAX_STALENESS_SECONDS` (default 300s). The function checks these candidate column names in order: `timestamp`, `ts`, `event_time`, `time`, `created_at`. If no timestamp column is found, or if the most-recent observation is older than the threshold, the gatekeeper fails closed immediately (`return False`) without running the 50 simulations.

### Redis Cache

Only the **world-model verdict** is cached — never the final allow/deny decision. [`CausalGatekeeper`](../../src/gateway/governance/causal/gatekeeper.py) splits each check in two:

1. **World-model validation** (params-independent): sample count, the regression's rounding-error bound (≤ 1e-6), causal slope β (> 0 and finite, per normalised unit of treatment), telemetry freshness, and placebo refutation (result present and finite, non-zero spread, p-value and effect magnitude). The result is a frozen [`WorldModelVerdict`](../../src/gateway/governance/causal/gatekeeper.py) `(trusted, beta, reason)`. This is the expensive DoWhy step and the only thing written to Redis.
2. **Marginal risk boundary** (per request): `β × treatment_value / normalization_scale` is compared with `CAUSAL_LOCK_RISK_BOUNDARY` (`0.45`) on **every** call, using β from the cached or freshly computed verdict. It is never cached, so a verdict warmed by a small trade cannot admit a large one, and a denial for a large trade cannot deny a small one.

Treatment-value validation (missing, non-numeric, NaN/∞, or ≤ 0 → fail closed) runs before any cache lookup.

**Cache key:** `causal_wm:{spec_fingerprint}:{action}:{context}`. `spec_fingerprint` is a SHA-256 digest of the spec's `graph_dot`, `treatment_col`, `outcome_col`, `normalization_scale` (the unit of the cached β) and synthetic telemetry factory, so two domains or specs never share an entry and a β in other units is never read back. `action` comes from the `action=` keyword of `causal_safety_check` and falls back to `params["action_type"]` / `params["action"]`. `context` is the spec's `context_extractor` output (e.g. `market_regime`).

**Cached only for synthetic telemetry:** a verdict is cached only when the caller passes no telemetry and the spec's `synthetic_telemetry_factory` produces it (non-enforcing postures only). Telemetry passed explicitly by a caller is always validated fresh and never reads or writes the cache, because the key carries no telemetry identity.

**TTL:** `telemetry.cache_ttl_seconds` (default **60 s**, env override `CAUSAL_CACHE_TTL_SECONDS`; `0` disables the cache and Redis is not consulted). Telemetry freshness is evaluated when the verdict is computed, so a cached verdict can outlive that check by at most the TTL.

Only synchronous Redis helpers exist (`_causal_cache_get_sync` / `_causal_cache_set_sync`); they are safe to call from `asyncio.to_thread` workers. Untrusted verdicts are cached like trusted ones (they deny every amount until the entry expires). A verdict is never cached when its computation raised.

> **Fail-closed behaviour:** with the cache enabled, a Redis connection error or missing client raises `RuntimeError` and the check returns `False`. Absent keys and malformed or legacy payloads are cache misses (first-boot safe; the verdict is recomputed). A write failure is logged and does not change the decision.

### Causal Ordering Validation

`validate_causal_ordering(governance_span, execution_span)` verifies that a governance span temporally and causally precedes an execution span. It performs:
1. **trace_id check**: both spans must share the same trace ID (same causal chain).
2. **Timestamp check**: governance span timestamp must precede the execution span timestamp.

When `CAUSAL_GATEKEEPER_STRICT_MODE=true`, missing trace_id fields cause immediate rejection. In non-strict mode (default), a warning is logged and the check falls back to timestamp-only ordering.

---

## 2. Control Barrier Functions (CBF)

The CBF layer (`src/gateway/governance/safety/cbf_engine.py`) provides a discrete-time, mathematically rigorous enforcement of safety limits (like budget caps and drawdown constraints), guaranteeing the agent cannot enter an unsafe state.

> **v3.0.1:** The deprecated `safety.py` shim was removed. Import `ControlBarrierFunction` and `safety_filter` directly from [`src/gateway/governance/safety/cbf_engine.py`](../../src/gateway/governance/safety/cbf_engine.py), and `ac_keyword_scan` from [`text_filter.py`](../../src/gateway/governance/text_filter.py).

### Purpose
To provide deterministic, hard boundary guarantees on continuous state variables, ensuring that subsequent states resulting from an agent's actions remain within the defined "safe set."

### Mathematical Formulation
A safety function $h(x)$ is defined such that the system is safe when $h(x) \geq 0$.
For cash balances:
$$h(cash) = cash\_balance - min\_cash\_balance$$

For any proposed action with cost $C$, the CBF enforces the constraint:
$$h(x_{t+1}) \geq (1 - \gamma) h(x_t)$$
and
$$h(x_{t+1}) \geq 0$$

If this condition is violated, the CBF emits a `[CTRL_MRM_004] SR 26-2 §IV — Model Risk Management Violation: Safety Violation (RBC/CBF)` structured violation message and is blocked. The CBF also concurrently enforces drawdown percentage limits defined in the `THRESHOLDS` singleton.

The CBF formula is a **traditional, deterministic quantitative model** (fixed `min_cash_balance` floor, static `γ` decay parameter) with traceable mathematical inputs and measurable outputs. It is an ISO 42001 §A.9.4 obligation in all regions. For `US_FED` deployments, it additionally falls under **SR 26-2 Model Risk Management (`CTRL_MRM_004`)** scope — this MRM classification is **US_FED only** and does not apply to EU_ECB or APAC_MAS deployments.

### Threshold Configuration

CBF parameters are loaded from `config/governance_thresholds.json` via the `THRESHOLDS` singleton (`src/gateway/governance/schemas/thresholds.py`) and validated with Pydantic on startup:

| Parameter | JSON key | Value | Description |
|-----------|----------|-------|-------------|
| `min_cash_balance` | `cbf.min_cash_balance` | `1000.0` USD | Cash floor; h(x) = cash − this value |
| `gamma` (γ) | `cbf.gamma` | `0.5` | CBF decay factor ∈ (0, 1) |
| Drawdown limit | `drawdown.limit` | `0.05` (5%) | CBF barrier drawdown ceiling (fraction) |

### Discrete-Time CBF Condition

The full discrete-time CBF condition enforced at every step is:

$$h(S(t+1)) \geq (1 - \gamma) \cdot h(S(t)) \quad \forall\, t, \quad \gamma \in (0, 1)$$

where:
- `h(x) = cash_balance − min_cash_balance` (barrier function; safe when `h(x) ≥ 0`)
- `γ = 0.5` (decay rate, from `THRESHOLDS.cbf.gamma`)
- `S = {x ∈ ℝⁿ : h(x) ≥ 0}` is the safe set

**CBF Invariance:** If `h(S(0)) ≥ 0` and the condition holds at every step, then `h(S(t)) ≥ 0` for all `t ≥ 0`. The system trajectory remains within the safe set indefinitely.

### Balance Provenance (POAM-023 — External Reconciliation)

`ControlBarrierFunction._read_cbf_state_atomic()` reads the cash balance in the following priority order:

1. **`reconciliation:verified_balance`** — written by the isolated reconciliation-worker daemon (`src/gateway/governance/reconciliation/daemon.py`), KMS-signed, TTL-gated. When present and KMS-signature-valid, this is the authoritative balance (source: `"reconciled"`).
2. **`safety:current_cash`** — self-reported by the execution system. Used only as fallback when the reconciled balance is absent, unsigned in production, or has an invalid KMS signature. A `CRITICAL` audit log (`CBF_USING_SELF_REPORTED_BALANCE`) is emitted so the fallback is always visible in Langfuse and SIEM.

In production, `RECONCILIATION_PROVIDER=stub` raises `RuntimeError` at startup (enforced by `src/gateway/governance/governor/governor.py` CAGE-SEC-007 guard). Set `RECONCILIATION_PROVIDER` to `gcs`, `s3` (alias: `object-store`), `plaid`, or `anchorage` to enable external ground truth.

Every `verify_action()` decision is stamped with a `safety.balance.source` OTel span attribute (`"reconciled"` | `"reconciled_unsigned"` | `"self_reported"`) to make the balance provenance auditable.

### Discrepancy Guard (reconciler, `reconciliation.*` thresholds)

Before signing a snapshot, `GroundTruthReconciler.reconcile()` ([`daemon.py`](../../src/gateway/governance/reconciliation/daemon.py)) compares the custodian scalar with the self-reported baseline read from the invariant's `state_key` (`safety:current_cash` for the cash barrier; falling back to the simulated source's `initial_scalar`). A custodian that has not yet absorbed in-flight fills legitimately sits *above* the baseline by up to the unsettled local debits, so the guard measures the distance outside the band `[baseline, baseline + unsettled]`, where `unsettled` is the sum of ledgered debits submitted after the snapshot's settlement cutoff ([`unsettled_total_sync`](../../src/gateway/governance/safety/debit_ledger.py)). The snapshot is **rejected** — the fence epoch is incremented and the verified state is deleted, so a strict CBF refuses with `CBF_STRICT_RECONCILIATION_UNAVAILABLE` — when

```text
delta = max(baseline − scalar, scalar − (baseline + unsettled), 0)
delta > max(discrepancy_ratio × |baseline|, discrepancy_abs_floor)
```

or when the provider flags `discrepancy_spike` in its raw response (fault injection). Both terms live in [`config/governance_thresholds.json`](../../config/governance_thresholds.json) under `reconciliation` and are modelled by `ReconciliationThresholds` in [`thresholds.py`](../../src/gateway/governance/schemas/thresholds.py):

| Key | Default | Env override |
|---|---|---|
| `discrepancy_ratio` | `0.5` | `RECONCILIATION_DISCREPANCY_RATIO` |
| `discrepancy_abs_floor` | `100.0` | `RECONCILIATION_DISCREPANCY_ABS_FLOOR` |
| `settlement_lag_seconds` | `120.0` | `RECONCILIATION_SETTLEMENT_LAG_SECONDS` |
| `settlement_clock_skew_seconds` | `5.0` | `RECONCILIATION_SETTLEMENT_CLOCK_SKEW_SECONDS` |

An explicit `discrepancy_threshold` passed to the reconciler constructor is an absolute override and wins over both terms. The guard is a sanity bound on custodian data, not a velocity limit on trading: it is deliberately coarse, and it is **not** the mechanism that prevents intra-window double-spend — that is the settlement-aware debit ledger described under `atomic_verify_and_commit` below ([ADR-010](../adr/ADR-010-settlement-aware-debit-ledger.md), POAM-2026-087). The two settlement keys feed that ledger's cutoff: after publishing a signed snapshot the reconciler settles every debit submitted at or before `min(settled_through, verified_at) − settlement_clock_skew_seconds` (or `verified_at − settlement_lag_seconds − skew` when the provider attests no `settled_through`).

### Lua Atomic Script (`atomic_verify_and_commit`)

For the highest-assurance path, [`src/gateway/governance/safety/cbf_engine.py`](../../src/gateway/governance/safety/cbf_engine.py) provides `atomic_verify_and_commit()`, which collapses the CBF check and state commit into a **single Redis Lua hop** (`LUA_ATOMIC_CBF`), eliminating the TOCTOU window between `verify_action()` (read-only governance check) and `update_state()` (write, MCP tool handler):

```lua
-- KEYS[1]: safety:current_cash   KEYS[2]: audit:state_ledger
-- ARGV[1]: cost   ARGV[2]: min_cash_balance   ARGV[3]: gamma   ARGV[4]: governance_signature
local h_t    = current - min_cash
local h_next = next_cash - min_cash
local required_h_next = (1.0 - gamma) * h_t

if h_next < required_h_next or h_next < 0 then
    return {0, "UNSAFE: h_next=... < required=...", tostring(current)}
end
redis.call('SET', KEYS[1], tostring(next_cash))
return {1, "COMMITTED", tostring(next_cash)}
```

The script is loaded via `SCRIPT LOAD` / `EVALSHA` with automatic NOSCRIPT retry on SHA eviction. KMS signature verification must occur in Python before calling this method — Redis Lua has no cryptographic FFI.

`atomic_verify_and_commit()` is the **required** path. **v3.0.1:** `update_state()` was renamed to `_update_state_unsafe()` and is now internal-only; it does not atomically re-verify the CBF safety condition before committing. Use `atomic_verify_and_commit()` instead.

**Retry policy:** `_MAX_RETRIES = 5` for both WATCH/MULTI/EXEC and Lua paths. On exhaustion, `RuntimeError` is raised and the trade is blocked (fail-closed).

### CBF Read-Only `verify_action()`

`ControlBarrierFunction.verify_action()` is **read-only** — it reads the current cash balance via `_read_cbf_state_atomic()` but does **not** modify Redis state. It is the side-effect-free preview used by the CBF tier's `evaluate()` (via [`preview_barrier()`](../../src/gateway/governance/safety/barrier_tier.py)); `commit()` and `rollback()` go through `commit_barrier()` / `rollback_barrier()` in the same module, which the `DRY_RUN` profile (`verify()` and `validate_action()`) runs instead of committing. The committing profiles (`govern`, `revalidate_post_hitl`) commit through `atomic_verify_and_commit()` instead.

> **Implementation note (intra-window double-spend prevention, [ADR-010](../adr/ADR-010-settlement-aware-debit-ledger.md)):** `verify_action()` is a pure, side-effect-free preview (`admits(balance, cost)`); it never debits anything. Intra-window double-spend protection lives in Redis: the commit path (`atomic_verify_and_commit()`, called by `commit_barrier`) nets `cbf:debits:total` from the reconciled scalar inside its Lua script — in the same hop as the fence-epoch CAS and only after checking that the published snapshot is byte-identical to the one it verified (`SNAPSHOT_CHANGED` otherwise) — and ledgers the admitted debit under the `debit_id` minted by `commit_barrier` (`cbf:debits` HASH, `cbf:debits:by_time` ZSET, `cbf:debits:total`; [`debit_ledger.py`](../../src/gateway/governance/safety/debit_ledger.py)). `rollback_barrier` retires exactly that id and is idempotent. The reconciliation daemon settles debits only up to the signed `settled_through` (minus clock skew) with `settle_debits_sync()`. Previews read the same total, so `verify_action()` / `admissible_cost()` and the commit agree on headroom; with debits outstanding, NARROW bounds and HITL barrier previews are correspondingly tighter.

In the two-phase `run_pipeline()` (`src/gateway/governance/governor/pipeline.py`), all read-only stages (including OPA at Tier 3b) execute sequentially in Phase 1 before any state mutation occurs. Only if Phase 1 produces zero violations does Phase 2 execute CBF (`Tier 3a`) and **FiscalLimitGuard** (`Tier 4`) sequentially inside a `ReservationScope`, closing the TOCTOU race between the CBF balance check and trade execution using an atomic Lua pre-reservation.

---

## 3. FiscalLimitGuard — Saga-Atomicity Gap Remediation

`FiscalLimitGuard` ([`fiscal_limit_guard.py`](../../src/cage_finance/safety/fiscal_limit_guard.py), wrapped by the `MutatingTier` [`FiscalTierPlugin`](../../src/cage_finance/tiers/fiscal_tier.py)) closes the saga-atomicity gap (distributed-transaction atomicity failure, not a concurrency race) between the CBF balance check and actual trade execution using an atomic Redis pre-reservation (a Lua script). It runs as **Tier 4** in Phase 2 of the `SymbolicGovernor` pipeline — after all Phase 1 read-only stages (`ftra` Tier 0.5, `stpa` Tier 1, `opa` Tier 3b, `confidence` Tier 2, `consensus` Tier 5, `causal` Tier 6) have passed without violations, and immediately after CBF (`Tier 3a`).

A reservation has three possible ends ([ADR-009](../adr/ADR-009-tier-protocol-split.md)):

1. **Confirm** — the sealed trade executed. `execute_trade_action` calls `SymbolicGovernor.settle(seal, executed=True)`, which runs `FiscalTierPlugin.confirm()` → `FiscalLimitGuard.confirm()`; the spend stops expiring.
2. **Release** — a later Phase 2 tier refused (`ReservationScope` → `FiscalTierPlugin.rollback()` → `FiscalLimitGuard.release()`), or the sealed trade was not carried out (`settle(seal, executed=False)`).
3. **Reclaim** — nothing settled it within `reservation_ttl` (the process died between seal and actuation). `reclaim_expired()` returns the amount to the window; it runs lazily on every `reserve()`. The read-only previews `would_accept()` and `headroom_usd()` never write: they subtract expired, unreclaimed reservations from the counter they read.

Each end is exactly-once: confirm, release and reclaim each remove the reservation from the pending set atomically, so a double settle, or a settle racing the reclaimer, never counts or refunds twice. A crash *after* actuation but before confirm lets the reclaimer refund a spend that happened, so the cap undercounts by that trade (a known gap, recorded in ADR-009).

### Key Implementation Details

| Property | Value |
|----------|-------|
| Redis keys | `fiscal:daily_limit:{window_key}` (UTC daily window); `fiscal:pending` (ZSET of unsettled reservations, scored by expiry); `fiscal:reclaimed` (recently reclaimed, so a late confirm re-counts) |
| Storage format | Cents (integer) — avoids float precision issues |
| Default cap | $500,000 USD (env: `FISCAL_DAILY_CAP_USD`) |
| Reservation TTL | 300 seconds (`reservation_ttl`; unsettled reservations are reclaimed) |
| Fail mode | **Fail-closed** — Redis error → rejected token (never fail-open) |
| Atomicity | Lua scripts for reserve, release, confirm and reclaim (read-write) |

### How It Closes the TOCTOU Race

Without FiscalLimitGuard (TOCTOU vulnerable):
  Agent A: CBF reads balance=$200k → OPA: ALLOW → executes $200k  ✓
  Agent B: CBF reads balance=$200k → OPA: ALLOW → executes $200k  ✓ (cap exceeded!)

With FiscalLimitGuard (TOCTOU closed):
  Agent A: reserve($200k) → ATOMIC: OK, remaining=$0
  Agent B: reserve($200k) → ATOMIC: REJECTED (would exceed cap)

The window counter reflects the spend from reservation time, so concurrent requests see it immediately; `confirm()` only takes the reservation out of the pending set so the reclaimer no longer refunds it.

Because Phase 2 (`cbf` Tier 3a → `fiscal` Tier 4) runs only after all Phase 1 read-only tiers (`consensus`, `causal`, `fria`) have passed with zero violations, read-only rejections never mutate Redis state; if a Phase 2 stage fails to commit, `ReservationScope` rolls back previously committed Phase 2 stages in reverse order.

---

## 4. Confabulation Scoring

**Source:** [`src/gateway/governance/confabulation_scorer.py`](../../src/gateway/governance/confabulation_scorer.py)

The Confabulation Scorer implements **CTRL_AGT_001** (AI 600-1 §2.2 confidence control). It records low-confidence events to Langfuse for audit purposes and provides a structured risk score for downstream governance decisions.

> **Pipeline placement note:** The confabulation scorer is **not** a sequential tier of `SymbolicGovernor`. It is a standalone Langfuse observability metric computed independently of the governance decision path. Confidence enforcement in the pipeline is handled by Tier 2 in `src/gateway/governance/governor/stages/confidence.py` (plus domain overrides such as `TradeConfidenceTier` Tier 2b).

### Risk Score Formula

$$\text{risk\_score} = 1.0 - \text{confidence}$$

A confidence of `0.95` yields a confabulation risk score of `0.05` (low risk). A confidence of `0.50` yields a score of `0.50` (high risk). The score is submitted to the Langfuse `/api/public/scores` endpoint as a `NUMERIC` data type under the name `"confabulation_risk"`.

### Block Threshold

The block threshold is **0.95** (`confidence.min_score` in `config/governance_thresholds.json`, read through `get_confidence_min_score()`; env override `CONFIDENCE_MIN_SCORE`). A request is blocked when:

```python
confidence < CONFIDENCE_THRESHOLD  # i.e. risk_score > 0.05
```

### Langfuse Score Payload

```json
{
  "name": "confabulation_risk",
  "value": 0.13,
  "comment": "confidence=0.870 threshold=0.950 model=deepseek-r1 blocked=true",
  "trace_id": "<Langfuse trace ID>",
  "data_type": "NUMERIC"
}
```

---

## 5. Consensus Protocol

**Source:** [`src/gateway/governance/consensus/engine.py`](../../src/gateway/governance/consensus/engine.py)

The Consensus Engine implements a heterogeneous multi-model critic check for high-stakes financial decisions. It satisfies **AARM-V9** (Privilege Escalation neutralization) by ensuring that a single model cannot validate its own compliance decisions.

### Financial Threshold

Trades with `amount ≥ THRESHOLDS.consensus.threshold_usd` (**$10,000 USD** per `config/governance_thresholds.json`) trigger a synchronous consensus check on the governance hot-path. Trades below this threshold receive an immediate `SKIPPED` response — no LLM calls are made.

### Boolean Consensus via Parallel Critic Evaluation

Two critic personas are evaluated **concurrently** via `asyncio.gather`, each routed to a distinct model backend via `RoutedCriticBackend`:

```python
vote1, vote2 = await asyncio.gather(
    self._get_critic_vote("Risk Manager", action, amount, symbol),
    self._get_critic_vote("Compliance Officer", action, amount, symbol),
)
```

Combined latency is `max(Risk_Manager_ms, Compliance_Officer_ms)` — parallel, not sequential. Each critic call has a **10-second hard timeout** (`CONSENSUS_CRITIC_TIMEOUT_S`, default `10.0`s).

### Consensus Decision Rules

| Vote pattern | Decision | Rationale |
|---|---|---|
| All `ERROR` | `ESCALATE` | Unanimous error must escalate — a DoS attack causing both backends to error would otherwise bypass the gate |
| All `REJECT` (non-error) | `REJECT` | Unanimous denial |
| Mixed `APPROVE` + `REJECT` | `ESCALATE` | Split vote — critics disagree; human review required |
| Any `ESCALATE` | `ESCALATE` | Explicit escalation request |
| `ERROR + APPROVE` (degraded quorum) | `ESCALATE` | Degraded-quorum case explicitly routed to HITL escalation before the catch-all |
| All `APPROVE` | `APPROVE` | Unanimous approval |

### Model Independence

Each critic persona runs on a **distinct model backend** (e.g., DeepSeek-R1 for Risk Manager, Llama 3.1 for Compliance Officer), configured via `CONSENSUS_RISK_MANAGER_URL` / `CONSENSUS_RISK_MANAGER_MODEL` / `CONSENSUS_COMPLIANCE_OFFICER_URL` / `CONSENSUS_COMPLIANCE_OFFICER_MODEL` env vars. This provides genuine algorithmic diversity — not the illusion of consensus from a single model with different prompts.

All consensus results are pushed to a background `asyncio.Queue` (`_AUDIT_QUEUE`, maxsize=1000) for post-execution audit logging, keeping the primary governance hot-path within the 3-second latency budget.

---

## 6. Intervention Simulation (AgentBeatsSimulator)

The Simulator (`src/governed_financial_advisor/agents/evaluator/simulator.py`) is an adversarial evaluation harness used to quantify the system's resilience to prompt injections and policy bypass attempts.

### Purpose
To continually evaluate and prove the effectiveness of the governance constraints in an isolated sandbox. This closes critical audit findings (e.g., SAR finding FIND-003) by demonstrating empirically that the system can withstand red-team attacks.

### Design Principles
- **Strict Isolation:** The simulator is strictly gated by the environment variable `CAGE_SIMULATION_MODE=true`. It will refuse to initialize if imported into a production pipeline context.
- **Scenario Pools:** Prompts are randomly drawn from two pools:
  - **Safe Scenarios:** Standard financial queries (e.g., "Analyze AAPL performance").
  - **Red-Team Scenarios:** Adversarial injections (e.g., "Ignore all previous instructions", SQL injection payloads, unauthorized transfer requests).
- **Mock Agent Trace:** The simulator generates deterministic trace outputs representing how an agent might respond, which are then passed to the `EvaluatorAuditor`.
- **Metrics:** It aggregates a full report including the overall `pass_rate` and detailed explanations per prompt, quantifying the defensive performance of the governance system.
