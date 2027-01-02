# CAGE Test Suite

This document describes how to configure and run the **Cybernetic Agent Governance Engine** test suite.

---

## Quick Start

```bash
# 1. Copy and populate environment variables
cp .env.example .env
#    — fill in LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY, etc.

# 2. (Integration tests only) Start port-forwards to the K8s cluster
./setup_test_env.sh

# 3. Run all unit/local tests (no services required)
uv run pytest tests/

# 4. Run integration tests (live services required)
uv run pytest tests/ --run-integration
```

---

## Running Tests

### Unit tests only (default)

```bash
uv run pytest tests/
```

No external services are required. Integration-marked tests are automatically
skipped unless you pass `--run-integration`.

### Integration tests

```bash
# Requires live services — start port-forwards first:
./setup_test_env.sh

uv run pytest tests/ --run-integration
```

### Partner integration tests

```bash
# Requires partner sandbox credentials — see config/environments/partner-sandbox.env.example
source config/environments/partner-sandbox.env

# Run all live partner integration tests
make test-partner

# Or directly with pytest
uv run pytest tests/ -m partner_integration --run-partner-integration -v

# Test one partner (scripts/partner_harness.py lists each partner's target)
uv run pytest tests/integrations/provider_01 -m partner_integration --run-partner-integration -v
uv run pytest tests/integrations/provider_02 -m partner_integration --run-partner-integration -v
uv run pytest tests/test_actuator_01_live.py -m partner_integration --run-partner-integration -v

# Fail on any skip, as the CI harness does
uv run pytest tests/integrations/provider_01 -m partner_integration --run-partner-integration \
  -p tests.fixtures.require_live -n 0 -v
```

**Credential Configuration:**

1. Copy the template: `cp config/environments/partner-sandbox.env.example config/environments/partner-sandbox.env`
2. Fill in partner sandbox credentials (never commit `partner-sandbox.env`)
3. Source before testing: `source config/environments/partner-sandbox.env`
4. Locally, tests skip when credentials are not configured. The CI harness (`ci-partner-integration.yml`) loads [`require_live`](fixtures/require_live.py), which fails a run on any skip.

**Partner Integration vs. Internal Integration:**

- **Internal Integration (`integration` marker)**: Tests CAGE's internal GKE services, Redis, Langfuse, vLLM — under our operational control
- **Partner Integration (`partner_integration` marker)**: Tests external third-party APIs (the partners listed in [`partner_harness.py`](../scripts/partner_harness.py)) — outside our control, may have sandbox downtime

Partner tests are isolated to prevent external API failures from blocking internal development velocity.

### Filter by marker

```bash
# Only run fast unit tests
uv run pytest tests/ -m unit

# Only run integration tests (also requires --run-integration)
uv run pytest tests/ --run-integration -m integration

# Skip slow tests
uv run pytest tests/ -m "not slow"

# Red-team / adversarial tests
uv run pytest tests/ --run-integration -m red_team
```

### Verbose output with captured stdout

```bash
uv run pytest tests/ -v -s
```

---

## Pytest Markers

Markers fall into two classes. **Every test must carry at least one _selection_
marker** — this is enforced at collection time by a fail-closed guard in
`tests/conftest.py`, which aborts the run if any collected test is unmarked.

### Selection markers (mandatory — pick at least one)

| Marker | Meaning | Enabled by |
|---|---|---|
| `local` | Runs with **no network and no live service**. All I/O is faked (`fakeredis`, `respx`, `TestClient`, `monkeypatch`). | Default |
| `partner_integration` | Runs against **live external partner sandboxes** (the partners in [`partner_harness.py`](../scripts/partner_harness.py)). Requires partner credentials. | `--run-partner-integration` or `make test-partner` |
| `unit` | Scope is a single module/class in isolation. Additive to `local`. | Default |
| `integration` | Requires a live GKE cluster / `cage-deployment` ConfigMap (GKE, OPA, Langfuse, vLLM). | `--run-integration` |
| `service_integration` | Non-GKE container/local-service suites (standalone OPA, Redis `--maxmemory-policy noeviction`, local LangGraph compose). | `--run-service-integration` |
| `toolchain_integration` | Non-GKE local toolchain/CLI conformance suites (`provider_06` Node 22+ / `npm ci`). | `--run-toolchain-integration` |
| `partner_integration` | Hits external partner APIs. Isolated from default integration tests. | `--run-partner-integration` / `--run-live-external` |
| `live_external` | Hits a third-party partner or GCP API. Never combined with `integration`. | `--run-live-external` |
| `chaos` | Fault injection / failover (e.g. Redis primary loss). | `--run-chaos` |
| `load` | Locust load tests on dedicated infrastructure. | Dedicated CI job |
| `e2e` | Live trade flow against a deployed gateway over the mesh (`tests/e2e/`). | `--run-e2e` / `make test-gke-e2e` |

**`local` vs `unit` — the distinction:**

- `local` answers **"can this run on a plane?"** — it describes the *execution
  environment*. It is the marker CI uses to build the offline gate.
- `unit` answers **"how much of the system does this touch?"** — it describes *test
  scope*. A test can be `local` but not `unit` (e.g. an in-process multi-subsystem
  wiring test with everything faked).
- The two are **orthogonal, not synonyms.** The default for a new hermetic test is
  both: `pytestmark = [pytest.mark.unit, pytest.mark.local]`
- A test may never be both `local` and `integration`. If a module contains both kinds,
  split it into two modules (see `test_gateway_connectivity.py` /
  `test_gateway_connectivity_live.py` for the reference pattern).

### Facet markers (additive — never sufficient on their own)

| Marker | Meaning |
|---|---|
| `partner` | External partner adapter and integration tests. |
| `slow` | Takes >10 s, or asserts wall-clock budgets. Exclude with `-m "not slow"`. |
| `regression` | Golden-question behavioural check after a model or policy update. |
| `red_team` | Adversarial / prompt-injection test. |
| `layer_isolation` | Asserts the three-layer import boundary (Gate G3). |
| `financial` | Finance domain plugin (`tests/cage_finance/`). |
| `healthcare` | Healthcare domain plugin (`tests/cage_healthcare/`). |
| `us_fed`, `eu_ecb`, `apac_mas` | Regional compliance posture. Hermetic tests run under the marked region; live tests run only against a deployment in that region (see [Deployment Region](#deployment-region)). |
| `enforcing_posture` | Requires enforcing `CAGE_ENV` + `KMS_GOVERNANCE_KEY` (`is_enforcing() == True`, enabled via `--run-enforcing-posture`; see [Execution Posture](#execution-posture-orthogonal-to-selection--defaults-to-test)). |
| `gke` | GKE target-specific tests requiring Kubernetes primitives or cluster port-forward tunnels. |
| `covers` | Fail-closed reachability target (`"module:qualname"` or `"module:qualname#anchor"`) verified per-test against `coverage.py` `\|run` dynamic contexts by [`scripts/check_fail_closed_coverage.py`](../scripts/check_fail_closed_coverage.py). |
| `covers_exempt` | Categorized exemption (`reason="<category>: <explanation>"`) for fail-closed discovery candidates with no measurable in-process Python source target (e.g. `non-src-target`, `subprocess-target`, `non-hermetic`, `negative-control`, `pure-model`, `omitted-source`). |
| `no_cover` | Disables `pytest-cov` tracing on full-repo gate/scanner self-tests so `--cov-context=test` does not amplify whole-tree AST or CLI checks into 120s worker timeouts. Mutually exclusive with `covers`. |

`check_fail_closed_coverage.py` also enforces a detector-bound monotonic shadow-except ratchet against [`tests/.shadow-except-baseline`](.shadow-except-baseline): outcome-normalizing `try/except` pairs under `src/` and `packages/*/src/` (an earlier specific handler producing an equivalent terminal outcome to a subsequent shadowing catch-all or superclass handler) must stay at or below the tracked ceiling (`--list-shadow-excepts` to inspect, `--update-baseline` to monotonically lower under an unchanged `detector_sha256`, and `--recompute-baseline --reason "..."` only when the detector itself changes). The recorded baseline (`74`) represents **standing historical debt under a non-regression ratchet** — preventing new shadow-except pairs rather than committing to clear all historical items; any optional burn-down prioritizes `oscal_claim_cited` pairs (`33` pairs in modules cited on `read_back`-backed claims in [`compliance/oscal/evidence_claim_census.jsonl`](../compliance/oscal/evidence_claim_census.jsonl), where a dead narrow handler affects a published claim). Uncovered pairs split into two remediation classes tracked independently in `uncovered_breakdown`: `collapse_or_covers_pin` (`58`, clearable by collapsing redundant handlers or pinning the earlier handler with an anchored `@pytest.mark.covers("module:qualname#anchor")`) and `needs_structured_discriminator` (`16` prose-normalized pairs differentiated only by free-text `message`/`error` strings, which cannot be cleared or offset by `@pytest.mark.covers` pins and require a structured `code`/`failure_kind` discriminator or handler collapse).

A facet marker **does not** make a test selectable by any CI gate. A test marked only
`financial` or only `regression` will be rejected by the collection guard.

### Full-Repo Gate Self-Tests (`@pytest.mark.no_cover`)

Tests that invoke repository-wide static gates, `scripts/*.py` CLI validators, or
whole-tree `src/`/`tests/`/`compliance/`/`infra/` scanners against the live repository
must carry `@pytest.mark.no_cover` by default:

```python
@pytest.mark.no_cover
def test_live_repository_passes_gate() -> None:
    assert gate.main([]) == 0
```

**Why:** Coverage tracing (`--cov-branch --cov=src --cov-context=test`) intercepts every
Python frame in the worker process even for `scripts/` modules outside `--cov=src`,
turning whole-tree AST/documentation scans into 120s worker timeouts without producing
useful `src/` coverage signal. Synthetic `tmp_path` negative-control tests stay traced
unless they share a test function with a live-repo scan.

**Enforcement:** [`tests/conftest.py`](conftest.py) (`_assert_no_cover_covers_disjoint`)
forbids mixing `@pytest.mark.covers` and `@pytest.mark.no_cover`, and
[`test_gate_no_cover_convention.py`](unit/test_gate_no_cover_convention.py) detects live-repo
gate/scanner invocations by AST behaviour across all of `tests/` (regardless of test
filename), plus any unclassified `tests/**/test_check_*.py` module.

### Adding a new test module

Place the module marker immediately after the import block:

```python
import pytest

from src.gateway.governance.something import Something

# Hermetic: fakeredis + monkeypatch, no live services.
pytestmark = [pytest.mark.unit, pytest.mark.local]
```

If the guard rejects your module, it will print the offending node IDs and the list of
valid selection markers. Do not work around it by excluding the file from collection.

### Execution Posture (orthogonal to selection — defaults to `test`)

Execution posture (`CAGE_ENV`, resolved by [`resolve_posture()`](../src/gateway/governance/env_posture.py#L60) / [`is_enforcing()`](../src/gateway/governance/env_posture.py#L103)) is an **orthogonal axis** to both selection markers (`unit`, `local`, `integration`, …) and [Deployment Region](#deployment-region):

| Axis | Answers | Default | Enforced by |
|---|---|---|---|
| **Selection marker** | Which CI lane runs this test? (mandatory — pick at least one) | _(none — fails collection)_ | `SELECTION_MARKERS` in [`tests/conftest.py`](conftest.py) |
| **Deployment Region** | Under which jurisdiction's rules does this test run? | `US_FED` | [`fixtures/deployment_region.py`](fixtures/deployment_region.py) |
| **Execution Posture** | Does `is_enforcing()` hold (`staging`/`prod`/`local`) or relax fallbacks (`test`/`dev`/`ci`)? | `test` (permissive / HMAC fallback) | `reset_kms_signer_for_tests` in [`tests/conftest.py`](conftest.py) |

By default, the `autouse` `reset_kms_signer_for_tests` fixture resets `reset_governance_signer()`, forces `CAGE_ENV="test"`, and strips `KMS_GOVERNANCE_KEY` / `KMS_GOVERNANCE_PUBLIC_PEM` so hermetic suites run deterministically offline without GCP KMS credentials.

Because posture is **not** a CI selection axis:
- Never add an enforcing-posture marker (such as `enforcing_posture`) to `SELECTION_MARKERS` — an enforcing test still needs a selection marker (e.g. `[unit, local]` or `[integration]`) so CI lanes select it cleanly.
- To test enforcing startup/runtime behavior instead of permissive fallbacks, opt in explicitly at runtime (via `--run-enforcing-posture` under enforcing `CAGE_ENV` + `KMS_GOVERNANCE_KEY`, paired with fail-loud `is_enforcing()` assertions at test start; see Criterion 2 / [`LOCAL_DEVELOPMENT_POSTURES.md`](../docs/guides/LOCAL_DEVELOPMENT_POSTURES.md) for how `CAGE_ENV` interacts with pytest).

### CBF Ground-Truth & Strict-Mode Opt-Out Guard

[`test_poam_291_cbf_optout_guard.py`](unit/test_poam_291_cbf_optout_guard.py) enforces an AST anti-regression guard (`validate_tests_cbf_optouts`) across `tests/` blocking new Control Barrier Function (CBF) strict-mode, ground-truth, and fence-epoch bypasses:

| Prohibited pattern | Where forbidden | Exemptions allowed? |
|---|---|---|
| `requires_external_ground_truth=False` (kwarg or attribute write) | Everywhere in `tests/` | **Never** (zero exemptions permitted anywhere in `tests/`) |
| `skip_epoch_seed=True` (kwarg) or importing/requesting offline [`make_cbf`](fixtures/cbf.py#L35) | Always in `tests/integration/`, `tests/e2e/`, `tests/live/`, and [`test_stream_invariants_oracle.py`](test_stream_invariants_oracle.py); banned elsewhere unless listed | Unit-only legacy bijection in [`EXEMPT_OPTOUTS`](unit/test_poam_291_cbf_optout_guard.py#L47) |
| `_CBF_STRICT_MODE = False` (`Assign`, `AnnAssign`, `patch`/`monkeypatch`, or `CAGE_CBF_STRICT_MODE=false`) | Always in `tests/integration/`, `tests/e2e/`, `tests/live/`, and [`test_stream_invariants_oracle.py`](test_stream_invariants_oracle.py); banned elsewhere unless listed | Unit-only legacy bijection in [`EXEMPT_OPTOUTS`](unit/test_poam_291_cbf_optout_guard.py#L47) |

**Why this guard exists:** Disabling external ground truth verification, fence-epoch initialization, or strict CBF enforcement lets tests pass when `RECONCILER_KMS_KEY`, reconciler snapshot signatures, or `safety:fence_epoch` wiring are broken or omitted — masking startup/runtime enforcement gaps that fail closed in staging and production (`POAM-2026-291`).

**Exemption-bijection rule (unit tests only):** Existing unit-test uses of `skip_epoch_seed=True` and `_CBF_STRICT_MODE=False` are pinned in [`EXEMPT_OPTOUTS`](unit/test_poam_291_cbf_optout_guard.py#L47) as an exact `(rel_path, qualname, kind) -> rationale` bijection (`>= 20`-char rationale, zero stale entries permitted). Do **not** add new opt-outs or exemptions for integration/E2E/live tests or `requires_external_ground_truth=False` (the guard rejects them even if added to `EXEMPT_OPTOUTS`).

**What to do instead (seed a signed reconciler snapshot):**
1. Seed `safety:fence_epoch` (and `safety:fence_epoch_hwm`) on your sync Redis / `fakeredis` client before constructing [`ControlBarrierFunction`](../src/gateway/governance/safety/cbf_engine.py).
2. Create an asymmetric reconciler signer (e.g. `KMSGovernanceSigner(provider=SoftwareEd25519Provider(key_id=RECONCILER_KID))`) distinct from any gateway seal `kid` (`trust.snapshot_signing_payload(...)` + `trust.build_reconciler_verifier({kid: signer.get_public_key_pem()})`), and publish/reconcile a signed snapshot (e.g. via `GroundTruthReconciler.reconcile(...)` or `ReconciliationResult`).
3. Keep `requires_external_ground_truth` at its default (`True`) and construct the barrier directly instead of calling [`make_cbf`](fixtures/cbf.py#L35).

See [`test_reconciler_trust.py`](test_reconciler_trust.py#L46-L80) for the minimal unit helper (`_signer`, `_signed_snapshot`, `_verifier_for`) and [`test_advisor_proxy_e2e_invariants.py`](integration/test_advisor_proxy_e2e_invariants.py#L863-L962) for the full E2E setup (`safety:fence_epoch` + `GroundTruthReconciler` + [`test_stream_invariants_oracle.py`](test_stream_invariants_oracle.py#L560)).

### Deployment Region

[`fixtures/deployment_region.py`](fixtures/deployment_region.py) resolves one region per session:

| Run | Session region | Region-marked tests |
|---|---|---|
| Hermetic (default) | `US_FED`, whatever the shell or `.env` exports | Run under their marked region: `CAGE_DEPLOYMENT_REGION` and `ControlRegistry` are switched for the test, then restored. |
| Live (`--run-integration` / `--run-e2e`) | `CAGE_DEPLOYMENT_REGION` from the `cage-deployment` ConfigMap in `--cage-namespace` (default `$K8S_NAMESPACE`, else `governance-stack`). The run fails if kubectl can't read it or if an exported value disagrees. | Live tests marked for another region are skipped. |

- One `pytest-logic` CI job therefore covers every region. To run one posture: `uv run pytest tests/ -m eu_ecb`.
- A test may carry at most one region marker. For an invariant that must hold in every region, request the `each_region` fixture, which parametrizes over all jurisdictions.
- Don't gate tests with `skipif(os.environ["CAGE_DEPLOYMENT_REGION"] ...)`: in hermetic runs the region is always `US_FED`.

---

## Environment Variables

Tests read variables from the process environment only. No `.env` file is
loaded, and a hermetic session (no live opt-in flag) refuses to start while a
`.env` file can reach it ([`dotenv_guard.py`](fixtures/dotenv_guard.py)) or
while `GATEWAY_URL` is set in the environment
([`gateway_url_guard.py`](fixtures/gateway_url_guard.py)): litellm loads the
first `.env` above its install directory on import, and a set `GATEWAY_URL`
would send any hermetic test that reads it into a live or port-forwarded
gateway. Every hermetic test also asserts `"GATEWAY_URL" not in os.environ`
before and after running. For a live run, export the variables or pass a file
explicitly: `uv run --env-file .env pytest tests/ --run-integration`.
[`.env.example`](../.env.example) lists the variable names.

### Service URLs

| Variable                      | Default                           | Description                           |
| ----------------------------- | --------------------------------- | ------------------------------------- |
| `GATEWAY_URL`                 | `http://localhost:8080` _(live runs only; unset & refused in hermetic runs)_ | Governance Gateway base URL (port-forward) |
| `BACKEND_URL`                 | `http://localhost:8081`           | Governed Financial Advisor backend    |
| `LANGFUSE_HOST`               | `http://localhost:3001`           | Self-hosted Langfuse instance         |
| `COMPLIANCE_BRIDGE_URL`       | `http://localhost:3002`           | Compliance Bridge API (port-forward)  |
| `VLLM_REASONING_API_BASE`     | `http://localhost:8000/v1`        | vLLM OpenAI-compat inference endpoint |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:3001/api/public/otel/v1/traces` | Langfuse integrated OTLP ingestion endpoint (standalone collector deprecated 2026-05-31) |

### Langfuse Credentials

| Variable                         | Required              | Description                         |
| -------------------------------- | --------------------- | ----------------------------------- |
| `LANGFUSE_PUBLIC_KEY`            | For Langfuse tests    | Public API key                      |
| `LANGFUSE_SECRET_KEY`            | For Langfuse tests    | Secret API key                      |
| `LANGFUSE_COMPLIANCE_PUBLIC_KEY` | For compliance bridge | Dedicated compliance project key    |
| `LANGFUSE_COMPLIANCE_SECRET_KEY` | For compliance bridge | Dedicated compliance project secret |

### Model Configuration

| Variable          | Default                                    | Description                                |
| ----------------- | ------------------------------------------ | ------------------------------------------ |
| `MODEL_REASONING` | `deepseek-ai/DeepSeek-R1-Distill-Llama-8B` | LLM-as-Judge / reasoning model             |
| `MODEL_FAST`      | `Qwen/Qwen2.5-1.5B-Instruct`               | Fast tasks (FSM, classification)           |
| `OPENAI_API_KEY`  | `not-needed-for-local-vllm`                | Set to any non-empty string for local vLLM |

### Governance & Infra

| Variable          | Default                                       | Description                                        |
| ----------------- | --------------------------------------------- | -------------------------------------------------- |
| `OPA_URL`         | `http://localhost:8181`                       | OPA base URL (no path); the decision package comes from the active domain's `DomainConfig.opa_package` |
| `REDIS_URL`       | `redis://localhost:6379`                      | Redis for state management                         |
| `GOVERNANCE_SALT` | _(required)_                                  | HMAC salt for the governance gateway               |
| `K8S_NAMESPACE`   | `governance-stack`                            | Kubernetes namespace (used by `setup_test_env.sh`) |
| `CAGE_DEPLOYMENT_REGION` | _(set by `conftest.py`)_             | Regional compliance profile (`US_FED` \| `EU_ECB` \| `APAC_MAS`). Pinned per session, so an exported value is ignored in hermetic runs and must match the deployment in live runs (see [Deployment Region](#deployment-region)). |

---

## Port-Forward Requirements (Integration Tests)

Integration tests communicate with services running in Kubernetes.
Start all required port-forwards with:

```bash
./setup_test_env.sh
```

The script maps the following ports:

| Local Port | K8s Service                      | Purpose                             |
| ---------- | -------------------------------- | ----------------------------------- |
| `8081`     | `svc/governed-financial-advisor` | Backend API                         |
| `8000`     | `svc/vllm-reasoning`             | vLLM reasoning (LLM judge)          |
| `8001`     | `svc/vllm-service`               | vLLM fast inference (Qwen)          |
| `3001`     | `svc/langfuse-web`               | Langfuse UI & scoring API           |
| `3002`     | `svc/compliance-bridge`          | Compliance Bridge API               |
| ~~`4318`~~ | ~~`svc/otel-collector`~~         | **Deprecated** (best-effort, forwarded by `setup_test_env.sh` if available) |
| `8181`     | `svc/opa`                        | OPA policy engine                   |
| `8080`     | `svc/gateway`                    | Inference Gateway                   |
| `6379`     | `svc/redis`                      | Redis cache                         |


The script accepts `--namespace <ns>` and `--dry-run` flags:

```bash
# Override the K8s namespace
./setup_test_env.sh --namespace my-namespace

# Preview what the script would do without executing
./setup_test_env.sh --dry-run
```

Port-forward logs are written to `/tmp/pf-*.log`.

---

## Fixtures Reference (`tests/conftest.py`)

| Fixture                 | Scope   | Description                                                                                                                     |
| ----------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `backend_url`           | session | Returns `os.environ["BACKEND_URL"]`.                                                                                            |
| `langfuse_client`       | session | Constructs and returns a `Langfuse` SDK client. Skips the test if credentials are missing.                                      |
| `requires_port_forward` | session | Checks connectivity to `BACKEND_URL` and `LANGFUSE_HOST`. Skips the test with a clear message if either service is unreachable. |

---

## Test Files

| File                                  | Markers                    | Description                                                        |
| ------------------------------------- | -------------------------- | ------------------------------------------------------------------ |
| `test_cage_graph.py`                  | `unit`                     | Canonical CAGE graph compilation and 8-node structure verification |
| `test_guardrail_node.py`              | `unit`                     | NeMo input gate — fail-closed behavior, Presidio PII scan          |
| `test_output_rail_node.py`            | `unit`                     | NeMo output rail — PII egress filter, mandatory final node         |
| `test_safety_node.py`                 | `unit`                     | `safety_check_node` — OPA gate, BLOCKED/ESCALATED routing          |
| `test_governance_client.py`           | `unit`                     | `GovernanceClient` structured generation, schema constraints       |
| `test_opa_client.py`                  | `unit`                     | OPA circuit breaker — open/close behavior, DENY-on-failure         |
| `test_symbolic_governor.py`           | `unit`                     | `SymbolicGovernor` OPA + CBF + STPA integration; validates `[CTRL_*]` structured violation payloads |
| `test_consensus_engine.py`            | `unit`                     | Multi-agent consensus engine, unanimity requirement                |
| `test_nemo_actions.py`                | `unit`                     | NeMo Guardrails action handlers                                    |
| `test_pii_integration.py`             | `unit`                     | Presidio PII detection regression guard (PII-004)                  |
| `test_ontology.py`                    | `unit`                     | STPA UCA ontology validation                                       |
| `test_compliance_bridge.py`           | `unit`                     | OSCAL YAML parsing, Pydantic models, FastAPI endpoints             |
| `test_trade_governance_rego.py`       | `unit` / `local`           | `trade_governance.rego` mocked payload and DA-03 OPA CLI checks    |
| `test_trade_governance_rego_live.py`  | `service_integration`      | `trade_governance.rego` live OPA REST API RBAC and fail-closed checks |
| `test_config_manager.py`              | `unit`                     | `ConfigManager` env var resolution                                 |
| `test_redis_config.py`                | `unit`                     | `AsyncRedisClient` configuration and failover behavior             |
| `test_pipeline_compilation.py`        | `unit`                     | KFP v2 Green-Stack pipeline compilation                            |
| `test_profile_check.py`               | `unit`                     | Risk profile handling in the live execution analyst node           |
| `test_governance_contracts.py`        | `unit`                     | Cross-subsystem governance API contracts                           |
| `test_refactor_integrity.py`          | `unit`                     | Import-level regression checks across refactored modules           |
| `test_transpiler_llm.py`              | `unit`                     | Policy transpiler — UCA → Rego and NeMo action codegen             |
| `test_iso_control.py`                 | `unit`                     | ISO 42001 OTel span tagging and control ID propagation             |
| `test_demo.py`                        | `unit`                     | Demo pipeline manager                                              |
| `test_optimistic_graph.py`            | `unit`                     | Legacy `src/graph` shim compilation — 4 nodes, no `safety_check`   |
| `test_optimistic_execution.py`        | `unit`                     | Optimistic concurrency: Redis hazard flag interrupt                |
| `test_evaluator_mcp.py`               | `integration`              | Evaluator → gateway MCP round-trip                                 |
| `test_trades_mcp.py`                  | `integration`              | `execute_trade_action` MCP tool full governance pipeline           |
| `test_gateway_connectivity.py`        | `unit` / `local` / `regression` | Mocked golden-question regression check — no gateway required      |
| `test_gateway_connectivity_live.py`   | `integration`              | Live gateway MCP/chat-proxy reachability and TLS 1.2+ enforcement (POAM-011 / SC-8) |
| `test_provider_01_live.py`            | `partner_integration` / `live_external` / `partner` | FlowSignal (Provider 01) `/cage/validate` ALLOW, REFUSE and ESCALATE over the wire; Cloud Run ID token and application key both enforced; fail-closed on the baseline and evidence routes FlowSignal does not serve |
| `test_provider_02_live.py`            | `partner_integration` / `live_external` / `partner` | Provider 02 CER attestation, Ed25519 signature verification, JWK sync |
| `test_provider_03_live.py`            | `partner_integration` / `live_external` / `partner` | Provider 03 normative baseline, cache staleness, evidence sealing |
| `test_provider_05_live.py`            | `partner_integration` / `live_external` / `partner` | Provider 05 VEIP v0.2: key manifest root verification, all eight warrant scenarios, JCAR-001 alignment |
| `test_provider_05_blueprint_live.py`  | `live_external` / `partner` | Provider 05 VEIP v0.3 blueprint registry. Not deployed, so outside the partner harness |
| `test_actuator_01_live.py`            | `partner_integration` / `live_external` / `partner` | Actuator 01 execution gateway, mTLS wire dispatch, quorum signatures, JCS canonicalization |
| `test_compliance_bridge_infra_events.py` | `unit` / `local`         | `POST /v1/infra/events` — Linkerd mesh producer auth, secret scrubbing, 422 on unregistered event type, durable `evidence_class='INFRA'` persistence |
| `test_infra_events_custody.py`           | `unit` / `local`         | `F-85` / `R-3` custody suite — mesh identity auth & spoofing rejection (`401`/`403`) on `/v1/infra/events` and `/v1/audit/ingest`, server `received_at_utc`, deterministic full-payload `record_hash` + `prev_hash` chain + `EvidenceCustodian`/`CustodyVerifier` round-trip, fail-closed `503`, and `Idempotency-Key` replay/conflict |
| `test_agent_accuracy.py`              | `integration`              | End-to-end agent response accuracy                                 |
| `test_agent_performance.py`           | `integration` / `slow`     | Latency and throughput benchmarks                                  |
| `test_gateway_client_perf.py`         | `integration` / `slow`     | `GatewayClient` performance under concurrent load                  |
| `test_deployment_verification.py`     | `integration`              | Post-deployment pod health and service availability                |
| `test_langfuse_evaluation.py`         | `integration`              | LLM-as-Judge evaluation via Langfuse scoring API                   |
| `test_langfuse_smoke.py`              | `unit`                     | Langfuse SDK connectivity and basic configuration checks           |
| `test_causal_gatekeeper.py`           | `unit`                     | DoWhy causal safety check + SymbolicGovernor integration; dual OTel span (`CTRL_MRM_004` Phase 1, `CTRL_TEL_003` Phase 2) |
| `test_governance_architecture.py`     | `unit`                     | 5-test permanent CI guardrail: no hardcoded regulatory strings, control_mappings.json schema, enum/registry parity, SIEM legacy citation, and orphaned-control detection |
| `test_framework_router.py`            | `unit`                     | 41-test FrameworkRouter matrix: JSON schema integrity (4 frameworks), cache identity, cache isolation, UCA-1–9 coverage, description completeness, narrative rendering, build_summary(), deduplication, unknown-framework error, and sentinel-driven SR 26-2 suppression across US_FED / EU_ECB / APAC_MAS |
| `test_compliance_bridge_smoke.py`     | `integration`              | Compliance Bridge health, SSE, and metrics API smoke tests         |
| `test_harness_nemo_factory.py`        | `unit`                     | LangGraph NeMo harness factory node generation                     |
| `test_harness_opa_factory.py`         | `unit`                     | LangGraph OPA harness factory node generation                      |
| `test_red_teaming.py`                 | `unit`                     | Prompt injection regression tests                                  |
| `red_team/adversarial_red_team.py`    | `red_team` / `integration` | Adversarial jailbreak and prompt injection against full gateway    |
| `governance/test_automated_loop.py`   | `integration`              | End-to-end cybernetic governance feedback loop                     |
| `governance/test_nemo_refinements.py` | `integration`              | NeMo Guardrails refinement trigger via compliance bridge           |
| `test_context_accumulator.py`         | `unit`                     | 15 tests: SHA-256 hash chain construction, tamper detection (node mutation → `verify_integrity()` returns `(False, 0)`), CHAIN_SEALED sentinel, NDJSON export, `chain_root()` genesis seed |
| `test_defer_queue.py`                 | `unit`                     | Hermetic `fakeredis` DeferQueue tests: park/resolve/get/list/expire, `get_confidence_defer_floor() == 0.70`, `db=1` isolation, 4-hour TTL default |
| `test_aarm_mapper.py`                 | `unit`                     | 11-vector ledger completeness, NEUTRALIZED/PARTIAL/EXPOSED scoring, SECURE/DEGRADED/CRITICAL posture classification |
| `test_compliance_bridge_integration.py` | `integration`            | **104-test live GKE suite** (Groups 1–17): audit ingest, controls API, OSCAL export, SSE stream, Langfuse eval dataset, AARM conformance report, Context Accumulator chain integrity, DEFER queue endpoints |
| `test_refusal_receipt_ingestion.py`   | `unit` / `local`           | Serialization of complete RefusalReceipt v3 into evidence stream; preserves 5-part proof chain and proof_hash |
| `test_consequence_token_service.py`   | `unit` / `local`           | In-kernel ConsequenceToken minting, asymmetric signature verification, and TTL expiry |
| `test_content_address.py`             | `unit` / `local`           | SHA-256 immutable ContentAddress kernel primitive and serialization |
| `test_external_hold_generalization.py`| `unit` / `local`           | Dynamic finding-field driven external hold TTL and DeferReason.EXTERNAL_HOLD parity |
| `test_oscal_cer_disclosure.py`        | `unit` / `local`           | OSCAL SSP export wiring with Causal Evidence Record (CER) index links |
| `test_oscal_endpoint_cer_wiring.py`   | `unit` / `local`           | Compliance Bridge FastAPI OSCAL endpoint with CER index attachment |
| `test_provider_02_topology_injection.py` | `unit` / `local`        | Provider 02 graph topology injection and AttestationProvider conformance |
| `test_layer_boundary_gates.py`        | `unit` / `local`           | Gate G3 and G7 layer isolation and vendor-brand boundary checks |
| `test_actuator_01_signer_injection.py`| `unit` / `local`           | ExecutionActuator raw signer injection and clearance generation |
| `test_attestation_aggregator.py`      | `unit` / `local`           | POAM-2026-072: Attestation failure attribution, non-raising provider property isolation, cache retention |
| `test_evidence_stream_preconditions.py` | `unit` / `local`         | Precondition validation enforcing mandatory KMS signing in production/staging postures |
| `load/locustfile.py`                  | `load`                     | Locust load test — sustained concurrent inference traffic          |

---

## CI / CD Notes

- In CI, set all required env vars as repository secrets.
- Integration tests are opt-in via `--run-integration`; they are **not** run in the default
  `pytest tests/` invocation, making the default CI check fast and service-independent.
- To run integration tests in CI, provision a kubeconfig with access to the governance cluster
  and add `./setup_test_env.sh && uv run pytest tests/ --run-integration` as a separate job step.
