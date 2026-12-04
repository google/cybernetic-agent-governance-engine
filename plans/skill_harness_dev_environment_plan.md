# Skill-Driven Harness Development Environment (`cage-client` + `.agents/skills/` + `.cer`)

> **Status:** Design Spec — **Hold scaffolding until [`POAM-2026-291`](../docs/POAM.md) Criterion 3** (enforcing-posture `CAGE_ENV=staging` CI lane and `319`-gap burn-down, target `2026-12-16`) **is complete.**  
> **Scope:** Multi-day developer-experience feature (not a compliance/POA&M finding).

---

## 1. Goal & Problem Statement

CAGE already implements the core components of a deterministic harness architecture:

- **Out-of-process Client SDK (`cage-client` `0.6.0`):** [`CageClient`](../packages/cage-client/src/cage_client/core.py) (`preview()` / `execute_tool()`) and [`cage_client.langgraph`](../packages/cage-client/src/cage_client/langgraph.py) (`governed_node`, `approval_park_node`, `governed_tool_node`) enforce out-of-band `kid` JWKS verification, RFC 8785 JCS binding, and deterministic `derive_plan_step_key()` idempotency.
- **Local SDK Host Runtime (Posture 2):** [`scripts/dev_local.sh`](../scripts/dev_local.sh), [`docker-compose.local-dev.yml`](../docker-compose.local-dev.yml), [`Dockerfile.local-dev`](../deployment/docker/Dockerfile.local-dev), and [`langgraph.json`](../langgraph.json) run `langgraph dev` (`:2024`), CAGE Gateway (`:8080`), OPA (`:8181`), optional Redis (`:6380`), and host Ollama (`:11434`).
- **Offline `SKILL.md` Evaluation & Certification Plane (`src/eval_harness/`):** [`static_linter.py`](../src/eval_harness/static_linter.py) (Stage 0 6-dimension + secret/injection/destructive-command linter), [`runner.py`](../src/eval_harness/runner.py) (`LangGraphRolloutAdapter`, `HttpRolloutAdapter`, `ADKSessionRolloutAdapter`, `MultiAgentRolloutAdapter`), [`gepa_optimizer.py`](../src/eval_harness/gepa_optimizer.py), and `cage-skill-eval` ([`cli.py`](../src/eval_harness/cli.py)) + [`GcpSkillCertifier`](../src/integrations/gcp_eval/cer_publisher.py) (`cage.skill.cer.v2`).
- **Conformance Kit (`cage-conformance`):** [`packages/cage-conformance/`](../packages/cage-conformance/README.md) verifies `GOVERNANCE_TRACE` logs, `cage-audit/3.0` Redis streams, and live `--profile substrate-v1` gateway endpoints.

What is missing is the **connective developer loop** between those four pieces:

1. Zero live `SKILL.md` bundles exist in-tree (only test fixtures in [`tests/fixtures/skill_certification.py`](../tests/fixtures/skill_certification.py)).
2. `SKILL.md` loading is currently wired only inside the offline test runner (`LangGraphRolloutAdapter`), not into a live `cage-client` / `langgraph dev` harness.
3. [`Dockerfile.local-dev`](../deployment/docker/Dockerfile.local-dev) rebuilds slowly when iterating on `packages/cage-client/` because third-party deps and the local wheel build sit in the same `uv sync` step.
4. No single `Makefile` / script loop links Stage 0/1/2 certification (`cage-skill-eval`) with the running Posture 2 Compose stack and `cage-conformance`.

---

## 2. Load-Bearing Design Decisions & Security Invariants

### Decision 1 — Untrusted `SKILL.md` Threat Model & Out-of-Process Enforcement Boundary

**Load-bearing claim:** *Skill-borne prompt injection in `SKILL.md` can misroute model intent or tool selection, but cannot bypass CAGE runtime enforcement or forge execution authority.*

- **Architectural basis:** The semantic-router process (e.g. `langgraph dev` or [`src/governed_financial_advisor/`](../src/governed_financial_advisor/)) holds **no** `SymbolicGovernor`, **no** routing-seal secret or KMS signing key, and **no** direct actuator privilege. Every committing mutation crosses `governed_tool_node` → `CageClient.execute_tool()` → out-of-process Gateway (`/tools/execute` or `/mcp/`), where OPA Rego policies, discrete-time CBFs (atomic Redis Lua + `WATCH/MULTI/EXEC`), and [`verify_and_consume_seal()`](../src/gateway/governance/routing_seal.py) + `ActuatorRegistry` execute independently of model prompts, with caller identity authenticated at Linkerd mTLS ingress (`l5d-client-id` in [`workload_identity.py`](../src/gateway/server/workload_identity.py)).
- **Enforcing gates at `HEAD`:**
  - Gate G3 ([`scripts/check_import_boundaries.py`](../scripts/check_import_boundaries.py)) — prevents kernel/client coupling and keeps model/prompt code out of `src/gateway/`.
  - [`scripts/check_client_sdk_sync.py`](../scripts/check_client_sdk_sync.py) — ensures `cage-client` runs from a standalone non-editable wheel without importing `src` or `proof`.
  - [`tests/unit/test_advisor_sdk_checkpointer_e2e.py`](../tests/unit/test_advisor_sdk_checkpointer_e2e.py) — proves full `DEFER` → durable checkpoint → `interrupt()` → single-use ticket redemption → `CONSUMED` replay refusal against `governed_tool_node` and `approval_park_node`.
  - [`WorkloadIdentityMiddleware`](../src/gateway/server/workload_identity.py) — fails closed (`403`) on unverified ingress workload identity.

### Decision 2 — Signed `.cer` Receipt Verification Over Client-Side Scanner Duplication

**Rejected alternative:** Factoring or copying [`src/eval_harness/static_linter.py`](../src/eval_harness/static_linter.py) into `packages/cage-client/` or a shared client runtime package. Duplicating secret, prompt-injection, confidence-claim, RBAC-claim, and destructive-command patterns across two packages guarantees pattern drift and forces client-side coupling to kernel detectors.

**Adopted design:** Any posture (`dev`, `staging`, `production`) that loads a `SKILL.md` into a harness system prompt **verifies a signed `cage.skill.cer.v2` receipt ([`SkillCertificationReceipt`](../src/eval_harness/harness.py)) fail-closed at load time** — never running Stage 0 lint as a dev-only check:

1. **Out-of-band `kid` verification:** Resolve the signing key by `kid` from an independently configured JWKS / key manifest (matching [`GcsSkillCertificationVerifier`](../src/integrations/gcp_eval/cer_publisher.py) and `JwksKeyResolver`), verifying RFC 8785 JCS canonical bytes (`Ed25519` / `ES256`, never embedded public keys).
2. **Mandatory content-digest binding (`skill_sha256`):** Compute `SHA-256` over the exact `SKILL.md` bytes being loaded and require an exact match against `receipt.skill_sha256` (mirroring `expected_skill_md_bytes` in [`GcsSkillCertificationVerifier.verify_cer_receipt()`](../src/integrations/gcp_eval/cer_publisher.py)). A receipt that attests "some skill passed" without binding its byte digest is rejected fail-closed so a modified `SKILL.md` can never reuse a stale receipt.
3. **Posture parity:** `STATIC_ONLY` receipts (`--stage0-only`) may be accepted only when explicitly opted into in permissive `dev`/`test` (`allow_static_only=True` gated by `CAGE_ENV`), whereas enforcing postures (`staging`, `production`) require Stage 2 evidence (`PAIRED_TRACES` or `LIVE_ROLLOUT`) with `static_lint_score >= min_static_score` and positive lift via `lift_meets_threshold()`. Missing `.cer`, unknown `kid`, invalid signature, or `skill_md_sha256_mismatch` fail closed in **every** posture, including `dev`.

### Decision 3 — Locate Skill Bundles Under `.agents/skills/` (Not Top-Level `skills/`)

[`scripts/check_agents_size.py`](../scripts/check_agents_size.py) (`classify_injected_rel_path()`) already enforces the 24,000-byte context-truncation ceiling (`MAX_BYTES = 24000`) on `SKILL.md` files classified as `"skill"` inside `CUSTOMIZATION_DIRS` (including `.agents`), and [`tests/unit/test_check_agents_size.py`](../tests/unit/test_check_agents_size.py#L63-L80) already models a `tmp_path` skill fixture under `.agents`. Placing skills at a top-level directory outside `CUSTOMIZATION_DIRS` would silently bypass `check_agents_size.py` unless the gate were widened. Establishing `.agents/skills/` also provides the natural in-repo home for `cage-precommit-review` so it is versioned and covered by `check_agents_size.py` (note: [`.gitignore`](../.gitignore#L220) currently ignores `.agents/`, so Phase 2 must unignore `.agents/skills/` or explicitly track new skill bundles).

**Pre-scaffold gate requirement:** Today `check_agents_size.py` matches **zero** `SKILL.md` files on the live repository, and `test_exact_boundary_24000_passes_and_24001_to_24576_band_fails` in [`test_check_agents_size.py`](../tests/unit/test_check_agents_size.py) only tests `.agents/rules/reasoning.md`. Before committing the first real skill under `.agents/skills/`, land a planted `SKILL.md` boundary test (`24,000 B` pass; `24,001 B` and `24,576 B` fail) in `test_check_agents_size.py` so the size gate is proven non-vacuous first.

### Decision 4 — Preserve Non-Editable `cage-client` Wheel Isolation in Local Dev

[`scripts/check_client_sdk_sync.py`](../scripts/check_client_sdk_sync.py) requires `cage-client` to install from a built non-editable wheel in `site-packages` matching `packages/cage-client/src/cage_client/`. Mounting `packages/cage-client/` editable inside `graph-engine` would violate install-mode parity between local dev and shipped containers.

Instead, [`deployment/docker/Dockerfile.local-dev`](../deployment/docker/Dockerfile.local-dev) should keep the third-party dependency layer cached (`uv sync` without rebuilding `cage-client` unnecessarily) and isolate `packages/cage-client` wheel installation into its own fast-rebuilding final layer prior to `COPY src /app/src`.

---

## 3. Target Workspace Layout & Runtime Flow

### Target Skill Bundle Layout

Each skill lives under `.agents/skills/<skill-name>/`:

- `SKILL.md` — YAML frontmatter (`name`, `description` with positive/negative triggers) + ordered workflow + error-recovery instructions (`<= 24,000 B`, passing `cage-skill-eval` Stage 0).
- `SKILL.cer` (or `<skill_sha256>.cer`) — signed `cage.skill.cer.v2` receipt binding `skill_sha256` and evaluated stage digests.
- `scripts/` — pure deterministic Python/CLI helper scripts invoked only as typed tool targets (no LLM logic).
- `evals.json` & `anchors.json` — 4-bucket ACES cases (`explicit`, `implicit`, `contextual`, `negative_control`) and Double Ratchet golden anchors.

### Runtime Execution & Dev Loop

```text
  Offline Certification (Authoring / CI)            Runtime Harness (All Postures)
  ──────────────────────────────────────            ──────────────────────────────
  .agents/skills/<name>/SKILL.md                    SkillLoader verifies SKILL.cer
         │                                                 │ (Ed25519/ES256 out-of-band kid
         ▼                                                 │  + SHA-256 == SKILL.md bytes)
  cage-skill-eval (Stage 0/1/2 + GEPA)                     ▼
         │ signs via GcpSkillCertifier              Semantic-Router LLM (LangGraph)
         ▼                                                 │ emits AIMessage.tool_calls
  cage.skill.cer.v2 (.cer receipt)                         ▼
                                                    governed_tool_node / approval_park_node
                                                           │ CageClient.execute_tool()
                                                           ▼
                                                    Out-of-Process Gateway (:8080)
                                                    (OPA · CBF Lua/WATCH · RoutingSeal · KMS)
```

---

## 4. Sequenced Implementation Phases (After `POAM-2026-291` Criterion 3)

| Phase | Scope | Verification Gate |
|---|---|---|
| **0. Pre-scaffold guard** | Add planted `.agents/skills/<fixture>/SKILL.md` `24,000 B` / `24,001 B` / `24,576 B` boundary test to [`tests/unit/test_check_agents_size.py`](../tests/unit/test_check_agents_size.py). | `test_check_agents_size.py` + `scripts/check_agents_size.py --verbose`. |
| **1. SDK `.cer` verifier & loader** | Add a lightweight `cage.skill.cer.v2` verifier and fail-closed `SkillBundleLoader` in `packages/cage-client/` reusing `_jcs/` + out-of-band `kid` resolution (`JwksKeyResolver` / key manifest) and strict `skill_sha256` byte verification across all postures. | Unit tests in `packages/cage-client/tests/` covering tampered bytes (`skill_md_sha256_mismatch`), unknown `kid`, `STATIC_ONLY` rejection in enforcing postures, plus `check_client_sdk_sync.py`. |
| **2. Starter skill bundle & harness graph** | Author one starter bundle under `.agents/skills/` (with deterministic `scripts/`, `evals.json`, `anchors.json`, and signed `.cer`) and register a reference skill-router graph in [`langgraph.json`](../langgraph.json) wired via `governed_tool_node` and `approval_park_node`. | `cage-skill-eval` Stage 0/1/2 certification + `check_agents_size.py` + adversarial injection misrouting tests proving Gateway boundary still denies out-of-envelope mutations. |
| **3. Local Dev & Conformance loop** | Split `packages/cage-client` wheel build into a fast cached layer in [`Dockerfile.local-dev`](../deployment/docker/Dockerfile.local-dev), mount `./.agents/skills:/app/.agents/skills:ro` in [`docker-compose.local-dev.yml`](../docker-compose.local-dev.yml), and add a `Makefile` target tying `scripts/dev_local.sh`, `cage-skill-eval` (`LANGSMITH_TRACING=false`), and `cage-conformance verify --profile substrate-v1`. | `tests/test_langgraph_sdk_local.py --run-service-integration` + `cage-conformance verify --endpoint http://localhost:8080 --profile substrate-v1`. |
