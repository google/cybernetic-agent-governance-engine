# Local Linux `pytest -m "local or unit"` Baseline (post `#1049`, `#1050`, `#1048` + loopback `NO_PROXY`)

**Date:** `2026-12-05`  
**Host:** `x86_64` Linux workstation (`CPython 3.12.16`)  
**Base Commit:** `5de95ac2` + `tests/conftest.py` loopback `NO_PROXY` fix (`tests/unit/test_conftest_loopback_no_proxy.py`)  
**Baseline Summary (Interactive Shell):** **`13,793 passed / 12 skipped / 0 failed`** (`13,805` collected in `tests/ packages/cage-client/tests/ -m "local or unit"`, `269` live/opt-in deselected out of `14,074` total tests).  
**Backgrounded Tool-Runner Observation (`SIGHUP=SIG_IGN`):** `13,792 passed / 12 skipped / 1 failed` (`tests/infrastructure/test_gke_load_test_script.py::test_hangup_restores_the_original_count` returned `0` instead of `129` only because the non-interactive tool runner ignores `SIGHUP`; under `signal.SIG_DFL` it passes `1 passed`).

---

## 1. Verbatim Invocation

```bash
export PATH="$HOME/.local/bin:$PATH"
export CAGE_ENV="test"
export OPENAI_API_KEY="sk-dummy"
export MODEL_REASONING="casperhansen/deepseek-r1-distill-qwen-14b-awq"
export MODEL_FAST="Qwen/Qwen2.5-7B-Instruct"
export VLLM_API_KEY="dummy"
export VLLM_GATEWAY_URL="http://localhost:8081/v1"
export REDIS_URL="redis://localhost:6379/0"
export OPA_URL="http://localhost:8181"
export LANGFUSE_HOST="http://localhost:3000"
export LANGFUSE_PUBLIC_KEY="pk-dummy"
export LANGFUSE_SECRET_KEY="sk-dummy"

uv run --no-sync pytest -p no:langsmith -p no:langsmith_plugin \
  tests/ packages/cage-client/tests/ -m "local or unit" \
  -n 12 --dist=loadscope --no-cov --tb=short -r sfxX
```

**Notes on reproduction parameters:**
- **Worker count (`-n 12 --no-cov`):** `-n 12` is pinned explicitly rather than `-n auto` (`24` workers on this host) because the suite is sensitive to xdist concurrency: under `-n 24` with `--cov-context=test`, workers hit `.coverage` SQLite schema/file contention (`no such table: context`) and two worker crashes (`gw12`, `gw17`).
- **Proxied environments:** [`tests/conftest.py`](../../tests/conftest.py) (`bypass_proxy_for_loopback`) automatically appends `127.0.0.1`, `localhost`, and `::1` to `NO_PROXY` / `no_proxy` for the session while preserving existing non-loopback entries, so loopback test servers work without clearing corporate/sandbox `HTTP_PROXY` / `HTTPS_PROXY` variables.
- **`SIGHUP` runner artifact:** In non-interactive automation wrappers that inherit `SIGHUP=SIG_IGN`, `tests/infrastructure/test_gke_load_test_script.py::test_hangup_restores_the_original_count` exits `0` instead of `129` (`assert 0 == 129`). Verified directly under `signal.signal(signal.SIGHUP, signal.SIG_DFL)`: `1 passed in 25.68s`.

---

## 2. Verified Host Toolchain

| Tool | Version | Location / Alignment |
|---|---|---|
| Python | `CPython 3.12.16` | `.venv` (`311` packages via `uv 0.13.13`, `uv sync --frozen --all-groups --all-extras`) |
| `helm` | `v3.17.3+ge4da497` | `$HOME/.local/bin/helm` (bit-identical to CI [`scripts/install_pinned_helm.sh`](../../scripts/install_pinned_helm.sh)) |
| `jq` | `jq-1.8.2` | `$HOME/.local/bin/jq` |
| `opa` / `lula` | `0.70.0` / `v0.16.0` | `$HOME/.local/bin/{opa,lula}` (matches CI `pytest-logic` pins) |
| `terraform` | `v1.15.8` | `$HOME/.local/bin/terraform` (no pre-initialized root `.terraform/providers` on host) |
| `node` / `npm` | `v22.23.5` / `10.9.9` | `$HOME/.local/opt/node-v22.23.5-linux-x64` |
| `zsh` / `shellcheck` / `podman` / `gcloud` / `kubectl` / `gh` | Host binaries | Installed locally (`zsh` required for `infra/load_env.sh` test) |

---

## 3. Complete Delta Reconciliation vs. Initial Migration Sweep

Initial pre-`jq` / pre-`#1049`/`#1050` sweep recorded `15 failed, 13,732 passed, 56 skipped` (`13,803` collected in `local or unit`).

### Collection Denominator (`13,803 -> 13,805`)
Collection remained at `13,803` across `#1049` and `#1050` **by net-zero coincidence**, before rising `+2` from the proxy-fixture unit tests:
- **PR `#1049` (`e117eaca`): net `-1`** in `local or unit` — excluded operator-local `terraform.auto.tfvars` from `_committed_profiles` (`-2` parametrizations across `PROFILES`-parametrized tests in [`tests/infrastructure/test_inference_backend_gke.py`](../../tests/infrastructure/test_inference_backend_gke.py)), and added `+1` new test (`test_committed_profiles_excludes_operator_local_tfvars`).
- **PR `#1050` (`c30ed2df`): net `+1`** in `local or unit` — added `+1` unit test (`test_mesh_conformance_chart_renderer_fails_closed_when_helm_missing` in [`tests/test_workload_identity_middleware.py`](../../tests/test_workload_identity_middleware.py)). *(Its `test_compliance_bridge_integration.py` splits added `+3` tests inside the deselected `@integration` suite, which is outside `local or unit`.)*
- **Loopback `NO_PROXY` PR: `+2`** unit tests in [`tests/unit/test_conftest_loopback_no_proxy.py`](../../tests/unit/test_conftest_loopback_no_proxy.py).
- **Sum:** `13,803 - 2 + 1 + 1 + 2 = 13,805`.

### Pass / Fail / Skip Outcome Delta (`13,732 -> 13,793`, `+61 passed`)
- **`+55 passed`** from installing `jq-1.8.2` (`44` prior skips + `11` prior failures).
- **`+1 passed`** from `#1049`'s `zsh` parameter-expansion fix in [`infra/load_env.sh`](../../infra/load_env.sh) (`test_ef13a_load_env_sh_supports_bash_and_zsh_sourcing`; the other `2` prior failures were the `terraform.auto.tfvars` parametrizations removed above).
- **`+2 passed`** newly added tests in `#1049` (`test_committed_profiles_excludes_operator_local_tfvars`) and `#1050` (`test_mesh_conformance_chart_renderer_fails_closed_when_helm_missing`, while `test_mesh_conformance_chart_renderer_matches_app_policy` also switched from synthetic YAML to real `helm` rendering).
- **`+1 passed`** from running `test_hangup_restores_the_original_count` under interactive `SIGHUP=SIG_DFL` vs. `SIGHUP=SIG_IGN`.
- **`+2 passed`** from [`tests/unit/test_conftest_loopback_no_proxy.py`](../../tests/unit/test_conftest_loopback_no_proxy.py).
- **Check:** `13,732 + 55 + 1 + 2 + 1 + 2 = 13,793 passed`; `13,793 + 12 skipped + 0 failed = 13,805`.

---

## 4. Remaining `12` Skips

| Count | Test File | Reason | Relation to `#1048` / Gaps |
|---:|---|---|---|
| 5 | [`tests/test_tla_specs_proof.py`](../../tests/test_tla_specs_proof.py) | `TLA_TOOLS_JAR not set` | Expected on host without `tla2tools.jar`; enforced in `.github/workflows/tlc-model-check.yml`. |
| 3 | [`tests/test_oscal_ssp_exporter.py`](../../tests/test_oscal_ssp_exporter.py) (`TestNarrativeSources`) | `system-security-plan.yaml`, `system-security-plan-eu-ecb.yaml`, and `system-security-plan-apac-mas.yaml` have no narrative source | **Confirmed unrelated to `#1048`:** `narrative_source_for()` looks up `<stem>.json` under `config/oscal/narratives/`, which exists solely for `component-definition.json` (`F-82` Gate G3/G8 isolation). SSP declarations in `#1048` live directly in exporter/YAML outputs and are checked by `oscal_ssp_exporter export --check`. |
| 1 | [`tests/test_distributed_cbf_proof.py`](../../tests/test_distributed_cbf_proof.py) | `TLA_TOOLS_JAR not set` | Expected without `tla2tools.jar`. |
| 1 | [`tests/infrastructure/test_gke_database_encryption_workaround.py`](../../tests/infrastructure/test_gke_database_encryption_workaround.py) | `terraform or initialized .terraform/providers not present on this runner; enforced unconditionally in CI job 'Terraform Tests (gcp-gke, mock providers)'` | Expected until root `.terraform/providers` is initialized. |
| 1 | [`tests/unit/test_poam_291_enforcing_harness.py`](../../tests/unit/test_poam_291_enforcing_harness.py) | `Enforcing-posture test — pass --run-enforcing-posture with enforcing CAGE_ENV and KMS_GOVERNANCE_KEY to execute.` | Opt-in enforcing-posture harness (`POAM-2026-291`). |
| 1 | [`tests/test_memorystore_live_wait.py`](../../tests/test_memorystore_live_wait.py) | `Live external test — hits partner APIs. Pass --run-live-external to enable.` | Opt-in live external probe. |
