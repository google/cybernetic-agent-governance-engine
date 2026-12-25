#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOKS_DIR="$(git rev-parse --git-path hooks)"
mkdir -p "${HOOKS_DIR}"

# Preserve chained hook wrappers that delegate via:
#   orig="$(dirname "$0")/<hook>.<suffix>"
resolve_hook_target() {
  local hook_name="$1"
  local hook_path="${HOOKS_DIR}/${hook_name}"
  if [[ -f "${hook_path}" ]]; then
    local delegated
    delegated="$(sed -n 's#^orig="\$(dirname "\$0")/\('"${hook_name}"'\.[A-Za-z0-9_.-]*\)"$#\1#p' "${hook_path}" | head -n 1)"
    if [[ -n "${delegated}" ]]; then
      printf '%s/%s\n' "${HOOKS_DIR}" "${delegated}"
      return
    fi
  fi
  printf '%s\n' "${hook_path}"
}

echo "→ Installing commit message template..."
git config commit.template "${REPO_ROOT}/.gitmessage"

echo "→ Installing pre-commit hook (ruff, mypy, and deterministic CI gates)..."
PRECOMMIT_FILE="$(resolve_hook_target pre-commit)"
cat > "${PRECOMMIT_FILE}" << 'HOOK'
#!/usr/bin/env bash
# Deterministic pre-commit gate synchronized with .github/workflows/ci.yml
set -euo pipefail

top="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [[ -z "${top}" ]] || [[ ! -f "${top}/scripts/check_import_boundaries.py" ]]; then
  exit 0
fi

common_root="$(cd "$(git rev-parse --git-common-dir)/.." 2>/dev/null && pwd || true)"
venv_bin=""
if [[ -x "${top}/.venv/bin/python" ]]; then
  venv_bin="${top}/.venv/bin"
elif [[ -n "${common_root}" ]] && [[ -x "${common_root}/.venv/bin/python" ]]; then
  venv_bin="${common_root}/.venv/bin"
fi

resolve_tool() {
  local tool="$1"
  local install_hint="${2:-}"
  if [[ -n "${venv_bin}" ]] && [[ -x "${venv_bin}/${tool}" ]]; then
    printf '%s\n' "${venv_bin}/${tool}"
    return 0
  fi
  if command -v "${tool}" >/dev/null 2>&1; then
    command -v "${tool}"
    return 0
  fi
  echo "❌  pre-commit: required tool '${tool}' not found in .venv or PATH." >&2
  if [[ -n "${install_hint}" ]]; then
    echo "    ${install_hint}" >&2
  fi
  exit 1
}

repo_py="$(resolve_tool python)"
repo_ruff="$(resolve_tool ruff)"
repo_mypy="$(resolve_tool mypy)"
repo_opa=""
if [[ -f "${top}/scripts/check_lula_stub_count.py" ]]; then
  repo_opa="$(resolve_tool opa "Install opa 0.70.0 (matching .github/workflows/ci.yml) on PATH; required by scripts/check_lula_stub_count.py.")"
  export PATH="${repo_opa%/*}:${PATH}"
fi

cd "${top}"

common_git_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || git rev-parse --git-common-dir)"
audit_branch="$(git symbolic-ref --short HEAD 2>/dev/null || echo detached)"
audit_tree="$(git write-tree 2>/dev/null || echo unknown)"
inline_progress_file="$(mktemp "${TMPDIR:-/tmp}/cage-precommit-inline.XXXXXX")"

gate_scripts=(
  scripts/check_import_boundaries.py
  scripts/check_posture_guard_integrity.py
  scripts/check_model_free_install.py
  scripts/check_orjson_closure.py
  scripts/check_conformance_sync.py
  scripts/check_client_sdk_sync.py
  scripts/check_jurisdiction_registry.py
  scripts/check_domain_literals.py
  scripts/check_violation_quarantine_ledger.py
  scripts/check_telemetry_literals.py
  scripts/check_vendor_brands.py
  scripts/check_project_id_hygiene.py
  scripts/check_agents_size.py
  scripts/check_doc_references.py
  scripts/check_standard_citations.py
  scripts/check_partner_headers.py
  scripts/check_yaml_unique_keys.py
  scripts/check_write_only_state.py
  scripts/check_scan_normalization.py
  scripts/check_daemon_lifespans.py
  scripts/check_lula_stub_count.py
  scripts/check_poam_lula_divergence.py
  scripts/check_producer_consumer_keys.py
  scripts/check_mechanism_references.py
  scripts/check_advisory_traces.py
  scripts/check_poam_sha_citations.py
  scripts/check_fail_closed_coverage.py
  scripts/check_k8s_terraform_parity.py
  scripts/check_lula_rbac_parity.py
  scripts/check_stpa_freshness.py
  scripts/check_ai600_lula_manifests.py
  scripts/check_command_payload_hygiene.py
  scripts/check_policy_drift.py
  scripts/check_apac_mas_posture.py
  scripts/check_eu_ecb_posture.py
)

gates_total=7  # ruff_check + ruff_format + mypy + 4 inline checks
for gate_script in "${gate_scripts[@]}"; do
  if [[ -f "${gate_script}" ]]; then
    gates_total=$((gates_total + 1))
  fi
done
if [[ -f "scripts/check_ftra_registry_staleness.py" ]]; then
  gates_total=$((gates_total + 1))
fi
if [[ -f "scripts/check_oscal_claim_census.py" ]]; then
  gates_total=$((gates_total + 1))
fi
if [[ -f "scripts/generate_agent_state_schema.py" ]]; then
  gates_total=$((gates_total + 1))
fi
if [[ -f "scripts/derive_controls_manifest.py" && -f "scripts/check_control_reachability.py" ]]; then
  gates_total=$((gates_total + 1))
fi

gates_passed=0
current_gate="setup"

record_precommit_audit() {
  local rc="$1"
  if [[ -f "${inline_progress_file}" ]]; then
    local inline_done inline_current
    inline_done="$(sed -n '1p' "${inline_progress_file}" 2>/dev/null || echo 0)"
    inline_current="$(sed -n '2p' "${inline_progress_file}" 2>/dev/null || echo "")"
    if [[ "${inline_done}" =~ ^[0-9]+$ ]]; then
      gates_passed=$((gates_passed + inline_done))
    fi
    if [[ -n "${inline_current}" ]]; then
      current_gate="${inline_current}"
    fi
    rm -f "${inline_progress_file}"
  fi

  AUDIT_LOG_PATH="${common_git_dir}/cage-precommit-audit.log" \
  AUDIT_BRANCH="${audit_branch}" \
  AUDIT_TREE="${audit_tree}" \
  AUDIT_RC="${rc}" \
  AUDIT_PASSED="${gates_passed}" \
  AUDIT_TOTAL="${gates_total}" \
  AUDIT_FAILED_GATE="${current_gate}" \
  "${repo_py}" - <<'AUDIT_PY' || true
from datetime import datetime, timezone
import os
import pathlib
import sys

log_path = pathlib.Path(os.environ["AUDIT_LOG_PATH"])
branch = os.environ["AUDIT_BRANCH"]
tree = os.environ["AUDIT_TREE"]
rc = int(os.environ["AUDIT_RC"])
passed = int(os.environ["AUDIT_PASSED"])
total = int(os.environ["AUDIT_TOTAL"])
failed_gate = os.environ["AUDIT_FAILED_GATE"]
status = "pass" if rc == 0 else "fail"
ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

existing_lines: list[str] = []
if log_path.is_file():
    existing_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()

had_leak_guard = os.environ.get("CAGE_LEAK_GUARD") == "pass"
premature_marker = f"\tbranch={branch}\ttree={tree}\tgates=9/9\tleak_guard=pass"
if existing_lines and premature_marker in existing_lines[-1]:
    existing_lines.pop()
    had_leak_guard = True

parts = [
    ts,
    f"branch={branch}",
    f"tree={tree}",
    f"status={status}",
    f"exit_code={rc}",
    f"gates={passed}/{total}",
]
if rc != 0:
    parts.append(f"failed_gate={failed_gate}")
if had_leak_guard:
    parts.append("leak_guard=pass")

existing_lines.append("\t".join(parts))
log_path.parent.mkdir(parents=True, exist_ok=True)
log_path.write_text("\n".join(existing_lines) + "\n", encoding="utf-8")

short_tree = tree[:8]
if rc == 0:
    sys.stdout.write(
        f"✅ pre-commit: {passed}/{total} deterministic gates passed "
        f"(status=pass, exit_code=0, branch={branch}, tree={short_tree})\n"
    )
else:
    sys.stderr.write(
        f"❌ pre-commit: gate '{failed_gate}' failed after {passed}/{total} gates "
        f"(status=fail, exit_code={rc}, branch={branch}, tree={short_tree})\n"
    )
AUDIT_PY
}
trap 'record_precommit_audit "$?"' EXIT

run_gate() {
  current_gate="$1"
  shift
  "$@"
  gates_passed=$((gates_passed + 1))
}

run_gate "ruff_check" "${repo_ruff}" check .
run_gate "ruff_format" "${repo_ruff}" format --check .
run_gate "mypy" "${repo_mypy}" src/ scripts/ proof/ packages/*/src/ deployment/

pool_specs=()
for gate_script in "${gate_scripts[@]}"; do
  if [[ -f "${gate_script}" ]]; then
    pool_specs+=("${gate_script}")
  fi
done

if [[ -f "scripts/check_ftra_registry_staleness.py" ]]; then
  pool_specs+=("scripts/check_ftra_registry_staleness.py --strict")
fi

if [[ -f "scripts/check_oscal_claim_census.py" ]]; then
  pool_specs+=("scripts/check_oscal_claim_census.py --verify-rendered docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md")
fi

if [[ -f "scripts/generate_agent_state_schema.py" ]]; then
  pool_specs+=("scripts/generate_agent_state_schema.py --check")
fi

if [[ "${#pool_specs[@]}" -gt 0 ]]; then
  current_gate="gate_pool"
  POOL_PROGRESS_FILE="${inline_progress_file}" \
  POOL_PYTHON="${repo_py}" \
  "${repo_py}" - "${pool_specs[@]}" <<'POOL_PY'
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import pathlib
import shlex
import subprocess
import sys

progress_path = pathlib.Path(os.environ["POOL_PROGRESS_FILE"])
repo_py = os.environ["POOL_PYTHON"]
specs = sys.argv[1:]

# Schedule slowest read-only checks first so tail latency packs cleanly.
slow_rank = {
    "scripts/check_standard_citations.py": 0,
    "scripts/check_producer_consumer_keys.py": 1,
    "scripts/check_doc_references.py": 2,
    "scripts/check_stpa_freshness.py": 3,
    "scripts/check_policy_drift.py": 4,
    "scripts/check_ftra_registry_staleness.py": 5,
    "scripts/check_poam_lula_divergence.py": 6,
    "scripts/check_scan_normalization.py": 7,
    "scripts/check_fail_closed_coverage.py": 8,
    "scripts/check_vendor_brands.py": 9,
    "scripts/check_violation_quarantine_ledger.py": 10,
    "scripts/check_posture_guard_integrity.py": 11,
    "scripts/check_oscal_claim_census.py": 12,
    "scripts/check_daemon_lifespans.py": 13,
    "scripts/check_mechanism_references.py": 14,
    "scripts/check_k8s_terraform_parity.py": 15,
}


def _gate_name(spec: str) -> str:
    return pathlib.Path(shlex.split(spec)[0]).name


def _priority(item: tuple[int, str]) -> tuple[int, int]:
    idx, spec = item
    script = shlex.split(spec)[0]
    return (slow_rank.get(script, 100), idx)


raw_workers = os.environ.get("CAGE_PRECOMMIT_WORKERS", "")
if raw_workers.isdigit() and int(raw_workers) >= 1:
    workers = min(int(raw_workers), len(specs), 16)
else:
    workers = min(max(2, os.cpu_count() or 4), len(specs), 8)


def _run_one(spec: str) -> tuple[str, subprocess.CompletedProcess[str]]:
    argv = [repo_py, *shlex.split(spec)]
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    return spec, proc


progress_path.write_text("0\n" + _gate_name(specs[0]) + "\n", encoding="utf-8")

passed = 0
failures: list[tuple[str, int, str, str]] = []
ordered = [spec for _, spec in sorted(enumerate(specs), key=_priority)]

with ThreadPoolExecutor(max_workers=workers) as pool:
    futures = [pool.submit(_run_one, spec) for spec in ordered]
    for fut in as_completed(futures):
        spec, proc = fut.result()
        gate_label = _gate_name(spec)
        if proc.returncode == 0:
            passed += 1
            current = failures[0][0] if failures else gate_label
            progress_path.write_text(f"{passed}\n{current}\n", encoding="utf-8")
        else:
            failures.append((gate_label, proc.returncode, proc.stdout, proc.stderr))
            for pending in futures:
                pending.cancel()
            progress_path.write_text(
                f"{passed}\n{failures[0][0]}\n", encoding="utf-8"
            )

if failures:
    for gate_label, rc, out, err in failures:
        sys.stderr.write(f"❌  pre-commit gate failed ({gate_label}, rc={rc}):\n")
        if out:
            sys.stderr.write(out if out.endswith("\n") else out + "\n")
        if err:
            sys.stderr.write(err if err.endswith("\n") else err + "\n")
    sys.exit(failures[0][1] or 1)
POOL_PY
  : > "${inline_progress_file}"
  gates_passed=$((gates_passed + ${#pool_specs[@]}))
fi

if [[ -f "scripts/derive_controls_manifest.py" && -f "scripts/check_control_reachability.py" ]]; then
  current_gate="check_control_reachability.py"
  reach_manifest="$(mktemp "${TMPDIR:-/tmp}/cage-reach-manifest.XXXXXX")"
  "${repo_py}" scripts/derive_controls_manifest.py \
    --repo-root . \
    --output "${reach_manifest}" >/dev/null
  reach_rc=0
  "${repo_py}" scripts/check_control_reachability.py \
    --repo-root . \
    --manifest "${reach_manifest}" \
    --allowlist tests/.control-reachability-allowlist.json \
    --baseline tests/.control-reachability-baseline.json \
    --only-failures || reach_rc=$?
  rm -f "${reach_manifest}"
  if [[ "${reach_rc}" -ne 0 ]]; then
    exit "${reach_rc}"
  fi
  gates_passed=$((gates_passed + 1))
fi

INLINE_PROGRESS_FILE="${inline_progress_file}" "${repo_py}" - <<'PY'
import ast
import os
import pathlib
import re
import sys

progress_path = pathlib.Path(os.environ["INLINE_PROGRESS_FILE"])


def _set_progress(done: int, current: str) -> None:
    progress_path.write_text(f"{done}\n{current}\n", encoding="utf-8")


# 1. Apache 2.0 license header check (matches .github/workflows/ci.yml license-check)
_set_progress(0, "license_headers")
missing_headers: list[str] = []
src_root = pathlib.Path("src")
if src_root.is_dir():
    for ext in ("*.py", "*.js", "*.ts", "*.tsx"):
        for p in sorted(src_root.rglob(ext)):
            txt = p.read_text(encoding="utf-8", errors="replace")
            if "Apache License" not in txt and "Copyright 2026" not in txt:
                missing_headers.append(str(p))
if missing_headers:
    sys.stderr.write("pre-commit: missing Apache 2.0 license header in:\n")
    for m in missing_headers:
        sys.stderr.write(f"  {m}\n")
    sys.exit(1)

# 2. Pytest selection-marker contract check (matches tests/conftest.py SELECTION_MARKERS)
_set_progress(1, "pytest_selection_markers")
selection_markers = {
    "unit",
    "local",
    "integration",
    "service_integration",
    "toolchain_integration",
    "load",
    "chaos",
    "live_external",
    "partner_integration",
    "e2e",
}


def markers_in_expr(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Attribute):
            if getattr(sub.value, "attr", None) == "mark":
                found.add(sub.attr)
    return found


offenders: list[str] = []
tests_root = pathlib.Path("tests")
if tests_root.is_dir():
    for p in sorted(tests_root.rglob("test_*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        mod_markers: set[str] = set()
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name) and t.id == "pytestmark":
                        mod_markers |= markers_in_expr(stmt.value)
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.target.id == "pytestmark"
                and stmt.value is not None
            ):
                mod_markers |= markers_in_expr(stmt.value)
        if mod_markers & selection_markers:
            continue
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
                fn_m: set[str] = set()
                for d in stmt.decorator_list:
                    fn_m |= markers_in_expr(d)
                if not (fn_m & selection_markers):
                    offenders.append(f"{p}::{stmt.name}")
            elif isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
                cls_m: set[str] = set()
                for d in stmt.decorator_list:
                    cls_m |= markers_in_expr(d)
                for b in stmt.body:
                    if isinstance(b, ast.Assign):
                        for t in b.targets:
                            if isinstance(t, ast.Name) and t.id == "pytestmark":
                                cls_m |= markers_in_expr(b.value)
                if cls_m & selection_markers:
                    continue
                for b in stmt.body:
                    if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and b.name.startswith("test_"):
                        fn_m = set()
                        for d in b.decorator_list:
                            fn_m |= markers_in_expr(d)
                        if not (fn_m & selection_markers):
                            offenders.append(f"{p}::{stmt.name}::{b.name}")
if offenders:
    sys.stderr.write(
        f"pre-commit: pytest selection-marker contract violation ({len(offenders)} unmarked test(s)):\n"
    )
    for o in offenders[:15]:
        sys.stderr.write(f"  {o}\n")
    sys.exit(1)

# 3. NeMo ConfigMap snapshot freshness for all config/rails/ files (matches ci.yml nemo-freshness-check)
_set_progress(2, "nemo_configmap_freshness")
configmap_path = pathlib.Path("infra/modules/nemo_guardrails/nemo-rails-configmap.yaml")
rails_dir = pathlib.Path("config/rails")
if configmap_path.is_file() and rails_dir.is_dir():
    import yaml

    cm_doc = yaml.safe_load(configmap_path.read_text(encoding="utf-8"))
    cm_data = cm_doc.get("data", {}) if isinstance(cm_doc, dict) else {}
    disk_files = {
        p.name: p.read_text(encoding="utf-8")
        for p in sorted(rails_dir.iterdir())
        if p.is_file() and not p.name.startswith(".") and p.suffix in {".py", ".yml", ".yaml", ".co"}
    }
    if not isinstance(cm_data, dict) or set(cm_data.keys()) != set(disk_files.keys()):
        missing = sorted(set(disk_files.keys()) - set(cm_data.keys() if isinstance(cm_data, dict) else set()))
        extra = sorted(set(cm_data.keys() if isinstance(cm_data, dict) else set()) - set(disk_files.keys()))
        sys.stderr.write(
            f"pre-commit: infra/modules/nemo_guardrails/nemo-rails-configmap.yaml keys diverge from config/rails/ (missing={missing}, extra={extra}); run 'make update-nemo-configmap'.\n"
        )
        sys.exit(1)
    for fname, canonical in disk_files.items():
        if cm_data.get(fname) != canonical:
            sys.stderr.write(
                f"pre-commit: infra/modules/nemo_guardrails/nemo-rails-configmap.yaml {fname} snapshot is stale; run 'make update-nemo-configmap'.\n"
            )
            sys.exit(1)

# 4. Lula manifest README count parity (matches ci.yml lula-ai600-validation via shared D3 helper)
_set_progress(3, "lula_readme_parity")
if pathlib.Path("compliance/lula/README.md").is_file():
    from scripts.check_lula_stub_count import verify_readme_manifest_count

    ok_lula_cnt, disk_count, readme_count, _msg = verify_readme_manifest_count(pathlib.Path(".").resolve())
    if not ok_lula_cnt:
        sys.stderr.write(
            f"pre-commit: lula-validation-*.yaml manifest count ({disk_count}) != README unique references ({readme_count}).\n"
        )
        sys.exit(1)

_set_progress(4, "complete")
PY
HOOK

chmod +x "${PRECOMMIT_FILE}"

echo "→ Installing commit-msg hook (Conventional Commits lint)..."
HOOK_FILE="$(resolve_hook_target commit-msg)"
cat > "${HOOK_FILE}" << 'HOOK'
#!/usr/bin/env bash
# Enforce Conventional Commits format
COMMIT_MSG_FILE="$1"
COMMIT_MSG=$(cat "$COMMIT_MSG_FILE")

# Strip comment lines
SUBJECT=$(grep -m 1 -v '^#' <<<"$COMMIT_MSG" || true)

# Allow empty (amend with no message change) and merge commits
if [[ -z "$SUBJECT" ]] || grep -qE '^Merge ' <<<"$SUBJECT"; then
  exit 0
fi

PATTERN='^(feat|fix|docs|style|refactor|perf|test|chore|ci|revert)(\([a-z0-9/_-]+\))?(!)?: .{1,72}$'

if ! grep -qE "$PATTERN" <<<"$SUBJECT"; then
  echo ""
  echo "❌  Commit message does not follow Conventional Commits format."
  echo ""
  echo "    Expected: <type>(<scope>): <description>"
  echo "    Types:    feat | fix | docs | style | refactor | perf | test | chore | ci | revert"
  echo "    Example:  feat(gateway): add Redis rate limiter"
  echo ""
  echo "    Your subject line was:"
  echo "    → $SUBJECT"
  echo ""
  exit 1
fi

# Warn if subject line exceeds 72 chars
LENGTH=${#SUBJECT}
if [[ $LENGTH -gt 72 ]]; then
  echo "⚠️   Subject line is ${LENGTH} chars (recommended ≤72)."
fi

exit 0
HOOK

chmod +x "${HOOK_FILE}"

echo "→ Installing pre-push hook (block pushes to protected branches + validate pushed branch names)..."
PREPUSH_FILE="$(resolve_hook_target pre-push)"
cat > "${PREPUSH_FILE}" << 'HOOK'
#!/usr/bin/env bash
# Refuse a push that updates or deletes a protected branch, and a branch push
# whose remote name breaks the naming convention (per AGENTS.md).
#
# Git writes one line per ref it is about to update to stdin:
#   <local ref> <local object name> <remote ref> <remote object name>
# Both checks read the remote ref, never the checked-out branch, so
# `git push origin HEAD:main` is refused from a feature branch and
# `git push origin v3.3.0` is allowed from main. Only refs/heads/* is checked:
# tags and other refs pass.
set -uo pipefail

PROTECTED_BRANCHES="main"

# Standard: (type)/(description). Hotfix: hotfix/(version)-(description).
# Same pattern as the Branch Name Validator job in .github/workflows/ci.yml,
# which also admits the dependabot/* branches GitHub creates.
PATTERN='^(feat|fix|docs|refactor|ci|test|chore|spike)/[a-z0-9]([a-z0-9-]{0,28}[a-z0-9])?$|^hotfix/v?[0-9]+\.[0-9]+\.[0-9]+-[a-z0-9]([a-z0-9-]{0,28}[a-z0-9])?$'

refuse_protected() {
  echo ""
  echo "❌  Direct push to '$1' is not allowed."
  echo "    Please create a feature branch and open a pull request:"
  echo "    git checkout -b feat/<your-feature>"
  echo ""
}

refuse_name() {
  echo ""
  echo "❌  Branch name '$1' does not follow the project's naming convention."
  echo "    See AGENTS.md for full rules. Valid patterns:"
  echo ""
  echo "    feat/<desc>     — new feature"
  echo "    fix/<desc>      — bug fix"
  echo "    docs/<desc>     — documentation"
  echo "    refactor/<desc> — code restructuring"
  echo "    ci/<desc>       — CI/CD changes"
  echo "    test/<desc>     — test additions"
  echo "    chore/<desc>    — maintenance"
  echo "    hotfix/<ver>-<desc> — production hotfix"
  echo "    spike/<desc>    — experiment"
  echo ""
  echo "    Where <desc> is lowercase kebab-case, ≤30 chars, no underscores."
  echo ""
  echo "    To fix: git branch -m <type>/<description>, then push again."
  echo ""
}

status=0
while read -r _local_ref local_oid remote_ref _remote_oid; do
  case "$remote_ref" in
    refs/heads/*) branch="${remote_ref#refs/heads/}" ;;
    *) continue ;;
  esac

  # Check 1: a protected branch is never updated, created or deleted by a push.
  for protected in $PROTECTED_BRANCHES; do
    if [[ "$branch" == "$protected" ]]; then
      refuse_protected "$branch"
      status=1
      continue 2
    fi
  done

  # A deletion (all-zero local object name) creates no branch to name-check.
  if [[ -z "${local_oid//0/}" ]]; then
    continue
  fi

  # Check 2: the branch name the remote will hold.
  if ! grep -qE "$PATTERN" <<<"$branch"; then
    refuse_name "$branch"
    status=1
  fi
done

exit "$status"
HOOK

chmod +x "${PREPUSH_FILE}"

echo ""
echo "✅  Git hooks installed successfully."
echo "    commit.template        → .gitmessage"
echo "    ${PRECOMMIT_FILE} → Ruff, mypy, and deterministic CI gates"
echo "    ${HOOK_FILE} → Conventional Commits lint"
echo "    ${PREPUSH_FILE}  → Protected branch guard + branch name validator"
if ! command -v opa >/dev/null 2>&1 && [[ ! -x "${REPO_ROOT}/.venv/bin/opa" ]]; then
  echo "⚠️   Note: 'opa' was not found in .venv or PATH; install opa 0.70.0 before committing (required by scripts/check_lula_stub_count.py)."
fi
echo ""
echo "    Run 'git commit' to see the template."
echo "    The pre-push hook refuses pushes to main and checks the name of every"
echo "    branch you push, whichever branch is checked out. Tags are not checked."
