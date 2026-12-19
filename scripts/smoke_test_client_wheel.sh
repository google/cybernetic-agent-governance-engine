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

# Built-wheel smoke gate for packages/cage-client (POAM-2026-321):
#   Phase 1 (bare wheel, zero optional extras): proves `import cage_client`,
#   `import cage_client.langgraph`, and `tests/test_cage_client_standalone.py`
#   succeed with zero `langgraph`, `langchain_core`, `h2`, or `orjson`, and that
#   invoking lazy LangGraph runtime resolution without peer `langgraph` raises
#   an explicit ImportError naming `langgraph>=1.0.0` / `langchain-core>=1.0.0`.
#   Phase 2 (`[http2]` extra): proves `${WHEEL_PATH}[http2]` resolves `h2`
#   with zero `langgraph`, `langchain_core`, or `orjson`, and passes the
#   standalone suite against the built wheel.

set -euo pipefail

if [[ $# -gt 0 ]]; then
  echo "Unexpected arguments: $* (smoke_test_client_wheel.sh runs Bare + [http2] only)" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT/packages/cage-client"

rm -rf dist
uv build

CLIENT_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')"
WHEEL_PATH="dist/cage_client-${CLIENT_VERSION}-py3-none-any.whl"
SMOKE_TMP="$(mktemp -d)"
SMOKE_VENV="${SMOKE_TMP}/wheel-venv"
LOCK_CONSTRAINTS="${SMOKE_TMP}/uv-constraints.txt"
cleanup() {
  rm -rf "$SMOKE_TMP"
}
trap cleanup EXIT

(
  cd "$REPO_ROOT"
  uv export --locked --no-hashes --no-emit-workspace --all-extras --all-groups --format requirements.txt
) | python3 -c 'import re, sys; pat = re.compile(r"^[A-Za-z0-9_.-]+=="); [sys.stdout.write(line) for line in sys.stdin if pat.match(line)]' > "$LOCK_CONSTRAINTS"

echo "=== Phase 1: bare wheel smoke (${WHEEL_PATH}, zero optional extras) ==="
uv venv "$SMOKE_VENV"
uv pip install --python "$SMOKE_VENV/bin/python" --constraint "$LOCK_CONSTRAINTS" "$WHEEL_PATH" pytest
SMOKE_VENV="$SMOKE_VENV" CLIENT_VERSION="$CLIENT_VERSION" "$SMOKE_VENV/bin/python" -I - <<'EOF'
import importlib
import importlib.util
import os
import pathlib
import sys

import cage_client

expected_version = os.environ["CLIENT_VERSION"]
smoke_venv = pathlib.Path(os.environ["SMOKE_VENV"]).resolve()
pkg_file = pathlib.Path(cage_client.__file__).resolve()

assert cage_client.__version__ == expected_version, cage_client.__version__
assert smoke_venv in pkg_file.parents, (
    f"cage_client loaded from {pkg_file}, expected inside {smoke_venv}"
)
for optional_mod in ("langgraph", "langchain_core", "h2", "orjson"):
    assert importlib.util.find_spec(optional_mod) is None, (
        f"bare wheel environment unexpectedly resolved optional dependency {optional_mod!r}"
    )
    assert optional_mod not in sys.modules, (
        f"import cage_client unexpectedly loaded {optional_mod!r}"
    )
assert "cage_client.langgraph" not in sys.modules, (
    "import cage_client unexpectedly loaded cage_client.langgraph at top level"
)

# POAM-2026-321: cage_client.langgraph stays importable without langgraph installed,
# while invoking its lazy runtime helper without peer dependencies fails cleanly.
lg_mod = importlib.import_module("cage_client.langgraph")
try:
    lg_mod._load_langgraph_symbol("langgraph.types", "Command")
except ImportError as exc:
    msg = str(exc)
    assert "langgraph>=1.0.0" in msg and "langchain-core>=1.0.0" in msg, msg
else:
    raise AssertionError("Expected ImportError when invoking lazy LangGraph loader without langgraph")

print(f"Verified bare wheel: {pkg_file} version={cage_client.__version__}")
EOF
"$SMOKE_VENV/bin/pytest" tests/test_cage_client_standalone.py -v -o addopts="" -W ignore::pytest.PytestUnknownMarkWarning

echo "=== Phase 2: [http2] extra smoke (${WHEEL_PATH}[http2], zero orjson/langgraph) ==="
uv pip install --python "$SMOKE_VENV/bin/python" --constraint "$LOCK_CONSTRAINTS" "${WHEEL_PATH}[http2]"
"$SMOKE_VENV/bin/python" -I - <<'EOF'
import importlib.util

import h2

assert h2.__name__ == "h2"
for excluded_mod in ("langgraph", "langchain_core", "orjson"):
    assert importlib.util.find_spec(excluded_mod) is None, (
        f"[http2] wheel unexpectedly resolved {excluded_mod!r}"
    )
print("Verified [http2] wheel: h2 present and langgraph/orjson absent")
EOF
"$SMOKE_VENV/bin/pytest" tests/test_cage_client_standalone.py -v -o addopts="" -W ignore::pytest.PytestUnknownMarkWarning
