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

# Built-wheel smoke gate for packages/cage-client:
#   --mode bare-http2:
#     Phase 1 (bare wheel, zero optional extras): proves `import cage_client` and
#     the core standalone suite succeed with zero `langgraph`, `langchain_core`,
#     `h2`, or `orjson`.
#     Phase 2 (`[http2]` extra): proves `${WHEEL_PATH}[http2]` resolves `h2`
#     with zero `langgraph`, `langchain_core`, or `orjson`, and passes the
#     standalone suite against the built wheel.
#   --mode full (default during POAM-2026-321 Stages 1-3 transition):
#     Runs Phase 1 bare wheel plus legacy `[langgraph]` extra full suite.

set -euo pipefail

MODE="full"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --mode=*)
      MODE="${1#*=}"
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "$MODE" in
  full|bare-http2) ;;
  *)
    echo "Unsupported --mode: $MODE (expected full or bare-http2)" >&2
    exit 2
    ;;
esac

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
SMOKE_VENV="$SMOKE_VENV" CLIENT_VERSION="$CLIENT_VERSION" CHECK_NO_H2="$MODE" "$SMOKE_VENV/bin/python" -I - <<'EOF'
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
forbidden = ["langgraph", "langchain_core", "orjson"]
if os.environ.get("CHECK_NO_H2") == "bare-http2":
    forbidden.append("h2")
for optional_mod in forbidden:
    assert importlib.util.find_spec(optional_mod) is None, (
        f"bare wheel environment unexpectedly resolved optional dependency {optional_mod!r}"
    )
    assert optional_mod not in sys.modules, (
        f"import cage_client unexpectedly loaded {optional_mod!r}"
    )
assert "cage_client.langgraph" not in sys.modules, (
    "import cage_client unexpectedly loaded cage_client.langgraph at top level"
)
print(f"Verified bare wheel: {pkg_file} version={cage_client.__version__}")
EOF
"$SMOKE_VENV/bin/pytest" tests/test_cage_client_standalone.py -v -o addopts="" -W ignore::pytest.PytestUnknownMarkWarning

if [[ "$MODE" == "bare-http2" ]]; then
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
else
  echo "=== Phase 2: [langgraph] extra smoke (${WHEEL_PATH}[langgraph]) ==="
  uv pip install --python "$SMOKE_VENV/bin/python" --constraint "$LOCK_CONSTRAINTS" "${WHEEL_PATH}[langgraph]"
  "$SMOKE_VENV/bin/pytest" tests/ -v -o addopts="" -W ignore::pytest.PytestUnknownMarkWarning
fi
