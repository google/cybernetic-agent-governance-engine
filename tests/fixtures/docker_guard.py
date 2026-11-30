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

"""Keep host ``docker`` unreachable across un-opted-in hermetic test sessions (POAM-2026-263)."""

from __future__ import annotations

from tests.fixtures.cli_guard import (
    CliGuardSpec,
    is_cli_command,
)

ALLOW_HERMETIC_DOCKER_MARKER = "allow_hermetic_docker"
HERMETIC_DOCKER_EXIT_CODE = 98
_DOCKER_BASENAMES = frozenset({"docker", "docker.cmd", "docker.exe"})


class HermeticDockerError(RuntimeError):
    """Raised when an un-opted-in hermetic test attempts to invoke ``docker``."""


def is_docker_command(
    args: object,
    executable: object = None,
    *,
    shell: bool = False,
) -> bool:
    """Return ``True`` when a subprocess invocation directly executes ``docker``."""
    return is_cli_command(args, _DOCKER_BASENAMES, executable, shell=shell)


def direct_docker_refusal_message(nodeid: str, args: object) -> str:
    """Format an actionable fail-closed error for un-opted-in ``docker`` calls."""
    return (
        f"Hermetic test {nodeid} attempted to invoke docker ({args!r}) without mocking "
        f"or @pytest.mark.{ALLOW_HERMETIC_DOCKER_MARKER}.\n"
        "Hermetic [local] / [unit, local] runs never probe host container daemons.\n"
        "Fix by mocking subprocess/docker, installing native binaries in CI, adding "
        f"@pytest.mark.{ALLOW_HERMETIC_DOCKER_MARKER} for an explicit temporary bridge, "
        "or marking a real container test @pytest.mark.integration."
    )


DOCKER_GUARD_SPEC = CliGuardSpec(
    binary_name="docker",
    basenames=_DOCKER_BASENAMES,
    opt_in_marker=ALLOW_HERMETIC_DOCKER_MARKER,
    exit_code=HERMETIC_DOCKER_EXIT_CODE,
    error_type=HermeticDockerError,
    block_host_when_opted_in=False,
    direct_refusal_formatter=direct_docker_refusal_message,
    shim_block_formatter=lambda recorded: (
        f"Hermetic test invoked blocked docker:\n{recorded}\n"
        f"Mock subprocess/docker or add @pytest.mark.{ALLOW_HERMETIC_DOCKER_MARKER} "
        "for an explicit container opt-in."
    ),
)
