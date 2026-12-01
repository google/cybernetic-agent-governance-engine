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

"""Keep host ``gcloud`` unreachable across every hermetic test session."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from tests.fixtures.cli_guard import (
    CliGuardSpec,
    discover_host_cli_dirs,
    ensure_cli_blocker_dir,
    is_cli_command,
    targets_host_cli_dir,
)
from tests.fixtures.cli_guard import (
    guard_subprocess_env as _guard_subprocess_env,
)

ALLOW_HERMETIC_GCLOUD_MARKER = "allow_hermetic_gcloud"
HERMETIC_GCLOUD_EXIT_CODE = 97
_GCLOUD_BASENAMES = frozenset({"gcloud", "gcloud.cmd", "gcloud.exe"})


class HermeticGcloudError(RuntimeError):
    """Raised when an un-opted-in hermetic test attempts to invoke ``gcloud``."""


def discover_host_gcloud_dirs(path_value: str | None = None) -> tuple[str, ...]:
    """Return every directory on ``PATH`` that holds a host ``gcloud`` binary."""
    return discover_host_cli_dirs(_GCLOUD_BASENAMES, "gcloud", path_value)


def is_gcloud_command(
    args: object,
    executable: object = None,
    *,
    shell: bool = False,
) -> bool:
    """Return ``True`` when a subprocess invocation directly executes ``gcloud``."""
    return is_cli_command(args, _GCLOUD_BASENAMES, executable, shell=shell)


def targets_host_gcloud_dir(
    args: object,
    executable: object,
    host_gcloud_dirs: Iterable[str],
    *,
    shell: bool = False,
) -> bool:
    """Return ``True`` when an explicit path points directly at a host ``gcloud`` dir."""
    return targets_host_cli_dir(
        args, executable, host_gcloud_dirs, _GCLOUD_BASENAMES, shell=shell
    )


def ensure_gcloud_blocker_dir(blocker_dir: Path, sentinel_log: Path) -> Path:
    """Create a fail-closed ``gcloud`` blocker executable in ``blocker_dir``."""
    return ensure_cli_blocker_dir(
        blocker_dir,
        sentinel_log,
        binary_name="gcloud",
        exit_code=HERMETIC_GCLOUD_EXIT_CODE,
        guard_label="hermetic-gcloud-guard",
    )


def guard_subprocess_env(
    env: Mapping[str, str] | None,
    *,
    blocker_dir: Path,
    opted_in: bool,
    host_gcloud_dirs: Iterable[str] = (),
) -> dict[str, str]:
    """Return child ``env`` with ``blocker_dir`` positioned per opt-in policy."""
    return _guard_subprocess_env(
        env,
        blocker_dir=blocker_dir,
        opted_in=opted_in,
        host_dirs=host_gcloud_dirs,
        block_host_when_opted_in=True,
    )


def direct_refusal_message(nodeid: str, args: object) -> str:
    """Format an actionable fail-closed error for un-opted-in ``gcloud`` calls."""
    return (
        f"Hermetic test {nodeid} attempted to invoke gcloud ({args!r}) without mocking "
        f"or @pytest.mark.{ALLOW_HERMETIC_GCLOUD_MARKER}.\n"
        "Hermetic [unit, local] runs never probe host gcloud auth/config state.\n"
        "Fix by mocking _gcloud / subprocess.run, setting CAGE_CALLER_PRINCIPAL / "
        "CAGE_GCP_ACCESS_TOKEN, adding @pytest.mark.allow_hermetic_gcloud for an explicit "
        "stub test, or marking a real cluster test @pytest.mark.integration / live_external."
    )


GCLOUD_GUARD_SPEC = CliGuardSpec(
    binary_name="gcloud",
    basenames=_GCLOUD_BASENAMES,
    opt_in_marker=ALLOW_HERMETIC_GCLOUD_MARKER,
    exit_code=HERMETIC_GCLOUD_EXIT_CODE,
    error_type=HermeticGcloudError,
    block_host_when_opted_in=True,
    direct_refusal_formatter=direct_refusal_message,
    shim_block_formatter=lambda recorded: (
        f"Hermetic test invoked blocked gcloud:\n{recorded}\n"
        f"Mock _gcloud/subprocess or add @pytest.mark.{ALLOW_HERMETIC_GCLOUD_MARKER} "
        "for an explicit test-local stub."
    ),
)
