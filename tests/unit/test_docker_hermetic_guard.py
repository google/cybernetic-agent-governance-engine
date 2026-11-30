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

"""Contract tests for the hermetic ``docker`` subprocess guard (POAM-2026-263).

Pins ``tests/fixtures/docker_guard.py`` and ``guard_hermetic_cli`` in
``tests/conftest.py``:

* Direct ``subprocess`` execution of ``docker`` in an unmarked hermetic test
  fails closed immediately with :class:`HermeticDockerError`.
* Indirect execution via ``bash`` — even when the test creates a ``tmp_path``
  ``docker`` stub and prepends it to ``PATH`` without opting in — is blocked
  by the guard shim (allowance is explicit, never inferred from ``PATH``).
* Tests carrying ``@pytest.mark.allow_hermetic_docker`` may invoke a test-local
  stub in ``tmp_path`` while host ``docker`` remains unreachable behind the blocker.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tests.fixtures.cli_guard import guard_subprocess_env
from tests.fixtures.docker_guard import (
    ALLOW_HERMETIC_DOCKER_MARKER,
    DOCKER_GUARD_SPEC,
    HermeticDockerError,
    is_docker_command,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


def test_is_docker_command_detects_direct_and_shell_invocations() -> None:
    assert is_docker_command(["docker", "info"]) is True
    assert is_docker_command(["/usr/bin/docker", "ps"]) is True
    assert is_docker_command(["bash", "-c", "echo hi"]) is False
    assert (
        is_docker_command(
            "echo ok && DOCKER_HOST=unix:///var/run/docker.sock docker info",
            shell=True,
        )
        is True
    )
    assert is_docker_command("echo docker", shell=True) is False


def test_guard_subprocess_env_positions_docker_blocker_per_opt_in(
    tmp_path: Path,
) -> None:
    blocker = tmp_path / "blocker"
    stub = tmp_path / "stub"

    blocked_env = guard_subprocess_env(
        {"PATH": f"{stub}{os.pathsep}/usr/bin"},
        blocker_dir=blocker,
        opted_in=False,
        host_dirs=("/usr/bin",),
        block_host_when_opted_in=DOCKER_GUARD_SPEC.block_host_when_opted_in,
    )
    assert blocked_env["PATH"].split(os.pathsep) == [
        str(blocker),
        str(stub),
        "/usr/bin",
    ]

    opted_env = guard_subprocess_env(
        {"PATH": f"{stub}{os.pathsep}/usr/bin"},
        blocker_dir=blocker,
        opted_in=True,
        host_dirs=("/usr/bin",),
        block_host_when_opted_in=DOCKER_GUARD_SPEC.block_host_when_opted_in,
    )
    assert opted_env["PATH"].split(os.pathsep) == [
        str(stub),
        str(blocker),
        "/usr/bin",
    ]


def test_guard_blocks_direct_docker_invocation_by_default() -> None:
    with pytest.raises(HermeticDockerError, match=ALLOW_HERMETIC_DOCKER_MARKER):
        subprocess.run(
            ["docker", "info"],
            check=False,
            timeout=5,
        )


def test_probe_unopted_tmp_docker_stub_blocked_when_enabled(tmp_path: Path) -> None:
    if os.environ.get("_CAGE_TEST_PROBE_UNOPTED_DOCKER") != "1":
        return
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    stub = stub_dir / "docker"
    stub.write_text("#!/usr/bin/env sh\necho STUB_BYPASSED\nexit 0\n", encoding="utf-8")
    stub.chmod(stat.S_IRWXU)
    env = {
        **os.environ,
        "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    proc = subprocess.run(
        ["bash", "-c", "docker info || true"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert "STUB_BYPASSED" not in proc.stdout


def test_guard_blocks_path_shadowing_tmp_docker_stub_without_explicit_opt_in() -> None:
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    child_env["_CAGE_TEST_PROBE_UNOPTED_DOCKER"] = "1"
    repo_root = Path(__file__).resolve().parents[2]
    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            f"{Path(__file__).resolve()}::test_probe_unopted_tmp_docker_stub_blocked_when_enabled",
            "-q",
            "-n",
            "0",
            "-p",
            "no:randomly",
            "-p",
            "no:cacheprovider",
        ],
        cwd=str(repo_root),
        env=child_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    combined = res.stdout + res.stderr
    assert res.returncode == pytest.ExitCode.TESTS_FAILED, combined
    assert "invoked blocked docker" in combined


@pytest.mark.allow_hermetic_docker
def test_explicit_opt_in_permits_docker_stub(tmp_path: Path) -> None:
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    stub = stub_dir / "docker"
    stub.write_text("#!/usr/bin/env sh\necho STUB_OK\nexit 0\n", encoding="utf-8")
    stub.chmod(stat.S_IRWXU)

    env = {
        **os.environ,
        "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    proc = subprocess.run(
        ["bash", "-c", "docker info"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "STUB_OK"
