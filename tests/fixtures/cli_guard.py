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

"""Shared fail-closed hermetic subprocess guard for host CLI binaries (POAM-2026-263)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

_SHELL_SEGMENT_RE = re.compile(r"(?:&&|\|\||;|\|)")


@dataclass(frozen=True)
class CliGuardSpec:
    """Configuration for a hermetic host-CLI blocker."""

    binary_name: str
    basenames: frozenset[str]
    opt_in_marker: str
    exit_code: int
    error_type: type[RuntimeError]
    block_host_when_opted_in: bool
    direct_refusal_formatter: Callable[[str, object], str]
    shim_block_formatter: Callable[[str], str]


@dataclass(frozen=True)
class ActiveCliBlocker:
    """Session-initialized blocker directory, sentinel log, and host paths."""

    spec: CliGuardSpec
    blocker_dir: Path
    sentinel_log: Path
    host_dirs: tuple[str, ...]


def discover_host_cli_dirs(
    basenames: frozenset[str],
    primary_name: str,
    path_value: str | None = None,
) -> tuple[str, ...]:
    """Return every directory on ``PATH`` holding a host executable in ``basenames``."""
    search_path = os.environ.get("PATH", "") if path_value is None else path_value
    dirs: list[str] = []
    for entry in search_path.split(os.pathsep):
        if not entry:
            continue
        for candidate_name in basenames:
            candidate = Path(entry) / candidate_name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                norm = os.path.normpath(entry)
                if norm not in dirs:
                    dirs.append(norm)
                break
    resolved = shutil.which(primary_name, path=search_path)
    if resolved:
        parent = os.path.normpath(str(Path(resolved).parent))
        if parent not in dirs:
            dirs.append(parent)
    return tuple(dirs)


def _basename_matches(token: str, basenames: frozenset[str]) -> bool:
    if not token:
        return False
    tail = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return tail in basenames


def _first_command_token(args: object, executable: object = None) -> str | None:
    if executable is not None:
        return os.fsdecode(os.fspath(executable))  # type: ignore[arg-type]
    if isinstance(args, (bytes, os.PathLike)):
        return os.fsdecode(os.fspath(args))
    if isinstance(args, str):
        return args
    if isinstance(args, Sequence) and args:
        return os.fsdecode(os.fspath(args[0]))
    return None


def _shell_text_invokes(cmd_text: str, basenames: frozenset[str]) -> bool:
    for segment in _SHELL_SEGMENT_RE.split(cmd_text):
        stripped = segment.strip()
        if not stripped:
            continue
        try:
            tokens = shlex.split(stripped)
        except ValueError:
            tokens = stripped.split()
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("env", "command"):
                idx += 1
                continue
            if "=" in tok and not tok.startswith("-"):
                idx += 1
                continue
            if _basename_matches(tok, basenames):
                return True
            break
    return False


def is_cli_command(
    args: object,
    basenames: frozenset[str],
    executable: object = None,
    *,
    shell: bool = False,
) -> bool:
    """Return ``True`` when a subprocess invocation executes a binary in ``basenames``."""
    if executable is not None and _basename_matches(
        os.fsdecode(os.fspath(executable)),  # type: ignore[arg-type]
        basenames,
    ):
        return True
    if isinstance(args, (bytes, os.PathLike)):
        return _basename_matches(os.fsdecode(os.fspath(args)), basenames)
    if isinstance(args, str):
        return (
            _shell_text_invokes(args, basenames)
            if shell
            else _basename_matches(args, basenames)
        )
    if isinstance(args, Sequence) and args:
        return _basename_matches(os.fsdecode(os.fspath(args[0])), basenames)
    return False


def targets_host_cli_dir(
    args: object,
    executable: object,
    host_dirs: Iterable[str],
    basenames: frozenset[str],
    *,
    shell: bool = False,
) -> bool:
    """Return ``True`` when an explicit path points directly at a host CLI directory."""
    host_set = {os.path.normpath(d) for d in host_dirs if d}
    if not host_set or not is_cli_command(args, basenames, executable, shell=shell):
        return False
    token = _first_command_token(args, executable)
    if not token or ("/" not in token and "\\" not in token):
        return False
    return os.path.normpath(str(Path(token).parent)) in host_set


def ensure_cli_blocker_dir(
    blocker_dir: Path,
    sentinel_log: Path,
    *,
    binary_name: str,
    exit_code: int,
    guard_label: str,
) -> Path:
    """Create a fail-closed blocker executable for ``binary_name`` in ``blocker_dir``."""
    blocker_dir.mkdir(parents=True, exist_ok=True)
    sentinel_log.parent.mkdir(parents=True, exist_ok=True)
    shim = blocker_dir / binary_name
    shim.write_text(
        "#!/usr/bin/env sh\n"
        f'printf "{binary_name} %s\\n" "$*" >> "{sentinel_log}"\n'
        f'printf "[{guard_label}] Blocked unpermitted {binary_name} call: {binary_name} %s\\n" "$*" >&2\n'
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    shim.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    return blocker_dir


def guard_subprocess_env(
    env: Mapping[str, str] | None,
    *,
    blocker_dir: Path,
    opted_in: bool,
    host_dirs: Iterable[str] = (),
    block_host_when_opted_in: bool = True,
) -> dict[str, str]:
    """Return child ``env`` with ``blocker_dir`` positioned per opt-in policy."""
    merged: dict[str, str] = {}
    source = os.environ if env is None else env
    for key, val in source.items():
        k_str = os.fsdecode(key) if isinstance(key, bytes) else str(key)
        v_str = os.fsdecode(val) if isinstance(val, bytes) else str(val)
        merged[k_str] = v_str

    raw_path = merged.get("PATH", os.environ.get("PATH", ""))
    parts = [p for p in raw_path.split(os.pathsep) if p]
    blocker_str = os.path.normpath(str(blocker_dir))
    parts = [p for p in parts if os.path.normpath(p) != blocker_str]

    if not opted_in:
        merged["PATH"] = os.pathsep.join([blocker_str, *parts])
        return merged

    if not block_host_when_opted_in:
        merged["PATH"] = os.pathsep.join(parts)
        return merged

    host_set = {os.path.normpath(d) for d in host_dirs if d}
    if not host_set:
        return merged

    new_parts: list[str] = []
    inserted = False
    for part in parts:
        if not inserted and os.path.normpath(part) in host_set:
            new_parts.append(blocker_str)
            inserted = True
        new_parts.append(part)
    if not inserted:
        new_parts.append(blocker_str)
    merged["PATH"] = os.pathsep.join(new_parts)
    return merged


def init_session_blocker(root: Path, spec: CliGuardSpec) -> ActiveCliBlocker:
    """Create session blocker shim and sentinel log under ``root/<binary_name>``."""
    cli_root = root / spec.binary_name
    sentinel_log = cli_root / "blocked.log"
    blocker_dir = ensure_cli_blocker_dir(
        cli_root / "bin",
        sentinel_log,
        binary_name=spec.binary_name,
        exit_code=spec.exit_code,
        guard_label=f"hermetic-{spec.binary_name}-guard",
    )
    host_dirs = discover_host_cli_dirs(spec.basenames, spec.binary_name)
    return ActiveCliBlocker(
        spec=spec,
        blocker_dir=blocker_dir,
        sentinel_log=sentinel_log,
        host_dirs=host_dirs,
    )
