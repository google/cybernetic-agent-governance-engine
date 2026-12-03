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

"""Enforcing-posture test session gating & signer reset helpers (POAM-2026-291 Criterion 2).

Separates two responsibilities that previously coupled in ``tests/conftest.py``:
1. Unconditional ``reset_governance_signer()`` before and after every test so
   KMS vs. HMAC singletons never bleed across xdist worker reuse.
2. Conditional posture forcing: forcing ``CAGE_ENV="test"`` and stripping
   ``KMS_GOVERNANCE_KEY`` / ``KMS_GOVERNANCE_PUBLIC_PEM`` by default, while
   preserving enforcing posture and KMS config when explicitly opted in via
   ``--run-enforcing-posture``.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Iterator, Mapping, MutableMapping, Set

import pytest

from src.gateway.governance.env_posture import is_enforcing

ENFORCING_POSTURE_FLAG = "--run-enforcing-posture"
ENFORCING_POSTURE_MARKER = "enforcing_posture"

_PERMISSIVE_CAGE_ENVS: frozenset[str] = frozenset(
    {"test", "testing", "dev", "development", "ci"}
)


class EnforcingPostureContractError(AssertionError):
    """Raised when an enforcing-posture contract fails closed."""


def is_enforcing_posture_cli_enabled(config: pytest.Config) -> bool:
    """Return True only when ``--run-enforcing-posture`` was explicitly passed."""
    return bool(config.getoption(ENFORCING_POSTURE_FLAG, default=False))


def validate_enforcing_posture_configure(
    config: pytest.Config,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Validate configure-time posture & return whether to preserve KMS keys.

    Fail closed with ``pytest.UsageError`` when ``--run-enforcing-posture`` is
    requested under a permissive ``CAGE_ENV`` or without ``KMS_GOVERNANCE_KEY``.
    """
    env = os.environ if environ is None else environ
    run_enforcing = is_enforcing_posture_cli_enabled(config)
    run_integration = bool(config.getoption("--run-integration", default=False))
    cage_env = env.get("CAGE_ENV", "test").strip().lower()
    permissive = cage_env in _PERMISSIVE_CAGE_ENVS

    if run_enforcing and permissive:
        raise pytest.UsageError(
            f"{ENFORCING_POSTURE_FLAG} requires an enforcing CAGE_ENV "
            f"(e.g. CAGE_ENV=staging or production), got CAGE_ENV={cage_env!r}."
        )
    if run_enforcing and not env.get("KMS_GOVERNANCE_KEY", "").strip():
        raise pytest.UsageError(
            f"{ENFORCING_POSTURE_FLAG} with CAGE_ENV={cage_env!r} requires "
            "KMS_GOVERNANCE_KEY to be set before invoking pytest."
        )

    return (run_integration or run_enforcing) and not permissive


@contextlib.contextmanager
def manage_signer_posture(
    *,
    preserve_enforcing: bool,
    environ: MutableMapping[str, str],
    reset_signer: Callable[[], None],
) -> Iterator[None]:
    """Unconditionally reset the signer singleton before/after; conditionally force test posture.

    Order-independence invariant: ``reset_signer()`` MUST execute before and
    after every test regardless of ``preserve_enforcing``. Any test that mutates
    env vars or installs a custom/KMS signer leaves a module singleton behind on
    reused xdist workers; resetting unconditionally isolates every subsequent
    test across the fast suite while gating only the ``CAGE_ENV="test"``
    downgrade preserves enforcing posture when requested.
    """
    orig_cage_env = environ.get("CAGE_ENV")
    orig_kms_key = environ.get("KMS_GOVERNANCE_KEY")
    orig_kms_pem = environ.get("KMS_GOVERNANCE_PUBLIC_PEM")

    if not preserve_enforcing:
        environ["CAGE_ENV"] = "test"
        environ.pop("KMS_GOVERNANCE_KEY", None)
        environ.pop("KMS_GOVERNANCE_PUBLIC_PEM", None)

    # Always purge any prior signer singleton even when enforcing posture is
    # preserved so tests cannot inherit HMAC/KMS singletons from earlier tests.
    reset_signer()
    try:
        yield
    finally:
        for key, orig_val in (
            ("CAGE_ENV", orig_cage_env),
            ("KMS_GOVERNANCE_KEY", orig_kms_key),
            ("KMS_GOVERNANCE_PUBLIC_PEM", orig_kms_pem),
        ):
            if orig_val is not None:
                environ[key] = orig_val
            else:
                environ.pop(key, None)
        reset_signer()


def assert_enforcing_posture_active(
    *,
    nodeid: str,
    markers: Set[str],
    environ: Mapping[str, str] | None = None,
    require_always: bool = False,
) -> None:
    """Fail closed unless ``is_enforcing()`` holds when enforcing posture is required."""
    if not require_always and ENFORCING_POSTURE_MARKER not in markers:
        return
    env = os.environ if environ is None else environ
    if not is_enforcing(env):
        active_env = env.get("CAGE_ENV", "<unset>")
        raise EnforcingPostureContractError(
            f"{nodeid} requires enforcing posture (is_enforcing() == True) at test start, "
            f"but resolved permissive CAGE_ENV={active_env!r}. "
            f"Run with {ENFORCING_POSTURE_FLAG} and enforcing CAGE_ENV/KMS_GOVERNANCE_KEY."
        )
