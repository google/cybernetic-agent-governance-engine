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

"""Workstation (macOS) pytest live-exception scope & SA guard (POAM-2026-285).

Hermetic (``unit``, ``local``) and non-cluster container/toolchain suites
(``service_integration``, ``toolchain_integration``) never belong on an
unlocked macOS workstation even when ``CAGE_ALLOW_MACOS_TESTS=1`` is set.
Only explicit cluster/cloud live runs are permitted on macOS, and only when
their GCP credentials resolve to a scoped service account (never a personal user
principal).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

import pytest

from scripts.live_execution_provenance import (
    DARWIN_ALLOWED_LIVE_FLAGS,
    DARWIN_FORBIDDEN_NONLIVE_MARKERS,
)
from tests.fixtures.selection_flags import applied_marker_names


def active_darwin_live_flags(config: pytest.Config) -> tuple[str, ...]:
    """Return cluster/cloud live CLI flags enabled on ``config``."""
    return tuple(
        flag
        for flag in DARWIN_ALLOWED_LIVE_FLAGS
        if bool(config.getoption(flag, default=False))
    )


def assert_macos_live_session_allowed(
    config: pytest.Config,
    *,
    environ: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> None:
    """Refuse non-live, non-cluster, or unopted-in macOS pytest executions."""
    plat = sys.platform if platform_name is None else platform_name
    if plat != "darwin":
        return
    if bool(config.getoption("--collect-only", default=False)):
        return

    env = os.environ if environ is None else environ
    for non_cluster_flag in (
        "--run-service-integration",
        "--run-toolchain-integration",
    ):
        if bool(config.getoption(non_cluster_flag, default=False)):
            raise pytest.UsageError(
                f"[POAM-2026-285] {non_cluster_flag} executes non-cluster tests and is "
                "prohibited on macOS even when CAGE_ALLOW_MACOS_TESTS=1 is set. "
                "Run non-cluster suites on vm-gate or CI."
            )

    live_flags = active_darwin_live_flags(config)
    if not live_flags:
        raise pytest.UsageError(
            "[POAM-2026-285] Hermetic [unit, local] and non-cluster tests must run on "
            "vm-gate, not macOS (CAGE_ALLOW_MACOS_TESTS=1 only covers explicit cluster/cloud "
            f"live flags: {', '.join(DARWIN_ALLOWED_LIVE_FLAGS)})."
        )

    opted_in = env.get("CAGE_ALLOW_MACOS_TESTS", "").strip() == "1" or (
        env.get("CAGE_ALLOW_MACOS_LIVE_SUITES", "").strip() == "1"
    )
    if not opted_in:
        raise pytest.UsageError(
            "[POAM-2026-285] macOS live execution requires explicit opt-in "
            "(CAGE_ALLOW_MACOS_TESTS=1) with scoped service-account impersonation "
            "and produces unlocked_workstation disclosure metadata."
        )


def assert_macos_live_item_allowed(
    item: pytest.Item,
    *,
    platform_name: str | None = None,
) -> None:
    """Refuse execution of hermetic/service/toolchain items on macOS."""
    plat = sys.platform if platform_name is None else platform_name
    if plat != "darwin":
        return
    marks = applied_marker_names(item)
    forbidden = sorted(marks & DARWIN_FORBIDDEN_NONLIVE_MARKERS)
    if forbidden:
        raise pytest.UsageError(
            f"[POAM-2026-285] Refusing {item.nodeid} on macOS: item carries disallowed "
            f"marker(s) {forbidden}. Narrow selection (e.g. `-m 'integration and not local'`) "
            "so only cluster/cloud live tests run on an unlocked workstation."
        )
