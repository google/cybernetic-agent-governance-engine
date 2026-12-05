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

"""Unit tests for loopback NO_PROXY / no_proxy fixture in tests/conftest.py."""

from __future__ import annotations

import os
import urllib.request

import pytest

from tests.conftest import _merge_no_proxy_hosts

pytestmark = [pytest.mark.unit, pytest.mark.local]


def test_merge_no_proxy_hosts_preserves_existing_and_appends_loopback() -> None:
    assert _merge_no_proxy_hosts("") == "127.0.0.1,localhost,::1"
    assert (
        _merge_no_proxy_hosts("corp.internal, localhost ,10.0.0.0/8")
        == "corp.internal,localhost,10.0.0.0/8,127.0.0.1,::1"
    )


def test_session_fixture_configures_loopback_no_proxy_and_urllib_bypasses_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in ("NO_PROXY", "no_proxy"):
        items = {h.strip().lower() for h in os.environ.get(var, "").split(",") if h}
        assert {"127.0.0.1", "localhost", "::1"}.issubset(items), (var, items)

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    assert urllib.request.proxy_bypass("127.0.0.1") is True
    assert urllib.request.proxy_bypass("localhost") is True
