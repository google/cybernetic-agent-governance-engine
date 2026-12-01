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

"""
Unit tests for src/gateway/infrastructure/telemetry.py — get_tracer().

Tests both the happy path (opentelemetry available) and the fallback
(opentelemetry not installed), relying only on stdlib mocks.
"""

from __future__ import annotations

import importlib
import sys
from unittest.mock import MagicMock, patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.fixture(autouse=True)
def _restore_telemetry_module():
    """Restore real telemetry module in sys.modules after each test."""
    yield
    sys.modules.pop("src.gateway.infrastructure.telemetry", None)
    importlib.import_module("src.gateway.infrastructure.telemetry")


class TestGetTracerWithOpenTelemetry:
    """Tests when opentelemetry-api is installed."""

    def test_get_tracer_returns_non_none(self):
        """get_tracer() returns a tracer object when opentelemetry is available."""
        mock_tracer = MagicMock(name="MockTracer")
        mock_otel = MagicMock()
        mock_otel.get_tracer.return_value = mock_tracer
        mock_otel_pkg = MagicMock()
        mock_otel_pkg.trace = mock_otel

        with patch.dict(
            "sys.modules",
            {"opentelemetry": mock_otel_pkg, "opentelemetry.trace": mock_otel},
        ):
            sys.modules.pop("src.gateway.infrastructure.telemetry", None)
            from src.gateway.infrastructure.telemetry import get_tracer

            result = get_tracer("test.scope")

        assert result is mock_tracer

    def test_get_tracer_uses_provided_name(self):
        """get_tracer(name) passes the name to the OTel tracer provider."""
        captured_names: list[str] = []
        mock_otel = MagicMock()
        mock_otel.get_tracer.side_effect = lambda name: (
            captured_names.append(name) or MagicMock()
        )

        mock_otel_pkg = MagicMock()
        mock_otel_pkg.trace = mock_otel
        with patch.dict(
            "sys.modules",
            {"opentelemetry": mock_otel_pkg, "opentelemetry.trace": mock_otel},
        ):
            sys.modules.pop("src.gateway.infrastructure.telemetry", None)
            from src.gateway.infrastructure.telemetry import get_tracer

            get_tracer("my.instrumentation.scope")

        assert "my.instrumentation.scope" in captured_names

    def test_get_tracer_default_name_is_src_gateway(self):
        """Default instrumentation scope is 'src.gateway'."""
        captured_names: list[str] = []
        mock_otel = MagicMock()
        mock_otel.get_tracer.side_effect = lambda name: (
            captured_names.append(name) or MagicMock()
        )

        mock_otel_pkg = MagicMock()
        mock_otel_pkg.trace = mock_otel
        with patch.dict(
            "sys.modules",
            {"opentelemetry": mock_otel_pkg, "opentelemetry.trace": mock_otel},
        ):
            sys.modules.pop("src.gateway.infrastructure.telemetry", None)
            from src.gateway.infrastructure.telemetry import get_tracer

            get_tracer()

        assert "src.gateway" in captured_names

    def test_get_tracer_called_multiple_times_is_stable(self):
        """Repeated calls to get_tracer() with the same name do not raise."""
        mock_otel = MagicMock()
        mock_otel.get_tracer.return_value = MagicMock()

        with patch.dict(
            "sys.modules",
            {"opentelemetry": MagicMock(), "opentelemetry.trace": mock_otel},
        ):
            sys.modules.pop("src.gateway.infrastructure.telemetry", None)
            from src.gateway.infrastructure.telemetry import get_tracer

            t1 = get_tracer("scope.a")
            t2 = get_tracer("scope.b")
            t3 = get_tracer("scope.a")

        assert t1 is not None
        assert t2 is not None
        assert t3 is not None


class TestGetTracerWithoutOpenTelemetry:
    """Tests when opentelemetry is NOT installed (ImportError path)."""

    def test_get_tracer_returns_none_when_otel_missing(self):
        """get_tracer() fallback returns None when opentelemetry cannot be imported."""
        with patch.dict(
            "sys.modules", {"opentelemetry": None, "opentelemetry.trace": None}
        ):
            sys.modules.pop("src.gateway.infrastructure.telemetry", None)
            from src.gateway.infrastructure.telemetry import get_tracer

            assert get_tracer("no.otel") is None
            assert get_tracer(name="named.scope") is None
            assert get_tracer() is None
