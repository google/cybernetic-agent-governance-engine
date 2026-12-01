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
tests/test_tracing_setup.py — Unit tests for OpenTelemetry tracing setup in gateway.

Regression coverage binding: POAM-2026-236
"""

from __future__ import annotations

import logging
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock, patch

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from prometheus_client import CollectorRegistry

from src.gateway.infrastructure import telemetry_client
from src.gateway.observability.content_filter import ContentFilterSpanExporter
from src.gateway.observability.otlp_export_metrics import (
    OTLP_EXPORT_FAILURE_REASONS,
    OtlpExportMetrics,
    OtlpFailureCountingSpanExporter,
    otlp_export_metrics,
)
from src.gateway.tracing_setup import (
    _install_otlp_error_filter,
    _OTLPErrorFilter,
    _resolve_otlp_endpoint_and_headers,
    setup_tracing,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.mark.local
@pytest.mark.unit
def test_resolve_otlp_endpoint_explicit():
    with patch.dict(
        os.environ,
        {
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318",
            "OTEL_EXPORTER_OTLP_HEADERS": "key1=val1, key2=val2",
        },
        clear=True,
    ):
        endpoint, headers = _resolve_otlp_endpoint_and_headers()
        assert endpoint == "http://collector:4318"
        assert headers == {"key1": "val1", "key2": "val2"}


@pytest.mark.local
@pytest.mark.unit
def test_resolve_otlp_endpoint_langfuse():
    with patch.dict(
        os.environ,
        {
            "TELEMETRY_HOST": "https://langfuse.example.com",
            "TELEMETRY_PUBLIC_KEY": "test-pub-key",
            "TELEMETRY_SECRET_KEY": "test-sec-key",
        },
        clear=True,
    ):
        endpoint, headers = _resolve_otlp_endpoint_and_headers()
        assert endpoint == "https://langfuse.example.com/api/public/otel"
        assert "Authorization" in headers
        assert headers["Authorization"].startswith("Basic ")


@pytest.mark.local
@pytest.mark.unit
def test_resolve_otlp_endpoint_empty():
    with patch.dict(os.environ, {}, clear=True):
        endpoint, headers = _resolve_otlp_endpoint_and_headers()
        assert endpoint == ""
        assert headers == {}


@pytest.mark.local
@pytest.mark.unit
def test_otlp_error_filter():
    error_filter = _OTLPErrorFilter()

    # Test record with S3 error phrase
    record_s3 = logging.LogRecord(
        name="opentelemetry.exporter.otlp.proto.http.exporter",
        level=logging.ERROR,
        pathname=__file__,
        lineno=10,
        msg="Failed to upload JSON to S3: connection timeout",
        args=(),
        exc_info=None,
    )
    res = error_filter.filter(record_s3)
    assert res is True
    assert record_s3.levelno == logging.WARNING
    assert record_s3.levelname == "WARNING"

    # Test regular error record
    record_regular = logging.LogRecord(
        name="opentelemetry.exporter.otlp.proto.http.exporter",
        level=logging.ERROR,
        pathname=__file__,
        lineno=20,
        msg="Some unexpected database error",
        args=(),
        exc_info=None,
    )
    res = error_filter.filter(record_regular)
    assert res is True
    assert record_regular.levelno == logging.ERROR


@pytest.mark.local
@pytest.mark.unit
def test_install_otlp_error_filter():
    _install_otlp_error_filter()


@pytest.mark.local
@pytest.mark.unit
def test_setup_tracing_disabled():
    with patch("src.gateway.tracing_setup._TRACES_EXPORTER", "none"):
        setup_tracing()


@pytest.mark.local
@pytest.mark.unit
def test_setup_tracing_already_configured():
    mock_provider = MagicMock()
    mock_provider._active_span_processor = MagicMock()

    with (
        patch("src.gateway.tracing_setup._TRACES_EXPORTER", "otlp"),
        patch("opentelemetry.trace.get_tracer_provider", return_value=mock_provider),
        patch("src.gateway.tracing_setup._OPENLLMETRY_ENABLED", False),
    ):
        setup_tracing()


def _sample_failure_count(registry: CollectorRegistry, reason: str) -> float:
    val = registry.get_sample_value(
        "cage_gateway_otlp_span_export_failures_total",
        {"reason": reason},
    )
    return 0.0 if val is None else float(val)


def test_otlp_export_metrics_preinitializes_zero_series_and_noop_fallback() -> None:
    """POAM-2026-236: counter series exist at 0.0 from startup and degrade safely."""
    registry = CollectorRegistry()
    metrics = otlp_export_metrics(registry)
    for reason in OTLP_EXPORT_FAILURE_REASONS:
        assert (
            registry.get_sample_value(
                "cage_gateway_otlp_span_export_failures_total",
                {"reason": reason},
            )
            == 0.0
        )

    # Unknown reason collapses to bounded low-cardinality bucket.
    metrics.record_failure("unbounded_dynamic_error")
    assert _sample_failure_count(registry, "non_success_result") == 1.0

    # Absent registry / absent prometheus_client degrades to no-op.
    noop = OtlpExportMetrics(None)
    noop.record_failure("non_success_result")
    noop.record_failure("export_exception")


def test_otlp_failure_counting_exporter_records_failures_and_exceptions() -> None:
    """POAM-2026-236: every non-SUCCESS SpanExportResult and exception increments counter."""

    class _StubExporter(SpanExporter):
        def __init__(self) -> None:
            self.next_result: SpanExportResult | Exception = SpanExportResult.SUCCESS
            self.shutdown_called = False
            self.flush_called = False

        def export(self, spans):  # type: ignore[no-untyped-def]
            if isinstance(self.next_result, Exception):
                raise self.next_result
            return self.next_result

        def shutdown(self) -> None:
            self.shutdown_called = True

        def force_flush(self, timeout_millis: int = 30_000) -> bool:
            self.flush_called = True
            return True

    registry = CollectorRegistry()
    stub = _StubExporter()
    wrapped = OtlpFailureCountingSpanExporter(
        stub, metrics=otlp_export_metrics(registry)
    )
    assert wrapped.delegate is stub

    assert wrapped.export(()) == SpanExportResult.SUCCESS
    assert _sample_failure_count(registry, "non_success_result") == 0.0
    assert _sample_failure_count(registry, "export_exception") == 0.0

    stub.next_result = SpanExportResult.FAILURE
    assert wrapped.export(()) == SpanExportResult.FAILURE
    assert _sample_failure_count(registry, "non_success_result") == 1.0
    assert _sample_failure_count(registry, "export_exception") == 0.0

    stub.next_result = RuntimeError("collector socket reset")
    with pytest.raises(RuntimeError, match="collector socket reset"):
        wrapped.export(())
    assert _sample_failure_count(registry, "non_success_result") == 1.0
    assert _sample_failure_count(registry, "export_exception") == 1.0

    assert wrapped.force_flush(1000) is True
    wrapped.shutdown()
    assert stub.flush_called is True
    assert stub.shutdown_called is True


def test_otlp_http_401_increments_export_failure_counter() -> None:
    """POAM-2026-236 planted-401 test: real OTLPSpanExporter HTTP 401 increments counter."""
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    response_code = {"status": 401}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                _ = self.rfile.read(length)
            self.send_response(response_code["status"])
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    registry = CollectorRegistry()
    provider: TracerProvider | None = None
    try:
        port = server.server_address[1]
        raw_exporter = OTLPSpanExporter(
            endpoint=f"http://127.0.0.1:{port}/api/public/otel/v1/traces",
            headers={"Authorization": "Basic dW5zZWVkZWQ6dW5zZWVkZWQ="},
            timeout=2,
        )
        exporter = ContentFilterSpanExporter(
            OtlpFailureCountingSpanExporter(
                raw_exporter, metrics=otlp_export_metrics(registry)
            )
        )
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        tracer = provider.get_tracer(__name__)

        with tracer.start_as_current_span("poam-236-401-probe"):
            pass
        assert _sample_failure_count(registry, "non_success_result") == 1.0

        response_code["status"] = 200
        with tracer.start_as_current_span("poam-236-200-probe"):
            pass
        assert _sample_failure_count(registry, "non_success_result") == 1.0
    finally:
        if provider is not None:
            provider.shutdown()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.mark.parametrize(
    "endpoint",
    ["http://collector.invalid:4318", "collector.invalid:4317"],
    ids=["otlp-http", "otlp-grpc"],
)
def test_setup_tracing_and_configure_telemetry_wrap_with_failure_counter(
    endpoint: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POAM-2026-236: both setup_tracing() and configure_telemetry() wire the wrapper."""
    recorded: list[SpanExporter] = []

    class _RecBSP:
        def __init__(self, span_exporter: SpanExporter, **_kwargs: object) -> None:
            recorded.append(span_exporter)

        def on_start(self, *_a: object, **_kw: object) -> None:
            return None

        def on_end(self, *_a: object, **_kw: object) -> None:
            return None

        def shutdown(self) -> None:
            return None

        def force_flush(self, *_a: object, **_kw: object) -> bool:
            return True

    monkeypatch.setattr("opentelemetry.sdk.trace.export.BatchSpanProcessor", _RecBSP)
    monkeypatch.setattr("opentelemetry.trace.set_tracer_provider", lambda _p: None)
    monkeypatch.setattr("opentelemetry.trace.get_tracer_provider", lambda: object())

    monkeypatch.setenv("OTEL_TRACES_EXPORTER", "otlp")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
    monkeypatch.setenv("ENABLE_LOGGING", "true")
    monkeypatch.setattr("src.gateway.tracing_setup._TRACES_EXPORTER", "otlp")
    monkeypatch.setattr("src.gateway.tracing_setup._OPENLLMETRY_ENABLED", False)
    setup_tracing()

    monkeypatch.setattr(telemetry_client, "_telemetry_configured", False)
    monkeypatch.setattr(
        "opentelemetry.instrumentation.requests.RequestsInstrumentor.instrument",
        lambda _self, **_kwargs: None,
    )
    telemetry_client.configure_telemetry()

    assert len(recorded) == 2
    for exporter in recorded:
        assert isinstance(exporter, ContentFilterSpanExporter)
        assert isinstance(exporter.delegate, OtlpFailureCountingSpanExporter)
        exporter.shutdown()
