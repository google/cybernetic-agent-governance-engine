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

"""Prometheus observability for gateway OTLP span-export failures (POAM-2026-236).

Exposes ``cage_gateway_otlp_span_export_failures_total{reason}`` as operational
telemetry (``AU-12`` / ``SI-4``, distinct from authoritative ``AU-10`` audit
custody on ``cage:evidence:stream``) so silent OTLP collector auth/transport
failures (e.g. HTTP ``401 Unauthorized`` from unseeded telemetry credentials)
cannot fail dark behind ``BatchSpanProcessor``.

``prometheus_client`` is optional: when absent, every recorder is a no-op.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from typing import Any

from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

try:
    from prometheus_client import REGISTRY, CollectorRegistry, Counter
except ImportError:  # pragma: no cover - exercised only without prometheus_client
    REGISTRY = None  # type: ignore[assignment]
    CollectorRegistry = Any  # type: ignore[misc, assignment]
    Counter = None  # type: ignore[misc, assignment]

OTLP_EXPORT_FAILURE_REASONS: tuple[str, str] = (
    "non_success_result",
    "export_exception",
)

_METRIC_NAME = "cage_gateway_otlp_span_export_failures_total"
_METRIC_DOC = (
    "Total OTLP span-export batches that returned a non-SUCCESS "
    "SpanExportResult or raised an exception"
)


class OtlpExportMetrics:
    """OTLP span-export Prometheus collectors bound to one registry."""

    __slots__ = ("_export_failures",)

    def __init__(self, registry: CollectorRegistry | None) -> None:
        if Counter is None or registry is None:
            self._export_failures = None
            return
        try:
            self._export_failures = Counter(
                "cage_gateway_otlp_span_export_failures_total",
                _METRIC_DOC,
                ["reason"],
                registry=registry,
            )
        except ValueError:  # pragma: no cover - duplicate registration guard
            names = getattr(registry, "_names_to_collectors", {})
            self._export_failures = names.get(_METRIC_NAME) or names.get(
                _METRIC_NAME.removesuffix("_total")
            )
        if self._export_failures is not None:
            for reason in OTLP_EXPORT_FAILURE_REASONS:
                self._export_failures.labels(reason=reason)

    def record_failure(self, reason: str) -> None:
        """Increment the failure counter for a bounded low-cardinality ``reason``."""
        if self._export_failures is None:
            return
        normalized = (
            reason if reason in OTLP_EXPORT_FAILURE_REASONS else "non_success_result"
        )
        self._export_failures.labels(reason=normalized).inc()


_lock = threading.Lock()
_by_registry: dict[int, tuple[Any, OtlpExportMetrics]] = {}


def otlp_export_metrics(
    registry: CollectorRegistry | None = None,
) -> OtlpExportMetrics:
    """Return the :class:`OtlpExportMetrics` for ``registry`` (default: global)."""
    target = REGISTRY if registry is None else registry
    with _lock:
        entry = _by_registry.get(id(target))
        if entry is None or entry[0] is not target:
            entry = (target, OtlpExportMetrics(target))
            _by_registry[id(target)] = entry
        return entry[1]


class OtlpFailureCountingSpanExporter(SpanExporter):
    """Wrap an OTLP ``SpanExporter`` to count non-SUCCESS results and exceptions.

    Intended to sit immediately inside ``ContentFilterSpanExporter`` so local
    content-filter drops are not miscounted as backend OTLP transport failures,
    while preserving ``isinstance(..., ContentFilterSpanExporter)`` at the
    ``BatchSpanProcessor`` boundary.
    """

    def __init__(
        self,
        delegate: SpanExporter,
        metrics: OtlpExportMetrics | None = None,
    ) -> None:
        self._delegate = delegate
        self._metrics = otlp_export_metrics() if metrics is None else metrics

    @property
    def delegate(self) -> SpanExporter:
        """The wrapped OTLP exporter that performs network export."""
        return self._delegate

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            result = self._delegate.export(spans)
        except Exception:
            self._metrics.record_failure("export_exception")
            raise
        if result != SpanExportResult.SUCCESS:
            self._metrics.record_failure("non_success_result")
        return result

    def shutdown(self) -> None:
        self._delegate.shutdown()

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        return self._delegate.force_flush(timeout_millis)
