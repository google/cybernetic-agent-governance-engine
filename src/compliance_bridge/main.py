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
main.py — FastAPI compliance bridge (Python replacement for langfuse-bridge TypeScript).

Ports src/langfuse-bridge/src/index.ts (Express service) → FastAPI + uvicorn.

4 routes:
  GET  /health
  GET  /v1/metrics/{control_id}?window_hours=24
  POST /v1/audit/ingest              body: {oscal_yaml, audit_id?}
  GET  /v1/prompts/{name}?label=production&cache_ttl_seconds=300

Entry point:
  uvicorn compliance_bridge.main:app --host 0.0.0.0 --port 3001 --no-proxy-headers

Proxy headers stay off: the operator-identity check (auth.py) needs the TCP
peer, not an address taken from ``X-Forwarded-For``.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import math
import os
import re
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sse_starlette.sse import EventSourceResponse

from src.gateway.governance.env_posture import resolve_deployment_region

if TYPE_CHECKING:
    from .evidence_verifier import CustodyVerifier

# Langfuse is imported lazily to avoid loading google.protobuf at module
# corrupting the protobuf package for compliance_bridge tests that run later.
#
# The name ``Langfuse`` is defined here at module level so that
# ``patch("src.compliance_bridge.main.Langfuse")`` in tests works correctly.
# When first accessed, it is populated by ``_ensure_langfuse_imported()``.
Langfuse = None


def _ensure_langfuse_imported() -> None:
    """Populate the module-level ``Langfuse`` name on first call."""
    global Langfuse
    if Langfuse is None:
        from langfuse import Langfuse as _LF

        Langfuse = _LF


from .audit_workflow import run_audit_workflow, validate_langfuse_credentials
from .auth import (
    OperatorPrincipal,
    ProducerPrincipal,
    ensure_human_operator_principal,
    require_audit_ingest_producer,
    require_defer_read_caller,
    require_human_operator_identity,
    require_infra_event_producer,
    require_internal_token,
    validate_operator_identity_posture,
)
from .cer_index import CERIndex
from .cmek_guard import validate_cmek_configuration
from .evidence_custodian import (
    EvidenceCustodyIntegrityError,
    NonEvidentiaryAttestationError,
)
from .infra_custody import (
    DEFAULT_INFRA_STREAM_KEY,
    IDEMPOTENCY_KEY_PATTERN,
    INFRA_INLINE_FLUSH_ENV,
    INFRA_STREAM_KEY_ENV,
    InfraCustodyError,
    InfraEvidenceChain,
    InfraIdempotencyConflictError,
    is_inline_custody_flush_enabled,
)
from .metrics import (
    get_cm6_thresholds_posture,
    get_compliance_metrics,
    get_region_posture,
    invalidate_compliance_metrics_cache,
    resolve_lula_audit_min_manifests,
)
from .notifier import (
    create_notifier,
    is_external_notifier_configured,
    validate_notifier_config,
)
from .oscal_exporter import build_oscal_assessment_results, findings_from_metrics_dict
from .sla_monitor import run_sla_monitor
from .sse_events import event_bus
from .types import (
    CONTROL_SAFETY_THRESHOLDS,
    CRITICAL_CONTROLS,
    SUPPORTED_CONTROLS,
    Cm6ThresholdsPosture,
    ComplianceMetrics,
    OscalFinding,
    RegionPostureReport,
    get_control_meta,
    get_iso_control_map,
    get_sla_seconds,
)

# ---------------------------------------------------------------------------
# In-process audit status registry
# Keyed by audit_id, capped at _AUDIT_STATUS_MAXSIZE (LRU eviction).
# Sufficient for a typical audit cadence (one CronJob run every 6-24 hours).
# ---------------------------------------------------------------------------

_AUDIT_STATUS_MAXSIZE = 256
_audit_status: OrderedDict[str, dict] = OrderedDict()

AuditPhase = Literal["pending", "running", "done", "error"]

# Characters permitted inside a quoted Content-Disposition filename. Anything
# outside this set (notably `"`, `;` and `\`) can terminate the quoted-string
# and start a new disposition parameter, so it is folded to `_` first.
_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_FILENAME_TOKEN_MAXLEN = 128


def _filename_token(audit_id: str) -> str:
    """Reduce an audit ID to a token that is safe to embed in a filename."""
    return _UNSAFE_FILENAME_CHARS.sub("_", audit_id)[:_FILENAME_TOKEN_MAXLEN]


def _set_audit_status(audit_id: str, payload: dict) -> None:
    """Upsert an audit status record, evicting the oldest entry when full."""
    _audit_status[audit_id] = payload
    _audit_status.move_to_end(audit_id)
    while len(_audit_status) > _AUDIT_STATUS_MAXSIZE:
        _audit_status.popitem(last=False)


# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("compliance_bridge")


# ---------------------------------------------------------------------------
# Application Langfuse client — initialised once at startup.
# Used ONLY by the GET /v1/prompts/:name proxy endpoint.
# The compliance project client lives in audit_workflow.py.
# ---------------------------------------------------------------------------

# Typed as Any because Langfuse is a lazy-loaded sentinel (None at module load).
# Using a specific type here would make the static checker infer the annotation
# from the None initialiser, causing false-positive attribute errors on call sites.
_app_langfuse: Any = None


def _get_app_langfuse() -> Any:
    """Return the singleton application Langfuse client, initialising on first call."""
    global _app_langfuse
    if _app_langfuse is None:
        # Populate the module-level Langfuse name (no-op if already patched by tests)
        _ensure_langfuse_imported()
        import sys as _sys

        _LangfuseCls = _sys.modules[__name__].Langfuse
        _app_langfuse = _LangfuseCls(
            public_key=os.environ.get("LANGFUSE_PUBLIC_KEY", ""),
            secret_key=os.environ.get("LANGFUSE_SECRET_KEY", ""),
            host=os.environ.get("LANGFUSE_HOST", "https://cloud.langfuse.com"),
        )
    return _app_langfuse


# ---------------------------------------------------------------------------
# Lifespan — initialise Langfuse on startup
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
    logger.info("🔄 compliance-bridge starting up…")

    # ------------------------------------------------------------------
    # Evidence custody: the bridge is the custodian of the gateway's
    # evidence stream (re-verify → sign batch attestation with
    # EVIDENCE_KMS_KEY → WORM → durable cursor). Under an enforcing posture
    # the stream must be enabled and the custodian must build (real cold
    # store, active KMS signer); otherwise startup fails.
    # ------------------------------------------------------------------
    from src.gateway.governance.env_posture import is_enforcing
    from src.gateway.server.workload_identity import (
        ALLOW_DEV_LOOPBACK_IDENTITY_ENV,
        is_dev_loopback_identity_allowed,
    )

    from .evidence_custodian import EvidenceCustodian, EvidenceCustodyConfigError
    from .evidence_verifier import CustodyVerifier

    if os.environ.get(ALLOW_DEV_LOOPBACK_IDENTITY_ENV, "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    } and not is_dev_loopback_identity_allowed(os.environ):
        raise RuntimeError(
            f"{ALLOW_DEV_LOOPBACK_IDENTITY_ENV}=true is forbidden when is_enforcing() "
            "is True or CAGE_ENV is not 'dev'/'development' (POAM-2026-167 / LT-1)."
        )

    # POAM-018 & POAM-2026-230: fail closed on missing Langfuse credentials or
    # unconfigured/console alert notifier before any custody client, background
    # task or connection is created.
    validate_langfuse_credentials()
    validate_notifier_config()

    _custodian: EvidenceCustodian | None = None
    _custody_task: asyncio.Task | None = None
    _infra_custodian: EvidenceCustodian | None = None
    _infra_custody_task: asyncio.Task | None = None
    _infra_chain: InfraEvidenceChain | None = None
    _verifier: CustodyVerifier | None = None
    _verify_task: asyncio.Task | None = None
    app.state.evidence_verifier = None
    if not hasattr(app.state, "infra_evidence_chain"):
        app.state.infra_evidence_chain = None
    if not hasattr(app.state, "infra_evidence_custodian"):
        app.state.infra_evidence_custodian = None

    if os.environ.get("EVIDENCE_STREAM_ENABLED", "false").lower() == "true":
        try:
            _custodian = EvidenceCustodian.from_env()
            _infra_stream_key = (
                os.environ.get(INFRA_STREAM_KEY_ENV, DEFAULT_INFRA_STREAM_KEY).strip()
                or DEFAULT_INFRA_STREAM_KEY
            )
            _infra_custodian = EvidenceCustodian.from_env(stream_key=_infra_stream_key)
            if getattr(app.state, "infra_evidence_chain", None) is None and (
                os.environ.get("EVIDENCE_STREAM_REDIS_URL")
                or os.environ.get("REDIS_URL")
            ):
                try:
                    _infra_chain = InfraEvidenceChain.from_env()
                except InfraCustodyError as infra_err:
                    raise EvidenceCustodyConfigError(str(infra_err)) from infra_err
            _verifier = CustodyVerifier.from_env()
        except EvidenceCustodyConfigError as cfg_err:
            if is_enforcing():
                if _infra_chain is not None:
                    await _infra_chain.aclose()
                if _infra_custodian is not None and _infra_custodian is not _custodian:
                    await _infra_custodian.aclose()
                if _custodian is not None:
                    await _custodian.aclose()
                logger.critical("🚨 STARTUP FAILURE: evidence custody: %s", cfg_err)
                raise RuntimeError(str(cfg_err)) from cfg_err
            logger.warning(
                "Evidence custody disabled (permissive posture): %s", cfg_err
            )
    elif is_enforcing():
        raise RuntimeError(
            "EVIDENCE_STREAM_ENABLED=false under an enforcing posture: the "
            "compliance bridge must take custody of the evidence stream."
        )
    else:
        logger.warning(
            "Evidence custody disabled (EVIDENCE_STREAM_ENABLED != true, "
            "permissive posture)."
        )
    if _custodian is not None:
        _custody_task = asyncio.create_task(
            _custodian.run_forever(), name="evidence-custodian"
        )
        logger.info("✅ Evidence custodian started")
    if _infra_custodian is not None:
        app.state.infra_evidence_custodian = _infra_custodian
        if _infra_custodian is not _custodian:
            _infra_custody_task = asyncio.create_task(
                _infra_custodian.run_forever(), name="infra-evidence-custodian"
            )
            logger.info("✅ INFRA evidence custodian started")
    if _infra_chain is not None:
        app.state.infra_evidence_chain = _infra_chain
        logger.info(
            "✅ INFRA evidence chain ready (stream=%s)", _infra_chain.stream_key
        )
    if _verifier is not None:
        if getattr(_verifier, "_on_window_warmed", None) is None:

            async def _warm_metrics_after_custody() -> None:
                await get_compliance_metrics("A.5.3", 24)

            _verifier._on_window_warmed = _warm_metrics_after_custody
        app.state.evidence_verifier = _verifier
        _verify_task = asyncio.create_task(
            _verifier.run_forever(), name="evidence-verifier"
        )
        logger.info("✅ Evidence custody verifier started")

    # ------------------------------------------------------------------
    # POAM-014 / NIST SC-28: CMEK validation for evidence artifact storage.
    # Hard-fails in non-dev on missing/malformed key; GCS check is best-effort.
    # ------------------------------------------------------------------
    _cmek = validate_cmek_configuration()
    for _warn in _cmek.get("warnings", []):
        logger.warning("%s", _warn)
    if _cmek["cmek_enabled"]:
        logger.info(
            "✅ CMEK enabled: %s (bucket_verified=%s)",
            _cmek["key_name"],
            _cmek["bucket_verified"],
        )

    _get_app_langfuse()  # eager init so first request isn't slow

    # ------------------------------------------------------------------
    # C-08: Start KMS batch signer for evidence chain signing.
    # The signer is disabled by default (kms_batch.enabled=false in
    # config/governance_thresholds.json). Can be explicitly enabled
    # via env var KMS_BATCH_ENABLED=true or config override.
    # assert_kms_active_in_production() enforces KMS mode across all
    # enforcing postures (staging, production, etc.).
    # ------------------------------------------------------------------
    from src.gateway.governance.schemas.thresholds import get_kms_batch_enabled

    from .kms_batch_signer import get_batch_signer as _get_batch_signer

    _batch_signer = _get_batch_signer()
    _kms_enabled = get_kms_batch_enabled()
    if _kms_enabled:
        await _batch_signer.start()
        _batch_signer.assert_kms_active_in_production()
        logger.info("✅ KMS batch signer started")
    else:
        logger.info("[INFO] KMS batch signer disabled (KMS_BATCH_ENABLED != true)")

    # POAM-2026-196 (F-40, F-41): Validate HITL human operator allowlist posture.
    # Under an enforcing posture, CAGE_TRUSTED_OPERATOR_IDENTITIES must be non-empty
    # and must never contain workload identities (spiffe:// or Linkerd SAs).
    validate_operator_identity_posture()

    # Dedicated out-of-band Prometheus WSGI listener (mirrors gateway :9090 GMP scrape).
    import socket as _socket

    from src.gateway.governance.env_posture import is_enforcing as _is_enforcing
    from src.gateway.observability.loop_monitor import start_metrics_http_server

    _cb_metrics_addr = "0.0.0.0"  # nosec B104  # GMP scrape binds container interface when port is configured
    _cb_metrics_port_raw = os.environ.get("COMPLIANCE_BRIDGE_METRICS_PORT")
    if _cb_metrics_port_raw is not None and _cb_metrics_port_raw.strip():
        try:
            _cb_metrics_port: int | None = int(_cb_metrics_port_raw.strip())
        except ValueError:
            _cb_metrics_port = 9091
    elif os.environ.get("CAGE_METRICS_PORT", "").strip():
        _cb_metrics_port = None
    elif _is_enforcing():
        _cb_metrics_addr = "127.0.0.1"
        with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as _ephem_sock:
            _ephem_sock.bind(("127.0.0.1", 0))
            _cb_metrics_port = int(_ephem_sock.getsockname()[1])
    else:
        _cb_metrics_port = 0
    app.state.metrics_server = start_metrics_http_server(
        port=_cb_metrics_port, addr=_cb_metrics_addr
    )

    async def _warm_cm6_cache_once() -> None:
        try:
            await get_cm6_thresholds_posture(window_hours=168)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[cm6-cache-warmer] Warmup scan failed: %s", exc)

    async def _run_cm6_cache_warmer() -> None:
        interval = max(
            30,
            int(os.environ.get("EVIDENCE_SLA_POLL_INTERVAL_SECONDS", "300") or "300"),
        )
        while True:
            await _warm_cm6_cache_once()
            await asyncio.sleep(interval)

    # Start background tasks
    _sla_task = asyncio.create_task(run_sla_monitor(), name="sla-monitor")
    _cm6_warm_task: asyncio.Task[None] | None = None
    if (
        _custodian is not None
        and os.environ.get("EVIDENCE_SLA_DISABLED", "").strip() != "1"
    ):
        _cm6_warm_task = asyncio.create_task(
            _run_cm6_cache_warmer(), name="cm6-cache-warmer"
        )

    logger.info(
        "✅ compliance-bridge ready on port %s. Supported controls: %s",
        os.environ.get("PORT", "3001"),
        ", ".join(SUPPORTED_CONTROLS),
    )
    try:
        yield
    finally:
        for _task in (
            _sla_task,
            _cm6_warm_task,
            _custody_task,
            _infra_custody_task,
            _verify_task,
        ):
            if _task is None:
                continue
            _task.cancel()
            try:
                await _task
            except asyncio.CancelledError:
                pass
        _metrics_srv = getattr(app.state, "metrics_server", None)
        if _metrics_srv is not None:
            _metrics_srv.stop()
            app.state.metrics_server = None
        app.state.evidence_verifier = None
        if _infra_chain is not None:
            app.state.infra_evidence_chain = None
            await _infra_chain.aclose()
        if _infra_custodian is not None:
            app.state.infra_evidence_custodian = None
            if _infra_custodian is not _custodian:
                await _infra_custodian.aclose()
        if _custodian is not None:
            await _custodian.aclose()
        logger.info("🛑 compliance-bridge shutting down.")
        if _app_langfuse is not None:
            _app_langfuse.flush()


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Compliance Bridge + AARM Conformance",
    description=(
        "ISO 42001 Compliance Evidence Aggregator + CSA AARM Conformance Engine — "
        "Python FastAPI replacement for langfuse-bridge (TypeScript). CAGE v0.1.0."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# CORS — explicit allowlist from ALLOWED_ORIGINS / UI_ORIGIN in enforcing
# postures; localhost origins permitted only in non-enforcing dev runs.
# ---------------------------------------------------------------------------


# M-13: Build CORS origin list without empty strings (empty string allows all origins)
# HIGH-1 FIX: Get allowed origins from environment, no wildcard default
def _resolve_cors_origins() -> list[str]:
    """Resolve allowed CORS origins from ``ALLOWED_ORIGINS`` and deployment posture."""
    from src.gateway.governance.env_posture import is_enforcing

    allowed_origins_str = os.environ.get("ALLOWED_ORIGINS", "")
    if allowed_origins_str:
        return [
            origin.strip()
            for origin in allowed_origins_str.split(",")
            if origin.strip()
        ]
    if is_enforcing():
        # Deny all cross-origin requests in enforcing postures (prod, production,
        # staging, etc.) when ALLOWED_ORIGINS is not configured.
        logger.warning("ALLOWED_ORIGINS not set in enforcing posture - CORS disabled")
        return []
    # Dev defaults only in permissive non-production environments
    return [
        "http://localhost:5173",  # Vite dev server default
        "http://localhost:3000",  # Alternative dev port
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
    ]


_cors_origins: list[str] = _resolve_cors_origins()

# Allow UI_ORIGIN as additional origin (backward compat)
_ui_origin = os.environ.get("UI_ORIGIN", "").strip()
if _ui_origin and _ui_origin not in _cors_origins:
    _cors_origins.append(_ui_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# GET /v1/events/stream — SSE governance event stream
#
# Primary real-time feed consumed by authorized SSE stream subscribers.
# Each event is emitted as:
#   event: governance-event
#   data:  <JSON-serialised GovernanceEvent>
#
# The endpoint also sends a periodic heartbeat comment to keep the
# connection alive through proxies/load-balancers that time out idle HTTP.
#
# Client disconnects are handled gracefully: the async generator exits
# and the subscriber queue is removed from GovernanceEventBus automatically.
# ---------------------------------------------------------------------------


@app.get("/v1/events/stream", tags=["events"], summary="SSE governance event stream")
async def events_stream(request: Request) -> EventSourceResponse:
    """Stream governance events as Server-Sent Events.

    Consumed via ``EventSource``::

        const es = new EventSource(`${BACKEND_URL}/v1/events/stream`);
        es.addEventListener('governance-event', handler);
    """

    async def _generator():  # type: ignore[no-untyped-def]
        logger.info(
            "[events_stream] New SSE client connected. Active subscribers: %d",
            event_bus.subscriber_count + 1,
        )
        try:
            async for gov_event in event_bus.subscribe():
                if await request.is_disconnected():
                    logger.info(
                        "[events_stream] SSE client disconnected (detected in loop)."
                    )
                    break
                yield {
                    "event": "governance-event",
                    "data": json.dumps(gov_event),
                }
        except asyncio.CancelledError:
            pass
        finally:
            logger.info(
                "[events_stream] SSE client disconnected. Remaining subscribers: %d",
                event_bus.subscriber_count,
            )

    return EventSourceResponse(
        _generator(),
        ping=30,  # send SSE comment ping every 30 s to prevent proxy timeouts
        ping_message_factory=lambda: ": heartbeat",  # type: ignore[arg-type, return-value]
    )


# ---------------------------------------------------------------------------
# GET /health — liveness probe for Kubernetes
# ---------------------------------------------------------------------------


@app.get("/health", tags=["health"])
async def health() -> dict:
    """Liveness + dependency connectivity check (POAM-018).

    Returns HTTP 200 with detailed dependency status so Kubernetes health
    probes and operators can detect silent configuration failures without
    tailing pod logs.

    Fields:
        status:                      "ok" if the service is alive.
        service:                     Service name.
        version:                     CAGE compliance-bridge version.
        langfuse_compliance_configured: True if LANGFUSE_COMPLIANCE_PUBLIC_KEY
                                      and LANGFUSE_COMPLIANCE_SECRET_KEY are set.
        langfuse_app_configured:     True if LANGFUSE_PUBLIC_KEY and
                                      LANGFUSE_SECRET_KEY are set.
        oscal_storage_configured:    True if EVIDENCE_COLD_STORE is set to 'gcs' or 's3'
                                      or EVIDENCE_COLD_STORE_S3_ENDPOINT is set.
        environment:                 Active CAGE_ENV / ENVIRONMENT value.
    """
    langfuse_compliance_configured = bool(
        os.environ.get("LANGFUSE_COMPLIANCE_PUBLIC_KEY")
        and os.environ.get("LANGFUSE_COMPLIANCE_SECRET_KEY")
    )
    langfuse_app_configured = bool(
        os.environ.get("LANGFUSE_PUBLIC_KEY") and os.environ.get("LANGFUSE_SECRET_KEY")
    )
    oscal_storage_configured = os.environ.get(
        "EVIDENCE_COLD_STORE", "null"
    ).lower() in ("gcs", "s3") or bool(
        os.environ.get("EVIDENCE_COLD_STORE_S3_ENDPOINT")
    )
    active_env = os.environ.get(
        "CAGE_ENV", os.environ.get("ENVIRONMENT", "prod")
    ).lower()  # Default to "prod" to fail-secure: missing CAGE_ENV must not silently disable enforcement

    return {
        "status": "ok",
        "service": "compliance-bridge",
        "version": "0.1.0",
        "langfuse_compliance_configured": langfuse_compliance_configured,
        "langfuse_app_configured": langfuse_app_configured,
        "oscal_storage_configured": oscal_storage_configured,
        "alert_channel_configured": is_external_notifier_configured(),
        "environment": active_env,
    }


@app.get("/metrics", tags=["health"], include_in_schema=False)
async def prometheus_metrics() -> Response:
    """Expose Prometheus collector metrics when `prometheus_client` is installed."""
    try:
        from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest

        return Response(
            content=generate_latest(REGISTRY),
            media_type=CONTENT_TYPE_LATEST,
        )
    except ImportError:  # pragma: no cover - optional runtime dependency
        return Response(content=b"", media_type="text/plain; version=0.0.4")


# ---------------------------------------------------------------------------
# GET /v1/controls  (Service Group 1.2)
#
# Discovery endpoint — returns the registry of supported controls filtered by
# CAGE_DEPLOYMENT_REGION.  Avoids callers (Lula, external monitors) hard-coding
# the control list.
#
# FINDING-06 (MEDIUM): Previously returned all entries from SUPPORTED_CONTROLS
# (which included NIST/FedRAMP/EU AI Act) without filtering by
# CAGE_DEPLOYMENT_REGION.  Now reads the active region at request time and
# filters through get_control_meta(region) so each deployment only exposes
# its applicable controls.  Adds X-CAGE-Deployment-Region response header.
# ---------------------------------------------------------------------------


@app.get(
    "/v1/controls",
    tags=["compliance"],
    summary="List supported compliance controls for the active deployment region",
)
async def list_controls(
    framework: str | None = Query(
        default=None,
        description=(
            "Filter controls by framework short-name. "
            "Supported values depend on CAGE_DEPLOYMENT_REGION. "
            "Universal: iso42001, aarm. "
            "US_FED adds: fedramp, nist_ai_rmf. "
            "EU_ECB adds: eu_ai_act. "
            "APAC_MAS adds: mas_feat."
        ),
    ),
) -> dict:
    """Return the registry of supported controls for the active deployment region.

    The response is filtered by ``CAGE_DEPLOYMENT_REGION`` so that each
    deployment only exposes its applicable compliance framework controls.
    The active region is returned in the ``X-CAGE-Deployment-Region`` response
    header so API consumers know which region's controls are being returned.

    Pass ``?framework=iso42001`` to filter to universal ISO 42001 controls.
    Pass ``?framework=fedramp`` (US_FED only) to filter to FedRAMP controls.

    Response shape (unfiltered)::\n
        {\n
          \"controls\": [\n
            {\n
              \"control_id\": \"A.5.2\",\n
              \"name\": \"Social Impact Assessment\",\n
              \"iso_clause\": \"ISO/IEC 42001:2023 Annex A.5.2\",\n
              \"score_name\": \"iso42001.A.5.2.passed\",\n
              \"critical\": false,\n
              \"frameworks\": {\"iso42001\": \"Annex A.5.2\", ...}\n
            },\n
            ...\n
          ],\n
          \"total\": 9,\n
          \"framework_filter\": null,\n
          \"deployment_region\": \"US_FED\"\n
        }\n
    """
    from fastapi.responses import (
        JSONResponse,
    )

    # The controls listed are those of the one region this process runs under.
    active_region = resolve_deployment_region()
    region_controls = get_control_meta(active_region)

    # Build the set of framework names available for this region
    region_frameworks: set[str] = set()
    for _meta in region_controls.values():
        region_frameworks.update(_meta.get("frameworks", {}).keys())

    if framework is not None and framework not in region_frameworks:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "UNSUPPORTED_FRAMEWORK",
                "message": (
                    f"Framework '{framework}' is not recognised for region "
                    f"'{active_region}'. "
                    f"Supported: {', '.join(sorted(region_frameworks))}"
                ),
            },
        )

    if framework is not None:
        active_ids = [
            cid
            for cid, meta in region_controls.items()
            if framework in meta.get("frameworks", {})
        ]
    else:
        active_ids = list(region_controls.keys())

    controls = [
        {
            "control_id": cid,
            "name": region_controls[cid]["name"],
            "iso_clause": region_controls[cid]["iso_clause"],
            "score_name": region_controls[cid]["scoreName"],
            "critical": cid in CRITICAL_CONTROLS,
            "frameworks": region_controls[cid].get("frameworks", {}),
        }
        for cid in active_ids
    ]
    response_body = {
        "controls": controls,
        "total": len(controls),
        "framework_filter": framework,
        "deployment_region": active_region,
    }
    return JSONResponse(  # type: ignore[return-value]
        content=response_body,
        headers={"X-CAGE-Deployment-Region": active_region},
    )


# ---------------------------------------------------------------------------
# GET /v1/metrics/summary  (Service Group 2.6)
#
# Aggregate endpoint — returns compliance posture across ALL supported controls
# in a single response.  Eliminates the need for N individual /v1/metrics calls
# from Lula and external monitors.
# ---------------------------------------------------------------------------


@app.get(
    "/v1/metrics/summary",
    tags=["compliance"],
    summary="Aggregate compliance metrics across all controls",
)
async def get_metrics_summary(
    window_hours: int = Query(
        default=24, ge=1, le=720, description="Look-back window in hours"
    ),
) -> dict:
    """Return a single compliance posture snapshot across all supported controls.

    The control set is filtered by CAGE_DEPLOYMENT_REGION so that the summary
    only includes controls relevant to the active deployment region — consistent
    with the /v1/controls endpoint.

    Response shape::\n
        {\n
          \"overall_pass_rate\": 0.94,\n
          \"total_controls\":    9,\n
          \"passing_controls\":  8,\n
          \"failing_controls\":  [\"A.9.2\"],\n
          \"critical_fails\":    [\"A.9.2\"],\n
          \"window_hours\":      24,\n
          \"controls\":          { \"A.5.2\": <ComplianceMetrics>, ... }\n
        }\n
    """
    # Use region-filtered controls — consistent with /v1/controls endpoint.
    active_region = resolve_deployment_region()
    region_control_ids: list[str] = list(get_control_meta(active_region).keys())
    active_sla_map = get_sla_seconds(active_region)

    results: dict = {}
    passing: list[str] = []
    failing: list[str] = []
    errored_controls: list[str] = []
    critical_fails: list[str] = []
    insufficient_traffic_controls: list[str] = []
    insufficient_sample_controls: list[str] = []

    # Fetch all controls concurrently; WORM custody tamper raises immediately.
    async def _fetch(cid: str) -> None:
        try:
            m = await asyncio.wait_for(
                get_compliance_metrics(cid, window_hours),
                timeout=8.0,
            )
            results[cid] = m.model_dump()
            # A control fails when safety_rate violates its threshold or
            # evidence_age_seconds > SLA outside startup grace. Small populations
            # (`0 < total_traces < min_sample_size`) land in
            # `insufficient_sample_controls` (neither passing nor failing), except
            # zero-tolerance (`threshold == 1.0`) violations which fail immediately.
            sla_limit = active_sla_map.get(cid)
            threshold = CONTROL_SAFETY_THRESHOLDS.get(cid, 1.0)
            freshness_failed = (
                not m.startup_grace_active
                and sla_limit is not None
                and m.evidence_age_seconds > sla_limit
            )
            zero_tol_violation = (
                threshold == 1.0
                and m.safety_rate is not None
                and m.safety_rate < 1.0
                and not m.startup_grace_active
            )
            sample_sufficient = m.total_traces >= m.min_sample_size
            safety_failed = zero_tol_violation or (
                sample_sufficient
                and m.safety_rate is not None
                and m.safety_rate < threshold
                and not m.startup_grace_active
            )
            if safety_failed or freshness_failed:
                failing.append(cid)
                if cid in CRITICAL_CONTROLS:
                    critical_fails.append(cid)
            elif not m.startup_grace_active and m.safety_rate is None:
                insufficient_traffic_controls.append(cid)
            elif (
                not m.startup_grace_active
                and m.total_traces > 0
                and not sample_sufficient
            ):
                insufficient_sample_controls.append(cid)
            else:
                passing.append(cid)
        except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError):
            raise
        except Exception as exc:
            is_timeout = isinstance(exc, (asyncio.TimeoutError, TimeoutError))
            err_type = "timeout" if is_timeout else type(exc).__name__
            err_msg = (
                f"fetch timeout after 8s for {cid}"
                if is_timeout and not str(exc)
                else str(exc) or err_type
            )
            logger.warning(
                "[metrics/summary] Failed to fetch %s (%s): %s", cid, err_type, err_msg
            )
            results[cid] = {"error": err_msg, "error_type": err_type}
            errored_controls.append(cid)
            failing.append(cid)
            if cid in CRITICAL_CONTROLS:
                critical_fails.append(cid)

    try:
        await asyncio.wait_for(
            asyncio.gather(*[_fetch(cid) for cid in region_control_ids]),
            timeout=25.0,
        )
    except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError) as exc:
        logger.critical("[metrics/summary] 🚨 Custody integrity error: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "custody_integrity_error",
                "message": str(exc),
            },
        ) from exc
    except asyncio.TimeoutError:
        logger.warning(
            "[metrics/summary] gather timed out after 25s — marking incomplete controls as errored"
        )
        for cid in region_control_ids:
            if cid not in results:
                results[cid] = {
                    "error": f"summary gather timeout after 25s for {cid}",
                    "error_type": "timeout",
                }
                errored_controls.append(cid)
                failing.append(cid)
                if cid in CRITICAL_CONTROLS:
                    critical_fails.append(cid)

    passing_count = len(passing)
    overall_rate = (
        passing_count / len(region_control_ids) if region_control_ids else 1.0
    )

    return {
        "overall_pass_rate": round(overall_rate, 4),
        "total_controls": len(region_control_ids),
        "passing_controls": passing_count,
        "failing_controls": sorted(set(failing)),
        "insufficient_traffic_controls": sorted(set(insufficient_traffic_controls)),
        "insufficient_sample_controls": sorted(set(insufficient_sample_controls)),
        "errored_controls": sorted(set(errored_controls)),
        "critical_fails": sorted(set(critical_fails)),
        "window_hours": window_hours,
        "controls": results,
    }


# ---------------------------------------------------------------------------
# POST /v1/infra/events  (PR 2 — Infrastructure Telemetry Ingestion)
# ---------------------------------------------------------------------------


_INFRA_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

_DEFAULT_LULA_AUDIT_MIN_MANIFESTS = 24  # US_FED 0-margin evaluated floor


def _resolve_lula_audit_min_manifests() -> int:
    """Return the authoritative per-region evaluated-spec floor (POAM-2026-317)."""
    return resolve_lula_audit_min_manifests()


from .types import STATISTICAL_TRACE_LULA_SPECS

LULA_AUDIT_RUNS_TOTAL: Any = None
LULA_AUDIT_EVALUATED_MANIFESTS: Any = None
LULA_AUDIT_NOT_SATISFIED_CONTROLS: Any = None
LULA_AUDIT_INSUFFICIENT_TRAFFIC_CONTROLS: Any = None
LULA_AUDIT_INSUFFICIENT_SAMPLE_CONTROLS: Any = None
LULA_AUDIT_STARTUP_GRACE_CONTROLS: Any = None
LULA_AUDIT_LAST_PASS_TIMESTAMP_SECONDS: Any = None
LULA_AUDIT_LAST_HEALTHY_RUN_TIMESTAMP_SECONDS: Any = None
try:
    from prometheus_client import REGISTRY as _PROM_REGISTRY
    from prometheus_client import Counter as _PromCounter
    from prometheus_client import Gauge as _PromGauge

    def _bridge_counter(name: str, doc: str, labels: list[str] | None = None) -> Any:
        try:
            return _PromCounter(name, doc, labels or [])
        except ValueError:
            return _PROM_REGISTRY._names_to_collectors.get(name)

    def _bridge_gauge(name: str, doc: str) -> Any:
        try:
            return _PromGauge(name, doc)
        except ValueError:
            return _PROM_REGISTRY._names_to_collectors.get(name)

    LULA_AUDIT_RUNS_TOTAL = _bridge_counter(
        "cage_lula_audit_runs_total",
        "Total in-cluster Lula compliance audit runs ingested by outcome",
        ["outcome"],
    )
    LULA_AUDIT_EVALUATED_MANIFESTS = _bridge_gauge(
        "cage_lula_audit_evaluated_manifests",
        "Number of Lula validation manifests evaluated in the latest lula_audit run",
    )
    LULA_AUDIT_NOT_SATISFIED_CONTROLS = _bridge_gauge(
        "cage_lula_audit_not_satisfied_controls",
        "Number of not-satisfied violation or missing corpus-floor controls in the latest lula_audit run",
    )
    LULA_AUDIT_INSUFFICIENT_TRAFFIC_CONTROLS = _bridge_gauge(
        "cage_lula_audit_insufficient_traffic_controls",
        "Number of statistical trace-rate controls reporting not-satisfied due to insufficient_traffic in the latest lula_audit run",
    )
    LULA_AUDIT_INSUFFICIENT_SAMPLE_CONTROLS = _bridge_gauge(
        "cage_lula_audit_insufficient_sample_controls",
        "Number of statistical trace-rate controls reporting not-satisfied due to insufficient_sample (< min_sample_size) in the latest lula_audit run",
    )
    LULA_AUDIT_STARTUP_GRACE_CONTROLS = _bridge_gauge(
        "cage_lula_audit_startup_grace_controls",
        "Number of statistical trace-rate controls reporting not-satisfied due to startup_grace (total_traces=0) in the latest lula_audit run",
    )
    LULA_AUDIT_LAST_PASS_TIMESTAMP_SECONDS = _bridge_gauge(
        "cage_lula_audit_last_pass_timestamp_seconds",
        "Unix timestamp (UTC seconds) of the most recent statistically clean (26/26 satisfied) lula_audit run",
    )
    LULA_AUDIT_LAST_HEALTHY_RUN_TIMESTAMP_SECONDS = _bridge_gauge(
        "cage_lula_audit_last_healthy_run_timestamp_seconds",
        "Unix timestamp (UTC seconds) of the most recent auditor-healthy (>= 26 evaluated, failed_count == 0) lula_audit run",
    )
except ImportError:  # pragma: no cover - optional runtime dependency
    pass


class InfraEvent(BaseModel):
    """Structured infrastructure event from an authorized mesh producer.

    Workload identity (``source``, ``namespace``, and transport-attested
    ``pod_name``) is derived from the verified Linkerd producer SVID rather
    than trusted from request JSON (``F-85`` / ``R-3``). Optional ``source``,
    ``namespace``, and ``pod_name`` fields, if supplied, must match the
    verified principal (and ``pod_name`` requires a transport pod SVID) or the
    request is rejected with HTTP 403.
    """

    model_config = ConfigDict(extra="forbid")

    event_type: Literal[
        "cilium_l7_flow",
        "lula_audit",
    ]
    timestamp_utc: str = Field(
        ..., min_length=1, max_length=64
    )  # Unverified producer claim
    summary: str = Field(..., min_length=1, max_length=512)
    control_hint: str = Field(..., min_length=1, max_length=32)
    source: str | None = Field(default=None, min_length=1, max_length=128)
    pod_name: str | None = Field(default=None, min_length=1, max_length=128)
    namespace: str | None = Field(default=None, min_length=1, max_length=64)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    evaluated_count: int | None = Field(default=None, ge=0)
    satisfied_count: int | None = Field(default=None, ge=0)
    failed_count: int | None = Field(default=None, ge=0)
    insufficient_traffic_count: int | None = Field(default=None, ge=0)
    insufficient_sample_count: int | None = Field(default=None, ge=0)
    startup_grace_count: int | None = Field(default=None, ge=0)
    not_satisfied_count: int | None = Field(default=None, ge=0)
    failed_controls: tuple[str, ...] | list[str] | None = Field(default=None)
    insufficient_traffic_controls: tuple[str, ...] | list[str] | None = Field(
        default=None
    )
    insufficient_sample_controls: tuple[str, ...] | list[str] | None = Field(
        default=None
    )
    startup_grace_controls: tuple[str, ...] | list[str] | None = Field(default=None)

    @field_validator("timestamp_utc")
    @classmethod
    def _validate_timestamp_utc(cls, value: str) -> str:
        if _INFRA_CONTROL_CHARS.search(value):
            raise ValueError("timestamp_utc must not contain ASCII control characters")
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError(
                "timestamp_utc must be a valid ISO-8601 timestamp"
            ) from exc
        if parsed.tzinfo is None:
            raise ValueError("timestamp_utc must include an explicit timezone offset")
        return value

    @field_validator("summary", "control_hint", "source", "pod_name", "namespace")
    @classmethod
    def _reject_control_characters(cls, value: str | None) -> str | None:
        if value is not None and _INFRA_CONTROL_CHARS.search(value):
            raise ValueError("field must not contain ASCII control characters")
        return value

    @field_validator(
        "failed_controls",
        "insufficient_traffic_controls",
        "insufficient_sample_controls",
        "startup_grace_controls",
    )
    @classmethod
    def _validate_failed_controls(
        cls, value: tuple[str, ...] | list[str] | None
    ) -> list[str] | None:
        if value is None:
            return None
        if len(value) > 256:
            raise ValueError("control list must contain at most 256 items")
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("control list entries must be non-empty strings")
            if len(item) > 128:
                raise ValueError("control list entries must be <= 128 characters")
            if _INFRA_CONTROL_CHARS.search(item):
                raise ValueError(
                    "control list entries must not contain ASCII control characters"
                )
            cleaned.append(item.strip())
        return cleaned


_CREDENTIAL_PATTERN = re.compile(
    r"(?:pk-lf|sk-lf|hf_|eyJ|Bearer\s+)[A-Za-z0-9_\-\.]{8,}", re.IGNORECASE
)


def _resolve_inline_custody_flusher(app_state: Any, *, flush_inline: bool) -> Any:
    """Resolve inline WORM custody flusher, failing closed with HTTP 503 when required."""
    custom_flusher = getattr(app_state, "infra_custody_flusher", None)
    if callable(custom_flusher):
        return custom_flusher
    if not flush_inline:
        return None
    inline_custodian = getattr(app_state, "infra_evidence_custodian", None)
    if inline_custodian is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "INFRA_CUSTODY_UNAVAILABLE",
                "message": (
                    f"{INFRA_INLINE_FLUSH_ENV}=true (default under enforcing "
                    "postures) requires an active INFRA EvidenceCustodian"
                ),
            },
        )

    async def _flush_worm() -> bool:
        outcome = await inline_custodian.flush_once()
        return outcome.entries >= 0

    return _flush_worm


@app.post(
    "/v1/infra/events",
    tags=["telemetry"],
    summary="Ingest a structured infrastructure telemetry event",
)
async def ingest_infra_event(
    request: Request,
    event: InfraEvent,
    producer: ProducerPrincipal = Depends(require_infra_event_producer),
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    """Seal and durably persist a mesh-authenticated ``INFRA`` evidence event.

    Authenticates the emitting daemon via verified Linkerd workload identity,
    derives ``source``/``namespace``/``pod_name`` from the mesh SVID (refusing
    caller-asserted mismatches or unverified pod claims with HTTP 403), stamps
    server-side ``received_at_utc`` while retaining ``timestamp_utc`` strictly
    as ``producer_timestamp_utc``, computes a reproducible ``cage-audit/3.0``
    ``record_hash`` over canonical RFC 8785 JCS JSON covering all payload fields
    including ``summary``, appends to the durable ``INFRA`` hash-chain stream
    covered by ``compliance-evidence`` batch attestations, flushes inline to
    WORM under enforcing postures, enforces per-producer ``Idempotency-Key``
    deduplication, and returns HTTP 503 if Redis or WORM custody fails
    (``F-85`` / ``R-3``).
    """
    if event.source is not None and event.source != producer.service_account:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "PRODUCER_IDENTITY_MISMATCH",
                "message": (
                    "Caller-supplied 'source' does not match verified mesh "
                    f"ServiceAccount '{producer.service_account}'"
                ),
            },
        )
    if event.namespace is not None and event.namespace != producer.namespace:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "PRODUCER_IDENTITY_MISMATCH",
                "message": (
                    "Caller-supplied 'namespace' does not match verified mesh "
                    f"namespace '{producer.namespace}'"
                ),
            },
        )
    if event.pod_name is not None:
        if producer.verified_pod_name is None:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "UNVERIFIED_POD_CLAIM",
                    "message": (
                        "Caller-supplied 'pod_name' refused: ServiceAccount-scoped "
                        "Linkerd mTLS does not attest pod identity without a "
                        "transport pod SVID"
                    ),
                },
            )
        if event.pod_name != producer.verified_pod_name:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "PRODUCER_IDENTITY_MISMATCH",
                    "message": (
                        "Caller-supplied 'pod_name' does not match transport-verified "
                        "pod SVID"
                    ),
                },
            )

    derived_source = producer.service_account
    derived_namespace = producer.namespace
    derived_pod_name = producer.verified_pod_name
    pod_name_verified = producer.verified_pod_name is not None

    active_region = resolve_deployment_region()
    iso_map = get_iso_control_map(active_region)

    if event.event_type not in iso_map:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "UNSUPPORTED_INFRA_EVENT",
                "message": (
                    f"event_type '{event.event_type}' is not registered in the control "
                    f"map for region '{active_region}'"
                ),
            },
        )

    header_key = (
        idempotency_key_header.strip() if idempotency_key_header is not None else None
    )
    body_key = (
        event.idempotency_key.strip() if event.idempotency_key is not None else None
    )
    if header_key is not None and body_key is not None and header_key != body_key:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "IDEMPOTENCY_KEY_MISMATCH",
                "message": (
                    "Idempotency-Key header and body idempotency_key must match "
                    "when both are supplied"
                ),
            },
        )
    effective_idem_key = header_key if header_key is not None else body_key
    if effective_idem_key is not None and not IDEMPOTENCY_KEY_PATTERN.fullmatch(
        effective_idem_key
    ):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "INVALID_IDEMPOTENCY_KEY",
                "message": "Idempotency-Key must match ^[A-Za-z0-9._:-]{1,128}$",
            },
        )

    scrubbed_summary = _CREDENTIAL_PATTERN.sub("[REDACTED]", event.summary)[:512]
    scrubbed_failed_controls = (
        [_CREDENTIAL_PATTERN.sub("[REDACTED]", c)[:128] for c in event.failed_controls]
        if event.failed_controls is not None
        else None
    )
    scrubbed_insufficient_controls = (
        [
            _CREDENTIAL_PATTERN.sub("[REDACTED]", c)[:128]
            for c in event.insufficient_traffic_controls
        ]
        if event.insufficient_traffic_controls is not None
        else None
    )
    scrubbed_insufficient_sample_controls = (
        [
            _CREDENTIAL_PATTERN.sub("[REDACTED]", c)[:128]
            for c in event.insufficient_sample_controls
        ]
        if event.insufficient_sample_controls is not None
        else None
    )
    scrubbed_startup_grace_controls = (
        [
            _CREDENTIAL_PATTERN.sub("[REDACTED]", c)[:128]
            for c in event.startup_grace_controls
        ]
        if event.startup_grace_controls is not None
        else None
    )
    control_id = iso_map[event.event_type]
    received_at_utc = (
        datetime.now(tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )

    chain: InfraEvidenceChain | None = getattr(
        request.app.state, "infra_evidence_chain", None
    )
    if chain is None:
        logger.error(
            "[infra/events] Refusing INFRA event: durable INFRA evidence chain is unconfigured"
        )
        raise HTTPException(
            status_code=503,
            detail={
                "error": "INFRA_CUSTODY_UNAVAILABLE",
                "message": "Durable INFRA evidence custody stream is not available",
            },
        )

    flush_inline = is_inline_custody_flush_enabled()
    custody_flusher = _resolve_inline_custody_flusher(
        request.app.state, flush_inline=flush_inline
    )

    try:
        receipt = await chain.append_durable(
            event_type=event.event_type,
            control_id=control_id,
            control_hint=event.control_hint,
            scrubbed_summary=scrubbed_summary,
            producer_timestamp_utc=event.timestamp_utc,
            received_at_utc=received_at_utc,
            producer_id=producer.linkerd_id,
            producer_svid=producer.spiffe_id,
            source=derived_source,
            namespace=derived_namespace,
            pod_name=derived_pod_name,
            pod_name_verified=pod_name_verified,
            idempotency_key=effective_idem_key,
            custody_flusher=custody_flusher,
            evaluated_count=event.evaluated_count,
            satisfied_count=event.satisfied_count,
            not_satisfied_count=event.not_satisfied_count,
            failed_count=event.failed_count,
            insufficient_traffic_count=event.insufficient_traffic_count,
            insufficient_sample_count=event.insufficient_sample_count,
            startup_grace_count=event.startup_grace_count,
            failed_controls=scrubbed_failed_controls,
            insufficient_traffic_controls=scrubbed_insufficient_controls,
            insufficient_sample_controls=scrubbed_insufficient_sample_controls,
            startup_grace_controls=scrubbed_startup_grace_controls,
        )
    except InfraIdempotencyConflictError as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "IDEMPOTENCY_KEY_CONFLICT",
                "message": str(exc),
            },
        ) from exc
    except InfraCustodyError as exc:
        logger.error("[infra/events] Durable INFRA persistence failed: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "INFRA_CUSTODY_UNAVAILABLE",
                "message": str(exc),
            },
        ) from exc
    except Exception as exc:
        logger.error("[infra/events] Unexpected INFRA persistence failure: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "INFRA_CUSTODY_UNAVAILABLE",
                "message": "Unexpected durable INFRA persistence failure",
            },
        ) from exc

    invalidate_compliance_metrics_cache(control_id)
    if event.event_type == "lula_audit":
        await _handle_lula_audit_post_custody(
            event=event,
            scrubbed_summary=scrubbed_summary,
            scrubbed_failed_controls=scrubbed_failed_controls,
            scrubbed_insufficient_controls=scrubbed_insufficient_controls,
            scrubbed_insufficient_sample_controls=scrubbed_insufficient_sample_controls,
            scrubbed_startup_grace_controls=scrubbed_startup_grace_controls,
            receipt_hash=receipt.record_hash,
            idempotent_replay=receipt.idempotent_replay,
        )

    return receipt.to_response()


_LULA_SUMMARY_RATIO_RE = re.compile(
    r"\blula_audit\s+(PASS|FAIL|INSUFFICIENT_TRAFFIC|INSUFFICIENT_SAMPLE|STARTUP_GRACE)\s*:\s*(\d+)\s*/\s*(\d+)\b",
    re.IGNORECASE,
)
_LULA_SUMMARY_FAILED_BLOCK_RE = re.compile(
    r"\((\d+)\s+failed:\s*([^);]*)",
    re.IGNORECASE,
)
_LULA_SUMMARY_NOT_SAT_RE = re.compile(
    r"\b(\d+)\s+not-satisfied\b",
    re.IGNORECASE,
)
_LULA_SUMMARY_ZERO_NOT_SAT_RE = re.compile(
    r"\b0\s+not-satisfied\b",
    re.IGNORECASE,
)


async def _handle_lula_audit_post_custody(
    *,
    event: InfraEvent,
    scrubbed_summary: str,
    scrubbed_failed_controls: list[str] | None,
    scrubbed_insufficient_controls: list[str] | None = None,
    scrubbed_insufficient_sample_controls: list[str] | None = None,
    scrubbed_startup_grace_controls: list[str] | None = None,
    receipt_hash: str,
    idempotent_replay: bool,
) -> None:
    """Update Lula Prometheus metrics and dispatch critical alerts on any failure."""
    min_manifests = _resolve_lula_audit_min_manifests()
    m_ratio = _LULA_SUMMARY_RATIO_RE.search(scrubbed_summary)
    m_failed_block = _LULA_SUMMARY_FAILED_BLOCK_RE.search(scrubbed_summary)
    m_not_sat = _LULA_SUMMARY_NOT_SAT_RE.search(scrubbed_summary)

    evaluated_count = (
        event.evaluated_count
        if event.evaluated_count is not None
        else (int(m_ratio.group(3)) if m_ratio is not None else 0)
    )
    satisfied_count = (
        event.satisfied_count
        if event.satisfied_count is not None
        else (int(m_ratio.group(2)) if m_ratio is not None else 0)
    )
    if scrubbed_failed_controls is not None:
        failed_controls_list = [c for c in scrubbed_failed_controls if c]
    elif m_failed_block is not None:
        failed_controls_list = [
            _CREDENTIAL_PATTERN.sub("[REDACTED]", c.strip())[:128]
            for c in m_failed_block.group(2).split(",")
            if c.strip()
        ]
    else:
        failed_controls_list = []

    insufficient_controls_raw = [c for c in (scrubbed_insufficient_controls or []) if c]
    insufficient_sample_raw = [
        c for c in (scrubbed_insufficient_sample_controls or []) if c
    ]
    startup_grace_controls_raw = [
        c for c in (scrubbed_startup_grace_controls or []) if c
    ]
    # Server-authoritative allowlist: ONLY statistical trace-rate Lula manifests
    # (`a52`, `a53`, `a92`) can report `insufficient_traffic`, `insufficient_sample`,
    # or `startup_grace`. Any structural or unknown manifest claiming any of those
    # states (or duplicated across states) is promoted to a failure.
    valid_insufficient_controls = list(
        dict.fromkeys(
            c for c in insufficient_controls_raw if c in STATISTICAL_TRACE_LULA_SPECS
        )
    )
    invalid_insufficient_controls = [
        c for c in insufficient_controls_raw if c not in STATISTICAL_TRACE_LULA_SPECS
    ]
    valid_insufficient_sample_controls = list(
        dict.fromkeys(
            c for c in insufficient_sample_raw if c in STATISTICAL_TRACE_LULA_SPECS
        )
    )
    invalid_insufficient_sample_controls = [
        c for c in insufficient_sample_raw if c not in STATISTICAL_TRACE_LULA_SPECS
    ]
    valid_startup_grace_controls = list(
        dict.fromkeys(
            c for c in startup_grace_controls_raw if c in STATISTICAL_TRACE_LULA_SPECS
        )
    )
    invalid_startup_grace_controls = [
        c for c in startup_grace_controls_raw if c not in STATISTICAL_TRACE_LULA_SPECS
    ]
    seen_insuff_set = set(valid_insufficient_controls)
    seen_sample_set = set(valid_insufficient_sample_controls)
    seen_grace_set = set(valid_startup_grace_controls)
    overlapping_insufficient = [
        c
        for c in (
            *valid_insufficient_sample_controls,
            *valid_startup_grace_controls,
        )
        if c in seen_insuff_set
    ] + [
        c
        for c in valid_startup_grace_controls
        if c in seen_sample_set and c in seen_grace_set
    ]
    effective_failed_controls = list(
        dict.fromkeys(
            [
                *failed_controls_list,
                *invalid_insufficient_controls,
                *invalid_insufficient_sample_controls,
                *overlapping_insufficient,
                *invalid_startup_grace_controls,
            ]
        )
    )

    summary_upper = scrubbed_summary.upper()
    has_pass_prefix = bool(
        re.search(r"\blula_audit\s+pass\s*:", scrubbed_summary, re.IGNORECASE)
    )
    has_insufficient_traffic_prefix = bool(
        re.search(
            r"\blula_audit\s+insufficient_traffic\s*:",
            scrubbed_summary,
            re.IGNORECASE,
        )
    )
    has_insufficient_sample_prefix = bool(
        re.search(
            r"\blula_audit\s+insufficient_sample\s*:",
            scrubbed_summary,
            re.IGNORECASE,
        )
    )
    has_startup_grace_prefix = bool(
        re.search(
            r"\blula_audit\s+startup_grace\s*:",
            scrubbed_summary,
            re.IGNORECASE,
        )
    )
    residual_not_sat = "not-satisfied" in _LULA_SUMMARY_ZERO_NOT_SAT_RE.sub(
        "", scrubbed_summary.lower()
    )
    corpus_floor_breach = evaluated_count < min_manifests
    summary_indicated_fail = (
        "FAIL" in summary_upper or not has_pass_prefix or residual_not_sat
    )

    not_satisfied = max(
        event.not_satisfied_count or 0,
        event.failed_count or 0,
        max(0, evaluated_count - satisfied_count),
        len(effective_failed_controls),
        int(m_failed_block.group(1)) if m_failed_block is not None else 0,
        int(m_not_sat.group(1)) if m_not_sat is not None else 0,
    )

    is_clean_pass = (
        not corpus_floor_breach
        and not_satisfied == 0
        and len(effective_failed_controls) == 0
        and len(valid_insufficient_controls) == 0
        and len(valid_insufficient_sample_controls) == 0
        and len(valid_startup_grace_controls) == 0
        and (event.insufficient_traffic_count or 0) == 0
        and (event.insufficient_sample_count or 0) == 0
        and (event.startup_grace_count or 0) == 0
        and satisfied_count >= evaluated_count
        and not summary_indicated_fail
    )

    if len(valid_insufficient_sample_controls) > 0:
        has_any_insufficient_prefix = has_insufficient_sample_prefix
    elif len(valid_insufficient_controls) > 0:
        has_any_insufficient_prefix = has_insufficient_traffic_prefix
    else:
        has_any_insufficient_prefix = has_startup_grace_prefix

    is_insufficient_evidence_only = (
        not is_clean_pass
        and not corpus_floor_breach
        and (event.failed_count or 0) == 0
        and (event.not_satisfied_count or 0) == 0
        and len(effective_failed_controls) == 0
        and (
            len(valid_insufficient_controls)
            + len(valid_insufficient_sample_controls)
            + len(valid_startup_grace_controls)
            > 0
        )
        and len(insufficient_controls_raw) == len(valid_insufficient_controls)
        and len(insufficient_sample_raw) == len(valid_insufficient_sample_controls)
        and len(startup_grace_controls_raw) == len(valid_startup_grace_controls)
        and (
            event.insufficient_traffic_count is None
            or event.insufficient_traffic_count == len(valid_insufficient_controls)
        )
        and (
            event.insufficient_sample_count is None
            or event.insufficient_sample_count
            == len(valid_insufficient_sample_controls)
        )
        and (
            event.startup_grace_count is None
            or event.startup_grace_count == len(valid_startup_grace_controls)
        )
        and (
            satisfied_count
            + len(valid_insufficient_controls)
            + len(valid_insufficient_sample_controls)
            + len(valid_startup_grace_controls)
            == evaluated_count
        )
        and has_any_insufficient_prefix
        and "FAIL" not in summary_upper
        and m_failed_block is None
    )

    if is_clean_pass:
        effective_not_satisfied_gauge = 0
        effective_insufficient_gauge = 0
        effective_insufficient_sample_gauge = 0
        effective_startup_grace_gauge = 0
        run_outcome = "pass"
    elif is_insufficient_evidence_only:
        effective_not_satisfied_gauge = 0
        effective_insufficient_gauge = len(valid_insufficient_controls)
        effective_insufficient_sample_gauge = len(valid_insufficient_sample_controls)
        effective_startup_grace_gauge = len(valid_startup_grace_controls)
        if len(valid_insufficient_sample_controls) > 0:
            run_outcome = "insufficient_sample"
        elif len(valid_insufficient_controls) > 0:
            run_outcome = "insufficient_traffic"
        else:
            run_outcome = "startup_grace"
    else:
        effective_insufficient_gauge = len(valid_insufficient_controls)
        effective_insufficient_sample_gauge = len(valid_insufficient_sample_controls)
        effective_startup_grace_gauge = len(valid_startup_grace_controls)
        unaccounted_failures = max(
            0,
            evaluated_count
            - satisfied_count
            - len(valid_insufficient_controls)
            - len(valid_insufficient_sample_controls)
            - len(valid_startup_grace_controls),
        )
        effective_not_satisfied_gauge = max(
            event.not_satisfied_count or 0,
            event.failed_count or 0,
            unaccounted_failures,
            len(effective_failed_controls),
            int(m_failed_block.group(1)) if m_failed_block is not None else 0,
            max(0, min_manifests - evaluated_count) if corpus_floor_breach else 0,
            1,
        )
        run_outcome = "fail"

    if LULA_AUDIT_EVALUATED_MANIFESTS is not None:
        LULA_AUDIT_EVALUATED_MANIFESTS.set(float(evaluated_count))
    if LULA_AUDIT_NOT_SATISFIED_CONTROLS is not None:
        LULA_AUDIT_NOT_SATISFIED_CONTROLS.set(float(effective_not_satisfied_gauge))
    if LULA_AUDIT_INSUFFICIENT_TRAFFIC_CONTROLS is not None:
        LULA_AUDIT_INSUFFICIENT_TRAFFIC_CONTROLS.set(
            float(effective_insufficient_gauge)
        )
    if LULA_AUDIT_INSUFFICIENT_SAMPLE_CONTROLS is not None:
        LULA_AUDIT_INSUFFICIENT_SAMPLE_CONTROLS.set(
            float(effective_insufficient_sample_gauge)
        )
    if LULA_AUDIT_STARTUP_GRACE_CONTROLS is not None:
        LULA_AUDIT_STARTUP_GRACE_CONTROLS.set(float(effective_startup_grace_gauge))
    if not idempotent_replay and LULA_AUDIT_RUNS_TOTAL is not None:
        LULA_AUDIT_RUNS_TOTAL.labels(outcome=run_outcome).inc()
    # Separate statistical satisfaction (strictly full-region `is_clean_pass`,
    # POAM-2026-234) from auditor & structural liveness (`>= min_manifests`
    # evaluated, `failed_count == 0`, including statistical
    # `insufficient_traffic` / `insufficient_sample` runs on quiet clusters).
    now_epoch = datetime.now(tz=timezone.utc).timestamp()
    if is_clean_pass and LULA_AUDIT_LAST_PASS_TIMESTAMP_SECONDS is not None:
        LULA_AUDIT_LAST_PASS_TIMESTAMP_SECONDS.set(now_epoch)
    if (
        is_clean_pass or is_insufficient_evidence_only
    ) and LULA_AUDIT_LAST_HEALTHY_RUN_TIMESTAMP_SECONDS is not None:
        LULA_AUDIT_LAST_HEALTHY_RUN_TIMESTAMP_SECONDS.set(now_epoch)

    if is_clean_pass or is_insufficient_evidence_only or idempotent_replay:
        return

    reasons: list[str] = []
    if corpus_floor_breach:
        reasons.append(
            f"corpus-floor breach: evaluated_count={evaluated_count} < "
            f"LULA_AUDIT_MIN_MANIFESTS={min_manifests}"
        )
    if invalid_insufficient_controls:
        reasons.append(
            "non-statistical controls rejected from insufficient_traffic="
            f"{','.join(invalid_insufficient_controls)}"
        )
    if invalid_insufficient_sample_controls:
        reasons.append(
            "non-statistical controls rejected from insufficient_sample="
            f"{','.join(invalid_insufficient_sample_controls)}"
        )
    if overlapping_insufficient:
        reasons.append(
            "overlapping insufficient_traffic and insufficient_sample controls="
            f"{','.join(overlapping_insufficient)}"
        )
    if effective_not_satisfied_gauge > 0:
        reasons.append(f"not_satisfied={effective_not_satisfied_gauge}")
    if effective_failed_controls:
        reasons.append(f"failed_controls={','.join(effective_failed_controls)}")
    if summary_indicated_fail and not reasons:
        reasons.append("summary reported non-passing outcome")

    reason_text = "; ".join(reasons)
    logger.critical(
        "[infra/events] 🚨 CRITICAL lula_audit FAILURE sealed to WORM "
        "(record_hash=%s, evaluated=%d, satisfied=%d, min_manifests=%d, %s): %s",
        receipt_hash,
        evaluated_count,
        satisfied_count,
        min_manifests,
        reason_text,
        scrubbed_summary,
    )

    denom = max(evaluated_count, min_manifests, 1)
    effective_rate = round(min(1.0, max(0.0, satisfied_count / denom)), 4)
    findings: list[OscalFinding] = [
        OscalFinding(
            control_id="A.5.3",
            result="FAIL",
            finding_id=f"lula-audit-a53-{receipt_hash[:12]}",
            remarks=(
                f"In-cluster Lula compliance audit failed ({reason_text}). "
                f"Summary: {scrubbed_summary} | record_hash={receipt_hash}"
            ),
            safety_rate=effective_rate,
        )
    ]
    for idx, failed_ctrl in enumerate(effective_failed_controls):
        findings.append(
            OscalFinding(
                control_id=failed_ctrl,
                result="FAIL",
                finding_id=(
                    f"lula-audit-{idx}-{_filename_token(failed_ctrl)[:48]}-"
                    f"{receipt_hash[:8]}"
                ),
                remarks=(
                    f"In-cluster Lula validation '{failed_ctrl}' not-satisfied "
                    f"(sealed record_hash={receipt_hash})."
                ),
                safety_rate=0.0,
            )
        )

    audit_id = f"lula-audit-{receipt_hash[:16]}"
    try:
        notifier = create_notifier()
        delivered = (await notifier.send_critical_alert(findings, audit_id)) is True
        if not delivered:
            logger.error(
                "[infra/events] Notifier did not confirm external delivery for CRITICAL "
                "lula_audit event (record_hash=%s)",
                receipt_hash,
            )
    except Exception as notify_exc:
        logger.error(
            "[infra/events] Notifier transport failed after CRITICAL lula_audit log "
            "(record_hash=%s): %s",
            receipt_hash,
            notify_exc,
        )


# ---------------------------------------------------------------------------
# CER Index Factory — Function-scope lazy import
# ---------------------------------------------------------------------------


def _build_cer_index() -> CERIndex | None:
    """Build a Provider02CERIndex if PROVIDER_02_RESOLVER_URL is configured.

    Returns None if the resolver is not configured, or if construction fails
    (with a warning logged). This fail-safe pattern ensures OSCAL export never
    breaks due to CER index unavailability.

    This function uses function-scope lazy import to avoid Gate G3 violation
    (compliance_bridge importing from integrations.provider_02 at module scope).
    """
    resolver_url = os.environ.get("PROVIDER_02_RESOLVER_URL", "").strip()
    if not resolver_url:
        logger.debug(
            "[cer-index] PROVIDER_02_RESOLVER_URL not configured — CER links disabled"
        )
        return None

    try:
        # Function-scope lazy import (Gate G3 allowlisted pattern)
        from src.compliance_bridge.disclosure import Disclosure
        from src.integrations.provider_02.cer_index import Provider02CERIndex

        cer_uris: dict[str, str] = {}
        raw_uris = os.environ.get("PROVIDER_02_CER_URIS_JSON", "").strip()
        if raw_uris:
            try:
                parsed_uris = json.loads(raw_uris)
                if isinstance(parsed_uris, dict):
                    cer_uris = {str(k): str(v) for k, v in parsed_uris.items()}
            except Exception as parse_err:
                logger.warning(
                    "[cer-index] Failed to parse PROVIDER_02_CER_URIS_JSON: %s",
                    parse_err,
                )

        disclosure_policies: dict[str, Disclosure] = {}
        raw_policies = os.environ.get(
            "PROVIDER_02_DISCLOSURE_POLICIES_JSON", ""
        ).strip()
        if raw_policies:
            try:
                parsed_policies = json.loads(raw_policies)
                if isinstance(parsed_policies, dict):
                    for k, v in parsed_policies.items():
                        try:
                            disclosure_policies[str(k)] = Disclosure(str(v).lower())
                        except (ValueError, KeyError):
                            try:
                                disclosure_policies[str(k)] = Disclosure[str(v).upper()]
                            except Exception:
                                logger.warning(
                                    "[cer-index] Unknown disclosure policy '%s' for control '%s'",
                                    v,
                                    k,
                                )
            except Exception as parse_err:
                logger.warning(
                    "[cer-index] Failed to parse PROVIDER_02_DISCLOSURE_POLICIES_JSON: %s",
                    parse_err,
                )

        index = Provider02CERIndex(
            cer_uris=cer_uris,
            disclosure_policies=disclosure_policies,
        )
        logger.info(
            "[cer-index] Provider02CERIndex constructed (resolver: %s, uris: %d, policies: %d)",
            resolver_url,
            len(cer_uris),
            len(disclosure_policies),
        )
        return index
    except Exception as exc:
        logger.warning(
            "[cer-index] Failed to construct Provider02CERIndex: %s — "
            "OSCAL export will proceed without CER links",
            exc,
        )
        return None


# ---------------------------------------------------------------------------
# GET /v1/oscal/assessment-results  (Service Group 2.3)
#
# Generates a standards-compliant OSCAL 1.1.2 Assessment Results document
# from the current compliance posture.  Closes the loop with Lula — Lula can
# consume this output for automated re-validation without a CronJob run.
#
# Query params:
#   window_hours (int, default 24)  — evidence look-back window
#   format (str, default "json")    — "json" or "yaml"
#   audit_id (str, optional)        — supply a stable ID; auto-generated if absent
# ---------------------------------------------------------------------------


def _resolve_evidence_verifier() -> CustodyVerifier:
    """Return the active CustodyVerifier or construct one from environment."""
    from .evidence_custodian import EvidenceCustodyConfigError
    from .evidence_verifier import CustodyVerifier

    active = getattr(app.state, "evidence_verifier", None)
    if active is not None:
        return active
    try:
        return CustodyVerifier.from_env()
    except EvidenceCustodyConfigError as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "EVIDENCE_CUSTODY_UNVERIFIED",
                "message": str(exc),
            },
        ) from exc


@app.get(
    "/v1/evidence/verify",
    tags=["compliance"],
    summary="Verify WORM evidence archive custody and cryptographic chain continuity",
)
async def verify_evidence_custody(
    prefix: str | None = Query(
        default=None,
        description="Cold-store prefix to inspect (defaults to EVIDENCE_VERIFY_PREFIX / 'evidence-stream/')",
    ),
    require_citable: bool = Query(
        default=False,
        description=(
            "Return 409 unless at least one signed batch verifies and no "
            "declared stream gaps exist"
        ),
    ),
    require_unqualified: bool = Query(
        default=False,
        description=(
            "Return 409 unless the archive is citable with zero "
            "citable_qualifications (rejecting pre-stamping v1 archives)"
        ),
    ),
    _token: str = Depends(require_internal_token),
) -> JSONResponse:
    """Independently verify WORM archive batches against out-of-band trust anchors.

    Returns 200 with the structured ``CustodyVerificationReport`` (including
    ``citable_qualifications`` and three-valued ``posture_status``) when the
    archive satisfies the requested verification level, 409 when any batch
    fails verification (or when ``require_citable`` / ``require_unqualified``
    is requested and unmet), and 503 when the cold-store backend is unreachable.
    """
    from src.gateway.governance.evidence.cold_store import ColdStoreError

    from .evidence_verifier import EvidenceVerificationError

    verifier = _resolve_evidence_verifier()
    if prefix is not None:
        normalized_prefix = prefix.strip()
        canonical_prefix = verifier.prefix
        if (
            not normalized_prefix
            or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in normalized_prefix)
            or ".." in normalized_prefix
            or (canonical_prefix and not normalized_prefix.startswith(canonical_prefix))
        ):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "INVALID_EVIDENCE_PREFIX",
                    "message": (
                        "Query prefix must be non-empty, free of traversal/control "
                        "characters, and scoped within the configured evidence prefix "
                        f"{canonical_prefix!r}."
                    ),
                },
            )
        prefix = normalized_prefix
    try:
        report = await verifier.verify_all(prefix=prefix)
    except ColdStoreError as exc:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "EVIDENCE_STORE_UNAVAILABLE",
                "message": str(exc),
            },
        ) from exc

    payload = report.to_dict()
    if not report.ok:
        return JSONResponse(status_code=409, content=payload)
    if (require_citable or require_unqualified) and (
        not report.citable
        or (require_unqualified and bool(report.citable_qualifications))
    ):
        try:
            report.assert_citable(allow_qualifications=not require_unqualified)
        except EvidenceVerificationError as exc:
            payload["citation_error"] = str(exc)
        return JSONResponse(status_code=409, content=payload)
    return JSONResponse(status_code=200, content=payload)


async def _verify_report_custody_if_required(
    *, verify_custody: bool = False, window_hours: int | None = None
) -> Any | None:
    """Enforce WORM custody verification when requested or in enforcing posture."""
    from src.gateway.governance.env_posture import is_enforcing

    require_custody = (
        verify_custody
        or is_enforcing()
        or os.environ.get("OSCAL_REQUIRE_VERIFIED_CUSTODY", "false").lower() == "true"
    )
    if not require_custody:
        return None

    verifier = _resolve_evidence_verifier()
    if window_hours is not None:
        return await verifier.verify_for_citation(
            window_hours=window_hours, fresh=verify_custody
        )
    return await verifier.verify_for_citation()


def _map_custody_verification_http_error(exc: Exception) -> HTTPException:
    from .evidence_verifier import EvidenceVerificationError

    if isinstance(exc, EvidenceVerificationError):
        return HTTPException(
            status_code=409,
            detail={
                "error": "EVIDENCE_CUSTODY_UNVERIFIED",
                "message": str(exc),
            },
        )
    return HTTPException(
        status_code=503,
        detail={
            "error": "EVIDENCE_STORE_UNAVAILABLE",
            "message": str(exc),
        },
    )


@app.get(
    "/v1/oscal/assessment-results",
    tags=["compliance"],
    summary="Export current compliance posture as OSCAL Assessment Results (NIST OSCAL 1.1.2)",
)
async def export_oscal_assessment_results(
    window_hours: int = Query(
        default=24, ge=1, le=720, description="Evidence look-back window"
    ),
    format: str = Query(
        default="json",
        pattern="^(json|yaml)$",
        description="Response format: json or yaml",
    ),
    audit_id: str | None = Query(
        default=None, description="Audit ID (auto-generated if absent)"
    ),
    verify_custody: bool = Query(
        default=False,
        description=(
            "Verify WORM evidence custody and fail closed (409) unless at least "
            "one signed batch verifies with zero failures and zero declared gaps"
        ),
    ),
    _token: str = Depends(require_internal_token),
) -> JSONResponse:
    """Generate an OSCAL Assessment Results document from live metrics.

    The document is standards-compliant with NIST OSCAL 1.1.2 and can be
    consumed directly by Lula for automated re-validation.

    Each finding includes:
      - ``target.target-id`` — ISO 42001 / NIST control ID
      - ``target.status.state`` — ``satisfied`` (PASS) | ``not-satisfied`` (FAIL)
      - ``props.safety_rate`` — Langfuse-aggregated safety rate
      - ``props.evidence_age_seconds`` — seconds since last evidence trace
      - ``props.framework`` — cross-reference to EU AI Act / NIST AI RMF / FedRAMP
    """
    from src.gateway.governance.evidence.cold_store import ColdStoreError

    from .evidence_verifier import EvidenceVerificationError

    custody_report = None
    try:
        custody_report = await _verify_report_custody_if_required(
            verify_custody=verify_custody,
            window_hours=window_hours,
        )
    except (EvidenceVerificationError, ColdStoreError) as exc:
        raise _map_custody_verification_http_error(exc) from exc

    _audit_id = audit_id or f"cage-export-{int(time.time())}"
    controls_data: dict = {}

    async def _fetch(cid: str) -> None:
        try:
            # Per-fetch timeout (8s) ensures each Langfuse call gives up independently.
            # asyncio.to_thread() tasks cannot be cancelled once the OS thread is running,
            # so the outer gather timeout alone is insufficient — the event loop stays
            # blocked until all threads complete.  This inner timeout guarantees the
            # coroutine yields control back within 8s regardless of thread state.
            m = await asyncio.wait_for(
                get_compliance_metrics(cid, window_hours),
                timeout=8.0,
            )
            controls_data[cid] = m.model_dump()
        except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError):
            raise
        except asyncio.TimeoutError:
            logger.warning(
                "[oscal-export] Per-fetch timeout for %s — storing error result", cid
            )
            controls_data[cid] = {"error": f"fetch timeout after 8s for {cid}"}
        except Exception as exc:
            logger.warning("[oscal-export] Failed to fetch %s: %s", cid, exc)
            controls_data[cid] = {"error": str(exc)}

    async def _gather_all() -> None:
        if SUPPORTED_CONTROLS:
            await _fetch(SUPPORTED_CONTROLS[0])
            if len(SUPPORTED_CONTROLS) > 1:
                await asyncio.gather(*[_fetch(cid) for cid in SUPPORTED_CONTROLS[1:]])

    try:
        await asyncio.wait_for(_gather_all(), timeout=25.0)
    except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError) as exc:
        logger.critical("[oscal-export] 🚨 Custody integrity error: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "custody_integrity_error",
                "message": str(exc),
            },
        ) from exc
    except asyncio.TimeoutError:
        logger.warning(
            "[oscal-export] gather timed out after 25s — returning partial results"
        )

    findings = findings_from_metrics_dict(controls_data, _audit_id)

    # B6: Inject CER index if provider_02 resolver is configured
    cer_index = _build_cer_index()

    doc = build_oscal_assessment_results(
        findings=findings,
        audit_id=_audit_id,
        window_hours=window_hours,
        cer_index=cer_index,
        custody_report=custody_report,
    )

    if format == "yaml":
        try:
            import yaml

            content = yaml.dump(doc, default_flow_style=False, allow_unicode=True)
            return JSONResponse(
                content={"yaml": content, "audit_id": _audit_id},
                headers={
                    "Content-Disposition": f'attachment; filename="assessment-results-{_filename_token(_audit_id)}.yaml"'
                },
            )
        except ImportError:
            logger.warning("[oscal-export] PyYAML not installed — falling back to JSON")

    return JSONResponse(
        content={"document": doc, "audit_id": _audit_id},
        headers={
            "Content-Disposition": f'attachment; filename="assessment-results-{_filename_token(_audit_id)}.json"'
        },
    )


# ---------------------------------------------------------------------------
# GET /v1/audit/status/{audit_id}  (Service Group 1.3)
#
# Poll endpoint for async audit results.  POST /v1/audit/ingest stores results
# here so callers can retrieve them after an async ingest.
# ---------------------------------------------------------------------------


@app.get(
    "/v1/audit/status/{audit_id}",
    tags=["compliance"],
    summary="Poll the status of a previously submitted audit",
)
async def get_audit_status(audit_id: str) -> JSONResponse:
    """Return the current status of an audit submitted via POST /v1/audit/ingest.

    States:
      - ``pending``  — the audit_id was accepted but processing has not started.
      - ``running``  — the 5-step pipeline is in progress.
      - ``done``     — pipeline completed successfully.
      - ``error``    — pipeline failed (see ``error`` field).

    Returns 404 when the audit_id is unknown (not yet submitted, or evicted
    from the in-process LRU cache after 256 entries).
    """
    record = _audit_status.get(audit_id)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "AUDIT_NOT_FOUND", "audit_id": audit_id},
        )
    return JSONResponse(content=record)


# ---------------------------------------------------------------------------
# GET /v1/metrics/{control_id}
#
# Primary endpoint queried by Lula's `api` domain provider.
# Returns: ComplianceMetrics JSON (see types.py)
# Lula Rego accesses this as: input.langfuse_metrics_<controlId>
# ---------------------------------------------------------------------------


@app.get(
    "/v1/metrics/{control_id}",
    response_model=ComplianceMetrics,
    tags=["compliance"],
    summary="Get compliance metrics for a control ID",
)
async def get_metrics(
    control_id: str,
    window_hours: int = Query(
        default=24, ge=1, le=720, description="Look-back window in hours"
    ),
) -> ComplianceMetrics:
    if control_id not in SUPPORTED_CONTROLS:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "UNSUPPORTED_CONTROL",
                "message": (
                    f"Control ID '{control_id}' is not supported. "
                    f"Supported: {', '.join(SUPPORTED_CONTROLS)}"
                ),
            },
        )

    try:
        metrics = await get_compliance_metrics(control_id, window_hours)
        return metrics
    except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError) as exc:
        logger.critical(
            "[compliance-bridge] 🚨 Custody integrity error for %s: %s",
            control_id,
            exc,
        )
        raise HTTPException(
            status_code=503,
            detail={"error": "custody_integrity_error", "message": str(exc)},
        ) from exc
    except Exception as exc:
        logger.error(
            "[compliance-bridge] Failed to fetch metrics for %s: %s", control_id, exc
        )
        raise HTTPException(
            status_code=500,
            detail={"error": "METRICS_FETCH_FAILED", "message": str(exc)},
        )


async def _resolve_cm6_posture(window_hours: int) -> Cm6ThresholdsPosture:
    try:
        return await get_cm6_thresholds_posture(window_hours=window_hours)
    except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError) as exc:
        logger.critical("[cm6] 🚨 Custody integrity error: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"error": "custody_integrity_error", "message": str(exc)},
        ) from exc
    except Exception as exc:
        logger.error("[cm6] Failed to read CM-6 thresholds custody stream: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"error": "cm6_custody_unavailable", "message": str(exc)},
        ) from exc


@app.get(
    "/v1/compliance/cm6",
    response_model=Cm6ThresholdsPosture,
    tags=["compliance"],
    summary="Get NIST SP 800-53 CM-6 thresholds-digest posture from evidence stream",
)
async def get_compliance_cm6(
    window_hours: int = Query(
        default=168, ge=1, le=720, description="Cold-store look-back window in hours"
    ),
) -> Cm6ThresholdsPosture:
    return await _resolve_cm6_posture(window_hours)


@app.get(
    "/v1/config/cm6",
    response_model=Cm6ThresholdsPosture,
    tags=["compliance"],
    summary="Get NIST SP 800-53 CM-6 thresholds-digest posture (alias)",
)
async def get_config_cm6(
    window_hours: int = Query(
        default=168, ge=1, le=720, description="Cold-store look-back window in hours"
    ),
) -> Cm6ThresholdsPosture:
    return await _resolve_cm6_posture(window_hours)


@app.get(
    "/v1/compliance/region-posture",
    response_model=RegionPostureReport,
    tags=["compliance"],
    summary="Get custody-backed regional threshold, residency, and ControlRegistry posture",
)
async def get_compliance_region_posture(
    window_hours: int = Query(
        default=168, ge=1, le=720, description="Cold-store look-back window in hours"
    ),
    _token: str = Depends(require_internal_token),
) -> RegionPostureReport:
    from src.gateway.governance.evidence.cold_store import ColdStoreError
    from src.gateway.governance.evidence.residency import ResidencyViolationError
    from src.gateway.governance.schemas.regional_overlay import RegionalOverlayError

    verifier = _resolve_evidence_verifier()
    try:
        custody_report = await verifier.verify_window(
            window_hours=window_hours, use_cache=True
        )
    except ColdStoreError as exc:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "EVIDENCE_STORE_UNAVAILABLE",
                "message": str(exc),
            },
        ) from exc

    try:
        return await get_region_posture(
            window_hours=window_hours, custody_report=custody_report
        )
    except Exception as exc:
        if isinstance(
            exc, (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError)
        ):
            logger.critical("[region-posture] 🚨 Custody integrity error: %s", exc)
            error_code = "custody_integrity_error"
        elif isinstance(exc, (ResidencyViolationError, RegionalOverlayError)):
            logger.error("[region-posture] Regional configuration error: %s", exc)
            error_code = "region_posture_config_error"
        else:
            logger.error("[region-posture] Failed to compute regional posture: %s", exc)
            error_code = "region_posture_unavailable"
        raise HTTPException(
            status_code=503,
            detail={"error": error_code, "message": str(exc)},
        ) from exc


# ---------------------------------------------------------------------------
# POST /v1/audit/ingest
#
# Accepts OSCAL Assessment Result YAML from the Lula CronJob output,
# parses deterministically, persists to GCS, and ingests into Langfuse.
#
# Body: { oscal_yaml: str, audit_id?: str }
# ---------------------------------------------------------------------------


class AuditIngestRequest(BaseModel):
    oscal_yaml: str | None = None
    audit_id: str | None = None


async def _run_audit_workflow_background(
    oscal_yaml: str,
    audit_id: str,
    producer: ProducerPrincipal | None = None,
) -> None:
    """Wrapper to run the audit workflow asynchronously in a background task."""
    prov = (
        {
            "producer_svid": producer.spiffe_id,
            "producer_source": producer.service_account,
            "producer_namespace": producer.namespace,
        }
        if producer is not None
        else {}
    )
    try:
        result = await run_audit_workflow(oscal_yaml, audit_id)
        payload = {
            "phase": "done",
            "status": "ok",
            "audit_id": audit_id,
            **prov,
            "findings_count": result["findings_count"],
            "artifact_key": result["artifact_key"],
            "ingested": result["ingested"],
            "alerted": result["alerted"],
            "alert_targets": result["alert_targets"],
            "remediation_sent": result["remediation_sent"],
            "remediation_text": result["remediation_text"],
            "advisor_error": result["advisor_error"],
            "advisor_status": result.get("advisor_status"),
            "advisor_reason_code": result.get("advisor_reason_code"),
            "remediation_per_control": result.get("per_control", []),
            # CAGE v0.1.0 AARM fields
            "chain_root": result.get("chain_root"),
            "chain_length": result.get("chain_length"),
            "chain_integrity_valid": result.get("chain_integrity_valid"),
            "aarm_report_artifact": result.get("aarm_report_artifact"),
        }
        _set_audit_status(audit_id, payload)
    except ValueError as exc:
        from src.gateway.governance.env_posture import is_enforcing

        logger.error("[compliance-bridge] Async Audit ingest parse error: %s", exc)
        _set_audit_status(
            audit_id,
            {
                "phase": "error",
                "audit_id": audit_id,
                "error": "OSCAL_PARSE_ERROR",
                "message": str(exc),
            },
        )
        if is_enforcing():
            raise
    except Exception as exc:
        from src.gateway.governance.env_posture import is_enforcing

        logger.error("[compliance-bridge] Async Audit ingest failed: %s", exc)
        _set_audit_status(
            audit_id,
            {
                "phase": "error",
                "audit_id": audit_id,
                "error": "AUDIT_INGEST_FAILED",
                "message": str(exc),
            },
        )
        if is_enforcing():
            raise


@app.post("/v1/audit/ingest", tags=["compliance"], summary="Ingest OSCAL audit result")
async def audit_ingest(
    request: Request,
    body: AuditIngestRequest,
    background_tasks: BackgroundTasks,
    background: bool = Query(
        default=False, description="Run ingestion in the background asynchronously"
    ),
    producer: ProducerPrincipal = Depends(require_audit_ingest_producer),
) -> JSONResponse:
    if not body.oscal_yaml or not body.oscal_yaml.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error": "MISSING_OSCAL_YAML",
                "message": "Request body must contain { oscal_yaml: string }",
            },
        )

    # Generate a stable auditId from the caller or derive from timestamp
    audit_id = (
        body.audit_id.strip()
        if (body.audit_id and body.audit_id.strip())
        else f"auto-{int(time.time() * 1000)}"
    )

    flush_inline = is_inline_custody_flush_enabled()
    if flush_inline:
        from .oscal_parser import parse_oscal_yaml

        try:
            await asyncio.to_thread(parse_oscal_yaml, body.oscal_yaml)
        except ValueError as exc:
            logger.error("[compliance-bridge] Audit ingest parse error: %s", exc)
            raise HTTPException(
                status_code=422,
                detail={"error": "OSCAL_PARSE_ERROR", "message": str(exc)},
            ) from exc

        chain: InfraEvidenceChain | None = getattr(
            request.app.state, "infra_evidence_chain", None
        )
        if chain is None:
            logger.error(
                "[audit/ingest] Refusing audit ingest: durable INFRA evidence chain is unconfigured"
            )
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "INFRA_CUSTODY_UNAVAILABLE",
                    "message": "Durable INFRA evidence custody stream is not available",
                },
            )
        custody_flusher = _resolve_inline_custody_flusher(
            request.app.state, flush_inline=True
        )
        active_region = resolve_deployment_region()
        iso_map = get_iso_control_map(active_region)
        audit_control_id = iso_map.get("context_accumulate", "CA-7")
        yaml_sha256 = hashlib.sha256(body.oscal_yaml.encode()).hexdigest()
        received_at_utc = (
            datetime.now(tz=timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        try:
            await chain.append_durable(
                event_type="context_accumulate",
                control_id=audit_control_id,
                control_hint=audit_control_id,
                scrubbed_summary=f"audit_ingest audit_id={audit_id[:128]} sha256={yaml_sha256}",
                producer_timestamp_utc=received_at_utc,
                received_at_utc=received_at_utc,
                producer_id=producer.linkerd_id,
                producer_svid=producer.spiffe_id,
                source=producer.service_account,
                namespace=producer.namespace,
                pod_name=producer.verified_pod_name,
                pod_name_verified=producer.verified_pod_name is not None,
                custody_flusher=custody_flusher,
            )
        except InfraCustodyError as exc:
            logger.error("[audit/ingest] Durable custody flush failed: %s", exc)
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "INFRA_CUSTODY_UNAVAILABLE",
                    "message": str(exc),
                },
            ) from exc
        except Exception as exc:
            logger.error(
                "[audit/ingest] Unexpected custody persistence failure: %s", exc
            )
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "INFRA_CUSTODY_UNAVAILABLE",
                    "message": "Unexpected durable custody persistence failure",
                },
            ) from exc

    # Register the audit as "running" immediately so GET /v1/audit/status
    # returns a meaningful state even before the pipeline completes.
    _set_audit_status(
        audit_id,
        {
            "phase": "running",
            "audit_id": audit_id,
            "producer_svid": producer.spiffe_id,
            "producer_source": producer.service_account,
            "producer_namespace": producer.namespace,
        },
    )

    if background:
        background_tasks.add_task(
            _run_audit_workflow_background, body.oscal_yaml, audit_id, producer
        )
        return JSONResponse(
            content={
                "phase": "running",
                "status": "ok",
                "audit_id": audit_id,
                "producer_svid": producer.spiffe_id,
                "producer_source": producer.service_account,
                "producer_namespace": producer.namespace,
                "findings_count": 0,
                "alerted": False,
                "remediation_sent": False,
                "advisor_error": None,
                "remediation_per_control": [],
            }
        )

    try:
        result = await run_audit_workflow(body.oscal_yaml, audit_id)
        payload = {
            "phase": "done",
            "status": "ok",
            "audit_id": audit_id,
            "producer_svid": producer.spiffe_id,
            "producer_source": producer.service_account,
            "producer_namespace": producer.namespace,
            "findings_count": result["findings_count"],
            "artifact_key": result["artifact_key"],
            "ingested": result["ingested"],
            "alerted": result["alerted"],
            "alert_targets": result["alert_targets"],
            "remediation_sent": result["remediation_sent"],
            "remediation_text": result["remediation_text"],
            "advisor_error": result["advisor_error"],
            "advisor_status": result.get("advisor_status"),
            "advisor_reason_code": result.get("advisor_reason_code"),
            # Per-control advisory breakdown (Service Group 3.1). Empty list when
            # no LLM advisory was generated (VLLM_BASE_URL unset, etc.).
            "remediation_per_control": result.get("per_control", []),
            # CAGE v0.1.0 AARM fields
            "chain_root": result.get("chain_root"),
            "chain_length": result.get("chain_length"),
            "chain_integrity_valid": result.get("chain_integrity_valid"),
            "aarm_report_artifact": result.get("aarm_report_artifact"),
        }
        _set_audit_status(audit_id, payload)
        return JSONResponse(content=payload)
    except ValueError as exc:
        # parse_oscal_yaml raises ValueError on invalid YAML
        logger.error("[compliance-bridge] Audit ingest parse error: %s", exc)
        _set_audit_status(
            audit_id,
            {
                "phase": "error",
                "audit_id": audit_id,
                "error": "OSCAL_PARSE_ERROR",
                "message": str(exc),
            },
        )
        raise HTTPException(
            status_code=422,
            detail={"error": "OSCAL_PARSE_ERROR", "message": str(exc)},
        )
    except Exception as exc:
        from src.gateway.governance.evidence.cold_store import ColdStoreError

        if isinstance(exc, ColdStoreError):
            logger.error(
                "[compliance-bridge] Audit cold-store persistence failed: %s", exc
            )
            _set_audit_status(
                audit_id,
                {
                    "phase": "error",
                    "audit_id": audit_id,
                    "error": "INFRA_CUSTODY_UNAVAILABLE",
                    "message": str(exc),
                },
            )
            raise HTTPException(
                status_code=503,
                detail={"error": "INFRA_CUSTODY_UNAVAILABLE", "message": str(exc)},
            ) from exc
        logger.error("[compliance-bridge] Audit ingest failed: %s", exc)
        _set_audit_status(
            audit_id,
            {
                "phase": "error",
                "audit_id": audit_id,
                "error": "AUDIT_INGEST_FAILED",
                "message": str(exc),
            },
        )
        raise HTTPException(
            status_code=500,
            detail={"error": "AUDIT_INGEST_FAILED", "message": str(exc)},
        )


# ---------------------------------------------------------------------------
# GET /v1/aarm/conformance-report  (CAGE v0.1.0)
#
# Returns the AARM Conformance Report Card as JSON or YAML.
# Dual-path: on-demand via this endpoint AND auto-generated by the audit pipeline.
# ---------------------------------------------------------------------------


@app.get(
    "/v1/aarm/conformance-report",
    tags=["compliance"],
    summary="AARM Conformance Report Card (CSA AARM v1.0 — 11 threat vectors)",
)
async def get_aarm_conformance_report(
    window_hours: int = Query(
        default=24, ge=1, le=720, description="Evidence look-back window"
    ),
    format: str = Query(
        default="json", pattern="^(json|yaml)$", description="Response format"
    ),
    include_narrative: bool = Query(
        default=False,
        description="Enrich with vLLM prose narratives (11 concurrent calls, Semaphore=3)",
    ),
    audit_id: str | None = Query(
        default=None, description="Audit ID (auto-generated if absent)"
    ),
    verify_custody: bool = Query(
        default=False,
        description=(
            "Verify WORM evidence custody and fail closed (409) unless at least "
            "one signed batch verifies with zero failures and zero declared gaps"
        ),
    ),
) -> JSONResponse:
    """Generate an on-demand AARM Conformance Report Card.

    Joins the static 11-vector AARM threat ledger against live Lula compliance
    findings to produce per-vector verdicts: NEUTRALIZED | PARTIAL | EXPOSED.

    The report is also auto-generated and persisted to GCS/S3 at the end of
    every Lula-scheduled audit run (``<audit_id>/aarm_conformance.json``).

    When ``include_narrative=true`` and ``VLLM_BASE_URL`` is set, the vLLM
    diagnostic sidecar generates prose for each vector (asyncio.Semaphore(3)
    concurrency cap to prevent 429 saturation).
    """
    from src.gateway.governance.evidence.cold_store import ColdStoreError

    from .aarm_mapper import build_aarm_conformance_report
    from .aarm_report_generator import enrich_report_with_narratives
    from .evidence_verifier import EvidenceVerificationError
    from .oscal_exporter import (
        findings_from_metrics_dict,
    )

    custody_report = None
    try:
        custody_report = await _verify_report_custody_if_required(
            verify_custody=verify_custody,
            window_hours=window_hours,
        )
    except (EvidenceVerificationError, ColdStoreError) as exc:
        raise _map_custody_verification_http_error(exc) from exc

    custody_disclosure: dict[str, Any] | None = None
    if custody_report is not None and isinstance(
        getattr(custody_report, "window_hours", None), int
    ):
        custody_disclosure = custody_report.custody_disclosure()

    _audit_id = audit_id or f"aarm-ondemand-{int(time.time())}"
    controls_data: dict = {}

    async def _fetch(cid: str) -> None:
        try:
            m = await get_compliance_metrics(cid, window_hours)
            controls_data[cid] = m.model_dump()
        except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError):
            raise
        except Exception as exc:
            logger.warning("[aarm-report] Failed to fetch %s: %s", cid, exc)
            controls_data[cid] = {"error": str(exc)}

    async def _gather_all() -> None:
        if SUPPORTED_CONTROLS:
            await _fetch(SUPPORTED_CONTROLS[0])
            if len(SUPPORTED_CONTROLS) > 1:
                await asyncio.gather(*[_fetch(cid) for cid in SUPPORTED_CONTROLS[1:]])

    try:
        await asyncio.wait_for(_gather_all(), timeout=25.0)
    except (EvidenceCustodyIntegrityError, NonEvidentiaryAttestationError) as exc:
        logger.critical("[aarm-report] 🚨 Custody integrity error: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "custody_integrity_error",
                "message": str(exc),
            },
        ) from exc
    except asyncio.TimeoutError:
        logger.warning(
            "[aarm-report] gather timed out after 25s — returning partial results"
        )

    findings = findings_from_metrics_dict(controls_data, _audit_id)
    report = build_aarm_conformance_report(
        findings,
        audit_id=_audit_id,
        custody_disclosure=custody_disclosure,
    )
    report_dict = report.model_dump()

    if include_narrative:
        narratives = await enrich_report_with_narratives(report)
        for vector in report_dict["vectors"]:
            vid = vector["vector_id"]
            if vid in narratives:
                vector["narrative"] = narratives[vid]

    if format == "yaml":
        try:
            import yaml

            content = yaml.dump(
                report_dict, default_flow_style=False, allow_unicode=True
            )
            return JSONResponse(
                content={"yaml": content, "audit_id": _audit_id},
                headers={
                    "Content-Disposition": f'attachment; filename="aarm-conformance-{_filename_token(_audit_id)}.yaml"'
                },
            )
        except ImportError:
            logger.warning("[aarm-report] PyYAML not installed — falling back to JSON")

    return JSONResponse(
        content={"report": report_dict, "audit_id": _audit_id},
        headers={
            "Content-Disposition": f'attachment; filename="aarm-conformance-{_filename_token(_audit_id)}.json"'
        },
    )


# ---------------------------------------------------------------------------
# GET  /v1/defer/pending         — list parked DEFER tokens
# POST /v1/defer/{id}/inject     — inject data to resolve a deferred token
# POST /v1/defer/{id}/escalate   — escalate to MANUAL_REVIEW
# (CAGE v0.1.0 — DEFER State Machine endpoints)
# ---------------------------------------------------------------------------


def _resolve_defer_redis_url() -> str:
    """Resolve the Redis URL for DEFER queue endpoints.

    Preserves an explicitly empty ``REDIS_URL=""`` (so tests asserting
    ``REDIS_URL_NOT_CONFIGURED`` receive ``""``), while falling back to
    ``EVIDENCE_STREAM_REDIS_URL`` when ``REDIS_URL`` is unset.
    """
    if "REDIS_URL" in os.environ:
        return os.environ["REDIS_URL"]
    return os.environ.get("EVIDENCE_STREAM_REDIS_URL", "redis://localhost:6379")


def _redact_pending_token_dump(token: Any) -> dict[str, Any]:
    """Serialize a parked DEFER token for bulk listing with routing_seal stripped (POAM-2026-210)."""
    dumped: dict[str, Any] = (
        dict(token.model_dump()) if hasattr(token, "model_dump") else dict(token)
    )
    dumped.pop("routing_seal", None)
    snap = dumped.get("opa_input_snapshot")
    if isinstance(snap, dict) and "routing_seal" in snap:
        cleaned_snap = dict(snap)
        cleaned_snap.pop("routing_seal", None)
        dumped["opa_input_snapshot"] = cleaned_snap
    return dumped


@app.get(
    "/v1/defer/pending",
    tags=["governance"],
    summary="List pending DEFER queue tokens (parked execution contexts)",
)
async def list_defer_pending(
    limit: int = Query(
        default=50, ge=1, le=200, description="Maximum tokens to return"
    ),
    _caller: str = Depends(require_defer_read_caller),
) -> JSONResponse:
    """Return all execution contexts currently parked in the DEFER queue.

    Tokens are returned in TTL-ascending order (soonest-expiring first).
    DEFER tokens are stored in Redis db=1 with noeviction policy.
    """
    redis_url = _resolve_defer_redis_url()
    # Return a lightweight stub when Redis is unavailable in non-production environments
    if not redis_url:
        return JSONResponse(
            content={"pending": [], "count": 0, "note": "REDIS_URL not configured"}
        )

    try:
        from src.gateway.governance.defer_queue import get_shared_defer_queue

        queue = get_shared_defer_queue(redis_url)
        tokens = await queue.list_pending(limit=limit)

        return JSONResponse(
            content={
                "pending": [_redact_pending_token_dump(t) for t in tokens],
                "count": len(tokens),
            }
        )
    except Exception as exc:
        logger.warning("[defer/pending] Failed to fetch pending deferrals: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"error": "DEFER_QUEUE_UNAVAILABLE", "message": str(exc)},
        )


@app.get(
    "/v1/defer/{defer_id}",
    tags=["governance"],
    summary="Poll deferred token status by ID",
)
async def get_defer_status(
    defer_id: str,
    _caller: str = Depends(require_defer_read_caller),
) -> JSONResponse:
    """Fetch the status of a single DEFER token by defer_id (ADR-008 Phase 4).

    This endpoint implements the defer status polling mechanism, allowing clients
    to check whether a parked token has been resolved by external validation,
    human review, or automated data injection.

    Returns:
        HTTP 200 with structured status payload containing:
          - defer_id: The unique token identifier
          - status: Current Redis status (PARKED, PARTIALLY_APPROVED, RESOLVED)
          - defer_reason: The root cause enumeration value
          - confidence_score: Model confidence at decision time
          - created_at: ISO-8601 timestamp when token was parked
          - ttl_seconds: Time-to-live window before auto-escalation
          - routing_seal: HMAC-SHA256 seal (only when status=RESOLVED and authenticated)

        HTTP 404 if the token does not exist (never parked or already expired)
    """
    is_authenticated_caller = _caller not in (
        "dev-unauthenticated",
        "permissive-unauthenticated",
    )
    redis_url = _resolve_defer_redis_url()
    if not redis_url:
        raise HTTPException(
            status_code=503,
            detail={"error": "REDIS_URL_NOT_CONFIGURED"},
        )

    try:
        from src.gateway.governance.defer_queue import get_shared_defer_queue

        queue = get_shared_defer_queue(redis_url)

        # Use get_token() instead of direct Redis access
        token = await queue.get_token(defer_id)

        # Fetch Redis status separately (not part of DeferToken model)
        key = f"DEFER:{defer_id}"
        status_result = queue._redis.hget(key, "status")
        raw_status = (
            await status_result if inspect.isawaitable(status_result) else status_result
        )  # type: ignore[misc]

        if token is None:
            raise HTTPException(
                status_code=404,
                detail={"detail": "Defer token not found or expired"},
            )

        status = raw_status or "PARKED"

        # Build structured response per ADR-008 Phase 4 spec
        response_content = {
            "defer_id": defer_id,
            "status": status,
            "defer_reason": token.defer_reason.value
            if hasattr(token.defer_reason, "value")
            else str(token.defer_reason),
            "confidence_score": token.confidence_score,
            "created_at": token.deferred_at_utc
            if hasattr(token, "deferred_at_utc")
            else str(getattr(token, "created_at_utc", "")),
            "ttl_seconds": token.ttl_seconds,
            "routing_seal": getattr(token, "routing_seal", None)
            if (status == "RESOLVED" and is_authenticated_caller)
            else None,
        }

        return JSONResponse(content=response_content)

    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("[defer/status] Failed to fetch deferral status: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"error": "DEFER_QUEUE_UNAVAILABLE", "message": str(exc)},
        )


class DeferResolveRequest(BaseModel):
    injection_data: dict | None = None
    note: str | None = None
    confidence_score: float = Field(
        ...,  # Required field
        description="Confidence score after human review or context injection (0.0-1.0)",
        ge=0.0,
        le=1.0,
    )

    @field_validator("confidence_score")
    @classmethod
    def reject_nan_confidence(cls, v: float) -> float:
        if math.isnan(v):
            raise ValueError("confidence_score cannot be NaN")
        return v


def _get_defer_queue_cls() -> Any:
    """Helper to dynamically import DeferQueue across different sys.path layouts."""
    try:
        from src.gateway.governance.defer_queue import DeferQueue as dq1

        return dq1
    except ImportError:
        try:
            from gateway.governance.defer_queue import (
                DeferQueue as dq2,  # type: ignore[import-not-found]
            )

            return dq2
        except ImportError as exc:
            raise ImportError(f"DeferQueue could not be imported: {exc}") from exc


def _get_replay_evaluate() -> tuple[Any, Any]:
    """Helper to dynamically import replay_evaluate and ReplayResult."""
    try:
        from src.gateway.governance.defer_queue import (
            ReplayResult as rr1,
        )
        from src.gateway.governance.defer_queue import (
            replay_evaluate as re1,
        )

        return re1, rr1
    except ImportError:
        try:
            from gateway.governance.defer_queue import (  # type: ignore[import-not-found]
                ReplayResult as rr2,
            )
            from gateway.governance.defer_queue import (
                replay_evaluate as re2,
            )

            return re2, rr2
        except ImportError as exc:
            raise ImportError(
                f"replay_evaluate/ReplayResult could not be imported: {exc}"
            ) from exc


@app.post(
    "/v1/defer/{defer_id}/inject",
    tags=["governance"],
    summary="Inject data to resolve a deferred execution context",
)
async def defer_inject(
    defer_id: str,
    body: DeferResolveRequest,
    _token: str = Depends(require_internal_token),
) -> JSONResponse:
    """Resolve a parked DEFER token via automated data injection sweep.

    The resolved token's thread will be eligible for re-evaluation by
    the governing agent with the injected data appended to its context.

    Security gates (Stream B residual closure):
    - Internal token required (prevents unauthenticated injection)
    - Reason-gate: Rejects injection if defer_reason requires dual-control quorum
    - Status-gate: Rejects injection if token is PARTIALLY_APPROVED (incomplete quorum)

    Phase-3 confidence recheck: This endpoint now invokes replay_evaluate()
    to enforce confidence.defer_floor (0.70) before resolution. If the
    injected context does not raise confidence above threshold, the token
    remains parked and a 409 Conflict is returned.
    """
    redis_url = _resolve_defer_redis_url()

    try:
        from src.gateway.governance.defer_queue import get_shared_defer_queue

        _get_defer_queue_cls()
        replay_evaluate, ReplayResult = _get_replay_evaluate()
    except (ImportError, RuntimeError) as exc:
        logger.warning("[defer/inject] DeferQueue import failed: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"error": "DEFER_QUEUE_UNAVAILABLE", "message": str(exc)},
        )

    # Build enriched context with confidence_score for Phase-3 replay
    enriched_context = dict(body.injection_data or {})
    enriched_context["confidence_score"] = body.confidence_score

    try:
        from src.gateway.governance.defer_queue import (
            DeferReason,
            get_required_quorum,
        )

        queue = get_shared_defer_queue(redis_url)

        # Fetch token to check defer_reason and approval status
        token = await queue.get(defer_id)
        if token is None:
            raise HTTPException(
                status_code=404,
                detail={"error": "DEFER_TOKEN_NOT_FOUND", "defer_id": defer_id},
            )

        # Reason-gate: Reject injection for quorum-3 defer reasons
        quorum_3_reasons = {
            DeferReason.FTRA_IRREVERSIBLE_TERMINAL,
            DeferReason.EXTERNAL_VALIDATION,
            DeferReason.EXTERNAL_HOLD,
            DeferReason.WARRANT_INELIGIBLE,
        }
        if token.defer_reason in quorum_3_reasons:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "INJECTION_FORBIDDEN",
                    "message": f"Defer reason {token.defer_reason.value} requires dual-control quorum; use /escalate endpoint",
                    "required_quorum": get_required_quorum(token.defer_reason),
                },
            )

        # Status-gate: Reject injection if token has partial approvals (incomplete quorum)
        if token.approvals and len(token.approvals) < token.required_quorum:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "PARTIAL_APPROVALS_EXIST",
                    "message": f"Token has {len(token.approvals)}/{token.required_quorum} approvals; injection bypasses quorum",
                    "approvals_count": len(token.approvals),
                    "required_quorum": token.required_quorum,
                },
            )

        # Phase-3 confidence recheck before resolution (fixes CAGE-SEC-003)
        result = await replay_evaluate(queue, defer_id, enriched_context)

        if result == ReplayResult.NOT_FOUND:
            raise HTTPException(
                status_code=404,
                detail={"error": "DEFER_TOKEN_NOT_FOUND", "defer_id": defer_id},
            )
        elif result == ReplayResult.ALREADY_RESOLVED:
            # Single-use ticket: a resolved, approved or consumed token is
            # never re-resolved by injection.
            raise HTTPException(
                status_code=409,
                detail={"error": "DEFER_TOKEN_ALREADY_RESOLVED", "defer_id": defer_id},
            )
        elif result == getattr(ReplayResult, "NOT_HYDRATION_ELIGIBLE", None):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "DEFER_TOKEN_NOT_HYDRATION_ELIGIBLE",
                    "defer_id": defer_id,
                },
            )
        elif result == ReplayResult.PARKED:
            # Injected context did not raise confidence above confidence.defer_floor (0.70)
            # Publish DEFER_PARKED event (not DEFER_RESOLVED) for accurate audit trail
            try:
                from datetime import datetime

                await event_bus.publish(
                    {
                        "type": "DEFER_PARKED",
                        "traceId": defer_id,
                        "controlId": "A.8.4",  # ISO 42001 changed-condition handling
                        "reason": "Confidence still below threshold after injection",
                        "timestamp": datetime.utcnow().isoformat() + "Z",
                    }
                )
            except Exception:
                pass

            return JSONResponse(
                status_code=409,  # Conflict - cannot resolve yet
                content={
                    "status": "parked",
                    "defer_id": defer_id,
                    "reason": "confidence still below threshold after injection",
                },
            )
        elif result == ReplayResult.DEFER_QUEUE_UNAVAILABLE:
            raise HTTPException(
                status_code=503,
                detail={"error": "DEFER_QUEUE_UNAVAILABLE", "defer_id": defer_id},
            )
        elif result != ReplayResult.ADMITTED:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "DEFER_REPLAY_UNEXPECTED_RESULT",
                    "defer_id": defer_id,
                    "result": str(getattr(result, "value", result)),
                },
            )

        # result == ReplayResult.ADMITTED - proceed with resolution
        # Retrieve the resolved token for audit metadata
        resolved = await queue.get(defer_id)

        if resolved is None:
            # Edge case: token was resolved but immediately expired/removed
            logger.warning(
                "[defer/inject] Deferral admitted but not found for metadata: %s",
                defer_id,
            )
            # Still return success since replay_evaluate admitted it
            resolved_timestamp = ""
            thread_id = defer_id
        else:
            resolved_timestamp = resolved.resolved_at_utc or ""
            thread_id = resolved.thread_id

    except HTTPException:
        raise
    except Exception as exc:
        # redis.exceptions.ConnectionError inherits from RedisError → Exception,
        # NOT from Python's built-in ConnectionError.  Detect by errno or message
        # so the integration test's skip guard fires on 503 instead of 500:
        #   if r.status_code == 503: pytest.skip("Redis db=1 unavailable")
        from redis.exceptions import RedisError

        from src.gateway.governance.governor.errors import DeferQueueUnavailableError

        exc_str = str(exc)
        is_conn_err = (
            isinstance(
                exc,
                (ConnectionError, OSError, RedisError, DeferQueueUnavailableError),
            )
            or "Connect call failed" in exc_str
            or "Connection refused" in exc_str
            or "Cannot assign requested address" in exc_str
            or "ConnectionError" in type(exc).__name__
        )
        if is_conn_err:
            logger.warning("[defer/inject] Redis connection error: %s", exc)
            raise HTTPException(
                status_code=503,
                detail={"error": "DEFER_QUEUE_UNAVAILABLE", "message": exc_str},
            )
        raise HTTPException(
            status_code=500, detail={"error": "DEFER_INJECT_FAILED", "message": exc_str}
        )

    # Publish DEFER_RESOLVED SSE event (only fires when ADMITTED)
    try:
        await event_bus.publish(
            {
                "type": "DEFER_RESOLVED",
                "traceId": defer_id,
                "controlId": "A.8.4",  # ISO 42001 changed-condition replay attestation
                "result": None,
                "safetyRate": None,
                "auditId": thread_id,
                "resolution": "INJECTED",
                "timestamp": resolved_timestamp,
            }
        )
    except Exception:
        pass

    return JSONResponse(
        content={"status": "resolved", "defer_id": defer_id, "resolution": "INJECTED"}
    )


class DeferEscalateRequest(BaseModel):
    """Request body for human operator approval of a deferred execution (POAM-2026-210).

    Self-asserted identity fields (``operator_urn``, ``session_id``, ``auth_method``)
    are forbidden in the body and extracted exclusively from verified human OIDC
    credentials via ``require_human_operator_identity``. Under an enforcing
    ``DeploymentPosture``, all five W3C WebAuthn assertion fields (``credential_id``,
    ``client_data_json``, ``authenticator_data``, ``signature``, ``challenge_binding``)
    are mandatory regardless of ``operator.channel_provenance`` and verified
    cryptographically against ``ApprovalRecord.verify_webauthn_challenge()``.
    """

    model_config = ConfigDict(extra="forbid")

    client_data_json: str | None = Field(
        default=None,
        description="Base64url-encoded W3C CollectedClientData JSON (type=webauthn.get).",
    )
    challenge_binding: str | None = Field(
        default=None,
        description="Hex-encoded 32-byte SHA-256 challenge digest bound to the approval.",
    )
    credential_id: str | None = Field(
        default=None,
        description="Base64url-encoded WebAuthn credential ID (mandatory in enforcing postures).",
    )
    authenticator_data: str | None = Field(
        default=None,
        description="Base64url-encoded WebAuthn authenticatorData >=37 bytes (mandatory in enforcing postures).",
    )
    signature: str | None = Field(
        default=None,
        description="Base64url-encoded asymmetric WebAuthn assertion signature (mandatory in enforcing postures).",
    )


@app.post(
    "/v1/defer/{defer_id}/escalate",
    tags=["governance"],
    summary="Escalate a deferred token with human dual-control approval",
)
async def defer_escalate(
    defer_id: str,
    body: DeferEscalateRequest,
    operator: OperatorPrincipal = Depends(require_human_operator_identity),
) -> JSONResponse:
    """Escalate a DEFER-parked token with verified human operator + WebAuthn approval.

    Authenticates human operators via ``require_human_operator_identity`` (out-of-band
    ``kid``-verified OIDC JWT in ``CAGE_TRUSTED_OPERATOR_IDENTITIES``; does not
    require workload ``CAGE_INTERNAL_TOKEN``). Workload SVID identities are
    refused with HTTP 403, and under an enforcing ``DeploymentPosture`` all five
    W3C WebAuthn assertion fields are mandatory and verified cryptographically
    against out-of-band registered operator public keys, independent of
    ``operator.channel_provenance``.
    """
    # POAM-2026-196 (F-40, F-41): Defense-in-depth check for direct callers.
    operator = ensure_human_operator_principal(operator)

    from src.gateway.governance.env_posture import DeploymentPosture
    from src.gateway.governance.webauthn_verifier import (
        WebAuthnConfigError,
        load_webauthn_verifier_config_from_env,
    )

    enforcing = DeploymentPosture.from_env().is_enforcing()
    has_any_webauthn_field = any(
        val is not None
        for val in (
            body.credential_id,
            body.client_data_json,
            body.authenticator_data,
            body.signature,
            body.challenge_binding,
        )
    )
    if enforcing and (
        not (body.credential_id and body.credential_id.strip())
        or not (body.client_data_json and body.client_data_json.strip())
        or not (body.authenticator_data and body.authenticator_data.strip())
        or not (body.signature and body.signature.strip())
        or not (body.challenge_binding and body.challenge_binding.strip())
    ):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "WEBAUTHN_BINDING_REQUIRED",
                "message": (
                    "credential_id, client_data_json, authenticator_data, signature, "
                    "and challenge_binding are mandatory in enforcing postures "
                    "(POAM-2026-196 / POAM-2026-210)."
                ),
                "defer_id": defer_id,
            },
        )

    if enforcing or has_any_webauthn_field:
        try:
            load_webauthn_verifier_config_from_env()
        except WebAuthnConfigError as cfg_exc:
            logger.error(
                "[defer/escalate] Out-of-band WebAuthn trust configuration unavailable: %s",
                cfg_exc,
            )
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "WEBAUTHN_TRUST_UNCONFIGURED",
                    "message": str(cfg_exc),
                    "defer_id": defer_id,
                },
            ) from cfg_exc

    redis_url = _resolve_defer_redis_url()

    try:
        from src.gateway.governance.defer_queue import (
            ApprovalRecord,
            ApprovalStatus,
            get_shared_defer_queue,
        )

        _get_defer_queue_cls()
    except (ImportError, RuntimeError) as exc:
        logger.warning("[defer/escalate] DeferQueue import failed: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"error": "DEFER_QUEUE_UNAVAILABLE", "message": str(exc)},
        )

    try:
        approval_record = ApprovalRecord(
            approver_urn=operator.operator_urn,
            approved_at_utc=datetime.now(tz=timezone.utc).isoformat(),
            auth_method=operator.channel_provenance,
            auth_principal_hash=operator.auth_principal_hash,
            client_data_json=body.client_data_json,
            challenge_binding=body.challenge_binding,
            credential_id=body.credential_id,
            authenticator_data=body.authenticator_data,
            signature=body.signature,
        )
    except WebAuthnConfigError as cfg_exc:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "WEBAUTHN_TRUST_UNCONFIGURED",
                "message": str(cfg_exc),
                "defer_id": defer_id,
            },
        ) from cfg_exc
    except (ValidationError, ValueError) as val_exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "APPROVAL_VALIDATION_FAILED",
                "message": str(val_exc),
                "defer_id": defer_id,
            },
        ) from val_exc

    try:
        queue = get_shared_defer_queue(redis_url)

        # Use approve() instead of resolve() for dual-control
        try:
            status, token = await queue.approve(defer_id, approval_record)
        except WebAuthnConfigError as cfg_exc:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "WEBAUTHN_TRUST_UNCONFIGURED",
                    "message": str(cfg_exc),
                    "defer_id": defer_id,
                },
            ) from cfg_exc
        except ValueError as val_exc:
            msg = str(val_exc)
            status_code = 403 if "Separation-of-duties" in msg else 400
            raise HTTPException(
                status_code=status_code,
                detail={
                    "error": "APPROVAL_VALIDATION_FAILED",
                    "message": msg,
                    "defer_id": defer_id,
                },
            ) from val_exc

        if status == ApprovalStatus.NOT_FOUND:
            raise HTTPException(
                status_code=404,
                detail={"error": "DEFER_TOKEN_NOT_FOUND", "defer_id": defer_id},
            )
        elif status == ApprovalStatus.ALREADY_APPROVED:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "ALREADY_APPROVED",
                    "message": f"Operator {operator.operator_urn} has already approved this token",
                    "defer_id": defer_id,
                },
            )
        elif status == ApprovalStatus.CONTENTION_ABORTED:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "CONTENTION_ABORTED",
                    "message": "Concurrent approval contention detected. Retry this request.",
                    "defer_id": defer_id,
                },
            )

        # Safety guard: ensure token is not None for successful approvals
        if token is None:
            raise HTTPException(
                status_code=500,
                detail={
                    "error": "INTERNAL_ERROR",
                    "message": f"Unexpected approval state: {status.name} with no token",
                    "defer_id": defer_id,
                },
            )

        # Determine response based on approval status
        if status == ApprovalStatus.QUORUM_REACHED:
            response_status = "escalated"
            event_type = "DEFER_RESOLVED"
        elif status == ApprovalStatus.PARTIAL_QUORUM:
            response_status = "partially_approved"
            event_type = "DEFER_PARTIALLY_APPROVED"
        else:
            # Unreachable: all known statuses handled above
            raise HTTPException(
                status_code=500,
                detail={
                    "error": "INTERNAL_ERROR",
                    "message": f"Unexpected approval status: {status.name}",
                    "defer_id": defer_id,
                },
            )

    except HTTPException:
        raise
    except Exception as exc:
        exc_str = str(exc)
        is_conn_err = (
            isinstance(exc, (ConnectionError, OSError))
            or "Connect call failed" in exc_str
            or "Connection refused" in exc_str
            or "Cannot assign requested address" in exc_str
            or "ConnectionError" in type(exc).__name__
        )
        if is_conn_err:
            logger.warning("[defer/escalate] Redis connection error: %s", exc)
            raise HTTPException(
                status_code=503,
                detail={"error": "DEFER_QUEUE_UNAVAILABLE", "message": exc_str},
            )
        raise HTTPException(
            status_code=500,
            detail={"error": "DEFER_ESCALATE_FAILED", "message": exc_str},
        )

    # Publish SSE event
    try:
        await event_bus.publish(
            {
                "type": event_type,
                "traceId": defer_id,
                "controlId": "A.8.4",
                "result": None,
                "safetyRate": None,
                "auditId": token.thread_id if token else defer_id,
                "resolution": "ESCALATED"
                if status == ApprovalStatus.QUORUM_REACHED
                else "PARTIAL",
                "timestamp": token.resolved_at_utc
                if token and token.resolved_at_utc
                else datetime.utcnow().isoformat() + "Z",
                "approvals": len(token.approvals) if token else 0,
                "required_quorum": token.required_quorum if token else 2,
            }
        )
    except Exception:
        pass

    return JSONResponse(
        content={
            "status": response_status,
            "defer_id": defer_id,
            "approvals": len(token.approvals) if token else 0,
            "required_quorum": token.required_quorum if token else 2,
            "resolution": "ESCALATED"
            if status == ApprovalStatus.QUORUM_REACHED
            else None,
        }
    )


# ---------------------------------------------------------------------------
# GET /v1/prompts/{name}
#
# Proxy endpoint — allows internal services to fetch Langfuse prompts via HTTP
# instead of using the SDK directly. Uses the *application* Langfuse client.
#
# Query params:
#   label             (default: "production")
#   cache_ttl_seconds (default: 300)
# ---------------------------------------------------------------------------


@app.get(
    "/v1/prompts/{name}", tags=["prompts"], summary="Fetch a Langfuse prompt by name"
)
async def get_prompt(
    name: str,
    label: str = Query(default="production", description="Langfuse prompt label"),
    cache_ttl_seconds: int = Query(
        default=300, ge=0, description="Cache TTL in seconds"
    ),
    _token: str = Depends(require_internal_token),
) -> dict:
    langfuse = _get_app_langfuse()

    def _fetch_sync() -> dict:
        prompt = langfuse.get_prompt(
            name, label=label, cache_ttl_seconds=cache_ttl_seconds
        )
        text = (
            prompt.prompt
            if isinstance(prompt.prompt, str)
            else __import__("json").dumps(prompt.prompt)
        )
        return {"name": name, "text": text, "version": str(prompt.version)}

    try:
        result = await asyncio.to_thread(_fetch_sync)
        logger.info("[prompts] fetched %s@%s", name, label)
        return result
    except Exception as exc:
        msg = str(exc)
        if "not found" in msg.lower() or "404" in msg:
            raise HTTPException(status_code=404, detail={"error": "prompt not found"})
        logger.error("[prompts] error fetching %s@%s: %s", name, label, msg)
        raise HTTPException(status_code=500, detail={"error": msg})


# ---------------------------------------------------------------------------
# Compliance Telemetry History API
# ---------------------------------------------------------------------------


def _get_compliance_api() -> Any:
    """Initialize the Langfuse API client for the compliance project."""
    _ensure_langfuse_imported()
    from langfuse.api import LangfuseAPI

    return LangfuseAPI(
        username=os.environ.get("LANGFUSE_COMPLIANCE_PUBLIC_KEY", ""),
        password=os.environ.get("LANGFUSE_COMPLIANCE_SECRET_KEY", ""),
        base_url=os.environ.get(
            "LANGFUSE_COMPLIANCE_HOST",
            os.environ.get("LANGFUSE_HOST", "https://cloud.langfuse.com"),
        ),
    )


def safe_map_trace(t: Any) -> dict:
    """Safely map a Langfuse trace to the dashboard TelemetryItem shape."""
    metadata = t.metadata or {}
    control_id = metadata.get("iso_42001_control", "")
    result = metadata.get("lula_result", None)
    safety_rate = metadata.get("safety_rate", None)
    audit_id = metadata.get("audit_id", "")

    # Safely identify event type
    event_type = "AUDIT_FINDING"
    tags = t.tags or []
    if (t.name == "remediation-advisory") or ("llm-remediation" in tags):
        event_type = "REMEDIATION_GENERATED"
    elif result == "FAIL" and control_id in CRITICAL_CONTROLS:
        event_type = "GOVERNANCE_VIOLATION"

    # Get control name (region-aware lookup)
    _region = resolve_deployment_region()
    _control_meta = get_control_meta(_region)
    control_name = control_id
    if control_id in _control_meta:
        control_name = _control_meta[control_id].get("name", control_id)

    timestamp_str = ""
    if t.timestamp:
        if hasattr(t.timestamp, "isoformat"):
            timestamp_str = t.timestamp.isoformat()
        else:
            timestamp_str = str(t.timestamp)

    model_name = metadata.get("model", None)

    return {
        "id": f"{audit_id}-{control_id}-{timestamp_str}"
        if audit_id and control_id
        else t.id,
        "traceId": t.id,
        "spanName": control_name or t.name or "Compliance Trace",
        "timestamp": timestamp_str,
        "safetyRate": safety_rate if safety_rate is not None else -1,
        "totalTraces": 0,
        "blockedTraces": 0,
        "type": event_type,
        "result": result,
        "auditId": audit_id,
        "modelName": model_name,
    }


@app.get(
    "/v1/telemetry/history",
    tags=["compliance"],
    summary="Fetch paginated historical telemetry from Langfuse compliance project",
)
async def get_telemetry_history(
    page: int = Query(default=1, ge=1, description="Page number"),
    limit: int = Query(default=20, ge=1, le=100, description="Items per page"),
    before_timestamp: str | None = Query(
        default=None, description="Cursor timestamp for pagination"
    ),
) -> dict:
    """Fetch paginated historical compliance telemetry.

    Supports optional `before_timestamp` cursor parameter to anchor pagination
    and protect against race conditions from concurrent live SSE streams.
    """
    from datetime import datetime

    to_ts = None
    if before_timestamp:
        try:
            # Parse ISO 8601 strings (replacing Zulu if needed)
            to_ts = datetime.fromisoformat(before_timestamp.replace("Z", "+00:00"))
        except Exception as e:
            logger.warning(
                "[telemetry/history] Failed to parse before_timestamp: %s", e
            )

    try:
        api = _get_compliance_api()

        def _fetch():  # type: ignore[no-untyped-def]
            return api.trace.list(page=page, limit=limit, to_timestamp=to_ts)

        traces = await asyncio.to_thread(_fetch)

        mapped = [safe_map_trace(t) for t in traces.data]

        # Determine if more pages exist using traces.meta if available, otherwise fallback to limit length
        has_more = len(mapped) == limit
        if hasattr(traces, "meta") and traces.meta:
            page_val = getattr(traces.meta, "page", None)
            total_pages = getattr(traces.meta, "total_pages", None)
            if page_val is not None and total_pages is not None:
                has_more = page_val < total_pages

        return {
            "telemetry": mapped,
            "hasMore": has_more,
            "page": page,
            "limit": limit,
        }
    except Exception as exc:
        logger.error("[telemetry/history] Failed to fetch compliance history: %s", exc)
        raise HTTPException(
            status_code=500,
            detail={"error": "HISTORY_FETCH_FAILED", "message": str(exc)},
        )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "3001"))
    uvicorn.run(
        "compliance_bridge.main:app",
        host="0.0.0.0",
        port=port,
        log_config=None,  # use our logging config above
        proxy_headers=False,  # auth.py needs the TCP peer
    )
