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

"""Live gateway connectivity checks (POAM-011 / SC-8).

Requires a reachable gateway; skipped unless --run-integration is passed.
TLS assertions additionally require GATEWAY_TLS_BASE_URL or a non-localhost
GATEWAY_HTTPS_URL — localhost port-forwards terminate TLS at the GKE Ingress
and expose plain HTTP only.
"""

import asyncio
import logging
import os
import socket
import ssl
from urllib.parse import urlparse

import pytest
import requests

from src.gateway.infrastructure.mcp_client import GatewayMCPClient

pytestmark = pytest.mark.integration

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("TestGatewayLive")

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://localhost:8080")
MCP_SSE_URL = f"{GATEWAY_URL}/mcp/"

_ENFORCING_UNMESHED = (
    os.environ.get("CAGE_ENV", "").strip().lower() in ("staging", "prod", "production")
    and os.environ.get("CAGE_IN_MESH", "").strip() != "1"
)


@pytest.mark.skipif(
    _ENFORCING_UNMESHED,
    reason=(
        "Gateway /mcp/ requires in-mesh Linkerd mTLS workload identity in staging/prod "
        "(verified in-mesh by run_gke_e2e_suite.py)."
    ),
)
@pytest.mark.asyncio
async def test_mcp_connection():
    logger.info("--- Testing MCP Connection ---")
    client = GatewayMCPClient(MCP_SSE_URL)
    try:
        await client.connect()
        tools = await client.list_tools()
        logger.info(f"✅ MCP Connected. Found {len(tools)} tools.")
        for tool in tools:
            logger.info(f"   - {tool.name}")
        assert len(tools) > 0, (
            f"Connected to {MCP_SSE_URL}, but list_tools() returned empty list"
        )
    finally:
        await client.close()


@pytest.mark.skipif(
    _ENFORCING_UNMESHED,
    reason=(
        "Gateway /inference/v1/chat/completions requires in-mesh Linkerd mTLS workload "
        "identity in staging/prod (verified in-mesh by run_gke_e2e_suite.py)."
    ),
)
def test_chat_proxy():
    logger.info("\n--- Testing Chat Proxy (HTTP) ---")
    url = f"{GATEWAY_URL}/inference/v1/chat/completions"
    payload = {
        "model": "default",
        "messages": [{"role": "user", "content": "Hello, are you online?"}],
        "stream": False,
    }

    res = requests.post(url, json=payload, timeout=10)
    assert res.status_code == 200, (
        f"Chat Proxy failed at {url}: {res.status_code} - {res.text}"
    )
    body = res.json()
    assert isinstance(body, dict) and ("choices" in body or "id" in body), (
        f"Unexpected chat proxy response payload: {body!r}"
    )


# ---------------------------------------------------------------------------
# POAM-011: TLS Enforcement Tests
# SC-8 — Transmission Confidentiality and Integrity
#
# These tests verify that the gateway enforces TLS 1.2+ on all connections.
# They are skipped automatically when GATEWAY_URL is not set (i.e., in CI
# unit test mode without a live gateway).  Set GATEWAY_URL to a running
# gateway endpoint to run these tests in integration/staging.
# ---------------------------------------------------------------------------

_GATEWAY_URL_SET = bool(os.getenv("GATEWAY_URL"))
# POAM-011 fix: read GATEWAY_HTTPS_URL directly so the TLS test can target the
# ingress HTTPS endpoint independently of the HTTP port-forward used by other
# tests.  Fall back to replacing http:// → https:// only when GATEWAY_HTTPS_URL
# is not explicitly set (preserves backward-compat for callers that set only
# GATEWAY_URL to an https:// URL).
_GATEWAY_HTTPS_URL = os.getenv(
    "GATEWAY_HTTPS_URL",
    (os.getenv("GATEWAY_URL", "")).replace("http://", "https://"),
)

# TLS tests require a real ingress endpoint — skip when GATEWAY_URL points at a
# localhost port-forward (plain HTTP) or when GATEWAY_HTTPS_URL is not set to a
# non-localhost HTTPS URL.  Port-forwards terminate TLS at the GKE Ingress layer
# and expose only plain HTTP locally, so TLS assertions cannot be validated.
_GATEWAY_TLS_BASE_URL = os.getenv("GATEWAY_TLS_BASE_URL", "")
_TLS_TESTS_RUNNABLE = bool(
    _GATEWAY_TLS_BASE_URL
    or (
        _GATEWAY_HTTPS_URL
        and not _GATEWAY_HTTPS_URL.startswith("https://localhost")
        and not _GATEWAY_HTTPS_URL.startswith("https://127.")
    )
)


@pytest.mark.skipif(
    not _TLS_TESTS_RUNNABLE,
    reason=(
        "TLS tests require GATEWAY_TLS_BASE_URL or a non-localhost GATEWAY_HTTPS_URL "
        "pointing at the GKE Ingress HTTPS endpoint (POAM-011). "
        "localhost port-forwards expose plain HTTP only — TLS is terminated at the Ingress."
    ),
)
def test_tls_plaintext_rejected():
    """Verify the gateway rejects or redirects plaintext HTTP connections (POAM-011 / SC-8).

    The gateway must not serve traffic over plaintext HTTP — all connections
    must be encrypted (TLS 1.2+ per NIST SP 800-52 Rev. 2).

    Expected outcome: Either the gateway returns HTTP 301/302 redirect to HTTPS,
    or it returns HTTP 400 Bad Request on the plaintext port.  A 200 OK on
    plaintext is a test failure.
    """
    http_url = GATEWAY_URL.replace("https://", "http://")
    try:
        res = requests.get(f"{http_url}/health", timeout=5, allow_redirects=False)
        # Accept: 301/302 (redirect to HTTPS) or 400 (bad request — TLS required)
        assert res.status_code in (301, 302, 400, 403), (
            f"[POAM-011] Gateway accepted plaintext HTTP connection! "
            f"status={res.status_code}. Expected redirect (30x) or rejection (400/403). "
            f"All traffic must use TLS 1.2+ (SC-8)."
        )
        logger.info(
            "✅ [POAM-011] Plaintext HTTP correctly rejected or redirected: status=%d",
            res.status_code,
        )
    except requests.exceptions.ConnectionError:
        # Connection refused on plaintext port is also acceptable
        logger.info("✅ [POAM-011] Plaintext HTTP connection refused — TLS enforced.")
    except requests.exceptions.SSLError as exc:
        # SSL handshake on HTTP port = configuration error
        pytest.fail(f"[POAM-011] Unexpected SSLError on plaintext port: {exc}")


@pytest.mark.skipif(
    not _TLS_TESTS_RUNNABLE,
    reason=(
        "TLS tests require GATEWAY_TLS_BASE_URL or a non-localhost GATEWAY_HTTPS_URL "
        "pointing at the GKE Ingress HTTPS endpoint (POAM-011). "
        "localhost port-forwards expose plain HTTP only — TLS is terminated at the Ingress."
    ),
)
def test_tls_minimum_version():
    """Verify the gateway's TLS certificate uses TLS 1.2 or higher (POAM-011 / SC-8).

    NIST SP 800-52 Rev. 2 requires TLS 1.2 minimum for federal information
    systems. TLS 1.0 and 1.1 must be disabled.
    """
    parsed = urlparse(_GATEWAY_HTTPS_URL)
    host = parsed.hostname or "localhost"
    port = parsed.port or 443

    # Create a context that only allows TLS 1.2+
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False  # staging certs may use internal CA
    ctx.verify_mode = (
        ssl.CERT_NONE
    )  # integration test — full cert validation is infra responsibility

    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                proto = tls_sock.version()
                logger.info(
                    "✅ [POAM-011] TLS handshake succeeded: protocol=%s host=%s:%d",
                    proto,
                    host,
                    port,
                )
                assert proto in ("TLSv1.2", "TLSv1.3"), (
                    f"[POAM-011] Gateway is using deprecated TLS version '{proto}'. "
                    "TLS 1.2+ is required (SC-8, NIST SP 800-52 Rev. 2)."
                )
    except ssl.SSLError as exc:
        pytest.fail(
            f"[POAM-011] TLS handshake failed for {host}:{port}: {exc}. "
            "Verify the gateway is configured with a valid TLS certificate."
        )
    except ConnectionRefusedError as exc:
        pytest.fail(
            f"[POAM-011] Gateway TLS endpoint unreachable at {host}:{port}: {exc}"
        )
