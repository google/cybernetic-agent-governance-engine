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
"""POAM-2026-266 fail-closed OPA UDS immutability & /governance/policy-version tests."""

from __future__ import annotations

import asyncio
import json
import urllib.parse
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.gateway.core.policy import OPAClient, OPAPolicyMismatchError
from src.gateway.server.governance_middleware import governance_app

pytestmark = [pytest.mark.unit, pytest.mark.local]


@asynccontextmanager
async def _uds_opa_server(
    sock_path: Path,
    *,
    get_status: int = 200,
    put_status: int = 403,
):
    """Serve real HTTP over a Unix domain socket simulating OPA's UDS listener."""

    async def _handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            header_text = raw.decode("utf-8", errors="replace")
            first_line = header_text.splitlines()[0]
            method, path, _ = first_line.split(" ", 2)
            content_len = 0
            for line in header_text.splitlines()[1:]:
                if line.lower().startswith("content-length:"):
                    content_len = int(line.split(":", 1)[1].strip())
            if content_len > 0:
                await asyncio.wait_for(reader.readexactly(content_len), timeout=2.0)

            if method == "GET" and path == "/v1/policies":
                status = get_status
                reason = "OK" if status == 200 else "Forbidden"
                body = json.dumps({"result": [{"id": "trade_governance.rego"}]})
            elif method == "PUT" and path.startswith("/v1/policies/"):
                status = put_status
                if status in (401, 403):
                    reason = "Forbidden" if status == 403 else "Unauthorized"
                    body = json.dumps(
                        {"code": "unauthorized", "message": "system.authz denied write"}
                    )
                else:
                    reason = "OK"
                    body = json.dumps({})
            else:
                status = 404
                reason = "Not Found"
                body = json.dumps({})

            payload = body.encode("utf-8")
            resp = (
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + payload
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_unix_server(_handle, path=str(sock_path))
    try:
        yield
    finally:
        server.close()
        await server.wait_closed()


def _make_uds_client(sock_path: Path) -> OPAClient:
    encoded = urllib.parse.quote(str(sock_path), safe="")
    with patch("src.gateway.core.policy.Config") as mock_cfg:
        mock_cfg.OPA_URL = f"http+unix://{encoded}"
        mock_cfg.OPA_AUTH_TOKEN = ""
        return OPAClient()


def _policy_version_client(opa_client: OPAClient) -> TestClient:
    app = FastAPI()
    app.state.governor = SimpleNamespace(components=SimpleNamespace(opa=opa_client))
    governance_app.state.governor = app.state.governor
    app.mount("/governance", governance_app)
    return TestClient(app)


@pytest.mark.asyncio
async def test_verify_authz_immutable_passes_on_get_200_and_put_403_over_uds(
    tmp_path: Path,
) -> None:
    sock = tmp_path / "opa.sock"
    client = _make_uds_client(sock)

    # Before the check runs, /governance/policy-version must explicitly report not_checked.
    http_client = _policy_version_client(client)
    pre_resp = http_client.get("/governance/policy-version")
    assert pre_resp.status_code == 200
    pre_body = pre_resp.json()
    assert pre_body["opa_uds_authz_status"] == "not_checked"
    assert pre_body["opa_uds_get_status_code"] is None
    assert pre_body["opa_uds_put_refusal_code"] is None

    async with _uds_opa_server(sock, get_status=200, put_status=403):
        await client.verify_authz_immutable()
    await client.close()

    assert client.authz_status == "verified_refused"
    assert client.authz_get_status_code == 200
    assert client.authz_put_refusal_code == 403

    post_resp = http_client.get("/governance/policy-version")
    assert post_resp.status_code == 200
    post_body = post_resp.json()
    assert post_body["opa_uds_authz_status"] == "verified_refused"
    assert post_body["opa_uds_get_status_code"] == 200
    assert post_body["opa_uds_put_refusal_code"] == 403


@pytest.mark.asyncio
async def test_planted_reproduction_permissive_opa_accepting_put_fails_closed(
    tmp_path: Path,
) -> None:
    """Planted reproduction: OPA configured to accept PUT /v1/policies (200) must fail closed."""
    sock = tmp_path / "opa_permissive.sock"
    client = _make_uds_client(sock)

    async with _uds_opa_server(sock, get_status=200, put_status=200):
        with pytest.raises(OPAPolicyMismatchError, match="HTTP 200"):
            await client.verify_authz_immutable()
    await client.close()

    assert client.authz_status == "failed"
    assert client.authz_get_status_code == 200
    assert client.authz_put_refusal_code == 200


@pytest.mark.asyncio
async def test_dead_or_403_get_control_cannot_masquerade_as_verified_refusal(
    tmp_path: Path,
) -> None:
    """A 403 on GET or missing UDS socket must fail closed rather than looking like a valid PUT refusal."""
    sock_403 = tmp_path / "opa_get_403.sock"
    client_403 = _make_uds_client(sock_403)
    async with _uds_opa_server(sock_403, get_status=403, put_status=403):
        with pytest.raises(OPAPolicyMismatchError, match="positive control failed"):
            await client_403.verify_authz_immutable()
    await client_403.close()
    assert client_403.authz_status == "failed"

    missing_sock = tmp_path / "does_not_exist.sock"
    client_dead = _make_uds_client(missing_sock)
    with pytest.raises(OPAPolicyMismatchError, match="GET /v1/policies failed"):
        await client_dead.verify_authz_immutable()
    await client_dead.close()
    assert client_dead.authz_status == "failed"


# Regression coverage binding: POAM-2026-266
