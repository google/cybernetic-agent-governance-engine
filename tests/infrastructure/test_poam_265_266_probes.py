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
"""Unit and planted-defect tests for POAM-2026-265 (SC-4) & POAM-2026-266 (AC-3) probes."""

from __future__ import annotations

import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_sc4_ac3_live as probe  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.local]


def _start_fake_gateway(
    *,
    leak_cross_session: bool = False,
    drop_session_b_write: bool = False,
    opa_status: str = "verified_refused",
    opa_put_code: int = 403,
    allow_junior_100k: bool = False,
) -> tuple[ThreadingHTTPServer, dict[str, dict[str, Any]]]:
    store: dict[str, dict[str, Any]] = {}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send(200, {"status": "healthy"})
                return
            if self.path == "/governance/policy-version":
                self._send(
                    200,
                    {
                        "active_hash": "abc",
                        "thresholds_digest": "def",
                        "opa_uds_authz_status": opa_status,
                        "opa_uds_get_status_code": 200,
                        "opa_uds_put_refusal_code": opa_put_code,
                    },
                )
                return
            self._send(404, {"error": "not_found"})

        def do_PUT(self) -> None:  # noqa: N802
            if self.path == "/governance/checkpoints/tuple":
                body = self._read_json()
                if not drop_session_b_write:
                    store[body["thread_id"]] = body
                self._send(
                    200, {"checkpoint_id": body["checkpoint_id"], "ttl_seconds": 300}
                )
                return
            self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json()
            if self.path == "/governance/checkpoints/get":
                tid = body["thread_id"]
                rec = store.get(tid)
                if rec is None and leak_cross_session and store:
                    rec = next(iter(store.values()))
                if rec is None:
                    self._send(200, {"found": False, "record": None})
                else:
                    self._send(200, {"found": True, "record": rec})
                return
            if self.path == "/governance/checkpoints/list":
                tid = body.get("thread_id")
                records = [v for k, v in store.items() if k == tid]
                if not records and leak_cross_session:
                    records = list(store.values())
                self._send(200, {"records": records})
                return
            if self.path == "/governance/checkpoints/delete":
                removed = 1 if store.pop(body["thread_id"], None) is not None else 0
                self._send(200, {"deleted_keys": removed})
                return
            if self.path == "/governance/policy-precheck":
                amount = float(body.get("params", {}).get("amount", 0))
                decision = (
                    "ALLOW" if (amount <= 5000.0 or allow_junior_100k) else "DENY"
                )
                self._send(200, {"decision": decision})
                return
            self._send(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, store


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.covers_exempt(
    reason="non-src-target: unit test for scripts/verify_sc4_ac3_live.py live SC-4/AC-3 probe"
)
def test_in_mesh_probe_passes_with_blocked_valkeys_isolated_sessions_and_enforced_opa() -> (
    None
):
    srv, store = _start_fake_gateway()
    port = srv.server_address[1]
    try:
        res = probe.run_in_mesh_checks(
            gateway_url=f"http://127.0.0.1:{port}",
            gov_valkey_host="127.0.0.1",
            gov_valkey_port=_unused_port(),
            app_valkey_host="127.0.0.1",
            app_valkey_port=_unused_port(),
            rbac_action="execute_trade",
            rbac_allow_params={"symbol": "AAPL", "amount": 100.0, "currency": "USD"},
            rbac_deny_params={"symbol": "AAPL", "amount": 100000.0, "currency": "USD"},
        )
        assert res["passed"] is True
        assert (
            res["sc4_cross_session_checkpoints"]["session_b_planted_and_verified"]
            is True
        )
        assert (
            res["sc4_cross_session_checkpoints"]["session_a_isolated_get_found"]
            is False
        )
        assert res["ac3_opa_uds_and_rbac"]["opa_uds_put_refusal_code"] == 403
        assert res["ac3_opa_uds_and_rbac"]["rbac_positive_allow_decision"] == "ALLOW"
        assert (
            res["ac3_opa_uds_and_rbac"]["rbac_negative_junior_deny_decision"] == "DENY"
        )
        assert store == {}
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.covers_exempt(
    reason="non-src-target: planted-defect test for scripts/verify_sc4_ac3_live.py live SC-4/AC-3 probe"
)
def test_planted_valkey_pong_leak_fails_closed() -> None:
    srv, _ = _start_fake_gateway()
    gw_port = srv.server_address[1]

    leak_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    leak_sock.bind(("127.0.0.1", 0))
    leak_sock.listen(1)
    leak_port = leak_sock.getsockname()[1]

    def _serve_pong() -> None:
        conn, _ = leak_sock.accept()
        with conn:
            conn.recv(64)
            conn.sendall(b"+PONG\r\n")

    t = threading.Thread(target=_serve_pong, daemon=True)
    t.start()
    try:
        with pytest.raises(probe.ProbeFailureError, match=r"PONG"):
            probe.run_in_mesh_checks(
                gateway_url=f"http://127.0.0.1:{gw_port}",
                gov_valkey_host="127.0.0.1",
                gov_valkey_port=leak_port,
                app_valkey_host="127.0.0.1",
                app_valkey_port=_unused_port(),
                rbac_action="execute_trade",
                rbac_allow_params={
                    "symbol": "AAPL",
                    "amount": 100.0,
                    "currency": "USD",
                },
                rbac_deny_params={
                    "symbol": "AAPL",
                    "amount": 100000.0,
                    "currency": "USD",
                },
            )
    finally:
        leak_sock.close()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"leak_cross_session": True}, "CROSS-SESSION LEAK"),
        ({"drop_session_b_write": True}, "positive control read-back mismatch"),
        ({"opa_status": "not_checked"}, "immutability not verified"),
        ({"allow_junior_100k": True}, "expected DENY"),
    ],
)
@pytest.mark.covers_exempt(
    reason="non-src-target: planted-defect test for scripts/verify_sc4_ac3_live.py live SC-4/AC-3 probe"
)
def test_planted_sc4_and_ac3_defects_fail_closed(
    kwargs: dict[str, Any], match: str
) -> None:
    srv, _ = _start_fake_gateway(**kwargs)
    port = srv.server_address[1]
    try:
        with pytest.raises(probe.ProbeFailureError, match=match):
            probe.run_in_mesh_checks(
                gateway_url=f"http://127.0.0.1:{port}",
                gov_valkey_host="127.0.0.1",
                gov_valkey_port=_unused_port(),
                app_valkey_host="127.0.0.1",
                app_valkey_port=_unused_port(),
                rbac_action="execute_trade",
                rbac_allow_params={
                    "symbol": "AAPL",
                    "amount": 100.0,
                    "currency": "USD",
                },
                rbac_deny_params={
                    "symbol": "AAPL",
                    "amount": 100000.0,
                    "currency": "USD",
                },
            )
    finally:
        srv.shutdown()
        srv.server_close()


# Regression coverage binding: POAM-2026-265, POAM-2026-266
