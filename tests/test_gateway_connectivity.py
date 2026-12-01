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

"""Gateway inference proxy connectivity & mediation checks (hermetic ASGI)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from starlette.testclient import TestClient

from src.gateway.server import inference_proxy as ip

pytestmark = [pytest.mark.unit, pytest.mark.local, pytest.mark.regression]


def test_inference_proxy_forwards_chat_completion_and_scrubs_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ASGI /v1/chat/completions validates request and forwards to MockTransport."""
    monkeypatch.setenv("CAGE_ENV", "dev")
    monkeypatch.setenv("CAGE_INFERENCE_BACKEND", "vllm")
    monkeypatch.setenv("CAGE_NEMO_ENABLED", "false")
    monkeypatch.setenv("VLLM_BASE_URL", "http://upstream.local/v1")
    seen_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-test",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "The capital of France is Paris.",
                        }
                    }
                ],
            },
        )

    mock_http_client = httpx.AsyncClient(
        transport=httpx.MockTransport(_handler),
        base_url="http://upstream.local",
    )
    quota_proxy = MagicMock()
    quota_proxy.check_and_increment = AsyncMock(
        return_value=ip.QuotaCheckResult(
            allowed=True,
            agent_id="anonymous",
            step_count=1,
            accumulated_tokens=16,
            step_quota_max=100,
            token_quota_max=10_000,
            block_reason=None,
            session_ttl=3600,
        )
    )

    from src.gateway.governance.quarantine_actuator import QuarantineProbeResult

    quota_proxy.rollback_step = AsyncMock()

    with (
        patch.object(ip, "_get_http_client", return_value=mock_http_client),
        patch.object(ip, "_get_token_quota_proxy", return_value=quota_proxy),
        patch.object(ip, "_emit_proxy_evidence", AsyncMock()),
        patch.object(ip, "_emit_proxy_pass_evidence", AsyncMock()),
        patch.object(ip, "stamp_iso_control"),
        patch(
            "src.gateway.server.workload_identity.extract_client_identity",
            return_value="advisor.cage-system.serviceaccount.identity.linkerd.cluster.local",
        ),
        patch(
            "src.gateway.server.quarantine_guard.probe_workload_quarantine",
            new=AsyncMock(return_value=QuarantineProbeResult(quarantined=False)),
        ),
    ):
        client = TestClient(ip.inference_app)
        res = client.post(
            "/v1/chat/completions",
            headers={
                "l5d-client-id": (
                    "advisor.cage-system.serviceaccount.identity.linkerd.cluster.local"
                )
            },
            json={
                "model": "test-model",
                "messages": [
                    {"role": "user", "content": "What is the capital of France?"}
                ],
                "max_tokens": 16,
            },
        )

    assert res.status_code == 200, res.text
    body = res.json()
    content = body["choices"][0]["message"]["content"].lower()
    assert "paris" in content
    assert seen_urls == ["http://upstream.local/v1/chat/completions"]
