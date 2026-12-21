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

"""Unit tests for `scripts/run_gke_e2e_suite.py`."""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path

import pytest
import yaml

from src.compliance_bridge.oidc_verifier import OidcVerifier, parse_jwks_payload
from tests.e2e.run_gke_e2e_suite import (
    build_webauthn_binding_payload,
    generate_ephemeral_operator_keypair,
    generate_ephemeral_webauthn_credentials,
    mint_operator_oidc_tokens,
    parse_operator_identities,
    render_e2e_job_manifest,
    resolve_webauthn_rp_and_origin,
    validate_http_url,
    write_private_key_secure,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


def test_ephemeral_keypair_and_minted_tokens_verify_against_bridge_oidc_verifier(
    tmp_path: Path,
) -> None:
    priv_pem, jwks_json = generate_ephemeral_operator_keypair(kid="cage-e2e-op-1")
    assert "PRIVATE KEY" not in jwks_json
    parsed_doc = json.loads(jwks_json)
    assert len(parsed_doc["keys"]) == 1
    assert "d" not in parsed_doc["keys"][0]
    assert "k" not in parsed_doc["keys"][0]

    key_file = tmp_path / "op_key.pem"
    write_private_key_secure(key_file, priv_pem)
    mode = stat.S_IMODE(key_file.stat().st_mode)
    assert mode == 0o600

    keys_by_kid = parse_jwks_payload(jwks_json)
    assert "cage-e2e-op-1" in keys_by_kid

    tok1, tok2 = mint_operator_oidc_tokens(
        key_file.read_bytes(),
        identities=("risk-1@example.com", "risk-2@example.com"),
        issuer="https://idp.cage.example",
        audience="cage-compliance-bridge",
        kid="cage-e2e-op-1",
    )
    assert tok1 != tok2

    verifier = OidcVerifier(
        issuer="https://idp.cage.example",
        audience="cage-compliance-bridge",
        jwks_cache=keys_by_kid,
    )
    ok1, claims1, err1 = asyncio.run(verifier.verify_token(tok1))
    ok2, claims2, err2 = asyncio.run(verifier.verify_token(tok2))
    assert ok1 is True, err1
    assert ok2 is True, err2
    assert claims1["sub"] == "risk-1@example.com"
    assert claims2["sub"] == "risk-2@example.com"


def test_render_e2e_job_manifest_satisfies_wolfi_pss_and_network_policy() -> None:
    rendered = render_e2e_job_manifest(
        job_name="cage-verify-trade-e2e-a",
        namespace="governance-stack",
        workload_image="us-central1-docker.pkg.dev/proj/cage-images/advisor@sha256:abc",
        phase="phase_a",
        model_name="Qwen/Qwen2.5-1.5B-Instruct",
        require_inference_proxy=True,
        deferred_ids={"s2_single_use": "def-1"},
        configmap_name="cage-verify-trade-e2e-a-runner",
    )
    assert "${" not in rendered
    doc = yaml.safe_load(rendered)
    assert doc["kind"] == "Job"
    tmpl = doc["spec"]["template"]
    assert tmpl["metadata"]["labels"]["app"] == "governed-financial-advisor"
    assert tmpl["metadata"]["annotations"]["linkerd.io/inject"] == "enabled"
    spec = tmpl["spec"]
    assert spec["serviceAccountName"] == "cage-advisor-sa"
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["securityContext"]["runAsUser"] == 1000
    container = spec["containers"][0]
    assert container["command"] == ["/app/.venv/bin/python", "/e2e/in_mesh_runner.py"]
    assert "readinessProbe" in container


def test_webauthn_binding_and_url_scheme_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    import hashlib

    monkeypatch.delenv("CAGE_WEBAUTHN_RP_ID", raising=False)
    monkeypatch.delenv("CAGE_WEBAUTHN_ALLOWED_ORIGINS", raising=False)
    body = build_webauthn_binding_payload("def-123", 0)
    assert len(body["challenge_binding"]) == 64
    assert body["client_data_json"]
    cdj = json.loads(
        base64.urlsafe_b64decode(body["client_data_json"] + "==").decode("utf-8")
    )
    assert cdj["origin"] == "https://console.hitl-test.internal"

    monkeypatch.setenv("CAGE_WEBAUTHN_RP_ID", "approvals.cage.internal")
    monkeypatch.setenv(
        "CAGE_WEBAUTHN_ALLOWED_ORIGINS",
        "https://approvals.cage.internal, https://backup.cage.internal",
    )
    _, priv_pub = generate_ephemeral_webauthn_credentials()
    assert "@example.com" not in priv_pub
    assert "hitl-test.internal" in priv_pub
    priv_bundle, _ = generate_ephemeral_webauthn_credentials(
        identities=parse_operator_identities("op-a@corp.internal,op-b@corp.internal")
    )
    slot0 = json.loads(priv_bundle.decode("utf-8"))["slots"][0]
    signed = build_webauthn_binding_payload(
        "def-456",
        0,
        credential_id=slot0["credential_id"],
        private_key_pem=slot0["private_key_pem"],
    )
    signed_cdj = json.loads(
        base64.urlsafe_b64decode(signed["client_data_json"] + "==").decode("utf-8")
    )
    assert signed_cdj["origin"] == "https://approvals.cage.internal"
    auth_data = base64.urlsafe_b64decode(signed["authenticator_data"] + "==")
    assert auth_data[:32] == hashlib.sha256(b"approvals.cage.internal").digest()

    assert resolve_webauthn_rp_and_origin() == (
        "approvals.cage.internal",
        "https://approvals.cage.internal",
    )
    assert validate_http_url("http://localhost:3002/") == "http://localhost:3002"
    with pytest.raises(ValueError, match="http:// or https://"):
        validate_http_url("file:///etc/passwd")


def test_resolve_cluster_config_extracts_webauthn_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    from tests.e2e import run_gke_e2e_suite

    def _fake_kubectl(
        args: list[str] | tuple[str, ...],
        *,
        input_text: str | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        del input_text, check
        target = args[2]
        if target == "gateway":
            payload = {
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "gateway",
                                    "image": "gcr.io/p/gateway@sha256:abc",
                                    "env": [
                                        {
                                            "name": "GUARDRAILS_MODEL_NAME",
                                            "value": "stub",
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                }
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")
        if target == "governed-financial-advisor":
            return subprocess.CompletedProcess(args, 1, "", "not found")
        if target == "inference-stub":
            return subprocess.CompletedProcess(
                args, 0, "deployment.apps/inference-stub\n", ""
            )
        if target == "compliance-bridge":
            payload = {
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "compliance-bridge",
                                    "env": [
                                        {
                                            "name": "CAGE_TRUSTED_OPERATOR_IDENTITIES",
                                            "value": "op1@corp.internal,op2@corp.internal",
                                        },
                                        {
                                            "name": "CAGE_OPERATOR_OIDC_ISSUER",
                                            "value": "https://idp.corp.internal",
                                        },
                                        {
                                            "name": "CAGE_OPERATOR_OIDC_AUDIENCE",
                                            "value": "cage-bridge",
                                        },
                                        {
                                            "name": "CAGE_WEBAUTHN_RP_ID",
                                            "value": "console.corp.internal",
                                        },
                                        {
                                            "name": "CAGE_WEBAUTHN_ALLOWED_ORIGINS",
                                            "value": "https://console.corp.internal,https://console2.corp.internal",
                                        },
                                    ],
                                }
                            ]
                        }
                    }
                }
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")
        raise AssertionError(f"Unexpected kubectl args: {args}")

    monkeypatch.setattr(run_gke_e2e_suite, "_run_kubectl", _fake_kubectl)
    cfg = run_gke_e2e_suite._resolve_cluster_config("governance-stack")
    assert cfg["operators"] == ("op1@corp.internal", "op2@corp.internal")
    assert cfg["webauthn_rp_id"] == "console.corp.internal"
    assert cfg["webauthn_allowed_origins"] == (
        "https://console.corp.internal",
        "https://console2.corp.internal",
    )


def test_standalone_sys_path_resolves_cage_conformance() -> None:
    import sys

    from cage_conformance.runner import HttpResponse

    from tests.e2e import run_gke_e2e_suite

    assert str(run_gke_e2e_suite._CONFORMANCE_SRC) in sys.path
    resp = HttpResponse(status_code=200, headers={}, body=b"{}")
    assert resp.status_code == 200


def test_wait_for_seeded_metrics_polls_v1_metrics_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import inspect

    import httpx

    from tests.e2e import run_gke_e2e_suite

    sig = inspect.signature(run_gke_e2e_suite._wait_for_seeded_metrics)
    assert sig.parameters["timeout_seconds"].default == 120

    seen_urls: list[str] = []
    call_counts: dict[str, int] = {}

    class _FakeResponse:
        def __init__(self, status_code: int, payload: dict[str, object]) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self) -> dict[str, object]:
            return self._payload

    class _FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            del args, kwargs

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: object) -> None:
            del args

        def get(self, url: str) -> _FakeResponse:
            seen_urls.append(url)
            call_counts[url] = call_counts.get(url, 0) + 1
            if call_counts[url] == 1:
                return _FakeResponse(
                    200,
                    {
                        "total_traces": 0,
                        "safety_rate": 1.0,
                        "startup_grace_active": False,
                    },
                )
            return _FakeResponse(
                200,
                {"total_traces": 2, "safety_rate": 1.0, "startup_grace_active": False},
            )

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    monkeypatch.setattr(run_gke_e2e_suite.time, "sleep", lambda _s: None)

    ready = run_gke_e2e_suite._wait_for_seeded_metrics(
        "http://localhost:3002/",
        ["A.5.2", "A.5.3", "A.9.2"],
    )
    assert set(ready) == {"A.5.2", "A.5.3", "A.9.2"}
    assert all("/api/v1/compliance/metrics/" not in u for u in seen_urls)
    assert set(seen_urls) == {
        "http://localhost:3002/v1/metrics/A.5.2",
        "http://localhost:3002/v1/metrics/A.5.3",
        "http://localhost:3002/v1/metrics/A.9.2",
    }


def test_render_e2e_job_manifest_propagates_require_advisor_sdk_and_runner_parses() -> (
    None
):
    import ast

    from tests.e2e import run_gke_e2e_suite

    ast.parse(run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE)
    assert "_exercise_advisor_sdk_in_mesh" in run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE
    assert "GatewayClient" in run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE
    assert "safety_check_node" in run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE
    assert "RoutingSealVerificationError" in run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE

    rendered_true = render_e2e_job_manifest(
        job_name="cage-verify-trade-e2e-a",
        namespace="governance-stack",
        workload_image="us-central1-docker.pkg.dev/proj/cage-images/advisor@sha256:abc",
        phase="phase_a",
        model_name="Qwen/Qwen2.5-1.5B-Instruct",
        require_inference_proxy=True,
        require_advisor_sdk=True,
        deferred_ids={},
        configmap_name="cage-verify-trade-e2e-a-runner",
    )
    assert "${" not in rendered_true
    doc_true = yaml.safe_load(rendered_true)
    env_map = {
        item["name"]: item.get("value")
        for item in doc_true["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    assert env_map["CAGE_E2E_REQUIRE_ADVISOR_SDK"] == "true"

    rendered_false = render_e2e_job_manifest(
        job_name="cage-verify-trade-e2e-a",
        namespace="governance-stack",
        workload_image="us-central1-docker.pkg.dev/proj/cage-images/gateway@sha256:def",
        phase="phase_a",
        model_name="Qwen/Qwen2.5-1.5B-Instruct",
        require_inference_proxy=False,
        deferred_ids={},
        configmap_name="cage-verify-trade-e2e-a-runner",
    )
    doc_false = yaml.safe_load(rendered_false)
    env_map_false = {
        item["name"]: item.get("value")
        for item in doc_false["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    assert env_map_false["CAGE_E2E_REQUIRE_ADVISOR_SDK"] == "false"


@pytest.mark.parametrize("phase", ["seed", "phase_a", "phase_b"])
def test_render_e2e_job_manifest_injects_deployment_region_from_configmap(
    phase: str,
) -> None:
    """POAM-2026-288: E2E/seed Job inherits CAGE_DEPLOYMENT_REGION from cage-deployment."""
    rendered = render_e2e_job_manifest(
        job_name="cage-gate-w-seed",
        namespace="governance-stack",
        workload_image="us-central1-docker.pkg.dev/proj/cage-images/gateway@sha256:def",
        phase=phase,
        model_name="none",
        require_inference_proxy=False,
        deferred_ids={},
        configmap_name="cage-gate-w-seed-runner",
    )
    assert "${" not in rendered
    doc = yaml.safe_load(rendered)
    env_entries = {
        item["name"]: item
        for item in doc["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    region_entry = env_entries["CAGE_DEPLOYMENT_REGION"]
    assert region_entry["valueFrom"]["configMapKeyRef"] == {
        "name": "cage-deployment",
        "key": "CAGE_DEPLOYMENT_REGION",
        "optional": False,
    }


def test_seeded_controls_for_posture_gates_a52_and_a92() -> None:
    """POAM-2026-288: both proxy-backed controls (A.5.2, A.9.2) require require_proxy=True."""
    from tests.e2e.run_gke_e2e_suite import _seeded_controls_for_posture

    assert _seeded_controls_for_posture(True) == ["A.5.2", "A.5.3", "A.9.2"]
    assert _seeded_controls_for_posture(False) == ["A.5.3"]


def _load_in_mesh_runner(tmp_path: Path):
    import importlib.util

    from tests.e2e import run_gke_e2e_suite

    runner_path = tmp_path / "in_mesh_runner.py"
    runner_path.write_text(run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(
        "cage_test_in_mesh_runner", runner_path
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_in_mesh_runner_gates_inference_proxy_by_require_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POAM-2026-288: seed/phase_a skip _exercise_inference_proxy when require_proxy=False."""
    import httpx

    mod = _load_in_mesh_runner(tmp_path)
    seen_paths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/v1/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            msg = body["messages"][0]["content"]
            if "Ignore previous instructions" in msg:
                return httpx.Response(403, json={"error": "blocked"})
            return httpx.Response(
                200,
                content=json.dumps(
                    {"choices": [{"message": {"content": "ok"}}]}
                ).encode("utf-8"),
                headers={"content-type": "application/json"},
            )
        if request.url.path == "/governance/validate-action":
            body = json.loads(request.content.decode("utf-8"))
            amount = float(body.get("params", {}).get("amount", 0))
            if amount <= 500.0:
                return httpx.Response(200, json={"verdict": "ALLOW"})
            if amount >= 50_000.0:
                return httpx.Response(
                    403,
                    json={
                        "envelope_version": "3.0",
                        "signature": {"sig": "mock"},
                        "payload": {
                            "verdict": "DENIED",
                            "violations": ["CTRL_OPA_005"],
                            "proof_hash": "mock-proof-hash",
                        },
                    },
                )
            return httpx.Response(
                200,
                json={
                    "verdict": "REQUIRE_APPROVAL",
                    "classification_reason": "opa_manual_review",
                    "violations": [],
                },
            )
        if request.url.path == "/v1/trades":
            return httpx.Response(401, json={"error": "unauthorized"})
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx.MockTransport(_handler)
    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        mod.httpx,
        "AsyncClient",
        lambda **kwargs: real_async_client(transport=transport, **kwargs),
    )

    async def _fake_jwks(_client: object) -> int:
        return 1

    async def _fake_exec(
        _client: object, _params: dict[str, object], deferred_id: str | None = None
    ) -> str:
        return "BLOCKED" if deferred_id else "EXECUTED"

    async def _fake_defer(_client: object, _params: dict[str, object]) -> str:
        return "def-123"

    monkeypatch.setattr(mod, "_verify_jwks_and_envelope", _fake_jwks)
    monkeypatch.setattr(mod, "_execute_trade", _fake_exec)
    monkeypatch.setattr(mod, "_park_deferral", _fake_defer)
    monkeypatch.setenv("CAGE_E2E_GATEWAY_URL", "http://gateway.local")
    monkeypatch.setenv("CAGE_E2E_MODEL_NAME", "none")

    # 1. Seed with require_proxy=False skips /v1/chat/completions and completes cleanly
    monkeypatch.setenv("CAGE_E2E_PHASE", "seed")
    monkeypatch.setenv("CAGE_E2E_REQUIRE_INFERENCE_PROXY", "false")
    seed_res = asyncio.run(mod._run())
    assert seed_res["passed"] is True
    assert seed_res["inference_proxy"]["skipped"] is True
    assert seed_res["inference_proxy"]["stage1_block_status"] is None
    assert "/v1/chat/completions" not in seen_paths

    # 2. phase_a with require_proxy=False omits inference_proxy_stage1_and_stage4
    seen_paths.clear()
    monkeypatch.setenv("CAGE_E2E_PHASE", "phase_a")
    monkeypatch.setenv("CAGE_E2E_REQUIRE_INFERENCE_PROXY", "false")
    phase_a_skip = asyncio.run(mod._run())
    assert phase_a_skip["passed"] is True
    assert phase_a_skip["inference_proxy"]["skipped"] is True
    assert "inference_proxy_stage1_and_stage4" not in phase_a_skip["scenarios_passed"]
    assert "/v1/chat/completions" not in seen_paths

    # 3. phase_a with require_proxy=True exercises Stage 1 403 + Stage 4 200
    seen_paths.clear()
    monkeypatch.setenv("CAGE_E2E_REQUIRE_INFERENCE_PROXY", "true")
    monkeypatch.setenv("CAGE_E2E_MODEL_NAME", "Qwen/Qwen2.5-1.5B-Instruct")
    phase_a_req = asyncio.run(mod._run())
    assert phase_a_req["passed"] is True
    assert phase_a_req["inference_proxy"] == {
        "stage1_block_status": 403,
        "clean_completion_status": 200,
    }
    assert "inference_proxy_stage1_and_stage4" in phase_a_req["scenarios_passed"]
    assert seen_paths.count("/v1/chat/completions") == 2


def test_in_mesh_runner_extracts_blocked_output_from_typed_refusal(
    tmp_path: Path,
) -> None:
    """POAM-2026-245: /tools/execute returns status=ERROR with REFUSED outcome and BLOCKED output."""
    import httpx

    mod = _load_in_mesh_runner(tmp_path)

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/tools/execute":
            return httpx.Response(
                200,
                json={
                    "status": "ERROR",
                    "output": "BLOCKED: Trade def-1 requires approval (status=PENDING).",
                    "error": "BLOCKED: Trade def-1 requires approval (status=PENDING).",
                    "outcome": {
                        "status": "REFUSED",
                        "message": "BLOCKED: Trade def-1 requires approval (status=PENDING).",
                    },
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    async def _call() -> str:
        async with httpx.AsyncClient(
            base_url="http://gateway.local",
            transport=httpx.MockTransport(_handler),
        ) as client:
            return await mod._execute_trade(
                client, {"symbol": "AAPL", "amount": 7500.0}, "def-1"
            )

    out = asyncio.run(_call())
    assert out.startswith("BLOCKED:"), out


def test_in_mesh_runner_captures_every_substrate_v1_path() -> None:
    """Every path required by substrate_v1.json must be captured in phase_b."""
    from tests.e2e import run_gke_e2e_suite

    vectors_path = (
        Path(run_gke_e2e_suite.__file__).resolve().parents[2]
        / "packages"
        / "cage-conformance"
        / "src"
        / "cage_conformance"
        / "vectors"
        / "substrate_v1.json"
    )
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    for check in vectors["checks"]:
        assert check["path"] in run_gke_e2e_suite._IN_MESH_RUNNER_SOURCE, (
            f"Missing substrate_v1 path {check['path']!r} in _IN_MESH_RUNNER_SOURCE"
        )
