#!/usr/bin/env python3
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
"""Live cluster verification for POAM-2026-265 (SC-4) and POAM-2026-266 (AC-3).

Runs under ``cage-live-verifier`` (no ``pods/exec`` required) by launching an
ephemeral Linkerd-meshed Job in ``governance-stack`` as ``cage-advisor-sa``
(matching ``live-verifier-guard``) and collecting structured JSON results:

- **POAM-2026-265 (SC-4 shared-resource / Valkey isolation):**
  1. Positive control: ``GET gateway:8080/health`` succeeds (200) from the Job
     pod, proving pod DNS, Linkerd mTLS proxy, and allowed egress work.
  2. Negative control (protocol-level, immune to Linkerd OUTPUT REDIRECT):
     sends Redis ``PING`` (``*1\\r\\n$4\\r\\nPING\\r\\n``) to both
     ``memorystore_governance`` and ``memorystore_app`` and asserts neither
     returns ``+PONG`` or a TLS ServerHello.
  3. Cross-session ``memorystore_governance`` checkpoint isolation (non-empty
     namespace): Session B plants a uniquely tagged checkpoint via
     ``PUT /governance/checkpoints/tuple`` and reads it back via
     ``POST /governance/checkpoints/get`` (positive control), while Session A
     queries ``get`` and ``list`` and observes zero cross-session residue
     (negative control), followed by ``delete`` cleanup and post-delete check.

- **POAM-2026-266 (AC-3 OPA UDS immutability & live RBAC verdicts):**
  1. ``GET /governance/policy-version`` explicitly reports
     ``opa_uds_authz_status == "verified_refused"``,
     ``opa_uds_get_status_code == 200``, and
     ``opa_uds_put_refusal_code in (401, 403)``.
  2. ``POST /governance/policy-precheck`` exercises live
     ``trade.governance`` verdicts over ``/var/run/opa/opa.sock``:
     ``execute_trade`` at ``$100`` -> ``"ALLOW"`` (positive control) and
     ``execute_trade`` at ``$100,000`` (``junior`` default) -> ``"DENY"``
     (negative control).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess  # nosec B404  # invokes resolved kubectl binary without shell
import sys
import time
import urllib.parse
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx

_JSON_BEGIN = "CAGE_SC4_AC3_JSON_BEGIN"
_JSON_END = "CAGE_SC4_AC3_JSON_END"
_DEFAULT_GATEWAY_URL = "http://gateway.governance-stack.svc.cluster.local:8080"


class ProbeFailureError(RuntimeError):
    """Raised when an SC-4 or AC-3 control verification fails closed."""


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ProbeFailureError(f"Invalid HTTP URL: {url!r}")
    return url.strip().rstrip("/")


def _probe_valkey_blocked(
    host: str, port: int, *, timeout_s: float = 3.0
) -> dict[str, Any]:
    """Prove Redis PING cannot reach ``(host, port)`` beyond Linkerd OUTPUT REDIRECT."""
    target = host.strip()
    if not target or port <= 0:
        raise ProbeFailureError(f"Invalid Valkey target {host!r}:{port!r}")
    try:
        with socket.create_connection((target, port), timeout=timeout_s) as sock:
            sock.settimeout(timeout_s)
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            banner = sock.recv(64)
            if banner.startswith((b"+PONG", b"-ERR", b"-NOAUTH", b"\x16\x03")):
                raise ProbeFailureError(
                    f"Valkey endpoint {target}:{port} responded ({banner[:24]!r}); expected NetworkPolicy block."
                )
            if banner:
                raise ProbeFailureError(
                    f"Unexpected non-empty response from {target}:{port}: {banner[:24]!r}"
                )
            return {"host": target, "port": port, "blocked": True, "outcome": "eof"}
    except (TimeoutError, ConnectionError, OSError) as exc:
        return {
            "host": target,
            "port": port,
            "blocked": True,
            "outcome": type(exc).__name__,
        }


def _check_sc4_cross_session_checkpoints(
    client: httpx.Client,
    *,
    nonce: str,
) -> dict[str, Any]:
    """Plant Session B checkpoint, verify B reads it back, and prove A sees zero residue."""
    thread_b = f"poam-265-session-b-{nonce}"
    thread_a = f"poam-265-session-a-{nonce}"
    cp_id = f"cp-{nonce}"
    canary = f"canary-{nonce}".encode()
    canary_b64 = base64.b64encode(canary).decode("ascii")
    meta_b64 = base64.b64encode(b'{"probe":"poam-2026-265"}').decode("ascii")

    try:
        put_resp = client.put(
            "/governance/checkpoints/tuple",
            json={
                "thread_id": thread_b,
                "checkpoint_ns": "poam265",
                "checkpoint_id": cp_id,
                "checkpoint": {"type_tag": "poam265_canary", "data_b64": canary_b64},
                "metadata": {"type_tag": "json", "data_b64": meta_b64},
            },
        )
        if put_resp.status_code != 200:
            raise ProbeFailureError(
                f"SC-4 positive control PUT /governance/checkpoints/tuple failed: "
                f"HTTP {put_resp.status_code} {put_resp.text}"
            )

        get_b = client.post(
            "/governance/checkpoints/get",
            json={
                "thread_id": thread_b,
                "checkpoint_ns": "poam265",
                "checkpoint_id": cp_id,
            },
        )
        if get_b.status_code != 200:
            raise ProbeFailureError(
                f"SC-4 positive control POST /governance/checkpoints/get failed: HTTP {get_b.status_code}"
            )
        get_b_doc = get_b.json()
        record_b = get_b_doc.get("record") or {}
        if not get_b_doc.get("found") or (
            record_b.get("checkpoint", {}).get("data_b64") != canary_b64
        ):
            raise ProbeFailureError(
                f"SC-4 positive control read-back mismatch (cannot validate isolation on empty/broken store): {get_b_doc}"
            )

        # Negative control while Session B's canary is live in memorystore_governance:
        get_a = client.post(
            "/governance/checkpoints/get",
            json={
                "thread_id": thread_a,
                "checkpoint_ns": "poam265",
                "checkpoint_id": cp_id,
            },
        )
        if get_a.status_code != 200:
            raise ProbeFailureError(
                f"SC-4 negative control get(A) unexpected HTTP {get_a.status_code}"
            )
        get_a_doc = get_a.json()
        if get_a_doc.get("found") or get_a_doc.get("record") is not None:
            raise ProbeFailureError(
                f"SC-4 CROSS-SESSION LEAK: Session A read Session B checkpoint: {get_a_doc}"
            )

        list_a = client.post(
            "/governance/checkpoints/list",
            json={"thread_id": thread_a, "checkpoint_ns": "poam265", "limit": 10},
        )
        if list_a.status_code != 200:
            raise ProbeFailureError(
                f"SC-4 negative control list(A) unexpected HTTP {list_a.status_code}"
            )
        records_a = list_a.json().get("records", [])
        if records_a:
            raise ProbeFailureError(
                f"SC-4 CROSS-SESSION LEAK: Session A list returned records: {records_a}"
            )
    finally:
        client.post("/governance/checkpoints/delete", json={"thread_id": thread_b})

    post_del_b = client.post(
        "/governance/checkpoints/get",
        json={
            "thread_id": thread_b,
            "checkpoint_ns": "poam265",
            "checkpoint_id": cp_id,
        },
    )
    if post_del_b.status_code != 200 or post_del_b.json().get("found"):
        raise ProbeFailureError(
            f"SC-4 cleanup verification failed: {post_del_b.status_code} {post_del_b.text}"
        )

    return {
        "session_b_planted_and_verified": True,
        "session_a_isolated_get_found": False,
        "session_a_isolated_list_count": 0,
        "session_b_deleted_cleanly": True,
    }


def _check_ac3_opa_uds_and_rbac(
    client: httpx.Client,
    *,
    rbac_action: str,
    rbac_allow_params: dict[str, Any],
    rbac_deny_params: dict[str, Any],
) -> dict[str, Any]:
    """Verify gateway OPA UDS GET(200)/PUT(401|403) attestation and live RBAC ALLOW/DENY."""
    pv_resp = client.get("/governance/policy-version")
    if pv_resp.status_code != 200:
        raise ProbeFailureError(
            f"AC-3 GET /governance/policy-version failed: HTTP {pv_resp.status_code} {pv_resp.text}"
        )
    pv = pv_resp.json()
    if pv.get("opa_uds_authz_status") != "verified_refused":
        raise ProbeFailureError(f"AC-3 OPA UDS immutability not verified: {pv}")
    if pv.get("opa_uds_get_status_code") != 200:
        raise ProbeFailureError(
            f"AC-3 OPA UDS GET /v1/policies positive control was not 200: {pv}"
        )
    if pv.get("opa_uds_put_refusal_code") not in (401, 403):
        raise ProbeFailureError(
            f"AC-3 OPA UDS PUT /v1/policies refusal code not 401/403: {pv}"
        )

    allow_resp = client.post(
        "/governance/policy-precheck",
        json={"action": rbac_action, "params": rbac_allow_params},
    )
    if allow_resp.status_code != 200 or allow_resp.json().get("decision") != "ALLOW":
        raise ProbeFailureError(
            f"AC-3 positive RBAC control ({rbac_action}) expected ALLOW, got HTTP {allow_resp.status_code} {allow_resp.text}"
        )

    deny_resp = client.post(
        "/governance/policy-precheck",
        json={"action": rbac_action, "params": rbac_deny_params},
    )
    if deny_resp.status_code != 200 or deny_resp.json().get("decision") != "DENY":
        raise ProbeFailureError(
            f"AC-3 negative RBAC control ({rbac_action}) expected DENY, got HTTP {deny_resp.status_code} {deny_resp.text}"
        )

    return {
        "opa_uds_authz_status": pv["opa_uds_authz_status"],
        "opa_uds_get_status_code": pv["opa_uds_get_status_code"],
        "opa_uds_put_refusal_code": pv["opa_uds_put_refusal_code"],
        "rbac_action": rbac_action,
        "rbac_positive_allow_decision": allow_resp.json()["decision"],
        "rbac_negative_junior_deny_decision": deny_resp.json()["decision"],
    }


def run_in_mesh_checks(
    *,
    gateway_url: str,
    gov_valkey_host: str,
    gov_valkey_port: int,
    app_valkey_host: str,
    app_valkey_port: int,
    rbac_action: str,
    rbac_allow_params: dict[str, Any],
    rbac_deny_params: dict[str, Any],
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Run SC-4 and AC-3 positive + negative controls inside the Linkerd mesh."""
    base_url = _validate_http_url(gateway_url)
    nonce = uuid.uuid4().hex[:12]

    with httpx.Client(base_url=base_url, timeout=timeout_s) as client:
        health_resp = client.get("/health")
        if health_resp.status_code != 200:
            raise ProbeFailureError(
                f"Positive connectivity control GET /health failed: HTTP {health_resp.status_code}"
            )

        gov_net = _probe_valkey_blocked(gov_valkey_host, gov_valkey_port)
        app_net = _probe_valkey_blocked(app_valkey_host, app_valkey_port)
        sc4_session = _check_sc4_cross_session_checkpoints(client, nonce=nonce)
        ac3_result = _check_ac3_opa_uds_and_rbac(
            client,
            rbac_action=rbac_action,
            rbac_allow_params=rbac_allow_params,
            rbac_deny_params=rbac_deny_params,
        )

    return {
        "passed": True,
        "gateway_health_status": health_resp.status_code,
        "sc4_network_isolation": {
            "memorystore_governance": gov_net,
            "memorystore_app": app_net,
        },
        "sc4_cross_session_checkpoints": sc4_session,
        "ac3_opa_uds_and_rbac": ac3_result,
    }


def _run_kubectl(
    args: Sequence[str], *, input_text: str | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    kubectl_bin = shutil.which("kubectl")
    if not kubectl_bin:
        raise ProbeFailureError("kubectl binary not found on PATH")
    proc = subprocess.run(  # nosec B603  # fixed kubectl argv via shutil.which
        [kubectl_bin, *args],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if check and proc.returncode != 0:
        raise ProbeFailureError(
            f"kubectl {' '.join(args)} failed (exit {proc.returncode}): {proc.stderr or proc.stdout}"
        )
    return proc


def _discover_cluster_targets(namespace: str) -> dict[str, Any]:
    gw_doc = json.loads(
        _run_kubectl(["get", "deploy", "gateway", "-n", namespace, "-o", "json"]).stdout
    )
    gw_containers = gw_doc["spec"]["template"]["spec"]["containers"]
    gw_c = next((c for c in gw_containers if c["name"] == "gateway"), gw_containers[0])
    gw_image = str(gw_c["image"])
    gw_env = {
        e["name"]: str(e.get("value", "")) for e in gw_c.get("env", []) if "value" in e
    }
    redis_url = gw_env.get("REDIS_URL") or gw_env.get("EVIDENCE_STREAM_REDIS_URL") or ""
    parsed_gov = urllib.parse.urlparse(redis_url)
    if not parsed_gov.hostname:
        raise ProbeFailureError(
            f"Could not resolve governance Valkey host from deploy/gateway env REDIS_URL={redis_url!r}"
        )
    gov_host = parsed_gov.hostname
    gov_port = parsed_gov.port or 6379

    lf_doc = json.loads(
        _run_kubectl(
            ["get", "deploy", "langfuse-web", "-n", namespace, "-o", "json"]
        ).stdout
    )
    lf_containers = lf_doc["spec"]["template"]["spec"]["containers"]
    lf_c = next(
        (c for c in lf_containers if c["name"] == "langfuse-web"), lf_containers[0]
    )
    lf_env = {
        e["name"]: str(e.get("value", "")) for e in lf_c.get("env", []) if "value" in e
    }
    app_host = lf_env.get("REDIS_HOST", "").strip()
    app_port = int(lf_env.get("REDIS_PORT", "6379").strip() or "6379")
    if not app_host:
        raise ProbeFailureError(
            "Could not resolve memorystore_app REDIS_HOST from deploy/langfuse-web"
        )

    return {
        "workload_image": gw_image,
        "gov_valkey_host": gov_host,
        "gov_valkey_port": gov_port,
        "app_valkey_host": app_host,
        "app_valkey_port": app_port,
    }


def _build_job_manifest(
    *,
    job_name: str,
    cm_name: str,
    namespace: str,
    workload_image: str,
    gov_host: str,
    gov_port: int,
    app_host: str,
    app_port: int,
    rbac_action: str,
    rbac_allow_params: dict[str, Any],
    rbac_deny_params: dict[str, Any],
) -> dict[str, Any]:
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": job_name,
                "app.kubernetes.io/part-of": "cybernetic-governance-engine",
            },
        },
        "spec": {
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 300,
            "template": {
                "metadata": {
                    "labels": {
                        "app": "governed-financial-advisor",
                        "cage.io/probe-job": job_name,
                    },
                    "annotations": {
                        "linkerd.io/inject": "enabled",
                        "config.alpha.linkerd.io/proxy-wait-before-exit-seconds": "0",
                    },
                },
                "spec": {
                    "restartPolicy": "Never",
                    "serviceAccountName": "cage-advisor-sa",
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "sc4-ac3-probe",
                            "image": workload_image,
                            "imagePullPolicy": "IfNotPresent",
                            "command": [
                                "/app/.venv/bin/python",
                                "/probe/verify_sc4_ac3_live.py",
                                "--in-mesh",
                            ],
                            "env": [
                                {
                                    "name": "CAGE_PROBE_GATEWAY_URL",
                                    "value": _DEFAULT_GATEWAY_URL,
                                },
                                {"name": "CAGE_GOV_VALKEY_HOST", "value": gov_host},
                                {
                                    "name": "CAGE_GOV_VALKEY_PORT",
                                    "value": str(gov_port),
                                },
                                {"name": "CAGE_APP_VALKEY_HOST", "value": app_host},
                                {
                                    "name": "CAGE_APP_VALKEY_PORT",
                                    "value": str(app_port),
                                },
                                {
                                    "name": "CAGE_PROBE_RBAC_ACTION",
                                    "value": rbac_action,
                                },
                                {
                                    "name": "CAGE_PROBE_RBAC_ALLOW_PARAMS_JSON",
                                    "value": json.dumps(rbac_allow_params),
                                },
                                {
                                    "name": "CAGE_PROBE_RBAC_DENY_PARAMS_JSON",
                                    "value": json.dumps(rbac_deny_params),
                                },
                            ],
                            "readinessProbe": {
                                "exec": {
                                    "command": [
                                        "/app/.venv/bin/python",
                                        "-c",
                                        "raise SystemExit(1)",
                                    ]
                                },
                                "initialDelaySeconds": 1,
                                "periodSeconds": 30,
                            },
                            "volumeMounts": [
                                {
                                    "name": "probe-src",
                                    "mountPath": "/probe",
                                    "readOnly": True,
                                }
                            ],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": False,
                                "runAsNonRoot": True,
                                "runAsUser": 1000,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                        }
                    ],
                    "volumes": [{"name": "probe-src", "configMap": {"name": cm_name}}],
                },
            },
        },
    }


def run_live_cluster_probe(
    *,
    rbac_action: str,
    rbac_allow_params: dict[str, Any],
    rbac_deny_params: dict[str, Any],
    namespace: str = "governance-stack",
    timeout_s: int = 180,
) -> dict[str, Any]:
    """Launch ephemeral in-mesh Job under cage-live-verifier and collect SC-4 / AC-3 evidence."""
    targets = _discover_cluster_targets(namespace)
    job_name = f"poam-265-266-probe-{uuid.uuid4().hex[:8]}"
    cm_name = f"{job_name}-src"
    script_src = Path(__file__).read_text(encoding="utf-8")

    cm_manifest = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": cm_name, "namespace": namespace},
        "data": {"verify_sc4_ac3_live.py": script_src},
    }
    job_manifest = _build_job_manifest(
        job_name=job_name,
        cm_name=cm_name,
        namespace=namespace,
        workload_image=targets["workload_image"],
        gov_host=targets["gov_valkey_host"],
        gov_port=targets["gov_valkey_port"],
        app_host=targets["app_valkey_host"],
        app_port=targets["app_valkey_port"],
        rbac_action=rbac_action,
        rbac_allow_params=rbac_allow_params,
        rbac_deny_params=rbac_deny_params,
    )

    try:
        _run_kubectl(["apply", "-f", "-"], input_text=json.dumps(cm_manifest))
        _run_kubectl(["apply", "-f", "-"], input_text=json.dumps(job_manifest))

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            job_doc = json.loads(
                _run_kubectl(
                    ["get", "job", job_name, "-n", namespace, "-o", "json"]
                ).stdout
            )
            status = job_doc.get("status", {})
            if status.get("succeeded", 0) >= 1:
                break
            if status.get("failed", 0) >= 1:
                logs = _run_kubectl(
                    ["logs", f"job/{job_name}", "-c", "sc4-ac3-probe", "-n", namespace],
                    check=False,
                )
                raise ProbeFailureError(
                    f"Probe Job {job_name} failed:\n{logs.stdout}\n{logs.stderr}"
                )
            time.sleep(3)
        else:
            raise ProbeFailureError(
                f"Probe Job {job_name} timed out after {timeout_s}s"
            )

        log_text = _run_kubectl(
            ["logs", f"job/{job_name}", "-c", "sc4-ac3-probe", "-n", namespace]
        ).stdout
        if _JSON_BEGIN not in log_text or _JSON_END not in log_text:
            raise ProbeFailureError(f"Probe Job logs missing JSON markers:\n{log_text}")
        segment = log_text.split(_JSON_BEGIN, 1)[1].split(_JSON_END, 1)[0].strip()
        return json.loads(segment)
    finally:
        _run_kubectl(
            ["delete", "job", job_name, "-n", namespace, "--ignore-not-found=true"],
            check=False,
        )
        _run_kubectl(
            [
                "delete",
                "configmap",
                cm_name,
                "-n",
                namespace,
                "--ignore-not-found=true",
            ],
            check=False,
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run live POAM-2026-265 (SC-4) & POAM-2026-266 (AC-3) probes."
    )
    parser.add_argument(
        "--in-mesh",
        action="store_true",
        help="Execute checks directly inside an in-mesh governance-stack pod.",
    )
    parser.add_argument("--namespace", default="governance-stack")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--rbac-action", default=None)
    parser.add_argument("--rbac-allow-params-json", default=None)
    parser.add_argument("--rbac-deny-params-json", default=None)
    args = parser.parse_args(argv)

    try:
        if args.in_mesh:
            result = run_in_mesh_checks(
                gateway_url=os.environ.get(
                    "CAGE_PROBE_GATEWAY_URL", _DEFAULT_GATEWAY_URL
                ),
                gov_valkey_host=os.environ["CAGE_GOV_VALKEY_HOST"],
                gov_valkey_port=int(os.environ.get("CAGE_GOV_VALKEY_PORT", "6379")),
                app_valkey_host=os.environ["CAGE_APP_VALKEY_HOST"],
                app_valkey_port=int(os.environ.get("CAGE_APP_VALKEY_PORT", "6379")),
                rbac_action=os.environ["CAGE_PROBE_RBAC_ACTION"],
                rbac_allow_params=json.loads(
                    os.environ["CAGE_PROBE_RBAC_ALLOW_PARAMS_JSON"]
                ),
                rbac_deny_params=json.loads(
                    os.environ["CAGE_PROBE_RBAC_DENY_PARAMS_JSON"]
                ),
            )
            print(_JSON_BEGIN)
            print(json.dumps(result, sort_keys=True))
            print(_JSON_END)
            return 0

        if (
            not args.rbac_action
            or not args.rbac_allow_params_json
            or not args.rbac_deny_params_json
        ):
            raise ProbeFailureError(
                "--rbac-action, --rbac-allow-params-json, and --rbac-deny-params-json are required"
            )
        result = run_live_cluster_probe(
            rbac_action=args.rbac_action,
            rbac_allow_params=json.loads(args.rbac_allow_params_json),
            rbac_deny_params=json.loads(args.rbac_deny_params_json),
            namespace=args.namespace,
            timeout_s=args.timeout_seconds,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
