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

"""Live Linkerd service-mesh conformance tests for POAM-2026-080 & POAM-2026-167 (F-106).

Renders and applies the repository's canonical Helm chart
(``infra/modules/gateway/mesh-policy``) to a Linkerd-meshed Kubernetes cluster
(e.g. ``kind`` + Linkerd in CI via ``make test-mesh``), deploys the built Wolfi
gateway container image (``src/gateway/Dockerfile``) booting the real
``src.gateway.server.hybrid_server:root_app`` application with an in-pod OPA
sidecar, and verifies over real Linkerd proxy sidecars that:

1. The Linkerd CRD validation webhooks accept the Helm-rendered ``Server``,
   ``HTTPRoute``, ``MeshTLSAuthentication``, ``NetworkAuthentication``, and
   ``AuthorizationPolicy`` resources without schema errors.
2. A meshed pod running as ``cage-advisor-sa`` reaches both open (``/healthz``)
   and gated (``/governance/policy-version``) routes on ``hybrid_server:root_app``
   over mTLS, passing both Linkerd's ``AuthorizationPolicy`` and
   ``WorkloadIdentityMiddleware`` (``is_pod_local_connection`` non-loopback
   pod-IP ``peer == server``).
3. A meshed pod running as ``cage-vllm-sa`` reaches open routes (``/healthz``)
   but is rejected with HTTP 403 by the inbound Linkerd proxy on gated routes
   (``/governance/policy-version``).
4. A forged ``l5d-client-id`` header sent by ``cage-vllm-sa`` cannot bypass the
   Linkerd ``AuthorizationPolicy`` on gated routes (HTTP 403), and even when the
   mesh ``MeshTLSAuthentication`` is widened to let ``cage-vllm-sa`` through the
   proxy, the inbound Linkerd proxy overwrites the forged header with
   ``cage-vllm-sa``'s mTLS identity so ``WorkloadIdentityMiddleware`` on
   ``hybrid_server:root_app`` rejects it with HTTP 403
   (``INGRESS_IDENTITY_REFUSED``).
5. A ``kubectl port-forward`` loopback connection (``127.0.0.1``) sending a
   forged ``l5d-client-id`` header is rejected with HTTP 403 by
   ``WorkloadIdentityMiddleware`` on ``hybrid_server:root_app`` and logs
   ``INGRESS_IDENTITY_NOT_FROM_PROXY`` (``is_pod_local_connection`` refuses
   loopback peers; POAM-2026-167, F-38, F-39, F-106).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import textwrap
import time
import urllib.error
import urllib.request

import pytest
import yaml

pytestmark = [pytest.mark.integration]

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
MESH_POLICY_CHART_DIR = REPO_ROOT / "infra" / "modules" / "gateway" / "mesh-policy"
COMPLIANCE_BRIDGE_MESH_CHART_DIR = (
    REPO_ROOT / "infra" / "modules" / "compliance_bridge" / "mesh-policy"
)
FINANCE_REGO_PATH = REPO_ROOT / "src" / "cage_finance" / "opa" / "trade_governance.rego"
SYSTEM_AUTHZ_REGO_PATH = REPO_ROOT / "config" / "opa" / "system_authz.rego"

NAMESPACE = "governance-stack"
VLLM_NAMESPACE = "vllm-inference"
ADVISOR_SPIFFE_ID = (
    "cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
)
GATEWAY_SPIFFE_ID = (
    "cage-gateway-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
)
LULA_SPIFFE_ID = (
    "cage-lula-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
)
VLLM_SPIFFE_ID = (
    "cage-vllm-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
)


def _kubectl(
    *args: str,
    input_text: str | None = None,
    timeout: int = 60,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["kubectl", *args],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


def render_mesh_policy_chart(
    namespace: str = NAMESPACE,
    trusted_identities: list[str] | None = None,
    canary_identities: list[str] | None = None,
) -> str:
    """Render ``infra/modules/gateway/mesh-policy`` for the given namespace and identities."""
    helm_bin = shutil.which("helm")
    assert helm_bin is not None, (
        "helm binary must be installed on PATH to render infra/modules/gateway/mesh-policy"
    )
    identities = (
        [ADVISOR_SPIFFE_ID] if trusted_identities is None else list(trusted_identities)
    )
    default_canary = f"cage-gateway-canary-sa.{namespace}.serviceaccount.identity.linkerd.cluster.local"
    canaries = (
        [default_canary] if canary_identities is None else list(canary_identities)
    )
    set_args: list[str] = []
    for idx, identity in enumerate(identities):
        set_args.extend(["--set-string", f"trustedIdentities[{idx}]={identity}"])
    for idx, identity in enumerate(canaries):
        set_args.extend(["--set-string", f"canaryIdentities[{idx}]={identity}"])
    res = subprocess.run(
        [
            helm_bin,
            "template",
            "mesh-policy",
            str(MESH_POLICY_CHART_DIR),
            "--namespace",
            namespace,
            *set_args,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return res.stdout


def render_compliance_bridge_mesh_policy_chart(
    namespace: str = NAMESPACE,
    trusted_identities: list[str] | None = None,
    auditor_identity: str | None = None,
) -> str:
    """Render ``infra/modules/compliance_bridge/mesh-policy`` for the given identities."""
    helm_bin = shutil.which("helm")
    assert helm_bin is not None, (
        "helm binary must be installed on PATH to render infra/modules/compliance_bridge/mesh-policy"
    )
    identities = (
        [GATEWAY_SPIFFE_ID] if trusted_identities is None else list(trusted_identities)
    )
    auditor = LULA_SPIFFE_ID if auditor_identity is None else auditor_identity
    set_args: list[str] = []
    for idx, identity in enumerate(identities):
        set_args.extend(["--set-string", f"trustedIdentities[{idx}]={identity}"])
    set_args.extend(["--set-string", f"auditorIdentity={auditor}"])
    res = subprocess.run(
        [
            helm_bin,
            "template",
            "compliance-bridge-mesh-policy",
            str(COMPLIANCE_BRIDGE_MESH_CHART_DIR),
            "--namespace",
            namespace,
            *set_args,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return res.stdout


def _resolve_gateway_image() -> str:
    """Resolve the built Wolfi gateway image (src/gateway/Dockerfile) for F-106."""
    configured = os.environ.get("CAGE_GATEWAY_IMAGE", "").strip()
    if configured:
        return configured
    gw_img_res = _kubectl(
        "get",
        "deployment/gateway",
        "-n",
        NAMESPACE,
        "-o",
        "jsonpath={.spec.template.spec.containers[0].image}",
        check=False,
    )
    if gw_img_res.returncode == 0 and gw_img_res.stdout.strip():
        return gw_img_res.stdout.strip()
    raise RuntimeError(
        "Set CAGE_GATEWAY_IMAGE to the built src/gateway/Dockerfile image "
        "(or run against a cluster with deployment/gateway in governance-stack) "
        "before running Linkerd mesh conformance (POAM-2026-167 / F-106)."
    )


_INITIAL_CAGE_ENV = os.environ.get("CAGE_ENV", "").strip().lower()


def _require_linkerd_cluster() -> None:
    """Ensure a Kubernetes cluster with Linkerd policy CRDs is reachable."""
    require_cluster = os.environ.get(
        "CAGE_REQUIRE_LINKERD_CLUSTER", "0"
    ).strip().lower() in ("1", "true", "yes")
    cage_env = _INITIAL_CAGE_ENV or os.environ.get("CAGE_ENV", "").strip().lower()
    if cage_env in ("staging", "prod", "production") and not require_cluster:
        pytest.skip(
            f"Skipping destructive kind Linkerd probe harness when CAGE_ENV={cage_env!r} "
            "(live GKE mesh conformance is verified non-destructively by run_gke_e2e_suite.py; "
            "set CAGE_REQUIRE_LINKERD_CLUSTER=1 to force)."
        )

    if shutil.which("kubectl") is None:
        if require_cluster:
            pytest.fail(
                "kubectl binary not found while CAGE_REQUIRE_LINKERD_CLUSTER=1."
            )
        pytest.skip("kubectl not installed; skipping live Linkerd conformance suite.")

    crd_check = _kubectl(
        "get",
        "crd",
        "servers.policy.linkerd.io",
        "authorizationpolicies.policy.linkerd.io",
        "meshtlsauthentications.policy.linkerd.io",
        check=False,
    )
    if crd_check.returncode != 0:
        if require_cluster:
            pytest.fail(
                f"Linkerd policy CRDs missing in target cluster:\n{crd_check.stderr}"
            )
        pytest.skip(
            "Linkerd policy CRDs not installed in current kubectl context; "
            "run in CI (kind + Linkerd) or GKE staging with Linkerd installed."
        )


@pytest.fixture(scope="module")
def linkerd_mesh_fixture():
    """Apply CAGE Linkerd policy chart and deploy the Wolfi gateway image booting hybrid_server:root_app."""
    _require_linkerd_cluster()
    gateway_image = _resolve_gateway_image()
    opa_image = os.environ.get(
        "CAGE_OPA_IMAGE", "openpolicyagent/opa:0.70.0-static"
    ).strip()

    for ns in (NAMESPACE, VLLM_NAMESPACE):
        if _kubectl("get", "namespace", ns, check=False).returncode != 0:
            ns_yaml = textwrap.dedent(
                f"""\
                apiVersion: v1
                kind: Namespace
                metadata:
                  name: {ns}
                  annotations:
                    linkerd.io/inject: enabled
                """
            )
            _kubectl("apply", "-f", "-", input_text=ns_yaml)

    # Create probe ServiceAccounts when absent (e.g. bare kind in CI). On live
    # GKE clusters, Terraform manages KSA Workload Identity annotations and
    # Linkerd policy resources via infra/targets/gcp-gke/iam.tf and
    # infra/modules/gateway/mesh-policy.
    for sa_name in (
        "cage-gateway-sa",
        "cage-advisor-sa",
        "cage-vllm-sa",
        "cage-lula-sa",
        "cage-compliance-bridge-sa",
    ):
        if _kubectl("get", "sa", sa_name, "-n", NAMESPACE, check=False).returncode != 0:
            sa_yaml = textwrap.dedent(
                f"""\
                apiVersion: v1
                kind: ServiceAccount
                metadata:
                  name: {sa_name}
                  namespace: {NAMESPACE}
                """
            )
            _kubectl("apply", "-f", "-", input_text=sa_yaml)

    rendered_policy = render_mesh_policy_chart(
        namespace=NAMESPACE,
        trusted_identities=[ADVISOR_SPIFFE_ID],
    )
    _kubectl("apply", "-f", "-", input_text=rendered_policy)

    rendered_cb_policy = render_compliance_bridge_mesh_policy_chart(
        namespace=NAMESPACE,
        trusted_identities=[GATEWAY_SPIFFE_ID],
        auditor_identity=LULA_SPIFFE_ID,
    )
    _kubectl("apply", "-f", "-", input_text=rendered_cb_policy)

    suffix = f"{NAMESPACE}.serviceaccount.identity.linkerd.cluster.local"
    wl_tpl = (
        REPO_ROOT
        / "infra"
        / "targets"
        / "gcp-gke"
        / "charts"
        / "workload-mesh-policy"
        / "templates"
        / "servers-and-authz.yaml"
    ).read_text(encoding="utf-8")
    wl_rendered_policy = wl_tpl.replace("{{ .Release.Namespace }}", NAMESPACE)
    for key, ident in (
        ("gatewayGrpcClients", ADVISOR_SPIFFE_ID),
        ("modelBackendClients", f"cage-gateway-sa.{suffix}"),
        ("clickhouseHttpClients", f"cage-compliance-bridge-sa.{suffix}"),
        ("clickhouseTcpClients", f"langfuse-sa.{suffix}"),
        ("clickhouseInterserverClients", f"cage-clickhouse-sa.{suffix}"),
        ("clickhouseKeeperClients", f"cage-clickhouse-sa.{suffix}"),
        ("clickhouseKeeperRaftClients", f"cage-clickhouse-keeper-sa.{suffix}"),
        ("langfuseWebClients", f"cage-gateway-sa.{suffix}"),
    ):
        wl_rendered_policy = re.sub(
            rf"\{{\{{- range \.Values\.identities\.{re.escape(key)} \}}\}}.*?\{{\{{- end \}}\}}\n",
            f'    - "{ident}"\n',
            wl_rendered_policy,
            flags=re.S,
        )
        wl_rendered_policy = re.sub(
            rf"\{{\{{- if \.Values\.identities\.{re.escape(key)} \}}\}}\n(.*?)\{{\{{- end \}}\}}",
            r"\1",
            wl_rendered_policy,
            flags=re.S,
        )
    _kubectl("apply", "-f", "-", input_text=wl_rendered_policy)

    opa_configmap = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "gateway-mesh-probe-opa-policy",
            "namespace": NAMESPACE,
        },
        "data": {
            "trade_governance.rego": FINANCE_REGO_PATH.read_text(encoding="utf-8"),
            "system_authz.rego": SYSTEM_AUTHZ_REGO_PATH.read_text(encoding="utf-8"),
        },
    }
    _kubectl("apply", "-f", "-", input_text=yaml.safe_dump(opa_configmap))

    uncharted_server_script = (
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200)\n"
        "        self.end_headers()\n"
        "        self.wfile.write(b'ok')\n"
        "    def log_message(self, *a):\n"
        "        pass\n"
        "HTTPServer(('0.0.0.0', 8099), H).serve_forever()\n"
    )
    cb_echo_server_script = (
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def _ok(self):\n"
        "        n = int(self.headers.get('Content-Length', '0') or '0')\n"
        "        if n > 0:\n"
        "            self.rfile.read(n)\n"
        "        self.send_response(200)\n"
        "        self.end_headers()\n"
        "        self.wfile.write(f'ok:{self.command}:{self.path}'.encode())\n"
        "    def do_GET(self):\n"
        "        self._ok()\n"
        "    def do_POST(self):\n"
        "        self._ok()\n"
        "    def log_message(self, *a):\n"
        "        pass\n"
        "HTTPServer(('0.0.0.0', 3001), H).serve_forever()\n"
    )

    probe_workloads_yaml = textwrap.dedent(
        f"""\
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: gateway-mesh-probe
          namespace: {NAMESPACE}
        spec:
          replicas: 1
          selector:
            matchLabels:
              app: gateway
              probe: linkerd-mesh-conformance
          template:
            metadata:
              labels:
                app: gateway
                probe: linkerd-mesh-conformance
              annotations:
                linkerd.io/inject: enabled
                config.linkerd.io/skip-outbound-ports: "8181"
            spec:
              serviceAccountName: cage-gateway-sa
              securityContext:
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              containers:
                - name: opa
                  image: {opa_image}
                  imagePullPolicy: IfNotPresent
                  args:
                    - "run"
                    - "--server"
                    - "--log-level=error"
                    - "--addr=127.0.0.1:8181"
                    - "--authorization=basic"
                    - "--ignore=.*"
                    - "/policies"
                  securityContext:
                    allowPrivilegeEscalation: false
                    capabilities:
                      drop:
                        - ALL
                    privileged: false
                    readOnlyRootFilesystem: true
                    runAsNonRoot: true
                    runAsUser: 1000
                    seccompProfile:
                      type: RuntimeDefault
                  volumeMounts:
                    - name: opa-policy
                      mountPath: /policies
                      readOnly: true
                - name: gateway
                  image: {gateway_image}
                  imagePullPolicy: IfNotPresent
                  command:
                    - uvicorn
                    - src.gateway.server.hybrid_server:root_app
                    - --host
                    - 0.0.0.0
                    - --port
                    - "8080"
                    - --loop
                    - uvloop
                    - --http
                    - httptools
                    - --no-proxy-headers
                  env:
                    - name: PORT
                      value: "8080"
                    - name: SERVICE_NAME
                      value: "hybrid-gateway"
                    - name: CAGE_ENV
                      value: "development"
                    - name: CAGE_ALLOW_DEV_LOOPBACK_IDENTITY
                      value: "false"
                    - name: CAGE_METRICS_PORT
                      value: "9090"
                    - name: CAGE_DOMAIN
                      value: "finance"
                    - name: CAGE_DEPLOYMENT_REGION
                      value: "US_FED"
                    - name: CAGE_INFERENCE_BACKEND
                      value: "none"
                    - name: CAGE_TELEMETRY_PROVIDER
                      value: "noop"
                    - name: OTEL_TRACES_EXPORTER
                      value: "none"
                    - name: CAGE_KMS_PROVIDER
                      value: "ed25519"
                    - name: EVIDENCE_STREAM_ENABLED
                      value: "false"
                    - name: EVIDENCE_CHAIN_BLOCKING
                      value: "false"
                    - name: USE_MOCK_BROKER
                      value: "true"
                    - name: OPA_URL
                      value: "http://127.0.0.1:8181"
                    - name: CAGE_TRUSTED_CLIENT_IDENTITIES
                      value: "{ADVISOR_SPIFFE_ID}"
                    - name: TMPDIR
                      value: "/tmp"
                  ports:
                    - name: http
                      containerPort: 8080
                    - name: metrics
                      containerPort: 9090
                  readinessProbe:
                    httpGet:
                      path: /healthz
                      port: http
                    initialDelaySeconds: 2
                    periodSeconds: 2
                    failureThreshold: 45
                  securityContext:
                    allowPrivilegeEscalation: false
                    capabilities:
                      drop:
                        - ALL
                    privileged: false
                    readOnlyRootFilesystem: true
                    runAsNonRoot: true
                    runAsUser: 1000
                    seccompProfile:
                      type: RuntimeDefault
                  volumeMounts:
                    - name: tmp
                      mountPath: /tmp
              volumes:
                - name: opa-policy
                  configMap:
                    name: gateway-mesh-probe-opa-policy
                - name: tmp
                  emptyDir:
                    medium: Memory
        ---
        apiVersion: v1
        kind: Service
        metadata:
          name: gateway-mesh-probe
          namespace: {NAMESPACE}
        spec:
          selector:
            app: gateway
            probe: linkerd-mesh-conformance
          ports:
            - name: http
              port: 8080
              targetPort: http
            - name: metrics
              port: 9090
              targetPort: metrics
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: advisor-mesh-client
          namespace: {NAMESPACE}
          annotations:
            linkerd.io/inject: enabled
        spec:
          serviceAccountName: cage-advisor-sa
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: client
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", "import time; time.sleep(3600)"]
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: vllm-mesh-client
          namespace: {NAMESPACE}
          annotations:
            linkerd.io/inject: enabled
        spec:
          serviceAccountName: cage-vllm-sa
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: client
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", "import time; time.sleep(3600)"]
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: unmeshed-gmp-scraper
          namespace: {NAMESPACE}
          annotations:
            linkerd.io/inject: disabled
        spec:
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: client
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", "import time; time.sleep(3600)"]
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: uncharted-mesh-target
          namespace: {NAMESPACE}
          labels:
            app: uncharted-probe
          annotations:
            linkerd.io/inject: enabled
        spec:
          serviceAccountName: cage-vllm-sa
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: server
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              ports:
                - name: http
                  containerPort: 8099
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", {json.dumps(uncharted_server_script)}]
        ---
        apiVersion: v1
        kind: Service
        metadata:
          name: uncharted-mesh-target
          namespace: {NAMESPACE}
        spec:
          selector:
            app: uncharted-probe
          ports:
            - name: http
              port: 8099
              targetPort: 8099
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: gateway-mesh-client
          namespace: {NAMESPACE}
          annotations:
            linkerd.io/inject: enabled
        spec:
          serviceAccountName: cage-gateway-sa
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: client
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", "import time; time.sleep(3600)"]
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: lula-mesh-client
          namespace: {NAMESPACE}
          annotations:
            linkerd.io/inject: enabled
        spec:
          serviceAccountName: cage-lula-sa
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: client
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", "import time; time.sleep(3600)"]
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: compliance-bridge-mesh-target
          namespace: {NAMESPACE}
          labels:
            app: compliance-bridge
            probe: linkerd-compliance-bridge-conformance
          annotations:
            linkerd.io/inject: enabled
        spec:
          serviceAccountName: cage-compliance-bridge-sa
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: server
              image: {gateway_image}
              imagePullPolicy: IfNotPresent
              ports:
                - name: http
                  containerPort: 3001
              readinessProbe:
                httpGet:
                  path: /health
                  port: 3001
                initialDelaySeconds: 1
                periodSeconds: 2
                failureThreshold: 30
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                privileged: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              command: ["python", "-c", {json.dumps(cb_echo_server_script)}]
        ---
        apiVersion: v1
        kind: Service
        metadata:
          name: compliance-bridge-mesh-probe
          namespace: {NAMESPACE}
        spec:
          selector:
            app: compliance-bridge
            probe: linkerd-compliance-bridge-conformance
          ports:
            - name: http
              port: 3001
              targetPort: 3001
        """
    )
    try:
        _kubectl("apply", "-f", "-", input_text=probe_workloads_yaml)

        rollout_res = _kubectl(
            "rollout",
            "status",
            "deployment/gateway-mesh-probe",
            "-n",
            NAMESPACE,
            "--timeout=180s",
            timeout=200,
            check=False,
        )
        if rollout_res.returncode != 0:
            desc = _kubectl(
                "describe",
                "pods",
                "-l",
                "probe=linkerd-mesh-conformance",
                "-n",
                NAMESPACE,
                check=False,
            )
            logs = _kubectl(
                "logs",
                "-l",
                "probe=linkerd-mesh-conformance",
                "-n",
                NAMESPACE,
                "--all-containers=true",
                "--tail=200",
                check=False,
            )
            pytest.fail(
                "gateway-mesh-probe rollout failed:\n"
                f"STDOUT:\n{rollout_res.stdout}\nSTDERR:\n{rollout_res.stderr}\n"
                f"DESCRIBE:\n{desc.stdout}\nLOGS:\n{logs.stdout}\n{logs.stderr}"
            )

        _kubectl(
            "wait",
            "--for=condition=Ready",
            "pod/advisor-mesh-client",
            "pod/vllm-mesh-client",
            "pod/gateway-mesh-client",
            "pod/lula-mesh-client",
            "pod/compliance-bridge-mesh-target",
            "pod/unmeshed-gmp-scraper",
            "pod/uncharted-mesh-target",
            "-n",
            NAMESPACE,
            "--timeout=180s",
            timeout=200,
        )

        yield
    finally:
        _kubectl(
            "delete",
            "deployment/gateway-mesh-probe",
            "service/gateway-mesh-probe",
            "configmap/gateway-mesh-probe-opa-policy",
            "pod/advisor-mesh-client",
            "pod/vllm-mesh-client",
            "pod/gateway-mesh-client",
            "pod/lula-mesh-client",
            "pod/compliance-bridge-mesh-target",
            "service/compliance-bridge-mesh-probe",
            "pod/unmeshed-gmp-scraper",
            "pod/uncharted-mesh-target",
            "service/uncharted-mesh-target",
            "-n",
            NAMESPACE,
            "--ignore-not-found=true",
            check=False,
        )


def _exec_http_get(
    pod_name: str,
    path: str,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Execute an HTTP GET from inside a meshed client pod to the gateway Service."""
    headers_literal = json.dumps(extra_headers or {})
    script = textwrap.dedent(
        f"""\
        import json, urllib.request, urllib.error
        url = "http://gateway-mesh-probe.{NAMESPACE}.svc.cluster.local:8080{path}"
        req = urllib.request.Request(url, headers={headers_literal})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                print(json.dumps({{"status": resp.status, "body": resp.read().decode("utf-8", "replace")}}))
        except urllib.error.HTTPError as exc:
            print(json.dumps({{"status": exc.code, "body": exc.read().decode("utf-8", "replace")}}))
        """
    )
    res = _kubectl(
        "exec",
        pod_name,
        "-n",
        NAMESPACE,
        "-c",
        "client",
        "--",
        "python",
        "-c",
        script,
    )
    payload = json.loads(res.stdout.strip().splitlines()[-1])
    return int(payload["status"]), str(payload["body"])


def _exec_http_post(
    pod_name: str,
    path: str,
    json_body: dict[str, object],
) -> tuple[int, str]:
    """Execute an HTTP POST from inside a meshed client pod to the gateway Service."""
    body_literal = json.dumps(json.dumps(json_body))
    script = textwrap.dedent(
        f"""\
        import json, urllib.request, urllib.error
        url = "http://gateway-mesh-probe.{NAMESPACE}.svc.cluster.local:8080{path}"
        req = urllib.request.Request(
            url,
            data={body_literal}.encode("utf-8"),
            headers={{"Content-Type": "application/json"}},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                print(json.dumps({{"status": resp.status, "body": resp.read().decode("utf-8", "replace")}}))
        except urllib.error.HTTPError as exc:
            print(json.dumps({{"status": exc.code, "body": exc.read().decode("utf-8", "replace")}}))
        """
    )
    res = _kubectl(
        "exec",
        pod_name,
        "-n",
        NAMESPACE,
        "-c",
        "client",
        "--",
        "python",
        "-c",
        script,
    )
    payload = json.loads(res.stdout.strip().splitlines()[-1])
    return int(payload["status"]), str(payload["body"])


def test_linkerd_manifests_accepted_by_apiserver(linkerd_mesh_fixture) -> None:
    """Verify Linkerd policy resources rendered from infra/modules/gateway/mesh-policy are active."""
    expected_resources = [
        "server.policy.linkerd.io/gateway-http",
        "httproute.policy.linkerd.io/gateway-open",
        "httproute.policy.linkerd.io/gateway-canary",
        "httproute.policy.linkerd.io/gateway-gated",
        "meshtlsauthentication.policy.linkerd.io/gateway-trusted-clients",
        "meshtlsauthentication.policy.linkerd.io/gateway-canary-clients",
        "networkauthentication.policy.linkerd.io/gateway-any-network",
        "authorizationpolicy.policy.linkerd.io/gateway-open",
        "authorizationpolicy.policy.linkerd.io/gateway-canary-trusted",
        "authorizationpolicy.policy.linkerd.io/gateway-canary",
        "authorizationpolicy.policy.linkerd.io/gateway-gated",
    ]
    for resource in expected_resources:
        res = _kubectl("get", resource, "-n", NAMESPACE)
        assert res.returncode == 0


def test_companion_mesh_charts_accepted_by_linkerd_webhook(
    linkerd_mesh_fixture,
) -> None:
    """Verify compliance-bridge and workload-mesh-policy Helm charts pass linkerd-policy-validator webhook."""
    helm_bin = shutil.which("helm")
    assert helm_bin is not None, (
        "helm binary must be installed on PATH to render companion mesh charts"
    )
    suffix = f"{NAMESPACE}.serviceaccount.identity.linkerd.cluster.local"
    cb_chart = REPO_ROOT / "infra" / "modules" / "compliance_bridge" / "mesh-policy"
    cb_rendered = subprocess.run(
        [
            helm_bin,
            "template",
            "compliance-bridge-mesh-policy",
            str(cb_chart),
            "--namespace",
            NAMESPACE,
            "--set-string",
            f"trustedIdentities[0]=cage-gateway-sa.{suffix}",
            "--set-string",
            f"auditorIdentity=cage-lula-auditor-sa.{suffix}",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout
    _kubectl("apply", "--dry-run=server", "-f", "-", input_text=cb_rendered)

    wl_chart = (
        REPO_ROOT / "infra" / "targets" / "gcp-gke" / "charts" / "workload-mesh-policy"
    )
    wl_rendered = subprocess.run(
        [
            helm_bin,
            "template",
            "workload-mesh-policy",
            str(wl_chart),
            "--namespace",
            NAMESPACE,
            "--set-string",
            f"identities.gatewayGrpcClients[0]={ADVISOR_SPIFFE_ID}",
            "--set-string",
            f"identities.modelBackendClients[0]=cage-gateway-sa.{suffix}",
            "--set-string",
            f"identities.clickhouseHttpClients[0]=cage-compliance-bridge-sa.{suffix}",
            "--set-string",
            f"identities.clickhouseTcpClients[0]=langfuse-sa.{suffix}",
            "--set-string",
            f"identities.clickhouseInterserverClients[0]=cage-clickhouse-sa.{suffix}",
            "--set-string",
            f"identities.clickhouseKeeperClients[0]=cage-clickhouse-sa.{suffix}",
            "--set-string",
            f"identities.clickhouseKeeperRaftClients[0]=cage-clickhouse-keeper-sa.{suffix}",
            "--set-string",
            f"identities.langfuseWebClients[0]=cage-gateway-sa.{suffix}",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout
    _kubectl("apply", "--dry-run=server", "-f", "-", input_text=wl_rendered)


def test_trusted_advisor_sa_reaches_gated_and_open_routes(linkerd_mesh_fixture) -> None:
    """Verify cage-advisor-sa is admitted to open, gated, and exact gateway-canary routes on hybrid_server:root_app."""
    status_open, body_open = _exec_http_get("advisor-mesh-client", "/healthz")
    assert status_open == 200
    assert json.loads(body_open)["status"] == "healthy"

    status_gated, body_gated = _exec_http_get(
        "advisor-mesh-client", "/governance/policy-version"
    )
    assert status_gated == 200
    gated_payload = json.loads(body_gated)
    assert gated_payload.get("active_hash")
    assert gated_payload.get("thresholds_digest")

    # Exact HTTPRoute/gateway-canary paths must also admit cage-advisor-sa via
    # AuthorizationPolicy/gateway-canary-trusted (Linkerd selects Exact ahead of
    # PathPrefix "/" and returns an empty-body 403 if trustedIdentities is omitted).
    for exact_path in ("/governance/validate-action", "/governance/policy-precheck"):
        st, body = _exec_http_post("advisor-mesh-client", exact_path, {})
        assert body.strip() != "", (
            f"Linkerd proxy returned empty-body {st} for cage-advisor-sa on {exact_path}"
        )


def test_untrusted_vllm_sa_reaches_open_route_but_denied_on_gated_route(
    linkerd_mesh_fixture,
) -> None:
    """Verify cage-vllm-sa is admitted to /healthz (200) but blocked by Linkerd on gated and canary routes (403)."""
    status_open, body_open = _exec_http_get("vllm-mesh-client", "/healthz")
    assert status_open == 200
    assert json.loads(body_open)["status"] == "healthy"

    status_gated, _ = _exec_http_get("vllm-mesh-client", "/governance/policy-version")
    assert status_gated == 403

    status_canary, body_canary = _exec_http_post(
        "vllm-mesh-client", "/governance/validate-action", {}
    )
    assert status_canary == 403
    assert body_canary == ""


def test_forged_l5d_client_id_header_rejected_and_overwritten_by_linkerd(
    linkerd_mesh_fixture,
) -> None:
    """Verify forged l5d-client-id cannot bypass Linkerd or WorkloadIdentityMiddleware on hybrid_server:root_app."""
    forged_headers = {"l5d-client-id": ADVISOR_SPIFFE_ID}

    status_gated, _ = _exec_http_get(
        "vllm-mesh-client",
        "/governance/policy-version",
        extra_headers=forged_headers,
    )
    assert status_gated == 403

    # Temporarily admit cage-vllm-sa at the Linkerd proxy layer while keeping
    # CAGE_TRUSTED_CLIENT_IDENTITIES restricted to ADVISOR_SPIFFE_ID in
    # hybrid_server:root_app: proves Linkerd overwrites the forged header with
    # VLLM_SPIFFE_ID and WorkloadIdentityMiddleware enforces defense-in-depth.
    widened_policy = render_mesh_policy_chart(
        namespace=NAMESPACE,
        trusted_identities=[ADVISOR_SPIFFE_ID, VLLM_SPIFFE_ID],
    )
    strict_policy = render_mesh_policy_chart(
        namespace=NAMESPACE,
        trusted_identities=[ADVISOR_SPIFFE_ID],
    )
    try:
        _kubectl("apply", "-f", "-", input_text=widened_policy)
        overwritten_verified = False
        for _ in range(15):
            status_mw, body_mw = _exec_http_get(
                "vllm-mesh-client",
                "/governance/policy-version",
                extra_headers=forged_headers,
            )
            assert status_mw == 403
            if "caller workload identity is not authorized" in body_mw:
                overwritten_verified = True
                break
            time.sleep(0.5)
        assert overwritten_verified, (
            "Expected Linkerd inbound proxy to overwrite forged l5d-client-id "
            "and reach WorkloadIdentityMiddleware 403 JSON response."
        )
        gw_logs = _kubectl(
            "logs",
            "deployment/gateway-mesh-probe",
            "-n",
            NAMESPACE,
            "-c",
            "gateway",
            "--tail=100",
        ).stdout
        assert "INGRESS_IDENTITY_REFUSED" in gw_logs
        assert VLLM_SPIFFE_ID in gw_logs
    finally:
        _kubectl("apply", "-f", "-", input_text=strict_policy)


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_port_forward_loopback_forged_l5d_client_id_rejected_by_middleware(
    linkerd_mesh_fixture,
) -> None:
    """Verify kubectl port-forward (loopback peer) sending forged l5d-client-id is rejected with 403 (POAM-2026-167 / F-106)."""
    local_port = _free_local_port()
    pf_proc = subprocess.Popen(
        [
            "kubectl",
            "-n",
            NAMESPACE,
            "port-forward",
            "deployment/gateway-mesh-probe",
            f"{local_port}:8080",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        health_url = f"http://127.0.0.1:{local_port}/healthz"
        assert health_url.startswith(("http://", "https://"))
        ready = False
        for _ in range(30):
            if pf_proc.poll() is not None:
                _, stderr = pf_proc.communicate(timeout=5)
                pytest.fail(f"kubectl port-forward exited early: {stderr}")
            try:
                req = urllib.request.Request(health_url)
                with urllib.request.urlopen(req, timeout=2) as resp:  # nosec B310
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.2)
        assert ready, "kubectl port-forward tunnel did not become ready on /healthz"

        gated_url = f"http://127.0.0.1:{local_port}/governance/policy-version"
        assert gated_url.startswith(("http://", "https://"))
        forged_req = urllib.request.Request(
            gated_url,
            headers={"l5d-client-id": ADVISOR_SPIFFE_ID},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(forged_req, timeout=5)  # nosec B310
        assert exc_info.value.code == 403
        err_body = exc_info.value.read().decode("utf-8", errors="replace")
        assert "Forbidden" in err_body

        gw_logs = _kubectl(
            "logs",
            "deployment/gateway-mesh-probe",
            "-n",
            NAMESPACE,
            "-c",
            "gateway",
            "--tail=100",
        ).stdout
        assert "INGRESS_IDENTITY_NOT_FROM_PROXY" in gw_logs
    finally:
        pf_proc.terminate()
        try:
            pf_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pf_proc.kill()


def _exec_http_url(
    pod_name: str,
    url: str,
    method: str = "GET",
    json_body: dict[str, object] | None = None,
) -> tuple[int, str]:
    """Execute an HTTP request from inside a probe pod to an arbitrary cluster URL."""
    body_arg = (
        f"data={json.dumps(json.dumps(json_body))}.encode('utf-8'), headers={{'Content-Type': 'application/json'}}, "
        if json_body is not None
        else ""
    )
    script = textwrap.dedent(
        f"""\
        import http.client, json, urllib.request, urllib.error
        url = {json.dumps(url)}
        assert url.startswith(("http://", "https://"))
        req = urllib.request.Request(url, {body_arg}method={json.dumps(method)})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                print(json.dumps({{"status": resp.status, "body": resp.read().decode("utf-8", "replace")}}))
        except urllib.error.HTTPError as exc:
            print(json.dumps({{"status": exc.code, "body": exc.read().decode("utf-8", "replace")}}))
        except (urllib.error.URLError, http.client.RemoteDisconnected, ConnectionError) as exc:
            print(json.dumps({{"status": 0, "body": repr(exc)}}))
        """
    )
    res = _kubectl(
        "exec",
        pod_name,
        "-n",
        NAMESPACE,
        "-c",
        "client",
        "--",
        "python",
        "-c",
        script,
    )
    payload = json.loads(res.stdout.strip().splitlines()[-1])
    return int(payload["status"]), str(payload["body"])


def test_metrics_port_9090_enforces_get_metrics_only_and_default_inbound_all_authenticated(
    linkerd_mesh_fixture,
) -> None:
    """Verify :9090 traverses Linkerd Server/gateway-metrics (no skip-inbound-ports) and defaultInboundPolicy=all-authenticated blocks unmeshed callers on uncharted ports."""
    for resource in (
        "server.policy.linkerd.io/gateway-metrics",
        "httproute.policy.linkerd.io/gateway-metrics-scrape",
        "authorizationpolicy.policy.linkerd.io/gateway-metrics-scrape",
        "server.policy.linkerd.io/linkerd-admin",
        "httproute.policy.linkerd.io/linkerd-admin-scrape-and-probes",
        "httproute.policy.linkerd.io/linkerd-admin-loopback-shutdown",
        "networkauthentication.policy.linkerd.io/loopback-network",
    ):
        res = _kubectl("get", resource, "-n", NAMESPACE)
        assert res.returncode == 0

    metrics_base = f"http://gateway-mesh-probe.{NAMESPACE}.svc.cluster.local:9090"

    status, body = _exec_http_url(
        "unmeshed-gmp-scraper",
        f"{metrics_base}/metrics",
        method="GET",
    )
    assert status == 200, f"expected 200 on GET /metrics:9090, got {status}: {body}"
    assert "# HELP" in body
    assert "cage_event_loop_lag_seconds" in body

    # Under skip-inbound-ports=9090, prometheus_client serves metrics for ANY GET path
    # (including /healthz -> 200). With Server/gateway-metrics + HTTPRoute Exact /metrics,
    # Linkerd rejects non-/metrics paths and non-GET methods before reaching the listener.
    non_metrics_status, non_metrics_body = _exec_http_url(
        "unmeshed-gmp-scraper",
        f"{metrics_base}/healthz",
        method="GET",
    )
    assert non_metrics_status in (403, 404), (
        f"expected Linkerd route rejection on GET /healthz:9090, got {non_metrics_status}: {non_metrics_body}"
    )

    post_status, post_body = _exec_http_url(
        "unmeshed-gmp-scraper",
        f"{metrics_base}/metrics",
        method="POST",
    )
    assert post_status in (403, 404, 405), (
        f"expected Linkerd method rejection on POST /metrics:9090, got {post_status}: {post_body}"
    )

    # Port 4191 (Server/linkerd-admin): GET /metrics, /live, /ready allowed;
    # remote POST /shutdown (loopback-only) and uncharted /env.json denied.
    gw_ip_res = _kubectl(
        "get",
        "pods",
        "-l",
        "app=gateway",
        "-n",
        NAMESPACE,
        "-o",
        "jsonpath={.items[0].status.podIP}",
    )
    gw_pod_ip = gw_ip_res.stdout.strip()
    assert gw_pod_ip, "expected non-empty gateway-mesh-probe pod IP"
    admin_base = f"http://{gw_pod_ip}:4191"

    for admin_path in ("/metrics", "/live", "/ready"):
        adm_status, adm_body = _exec_http_url(
            "unmeshed-gmp-scraper",
            f"{admin_base}{admin_path}",
            method="GET",
        )
        assert adm_status == 200, (
            f"expected 200 on GET {admin_path}:4191, got {adm_status}: {adm_body}"
        )

    shutdown_status, shutdown_body = _exec_http_url(
        "unmeshed-gmp-scraper",
        f"{admin_base}/shutdown",
        method="POST",
    )
    assert shutdown_status in (403, 404), (
        f"expected remote POST /shutdown:4191 to be denied, got {shutdown_status}: {shutdown_body}"
    )

    env_status, env_body = _exec_http_url(
        "unmeshed-gmp-scraper",
        f"{admin_base}/env.json",
        method="GET",
    )
    assert env_status in (403, 404), (
        f"expected GET /env.json:4191 to be denied, got {env_status}: {env_body}"
    )

    # Uncharted port 8099 (no Linkerd Server CRD): meshed mTLS caller succeeds under
    # proxy.defaultInboundPolicy=all-authenticated, whereas unmeshed plaintext caller fails.
    uncharted_url = f"http://uncharted-mesh-target.{NAMESPACE}.svc.cluster.local:8099/"
    meshed_status, meshed_body = _exec_http_url(
        "advisor-mesh-client",
        uncharted_url,
        method="GET",
    )
    assert meshed_status == 200, (
        f"expected meshed mTLS caller to pass all-authenticated on uncharted port, got {meshed_status}: {meshed_body}"
    )
    assert meshed_body.strip() == "ok"

    unmeshed_status, unmeshed_body = _exec_http_url(
        "unmeshed-gmp-scraper",
        uncharted_url,
        method="GET",
    )
    assert unmeshed_status in (0, 403), (
        f"expected unmeshed caller to be denied by defaultInboundPolicy=all-authenticated, got {unmeshed_status}: {unmeshed_body}"
    )
    assert unmeshed_body.strip() != "ok"


def test_compliance_bridge_mesh_policy_enforces_per_identity_routes(
    linkerd_mesh_fixture,
) -> None:
    """Verify Linkerd narrows compliance-bridge:3001 per identity and blocks removed PathPrefix:/ routes (POAM-2026-320)."""
    for resource in (
        "server.policy.linkerd.io/compliance-bridge-http",
        "httproute.policy.linkerd.io/compliance-bridge-probe",
        "httproute.policy.linkerd.io/compliance-bridge-internal",
        "httproute.policy.linkerd.io/compliance-bridge-infra-events",
        "authorizationpolicy.policy.linkerd.io/compliance-bridge-probe",
        "authorizationpolicy.policy.linkerd.io/compliance-bridge-internal",
        "authorizationpolicy.policy.linkerd.io/compliance-bridge-infra-events-auditor",
    ):
        assert _kubectl("get", resource, "-n", NAMESPACE).returncode == 0

    legacy_broad_authz = _kubectl(
        "get",
        "authorizationpolicy.policy.linkerd.io/compliance-bridge-infra-events",
        "-n",
        NAMESPACE,
        check=False,
    )
    assert legacy_broad_authz.returncode != 0, (
        "Legacy compliance-bridge-infra-events AuthorizationPolicy for trustedIdentities must not exist"
    )

    cb_base = f"http://compliance-bridge-mesh-probe.{NAMESPACE}.svc.cluster.local:3001"
    removed_routes: tuple[tuple[str, str], ...] = (
        ("GET", "/v1/events/stream"),
        ("GET", "/v1/controls"),
        ("GET", "/v1/evidence/verify"),
        ("GET", "/v1/oscal/assessment-results"),
        ("GET", "/v1/audit/status/a1"),
        ("GET", "/v1/config/cm6"),
        ("GET", "/v1/telemetry/history"),
        ("POST", "/v1/audit/ingest"),
        ("GET", "/v1/defer/pending"),
        ("POST", "/v1/defer/d1/inject"),
        ("POST", "/v1/defer/d1/escalate"),
        ("POST", "/v1/prompts/system-default"),
    )
    lula_routes: tuple[tuple[str, str], ...] = (
        ("POST", "/v1/infra/events"),
        ("GET", "/v1/metrics/A.5.2"),
        ("GET", "/v1/metrics/summary"),
        ("GET", "/v1/compliance/cm6"),
        ("GET", "/v1/aarm/conformance-report"),
    )
    gateway_routes: tuple[tuple[str, str], ...] = (
        ("GET", "/v1/prompts/system-default"),
    )

    identity_matrix: tuple[
        tuple[
            str,
            tuple[tuple[str, str], ...],
            tuple[tuple[str, str], ...],
            tuple[tuple[str, str], ...],
        ],
        ...,
    ] = (
        (
            "gateway-mesh-client",
            (("GET", "/health"), *gateway_routes),
            lula_routes,
            removed_routes,
        ),
        (
            "lula-mesh-client",
            (
                ("GET", "/health"),
                ("POST", "/v1/infra/events"),
                ("GET", "/v1/metrics/A.5.2"),
                ("GET", "/v1/compliance/cm6"),
                ("GET", "/v1/aarm/conformance-report"),
            ),
            gateway_routes,
            removed_routes,
        ),
        (
            "advisor-mesh-client",
            (("GET", "/health"),),
            (*gateway_routes, *lula_routes),
            (("GET", "/v1/evidence/verify"), ("GET", "/v1/oscal/assessment-results")),
        ),
    )

    for pod_name, allowed, forbidden_403, removed in identity_matrix:
        for method, path in allowed:
            body_arg = {"probe": True} if method == "POST" else None
            st, body = _exec_http_url(
                pod_name, f"{cb_base}{path}", method=method, json_body=body_arg
            )
            assert st == 200, (
                f"{pod_name} expected 200 on allowed {method} {path}, got {st}: {body}"
            )
            assert body == f"ok:{method}:{path}"

        for method, path in forbidden_403:
            body_arg = {"probe": True} if method == "POST" else None
            st, body = _exec_http_url(
                pod_name, f"{cb_base}{path}", method=method, json_body=body_arg
            )
            assert st == 403, (
                f"{pod_name} expected 403 on cross-identity {method} {path}, got {st}: {body}"
            )
            assert not body.startswith("ok:")

        for method, path in removed:
            body_arg = {"probe": True} if method == "POST" else None
            st, body = _exec_http_url(
                pod_name, f"{cb_base}{path}", method=method, json_body=body_arg
            )
            assert st in (403, 404), (
                f"{pod_name} expected Linkerd 403/404 on removed {method} {path}, got {st}: {body}"
            )
            assert not body.startswith("ok:")
