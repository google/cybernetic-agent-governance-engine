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
"""POAM-2026-308 regression and planted-defect guards for Connect Gateway kubeconfigs."""

from __future__ import annotations

import copy
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import connect_gateway_kubeconfig as cgw  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.local]

WRAPPER_SCRIPT = SCRIPTS_DIR / "connect_gateway_kubeconfig.py"
PORT_FORWARD_STAGING_SCRIPT = SCRIPTS_DIR / "port_forward_staging.sh"
PROJECT_ID = "demo-staging-proj"
VERIFIER_SA = f"cage-live-verifier@{PROJECT_ID}.iam.gserviceaccount.com"
CTX_NAME = f"connectgateway_{PROJECT_ID}_us-central1_cage-staging"
CGW_SERVER = (
    "https://us-central1-connectgateway.googleapis.com/"
    "v1/projects/123456789012/locations/us-central1/gkeMemberships/cage-staging"
)


def _raw_get_credentials_doc(
    *,
    context_name: str = CTX_NAME,
    args: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": context_name,
        "clusters": [
            {
                "name": context_name,
                "cluster": {"server": CGW_SERVER},
            }
        ],
        "contexts": [
            {
                "name": context_name,
                "context": {"cluster": context_name, "user": context_name},
            }
        ],
        "users": [
            {
                "name": context_name,
                "user": {
                    "exec": {
                        "apiVersion": "client.authentication.k8s.io/v1beta1",
                        "command": "gke-gcloud-auth-plugin",
                        "args": (
                            ["--use_application_default_credentials"]
                            if args is None
                            else args
                        ),
                        "provideClusterInfo": True,
                    }
                },
            }
        ],
    }


def _write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _install_gcloud_stub(
    bin_dir: Path,
    log_file: Path,
    *,
    core_account: str = "operator@hitl-test.internal",
    token_rc: int = 0,
    get_creds_rc: int = 0,
) -> None:
    _write_executable(
        bin_dir / "gcloud",
        f"""#!/usr/bin/env python3
import os
import sys
from pathlib import Path
import yaml

args = sys.argv[1:]
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write("gcloud " + " ".join(args) + " | IMPERSONATE=" + os.environ.get("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "none") + "\\n")

joined = " ".join(args)
if "config get-value core/account" in joined:
    if {core_account!r}:
        print({core_account!r})
        sys.exit(0)
    print("(unset)")
    sys.exit(0)

if "auth print-access-token" in joined:
    if {token_rc} != 0:
        print("PERMISSION_DENIED: cannot impersonate", file=sys.stderr)
        sys.exit({token_rc})
    print("fake-impersonated-access-token")
    sys.exit(0)

if "container fleet memberships get-credentials" in joined:
    if {get_creds_rc} != 0:
        print("get-credentials failed", file=sys.stderr)
        sys.exit({get_creds_rc})
    kc = Path(os.environ.get("KUBECONFIG", str(Path.home() / ".kube" / "config")))
    existing = yaml.safe_load(kc.read_text(encoding="utf-8")) if kc.is_file() and kc.read_text(encoding="utf-8").strip() else {{}}
    if not isinstance(existing, dict):
        existing = {{}}
    clusters = [c for c in existing.get("clusters", []) if c.get("name") != {CTX_NAME!r}]
    contexts = [c for c in existing.get("contexts", []) if c.get("name") != {CTX_NAME!r}]
    users = [u for u in existing.get("users", []) if u.get("name") != {CTX_NAME!r}]
    raw = {json.dumps(_raw_get_credentials_doc())!r}
    import json as _json
    raw_doc = _json.loads(raw)
    existing["apiVersion"] = "v1"
    existing["kind"] = "Config"
    existing["current-context"] = raw_doc["current-context"]
    existing["clusters"] = clusters + raw_doc["clusters"]
    existing["contexts"] = contexts + raw_doc["contexts"]
    existing["users"] = users + raw_doc["users"]
    kc.parent.mkdir(parents=True, exist_ok=True)
    kc.write_text(yaml.safe_dump(existing, sort_keys=False), encoding="utf-8")
    sys.exit(0)

sys.exit(0)
""",
    )


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--use_application_default_credentials"],
        ["--use_application_default_credentials=true"],
        [
            "--use_application_default_credentials=false",
            "--account=operator@hitl-test.internal",
            f"--impersonate_service_account={VERIFIER_SA}",
        ],
        [],
        ["--account=operator@hitl-test.internal"],
        [f"--impersonate_service_account={VERIFIER_SA}"],
        [
            "--account=operator@hitl-test.internal",
            "--impersonate_service_account=operator@hitl-test.internal",
        ],
        [
            "--account=operator@hitl-test.internal",
            f"--impersonate_service_account=sa-cage-deployer@{PROJECT_ID}.iam.gserviceaccount.com",
        ],
        [
            "--account=operator@hitl-test.internal",
            "--impersonate_service_account=123456789012-compute@developer.gserviceaccount.com",
        ],
        [
            "--account=operator@hitl-test.internal",
            f"--impersonate_service_account=cage-partner-harness@{PROJECT_ID}.iam.gserviceaccount.com",
        ],
        [
            "--account=operator@hitl-test.internal",
            f"--impersonate_service_account={VERIFIER_SA}",
            f"--impersonate_service_account=other@{PROJECT_ID}.iam.gserviceaccount.com",
        ],
    ],
)
def test_validate_rejects_unimpersonated_or_adc_or_wrong_sa_args(
    bad_args: list[str],
) -> None:
    doc = _raw_get_credentials_doc(args=bad_args)
    with pytest.raises(cgw.ConnectGatewayKubeconfigError):
        cgw.validate_connect_gateway_kubeconfig(doc, require_connect_gateway=True)


def test_validate_rejects_static_token_and_wrong_exec_command() -> None:
    static_doc = _raw_get_credentials_doc(
        args=[
            "--account=operator@hitl-test.internal",
            f"--impersonate_service_account={VERIFIER_SA}",
        ]
    )
    static_doc["users"][0]["user"]["token"] = "raw-bearer-token"
    with pytest.raises(cgw.ConnectGatewayKubeconfigError):
        cgw.validate_connect_gateway_kubeconfig(
            static_doc, require_connect_gateway=True
        )

    wrong_cmd_doc = _raw_get_credentials_doc(
        args=[
            "--account=operator@hitl-test.internal",
            f"--impersonate_service_account={VERIFIER_SA}",
        ]
    )
    wrong_cmd_doc["users"][0]["user"]["exec"]["command"] = "oidc-login"
    with pytest.raises(cgw.ConnectGatewayKubeconfigError):
        cgw.validate_connect_gateway_kubeconfig(
            wrong_cmd_doc, require_connect_gateway=True
        )


@pytest.mark.allow_hermetic_gcloud
def test_configure_rewrites_adc_args_preserves_other_contexts_and_sets_0600(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "calls.log"
    kubeconfig = tmp_path / "kubeconfig.yaml"
    kubeconfig.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "v1",
                "kind": "Config",
                "current-context": "kind-local",
                "clusters": [
                    {
                        "name": "kind-local",
                        "cluster": {"server": "https://127.0.0.1:6443"},
                    }
                ],
                "contexts": [
                    {
                        "name": "kind-local",
                        "context": {"cluster": "kind-local", "user": "kind-local"},
                    }
                ],
                "users": [{"name": "kind-local", "user": {"token": "local-dev-only"}}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    _install_gcloud_stub(bin_dir, log_file)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "KUBECONFIG": str(kubeconfig),
    }
    env.pop("CLOUDSDK_CORE_ACCOUNT", None)
    env.pop("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", None)

    written = cgw.configure_connect_gateway_kubeconfig(
        membership="cage-staging",
        location="us-central1",
        project=PROJECT_ID,
        environ=env,
    )
    assert written == kubeconfig
    assert stat.S_IMODE(kubeconfig.stat().st_mode) == 0o600

    saved = yaml.safe_load(kubeconfig.read_text(encoding="utf-8"))
    assert saved["current-context"] == CTX_NAME
    assert any(c["name"] == "kind-local" for c in saved["contexts"])

    cgw_user = next(u for u in saved["users"] if u["name"] == CTX_NAME)
    exec_args = cgw_user["user"]["exec"]["args"]
    assert "--use_application_default_credentials" not in " ".join(exec_args)
    assert exec_args == [
        "--account=operator@hitl-test.internal",
        f"--impersonate_service_account={VERIFIER_SA}",
    ]
    assert (
        cgw.verify_kubeconfig_file(
            kubeconfig_path=kubeconfig,
            require_connect_gateway=True,
        )
        == VERIFIER_SA
    )


@pytest.mark.allow_hermetic_gcloud
def test_configure_fails_closed_on_missing_account_or_denied_impersonation_without_fallback(
    tmp_path: Path,
) -> None:
    # Even if a human authorized_user ADC JSON exists on disk, missing core/account
    # or denied impersonation MUST fail closed and keep the existing kubeconfig intact.
    adc_file = tmp_path / "adc.json"
    adc_file.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "fake",
                "client_secret": "fake",
                "refresh_token": "fake",
            }
        ),
        encoding="utf-8",
    )
    kubeconfig = tmp_path / "kubeconfig.yaml"
    sentinel = "apiVersion: v1\nkind: Config\ncontexts: []\n"
    kubeconfig.write_text(sentinel, encoding="utf-8")

    # 1. Missing caller core/account -> fail closed without falling back to ADC.
    bin_missing = tmp_path / "bin_missing"
    _install_gcloud_stub(bin_missing, tmp_path / "missing.log", core_account="")
    env_missing = {
        **os.environ,
        "PATH": f"{bin_missing}:{os.environ.get('PATH', '')}",
        "GOOGLE_APPLICATION_CREDENTIALS": str(adc_file),
    }
    env_missing.pop("CLOUDSDK_CORE_ACCOUNT", None)
    with pytest.raises(cgw.ConnectGatewayKubeconfigError, match="core/account"):
        cgw.configure_connect_gateway_kubeconfig(
            membership="cage-staging",
            location="us-central1",
            project=PROJECT_ID,
            kubeconfig_path=kubeconfig,
            environ=env_missing,
        )
    assert kubeconfig.read_text(encoding="utf-8") == sentinel

    # 2. Denied impersonated token minting -> fail closed and keep kubeconfig untouched.
    bin_denied = tmp_path / "bin_denied"
    denied_log = tmp_path / "denied.log"
    _install_gcloud_stub(bin_denied, denied_log, token_rc=1)
    env_denied = {
        **os.environ,
        "PATH": f"{bin_denied}:{os.environ.get('PATH', '')}",
        "GOOGLE_APPLICATION_CREDENTIALS": str(adc_file),
    }
    env_denied.pop("CLOUDSDK_CORE_ACCOUNT", None)
    with pytest.raises(cgw.ConnectGatewayKubeconfigError, match="Failed to establish"):
        cgw.configure_connect_gateway_kubeconfig(
            membership="cage-staging",
            location="us-central1",
            project=PROJECT_ID,
            kubeconfig_path=kubeconfig,
            environ=env_denied,
        )
    assert kubeconfig.read_text(encoding="utf-8") == sentinel
    assert "get-credentials" not in denied_log.read_text(encoding="utf-8")

    # 3. Explicit empty --impersonate-service-account="" -> fail closed.
    bin_ok = tmp_path / "bin_ok"
    _install_gcloud_stub(bin_ok, tmp_path / "ok.log")
    with pytest.raises(
        cgw.ConnectGatewayKubeconfigError, match="Invalid Connect Gateway"
    ):
        cgw.configure_connect_gateway_kubeconfig(
            membership="cage-staging",
            location="us-central1",
            project=PROJECT_ID,
            impersonate_sa="",
            kubeconfig_path=kubeconfig,
            environ={
                **os.environ,
                "PATH": f"{bin_ok}:{os.environ.get('PATH', '')}",
            },
        )


@pytest.mark.allow_hermetic_gcloud
def test_planted_defect_raw_kubeconfig_without_impersonation_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Planted-defect test: skipping the exec-args rewrite must still be rejected fail-closed."""
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "calls.log"
    kubeconfig = tmp_path / "kubeconfig.yaml"
    sentinel = "apiVersion: v1\nkind: Config\ncontexts: []\n"
    kubeconfig.write_text(sentinel, encoding="utf-8")
    _install_gcloud_stub(bin_dir, log_file)

    def _planted_no_rewrite(staged_path: Path, **_kwargs: Any) -> dict[str, Any]:
        # Simulate defect where rewrite step is skipped and raw --use_application_default_credentials survives.
        return copy.deepcopy(yaml.safe_load(staged_path.read_text(encoding="utf-8")))

    monkeypatch.setattr(
        cgw, "_rewrite_and_validate_staged_kubeconfig", _planted_no_rewrite
    )
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
    }
    env.pop("CLOUDSDK_CORE_ACCOUNT", None)

    with pytest.raises(
        cgw.ConnectGatewayKubeconfigError,
        match="--use_application_default_credentials",
    ):
        cgw.configure_connect_gateway_kubeconfig(
            membership="cage-staging",
            location="us-central1",
            project=PROJECT_ID,
            kubeconfig_path=kubeconfig,
            environ=env,
        )
    # Target kubeconfig on disk must remain unpolluted by the defective staged output.
    assert kubeconfig.read_text(encoding="utf-8") == sentinel

    # Also prove the standalone verify CLI rejects a raw get-credentials kubeconfig file.
    raw_kc = tmp_path / "raw_get_credentials.yaml"
    raw_kc.write_text(
        yaml.safe_dump(_raw_get_credentials_doc(), sort_keys=False),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(WRAPPER_SCRIPT),
            "verify",
            f"--kubeconfig={raw_kc}",
            "--require-connect-gateway",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "POAM-2026-308" in proc.stderr
    assert "--use_application_default_credentials" in proc.stderr


def _install_kubectl_and_nc_stubs(
    bin_dir: Path,
    log_file: Path,
    *,
    current_context: str = CTX_NAME,
    cluster_server: str = CGW_SERVER,
) -> None:
    _write_executable(
        bin_dir / "kubectl",
        f"""#!/usr/bin/env bash
echo "kubectl $*" >> "{log_file}"
if [[ "$*" == "config current-context" ]]; then
  echo "{current_context}"
  exit 0
fi
if [[ "$*" == *"config view --minify"* ]]; then
  echo "{cluster_server}"
  exit 0
fi
if [[ "$*" == *"get svc"* ]]; then
  echo "gateway langfuse-web"
  exit 0
fi
if [[ "$*" == *"get endpointslice"* ]]; then
  echo '{{"items":[{{"endpoints":[{{"addresses":["10.0.0.1"]}}]}}]}}'
  exit 0
fi
exit 0
""",
    )
    _write_executable(
        bin_dir / "nc",
        """#!/usr/bin/env bash
exit 0
""",
    )


@pytest.mark.allow_hermetic_gcloud
def test_port_forward_staging_rejects_raw_get_credentials_even_with_adc_and_accepts_wrapped_config(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "pf_calls.log"
    _install_gcloud_stub(bin_dir, log_file)
    _install_kubectl_and_nc_stubs(bin_dir, log_file)

    # Even with a personal authorized_user ADC JSON present (laptop scenario),
    # raw get-credentials kubeconfig must be rejected before running kubectl tunnels.
    adc_file = tmp_path / "adc.json"
    adc_file.write_text(
        json.dumps({"type": "authorized_user", "refresh_token": "personal-adc"}),
        encoding="utf-8",
    )
    kubeconfig = tmp_path / "kubeconfig.yaml"
    kubeconfig.write_text(
        yaml.safe_dump(_raw_get_credentials_doc(), sort_keys=False),
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "KUBECONFIG": str(kubeconfig),
        "GOOGLE_APPLICATION_CREDENTIALS": str(adc_file),
    }

    bad_status = subprocess.run(
        ["bash", str(PORT_FORWARD_STAGING_SCRIPT), "--status"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_status.returncode != 0
    assert "POAM-2026-308" in bad_status.stderr

    # Renamed alias targeting connectgateway.googleapis.com must still be rejected.
    alias_kc = tmp_path / "alias_kubeconfig.yaml"
    alias_kc.write_text(
        yaml.safe_dump(
            _raw_get_credentials_doc(context_name="my-staging-alias"),
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    alias_bin = tmp_path / "alias_bin"
    alias_log = tmp_path / "alias_calls.log"
    _install_kubectl_and_nc_stubs(
        alias_bin, alias_log, current_context="my-staging-alias"
    )
    bad_alias = subprocess.run(
        ["bash", str(PORT_FORWARD_STAGING_SCRIPT), "--status"],
        env={
            **env,
            "PATH": f"{alias_bin}:{os.environ.get('PATH', '')}",
            "KUBECONFIG": str(alias_kc),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_alias.returncode != 0
    assert "POAM-2026-308" in bad_alias.stderr

    # After configuring through connect_gateway_kubeconfig.py, port_forward_staging.sh passes.
    cfg_proc = subprocess.run(
        [
            sys.executable,
            str(WRAPPER_SCRIPT),
            "configure",
            "--membership=cage-staging",
            "--location=us-central1",
            f"--project={PROJECT_ID}",
            f"--impersonate-service-account={VERIFIER_SA}",
            f"--kubeconfig={kubeconfig}",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_proc.returncode == 0, cfg_proc.stderr

    good_status = subprocess.run(
        ["bash", str(PORT_FORWARD_STAGING_SCRIPT), "--status"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert good_status.returncode == 0, good_status.stderr
    assert "localhost:8080 reachable" in good_status.stdout


@pytest.mark.allow_hermetic_gcloud
def test_gate_w_operator_sa_rejected_by_default_and_accepted_with_explicit_flag(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "gcloud_calls.log"
    kubeconfig = tmp_path / "op_kubeconfig.yaml"
    _install_gcloud_stub(bin_dir, log_file)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "KUBECONFIG": str(kubeconfig),
    }
    env.pop("CLOUDSDK_CORE_ACCOUNT", None)
    env.pop("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", None)
    operator_sa = f"cage-gate-w-operator@{PROJECT_ID}.iam.gserviceaccount.com"

    # Default allowlist must refuse cage-gate-w-operator (least privilege for live verifier).
    with pytest.raises(
        cgw.ConnectGatewayKubeconfigError,
        match="does not match allowed Connect Gateway verifier identities",
    ):
        cgw.configure_connect_gateway_kubeconfig(
            membership="cage-staging",
            location="us-central1",
            project=PROJECT_ID,
            impersonate_sa=operator_sa,
            kubeconfig_path=kubeconfig,
            environ=env,
        )

    # Opt-in --allow-gate-w-operator permits configuring & verifying the operator kubeconfig.
    cfg_op = subprocess.run(
        [
            sys.executable,
            str(WRAPPER_SCRIPT),
            "configure",
            "--membership=cage-staging",
            "--location=us-central1",
            f"--project={PROJECT_ID}",
            f"--impersonate-service-account={operator_sa}",
            "--allow-gate-w-operator",
            f"--kubeconfig={kubeconfig}",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_op.returncode == 0, cfg_op.stderr

    # Default verify must fail closed without --allow-gate-w-operator.
    verify_default = subprocess.run(
        [
            sys.executable,
            str(WRAPPER_SCRIPT),
            "verify",
            f"--kubeconfig={kubeconfig}",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_default.returncode != 0

    verify_op = subprocess.run(
        [
            sys.executable,
            str(WRAPPER_SCRIPT),
            "verify",
            "--allow-gate-w-operator",
            f"--kubeconfig={kubeconfig}",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_op.returncode == 0, verify_op.stderr
    assert operator_sa in verify_op.stdout


# Regression coverage binding: POAM-2026-307, POAM-2026-308, POAM-2026-285
