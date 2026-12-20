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

"""Programmatic Connect Gateway kubeconfig configurator and impersonation guard.

Remediates POAM-2026-308 for POAM-2026-307 / POAM-2026-285 Option B:

``gcloud container fleet memberships get-credentials`` hardcodes
``--use_application_default_credentials`` in the generated kubeconfig user exec
block while ignoring ``--impersonate-service-account`` and
``auth/impersonate_service_account``. On hosts with human ``authorized_user``
ADC, standalone ``kubectl`` / ``scripts/port_forward_staging.sh`` silently
downgrades to personal ADC credentials; on hosts without ADC,
``gke-gcloud-auth-plugin`` fails trying to reach GCE metadata.

This module:
1. ``configure``: validates the target verifier service account, resolves the
   caller's active ``gcloud`` account, proves impersonated token minting succeeds
   *before* touching the target kubeconfig, runs ``gcloud container fleet
   memberships get-credentials`` inside an isolated ``0600`` staging file,
   strips ``--use_application_default_credentials`` in favor of explicit
   ``--account=<caller>`` + ``--impersonate_service_account=<verifier_sa>``,
   validates the rewritten kubeconfig fail-closed, and atomically writes the
   target kubeconfig.
2. ``verify``: inspects a kubeconfig context and fails closed if any Connect
   Gateway context retains ``--use_application_default_credentials``, lacks valid
   scoped verifier impersonation, omits ``--account``, or falls back to static
   credentials.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess  # nosec B404  # invokes resolved gcloud CLI binary without shell
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from live_execution_provenance import (  # noqa: E402
    ALLOWED_LIVE_SCOPED_SA_PREFIXES,
    _is_forbidden_sa,
    _is_service_account_email,
    _matches_allowed_sa,
)

DEFAULT_CONNECT_GATEWAY_SA_PREFIXES: tuple[str, ...] = ("cage-live-verifier@",)
GATE_W_OPERATOR_SA_PREFIXES: tuple[str, ...] = (
    "cage-live-verifier@",
    "cage-gate-w-operator@",
)
_GCLOUD_TIMEOUT_S = 30


class ConnectGatewayKubeconfigError(RuntimeError):
    """Raised when Connect Gateway impersonation cannot be configured or verified."""


def default_live_verifier_sa(project_id: str) -> str:
    """Return the canonical scoped Connect Gateway verifier SA email for ``project_id``."""
    return f"cage-live-verifier@{project_id}.iam.gserviceaccount.com"


def resolve_kubeconfig_path(
    explicit_path: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the single target kubeconfig path, failing closed on multi-file KUBECONFIG."""
    env = os.environ if environ is None else environ
    raw = (
        explicit_path
        if explicit_path is not None and explicit_path.strip()
        else env.get("KUBECONFIG", "").strip()
    )
    if not raw:
        return Path.home() / ".kube" / "config"
    parts = [part for part in raw.split(os.pathsep) if part.strip()]
    if len(parts) > 1:
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Ambiguous multi-entry KUBECONFIG ({raw!r}); "
            "pass --kubeconfig=<single-path> or set a single KUBECONFIG file."
        )
    return Path(parts[0]).expanduser()


def _validate_target_service_account(
    sa_email: str,
    *,
    allowed_sa_prefixes: Sequence[str] = DEFAULT_CONNECT_GATEWAY_SA_PREFIXES,
    expected_sa: str | None = None,
) -> str:
    normalized = sa_email.strip()
    if not _is_service_account_email(normalized):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Invalid Connect Gateway impersonation target {sa_email!r}; "
            "expected <sa>@<project>.iam.gserviceaccount.com."
        )
    if _is_forbidden_sa(normalized):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Refusing over-privileged Connect Gateway identity {normalized!r}; "
            "use a scoped verifier service account."
        )
    if not _matches_allowed_sa(
        normalized,
        allowed_sa_prefixes=allowed_sa_prefixes,
        expected_sa=expected_sa,
    ):
        allowed_desc = expected_sa or ", ".join(allowed_sa_prefixes)
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Service account {normalized!r} does not match allowed "
            f"Connect Gateway verifier identities ({allowed_desc})."
        )
    return normalized


def is_connect_gateway_server(server_url: str) -> bool:
    """Return True if ``server_url`` targets Google Cloud Fleet Connect Gateway."""
    parsed = urlparse(server_url.strip())
    host = (parsed.hostname or "").lower()
    return (
        parsed.scheme == "https"
        and host.endswith("connectgateway.googleapis.com")
        and "/gkeMemberships/" in parsed.path
    )


def _find_named_entry(entries: Any, name: str, kind: str) -> dict[str, Any]:
    if not isinstance(entries, list):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Malformed kubeconfig '{kind}s' section."
        )
    for item in entries:
        if isinstance(item, dict) and item.get("name") == name:
            return item
    raise ConnectGatewayKubeconfigError(
        f"[POAM-2026-308] Kubeconfig {kind} {name!r} not found."
    )


def _extract_single_flag_value(args: Sequence[str], flag_name: str) -> str | None:
    """Extract a single occurrence of ``--flag=value`` or ``--flag value``."""
    found: str | None = None
    idx = 0
    while idx < len(args):
        token = args[idx]
        if token == flag_name:
            if idx + 1 >= len(args):
                raise ConnectGatewayKubeconfigError(
                    f"[POAM-2026-308] Missing value after {flag_name} in kubeconfig exec args."
                )
            val = args[idx + 1].strip()
            if not val or val.startswith("--"):
                raise ConnectGatewayKubeconfigError(
                    f"[POAM-2026-308] Empty or invalid value after {flag_name} in kubeconfig exec args."
                )
            if found is not None:
                raise ConnectGatewayKubeconfigError(
                    f"[POAM-2026-308] Duplicate {flag_name} flag in kubeconfig exec args."
                )
            found = val
            idx += 2
            continue
        prefix = f"{flag_name}="
        if token.startswith(prefix):
            val = token[len(prefix) :].strip()
            if not val:
                raise ConnectGatewayKubeconfigError(
                    f"[POAM-2026-308] Empty {flag_name}= value in kubeconfig exec args."
                )
            if found is not None:
                raise ConnectGatewayKubeconfigError(
                    f"[POAM-2026-308] Duplicate {flag_name} flag in kubeconfig exec args."
                )
            found = val
        idx += 1
    return found


def validate_connect_gateway_kubeconfig(
    doc: Any,
    *,
    context_name: str | None = None,
    expected_sa: str | None = None,
    allowed_sa_prefixes: Sequence[str] = DEFAULT_CONNECT_GATEWAY_SA_PREFIXES,
    expected_location: str | None = None,
    expected_membership: str | None = None,
    require_connect_gateway: bool = False,
) -> str | None:
    """Fail closed unless a Connect Gateway context enforces scoped impersonation.

    Returns the verified impersonated service account email when the target
    context uses Connect Gateway, or ``None`` for non-Connect-Gateway contexts
    when ``require_connect_gateway`` is False.
    """
    if not isinstance(doc, dict):
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] Kubeconfig payload is not a YAML/JSON mapping."
        )

    target_ctx_name = (
        context_name.strip()
        if context_name and context_name.strip()
        else str(doc.get("current-context") or "").strip()
    )
    if not target_ctx_name:
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] Kubeconfig has no current-context and no --context was supplied."
        )

    ctx_wrapper = _find_named_entry(doc.get("contexts"), target_ctx_name, "context")
    ctx_body = ctx_wrapper.get("context")
    if not isinstance(ctx_body, dict):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Malformed context {target_ctx_name!r} in kubeconfig."
        )

    cluster_name = str(ctx_body.get("cluster") or "").strip()
    user_name = str(ctx_body.get("user") or "").strip()
    if not cluster_name or not user_name:
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Context {target_ctx_name!r} must reference both cluster and user."
        )

    cluster_wrapper = _find_named_entry(doc.get("clusters"), cluster_name, "cluster")
    cluster_body = cluster_wrapper.get("cluster")
    server_url = (
        str(cluster_body.get("server") or "").strip()
        if isinstance(cluster_body, dict)
        else ""
    )

    is_cgw = is_connect_gateway_server(server_url) or target_ctx_name.startswith(
        "connectgateway_"
    )
    if not is_cgw:
        if require_connect_gateway:
            raise ConnectGatewayKubeconfigError(
                f"[POAM-2026-308] Context {target_ctx_name!r} (server={server_url!r}) is not a "
                "Connect Gateway context."
            )
        return None

    if not is_connect_gateway_server(server_url):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway context {target_ctx_name!r} has invalid server URL {server_url!r}."
        )
    if expected_location and f"/locations/{expected_location}/" not in server_url:
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway server {server_url!r} does not match expected location {expected_location!r}."
        )
    if expected_membership and not server_url.rstrip("/").endswith(
        f"/gkeMemberships/{expected_membership}"
    ):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway server {server_url!r} does not match expected membership {expected_membership!r}."
        )

    user_wrapper = _find_named_entry(doc.get("users"), user_name, "user")
    user_body = user_wrapper.get("user")
    if not isinstance(user_body, dict):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Malformed user {user_name!r} in kubeconfig."
        )

    for forbidden_auth_key in (
        "token",
        "tokenFile",
        "client-certificate",
        "client-certificate-data",
        "client-key",
        "client-key-data",
        "username",
        "password",
        "auth-provider",
    ):
        if user_body.get(forbidden_auth_key):
            raise ConnectGatewayKubeconfigError(
                f"[POAM-2026-308] Refusing non-exec Connect Gateway auth field {forbidden_auth_key!r} on user {user_name!r}."
            )

    exec_cfg = user_body.get("exec")
    if not isinstance(exec_cfg, dict):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway user {user_name!r} must use exec authentication."
        )

    exec_cmd = str(exec_cfg.get("command") or "").strip()
    if Path(exec_cmd).name != "gke-gcloud-auth-plugin":
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway user {user_name!r} uses unexpected exec command "
            f"{exec_cmd!r} (expected gke-gcloud-auth-plugin)."
        )

    raw_args = exec_cfg.get("args")
    if not isinstance(raw_args, list) or not all(
        isinstance(arg, str) for arg in raw_args
    ):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway user {user_name!r} exec.args must be a string list."
        )

    for arg in raw_args:
        if arg == "--use_application_default_credentials" or arg.startswith(
            "--use_application_default_credentials="
        ):
            raise ConnectGatewayKubeconfigError(
                f"[POAM-2026-308] Refusing Connect Gateway kubeconfig user {user_name!r}: "
                "exec.args retains --use_application_default_credentials (which bypasses "
                "service-account impersonation). Re-generate via scripts/connect_gateway_kubeconfig.py configure."
            )

    env_list = exec_cfg.get("env")
    if isinstance(env_list, list):
        for entry in env_list:
            if not isinstance(entry, dict):
                continue
            env_name = str(entry.get("name") or "").strip()
            env_val = str(entry.get("value") or "").strip()
            if env_name == "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT" and (
                not env_val or (expected_sa and env_val != expected_sa)
            ):
                raise ConnectGatewayKubeconfigError(
                    f"[POAM-2026-308] Conflicting exec.env CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT={env_val!r} "
                    f"on user {user_name!r}."
                )

    account = _extract_single_flag_value(raw_args, "--account")
    if not account:
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway user {user_name!r} exec.args lacks explicit --account=<caller>."
        )

    impersonate_sa = _extract_single_flag_value(
        raw_args, "--impersonate_service_account"
    )
    if not impersonate_sa:
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Connect Gateway user {user_name!r} exec.args lacks "
            "--impersonate_service_account=<verifier-sa>."
        )

    return _validate_target_service_account(
        impersonate_sa,
        allowed_sa_prefixes=allowed_sa_prefixes,
        expected_sa=expected_sa,
    )


def rewrite_connect_gateway_kubeconfig(
    doc: dict[str, Any],
    *,
    account: str,
    impersonate_sa: str,
    context_name: str | None = None,
    expected_location: str | None = None,
    expected_membership: str | None = None,
    allowed_sa_prefixes: Sequence[str] = DEFAULT_CONNECT_GATEWAY_SA_PREFIXES,
) -> dict[str, Any]:
    """Rewrite a generated Connect Gateway user exec block to enforce impersonation."""
    if not isinstance(doc, dict):
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] Kubeconfig payload is not a YAML/JSON mapping."
        )
    resolved_account = account.strip()
    if not resolved_account:
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] Cannot rewrite Connect Gateway kubeconfig without a non-empty --account."
        )
    validated_sa = _validate_target_service_account(
        impersonate_sa,
        allowed_sa_prefixes=allowed_sa_prefixes,
    )

    target_ctx_name = (
        context_name.strip()
        if context_name and context_name.strip()
        else str(doc.get("current-context") or "").strip()
    )
    ctx_wrapper = _find_named_entry(doc.get("contexts"), target_ctx_name, "context")
    ctx_body = ctx_wrapper.get("context")
    if not isinstance(ctx_body, dict):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Malformed context {target_ctx_name!r} in kubeconfig."
        )
    user_name = str(ctx_body.get("user") or "").strip()
    user_wrapper = _find_named_entry(doc.get("users"), user_name, "user")
    user_body = user_wrapper.get("user")
    if not isinstance(user_body, dict) or not isinstance(user_body.get("exec"), dict):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Expected exec block on user {user_name!r} before rewrite."
        )

    exec_cfg = dict(user_body["exec"])
    exec_cfg["args"] = [
        f"--account={resolved_account}",
        f"--impersonate_service_account={validated_sa}",
    ]
    user_body["exec"] = exec_cfg

    validate_connect_gateway_kubeconfig(
        doc,
        context_name=target_ctx_name,
        expected_sa=validated_sa,
        allowed_sa_prefixes=allowed_sa_prefixes,
        expected_location=expected_location,
        expected_membership=expected_membership,
        require_connect_gateway=True,
    )
    return doc


def _resolve_gcloud_binary(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    gcloud_bin = shutil.which("gcloud", path=env.get("PATH"))
    if not gcloud_bin:
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] gcloud binary not found on PATH."
        )
    return gcloud_bin


def _run_gcloud(
    gcloud_bin: str,
    args: Sequence[str],
    *,
    env: Mapping[str, str],
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603  # fixed gcloud argv via shutil.which
        [gcloud_bin, *args],
        capture_output=True,
        text=True,
        timeout=_GCLOUD_TIMEOUT_S,
        check=False,
        env=dict(env),
    )


def resolve_caller_gcloud_account(
    explicit_account: str | None = None,
    *,
    gcloud_bin: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve the active caller gcloud account or fail closed."""
    env = os.environ if environ is None else environ
    if explicit_account and explicit_account.strip():
        return explicit_account.strip()
    env_account = env.get("CLOUDSDK_CORE_ACCOUNT", "").strip()
    if env_account:
        return env_account
    resolved_gcloud = gcloud_bin or _resolve_gcloud_binary(env)
    proc = _run_gcloud(
        resolved_gcloud,
        ["--quiet", "config", "get-value", "core/account"],
        env=env,
    )
    value = proc.stdout.strip() if proc.returncode == 0 else ""
    if not value or value == "(unset)":
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] No active gcloud core/account found; run 'gcloud auth login' "
            "or pass --account=<principal> before configuring Connect Gateway kubeconfig."
        )
    return value


def verify_impersonation_access_token(
    *,
    account: str,
    impersonate_sa: str,
    gcloud_bin: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> None:
    """Prove ``account`` can mint impersonated tokens for ``impersonate_sa`` (fail closed)."""
    env = os.environ if environ is None else environ
    resolved_gcloud = gcloud_bin or _resolve_gcloud_binary(env)
    proc = _run_gcloud(
        resolved_gcloud,
        [
            "--quiet",
            "auth",
            "print-access-token",
            f"--account={account}",
            f"--impersonate-service-account={impersonate_sa}",
        ],
        env=env,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr or proc.stdout or "").strip()
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Failed to establish service-account impersonation from {account!r} "
            f"to {impersonate_sa!r} (no fallback to default credentials): {detail}"
        )


def _rewrite_and_validate_staged_kubeconfig(
    staged_path: Path,
    *,
    account: str,
    impersonate_sa: str,
    expected_location: str,
    expected_membership: str,
    allowed_sa_prefixes: Sequence[str],
) -> dict[str, Any]:
    """Load staged kubeconfig, rewrite exec args, and fail closed if unrewritten."""
    raw_text = staged_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw_text)
    if not isinstance(doc, dict):
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Staged kubeconfig {staged_path} did not parse as a mapping."
        )
    return rewrite_connect_gateway_kubeconfig(
        doc,
        account=account,
        impersonate_sa=impersonate_sa,
        expected_location=expected_location,
        expected_membership=expected_membership,
        allowed_sa_prefixes=allowed_sa_prefixes,
    )


def configure_connect_gateway_kubeconfig(
    *,
    membership: str,
    location: str,
    project: str,
    impersonate_sa: str | None = None,
    account: str | None = None,
    kubeconfig_path: Path | None = None,
    allowed_sa_prefixes: Sequence[str] = DEFAULT_CONNECT_GATEWAY_SA_PREFIXES,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Configure a Connect Gateway kubeconfig atomically with enforced SA impersonation."""
    env = os.environ if environ is None else environ
    target_membership = membership.strip()
    target_location = location.strip()
    target_project = project.strip()
    if not target_membership or not target_location or not target_project:
        raise ConnectGatewayKubeconfigError(
            "[POAM-2026-308] --membership, --location, and --project are all required."
        )

    target_sa = (
        impersonate_sa
        if impersonate_sa is not None
        else default_live_verifier_sa(target_project)
    )
    validated_sa = _validate_target_service_account(
        target_sa,
        allowed_sa_prefixes=allowed_sa_prefixes,
    )
    resolved_path = resolve_kubeconfig_path(
        str(kubeconfig_path) if kubeconfig_path is not None else None,
        environ=env,
    )
    gcloud_bin = _resolve_gcloud_binary(env)
    caller_account = resolve_caller_gcloud_account(
        account, gcloud_bin=gcloud_bin, environ=env
    )

    # Prove impersonation succeeds before modifying any kubeconfig on disk.
    verify_impersonation_access_token(
        account=caller_account,
        impersonate_sa=validated_sa,
        gcloud_bin=gcloud_bin,
        environ=env,
    )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".cgw-kubeconfig-",
        dir=str(resolved_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        os.close(fd)
        if resolved_path.is_file():
            tmp_path.write_bytes(resolved_path.read_bytes())
            os.chmod(tmp_path, 0o600)

        fetch_env = dict(env)
        fetch_env["KUBECONFIG"] = str(tmp_path)
        fetch_env["CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"] = validated_sa
        fetch_env["CLOUDSDK_CORE_ACCOUNT"] = caller_account
        fetch_proc = _run_gcloud(
            gcloud_bin,
            [
                "container",
                "fleet",
                "memberships",
                "get-credentials",
                target_membership,
                f"--location={target_location}",
                f"--project={target_project}",
            ],
            env=fetch_env,
        )
        if fetch_proc.returncode != 0:
            detail = (fetch_proc.stderr or fetch_proc.stdout or "").strip()
            raise ConnectGatewayKubeconfigError(
                f"[POAM-2026-308] gcloud container fleet memberships get-credentials failed: {detail}"
            )

        rewritten = _rewrite_and_validate_staged_kubeconfig(
            tmp_path,
            account=caller_account,
            impersonate_sa=validated_sa,
            expected_location=target_location,
            expected_membership=target_membership,
            allowed_sa_prefixes=allowed_sa_prefixes,
        )
        # Re-validate after serialization to prove the written artifact fails closed
        # if any rewrite step were bypassed or dropped.
        tmp_path.write_text(
            yaml.safe_dump(rewritten, default_flow_style=False, sort_keys=False),
            encoding="utf-8",
        )
        os.chmod(tmp_path, 0o600)
        reloaded = yaml.safe_load(tmp_path.read_text(encoding="utf-8"))
        validate_connect_gateway_kubeconfig(
            reloaded,
            expected_sa=validated_sa,
            allowed_sa_prefixes=allowed_sa_prefixes,
            expected_location=target_location,
            expected_membership=target_membership,
            require_connect_gateway=True,
        )
        os.replace(tmp_path, resolved_path)
        return resolved_path
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def verify_kubeconfig_file(
    *,
    kubeconfig_path: Path | None = None,
    context_name: str | None = None,
    expected_sa: str | None = None,
    allowed_sa_prefixes: Sequence[str] = DEFAULT_CONNECT_GATEWAY_SA_PREFIXES,
    require_connect_gateway: bool = False,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Load ``kubeconfig_path`` and verify Connect Gateway impersonation."""
    resolved = resolve_kubeconfig_path(
        str(kubeconfig_path) if kubeconfig_path is not None else None,
        environ=environ,
    )
    if not resolved.is_file():
        raise ConnectGatewayKubeconfigError(
            f"[POAM-2026-308] Kubeconfig file {resolved} does not exist."
        )
    doc = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    return validate_connect_gateway_kubeconfig(
        doc,
        context_name=context_name,
        expected_sa=expected_sa,
        allowed_sa_prefixes=allowed_sa_prefixes,
        require_connect_gateway=require_connect_gateway,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Configure or verify Connect Gateway kubeconfigs with enforced verifier impersonation (POAM-2026-308).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    cfg = sub.add_parser(
        "configure",
        help="Fetch Connect Gateway credentials and enforce scoped verifier impersonation in kubeconfig.",
    )
    cfg.add_argument(
        "--membership", required=True, help="Fleet membership ID (e.g. cage-staging)."
    )
    cfg.add_argument(
        "--location",
        required=True,
        help="Fleet membership location (e.g. us-central1).",
    )
    cfg.add_argument("--project", required=True, help="GCP project ID.")
    cfg.add_argument(
        "--impersonate-service-account",
        default=None,
        help="Scoped verifier SA email (defaults to cage-live-verifier@<project>.iam.gserviceaccount.com).",
    )
    cfg.add_argument(
        "--account",
        default=None,
        help="Caller gcloud account (defaults to active CLOUDSDK_CORE_ACCOUNT / core/account).",
    )
    cfg.add_argument(
        "--kubeconfig",
        default=None,
        help="Target kubeconfig path (defaults to $KUBECONFIG or ~/.kube/config).",
    )
    cfg.add_argument(
        "--allow-any-scoped-verifier-prefix",
        action="store_true",
        help="Allow any prefix in ALLOWED_LIVE_SCOPED_SA_PREFIXES (default restricts to cage-live-verifier@).",
    )
    cfg.add_argument(
        "--allow-gate-w-operator",
        action="store_true",
        help="Allow cage-gate-w-operator@ alongside cage-live-verifier@ for isolated Gate W operator kubeconfigs.",
    )

    ver = sub.add_parser(
        "verify",
        help="Verify a Connect Gateway kubeconfig context enforces impersonation without --use_application_default_credentials.",
    )
    ver.add_argument("--kubeconfig", default=None, help="Kubeconfig path to inspect.")
    ver.add_argument(
        "--context", default=None, help="Context name (defaults to current-context)."
    )
    ver.add_argument(
        "--expected-sa",
        default=None,
        help="Required impersonated service account email.",
    )
    ver.add_argument(
        "--require-connect-gateway",
        action="store_true",
        help="Fail if the selected context is not a Connect Gateway context.",
    )
    ver.add_argument(
        "--allow-any-scoped-verifier-prefix",
        action="store_true",
        help="Allow any prefix in ALLOWED_LIVE_SCOPED_SA_PREFIXES (default restricts to cage-live-verifier@).",
    )
    ver.add_argument(
        "--allow-gate-w-operator",
        action="store_true",
        help="Allow cage-gate-w-operator@ alongside cage-live-verifier@ when verifying isolated operator kubeconfigs.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.allow_any_scoped_verifier_prefix:
        allowed_prefixes = ALLOWED_LIVE_SCOPED_SA_PREFIXES
    elif getattr(args, "allow_gate_w_operator", False):
        allowed_prefixes = GATE_W_OPERATOR_SA_PREFIXES
    else:
        allowed_prefixes = DEFAULT_CONNECT_GATEWAY_SA_PREFIXES
    try:
        if args.command == "configure":
            written = configure_connect_gateway_kubeconfig(
                membership=args.membership,
                location=args.location,
                project=args.project,
                impersonate_sa=args.impersonate_service_account,
                account=args.account,
                kubeconfig_path=Path(args.kubeconfig) if args.kubeconfig else None,
                allowed_sa_prefixes=allowed_prefixes,
            )
            sa = args.impersonate_service_account or default_live_verifier_sa(
                args.project.strip()
            )
            print(
                f"✅ Configured Connect Gateway kubeconfig at {written} with enforced "
                f"impersonation ({sa}, no --use_application_default_credentials)."
            )
            return 0
        if args.command == "verify":
            verified_sa = verify_kubeconfig_file(
                kubeconfig_path=Path(args.kubeconfig) if args.kubeconfig else None,
                context_name=args.context,
                expected_sa=args.expected_sa,
                allowed_sa_prefixes=allowed_prefixes,
                require_connect_gateway=args.require_connect_gateway,
            )
            if verified_sa:
                print(
                    f"✅ Verified Connect Gateway kubeconfig impersonation ({verified_sa})."
                )
            else:
                print("INFO: Active context is not a Connect Gateway context.")
            return 0
    except ConnectGatewayKubeconfigError as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
