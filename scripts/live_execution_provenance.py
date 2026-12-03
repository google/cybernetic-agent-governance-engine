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

"""Scoped GCP identity enforcement and workstation disclosure for live suites.

Implements the POAM-2026-285 Option B controls:

1. Reject human/personal ``authorized_user`` ADC and non-service-account
   ``gcloud`` identities (plus overly broad ``sa-cage-deployer`` and Compute
   Engine default SAs) so live verification suites never inherit personal
   ``roles/owner`` permissions.
2. Provide deterministic ``execution_provenance`` metadata recording whether a
   live check ran from an unlocked workstation under the scoped live exception
   vs. a CI runner / GCE VM, alongside the resolved service-account identity.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess  # nosec B404  # invokes resolved gcloud CLI binary without shell
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

DARWIN_ALLOWED_LIVE_FLAGS: tuple[str, ...] = (
    "--run-integration",
    "--run-e2e",
    "--run-live-external",
    "--run-partner-integration",
    "--run-chaos",
)

DARWIN_FORBIDDEN_NONLIVE_MARKERS: frozenset[str] = frozenset(
    {"unit", "local", "service_integration", "toolchain_integration"}
)

ALLOWED_LIVE_SCOPED_SA_PREFIXES: tuple[str, ...] = (
    "cage-live-verifier@",
    "cage-partner-harness@",
    "cage-cas-issuer-",
    "cage-compliance-bridge@",
    "cage-alert-verifier@",
)

_FORBIDDEN_DEPLOYER_PREFIX = "sa-cage-deployer@"
_COMPUTE_DEFAULT_SUFFIX = "-compute@developer.gserviceaccount.com"
_GCLOUD_TIMEOUT_S = 10


class GcpIdentityGuardError(RuntimeError):
    """Raised when live execution credentials resolve to a forbidden or user identity."""


@dataclass(frozen=True)
class GcpIdentityStatus:
    """Observed identity metadata for ADC or gcloud CLI."""

    source: str
    credential_type: str
    principal: str | None
    is_service_account: bool
    impersonated: bool = False
    error: str | None = None


def _is_service_account_email(principal: str | None) -> bool:
    if not principal:
        return False
    normalized = principal.strip().lower()
    return normalized.endswith(".iam.gserviceaccount.com") and "@" in normalized


def _is_forbidden_sa(principal: str) -> bool:
    normalized = principal.strip().lower()
    return normalized.startswith(_FORBIDDEN_DEPLOYER_PREFIX) or normalized.endswith(
        _COMPUTE_DEFAULT_SUFFIX
    )


def _matches_allowed_sa(
    principal: str,
    *,
    allowed_sa_prefixes: Sequence[str],
    expected_sa: str | None,
) -> bool:
    normalized = principal.strip().lower()
    if expected_sa:
        return normalized == expected_sa.strip().lower()
    return any(normalized.startswith(prefix.lower()) for prefix in allowed_sa_prefixes)


def inspect_adc_identity() -> GcpIdentityStatus:
    """Inspect active Google Application Default Credentials without mutating state."""
    try:
        import google.auth  # type: ignore[import-untyped]

        creds, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
    except Exception as exc:  # noqa: BLE001
        return GcpIdentityStatus(
            source="adc",
            credential_type="unavailable",
            principal=None,
            is_service_account=False,
            impersonated=False,
            error=f"{type(exc).__name__}: {exc}",
        )

    cls_name = f"{type(creds).__module__}.{type(creds).__name__}"
    if cls_name == "google.oauth2.credentials.Credentials":
        # User OAuth ADC (`gcloud auth application-default login` without
        # `--impersonate-service-account`) carries personal user permissions.
        user_email = getattr(creds, "_quota_project_id", None)
        return GcpIdentityStatus(
            source="adc",
            credential_type="authorized_user",
            principal=(
                str(user_email)
                if isinstance(user_email, str) and "@" in user_email
                else "authorized_user"
            ),
            is_service_account=False,
            impersonated=False,
            error="ADC is human authorized_user credentials without service-account impersonation",
        )

    impersonated = "impersonated_credentials" in cls_name
    principal_attr = getattr(creds, "service_account_email", None) or getattr(
        creds, "signer_email", None
    )
    principal = str(principal_attr).strip() if principal_attr else None
    is_sa = _is_service_account_email(principal)
    if (
        not is_sa
        and (
            "identity_pool" in cls_name
            or "external_account" in cls_name
            or "compute_engine" in cls_name
        )
        and principal not in (None, "", "default")
    ):
        is_sa = _is_service_account_email(principal)

    return GcpIdentityStatus(
        source="adc",
        credential_type=(
            "impersonated_service_account" if impersonated else type(creds).__name__
        ),
        principal=principal,
        is_service_account=is_sa,
        impersonated=impersonated,
        error=None
        if is_sa
        else f"ADC credential {cls_name} did not expose a .iam.gserviceaccount.com principal",
    )


def _run_gcloud_config(gcloud_bin: str, *args: str, environ: Mapping[str, str]) -> str:
    proc = subprocess.run(  # nosec B603  # fixed gcloud argv via shutil.which
        [gcloud_bin, *args],
        capture_output=True,
        text=True,
        timeout=_GCLOUD_TIMEOUT_S,
        check=False,
        env=dict(environ),
    )
    if proc.returncode != 0:
        return ""
    value = proc.stdout.strip()
    return "" if value == "(unset)" else value


def inspect_gcloud_identity(
    *, environ: Mapping[str, str] | None = None
) -> GcpIdentityStatus:
    """Inspect the effective gcloud CLI principal, accounting for impersonation."""
    env = os.environ if environ is None else environ
    gcloud_bin = shutil.which("gcloud")
    if gcloud_bin is None:
        return GcpIdentityStatus(
            source="gcloud",
            credential_type="unavailable",
            principal=None,
            is_service_account=False,
            impersonated=False,
            error="gcloud binary not found on PATH",
        )

    impersonate_sa = env.get("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "").strip()
    if not impersonate_sa:
        impersonate_sa = _run_gcloud_config(
            gcloud_bin,
            "config",
            "get-value",
            "auth/impersonate_service_account",
            environ=env,
        )

    if impersonate_sa:
        is_sa = _is_service_account_email(impersonate_sa)
        return GcpIdentityStatus(
            source="gcloud",
            credential_type="impersonated_service_account",
            principal=impersonate_sa,
            is_service_account=is_sa,
            impersonated=True,
            error=None
            if is_sa
            else f"Impersonated target {impersonate_sa!r} is not a GCP service account",
        )

    active_account = env.get("CLOUDSDK_CORE_ACCOUNT", "").strip() or _run_gcloud_config(
        gcloud_bin, "config", "get-value", "core/account", environ=env
    )
    if not active_account:
        return GcpIdentityStatus(
            source="gcloud",
            credential_type="unconfigured",
            principal=None,
            is_service_account=False,
            impersonated=False,
            error="No active gcloud account or CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT configured",
        )

    is_sa = _is_service_account_email(active_account)
    return GcpIdentityStatus(
        source="gcloud",
        credential_type="service_account" if is_sa else "user_account",
        principal=active_account,
        is_service_account=is_sa,
        impersonated=False,
        error=None
        if is_sa
        else (
            f"Active gcloud account {active_account!r} is a personal/user principal; "
            "configure CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT=<scoped-sa>"
        ),
    )


def _validate_status(
    status: GcpIdentityStatus,
    *,
    allowed_sa_prefixes: Sequence[str],
    expected_sa: str | None,
) -> None:
    if not status.is_service_account or not status.principal:
        raise GcpIdentityGuardError(
            f"[POAM-2026-285] Refusing live verification under non-service-account {status.source} "
            f"identity ({status.credential_type}): {status.error or status.principal!r}."
        )
    if _is_forbidden_sa(status.principal):
        raise GcpIdentityGuardError(
            f"[POAM-2026-285] Refusing live verification under over-privileged deployer/default compute "
            f"SA {status.principal!r}; use a scoped verifier service account."
        )
    if not _matches_allowed_sa(
        status.principal,
        allowed_sa_prefixes=allowed_sa_prefixes,
        expected_sa=expected_sa,
    ):
        allowed_desc = expected_sa or ", ".join(allowed_sa_prefixes)
        raise GcpIdentityGuardError(
            f"[POAM-2026-285] Service account {status.principal!r} ({status.source}) does not match "
            f"allowed scoped verifier identities ({allowed_desc})."
        )


def assert_scoped_service_account(
    *,
    require_adc: bool = True,
    require_gcloud: bool = True,
    allowed_sa_prefixes: Sequence[str] = ALLOWED_LIVE_SCOPED_SA_PREFIXES,
    expected_sa: str | None = None,
    environ: Mapping[str, str] | None = None,
    adc_inspector: Any = None,
    gcloud_inspector: Any = None,
) -> tuple[GcpIdentityStatus | None, GcpIdentityStatus | None]:
    """Fail closed if active ADC or gcloud credentials resolve to a user principal.

    Any channel present and configured must resolve cleanly to an allowed scoped
    service account (never a personal user account or ``sa-cage-deployer``).
    """
    env = os.environ if environ is None else environ
    resolved_expected = (
        expected_sa or env.get("CAGE_EXPECTED_GCP_SA", "").strip() or None
    )
    adc_fn = inspect_adc_identity if adc_inspector is None else adc_inspector
    gcloud_fn = (
        inspect_gcloud_identity if gcloud_inspector is None else gcloud_inspector
    )

    adc_status: GcpIdentityStatus | None = adc_fn() if require_adc else None
    gcloud_status: GcpIdentityStatus | None = (
        gcloud_fn(environ=env) if require_gcloud else None
    )

    if adc_status is not None:
        if (
            adc_status.credential_type not in ("unavailable", "unconfigured")
            or require_adc
        ):
            _validate_status(
                adc_status,
                allowed_sa_prefixes=allowed_sa_prefixes,
                expected_sa=resolved_expected,
            )

    if gcloud_status is not None:
        if (
            gcloud_status.credential_type not in ("unavailable", "unconfigured")
            or require_gcloud
        ):
            _validate_status(
                gcloud_status,
                allowed_sa_prefixes=allowed_sa_prefixes,
                expected_sa=resolved_expected,
            )

    return adc_status, gcloud_status


def build_live_execution_provenance(
    *,
    live_flags: Sequence[str] = (),
    adc_status: GcpIdentityStatus | None = None,
    gcloud_status: GcpIdentityStatus | None = None,
    platform_name: str | None = None,
    system_name: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build explicit host-posture and scoped-identity disclosure metadata."""
    env = os.environ if environ is None else environ
    plat = sys.platform if platform_name is None else platform_name
    sys_name = platform.system() if system_name is None else system_name
    is_macos = plat == "darwin"
    if is_macos:
        host_posture = "unlocked_workstation"
        exception_scope = "cluster_or_cloud_live_only"
        disclosure = (
            "Executed from an unlocked macOS workstation under scoped live-suite exception "
            "(POAM-2026-285 Option B); hermetic [unit, local], service_integration, and "
            "toolchain_integration suites remain locked to vm-gate/CI, and calling credentials "
            "must resolve to a scoped service account."
        )
    elif env.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        host_posture = "ci_runner"
        exception_scope = "none"
        disclosure = "Executed on GitHub Actions CI runner."
    else:
        host_posture = "linux_host"
        exception_scope = "none"
        disclosure = "Executed on non-Darwin Linux host."

    adc_principal = adc_status.principal if adc_status else None
    gcloud_principal = gcloud_status.principal if gcloud_status else None
    principal_kind = (
        "service_account"
        if (adc_status and adc_status.is_service_account)
        or (gcloud_status and gcloud_status.is_service_account)
        else "unknown"
    )
    return {
        "host_os": sys_name,
        "host_platform": plat,
        "host_posture": host_posture,
        "macos_live_exception_active": is_macos,
        "exception_scope": exception_scope,
        "poam_reference": "POAM-2026-285",
        "gcp_adc_principal": adc_principal,
        "gcp_adc_credential_type": adc_status.credential_type if adc_status else None,
        "gcloud_effective_principal": gcloud_principal,
        "gcloud_credential_type": gcloud_status.credential_type
        if gcloud_status
        else None,
        "principal_kind": principal_kind,
        "live_flags": list(live_flags),
        "disclosure": disclosure,
    }


def assert_live_cli_identity_and_provenance(
    *,
    live_flags: Sequence[str],
    require_adc: bool,
    require_gcloud: bool,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Enforce scoped SA identity for live CLIs unless inside hermetic unit test mocks."""
    env = os.environ if environ is None else environ
    in_hermetic_unit = (
        bool(env.get("PYTEST_CURRENT_TEST"))
        and env.get("CAGE_ENV", "").strip().lower() == "test"
    )
    if in_hermetic_unit:
        return build_live_execution_provenance(live_flags=live_flags)

    adc_status, gcloud_status = assert_scoped_service_account(
        require_adc=require_adc,
        require_gcloud=require_gcloud,
        environ=env,
    )
    return build_live_execution_provenance(
        live_flags=live_flags,
        adc_status=adc_status,
        gcloud_status=gcloud_status,
        environ=env,
    )
