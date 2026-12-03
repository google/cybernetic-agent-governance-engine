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

"""Unit tests for POAM-2026-285 Option B scoped live-execution controls."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from scripts import live_execution_provenance as lep
from scripts import verify_binauthz_negative_probe as binauthz_probe
from tests.fixtures.macos_live_guard import (
    assert_macos_live_item_allowed,
    assert_macos_live_session_allowed,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


def _sa_status(
    source: str,
    principal: str,
    *,
    credential_type: str = "impersonated_service_account",
    impersonated: bool = True,
) -> lep.GcpIdentityStatus:
    return lep.GcpIdentityStatus(
        source=source,
        credential_type=credential_type,
        principal=principal,
        is_service_account=True,
        impersonated=impersonated,
        error=None,
    )


def test_rejects_authorized_user_adc_and_personal_gcloud_account() -> None:
    user_adc = lep.GcpIdentityStatus(
        source="adc",
        credential_type="authorized_user",
        principal="operator@hitl-test.internal",
        is_service_account=False,
        impersonated=False,
        error="human OAuth ADC",
    )
    scoped_gcloud = _sa_status(
        "gcloud", "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    )
    with pytest.raises(lep.GcpIdentityGuardError, match="authorized_user"):
        lep.assert_scoped_service_account(
            require_adc=True,
            require_gcloud=True,
            adc_inspector=lambda: user_adc,
            gcloud_inspector=lambda *, environ: scoped_gcloud,
        )

    scoped_adc = _sa_status(
        "adc", "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    )
    user_gcloud = lep.GcpIdentityStatus(
        source="gcloud",
        credential_type="user_account",
        principal="operator@hitl-test.internal",
        is_service_account=False,
        impersonated=False,
        error="personal user account",
    )
    with pytest.raises(lep.GcpIdentityGuardError, match="user_account"):
        lep.assert_scoped_service_account(
            require_adc=True,
            require_gcloud=True,
            adc_inspector=lambda: scoped_adc,
            gcloud_inspector=lambda *, environ: user_gcloud,
        )


@pytest.mark.parametrize(
    "forbidden_sa",
    [
        "sa-cage-deployer@demo-staging.iam.gserviceaccount.com",
        "123456789012-compute@developer.gserviceaccount.com",
        "unapproved-admin@demo-staging.iam.gserviceaccount.com",
    ],
)
def test_rejects_overprivileged_or_unlisted_service_accounts(forbidden_sa: str) -> None:
    bad_adc = _sa_status("adc", forbidden_sa)
    good_gcloud = _sa_status(
        "gcloud", "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    )
    with pytest.raises(lep.GcpIdentityGuardError):
        lep.assert_scoped_service_account(
            require_adc=True,
            require_gcloud=True,
            adc_inspector=lambda: bad_adc,
            gcloud_inspector=lambda *, environ: good_gcloud,
        )


def test_accepts_scoped_verifier_sa_and_builds_unlocked_workstation_disclosure() -> (
    None
):
    verifier_sa = "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    adc = _sa_status("adc", verifier_sa)
    gcloud = _sa_status("gcloud", verifier_sa)

    got_adc, got_gcloud = lep.assert_scoped_service_account(
        require_adc=True,
        require_gcloud=True,
        adc_inspector=lambda: adc,
        gcloud_inspector=lambda *, environ: gcloud,
    )
    provenance = lep.build_live_execution_provenance(
        live_flags=("--run-integration",),
        adc_status=got_adc,
        gcloud_status=got_gcloud,
        platform_name="darwin",
        system_name="Darwin",
        environ={},
    )
    assert provenance["host_posture"] == "unlocked_workstation"
    assert provenance["macos_live_exception_active"] is True
    assert provenance["exception_scope"] == "cluster_or_cloud_live_only"
    assert provenance["poam_reference"] == "POAM-2026-285"
    assert provenance["gcp_adc_principal"] == verifier_sa
    assert provenance["gcloud_effective_principal"] == verifier_sa
    assert provenance["principal_kind"] == "service_account"
    assert provenance["live_flags"] == ["--run-integration"]
    assert "unlocked macOS workstation" in provenance["disclosure"]


def test_inspect_adc_identity_recognizes_authorized_user_vs_impersonated_sa(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import google.auth
    from google.auth import impersonated_credentials
    from google.oauth2 import credentials as oauth2_credentials

    user_creds = oauth2_credentials.Credentials(token="fake-user-token")
    monkeypatch.setattr(google.auth, "default", lambda scopes=None: (user_creds, "p1"))
    user_status = lep.inspect_adc_identity()
    assert user_status.credential_type == "authorized_user"
    assert user_status.is_service_account is False

    imp_creds = impersonated_credentials.Credentials.from_impersonated_service_account_info(
        {
            "type": "impersonated_service_account",
            "service_account_impersonation_url": (
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                "cage-live-verifier@demo-staging.iam.gserviceaccount.com:generateAccessToken"
            ),
            "source_credentials": {
                "type": "authorized_user",
                "client_id": "dummy-client.apps.googleusercontent.com",
                "client_secret": "dummy-secret",
                "refresh_token": "dummy-refresh",
            },
        }
    )
    monkeypatch.setattr(google.auth, "default", lambda scopes=None: (imp_creds, "p1"))
    imp_status = lep.inspect_adc_identity()
    assert imp_status.credential_type == "impersonated_service_account"
    assert imp_status.is_service_account is True
    assert imp_status.impersonated is True
    assert (
        imp_status.principal
        == "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    )


def test_inspect_gcloud_identity_honors_impersonate_env_and_rejects_user_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lep.shutil, "which", lambda _name: "/usr/bin/gcloud")
    monkeypatch.setattr(lep, "_run_gcloud_config", lambda *_a, **_kw: "")

    imp_status = lep.inspect_gcloud_identity(
        environ={
            "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": (
                "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
            )
        }
    )
    assert imp_status.credential_type == "impersonated_service_account"
    assert imp_status.is_service_account is True
    assert (
        imp_status.principal
        == "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    )

    user_status = lep.inspect_gcloud_identity(
        environ={"CLOUDSDK_CORE_ACCOUNT": "operator@hitl-test.internal"}
    )
    assert user_status.credential_type == "user_account"
    assert user_status.is_service_account is False


def test_assert_live_cli_identity_enforces_outside_hermetic_test_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "dummy::test")
    monkeypatch.setenv("CAGE_ENV", "staging")
    monkeypatch.setattr(
        lep,
        "inspect_gcloud_identity",
        lambda *, environ=None: lep.GcpIdentityStatus(
            source="gcloud",
            credential_type="user_account",
            principal="operator@hitl-test.internal",
            is_service_account=False,
            impersonated=False,
            error="personal user principal",
        ),
    )
    with pytest.raises(lep.GcpIdentityGuardError, match="user_account"):
        lep.assert_live_cli_identity_and_provenance(
            live_flags=("--run-integration",),
            require_adc=False,
            require_gcloud=True,
        )


def _fake_pytest_config(options: dict[str, Any]) -> Any:
    return SimpleNamespace(
        getoption=lambda name, default=False: options.get(name, default)
    )


def test_macos_live_guard_blocks_hermetic_service_and_toolchain_runs() -> None:
    env_opted_in = {"CAGE_ALLOW_MACOS_TESTS": "1"}

    with pytest.raises(pytest.UsageError, match="Hermetic \\[unit, local\\]"):
        assert_macos_live_session_allowed(
            _fake_pytest_config({}),
            environ=env_opted_in,
            platform_name="darwin",
        )

    for forbidden_flag in ("--run-service-integration", "--run-toolchain-integration"):
        with pytest.raises(pytest.UsageError, match="prohibited on macOS"):
            assert_macos_live_session_allowed(
                _fake_pytest_config({forbidden_flag: True, "--run-integration": True}),
                environ=env_opted_in,
                platform_name="darwin",
            )

    with pytest.raises(pytest.UsageError, match="explicit opt-in"):
        assert_macos_live_session_allowed(
            _fake_pytest_config({"--run-integration": True}),
            environ={},
            platform_name="darwin",
        )

    assert_macos_live_session_allowed(
        _fake_pytest_config({"--run-integration": True}),
        environ=env_opted_in,
        platform_name="darwin",
    )
    assert_macos_live_session_allowed(
        _fake_pytest_config({"--run-service-integration": True}),
        environ={},
        platform_name="linux",
    )


def test_macos_live_item_guard_refuses_nonlive_markers() -> None:
    def _fake_item(nodeid: str, marker_names: list[str]) -> Any:
        return SimpleNamespace(
            nodeid=nodeid,
            iter_markers=lambda: [SimpleNamespace(name=m) for m in marker_names],
        )

    with pytest.raises(pytest.UsageError, match="disallowed marker"):
        assert_macos_live_item_allowed(
            _fake_item("tests/test_example.py::test_local", ["integration", "local"]),
            platform_name="darwin",
        )

    with pytest.raises(pytest.UsageError, match="disallowed marker"):
        assert_macos_live_item_allowed(
            _fake_item("tests/test_example.py::test_svc", ["service_integration"]),
            platform_name="darwin",
        )

    assert_macos_live_item_allowed(
        _fake_item("tests/test_example.py::test_live", ["integration"]),
        platform_name="darwin",
    )
    assert_macos_live_item_allowed(
        _fake_item("tests/test_example.py::test_local", ["unit", "local"]),
        platform_name="linux",
    )


def test_binauthz_probe_records_unlocked_workstation_provenance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    verifier_sa = "cage-live-verifier@demo-staging.iam.gserviceaccount.com"
    monkeypatch.setenv("CAGE_ENV", "staging")
    monkeypatch.setattr(binauthz_probe.sys, "platform", "darwin")
    monkeypatch.setattr(lep.sys, "platform", "darwin")
    monkeypatch.setattr(lep.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        lep,
        "inspect_gcloud_identity",
        lambda *, environ=None: _sa_status("gcloud", verifier_sa),
    )

    def _fake_run(
        args: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        del kwargs
        if "apply" in args:
            return subprocess.CompletedProcess(
                args=args,
                returncode=1,
                stdout="",
                stderr=(
                    "Error from server (Forbidden): admission webhook "
                    '"imagepolicywebhook.image-policy.k8s.io" denied the request'
                ),
            )
        return subprocess.CompletedProcess(
            args=args, returncode=0, stdout="", stderr=""
        )

    monkeypatch.setattr(binauthz_probe.subprocess, "run", _fake_run)
    out = tmp_path / "probe.json"
    rc = binauthz_probe.main(["--output", str(out)])
    assert rc == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    prov = doc["execution_provenance"]
    assert prov["host_posture"] == "unlocked_workstation"
    assert prov["macos_live_exception_active"] is True
    assert prov["gcloud_effective_principal"] == verifier_sa
