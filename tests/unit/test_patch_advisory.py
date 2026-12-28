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

"""Unit tests for ``scripts/patch_advisory.py``."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "patch_advisory.py"

_spec = importlib.util.spec_from_file_location("patch_advisory", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
mod = importlib.util.module_from_spec(_spec)
sys.modules["patch_advisory"] = mod
_spec.loader.exec_module(mod)


def _advisory(
    *,
    state: str = "draft",
    credit_state: str | None = "accepted",
    patched_versions: str | None = "",
    vulnerable_range: str = ">= 3.2.0, <= 4.1.3",
) -> dict[str, Any]:
    credits_detailed = (
        [
            {
                "state": credit_state,
                "type": "reporter",
                "user": {"login": "Icon369"},
            }
        ]
        if credit_state is not None
        else []
    )
    credits = [{"login": "Icon369", "type": "reporter"}] if credit_state else []
    return {
        "ghsa_id": "GHSA-3m8h-v8pc-2g7q",
        "state": state,
        "severity": "medium",
        "summary": "Outbound PII scrub gap",
        "description": "Concrete mitigation: upgrade to 4.1.4.",
        "cvss_severities": {
            "cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
        },
        "cwes": [{"cwe_id": "CWE-359", "name": "Privacy Violation"}],
        "credits": credits,
        "credits_detailed": credits_detailed,
        "vulnerabilities": [
            {
                "package": {
                    "ecosystem": "other",
                    "name": "cybernetic-agent-governance-engine",
                },
                "vulnerable_version_range": vulnerable_range,
                "patched_versions": patched_versions,
            }
        ],
    }


def test_refuses_credits_when_accepted_or_pending_credit_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Passing 'credits' once credits_detailed exists must fail closed before PATCH."""
    monkeypatch.setenv("GH_TOKEN", "test-token")
    calls: list[str] = []

    def fake_api(
        method: str,
        path: str,
        *,
        payload: Any = None,
        token: str = "",
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        calls.append(method)
        return _advisory(credit_state="accepted")

    with patch.object(mod, "_api_request", side_effect=fake_api):
        with pytest.raises(mod.AdvisoryPatchError, match="reset accepted credit"):
            mod.patch_advisory(
                "GHSA-3m8h-v8pc-2g7q",
                {
                    "state": "published",
                    "credits": [{"login": "Icon369", "type": "reporter"}],
                },
                allow_initial_credits=True,
            )

    assert calls == ["GET"]


def test_allows_initial_credits_only_when_empty_and_opted_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Initial credits require empty credits_detailed plus explicit allow_initial_credits."""
    monkeypatch.setenv("GH_TOKEN", "test-token")
    before = _advisory(credit_state=None)
    after = _advisory(credit_state="pending")

    with patch.object(mod, "_api_request", side_effect=[before, {}, after]):
        with pytest.raises(mod.AdvisoryPatchError, match="--allow-initial-credits"):
            mod.validate_patch_payload(
                {"credits": [{"login": "Icon369", "type": "reporter"}]},
                before,
                allow_initial_credits=False,
            )

    with patch.object(mod, "_api_request", side_effect=[before, {}, after]) as mock_api:
        res = mod.patch_advisory(
            "GHSA-3m8h-v8pc-2g7q",
            {"credits": [{"login": "Icon369", "type": "reporter"}]},
            allow_initial_credits=True,
        )

    assert mock_api.call_count == 3
    assert res["after_credits"] == [["Icon369", "reporter", "pending"]]


def test_dry_run_skips_patch_and_validates_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--dry-run issues only GET and never sends PATCH."""
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    methods: list[str] = []

    def fake_api(
        method: str,
        path: str,
        *,
        payload: Any = None,
        token: str = "",
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        methods.append(method)
        return _advisory(credit_state="pending")

    with patch.object(mod, "_api_request", side_effect=fake_api):
        res = mod.patch_advisory(
            "GHSA-3m8h-v8pc-2g7q",
            {"state": "published", "severity": "high"},
            dry_run=True,
        )

    assert methods == ["GET"]
    assert res["dry_run"] is True
    assert res["payload"] == {"state": "published", "severity": "high"}


def test_rejects_html_comment_templates_and_unallowlisted_fields() -> None:
    """Published descriptions cannot contain '<!--' templates and unknown keys fail."""
    current = _advisory(state="draft", credit_state="accepted")
    with pytest.raises(mod.AdvisoryPatchError, match="Unsupported advisory PATCH"):
        mod.validate_patch_payload({"unknown_key": "x"}, current)

    with pytest.raises(mod.AdvisoryPatchError, match="HTML template comments"):
        mod.validate_patch_payload(
            {"state": "published", "description": "Hello <!-- template --> world"},
            current,
        )

    with pytest.raises(
        mod.AdvisoryPatchError,
        match="Cannot set both 'severity' and 'cvss_vector_string'",
    ):
        mod.validate_patch_payload(
            {
                "severity": "medium",
                "cvss_vector_string": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
            },
            current,
        )


def test_patch_verifies_readback_and_detects_credit_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Post-PATCH GET detects if accepted credit regressed or requested field failed to apply."""
    monkeypatch.setenv("GH_TOKEN", "test-token")
    before = _advisory(credit_state="accepted")
    bad_after = _advisory(state="published", credit_state="pending")

    with patch.object(mod, "_api_request", side_effect=[before, {}, bad_after]):
        with pytest.raises(mod.AdvisoryPatchError, match="Credit read-back mismatch"):
            mod.patch_advisory(
                "GHSA-3m8h-v8pc-2g7q",
                {"state": "published"},
            )

    good_after = _advisory(
        state="published",
        credit_state="accepted",
        patched_versions="4.1.4",
        vulnerable_range="<= 4.1.3",
    )
    with patch.object(
        mod, "_api_request", side_effect=[before, {}, good_after]
    ) as api_mock:
        res = mod.patch_advisory(
            "GHSA-3m8h-v8pc-2g7q",
            {
                "state": "published",
                "vulnerabilities": [
                    {
                        "package": {
                            "ecosystem": "other",
                            "name": "cybernetic-agent-governance-engine",
                        },
                        "vulnerable_version_range": "<= 4.1.3",
                        "patched_versions": "4.1.4",
                    }
                ],
            },
        )
    assert api_mock.call_args_list[0].args[0] == "GET"
    assert api_mock.call_args_list[1].args[0] == "PATCH"
    assert api_mock.call_args_list[2].args[0] == "GET"
    assert res["after_state"] == "published"


def test_cli_clear_patched_versions_payload_and_dry_run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI constructs clear-patched-versions payload and runs dry-run cleanly."""
    before = _advisory(
        state="published", credit_state="accepted", patched_versions="4.1.2"
    )
    monkeypatch.setenv("GH_TOKEN", "test-token")

    with patch.object(mod, "_api_request", return_value=before):
        rc = mod.main(
            [
                "GHSA-3m8h-v8pc-2g7q",
                "--vulnerable-range",
                "<= 4.1.3",
                "--clear-patched-versions",
                "--dry-run",
            ]
        )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["payload"]["vulnerabilities"][0]["patched_versions"] is None
    assert (
        out["payload"]["vulnerabilities"][0]["vulnerable_version_range"] == "<= 4.1.3"
    )

    payload_file = tmp_path / "payload.json"
    payload_file.write_text(json.dumps({"state": "published"}), encoding="utf-8")
    with patch.object(mod, "_api_request", side_effect=[before, {}, before]):
        rc2 = mod.main(["GHSA-3m8h-v8pc-2g7q", "--payload-file", str(payload_file)])
    assert rc2 == 0
