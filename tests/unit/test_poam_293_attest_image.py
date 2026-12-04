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

"""``scripts/attest_image.sh`` pre-check and conflict-handling tests (POAM-2026-293).

Stubs ``gcloud`` on ``PATH`` (matching the pattern in
``tests/test_check_pr_mergeable.py``), logs every subcommand invocation and its
exact ``--project`` / ``--attestor`` / ``--artifact-url`` flags, and verifies:

1. An already-attested immutable digest skips ``sign-and-create`` when an
   occurrence for the expected attestor and ``@sha256:`` digest is confirmed
   present, while still executing the verify-after query.
2. A genuine ``sign-and-create`` conflict error (``is the subject of a conflict:
   Could not create occurrence ID ...``) when no matching attestation exists for
   the expected attestor and digest fails closed without widening stderr
   suppression.
3. Skipping ``sign-and-create`` never bypasses the verify-after occurrence check.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.unit,
    pytest.mark.local,
    pytest.mark.allow_hermetic_gcloud,
    pytest.mark.skipif(BASH is None, reason="needs bash on PATH"),
]

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "attest_image.sh"
PROJECT_ID = "test-proj"
IMAGE_REPO = f"gcr.io/{PROJECT_ID}/opa"
IMAGE_TAG = f"{IMAGE_REPO}:1.2.0-static"
DIGEST = "sha256:" + ("c" * 64)
ARTIFACT_URL = f"{IMAGE_REPO}@{DIGEST}"
ATTESTOR = f"projects/{PROJECT_ID}/attestors/cage-build-attestor-staging"
CONFLICT_STDERR = (
    "ERROR: (gcloud.beta.container.binauthz.attestations.sign-and-create) "
    f"Resource in projects [{PROJECT_ID}] is the subject of a conflict: "
    f'Could not create occurrence ID "47ab5d91-53f6-4e26-8c2d-dabbe31453c4" on project "{PROJECT_ID}"'
)

GCLOUD_STUB = """\
import json
import os
import sys


def _flag(argv, prefix):
    for arg in argv:
        if arg.startswith(prefix):
            return arg[len(prefix):]
    return None


def main(argv):
    log_path = os.environ["GCLOUD_STUB_LOG"]
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\\n")

    with open(os.environ["GCLOUD_STUB_FIXTURE"], encoding="utf-8") as fh:
        fixture = json.load(fh)

    if argv[:3] == ["container", "images", "describe"]:
        sys.stdout.write(fixture["digest"] + "\\n")
        return 0

    if argv[:4] == ["beta", "container", "binauthz", "attestations"]:
        subcmd = argv[4]
        if subcmd == "list":
            idx_path = os.environ["GCLOUD_STUB_LIST_IDX"]
            call_idx = 0
            if os.path.exists(idx_path):
                with open(idx_path, encoding="utf-8") as fh:
                    call_idx = int(fh.read().strip() or "0")
            with open(idx_path, "w", encoding="utf-8") as fh:
                fh.write(str(call_idx + 1))

            responses = fixture["list_responses"]
            resp = responses[min(call_idx, len(responses) - 1)]

            if (
                resp.get("require_exact_target", True)
                and (
                    _flag(argv, "--project=") != fixture["expected_project"]
                    or _flag(argv, "--attestor=") != fixture["expected_attestor"]
                    or _flag(argv, "--artifact-url=") != fixture["expected_artifact_url"]
                )
            ):
                return 0

            if resp.get("stderr"):
                sys.stderr.write(resp["stderr"] + "\\n")
            if resp.get("stdout"):
                sys.stdout.write(resp["stdout"] + "\\n")
            return int(resp.get("rc", 0))

        if subcmd == "sign-and-create":
            resp = fixture["sign_response"]
            if resp.get("stderr"):
                sys.stderr.write(resp["stderr"] + "\\n")
            if resp.get("stdout"):
                sys.stdout.write(resp["stdout"] + "\\n")
            return int(resp.get("rc", 0))

    sys.stderr.write(f"stub gcloud: unexpected argv {argv!r}\\n")
    return 99


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
"""


def _run_attest(
    tmp_path: Path,
    list_responses: list[dict[str, Any]],
    sign_response: dict[str, Any],
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "gcloud"
    stub.write_text(f"#!{sys.executable}\n{GCLOUD_STUB}", encoding="utf-8")
    stub.chmod(0o755)

    fixture_path = tmp_path / "fixture.json"
    fixture_path.write_text(
        json.dumps(
            {
                "digest": DIGEST,
                "expected_project": PROJECT_ID,
                "expected_attestor": ATTESTOR,
                "expected_artifact_url": ARTIFACT_URL,
                "list_responses": list_responses,
                "sign_response": sign_response,
            }
        ),
        encoding="utf-8",
    )
    log_path = tmp_path / "gcloud.log"
    idx_path = tmp_path / "list_idx.txt"

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "PROJECT_ID": PROJECT_ID,
        "ENVIRONMENT": "staging",
        "KMS_LOCATION": "us-central1",
        "KMS_KEY_VERSION": "1",
        "ATTESTATION_LIST_MAX_ATTEMPTS": "1",
        "ATTESTATION_LIST_SLEEP_SECONDS": "0",
        "GCLOUD_STUB_FIXTURE": str(fixture_path),
        "GCLOUD_STUB_LOG": str(log_path),
        "GCLOUD_STUB_LIST_IDX": str(idx_path),
    }
    proc = subprocess.run(
        [BASH or "bash", str(SCRIPT), IMAGE_TAG],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = (
        [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        if log_path.exists()
        else []
    )
    return proc, calls


def test_skips_signing_and_verifies_when_expected_attestation_exists(
    tmp_path: Path,
) -> None:
    """Pre-check skips sign-and-create on existing attestation and runs verify-after."""
    occurrence = f"projects/{PROJECT_ID}/occurrences/occ-existing-1"
    proc, calls = _run_attest(
        tmp_path,
        list_responses=[{"stdout": occurrence}, {"stdout": occurrence}],
        sign_response={"rc": 1, "stderr": CONFLICT_STDERR},
    )

    assert proc.returncode == 0, proc.stderr
    assert "skipping signing step" in proc.stdout
    assert occurrence in proc.stdout
    assert not any("sign-and-create" in call for call in calls)
    list_calls = [call for call in calls if "list" in call]
    assert len(list_calls) == 2
    for call in list_calls:
        assert f"--project={PROJECT_ID}" in call
        assert f"--attestor={ATTESTOR}" in call
        assert f"--artifact-url={ARTIFACT_URL}" in call


def test_conflict_stderr_fails_closed_when_attestation_absent_for_expected_target(
    tmp_path: Path,
) -> None:
    """Conflict stderr fails closed when no attestation exists for expected attestor/digest."""
    # Even if post-sign list somehow returned an occurrence, a non-ALREADY_EXISTS
    # conflict error from sign-and-create must fail closed (POAM-2026-274 + POAM-2026-293).
    occurrence = f"projects/{PROJECT_ID}/occurrences/other-occ"
    proc, calls = _run_attest(
        tmp_path,
        list_responses=[{"stdout": ""}, {"stdout": occurrence}],
        sign_response={"rc": 1, "stderr": CONFLICT_STDERR},
    )

    assert proc.returncode == 1
    assert "attestation signing failed" in proc.stderr
    assert any("sign-and-create" in call for call in calls)


def test_skip_without_post_verification_fails_closed(tmp_path: Path) -> None:
    """Skipping sign-and-create still fails closed if verify-after finds no valid occurrence."""
    occurrence = f"projects/{PROJECT_ID}/occurrences/occ-vanished"
    proc, calls = _run_attest(
        tmp_path,
        list_responses=[{"stdout": occurrence}, {"stdout": ""}],
        sign_response={"rc": 0},
    )

    assert proc.returncode == 1
    assert "fail-closed attestation check failed" in proc.stderr
    assert not any("sign-and-create" in call for call in calls)


def test_non_occurrence_stdout_is_rejected_by_precheck_and_verify(
    tmp_path: Path,
) -> None:
    """Malformed or foreign stdout from attestations list must not pass as an occurrence."""
    proc, calls = _run_attest(
        tmp_path,
        list_responses=[
            {"stdout": "WARNING: spurious line"},
            {"stdout": "not-an-occurrence"},
        ],
        sign_response={"rc": 1, "stderr": CONFLICT_STDERR},
    )

    assert proc.returncode == 1
    assert any("sign-and-create" in call for call in calls)


def test_precheck_query_error_fails_closed_before_signing(tmp_path: Path) -> None:
    """Pre-check CLI/permission failures must abort immediately before sign-and-create."""
    proc, calls = _run_attest(
        tmp_path,
        list_responses=[{"rc": 1, "stderr": "ERROR: PERMISSION_DENIED"}],
        sign_response={"rc": 0},
    )

    assert proc.returncode == 1
    assert "pre-check query failed" in proc.stderr
    assert not any("sign-and-create" in call for call in calls)


def test_fresh_digest_signs_then_verifies(tmp_path: Path) -> None:
    """Unattested digest runs pre-check, sign-and-create, and verify-after in order."""
    occurrence = f"projects/{PROJECT_ID}/occurrences/occ-new-1"
    proc, calls = _run_attest(
        tmp_path,
        list_responses=[{"stdout": ""}, {"stdout": occurrence}],
        sign_response={"rc": 0},
    )

    assert proc.returncode == 0, proc.stderr
    assert occurrence in proc.stdout
    phases = [
        "describe"
        if "describe" in c
        else ("sign" if "sign-and-create" in c else "list")
        for c in calls
    ]
    assert phases == ["describe", "list", "sign", "list"]


def test_refuses_widening_stderr_ignore_to_conflict() -> None:
    """POAM-2026-293 guard: never mask conflict errors via stderr string matching."""
    text = SCRIPT.read_text(encoding="utf-8")
    assert "Could not create occurrence" not in text
    for line in text.splitlines():
        if "grep" in line and "ALREADY_EXISTS" in line:
            assert "conflict" not in line.lower(), (
                "Do not widen ALREADY_EXISTS stderr grep with 'conflict' (POAM-2026-293)"
            )
