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

"""Unit tests for scripts/verify_deploy.sh Cloud Build digest lookup and deployment checks."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local, pytest.mark.allow_hermetic_gcloud]

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFY_DEPLOY_SH = REPO_ROOT / "scripts" / "verify_deploy.sh"

_GW_DIGEST = "sha256:" + ("a" * 64)
_CB_DIGEST = "sha256:" + ("b" * 64)
_CANARY_DIGEST = "sha256:" + ("c" * 64)
_OTHER_DIGEST = "sha256:" + ("d" * 64)


def _write_exe(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _setup_fake_clis(
    tmp_path: Path,
    *,
    deployments: Mapping[str, str],
    builds: Sequence[Mapping[str, object]],
    reconciler_ready: str = "1",
) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    dep_file = tmp_path / "deployments.json"
    dep_file.write_text(json.dumps(deployments), encoding="utf-8")
    builds_file = tmp_path / "builds.json"
    builds_file.write_text(json.dumps(builds), encoding="utf-8")

    _write_exe(
        bin_dir / "kubectl",
        f"""#!/usr/bin/env python3
import base64, json, sys

args = sys.argv[1:]
deps = json.loads({str(dep_file)!r} and open({str(dep_file)!r}).read())
if args[:2] == ["get", "deployment"] and len(args) >= 3:
    name = args[2]
    if "-o" in args and "jsonpath={{.spec.template.spec.containers[0].image}}" in args:
        img = deps.get(name, "")
        if not img:
            sys.exit(1)
        print(img, end="")
        sys.exit(0)
    if "-o" in args and "jsonpath={{.status.readyReplicas}}" in args:
        print({reconciler_ready!r}, end="")
        sys.exit(0)
if args[:2] == ["get", "secret"] and args[2] == "reconciliation-worker-secrets":
    print(base64.b64encode(b"projects/test-proj/locations/us-central1/keyRings/r/cryptoKeys/k").decode(), end="")
    sys.exit(0)
sys.exit(1)
""",
    )

    _write_exe(
        bin_dir / "gcloud",
        f"""#!/usr/bin/env python3
import sys

args = sys.argv[1:]
if args[:2] == ["config", "get-value"] and args[2] == "project":
    print("test-project")
    sys.exit(0)
if args[:2] == ["builds", "list"]:
    with open({str(builds_file)!r}, encoding="utf-8") as fh:
        print(fh.read())
    sys.exit(0)
sys.exit(1)
""",
    )

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    return env


def _run_verify_deploy(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "bash",
            str(VERIFY_DEPLOY_SH),
            "--namespace",
            "governance-stack",
            "--project",
            "test-project",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_verify_deploy_matches_results_images_digest_with_short_sha_tags(
    tmp_path: Path,
) -> None:
    """Digest comparison reads results.images[].digest even when images[] has only :short_sha."""
    builds = [
        {
            "createTime": "2026-12-02T02:00:00Z",
            "results": {
                "images": [
                    {
                        "name": "gcr.io/test-project/gateway-canary:c113148e",
                        "digest": _CANARY_DIGEST,
                    }
                ]
            },
        },
        {
            "createTime": "2026-12-02T01:58:06Z",
            "results": {
                "images": [
                    {
                        "name": "gcr.io/test-project/compliance-bridge:c113148e",
                        "digest": _CB_DIGEST,
                    }
                ]
            },
        },
        {
            "createTime": "2026-12-02T01:58:05Z",
            "results": {
                "images": [
                    {
                        "name": "gcr.io/test-project/gateway:c113148e",
                        "digest": _GW_DIGEST,
                    }
                ]
            },
        },
    ]
    env = _setup_fake_clis(
        tmp_path,
        deployments={
            "gateway": f"gcr.io/test-project/gateway@{_GW_DIGEST}",
            "compliance-bridge": f"gcr.io/test-project/compliance-bridge@{_CB_DIGEST}",
        },
        builds=builds,
    )
    proc = _run_verify_deploy(env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert (
        f"Image check: gateway — digest matches latest Cloud Build ({_GW_DIGEST})"
        in proc.stdout
    )
    assert (
        f"Image check: compliance-bridge — digest matches latest Cloud Build ({_CB_DIGEST})"
        in proc.stdout
    )
    assert (
        "Image check: governed-financial-advisor — not deployed (inference_backend=none)"
        in proc.stdout
    )
    assert "Verification PASSED — all checks OK" in proc.stdout


def test_verify_deploy_fails_on_digest_mismatch(tmp_path: Path) -> None:
    builds = [
        {
            "createTime": "2026-12-02T02:00:00Z",
            "results": {
                "images": [
                    {
                        "name": "gcr.io/test-project/gateway:c113148e",
                        "digest": _OTHER_DIGEST,
                    }
                ]
            },
        },
        {
            "createTime": "2026-12-02T01:58:06Z",
            "results": {
                "images": [
                    {
                        "name": "gcr.io/test-project/compliance-bridge:c113148e",
                        "digest": _CB_DIGEST,
                    }
                ]
            },
        },
    ]
    env = _setup_fake_clis(
        tmp_path,
        deployments={
            "gateway": f"gcr.io/test-project/gateway@{_GW_DIGEST}",
            "compliance-bridge": f"gcr.io/test-project/compliance-bridge@{_CB_DIGEST}",
        },
        builds=builds,
    )
    proc = _run_verify_deploy(env)
    assert proc.returncode == 1
    assert "Image check: gateway — digest mismatch" in proc.stdout


def test_verify_deploy_warns_when_no_matching_build_exists(tmp_path: Path) -> None:
    env = _setup_fake_clis(
        tmp_path,
        deployments={
            "gateway": f"gcr.io/test-project/gateway@{_GW_DIGEST}",
            "compliance-bridge": f"gcr.io/test-project/compliance-bridge@{_CB_DIGEST}",
        },
        builds=[],
    )
    proc = _run_verify_deploy(env)
    assert proc.returncode == 0
    assert "Verification PASSED with 2 warning(s)" in proc.stdout
    assert "no Cloud Build result found for comparison" in proc.stdout


def test_verify_deploy_fails_if_vllm_deployed_without_advisor(tmp_path: Path) -> None:
    builds = [
        {
            "createTime": "2026-12-02T01:58:06Z",
            "results": {
                "images": [
                    {
                        "name": "gcr.io/test-project/compliance-bridge:c113148e",
                        "digest": _CB_DIGEST,
                    },
                    {
                        "name": "gcr.io/test-project/gateway:c113148e",
                        "digest": _GW_DIGEST,
                    },
                ]
            },
        }
    ]
    env = _setup_fake_clis(
        tmp_path,
        deployments={
            "gateway": f"gcr.io/test-project/gateway@{_GW_DIGEST}",
            "compliance-bridge": f"gcr.io/test-project/compliance-bridge@{_CB_DIGEST}",
            "vllm-service": f"gcr.io/test-project/vllm@{_OTHER_DIGEST}",
        },
        builds=builds,
    )
    proc = _run_verify_deploy(env)
    assert proc.returncode == 1
    assert (
        "Image check: governed-financial-advisor — deployment not found" in proc.stdout
    )
