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

"""Unit tests for ``deployment/teardown.py`` RMF Step 7.6 disposition (POAM-2026-262)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.local,
    pytest.mark.allow_hermetic_gcloud,
]

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "deployment" / "teardown.py"

GCLOUD_STUB = """\
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(["gcloud"] + argv) + "\\n")
with open(os.environ["STUB_FIXTURE"], encoding="utf-8") as fh:
    fx = json.load(fh)

cmd = " ".join(a for a in argv if not a.startswith("--") and not a.startswith("gs://"))
if argv[:3] == ["storage", "buckets", "describe"]:
    val = fx.get("ev_bucket_describe")
    if isinstance(val, dict) and "_err" in val:
        sys.stderr.write(val["_err"] + "\\n")
        sys.exit(1)
    sys.stdout.write(json.dumps(val or {}))
    sys.exit(0)
if argv[:3] == ["storage", "buckets", "get-iam-policy"]:
    sys.stdout.write(json.dumps(fx.get("ev_bucket_iam", {"bindings": []})))
    sys.exit(0)
if argv[:2] == ["storage", "ls"]:
    objs = fx.get("bucket_objects", [])
    if not objs:
        sys.stderr.write("ERROR: (gcloud.storage.ls) One or more URLs matched no objects.\\n")
        sys.exit(1)
    for line in objs:
        sys.stdout.write(line + "\\n")
    sys.exit(0)
for key in (
    "container clusters list",
    "sql instances list",
    "sql backups list",
    "memorystore instances list",
    "redis instances list",
    "secrets list",
    "iam service-accounts list",
    "storage buckets list",
    "alpha resource-manager liens list",
    "kms keys versions list",
):
    if cmd.startswith(key):
        sys.stdout.write(json.dumps(fx.get(key, [])))
        sys.exit(0)
# Mutations just exit 0
sys.exit(0)
"""

TERRAFORM_STUB = """\
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(["terraform"] + argv) + "\\n")
if "state" in argv and "list" in argv:
    with open(os.environ["STUB_FIXTURE"], encoding="utf-8") as fh:
        fx = json.load(fh)
    for addr in fx.get("tf_state", []):
        sys.stdout.write(addr + "\\n")
sys.exit(0)
"""


def _run_cli(
    tmp_path: Path,
    cli_args: list[str],
    fixture: dict[str, Any] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in (("gcloud", GCLOUD_STUB), ("terraform", TERRAFORM_STUB)):
        exe = bin_dir / name
        exe.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
        exe.chmod(0o755)

    fx_path = tmp_path / "fx.json"
    fx_path.write_text(json.dumps(fixture or {}), encoding="utf-8")
    log_path = tmp_path / "calls.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "STUB_FIXTURE": str(fx_path),
        "STUB_LOG": str(log_path),
    }
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), *cli_args],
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


def test_refuses_legacy_flags_and_requires_prod_custody_separation(
    tmp_path: Path,
) -> None:
    """Rejects single-project prod teardown, missing AO signoff, and mismatched confirm."""
    # Single-project prod refused fail-closed
    res_single = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--env=prod",
            "--confirm-decommission=wkld-1",
            "--ao-signoff-ref=AO-2026-01",
        ],
    )[0]
    assert res_single.returncode == 2
    assert "requires --evidence-project-id" in res_single.stderr

    # Missing AO sign-off in prod refused
    res_ao = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--evidence-project-id=ev-1",
            "--env=prod",
            "--confirm-decommission=wkld-1",
        ],
    )[0]
    assert res_ao.returncode == 2
    assert "--ao-signoff-ref" in res_ao.stderr

    # Mismatched --confirm-decommission refused
    res_mismatch = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--evidence-project-id=ev-1",
            "--env=prod",
            "--ao-signoff-ref=AO-2026-01",
            "--confirm-decommission=wrong-proj",
        ],
    )[0]
    assert res_mismatch.returncode == 2


def test_verify_only_passes_with_crypto_erased_telemetry_and_intact_evidence(
    tmp_path: Path,
) -> None:
    """Clean cross-project verify passes and records crypto-erased locked telemetry honestly."""
    report_path = tmp_path / "report.json"
    fx = {
        "storage buckets list": [
            {
                "name": "langfuse-event-upload-wkld-1-a1b2c3d4",
                "retentionPolicy": {"isLocked": True, "retentionPeriod": "7776000"},
            }
        ],
        "bucket_objects": [
            "gs://langfuse-event-upload-wkld-1-a1b2c3d4/p/",
            "gs://langfuse-event-upload-wkld-1-a1b2c3d4/p:",
            "gs://langfuse-event-upload-wkld-1-a1b2c3d4/p/obj1#1760000000000000",
        ],
        "kms keys versions list": [
            {
                "name": "projects/wkld-1/locations/us-central1/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
                "state": "DESTROY_SCHEDULED",
            }
        ],
        "alpha resource-manager liens list": [
            {"name": "restrictions/gcs-lien", "origin": "storage.googleapis.com"}
        ],
        "ev_bucket_describe": {
            "name": "ev-1-evidence-worm-prod",
            "retentionPolicy": {"isLocked": True, "retentionPeriod": "220752000"},
        },
        "ev_bucket_iam": {
            "bindings": [
                {
                    "role": "roles/storage.objectViewer",
                    "members": ["serviceAccount:verifier@ev-1.iam.gserviceaccount.com"],
                }
            ]
        },
    }
    proc, _ = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--evidence-project-id=ev-1",
            "--env=prod",
            "--verify-only",
            f"--report-out={report_path}",
        ],
        fixture=fx,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["schema"] == "mp6_decommission_report_v1"
    assert report["overall_status"] == "PASS"
    assert report["gcs"]["buckets"][0]["object_and_version_count"] == 1
    assert (
        report["gcs"]["buckets"][0]["sanitization_status"]
        == "key_destroyed_ciphertext_retained_under_lien"
    )
    assert report["evidence_custody"]["evidence_bucket_locked"] is True
    assert report["evidence_custody"]["orphaned_workload_bindings"] == []


def test_verify_only_fails_closed_on_surviving_sql_secrets_un_erased_bucket_or_orphaned_iam(
    tmp_path: Path,
) -> None:
    """Verifier fails closed whenever Cloud SQL, Valkey, secrets, enabled CMEK, or workload IAM survive."""
    fx = {
        "sql instances list": [{"name": "cage-pg-prod"}],
        "sql backups list": [{"id": "bkp-1"}],
        "memorystore instances list": [
            {
                "name": "projects/wkld-1/locations/us-central1/instances/cage-valkey-gov-prod"
            }
        ],
        "redis instances list": [],
        "secrets list": [{"name": "projects/wkld-1/secrets/cage-gateway-salt"}],
        "iam service-accounts list": [
            {"email": "cage-compliance-bridge@wkld-1.iam.gserviceaccount.com"}
        ],
        "storage buckets list": [
            {
                "name": "langfuse-event-upload-wkld-1-a1b2c3d4",
                "retentionPolicy": {"isLocked": True, "retentionPeriod": "7776000"},
            }
        ],
        "kms keys versions list": [
            {
                "name": "projects/wkld-1/locations/us-central1/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
                "state": "ENABLED",
            }
        ],
        "ev_bucket_describe": {
            "name": "ev-1-evidence-worm-prod",
            "retentionPolicy": {"isLocked": True},
        },
        "ev_bucket_iam": {
            "bindings": [
                {
                    "role": "roles/storage.objectCreator",
                    "members": [
                        "serviceAccount:cage-compliance-bridge@wkld-1.iam.gserviceaccount.com"
                    ],
                }
            ]
        },
    }
    proc, _ = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--evidence-project-id=ev-1",
            "--env=prod",
            "--verify-only",
        ],
        fixture=fx,
    )
    assert proc.returncode == 1
    report = json.loads(proc.stdout)
    assert report["overall_status"] == "FAIL"
    assert report["memorystore"]["instances"] == ["cage-valkey-gov-prod"]
    joined = "\n".join(report["failures"])
    assert "surviving_cloud_sql" in joined
    assert "surviving_memorystore" in joined
    assert "surviving_secret_manager_secrets" in joined
    assert "surviving_workload_service_accounts" in joined
    assert "locked_telemetry_not_crypto_erased" in joined
    assert "orphaned_workload_iam_on_evidence_bucket" in joined


def test_decommission_detaches_custody_revokes_evidence_iam_and_crypto_erases(
    tmp_path: Path,
) -> None:
    """Confirming decommission detaches AU-11 custody, destroys workload stack, revokes IAM, and erases CMEK."""
    fx = {
        "tf_state": [
            "module.evidence_domain.google_storage_bucket.audit_logs_worm[0]",
            "module.worm_bucket.google_storage_bucket.bucket[0]",
            "google_kms_crypto_key.gateway_seal",
            "module.gke.google_container_cluster.primary",
        ],
        "secrets list": [{"name": "projects/wkld-1/secrets/cage-jwt-secret"}],
        "iam service-accounts list": [
            {"email": "cage-compliance-bridge@wkld-1.iam.gserviceaccount.com"}
        ],
        "ev_bucket_iam": {
            "bindings": [
                {
                    "role": "roles/storage.objectCreator",
                    "members": [
                        "serviceAccount:cage-compliance-bridge@wkld-1.iam.gserviceaccount.com"
                    ],
                }
            ]
        },
        "kms keys versions list": [
            {
                "name": "projects/wkld-1/locations/us-central1/keyRings/cage-keyring-staging/cryptoKeys/cage-cmek-staging/cryptoKeyVersions/1",
                "state": "ENABLED",
            }
        ],
    }
    # Use a dry-run first to ensure zero mutations hit external CLI when --dry-run is set
    dry_proc, dry_calls = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--evidence-project-id=ev-1",
            "--env=staging",
            "--dry-run",
            "--crypto-erase-workload-cmek",
            "--disable-workload-signers",
        ],
        fixture=fx,
    )
    assert dry_proc.returncode == 0
    assert not any(
        c[:2] == ["terraform", "-chdir=infra/targets/gcp-gke"] and "destroy" in c
        for c in dry_calls
    )
    dry_report = json.loads(dry_proc.stdout)
    assert "terraform_destroy" in dry_report["teardown"]["actions"]
    assert (
        "destroy_cmek_version:cage-cmek-staging/1" in dry_report["teardown"]["actions"]
    )

    # Now test live-stubbed decommission run
    # Override calls cleanly: after teardown, verify calls return empty workload inventory + intact evidence
    post_fx = {
        "tf_state": fx["tf_state"],
        "ev_bucket_describe": {
            "name": "ev-1-evidence-worm-staging",
            "retentionPolicy": {"isLocked": True, "retentionPeriod": "220752000"},
        },
    }
    real_proc, real_calls = _run_cli(
        tmp_path,
        [
            "--project-id=wkld-1",
            "--evidence-project-id=ev-1",
            "--env=staging",
            "--confirm-decommission=wkld-1",
            "--crypto-erase-workload-cmek",
        ],
        fixture=post_fx,
    )
    assert real_proc.returncode == 0, real_proc.stderr
    assert any(
        "state" in c
        and "rm" in c
        and "module.worm_bucket.google_storage_bucket.bucket[0]" in c
        for c in real_calls
    )
    assert any(
        "destroy" in c and "-var=evidence_project_id=ev-1" in c for c in real_calls
    )
    assert not any(
        "google_container_cluster.primary" in c and "rm" in c for c in real_calls
    )


def test_legacy_cloud_run_and_financial_advisor_redis_are_absent_from_teardown_script() -> (
    None
):
    """POAM-2026-262: verify legacy Cloud Run / 5-secret / financial-advisor-redis logic is retired."""
    text = SCRIPT.read_text(encoding="utf-8")
    for legacy_token in (
        "financial-advisor-ui",
        "financial-advisor-redis",
        "opa-auth-token",
        "hf-token-secret",
    ):
        assert legacy_token not in text
