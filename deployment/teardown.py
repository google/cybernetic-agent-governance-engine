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

"""RMF Step 7.6 System Disposition & Post-Teardown Verifier (POAM-2026-262).

Replaces the legacy Cloud Run / 5-secret teardown script with an active
``infra/targets/gcp-gke/`` decommission and verification CLI supporting:

1. Fail-closed confirmation & boundary guards (``--confirm-decommission``,
   mandatory separate ``--evidence-project-id`` and ``--ao-signoff-ref`` for
   ``prod``).
2. Preserving persistent ``AU-11`` WORM evidence custody inside
   ``--evidence-project-id`` (detaching ``module.evidence_domain`` /
   ``module.worm_bucket`` before ``terraform destroy`` and verifying the
   custody buckets remain locked afterward).
3. Sanitizing workload compute, Cloud SQL (+ backups), Memorystore, K8s and
   Secret Manager secrets, workload service accounts / evidence IAM grants,
   and optional NIST SP 800-88 Rev 1 CMEK crypto-erasure
   (``key_destroyed_ciphertext_retained_under_lien`` when a retention-locked
   bucket cannot delete ciphertext until lock expiry).
4. Emitting an ``mp6_decommission_report_v1`` JSON disposition record from
   post-teardown read-back enumeration across all active resource planes.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "mp6_decommission_report_v1"

# Active CAGE GKE workload service account prefixes in infra/targets/gcp-gke/iam.tf
_WORKLOAD_SA_PREFIXES = ("cage-", "sa-cage-")
# Active Secret Manager secret prefixes managed by/for GKE deployments
_WORKLOAD_SECRET_PREFIXES = (
    "cage-",
    "langfuse-",
    "compliance-",
    "gateway-",
    "oscal-",
)
_LANGFUSE_BUCKET_RE = re.compile(r"^langfuse-event(?:s|-upload)-.+")
_EVIDENCE_BUCKET_SUFFIXES = ("-evidence-worm-", "-audit-logs-worm-")


@dataclass(frozen=True)
class CmdResult:
    returncode: int
    stdout: str
    stderr: str


def _run_cmd(
    argv: list[str],
    *,
    dry_run: bool = False,
    mutate: bool = False,
) -> CmdResult:
    """Execute a subprocess without shell=True; never run mutations in dry-run."""
    if mutate and dry_run:
        return CmdResult(returncode=0, stdout="", stderr=f"[DRY-RUN] {' '.join(argv)}")
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        check=False,
    )
    return CmdResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def _run_json(argv: list[str]) -> tuple[Any, str | None]:
    """Run a read-only CLI command returning JSON output."""
    res = _run_cmd(argv, dry_run=False, mutate=False)
    if res.returncode != 0:
        return (
            None,
            res.stderr.strip() or f"command exited {res.returncode}: {' '.join(argv)}",
        )
    raw = res.stdout.strip()
    if not raw:
        return [], None
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON from {' '.join(argv)}: {exc}"


def _is_workload_sa(email: str, project_id: str) -> bool:
    suffix = f"@{project_id}.iam.gserviceaccount.com"
    if not email.endswith(suffix):
        return False
    local_part = email[: -len(suffix)]
    return local_part.startswith(_WORKLOAD_SA_PREFIXES)


def _is_workload_secret(secret_name: str) -> bool:
    short = secret_name.rsplit("/", 1)[-1]
    return short.startswith(_WORKLOAD_SECRET_PREFIXES)


def _is_cmek_destroyed(versions: list[dict[str, Any]]) -> bool:
    """Return True if all key versions are DESTROYED or DESTROY_SCHEDULED (and >=1 existed)."""
    if not versions:
        return False
    return all(
        str(v.get("state", "")).upper() in {"DESTROYED", "DESTROY_SCHEDULED"}
        for v in versions
    )


def validate_args(args: argparse.Namespace) -> None:
    """Fail-closed validation of environment, custody isolation, and confirmation."""
    mode_count = sum(
        bool(flag)
        for flag in (
            args.dry_run,
            args.verify_only,
            args.confirm_decommission is not None,
        )
    )
    if mode_count != 1:
        raise ValueError(
            "Specify exactly one of --dry-run, --verify-only, or --confirm-decommission <project_id>."
        )

    if (
        args.confirm_decommission is not None
        and args.confirm_decommission != args.project_id
    ):
        raise ValueError(
            f"--confirm-decommission '{args.confirm_decommission}' does not match --project-id '{args.project_id}'."
        )

    evidence_project = args.evidence_project_id or args.project_id
    if args.env == "prod":
        if not args.evidence_project_id or evidence_project == args.project_id:
            raise ValueError(
                "[AU-9(4) / AU-11] Production decommission requires --evidence-project-id "
                "distinct from --project-id so persistent 2,555-day WORM custody outlives workload teardown."
            )
        if (
            args.confirm_decommission is not None
            and not (args.ao_signoff_ref or "").strip()
        ):
            raise ValueError(
                "[RMF Step 7.6 / CA-6] Production decommission requires non-empty --ao-signoff-ref."
            )


def _detach_custody_state(
    tf_dir: Path, *, cross_project: bool, dry_run: bool
) -> list[str]:
    """Detach persistent custody and KMS signing addresses before terraform destroy."""
    state_list_res = _run_cmd(
        ["terraform", f"-chdir={tf_dir}", "state", "list"],
        dry_run=False,
        mutate=False,
    )
    if state_list_res.returncode != 0:
        return []
    present = {
        line.strip() for line in state_list_res.stdout.splitlines() if line.strip()
    }
    protected_prefixes = [
        "module.evidence_domain",
        "module.worm_bucket",
        "google_kms_crypto_key_iam_policy.signing_key",
        "google_kms_crypto_key.gateway_seal",
        "google_kms_crypto_key.reconciler_snapshot",
        "google_kms_crypto_key.compliance_evidence",
        "google_kms_crypto_key.benchmark_signing",
        "google_kms_crypto_key.binauthz_attestor",
        "google_kms_key_ring.signing",
        "google_storage_bucket.langfuse_event_upload",
    ]
    if not cross_project:
        # In single-project dev/staging retain the bucket shell if locked rather than failing destroy.
        protected_prefixes.append("google_storage_bucket_iam_member.langfuse_gcs_")

    detached: list[str] = []
    for addr in sorted(present):
        if any(
            addr == p or addr.startswith(p + ".") or addr.startswith(p + "[")
            for p in protected_prefixes
        ):
            _run_cmd(
                ["terraform", f"-chdir={tf_dir}", "state", "rm", addr],
                dry_run=dry_run,
                mutate=True,
            )
            detached.append(addr)
    return detached


def execute_teardown(args: argparse.Namespace) -> dict[str, Any]:
    """Execute fail-closed workload sanitization and Terraform teardown."""
    actions: list[str] = []
    errors: list[str] = []
    dry_run = args.dry_run
    evidence_project = args.evidence_project_id or args.project_id
    cross_project = evidence_project != args.project_id

    # 1. Detach persistent AU-11 custody & KMS signing state before terraform destroy
    tf_dir = Path(args.tf_dir)
    if tf_dir.is_dir():
        detached = _detach_custody_state(
            tf_dir, cross_project=cross_project, dry_run=dry_run
        )
        actions.extend(f"terraform_state_rm:{addr}" for addr in detached)

        destroy_cmd = [
            "terraform",
            f"-chdir={tf_dir}",
            "destroy",
            "-auto-approve",
            f"-var=project_id={args.project_id}",
            f"-var=region={args.region}",
            f"-var=evidence_project_id={evidence_project}",
        ]
        if args.var_file:
            destroy_cmd.append(f"-var-file={args.var_file}")
        res = _run_cmd(destroy_cmd, dry_run=dry_run, mutate=True)
        actions.append("terraform_destroy")
        if res.returncode != 0:
            errors.append(f"terraform destroy failed: {res.stderr.strip()}")

    # 2. Delete residual Secret Manager workload secrets
    secrets_json, sec_err = _run_json(
        ["gcloud", "secrets", "list", f"--project={args.project_id}", "--format=json"]
    )
    if sec_err:
        errors.append(f"secret_list_error:{sec_err}")
    else:
        for item in secrets_json or []:
            name = str(item.get("name", ""))
            short = name.rsplit("/", 1)[-1]
            if _is_workload_secret(short):
                res = _run_cmd(
                    [
                        "gcloud",
                        "secrets",
                        "delete",
                        short,
                        f"--project={args.project_id}",
                        "--quiet",
                    ],
                    dry_run=dry_run,
                    mutate=True,
                )
                actions.append(f"delete_secret:{short}")
                if res.returncode != 0:
                    errors.append(f"delete_secret_failed:{short}:{res.stderr.strip()}")

    # 3. Revoke workload SA bindings on persistent external evidence bucket + delete workload SAs
    sas_json, sa_err = _run_json(
        [
            "gcloud",
            "iam",
            "service-accounts",
            "list",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if sa_err:
        errors.append(f"sa_list_error:{sa_err}")
    else:
        workload_sas = [
            str(item.get("email", ""))
            for item in (sas_json or [])
            if _is_workload_sa(str(item.get("email", "")), args.project_id)
        ]
        if cross_project and workload_sas:
            ev_bucket = f"gs://{evidence_project}-evidence-worm-{args.env}"
            iam_policy, iam_err = _run_json(
                [
                    "gcloud",
                    "storage",
                    "buckets",
                    "get-iam-policy",
                    ev_bucket,
                    "--format=json",
                ]
            )
            if not iam_err and isinstance(iam_policy, dict):
                for binding in iam_policy.get("bindings", []):
                    role = str(binding.get("role", ""))
                    for member in binding.get("members", []):
                        if any(member == f"serviceAccount:{sa}" for sa in workload_sas):
                            res = _run_cmd(
                                [
                                    "gcloud",
                                    "storage",
                                    "buckets",
                                    "remove-iam-policy-binding",
                                    ev_bucket,
                                    f"--member={member}",
                                    f"--role={role}",
                                ],
                                dry_run=dry_run,
                                mutate=True,
                            )
                            actions.append(f"revoke_evidence_iam:{role}:{member}")
                            if res.returncode != 0:
                                errors.append(
                                    f"revoke_evidence_iam_failed:{member}:{res.stderr.strip()}"
                                )

        for sa in workload_sas:
            res = _run_cmd(
                [
                    "gcloud",
                    "iam",
                    "service-accounts",
                    "delete",
                    sa,
                    f"--project={args.project_id}",
                    "--quiet",
                ],
                dry_run=dry_run,
                mutate=True,
            )
            actions.append(f"delete_sa:{sa}")
            if res.returncode != 0:
                errors.append(f"delete_sa_failed:{sa}:{res.stderr.strip()}")

    # 4. Optional early crypto-erasure of workload CMEK key versions (SP 800-88 Rev 1)
    cmek_key_name = f"cage-cmek-{args.env}"
    cmek_keyring = f"cage-keyring-{args.env}"
    if args.crypto_erase_workload_cmek:
        versions_json, ver_err = _run_json(
            [
                "gcloud",
                "kms",
                "keys",
                "versions",
                "list",
                f"--key={cmek_key_name}",
                f"--keyring={cmek_keyring}",
                f"--location={args.region}",
                f"--project={args.project_id}",
                "--format=json",
            ]
        )
        if ver_err:
            errors.append(f"cmek_versions_list_error:{ver_err}")
        else:
            for v in versions_json or []:
                state = str(v.get("state", "")).upper()
                ver_id = str(v.get("name", "")).rsplit("/", 1)[-1]
                if state in {"ENABLED", "DISABLED"} and ver_id:
                    res = _run_cmd(
                        [
                            "gcloud",
                            "kms",
                            "keys",
                            "versions",
                            "destroy",
                            ver_id,
                            f"--key={cmek_key_name}",
                            f"--keyring={cmek_keyring}",
                            f"--location={args.region}",
                            f"--project={args.project_id}",
                        ],
                        dry_run=dry_run,
                        mutate=True,
                    )
                    actions.append(f"destroy_cmek_version:{cmek_key_name}/{ver_id}")
                    if res.returncode != 0:
                        errors.append(
                            f"destroy_cmek_version_failed:{ver_id}:{res.stderr.strip()}"
                        )

    # 5. Disable active signing key versions in workload project while keeping public-key archive intact
    if args.disable_workload_signers:
        signing_keyring = f"cage-signing-{args.env}"
        for key_name in (
            "gateway-seal",
            "reconciler-snapshot",
            "compliance-evidence",
            "benchmark-signing",
            "binauthz-attestor",
        ):
            versions_json, ver_err = _run_json(
                [
                    "gcloud",
                    "kms",
                    "keys",
                    "versions",
                    "list",
                    f"--key={key_name}",
                    f"--keyring={signing_keyring}",
                    f"--location={args.region}",
                    f"--project={args.project_id}",
                    "--format=json",
                ]
            )
            if not ver_err:
                for v in versions_json or []:
                    if str(v.get("state", "")).upper() == "ENABLED":
                        ver_id = str(v.get("name", "")).rsplit("/", 1)[-1]
                        res = _run_cmd(
                            [
                                "gcloud",
                                "kms",
                                "keys",
                                "versions",
                                "disable",
                                ver_id,
                                f"--key={key_name}",
                                f"--keyring={signing_keyring}",
                                f"--location={args.region}",
                                f"--project={args.project_id}",
                            ],
                            dry_run=dry_run,
                            mutate=True,
                        )
                        actions.append(
                            f"disable_signing_key_version:{key_name}/{ver_id}"
                        )
                        if res.returncode != 0:
                            errors.append(
                                f"disable_signing_key_failed:{key_name}/{ver_id}:{res.stderr.strip()}"
                            )

    return {"actions": actions, "errors": errors, "dry_run": dry_run}


def verify_disposition(args: argparse.Namespace) -> dict[str, Any]:
    """Post-teardown read-back verifier across SQL, Memorystore, GCS, secrets, SAs, and KMS."""
    evidence_project = args.evidence_project_id or args.project_id
    cross_project = evidence_project != args.project_id
    failures: list[str] = []

    # 1. GKE clusters & Kubernetes secrets (if cluster survived)
    clusters_json, cl_err = _run_json(
        [
            "gcloud",
            "container",
            "clusters",
            "list",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if cl_err:
        failures.append(f"cluster_list_error:{cl_err}")
    remaining_clusters = [str(c.get("name", "")) for c in (clusters_json or [])]
    if remaining_clusters:
        failures.append(f"surviving_gke_clusters:{remaining_clusters}")

    k8s_secrets: list[str] = []
    if remaining_clusters:
        k8s_json, k8s_err = _run_json(
            ["kubectl", "get", "secrets", "-n", args.namespace, "-o", "json"]
        )
        if not k8s_err and isinstance(k8s_json, dict):
            k8s_secrets = [
                str(item.get("metadata", {}).get("name", ""))
                for item in k8s_json.get("items", [])
                if not str(item.get("type", "")).startswith(
                    "kubernetes.io/service-account-token"
                )
            ]
            if k8s_secrets:
                failures.append(f"surviving_k8s_secrets:{k8s_secrets}")

    # 2. Cloud SQL instances and backups
    sql_json, sql_err = _run_json(
        [
            "gcloud",
            "sql",
            "instances",
            "list",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if sql_err:
        failures.append(f"cloud_sql_list_error:{sql_err}")
    sql_instances = [str(i.get("name", "")) for i in (sql_json or [])]
    sql_backups: dict[str, list[str]] = {}
    for inst in sql_instances:
        bkp_json, _ = _run_json(
            [
                "gcloud",
                "sql",
                "backups",
                "list",
                f"--instance={inst}",
                f"--project={args.project_id}",
                "--format=json",
            ]
        )
        sql_backups[inst] = [str(b.get("id", "")) for b in (bkp_json or [])]
    if sql_instances:
        failures.append(f"surviving_cloud_sql:{sql_instances}")

    # 3. Memorystore Valkey and Redis instances
    valkey_json, v_err = _run_json(
        [
            "gcloud",
            "memorystore",
            "instances",
            "list",
            f"--location={args.region}",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if v_err:
        failures.append(f"memorystore_valkey_list_error:{v_err}")
    redis_json, r_err = _run_json(
        [
            "gcloud",
            "redis",
            "instances",
            "list",
            f"--region={args.region}",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if r_err:
        failures.append(f"memorystore_redis_list_error:{r_err}")
    memorystore_instances = list(
        dict.fromkeys(
            str(i.get("name", "")).rsplit("/", 1)[-1]
            for i in [*(valkey_json or []), *(redis_json or [])]
            if i.get("name")
        )
    )
    if memorystore_instances:
        failures.append(f"surviving_memorystore:{memorystore_instances}")

    # 4. Secret Manager secrets
    sec_json, sec_err = _run_json(
        ["gcloud", "secrets", "list", f"--project={args.project_id}", "--format=json"]
    )
    if sec_err:
        failures.append(f"secret_manager_list_error:{sec_err}")
    remaining_secrets = [
        str(s.get("name", "")).rsplit("/", 1)[-1]
        for s in (sec_json or [])
        if _is_workload_secret(str(s.get("name", "")))
    ]
    if remaining_secrets:
        failures.append(f"surviving_secret_manager_secrets:{remaining_secrets}")

    # 5. Workload CMEK key versions + KMS signer state
    cmek_key_name = f"cage-cmek-{args.env}"
    cmek_keyring = f"cage-keyring-{args.env}"
    cmek_versions_json, cmek_err = _run_json(
        [
            "gcloud",
            "kms",
            "keys",
            "versions",
            "list",
            f"--key={cmek_key_name}",
            f"--keyring={cmek_keyring}",
            f"--location={args.region}",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    cmek_versions = [
        {"name": str(v.get("name", "")), "state": str(v.get("state", ""))}
        for v in (cmek_versions_json or [])
    ]
    cmek_crypto_erased = _is_cmek_destroyed(cmek_versions)

    # 6. GCS buckets, objects (including noncurrent versions), retention liens
    buckets_json, bkt_err = _run_json(
        [
            "gcloud",
            "storage",
            "buckets",
            "list",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if bkt_err:
        failures.append(f"gcs_bucket_list_error:{bkt_err}")

    liens_json, _ = _run_json(
        [
            "gcloud",
            "alpha",
            "resource-manager",
            "liens",
            "list",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    storage_liens = [
        str(l.get("name", ""))
        for l in (liens_json or [])
        if "storage.googleapis.com" in str(l.get("origin", ""))
    ]

    bucket_reports: list[dict[str, Any]] = []
    for bkt in buckets_json or []:
        b_name = str(bkt.get("name", ""))
        if b_name in {f"{args.project_id}-tfstate", f"{args.project_id}_cloudbuild"}:
            continue
        ret = bkt.get("retention_policy") or bkt.get("retentionPolicy") or {}
        is_locked = bool(ret.get("isLocked") or ret.get("is_locked"))
        objs_res = _run_cmd(
            ["gcloud", "storage", "ls", "-a", "--json", f"gs://{b_name}/**"],
            dry_run=False,
            mutate=False,
        )
        # gcloud storage ls --json exits 1 ("One or more URLs matched no objects") on empty buckets
        obj_count = 0
        if objs_res.returncode != 0:
            if "matched no objects" not in objs_res.stderr.lower():
                failures.append(
                    f"gcs_object_list_error:{b_name}:{objs_res.stderr.strip()}"
                )
        else:
            try:
                objs_data = json.loads(objs_res.stdout or "[]")
            except json.JSONDecodeError as exc:
                failures.append(f"gcs_object_list_parse_error:{b_name}:{exc}")
            else:
                if not isinstance(objs_data, list):
                    failures.append(f"gcs_object_list_parse_error:{b_name}:not_list")
                else:
                    obj_count = sum(
                        1
                        for item in objs_data
                        if isinstance(item, dict)
                        and item.get("type", "cloud_object") == "cloud_object"
                    )

        status = "SURVIVING_UNEXCUSED"
        if _LANGFUSE_BUCKET_RE.match(b_name) and is_locked:
            if cmek_crypto_erased and not cmek_err:
                status = "key_destroyed_ciphertext_retained_under_lien"
            else:
                status = "LOCKED_CIPHERTEXT_NOT_CRYPTO_ERASED"
                failures.append(f"locked_telemetry_not_crypto_erased:{b_name}")
        elif any(tag in b_name for tag in _EVIDENCE_BUCKET_SUFFIXES):
            if cross_project:
                failures.append(f"evidence_bucket_in_workload_project:{b_name}")
            elif is_locked:
                status = "RETAINED_SINGLE_PROJECT_NONPROD_WORM"
            else:
                failures.append(f"surviving_unlocked_bucket:{b_name}")
        else:
            failures.append(f"surviving_workload_bucket:{b_name}")

        bucket_reports.append(
            {
                "bucket": b_name,
                "is_locked": is_locked,
                "retention_period_seconds": ret.get("retentionPeriod")
                or ret.get("retention_period"),
                "object_and_version_count": obj_count,
                "sanitization_status": status,
            }
        )

    # 7. Workload SAs + external evidence bucket IAM check
    sas_json, sa_err = _run_json(
        [
            "gcloud",
            "iam",
            "service-accounts",
            "list",
            f"--project={args.project_id}",
            "--format=json",
        ]
    )
    if sa_err:
        failures.append(f"sa_list_error:{sa_err}")
    remaining_sas = [
        str(s.get("email", ""))
        for s in (sas_json or [])
        if _is_workload_sa(str(s.get("email", "")), args.project_id)
    ]
    if remaining_sas:
        failures.append(f"surviving_workload_service_accounts:{remaining_sas}")

    evidence_custody: dict[str, Any] = {
        "evidence_project_id": evidence_project,
        "cross_project_isolated": cross_project,
        "orphaned_workload_bindings": [],
    }
    if cross_project:
        ev_bucket_name = f"{evidence_project}-evidence-worm-{args.env}"
        ev_bkt_json, ev_err = _run_json(
            [
                "gcloud",
                "storage",
                "buckets",
                "describe",
                f"gs://{ev_bucket_name}",
                "--format=json",
            ]
        )
        if ev_err or not isinstance(ev_bkt_json, dict):
            failures.append(
                f"evidence_custody_bucket_missing_or_unreadable:{ev_bucket_name}"
            )
            evidence_custody["evidence_bucket_present"] = False
        else:
            ret = (
                ev_bkt_json.get("retention_policy")
                or ev_bkt_json.get("retentionPolicy")
                or {}
            )
            ev_locked = bool(ret.get("isLocked") or ret.get("is_locked"))
            evidence_custody["evidence_bucket_present"] = True
            evidence_custody["evidence_bucket_locked"] = ev_locked
            if args.env == "prod" and not ev_locked:
                failures.append(f"prod_evidence_bucket_unlocked:{ev_bucket_name}")

        iam_json, iam_err = _run_json(
            [
                "gcloud",
                "storage",
                "buckets",
                "get-iam-policy",
                f"gs://{ev_bucket_name}",
                "--format=json",
            ]
        )
        if not iam_err and isinstance(iam_json, dict):
            orphans: list[str] = []
            sa_suffix = f"@{args.project_id}.iam.gserviceaccount.com"
            for binding in iam_json.get("bindings", []):
                for member in binding.get("members", []):
                    if isinstance(member, str) and member.endswith(sa_suffix):
                        orphans.append(f"{binding.get('role')}:{member}")
            evidence_custody["orphaned_workload_bindings"] = orphans
            if orphans:
                failures.append(f"orphaned_workload_iam_on_evidence_bucket:{orphans}")

    return {
        "schema": REPORT_SCHEMA,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_id": args.project_id,
        "evidence_project_id": evidence_project,
        "environment": args.env,
        "ao_signoff_ref": args.ao_signoff_ref or "",
        "overall_status": "PASS" if not failures else "FAIL",
        "failures": failures,
        "cloud_sql": {"instances": sql_instances, "backups_by_instance": sql_backups},
        "memorystore": {"instances": memorystore_instances},
        "kubernetes": {"clusters": remaining_clusters, "secrets": k8s_secrets},
        "secret_manager": {"workload_secrets": remaining_secrets},
        "gcs": {"buckets": bucket_reports, "storage_liens": storage_liens},
        "kms": {
            "workload_cmek_key": cmek_key_name,
            "workload_cmek_versions": cmek_versions,
            "workload_cmek_crypto_erased": cmek_crypto_erased,
        },
        "iam": {"surviving_workload_sas": remaining_sas},
        "evidence_custody": evidence_custody,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CAGE RMF Step 7.6 System Disposition & Post-Teardown Verifier (POAM-2026-262)"
    )
    parser.add_argument("--project-id", required=True, help="Workload GCP Project ID")
    parser.add_argument(
        "--evidence-project-id", help="Persistent Evidence Custody Project ID"
    )
    parser.add_argument(
        "--env",
        required=True,
        choices=["dev", "staging", "prod"],
        help="Deployment tier",
    )
    parser.add_argument("--region", default="us-central1", help="GCP Region")
    parser.add_argument(
        "--namespace", default="governance-stack", help="Kubernetes namespace"
    )
    parser.add_argument(
        "--tf-dir", default="infra/targets/gcp-gke", help="Terraform root module path"
    )
    parser.add_argument("--var-file", help="Optional Terraform .tfvars file")
    parser.add_argument(
        "--ao-signoff-ref", help="Authorizing Official decommission sign-off reference"
    )
    parser.add_argument(
        "--crypto-erase-workload-cmek",
        action="store_true",
        help="Destroy workload cage-cmek-* key versions (SP 800-88 cryptographic erasure)",
    )
    parser.add_argument(
        "--disable-workload-signers",
        action="store_true",
        help="Disable active primary versions of workload KMS signing keys (archives public keys only)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan actions without mutating cloud state",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Run post-teardown read-back enumeration and emit JSON disposition report",
    )
    parser.add_argument(
        "--confirm-decommission",
        metavar="PROJECT_ID",
        help="Must equal --project-id to execute destructive teardown",
    )
    parser.add_argument(
        "--report-out", help="Optional path to write JSON disposition report"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_args(args)
    except ValueError as exc:
        print(f"❌ Refusing decommission: {exc}", file=sys.stderr)
        return 2

    teardown_summary: dict[str, Any] = {
        "actions": [],
        "errors": [],
        "dry_run": args.dry_run,
    }
    if not args.verify_only:
        teardown_summary = execute_teardown(args)

    verification = verify_disposition(args)
    report = {
        **verification,
        "mode": "verify_only"
        if args.verify_only
        else ("dry_run" if args.dry_run else "decommission"),
        "teardown": teardown_summary,
    }
    if teardown_summary["errors"]:
        report["overall_status"] = "FAIL"

    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    if args.dry_run:
        return 0 if not teardown_summary["errors"] else 1
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
