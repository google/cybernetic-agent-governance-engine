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

"""Unit and planted-mutant tests for clean-project GCP bootstrap (`scripts/bootstrap_gcp_project.sh` and `scripts/gen_tfvars.py`) — POAM-2026-165, POAM-2026-187, POAM-2026-206."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from scripts import gen_tfvars

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP_SCRIPT = REPO_ROOT / "scripts" / "bootstrap_gcp_project.sh"

DANGEROUS_DEFAULT_COMPUTE_ROLES = (
    "roles/editor",
    "roles/storage.admin",
    "roles/storage.objectViewer",
    "roles/artifactregistry.writer",
    "roles/artifactregistry.createOnPushWriter",
    "roles/container.defaultNodeServiceAccount",
)

EXPECTED_APIS = {
    "container.googleapis.com",
    "compute.googleapis.com",
    "storage.googleapis.com",
    "artifactregistry.googleapis.com",
    "containerfilesystem.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudkms.googleapis.com",
    "binaryauthorization.googleapis.com",
    "containeranalysis.googleapis.com",
    "memorystore.googleapis.com",
    "redis.googleapis.com",
    "sqladmin.googleapis.com",
    "servicenetworking.googleapis.com",
    "networkconnectivity.googleapis.com",
    "privateca.googleapis.com",
    "secretmanager.googleapis.com",
    "iam.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "dns.googleapis.com",
    "accesscontextmanager.googleapis.com",
}


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _make_stub_bins(
    tmp_path: Path,
    *,
    describe_exists: bool = False,
    state_list_entries: list[str] | None = None,
    project_number: str = "",
    compute_default_sa_roles: list[str] | None = None,
) -> tuple[Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    log_file = tmp_path / "calls.log"
    log_file.write_text("", encoding="utf-8")

    describe_rc = "0" if describe_exists else "1"
    state_text = "\n".join(state_list_entries or [])
    compute_roles_file = tmp_path / "compute_default_sa_roles.txt"
    compute_roles_file.write_text(
        "\n".join(compute_default_sa_roles) + "\n" if compute_default_sa_roles else "",
        encoding="utf-8",
    )

    _write_executable(
        bin_dir / "gcloud",
        f"""#!/usr/bin/env bash
echo "gcloud $*" >> "{log_file}"
if [[ "$1" == "services" && "$2" == "enable" ]]; then
  svc_count=0
  for arg in "${{@:3}}"; do
    if [[ "$arg" != --* ]]; then
      svc_count=$((svc_count + 1))
    fi
  done
  if (( svc_count > 20 )); then
    echo "ERROR: (gcloud.services.enable) INVALID_ARGUMENT: Number of services must not exceed the maximum batch size (20). [SU_MAX_BATCH_SIZE_EXCEEDED]" >&2
    exit 1
  fi
fi
if [[ "$*" == *"config get-value project"* ]]; then
  echo "${{STUB_DEFAULT_PROJECT:-}}"
  exit 0
fi
if [[ "$*" == *"config get-value account"* ]]; then
  echo "${{STUB_ACTIVE_ACCOUNT:-operator@example.com}}"
  exit 0
fi
if [[ "$*" == *"auth print-access-token"* ]]; then
  echo "stub-token"
  exit 0
fi
if [[ "$1" == "projects" && "$2" == "describe" ]]; then
  if [[ -n "{project_number}" ]]; then
    echo "{project_number}"
    exit 0
  fi
  exit {describe_rc}
fi
if [[ "$1" == "projects" && "$2" == "get-iam-policy" ]]; then
  cat "{compute_roles_file}"
  exit 0
fi
if [[ "$*" == *" describe "* ]]; then
  exit {describe_rc}
fi
exit 0
""",
    )

    _write_executable(
        bin_dir / "curl",
        f"""#!/usr/bin/env bash
echo "curl $*" >> "{log_file}"
if [[ "$*" == *"-w %{{http_code}}"* ]]; then
  if [[ "{describe_rc}" == "0" ]]; then
    printf "200"
  else
    printf "404"
  fi
fi
exit 0
""",
    )

    state_file = tmp_path / "state_list.txt"
    state_file.write_text(state_text, encoding="utf-8")

    _write_executable(
        bin_dir / "terraform",
        f"""#!/usr/bin/env bash
echo "terraform $*" >> "{log_file}"
if [[ "$*" == *" state list"* ]]; then
  cat "{state_file}"
  exit 0
fi
exit 0
""",
    )

    return bin_dir, log_file


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_rejects_missing_project(tmp_path: Path) -> None:
    bin_dir, _ = _make_stub_bins(tmp_path)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "PROJECT_ID": "",
        "STUB_DEFAULT_PROJECT": "",
    }
    proc = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "--project or PROJECT_ID is required" in proc.stderr


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_rejects_invalid_env(tmp_path: Path) -> None:
    bin_dir, _ = _make_stub_bins(tmp_path)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
    }
    proc = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT), "--project=demo-proj", "--env=invalid"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "--env must be one of: dev, staging, prod" in proc.stderr


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_enables_all_21_required_apis_and_creates_foundational_resources(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _make_stub_bins(tmp_path, describe_exists=False)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
    }
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=clean-proj-01",
            "--env=staging",
            "--region=us-central1",
            "--deployer-sa=sa-cage-deployer@clean-proj-01.iam.gserviceaccount.com",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    calls = log_file.read_text(encoding="utf-8")

    # PF1 / EF1: All 21 required APIs are enabled, compute.googleapis.com is enabled
    # first in its own call before dependent APIs, and every call passes <= 20 APIs.
    for api in EXPECTED_APIS:
        assert api in calls, f"Missing required API in bootstrap: {api}"
    service_enable_lines = [
        line
        for line in calls.splitlines()
        if line.startswith("gcloud services enable ")
    ]
    assert len(service_enable_lines) >= 2
    assert (
        service_enable_lines[0]
        == "gcloud services enable compute.googleapis.com --project=clean-proj-01 --quiet"
    )
    for line in service_enable_lines:
        services_in_call = [tok for tok in line.split()[3:] if not tok.startswith("--")]
        assert 1 <= len(services_in_call) <= 20, (
            f"gcloud services enable batch size must be 1..20 (EF1), got {len(services_in_call)}: {line}"
        )

    # PF2: Remote Terraform state bucket created and versioned.
    assert "gcloud storage buckets create gs://clean-proj-01-tfstate" in calls
    assert (
        "gcloud storage buckets update gs://clean-proj-01-tfstate --project=clean-proj-01 --versioning"
        in calls
    )

    # PF4: Artifact Registry gcr.io repository and Cloud Build bucket created.
    assert "gcloud artifacts repositories create gcr.io" in calls
    assert "gcloud storage buckets create gs://clean-proj-01_cloudbuild" in calls

    # PF3: Dedicated Cloud Build SA, KMS keyring/key, Container Analysis note, and BinAuthz attestor created.
    assert "gcloud iam service-accounts create cage-cloudbuild-staging" in calls
    assert "gcloud kms keyrings create cage-signing-staging" in calls
    assert "gcloud kms keys create binauthz-attestor" in calls
    assert "--protection-level=hsm" in calls
    assert "notes?noteId=cage-build-attestor-note-staging" in calls
    assert (
        "gcloud container binauthz attestors create cage-build-attestor-staging"
        in calls
    )
    assert "gcloud container binauthz attestors public-keys add" in calls

    # PF10: Deployer SA granted roles/cloudkms.publicKeyViewer on the project.
    assert (
        "gcloud projects add-iam-policy-binding clean-proj-01 "
        "--member=serviceAccount:sa-cage-deployer@clean-proj-01.iam.gserviceaccount.com "
        "--role=roles/cloudkms.publicKeyViewer"
    ) in calls

    # EF7c: Deployer SA granted roles/networkconnectivity.consumerNetworkAdmin on the project.
    assert (
        "gcloud projects add-iam-policy-binding clean-proj-01 "
        "--member=serviceAccount:sa-cage-deployer@clean-proj-01.iam.gserviceaccount.com "
        "--role=roles/networkconnectivity.consumerNetworkAdmin"
    ) in calls

    # POAM-2026-307: Non-prod deployer SA granted Connect Gateway roles for Stage 2 Terraform.
    for cg_role in ("roles/gkehub.gatewayAdmin", "roles/gkehub.viewer"):
        assert (
            "gcloud projects add-iam-policy-binding clean-proj-01 "
            "--member=serviceAccount:sa-cage-deployer@clean-proj-01.iam.gserviceaccount.com "
            f"--role={cg_role}"
        ) in calls

    # EF8a: Google-managed service agents materialized before CMEK / sink IAM bindings.
    for svc in (
        "sqladmin.googleapis.com",
        "memorystore.googleapis.com",
        "redis.googleapis.com",
        "container.googleapis.com",
        "logging.googleapis.com",
    ):
        assert f"gcloud beta services identity create --service={svc}" in calls
    assert "gcloud storage service-agent --project=clean-proj-01" in calls
    assert "gcloud logging settings describe --project=clean-proj-01" in calls


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_import_state_imports_missing_and_skips_existing(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _make_stub_bins(
        tmp_path,
        describe_exists=True,
        state_list_entries=[
            "google_service_account.cloudbuild",
            "google_kms_key_ring.signing",
        ],
    )
    tf_dir = tmp_path / "tf"
    tf_dir.mkdir(parents=True, exist_ok=True)
    (tf_dir / "staging.tfvars").write_text(
        'environment = "staging"\n', encoding="utf-8"
    )

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
    }
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=recycled-proj",
            "--env=staging",
            "--region=us-central1",
            f"--tf-dir={tf_dir}",
            "--import-state",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    calls = log_file.read_text(encoding="utf-8")
    # Already in state -> must NOT be re-imported; EF4 flag passed to terraform import.
    assert "import" in calls
    assert "-var=bootstrap_without_cluster=true" in calls
    assert "google_service_account.cloudbuild" not in calls
    assert "google_kms_key_ring.signing " not in calls

    # Missing from state -> imported into Terraform state (PF8 / PF3).
    assert (
        "google_kms_crypto_key.binauthz_attestor "
        "projects/recycled-proj/locations/us-central1/keyRings/cage-signing-staging/cryptoKeys/binauthz-attestor"
    ) in calls
    assert (
        "google_kms_crypto_key.gateway_seal "
        "projects/recycled-proj/locations/us-central1/keyRings/cage-signing-staging/cryptoKeys/gateway-seal"
    ) in calls
    assert (
        "module.kms[0].google_kms_key_ring.keyring "
        "projects/recycled-proj/locations/us-central1/keyRings/cage-keyring-staging"
    ) in calls
    assert (
        "google_container_analysis_note.build_attestor_note[0] "
        "projects/recycled-proj/notes/cage-build-attestor-note-staging"
    ) in calls
    assert (
        "google_binary_authorization_attestor.build_attestor[0] "
        "projects/recycled-proj/attestors/cage-build-attestor-staging"
    ) in calls
    # google_storage_bucket_object does not support terraform import; must not be imported.
    assert "signing_key_manifest" not in calls


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_retries_transient_iam_sa_propagation_failure(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _make_stub_bins(tmp_path, describe_exists=False)
    marker = tmp_path / "iam_first_attempt"
    gcloud_path = bin_dir / "gcloud"
    gcloud_body = gcloud_path.read_text(encoding="utf-8").replace(
        "exit 0\n",
        f"""if [[ "$*" == *"add-iam-policy-binding"* && ! -f "{marker}" ]]; then
  touch "{marker}"
  echo "ERROR: (gcloud.projects.add-iam-policy-binding) INVALID_ARGUMENT: Service account cage-cloudbuild-staging@clean-proj-02.iam.gserviceaccount.com does not exist." >&2
  exit 1
fi
exit 0
""",
    )
    _write_executable(gcloud_path, gcloud_body)

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "BOOTSTRAP_IAM_RETRY_BASE_SLEEP": "0",
    }
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=clean-proj-02",
            "--env=staging",
            "--region=us-central1",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Waiting 0s for GCP IAM service-account propagation" in proc.stderr
    calls = log_file.read_text(encoding="utf-8")
    assert calls.count("--role=roles/logging.logWriter") == 2


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_import_state_undeletes_tombstoned_wif_pool_and_provider(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _make_stub_bins(tmp_path, describe_exists=False)
    pool_undel = tmp_path / "pool_undeleted"
    prov_undel = tmp_path / "prov_undeleted"
    gcloud_path = bin_dir / "gcloud"
    gcloud_body = gcloud_path.read_text(encoding="utf-8").replace(
        'if [[ "$*" == *" describe "* ]]; then\n  exit 1\nfi',
        f"""if [[ "$*" == *"workload-identity-pools undelete"* ]]; then
  touch "{pool_undel}"
  exit 0
fi
if [[ "$*" == *"workload-identity-pools providers undelete"* ]]; then
  touch "{prov_undel}"
  exit 0
fi
if [[ "$*" == *"workload-identity-pools providers describe"* ]]; then
  if [[ -f "{prov_undel}" ]]; then echo "ACTIVE"; else echo "DELETED"; fi
  exit 0
fi
if [[ "$*" == *"workload-identity-pools describe"* ]]; then
  if [[ -f "{pool_undel}" ]]; then echo "ACTIVE"; else echo "DELETED"; fi
  exit 0
fi
if [[ "$*" == *" describe "* ]]; then
  exit 1
fi""",
    )
    _write_executable(gcloud_path, gcloud_body)

    tf_dir = tmp_path / "tf"
    tf_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=recycled-wif-proj",
            "--env=staging",
            "--region=us-central1",
            f"--tf-dir={tf_dir}",
            "--import-state",
        ],
        env={**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log_file.read_text(encoding="utf-8")
    assert "workload-identity-pools undelete github-actions" in calls
    assert "workload-identity-pools providers undelete github" in calls
    assert (
        "google_iam_workload_identity_pool.github_actions "
        "projects/recycled-wif-proj/locations/global/workloadIdentityPools/github-actions"
    ) in calls
    assert (
        "google_iam_workload_identity_pool_provider.github "
        "projects/recycled-wif-proj/locations/global/workloadIdentityPools/github-actions/providers/github"
    ) in calls


def test_gen_tfvars_succeeds_without_kms_governance_key_and_omits_undeclared_var(
    tmp_path: Path,
) -> None:
    env_file = tmp_path / ".env"
    out_file = tmp_path / "terraform.auto.tfvars"
    # Clean-project .env without KMS_GOVERNANCE_KEY (keys are created by kms_signing.tf).
    env_file.write_text(
        'OTEL_EXPORTER_OTLP_HEADERS="Authorization=Basic dGVzdDp0ZXN0"\n',
        encoding="utf-8",
    )

    rc = gen_tfvars.main(["--env", str(env_file), "--output", str(out_file)])
    assert rc == 0
    rendered = out_file.read_text(encoding="utf-8")
    assert "otel_exporter_otlp_headers" in rendered
    assert "kms_governance_key" not in rendered


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_retries_transient_artifact_registry_api_propagation(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _make_stub_bins(tmp_path, describe_exists=False)
    marker = tmp_path / "ar_first_attempt"
    gcloud_path = bin_dir / "gcloud"
    gcloud_body = gcloud_path.read_text(encoding="utf-8").replace(
        "exit 0\n",
        f"""if [[ "$*" == *"artifacts repositories create"* && ! -f "{marker}" ]]; then
  touch "{marker}"
  echo "ERROR: (gcloud.artifacts.repositories.create) PERMISSION_DENIED: Permission 'artifactregistry.repositories.create' denied" >&2
  exit 1
fi
exit 0
""",
    )
    _write_executable(gcloud_path, gcloud_body)

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "BOOTSTRAP_IAM_RETRY_BASE_SLEEP": "0",
    }
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=clean-proj-03",
            "--env=staging",
            "--region=us-central1",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log_file.read_text(encoding="utf-8")
    assert calls.count("artifacts repositories create gcr.io") == 2


def _run_and_assert_default_compute_sa_deprivileged(
    script_path: Path, work_dir: Path
) -> None:
    """Oracle for POAM-2026-165 and POAM-2026-187 default Compute SA de-privileging."""
    work_dir.mkdir(parents=True, exist_ok=True)
    synthetic_project_number = "123456789012"
    compute_sa = f"{synthetic_project_number}-compute@developer.gserviceaccount.com"
    bin_dir, log_file = _make_stub_bins(
        work_dir,
        describe_exists=False,
        project_number=synthetic_project_number,
        compute_default_sa_roles=[
            *DANGEROUS_DEFAULT_COMPUTE_ROLES,
            "roles/logging.logWriter",
            "roles/cloudtrace.agent",
        ],
    )
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "BOOTSTRAP_IAM_RETRY_BASE_SLEEP": "0",
    }
    proc = subprocess.run(
        [
            "bash",
            str(script_path),
            "--project=clean-proj-sa",
            "--env=staging",
            "--region=us-central1",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "[AC-6 / POAM-2026-187]" in proc.stdout

    calls = log_file.read_text(encoding="utf-8")
    assert (
        "gcloud projects describe clean-proj-sa --format=value(projectNumber)" in calls
    )
    policy_query = (
        "gcloud projects get-iam-policy clean-proj-sa "
        "--flatten=bindings[].members "
        f"--filter=bindings.members:serviceAccount:{compute_sa} "
        "--format=value(bindings.role)"
    )
    assert policy_query in calls
    assert calls.index("gcloud services enable compute.googleapis.com") < calls.index(
        policy_query
    )

    for role in DANGEROUS_DEFAULT_COMPUTE_ROLES:
        expected_revoke = (
            "gcloud projects remove-iam-policy-binding clean-proj-sa "
            f"--member=serviceAccount:{compute_sa} "
            f"--role={role} "
            "--condition=None --quiet"
        )
        assert expected_revoke in calls, f"Expected bootstrap to revoke {role}"

    for benign_role in ("roles/logging.logWriter", "roles/cloudtrace.agent"):
        assert (
            f"remove-iam-policy-binding clean-proj-sa --member=serviceAccount:{compute_sa} --role={benign_role}"
            not in calls
        )


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_deprivileges_default_compute_sa_dangerous_roles(
    tmp_path: Path,
) -> None:
    """POAM-2026-165 / POAM-2026-187: revoke all automatic default roles on <PROJECT_NUMBER>-compute@developer.gserviceaccount.com."""
    _run_and_assert_default_compute_sa_deprivileged(BOOTSTRAP_SCRIPT, tmp_path)


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_revokes_only_present_editor_and_storage_admin_bindings(
    tmp_path: Path,
) -> None:
    """POAM-2026-165 / POAM-2026-187: idempotently revoke only held dangerous roles (roles/editor, roles/storage.admin)."""
    synthetic_project_number = "123456789012"
    compute_sa = f"{synthetic_project_number}-compute@developer.gserviceaccount.com"
    bin_dir, log_file = _make_stub_bins(
        tmp_path,
        describe_exists=False,
        project_number=synthetic_project_number,
        compute_default_sa_roles=[
            "roles/editor",
            "roles/storage.admin",
            "roles/logging.logWriter",
        ],
    )
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=clean-proj-subset",
            "--env=staging",
            "--region=us-central1",
        ],
        env={
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            "BOOTSTRAP_IAM_RETRY_BASE_SLEEP": "0",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log_file.read_text(encoding="utf-8")
    remove_lines = [
        line
        for line in calls.splitlines()
        if line.startswith("gcloud projects remove-iam-policy-binding ")
    ]
    assert len(remove_lines) == 2
    assert (
        f"gcloud projects remove-iam-policy-binding clean-proj-subset --member=serviceAccount:{compute_sa} --role=roles/editor --condition=None --quiet"
        in remove_lines
    )
    assert (
        f"gcloud projects remove-iam-policy-binding clean-proj-subset --member=serviceAccount:{compute_sa} --role=roles/storage.admin --condition=None --quiet"
        in remove_lines
    )


@pytest.mark.allow_hermetic_gcloud
@pytest.mark.parametrize(
    "benign_roles",
    [
        [],
        ["roles/logging.logWriter", "roles/cloudtrace.agent"],
    ],
    ids=["empty-bindings", "benign-roles-only"],
)
def test_bootstrap_succeeds_cleanly_when_default_compute_sa_holds_no_dangerous_roles(
    tmp_path: Path, benign_roles: list[str]
) -> None:
    """POAM-2026-165 / POAM-2026-187: succeed cleanly without remove-iam-policy-binding when no dangerous role is held."""
    synthetic_project_number = "123456789012"
    compute_sa = f"{synthetic_project_number}-compute@developer.gserviceaccount.com"
    bin_dir, log_file = _make_stub_bins(
        tmp_path,
        describe_exists=False,
        project_number=synthetic_project_number,
        compute_default_sa_roles=benign_roles,
    )
    proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=clean-proj-clean-sa",
            "--env=staging",
            "--region=us-central1",
        ],
        env={
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            "BOOTSTRAP_IAM_RETRY_BASE_SLEEP": "0",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "holds no dangerous automatic default roles" in proc.stdout
    calls = log_file.read_text(encoding="utf-8")
    assert f"--filter=bindings.members:serviceAccount:{compute_sa}" in calls
    assert "remove-iam-policy-binding" not in calls


@pytest.mark.allow_hermetic_gcloud
@pytest.mark.parametrize(
    ("mutant_id", "target", "replacement"),
    [
        ("BS-M1", '    "roles/editor"\n', ""),
        ("BS-M2", '    "roles/storage.admin"\n', ""),
        (
            "BS-M3",
            'PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format=\'value(projectNumber)\' 2>/dev/null || true)"',
            'PROJECT_NUMBER=""',
        ),
        (
            "BS-M4",
            'retry_gcloud_iam gcloud projects remove-iam-policy-binding "$PROJECT_ID"',
            "true",
        ),
    ],
)
def test_bootstrap_default_compute_sa_planted_mutants_are_killed(
    tmp_path: Path, mutant_id: str, target: str, replacement: str
) -> None:
    """POAM-2026-165 / POAM-2026-187 planted-mutant verification (BS-M1..BS-M4)."""
    original_text = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")
    assert target in original_text, f"Planted mutant target missing for {mutant_id}"
    mutated_script = tmp_path / f"bootstrap_{mutant_id}.sh"
    _write_executable(mutated_script, original_text.replace(target, replacement, 1))

    with pytest.raises(AssertionError):
        _run_and_assert_default_compute_sa_deprivileged(
            mutated_script, tmp_path / mutant_id
        )


@pytest.mark.allow_hermetic_gcloud
def test_bootstrap_enables_connect_gateway_apis_only_in_non_prod(
    tmp_path: Path,
) -> None:
    """POAM-2026-307: non-prod bootstraps enable Fleet/Connect Gateway APIs; prod skips them."""
    connect_gw_apis = (
        "gkehub.googleapis.com",
        "gkeconnect.googleapis.com",
        "connectgateway.googleapis.com",
    )

    staging_bin, staging_log = _make_stub_bins(
        tmp_path / "staging", describe_exists=False
    )
    staging_proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=staging-cgw-proj",
            "--env=staging",
            "--region=us-central1",
        ],
        env={**os.environ, "PATH": f"{staging_bin}:{os.environ.get('PATH', '')}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert staging_proc.returncode == 0, staging_proc.stderr
    staging_calls = staging_log.read_text(encoding="utf-8")
    for api in connect_gw_apis:
        assert api in staging_calls
    assert "services identity create --service=gkehub.googleapis.com" in staging_calls

    prod_bin, prod_log = _make_stub_bins(tmp_path / "prod", describe_exists=False)
    prod_proc = subprocess.run(
        [
            "bash",
            str(BOOTSTRAP_SCRIPT),
            "--project=prod-cgw-proj",
            "--env=prod",
            "--region=us-central1",
            "--deployer-sa=sa-cage-deployer@prod-cgw-proj.iam.gserviceaccount.com",
        ],
        env={**os.environ, "PATH": f"{prod_bin}:{os.environ.get('PATH', '')}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert prod_proc.returncode == 0, prod_proc.stderr
    prod_calls = prod_log.read_text(encoding="utf-8")
    for api in connect_gw_apis:
        assert api not in prod_calls
    assert "services identity create --service=gkehub.googleapis.com" not in prod_calls
    assert "roles/gkehub.gatewayAdmin" not in prod_calls
    assert "roles/gkehub.viewer" not in prod_calls


# Regression coverage binding: POAM-2026-165, POAM-2026-187, POAM-2026-206, POAM-2026-307
