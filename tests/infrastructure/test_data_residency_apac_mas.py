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

"""
tests/infrastructure/test_data_residency_apac_mas.py
=====================================================
APAC_MAS data-residency gate tests.

Two classes:

- ``TestAPACMASResidencyArtifacts`` (``local``): repository artifacts for the
  APAC_MAS posture (tfvars, baseline, MAS TRM references) reference
  ``asia-southeast1``. Runs in every hermetic session, pinned to APAC_MAS by
  its region marker.
- ``TestAPACMASDeployedResidency`` (``integration``): GCS paths and buckets of
  a live deployment are confined to ``asia-southeast1``. Runs only when the
  deployment's ``cage-deployment`` ConfigMap sets APAC_MAS.

Regulatory basis: MAS TRM §4.2 (data residency), MAS Notice 655 (outsourcing),
MAS FEAT (fairness, ethics, accountability, transparency).

Run against a live APAC_MAS deployment:

    uv run pytest tests/infrastructure/ -v -m apac_mas --run-integration

Marks
-----
- ``apac_mas``    : APAC_MAS jurisdiction-specific test
- ``local``       : safe to run with no live services (CI default)
- ``integration`` : needs a live APAC_MAS deployment
"""

from __future__ import annotations

import os

import pytest

# ---------------------------------------------------------------------------
# Known non-APAC region substrings — any bucket/path containing these is a
# residency violation when CAGE_DEPLOYMENT_REGION == APAC_MAS.
# ---------------------------------------------------------------------------

_NON_APAC_REGIONS = (
    "us-central1",
    "us-east1",
    "us-west1",
    "us-west2",
    "us-west3",
    "us-west4",
    "northamerica-northeast1",
    "southamerica-east1",
    "europe-west1",
    "europe-west2",
    "europe-west3",
    "europe-west4",
    "europe-west6",
    "europe-north1",
    "europe-central2",
    # Short-form aliases
    "us-",
    "europe-",
    "northamerica-",
    "southamerica-",
)

_REQUIRED_APAC_REGION = "asia-southeast1"


def _assert_apac_region(value: str, label: str) -> None:
    """Assert that *value* references asia-southeast1 and no non-APAC region."""
    assert _REQUIRED_APAC_REGION in value, (
        f"{label} must reference '{_REQUIRED_APAC_REGION}', got: {value!r}"
    )
    for bad in _NON_APAC_REGIONS:
        assert bad not in value, (
            f"{label} must not reference non-APAC region '{bad}', got: {value!r}"
        )


# ---------------------------------------------------------------------------
# Test class
# ---------------------------------------------------------------------------


@pytest.mark.apac_mas
@pytest.mark.integration
class TestAPACMASDeployedResidency:
    """Gate tests for APAC_MAS data-residency compliance (MAS TRM §4.2).

    Checks the environment of a live APAC_MAS deployment run. The harness
    skips this class unless the deployment's ``cage-deployment`` ConfigMap
    sets ``CAGE_DEPLOYMENT_REGION=APAC_MAS``.
    """

    # ------------------------------------------------------------------
    # 1. GCS storage path residency
    # ------------------------------------------------------------------

    def test_gcs_storage_paths_are_apac_region(self) -> None:
        """All GCS storage paths configured via env vars must respect asia-southeast1 residency."""
        gcs_path_vars = [
            "GCS_BUCKET_PATH",
            "OSCAL_GCS_PATH",
            "AUDIT_GCS_PATH",
            "EVIDENCE_GCS_PATH",
            "COMPLIANCE_GCS_PATH",
        ]
        region_hints = (
            "us-",
            "europe-",
            "asia-",
            "australia-",
            "southamerica-",
            "northamerica-",
        )
        for var in gcs_path_vars:
            value = os.environ.get(var, "")
            if not value:
                # Variable not set — not a violation; skip this specific var
                continue
            for bad in _NON_APAC_REGIONS:
                assert bad not in value, (
                    f"{var} must not reference non-APAC region '{bad}', got: {value!r}"
                )
            if any(hint in value for hint in region_hints):
                _assert_apac_region(value, var)

    def test_live_worm_bucket_resides_in_apac_region(self) -> None:
        """Verify the live GCS evidence WORM bucket location is confined to asia-southeast1."""
        import subprocess

        project = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        bucket = os.environ.get("EVIDENCE_ARCHIVE_BUCKET", "").strip()
        if not bucket and project:
            env_name = os.environ.get("CAGE_ENV", "staging").strip() or "staging"
            if env_name in ("staging", "prod", "dev"):
                bucket = f"{project}-evidence-worm-{env_name}"
        if not bucket:
            pytest.skip(
                "Neither EVIDENCE_ARCHIVE_BUCKET nor GOOGLE_CLOUD_PROJECT set for live bucket check"
            )

        cmd = [
            "gcloud",
            "storage",
            "buckets",
            "describe",
            f"gs://{bucket}",
            "--format=value(location)",
        ]
        if project:
            cmd.extend(["--project", project])
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30, check=False
        )
        assert proc.returncode == 0, (
            f"Failed to describe live APAC_MAS WORM bucket gs://{bucket}: {proc.stderr.strip()}"
        )
        loc = proc.stdout.strip().lower()
        assert loc == _REQUIRED_APAC_REGION, (
            f"Live APAC_MAS WORM bucket gs://{bucket} must reside in '{_REQUIRED_APAC_REGION}', got {loc!r}"
        )

    def test_google_cloud_location_is_asia_southeast1(self) -> None:
        """GOOGLE_CLOUD_LOCATION must be asia-southeast1 for APAC_MAS deployments."""
        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "")
        if not location:
            pytest.skip(
                "GOOGLE_CLOUD_LOCATION not set — skipping location residency check"
            )
        assert location == _REQUIRED_APAC_REGION, (
            f"GOOGLE_CLOUD_LOCATION must be '{_REQUIRED_APAC_REGION}' for APAC_MAS deployment, "
            f"got {location!r}"
        )

    # ------------------------------------------------------------------
    # 2. COLD_TIER_BUCKET residency
    # ------------------------------------------------------------------

    def test_cold_tier_bucket_does_not_reference_non_apac_region(self) -> None:
        """COLD_TIER_BUCKET, when set, must not reference a non-APAC region."""
        bucket = os.environ.get("COLD_TIER_BUCKET", "")
        if not bucket:
            pytest.skip("COLD_TIER_BUCKET not set — skipping residency check")
        for bad in _NON_APAC_REGIONS:
            assert bad not in bucket, (
                f"COLD_TIER_BUCKET must not reference non-APAC region '{bad}', "
                f"got: {bucket!r}"
            )

    def test_cold_tier_bucket_references_apac_region_when_explicit(self) -> None:
        """COLD_TIER_BUCKET, when it contains a region string, must be asia-southeast1."""
        bucket = os.environ.get("COLD_TIER_BUCKET", "")
        if not bucket:
            pytest.skip("COLD_TIER_BUCKET not set — skipping residency check")
        # Only assert the positive APAC region if the bucket name embeds a region
        # (e.g. "cage-apac-mas-cold-asia-southeast1"). Generic names like
        # "cage-cold-tier" are acceptable without a region substring.
        if any(
            region_hint in bucket
            for region_hint in ("asia-", "europe-", "us-", "australia-")
        ):
            _assert_apac_region(bucket, "COLD_TIER_BUCKET")

    # ------------------------------------------------------------------
    # 3. OSCAL_S3_BUCKET residency
    # ------------------------------------------------------------------

    def test_oscal_s3_bucket_does_not_reference_non_apac_region(self) -> None:
        """OSCAL_S3_BUCKET, when set, must not reference a non-APAC region."""
        bucket = os.environ.get("OSCAL_S3_BUCKET", "")
        if not bucket:
            pytest.skip("OSCAL_S3_BUCKET not set — skipping residency check")
        for bad in _NON_APAC_REGIONS:
            assert bad not in bucket, (
                f"OSCAL_S3_BUCKET must not reference non-APAC region '{bad}', "
                f"got: {bucket!r}"
            )

    def test_oscal_s3_bucket_references_apac_region_when_explicit(self) -> None:
        """OSCAL_S3_BUCKET, when it contains a region string, must be asia-southeast1."""
        bucket = os.environ.get("OSCAL_S3_BUCKET", "")
        if not bucket:
            pytest.skip("OSCAL_S3_BUCKET not set — skipping residency check")
        if any(
            region_hint in bucket
            for region_hint in ("asia-", "europe-", "us-", "australia-")
        ):
            _assert_apac_region(bucket, "OSCAL_S3_BUCKET")


@pytest.mark.apac_mas
@pytest.mark.local
class TestAPACMASResidencyArtifacts:
    """Repository artifacts (tfvars, baselines) for the APAC_MAS posture."""

    # ------------------------------------------------------------------
    # 4. Terraform tfvars residency (apac-dev / apac-prod)
    # ------------------------------------------------------------------

    def test_apac_dev_tfvars_references_asia_southeast1(self) -> None:
        """infra/targets/gcp-gke/apac-dev.tfvars must reference asia-southeast1."""
        import pathlib

        tfvars_path = pathlib.Path("infra/targets/gcp-gke/apac-dev.tfvars")
        if not tfvars_path.exists():
            pytest.skip(f"{tfvars_path} not found — skipping tfvars residency check")
        content = tfvars_path.read_text()
        assert _REQUIRED_APAC_REGION in content, (
            f"apac-dev.tfvars must reference '{_REQUIRED_APAC_REGION}' for APAC_MAS posture"
        )

    def test_apac_prod_tfvars_references_asia_southeast1(self) -> None:
        """infra/targets/gcp-gke/apac-prod.tfvars must reference asia-southeast1."""
        import pathlib

        tfvars_path = pathlib.Path("infra/targets/gcp-gke/apac-prod.tfvars")
        if not tfvars_path.exists():
            pytest.skip(f"{tfvars_path} not found — skipping tfvars residency check")
        content = tfvars_path.read_text()
        assert _REQUIRED_APAC_REGION in content, (
            f"apac-prod.tfvars must reference '{_REQUIRED_APAC_REGION}' for APAC_MAS posture"
        )

    # ------------------------------------------------------------------
    # 5. APAC_MAS baseline config residency
    # ------------------------------------------------------------------

    def test_apac_mas_baseline_config_is_loadable(self) -> None:
        """APAC_MAS compliance baseline must resolve via catalog and be valid JSON."""
        import json

        from src.gateway.governance.jurisdiction.catalog import resolve_artifact

        baseline_path = resolve_artifact(
            "APAC_MAS", "config/compliance/APAC_MAS_BASELINE.json"
        )
        assert baseline_path.exists(), f"{baseline_path} not found"
        content = baseline_path.read_text()
        # Must be valid JSON
        data = json.loads(content)
        assert isinstance(data, dict), (
            "APAC_MAS_BASELINE.json must be a JSON object at the top level"
        )

    def test_apac_mas_baseline_config_references_asia_southeast1(self) -> None:
        """APAC_MAS compliance baseline must reference asia-southeast1."""
        from src.gateway.governance.jurisdiction.catalog import resolve_artifact

        baseline_path = resolve_artifact(
            "APAC_MAS", "config/compliance/APAC_MAS_BASELINE.json"
        )
        assert baseline_path.exists(), f"{baseline_path} not found"
        content = baseline_path.read_text()
        assert _REQUIRED_APAC_REGION in content, (
            f"APAC_MAS_BASELINE.json must reference '{_REQUIRED_APAC_REGION}'"
        )

    # ------------------------------------------------------------------
    # 6. MAS TRM §4.2 data residency reference in shared modules
    # ------------------------------------------------------------------

    def test_mas_trm_data_residency_referenced_in_compliance_bridge(self) -> None:
        """MAS TRM §4.2 data residency: asia-southeast1 must appear in compliance_bridge."""
        import pathlib

        bridge_dir = pathlib.Path("src/compliance_bridge")
        if not bridge_dir.exists():
            pytest.skip(
                "src/compliance_bridge/ not found — skipping MAS TRM §4.2 reference check"
            )
        found = False
        for py_file in bridge_dir.rglob("*.py"):
            try:
                if _REQUIRED_APAC_REGION in py_file.read_text():
                    found = True
                    break
            except (OSError, UnicodeDecodeError):
                continue
        if not found:
            # Also check gateway/governance as a fallback
            governance_dir = pathlib.Path("src/gateway/governance")
            if governance_dir.exists():
                for py_file in governance_dir.rglob("*.py"):
                    try:
                        if _REQUIRED_APAC_REGION in py_file.read_text():
                            found = True
                            break
                    except (OSError, UnicodeDecodeError):
                        continue
        assert found, (
            f"MAS TRM §4.2 requires '{_REQUIRED_APAC_REGION}' to be referenced in "
            "src/compliance_bridge/ or src/gateway/governance/ to enforce APAC data residency"
        )
