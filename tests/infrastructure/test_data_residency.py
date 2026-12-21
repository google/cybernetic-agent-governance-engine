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
tests/infrastructure/test_data_residency.py
===========================================
EU_ECB data-residency gate tests.

Two classes:

- ``TestEUECBResidencyArtifacts`` (``local``): repository artifacts for the
  EU_ECB posture (tfvars, baseline) reference ``europe-west1`` only. Runs in
  every hermetic session, pinned to EU_ECB by its region marker.
- ``TestEUECBDeployedResidency`` (``integration``): GCS paths and buckets of a
  live deployment are confined to ``europe-west1``. Runs only when the
  deployment's ``cage-deployment`` ConfigMap sets EU_ECB:

    uv run pytest tests/infrastructure/ -v -m eu_ecb --run-integration

Marks
-----
- ``eu_ecb``      : EU_ECB region-specific test
- ``local``       : safe to run with no live services (CI default)
- ``integration`` : needs a live EU_ECB deployment
"""

from __future__ import annotations

import os

import pytest

# ---------------------------------------------------------------------------
# Known non-EU region substrings — any bucket/path containing these is a
# residency violation when CAGE_DEPLOYMENT_REGION == EU_ECB.
# ---------------------------------------------------------------------------

_NON_EU_REGIONS = (
    "us-central1",
    "us-east1",
    "us-west1",
    "us-west2",
    "us-west3",
    "us-west4",
    "northamerica-northeast1",
    "southamerica-east1",
    "asia-east1",
    "asia-east2",
    "asia-northeast1",
    "asia-northeast2",
    "asia-northeast3",
    "asia-south1",
    "asia-southeast1",
    "asia-southeast2",
    "australia-southeast1",
    "australia-southeast2",
    # Short-form aliases
    "us-",
    "asia-",
    "australia-",
    "northamerica-",
    "southamerica-",
)

_REQUIRED_EU_REGION = "europe-west1"


def _assert_eu_region(value: str, label: str) -> None:
    """Assert that *value* references europe-west1 and no non-EU region."""
    assert _REQUIRED_EU_REGION in value, (
        f"{label} must reference '{_REQUIRED_EU_REGION}', got: {value!r}"
    )
    for bad in _NON_EU_REGIONS:
        assert bad not in value, (
            f"{label} must not reference non-EU region '{bad}', got: {value!r}"
        )


# ---------------------------------------------------------------------------
# Test class
# ---------------------------------------------------------------------------


@pytest.mark.eu_ecb
@pytest.mark.integration
class TestEUECBDeployedResidency:
    """Gate tests for EU_ECB data-residency compliance (GDPR Art. 44 / MAS TRM §4.2).

    Checks the environment of a live EU_ECB deployment run. The harness
    skips this class unless the deployment's ``cage-deployment`` ConfigMap
    sets ``CAGE_DEPLOYMENT_REGION=EU_ECB``.
    """

    # ------------------------------------------------------------------
    # 1. GCS storage path residency
    # ------------------------------------------------------------------

    def test_gcs_storage_paths_are_eu_region(self) -> None:
        """All GCS storage paths configured via env vars must be in europe-west1."""
        gcs_path_vars = [
            "GCS_BUCKET_PATH",
            "OSCAL_GCS_PATH",
            "AUDIT_GCS_PATH",
            "EVIDENCE_GCS_PATH",
            "COMPLIANCE_GCS_PATH",
        ]
        for var in gcs_path_vars:
            value = os.environ.get(var, "")
            if not value:
                # Variable not set — not a violation; skip this specific var
                continue
            _assert_eu_region(value, var)

    def test_google_cloud_location_is_europe_west1(self) -> None:
        """GOOGLE_CLOUD_LOCATION must be europe-west1 for EU_ECB enforcing deployments."""
        from src.gateway.governance.env_posture import is_enforcing

        if not is_enforcing():
            pytest.skip("Geographic location checks skipped in permissive posture")

        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "")
        if not location:
            pytest.skip(
                "GOOGLE_CLOUD_LOCATION not set — skipping location residency check"
            )
        assert location == _REQUIRED_EU_REGION, (
            f"GOOGLE_CLOUD_LOCATION must be '{_REQUIRED_EU_REGION}' for EU_ECB production, "
            f"got {location!r}"
        )

    # ------------------------------------------------------------------
    # 2. COLD_TIER_BUCKET residency
    # ------------------------------------------------------------------

    def test_cold_tier_bucket_does_not_reference_non_eu_region(self) -> None:
        """COLD_TIER_BUCKET, when set, must not reference a non-EU region."""
        bucket = os.environ.get("COLD_TIER_BUCKET", "")
        if not bucket:
            pytest.skip("COLD_TIER_BUCKET not set — skipping residency check")
        for bad in _NON_EU_REGIONS:
            assert bad not in bucket, (
                f"COLD_TIER_BUCKET must not reference non-EU region '{bad}', "
                f"got: {bucket!r}"
            )

    def test_cold_tier_bucket_references_eu_region_when_explicit(self) -> None:
        """COLD_TIER_BUCKET, when it contains a region string, must be europe-west1."""
        bucket = os.environ.get("COLD_TIER_BUCKET", "")
        if not bucket:
            pytest.skip("COLD_TIER_BUCKET not set — skipping residency check")
        # Only assert the positive EU region if the bucket name embeds a region
        # (e.g. "cage-eu-ecb-cold-europe-west1"). Generic names like
        # "cage-cold-tier" are acceptable without a region substring.
        if any(
            region_hint in bucket
            for region_hint in ("europe-", "us-", "asia-", "australia-")
        ):
            _assert_eu_region(bucket, "COLD_TIER_BUCKET")

    # ------------------------------------------------------------------
    # 3. OSCAL_S3_BUCKET residency
    # ------------------------------------------------------------------

    def test_oscal_s3_bucket_does_not_reference_non_eu_region(self) -> None:
        """OSCAL_S3_BUCKET, when set, must not reference a non-EU region."""
        bucket = os.environ.get("OSCAL_S3_BUCKET", "")
        if not bucket:
            pytest.skip("OSCAL_S3_BUCKET not set — skipping residency check")
        for bad in _NON_EU_REGIONS:
            assert bad not in bucket, (
                f"OSCAL_S3_BUCKET must not reference non-EU region '{bad}', "
                f"got: {bucket!r}"
            )

    def test_oscal_s3_bucket_references_eu_region_when_explicit(self) -> None:
        """OSCAL_S3_BUCKET, when it contains a region string, must be europe-west1."""
        bucket = os.environ.get("OSCAL_S3_BUCKET", "")
        if not bucket:
            pytest.skip("OSCAL_S3_BUCKET not set — skipping residency check")
        if any(
            region_hint in bucket
            for region_hint in ("europe-", "us-", "asia-", "australia-")
        ):
            _assert_eu_region(bucket, "OSCAL_S3_BUCKET")


@pytest.mark.eu_ecb
@pytest.mark.local
class TestEUECBResidencyArtifacts:
    """Repository artifacts (tfvars, baselines) for the EU_ECB posture."""

    # ------------------------------------------------------------------
    # 4. Terraform tfvars residency (eu-dev / eu-prod)
    # ------------------------------------------------------------------

    def test_eu_dev_tfvars_references_europe_west1(self) -> None:
        """infra/targets/gcp-gke/eu-dev.tfvars must reference europe-west1."""
        import pathlib

        tfvars_path = pathlib.Path("infra/targets/gcp-gke/eu-dev.tfvars")
        if not tfvars_path.exists():
            pytest.skip(f"{tfvars_path} not found — skipping tfvars residency check")
        content = tfvars_path.read_text()
        assert _REQUIRED_EU_REGION in content, (
            f"eu-dev.tfvars must reference '{_REQUIRED_EU_REGION}' for EU_ECB posture"
        )

    def test_eu_prod_tfvars_references_europe_west1(self) -> None:
        """infra/targets/gcp-gke/eu-prod.tfvars must reference europe-west1."""
        import pathlib

        tfvars_path = pathlib.Path("infra/targets/gcp-gke/eu-prod.tfvars")
        if not tfvars_path.exists():
            pytest.skip(f"{tfvars_path} not found — skipping tfvars residency check")
        content = tfvars_path.read_text()
        assert _REQUIRED_EU_REGION in content, (
            f"eu-prod.tfvars must reference '{_REQUIRED_EU_REGION}' for EU_ECB posture"
        )

    # ------------------------------------------------------------------
    # 5. EU_ECB baseline config residency
    # ------------------------------------------------------------------

    def test_eu_ecb_baseline_config_references_europe_west1(self) -> None:
        """config/compliance/EU_ECB_BASELINE.json must reference europe-west1."""
        import json

        from src.gateway.governance.jurisdiction.catalog import resolve_artifact

        baseline_path = resolve_artifact(
            "EU_ECB", "config/compliance/EU_ECB_BASELINE.json"
        )
        if not baseline_path.exists():
            pytest.skip(
                f"{baseline_path} not found — skipping baseline residency check"
            )
        content = baseline_path.read_text()
        assert _REQUIRED_EU_REGION in content, (
            f"EU_ECB_BASELINE.json must reference '{_REQUIRED_EU_REGION}'"
        )
        # Ensure no non-EU regions are embedded in the baseline
        data = json.loads(content)
        data_str = json.dumps(data)
        for bad in ("us-central1", "asia-southeast1", "us-east1"):
            assert bad not in data_str, (
                f"EU_ECB_BASELINE.json must not reference non-EU region '{bad}'"
            )


_NON_US_REGIONS = (
    "europe-",
    "asia-",
    "australia-",
    "southamerica-",
    "me-",
    "africa-",
)


@pytest.mark.us_fed
@pytest.mark.integration
class TestUSFEDDeployedResidency:
    """Live data-residency verification for US_FED deployments (FedRAMP / NIST SP 800-53 SA-9(5)).

    Executes when the deployed cluster's ``cage-deployment`` ConfigMap sets
    ``CAGE_DEPLOYMENT_REGION=US_FED`` (e.g. Gate W staging in ``us-central1``).
    """

    def test_google_cloud_location_is_us_region(self) -> None:
        """GOOGLE_CLOUD_LOCATION must resolve to a US region and never EU/APAC."""
        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "").strip().lower()
        if not location:
            pytest.skip("GOOGLE_CLOUD_LOCATION not set — skipping location check")
        assert location == "us" or location.startswith("us-"), (
            f"GOOGLE_CLOUD_LOCATION must be in 'us' / 'us-*' for US_FED, got {location!r}"
        )
        for bad in _NON_US_REGIONS:
            assert bad not in location, (
                f"GOOGLE_CLOUD_LOCATION must not reference non-US region '{bad}', got {location!r}"
            )

    def test_bucket_env_vars_do_not_reference_non_us_regions(self) -> None:
        """Configured bucket/path env vars must never embed EU or APAC regions."""
        for var in (
            "EVIDENCE_ARCHIVE_BUCKET",
            "OSCAL_S3_BUCKET",
            "COLD_TIER_BUCKET",
            "GCS_BUCKET_PATH",
            "EVIDENCE_GCS_PATH",
        ):
            val = os.environ.get(var, "").strip().lower()
            if not val:
                continue
            for bad in _NON_US_REGIONS:
                assert bad not in val, (
                    f"{var} must not reference non-US region '{bad}' under US_FED, got {val!r}"
                )

    def test_live_worm_bucket_resides_in_us_region(self) -> None:
        """Verify live US_FED WORM residency without requiring storage.buckets.get.

        ``cage-live-verifier`` intentionally omits ``roles/storage.legacyBucketReader``
        (``storage.buckets.get``; POAM-2026-220 / ``live_verifier.tf``). Instead of
        ``gcloud storage buckets describe``, validate live US residency from:
          1. Authenticated Compliance Bridge ``GET /v1/compliance/region-posture``
             (``cold_store_location`` & ``cold_store_residency_valid``),
          2. Object-level CMEK key locations (``storage.objects.list`` / ``get`` ->
             ``kms_key_name`` ``/locations/<loc>/``, which GCS enforces to equal the
             bucket location), and
          3. ``Deployment/compliance-bridge`` ``EVIDENCE_COLD_STORE_LOCATION`` when
             neither CMEK object metadata nor bridge internal token is available.
        """
        import json
        import re
        import subprocess
        import urllib.request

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

        def _assert_us_loc(loc: str, source_label: str) -> None:
            norm = loc.strip().lower()
            assert norm == "us" or norm.startswith("us-"), (
                f"Live US_FED WORM bucket gs://{bucket} ({source_label}) must reside in US / us-*, got {norm!r}"
            )
            for bad in _NON_US_REGIONS:
                assert bad not in norm, (
                    f"Live US_FED WORM bucket gs://{bucket} ({source_label}) violates US residency: {norm!r}"
                )

        verified_sources: list[str] = []

        # 1. Authenticated Compliance Bridge /v1/compliance/region-posture
        bridge_url = os.environ.get("COMPLIANCE_BRIDGE_URL", "").strip().rstrip("/")
        internal_token = (
            os.environ.get("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", "").strip()
            or os.environ.get("CAGE_INTERNAL_TOKEN", "").strip()
        )
        if bridge_url and internal_token:
            req = urllib.request.Request(
                f"{bridge_url}/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": internal_token},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                posture = json.loads(resp.read().decode("utf-8"))
            assert posture.get("region") == "US_FED", (
                f"Expected US_FED region posture, got {posture.get('region')!r}"
            )
            assert posture.get("cold_store_residency_valid") is True, (
                f"region-posture reported cold_store_residency_valid != True: {posture!r}"
            )
            _assert_us_loc(
                str(posture.get("cold_store_location") or ""),
                "/v1/compliance/region-posture",
            )
            verified_sources.append("region-posture")

        # 2. GCS object CMEK kms_key_name (/locations/<loc>/) via storage.objects.get
        try:
            from google.cloud import storage  # type: ignore[attr-defined]

            prev_cert_env = os.environ.get("GOOGLE_API_USE_CLIENT_CERTIFICATE")
            if prev_cert_env is None:
                os.environ["GOOGLE_API_USE_CLIENT_CERTIFICATE"] = "false"
            try:
                client = storage.Client(project=project or None)
                gcs_bucket = client.bucket(bucket)
                for prefix in ("evidence-stream/", "oscal-artifacts/", "live-tests/"):
                    blobs = list(gcs_bucket.list_blobs(prefix=prefix, max_results=2))
                    for blob_ref in blobs:
                        full_blob = gcs_bucket.get_blob(blob_ref.name)
                        kms_name = (
                            str(getattr(full_blob, "kms_key_name", "") or "").strip()
                            if full_blob is not None
                            else ""
                        )
                        match = re.search(r"/locations/([^/]+)/", kms_name)
                        if match:
                            _assert_us_loc(
                                match.group(1),
                                f"object CMEK kms_key_name ({blob_ref.name})",
                            )
                            verified_sources.append(f"object-cmek:{match.group(1)}")
                            break
                    if any(s.startswith("object-cmek:") for s in verified_sources):
                        break
            finally:
                if prev_cert_env is None:
                    os.environ.pop("GOOGLE_API_USE_CLIENT_CERTIFICATE", None)
        except Exception as exc:  # noqa: BLE001
            # Only tolerate client-cert mTLS channel errors when an authoritative
            # non-bucket check (e.g. region-posture) already proved residency.
            is_mtls_cert_err = "MutualTLSChannelError" in type(exc).__name__ or (
                "ClientCertError" in repr(exc)
            )
            if not (verified_sources and is_mtls_cert_err):
                pytest.fail(
                    f"Failed to verify US residency via object CMEK metadata for gs://{bucket}: {exc}"
                )

        # 3. Fallback to Deployment/compliance-bridge injected location env (POAM-2026-220)
        if not verified_sources:
            namespace = os.environ.get("NAMESPACE", "governance-stack").strip()
            proc = subprocess.run(
                [
                    "kubectl",
                    "get",
                    "deployment",
                    "compliance-bridge",
                    "-n",
                    namespace,
                    "-o",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                dep = json.loads(proc.stdout)
                env_map: dict[str, str] = {}
                for container in (
                    dep.get("spec", {})
                    .get("template", {})
                    .get("spec", {})
                    .get("containers", [])
                ):
                    for entry in container.get("env", []):
                        if (
                            isinstance(entry, dict)
                            and "name" in entry
                            and "value" in entry
                        ):
                            env_map[str(entry["name"])] = str(entry["value"])
                dep_bucket = env_map.get("EVIDENCE_COLD_STORE_BUCKET", "").strip()
                if dep_bucket:
                    assert dep_bucket == bucket, (
                        f"Deployment compliance-bridge points to {dep_bucket!r}, expected {bucket!r}"
                    )
                dep_loc = env_map.get("EVIDENCE_COLD_STORE_LOCATION", "").strip()
                if dep_loc:
                    _assert_us_loc(dep_loc, "deployment/compliance-bridge env")
                    verified_sources.append("deployment-env")

        assert verified_sources, (
            f"Could not verify US residency for gs://{bucket} via region-posture, object CMEK metadata, or compliance-bridge deployment env"
        )
