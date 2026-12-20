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

"""Tests for authenticated GET /v1/compliance/region-posture and APAC_MAS Lula Rego."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml
from fastapi.testclient import TestClient

import scripts.check_lula_stub_count as lula_gate
import src.compliance_bridge.main as bridge_main
from src.compliance_bridge.evidence_verifier import (
    CustodyVerificationReport,
    VerificationFailure,
    VerifiedBatch,
)
from src.compliance_bridge.types import Cm6ThresholdsPosture
from src.gateway.governance.constants import ControlRegistry
from src.gateway.governance.evidence.cold_store import ColdStoreError
from src.gateway.governance.jurisdiction.catalog import resolve_logical_artifact

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
_TOKEN = "region-posture-internal-token"


def _verified_custody_report(
    *, batches: int = 2, failures: int = 0
) -> CustodyVerificationReport:
    verified = [
        VerifiedBatch(
            attestation_key=f"evidence-stream/2026/12/20/chain1/{i:012d}-{i:012d}.attestation.json",
            data_key=f"evidence-stream/2026/12/20/chain1/{i:012d}-{i:012d}.ndjson",
            chain_id="chain1",
            first_sequence=i,
            last_sequence=i,
            entries=1,
            first_prev_hash="0" * 64,
            last_record_hash=f"{i:064x}",
            key_id="kms-key-1",
            gap_declared=False,
            gap_expected_sequence=None,
            deployment_posture="staging",
        )
        for i in range(1, batches + 1)
    ]
    failure_list = [
        VerificationFailure(key=f"bad-{idx}", reason="hash_mismatch")
        for idx in range(failures)
    ]
    return CustodyVerificationReport(
        prefix="evidence-stream/",
        verified=verified,
        failures=failure_list,
    )


def _cm6_posture(
    *,
    region: str = "APAC_MAS",
    status: str = "satisfied",
    digest_mismatches: int = 0,
) -> Cm6ThresholdsPosture:
    return Cm6ThresholdsPosture(
        control_id="CM-6",
        assessment_status=status,
        thresholds_digest="b" * 64 if status == "satisfied" else "",
        region=region,
        active_region=region,
        schema_version=2,
        domain_sections=["finance"],
        decisions_checked=4,
        digest_mismatches=digest_mismatches,
        loaded_at_utc=datetime.now(tz=timezone.utc).isoformat(),
    )


@pytest.fixture(autouse=True)
def _restore_registry() -> object:
    prev_region = ControlRegistry().active_region or "US_FED"
    yield
    ControlRegistry.reconfigure(prev_region)
    if hasattr(bridge_main.app.state, "evidence_verifier"):
        delattr(bridge_main.app.state, "evidence_verifier")


class TestRegionPostureAuth:
    @pytest.mark.covers(
        "src.compliance_bridge.auth:require_internal_token#Missing X-Cage-Internal-Token or Authorization header",
    )
    def test_requires_internal_token_fail_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "prod")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        client = TestClient(bridge_main.app)
        assert client.get("/v1/compliance/region-posture").status_code == 401
        assert (
            client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": "wrong-token"},
            ).status_code
            == 401
        )

    @pytest.mark.covers(
        "src.compliance_bridge.auth:require_internal_token#CAGE_INTERNAL_TOKEN or COMPLIANCE_BRIDGE_INTERNAL_TOKEN not configured",
    )
    def test_missing_configured_token_returns_500_fail_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "prod")
        monkeypatch.delenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", raising=False)
        monkeypatch.delenv("CAGE_INTERNAL_TOKEN", raising=False)
        client = TestClient(bridge_main.app)
        resp = client.get(
            "/v1/compliance/region-posture",
            headers={"X-Cage-Internal-Token": "anything"},
        )
        assert resp.status_code == 500


class TestRegionPostureEvaluation:
    def test_apac_mas_happy_path_and_live_rego_satisfaction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        lula_gate.resolve_opa_binary()
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "APAC_MAS")
        monkeypatch.setenv("EVIDENCE_COLD_STORE_LOCATION", "asia-southeast1")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        ControlRegistry.reconfigure("APAC_MAS")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            return_value=_verified_custody_report(batches=2, failures=0)
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        with patch(
            "src.compliance_bridge.metrics.get_cm6_thresholds_posture",
            new=AsyncMock(return_value=_cm6_posture(region="APAC_MAS")),
        ):
            resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["region"] == "APAC_MAS"
        assert body["registry_region"] == "APAC_MAS"
        assert body["registry_matches_region"] is True
        assert body["thresholds_digest_valid"] is True
        assert body["digest_mismatches"] == 0
        finance = body["merged_domains"]["finance"]
        assert finance["confidence"]["min_trade_confidence"]["value"] == pytest.approx(
            0.96
        )
        assert finance["consensus"]["threshold_usd"] == pytest.approx(8500.0)
        assert finance["drawdown"]["limit"] == pytest.approx(0.045)
        assert body["cold_store_location"] == "asia-southeast1"
        assert "asia-southeast1" in body["allowed_cold_store_locations"]
        assert body["cold_store_residency_valid"] is True
        assert body["custody_verified"] is True
        assert body["custody_verified_batches"] == 2
        assert body["custody_failures"] == 0
        assert body["assessment_status"] == "satisfied"

        # Evaluate both APAC_MAS API manifests against the serialized endpoint payload.
        trm_path = resolve_logical_artifact(
            "compliance/lula/lula-validation-mas-trm-runtime.yaml", repo_root=REPO_ROOT
        )
        trm_doc = yaml.safe_load(trm_path.read_text(encoding="utf-8"))
        trm_payload = yaml.safe_load(
            trm_doc["component-definition"]["back-matter"]["resources"][0][
                "description"
            ]
        )
        ok_trm, detail_trm = lula_gate.evaluate_rego_validate(
            trm_payload["provider"]["opa-spec"]["rego"],
            {"region_posture": body},
        )
        assert ok_trm is True, detail_trm

        n655_path = resolve_logical_artifact(
            "compliance/lula/lula-validation-mas-n655-custody.yaml", repo_root=REPO_ROOT
        )
        n655_doc = yaml.safe_load(n655_path.read_text(encoding="utf-8"))
        n655_api_payload = yaml.safe_load(
            n655_doc["component-definition"]["back-matter"]["resources"][1][
                "description"
            ]
        )
        ok_n655, detail_n655 = lula_gate.evaluate_rego_validate(
            n655_api_payload["provider"]["opa-spec"]["rego"],
            {"region_posture": body},
        )
        assert ok_n655 is True, detail_n655

    def test_off_region_residency_fails_posture_and_rego(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        lula_gate.resolve_opa_binary()
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "APAC_MAS")
        monkeypatch.setenv("EVIDENCE_COLD_STORE_LOCATION", "us-central1")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        ControlRegistry.reconfigure("APAC_MAS")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            return_value=_verified_custody_report(batches=1, failures=0)
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        with patch(
            "src.compliance_bridge.metrics.get_cm6_thresholds_posture",
            new=AsyncMock(return_value=_cm6_posture(region="APAC_MAS")),
        ):
            resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["cold_store_residency_valid"] is False
        assert body["assessment_status"] == "not_satisfied"

        trm_path = resolve_logical_artifact(
            "compliance/lula/lula-validation-mas-trm-runtime.yaml", repo_root=REPO_ROOT
        )
        trm_doc = yaml.safe_load(trm_path.read_text(encoding="utf-8"))
        trm_payload = yaml.safe_load(
            trm_doc["component-definition"]["back-matter"]["resources"][0][
                "description"
            ]
        )
        ok_trm, _ = lula_gate.evaluate_rego_validate(
            trm_payload["provider"]["opa-spec"]["rego"],
            {"region_posture": body},
        )
        assert ok_trm is False

    @pytest.mark.covers_exempt(
        reason="pure-model: verifies non-raising RegionPostureReport assessment_status='not_satisfied' on registry mismatch and custody failure",
    )
    def test_custody_failures_and_registry_mismatch_fail_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "APAC_MAS")
        monkeypatch.setenv("EVIDENCE_COLD_STORE_LOCATION", "asia-southeast1")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        # Intentionally leave ControlRegistry on US_FED while deployment region is APAC_MAS
        ControlRegistry.reconfigure("US_FED")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            return_value=_verified_custody_report(batches=1, failures=1)
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        with patch(
            "src.compliance_bridge.metrics.get_cm6_thresholds_posture",
            new=AsyncMock(return_value=_cm6_posture(region="APAC_MAS")),
        ):
            resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["registry_matches_region"] is False
        assert body["custody_verified"] is False
        assert body["custody_failures"] == 1
        assert body["assessment_status"] == "not_satisfied"

    @pytest.mark.covers(
        "src.compliance_bridge.main:get_compliance_region_posture#EVIDENCE_STORE_UNAVAILABLE",
    )
    def test_cold_store_outage_returns_503(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "APAC_MAS")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        ControlRegistry.reconfigure("APAC_MAS")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            side_effect=ColdStoreError("gcs unreachable")
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        resp = client.get(
            "/v1/compliance/region-posture",
            headers={"X-Cage-Internal-Token": _TOKEN},
        )
        assert resp.status_code == 503
        assert resp.json()["detail"]["error"] == "EVIDENCE_STORE_UNAVAILABLE"

    @pytest.mark.covers(
        "src.compliance_bridge.main:get_compliance_region_posture#custody_integrity_error",
    )
    def test_custody_integrity_error_returns_503(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from src.compliance_bridge.evidence_custodian import (
            EvidenceCustodyIntegrityError,
        )

        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "APAC_MAS")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        ControlRegistry.reconfigure("APAC_MAS")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            return_value=_verified_custody_report(batches=1, failures=0)
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        with patch(
            "src.compliance_bridge.main.get_region_posture",
            new=AsyncMock(
                side_effect=EvidenceCustodyIntegrityError("bad custody signature")
            ),
        ):
            resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )
        assert resp.status_code == 503
        assert resp.json()["detail"]["error"] == "custody_integrity_error"

    def test_eu_ecb_surfaces_fria_tier_ctrl_and_normative_provider_posture(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
        monkeypatch.setenv("EVIDENCE_COLD_STORE_LOCATION", "europe-west1")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER", "provider_01")
        monkeypatch.setenv(
            "CAGE_NORMATIVE_ENDPOINT",
            "https://normative.hitl-test.internal/cage/validate",
        )
        ControlRegistry.reconfigure("EU_ECB")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            return_value=_verified_custody_report(batches=2, failures=0)
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        with patch(
            "src.compliance_bridge.metrics.get_cm6_thresholds_posture",
            new=AsyncMock(
                return_value=_cm6_posture(region="EU_ECB", status="satisfied")
            ),
        ):
            resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["region"] == "EU_ECB"
        assert body["registry_matches_region"] is True
        assert "CTRL_FRIA_006" in body["registry_control_ids"]
        assert body["jurisdiction_tiers"] == ["fria"]
        assert body["normative_provider"] == "provider_01"
        assert body["normative_endpoint_configured"] is True
        assert body["jurisdiction_requirements_valid"] is True
        assert body["jurisdiction_requirement_errors"] == []
        assert body["cold_store_location"] == "europe-west1"
        assert body["cold_store_residency_valid"] is True
        assert body["assessment_status"] == "satisfied"

    @pytest.mark.covers_exempt(
        reason="pure-model: verifies non-raising RegionPostureReport assessment_status='not_satisfied' on static provider and missing endpoint",
    )
    def test_eu_ecb_static_provider_or_missing_endpoint_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
        monkeypatch.setenv("EVIDENCE_COLD_STORE_LOCATION", "europe-west4")
        monkeypatch.setenv("COMPLIANCE_BRIDGE_INTERNAL_TOKEN", _TOKEN)
        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER", "static")
        monkeypatch.delenv("CAGE_NORMATIVE_ENDPOINT", raising=False)
        ControlRegistry.reconfigure("EU_ECB")

        verifier = MagicMock()
        verifier.verify_window = AsyncMock(
            return_value=_verified_custody_report(batches=1, failures=0)
        )
        bridge_main.app.state.evidence_verifier = verifier

        client = TestClient(bridge_main.app)
        with patch(
            "src.compliance_bridge.metrics.get_cm6_thresholds_posture",
            new=AsyncMock(
                return_value=_cm6_posture(region="EU_ECB", status="satisfied")
            ),
        ):
            static_resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )

        assert static_resp.status_code == 200
        static_body = static_resp.json()
        assert static_body["normative_provider"] == "static"
        assert static_body["jurisdiction_requirements_valid"] is False
        assert static_body["assessment_status"] == "not_satisfied"

        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER", "provider_01")
        with patch(
            "src.compliance_bridge.metrics.get_cm6_thresholds_posture",
            new=AsyncMock(
                return_value=_cm6_posture(region="EU_ECB", status="satisfied")
            ),
        ):
            no_endpoint_resp = client.get(
                "/v1/compliance/region-posture",
                headers={"X-Cage-Internal-Token": _TOKEN},
            )

        assert no_endpoint_resp.status_code == 200
        no_ep_body = no_endpoint_resp.json()
        assert no_ep_body["normative_endpoint_configured"] is False
        assert no_ep_body["assessment_status"] == "not_satisfied"
