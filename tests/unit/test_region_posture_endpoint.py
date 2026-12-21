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
        assert body["normative_provider_tier"] == "unverified"
        assert body["normative_substantive_review_evaluated"] is None
        assert body["normative_endpoint_configured"] is True
        assert body["jurisdiction_requirements_valid"] is True
        assert body["jurisdiction_requirement_errors"] == []
        assert body["cold_store_location"] == "europe-west1"
        assert body["cold_store_residency_valid"] is True
        assert body["assessment_status"] == "satisfied"

        art22_path = resolve_logical_artifact(
            "compliance/lula/lula-validation-gdpr-art22.yaml", repo_root=REPO_ROOT
        )
        art22_doc = yaml.safe_load(art22_path.read_text(encoding="utf-8"))
        art22_api_payload = yaml.safe_load(
            art22_doc["component-definition"]["back-matter"]["resources"][1][
                "description"
            ]
        )
        ok_art22, detail_art22 = lula_gate.evaluate_rego_validate(
            art22_api_payload["provider"]["opa-spec"]["rego"],
            {"region_posture": body},
        )
        assert ok_art22 is True, detail_art22

        # Weakening the consensus threshold above EUR 7,500 must fail gdpr-art22 Rego.
        weakened_body = {
            **body,
            "merged_domains": {
                **body["merged_domains"],
                "finance": {
                    **body["merged_domains"]["finance"],
                    "consensus": {"threshold_usd": 10000.0},
                },
            },
        }
        ok_weak, _ = lula_gate.evaluate_rego_validate(
            art22_api_payload["provider"]["opa-spec"]["rego"],
            {"region_posture": weakened_body},
        )
        assert ok_weak is False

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
        assert static_body["normative_provider_tier"] == "static_stub"
        assert static_body["normative_substantive_review_evaluated"] is False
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

    @pytest.mark.covers(
        "src.compliance_bridge.metrics:evaluate_normative_provider_posture",
        "src.compliance_bridge.metrics:evaluate_region_posture",
    )
    def test_eu_ecb_orthogonal_provider_tier_and_substantive_review_states(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from src.compliance_bridge.metrics import evaluate_region_posture

        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
        monkeypatch.setenv("EVIDENCE_COLD_STORE_LOCATION", "europe-west1")
        monkeypatch.delenv("CAGE_NORMATIVE_PROVIDER_TIER", raising=False)
        ControlRegistry.reconfigure("EU_ECB")

        custody = _verified_custody_report(batches=1, failures=0)
        cm6 = _cm6_posture(region="EU_ECB", status="satisfied")

        # 1. Static provider is always static_stub + substantive_review=False.
        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER", "static")
        monkeypatch.delenv("CAGE_NORMATIVE_ENDPOINT", raising=False)
        static_report = evaluate_region_posture(cm6, custody)
        assert static_report.normative_provider_tier == "static_stub"
        assert static_report.normative_substantive_review_evaluated is False

        # 2. Non-static without stream observations defaults to unverified + None.
        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER", "provider_08")
        monkeypatch.setenv(
            "CAGE_NORMATIVE_ENDPOINT", "https://verdict.systems/api/cage"
        )
        unverified_report = evaluate_region_posture(cm6, custody)
        assert unverified_report.normative_provider_tier == "unverified"
        assert unverified_report.normative_substantive_review_evaluated is None

        # 3. Env var alone cannot self-promote to external_partner (only non-prod downgrades).
        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER_TIER", "external_partner")
        spoof_blocked = evaluate_region_posture(cm6, custody)
        assert spoof_blocked.normative_provider_tier == "unverified"
        monkeypatch.setenv("CAGE_NORMATIVE_PROVIDER_TIER", "reference_non_production")
        ref_downgrade = evaluate_region_posture(cm6, custody)
        assert ref_downgrade.normative_provider_tier == "reference_non_production"
        monkeypatch.delenv("CAGE_NORMATIVE_PROVIDER_TIER", raising=False)

        # 4. Partner sandbox before any FRIA call -> tier="partner_sandbox", evaluated=None.
        sandbox_boot_records = [
            {
                "type": "NORMATIVE_PROVIDER_POSTURE",
                "sequence": 1,
                "chain_id": "c1",
                "region": "EU_ECB",
                "normative_provider": "provider_08",
                "normative_provider_tier": "partner_sandbox",
            }
        ]
        sandbox_pre_fria = evaluate_region_posture(
            cm6, custody, stream_records=sandbox_boot_records
        )
        assert sandbox_pre_fria.normative_provider_tier == "partner_sandbox"
        assert sandbox_pre_fria.normative_substantive_review_evaluated is None

        # 5. Partner sandbox + SUBSTANTIVE_REVIEW_NOT_EVALUATED -> False.
        sandbox_structural_records = [
            *sandbox_boot_records,
            {
                "type": "GOVERNANCE_FRIA_OBSERVATION",
                "sequence": 2,
                "chain_id": "c1",
                "region": "EU_ECB",
                "normative_provider": "provider_08",
                "substantive_review_evaluated": False,
                "finding_codes": [
                    "CONSEQUENCE_TOKEN_MINTED",
                    "SUBSTANTIVE_REVIEW_NOT_EVALUATED",
                ],
            },
        ]
        sandbox_structural = evaluate_region_posture(
            cm6, custody, stream_records=sandbox_structural_records
        )
        assert sandbox_structural.normative_provider_tier == "partner_sandbox"
        assert sandbox_structural.normative_substantive_review_evaluated is False

        # 6. Production external_partner + SUBSTANTIVE_REVIEW_NOT_EVALUATED stays False
        #    (verifies tier and substantive-review dimensions remain strictly orthogonal).
        prod_structural_records = [
            {
                "type": "NORMATIVE_PROVIDER_POSTURE",
                "sequence": 1,
                "chain_id": "c2",
                "region": "EU_ECB",
                "normative_provider": "provider_08",
                "normative_provider_tier": "external_partner",
            },
            {
                "type": "GOVERNANCE_FRIA_OBSERVATION",
                "sequence": 2,
                "chain_id": "c2",
                "region": "EU_ECB",
                "normative_provider": "provider_08",
                "substantive_review_evaluated": True,
                "finding_codes": ["SUBSTANTIVE_REVIEW_NOT_EVALUATED"],
            },
        ]
        prod_structural = evaluate_region_posture(
            cm6, custody, stream_records=prod_structural_records
        )
        assert prod_structural.normative_provider_tier == "external_partner"
        assert prod_structural.normative_substantive_review_evaluated is False

        # 7. Production external_partner with clean FRIA evaluation -> True.
        prod_substantive_records = [
            prod_structural_records[0],
            {
                "type": "GOVERNANCE_FRIA_OBSERVATION",
                "sequence": 3,
                "chain_id": "c2",
                "region": "EU_ECB",
                "normative_provider": "provider_08",
                "substantive_review_evaluated": True,
                "finding_codes": ["CONSEQUENCE_TOKEN_MINTED"],
            },
        ]
        prod_substantive = evaluate_region_posture(
            cm6, custody, stream_records=prod_substantive_records
        )
        assert prod_substantive.normative_provider_tier == "external_partner"
        assert prod_substantive.normative_substantive_review_evaluated is True

    @pytest.mark.asyncio
    @pytest.mark.covers(
        "src.gateway.governance.normative_provider:NormativeProviderDaemon.boot_fetch",
        "src.gateway.governance.normative_provider:_record_fria_observation",
        "src.compliance_bridge.metrics:evaluate_normative_provider_posture",
    )
    async def test_gateway_discovery_and_fria_observation_drive_region_posture(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cage_jurisdiction_eu_ecb.fria_tier import FriaTier
        from cage_jurisdiction_spi.consequence_magnitude import ConsequenceMagnitudes
        from cage_jurisdiction_spi.contracts import ConsequenceMagnitude
        from cage_jurisdiction_spi.normative import NormativeBaseline
        from opentelemetry.sdk.trace import TracerProvider

        from src.compliance_bridge.metrics import evaluate_normative_provider_posture
        from src.gateway.governance import normative_provider as np_mod
        from src.gateway.governance.evidence import stream as stream_mod
        from src.integrations.provider_08 import Provider08NormativeProvider

        class _FakeSink:
            is_running = True
            _redis = object()

            def __init__(self) -> None:
                self.events: list[dict[str, object]] = []

            async def ingest(self, event: dict[str, object]) -> str:
                self.events.append(dict(event))
                return f"id-{len(self.events)}"

            def submit(self, event: dict[str, object]) -> None:
                self.events.append(dict(event))

        sink = _FakeSink()
        monkeypatch.setattr(stream_mod, "get_evidence_sink", lambda: sink)
        monkeypatch.delenv("CAGE_NORMATIVE_PROVIDER_TIER", raising=False)
        monkeypatch.setattr(np_mod, "_DISCOVERED_PROVIDER_TIERS", {})

        provider = Provider08NormativeProvider(
            endpoint="https://verdict.systems/api/cage",
            api_key="dev-only-insecure-placeholder",
        )
        daemon = np_mod.NormativeProviderDaemon(
            provider=provider, region="EU_ECB", provider_name="provider_08"
        )
        monkeypatch.setattr(daemon, "_write_profile", lambda _b: None)
        monkeypatch.setattr(daemon, "_reconfigure_registry", lambda: None)

        with (
            patch.object(
                provider,
                "probe_metadata",
                new=AsyncMock(return_value={"tier": "public_sandbox"}),
            ),
            patch.object(
                provider,
                "fetch_baseline",
                new=AsyncMock(
                    return_value=NormativeBaseline(
                        region="EU_ECB", profile={"controls": {"CTRL_FRIA_006": {}}}
                    )
                ),
            ),
            patch.object(
                provider,
                "validate_fria",
                new=AsyncMock(
                    return_value=np_mod.ValidationResult(
                        admitted=True,
                        findings=[
                            {"code": "CONSEQUENCE_TOKEN_MINTED"},
                            {"code": "SUBSTANTIVE_REVIEW_NOT_EVALUATED"},
                        ],
                    )
                ),
            ),
        ):
            await daemon.boot_fetch()
            await daemon.publish_posture(sink)

            assert evaluate_normative_provider_posture(
                sink.events, active_region="EU_ECB", normative_provider="provider_08"
            ) == ("partner_sandbox", None)

            tier = FriaTier(
                provider,
                region="EU_ECB",
                assessment_lookup=lambda _action: {
                    "assessed_at": datetime.now(timezone.utc).isoformat()
                },
                reassessment_interval_days=365,
                gate_timeout_seconds=5.0,
                consequence_magnitudes=ConsequenceMagnitudes(
                    (ConsequenceMagnitude("execute_trade", ()),)
                ),
            )
            tracer = TracerProvider().get_tracer(__name__)
            with tracer.start_as_current_span("test-fria"):
                violations = await tier.evaluate(
                    "execute_trade", {"notional_minor_units": 100}
                )
            assert violations == []

        assert evaluate_normative_provider_posture(
            sink.events, active_region="EU_ECB", normative_provider="provider_08"
        ) == ("partner_sandbox", False)
