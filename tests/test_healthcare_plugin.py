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

"""Healthcare plugin tests (domain-gated, marker: healthcare).

Plugin-local behaviour tests. Per analysis §9.3, a healthcare gate
failure must not block a finance release — this suite is additive.
"""

from unittest.mock import MagicMock

import pytest


@pytest.mark.healthcare
@pytest.mark.local
@pytest.mark.usefixtures("connected_evidence_sink")
class TestHealthcarePlugin:
    """Healthcare plugin local tests."""

    def test_plugin_metadata(self):
        """Healthcare plugin has correct name and version."""
        from src.cage_healthcare.plugin import HealthcareCagePlugin

        plugin = HealthcareCagePlugin()
        assert plugin.name == "healthcare"
        assert plugin.api_version == "2.0"

    def test_serum_concentration_barrier_declarative(self):
        """Barrier declaration carries no executable logic beyond properties."""
        from src.cage_healthcare.invariants import SerumConcentrationBarrier

        barrier = SerumConcentrationBarrier()

        # Verify all declarative fields
        assert barrier.invariant_id == "healthcare.serum_concentration"
        assert barrier.state_key == "safety:serum_concentration"
        assert (
            barrier.threshold_key == "domains.healthcare.min_therapeutic_concentration"
        )
        assert barrier.gamma == 0.4

        # Verify it's data-only (no methods beyond properties)
        callable_attrs = [
            name
            for name in dir(barrier)
            if not name.startswith("_") and callable(getattr(barrier, name))
        ]
        # Should have no domain logic methods
        assert len(callable_attrs) == 0

    def test_dose_barrier_tier_properties(self):
        """DoseBarrierTier has correct phase, order, tier_name."""
        from src.cage_healthcare.invariants import (
            SerumConcentrationBarrier,
            healthcare_cost_resolver,
        )
        from src.cage_healthcare.tiers.dose_barrier_tier import DoseBarrierTier
        from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction

        cbf = ControlBarrierFunction(
            SerumConcentrationBarrier(),
            cost_resolver=healthcare_cost_resolver,
            skip_epoch_seed=True,
        )
        tier = DoseBarrierTier(cbf)

        assert tier.tier_name == "dose_barrier"
        assert tier.phase == 2
        assert tier.order == 3

    def test_clinical_consensus_tier_properties(self):
        """ClinicalConsensusTier has correct phase, order, tier_name."""
        from src.cage_healthcare.tiers.clinical_consensus_tier import (
            ClinicalConsensusTier,
            load_healthcare_critics,
        )
        from src.gateway.governance.null_components import NullConsensusProvider

        tier = ClinicalConsensusTier(NullConsensusProvider())

        assert tier.tier_name == "clinical_consensus"
        assert tier.phase == 1
        assert tier.order == 5
        critics = load_healthcare_critics()
        assert [c.role for c in critics] == [
            "Pharmacist Reviewer",
            "Attending Physician",
            "Clinical Ethics",
        ]

    def test_healthcare_constants_defined(self):
        """HEALTHCARE_GOVERNED_ACTIONS frozenset is populated."""
        from src.cage_healthcare.constants import HEALTHCARE_GOVERNED_ACTIONS

        assert isinstance(HEALTHCARE_GOVERNED_ACTIONS, frozenset)
        assert "administer_dose" in HEALTHCARE_GOVERNED_ACTIONS
        assert len(HEALTHCARE_GOVERNED_ACTIONS) >= 1

    def test_dose_order_model(self):
        """DoseOrder Pydantic model validates correctly."""
        from src.cage_healthcare.tools.dose_order import DoseOrder

        order = DoseOrder(
            patient_id="P12345",
            medication="warfarin",
            dose_mg=5.0,
            idempotency_key="11111111-1111-4111-8111-111111111111",
            route="oral",
            indication="anticoagulation",
        )

        assert order.patient_id == "P12345"
        assert order.dose_mg == 5.0
        assert order.route == "oral"

    def test_healthcare_rail_provider_structure(self):
        """HealthcareRailProvider provides exactly one rail."""
        from src.cage_healthcare.rails.provider import HealthcareRailProvider

        provider = HealthcareRailProvider()
        actions = provider.provide_rail_actions()

        assert isinstance(actions, list)
        assert len(actions) == 1
        assert actions[0][0] == "CheckContraindicationAction"
        assert callable(actions[0][1])

    def test_plugin_registration_does_not_raise(self):
        """Healthcare plugin's contribution assembles into a governor without errors."""
        from src.cage_healthcare.plugin import HealthcareCagePlugin
        from src.gateway.core.policy import OPAClient
        from src.gateway.governance.env_posture import DeploymentPosture
        from src.gateway.governance.governor.assembly import (
            DecisionFlags,
            assemble_governor,
        )
        from src.gateway.governance.stpa_validator import STPAValidator

        # Should not raise
        governor = assemble_governor(
            [HealthcareCagePlugin()],
            posture=DeploymentPosture.DEV,
            opa=OPAClient("dosing.governance"),
            stpa_validator=STPAValidator(),
            flags=DecisionFlags(defer=True, narrow=False),
        )

        # Verify tiers registered
        tier_names = governor.registered_tier_names()
        assert "dose_barrier" in tier_names
        assert "clinical_consensus" in tier_names

    def test_healthcare_config_files_exist(self):
        """Healthcare config files (critics.yaml, overlays) exist."""
        from pathlib import Path

        healthcare_config = (
            Path(__file__).parent.parent / "src" / "cage_healthcare" / "config"
        )

        assert (healthcare_config / "critics.yaml").exists()
        assert (healthcare_config / "compliance" / "US_FED_OVERLAY.json").exists()
        assert (healthcare_config / "compliance" / "EU_ECB_OVERLAY.json").exists()
        assert (healthcare_config / "compliance" / "APAC_MAS_OVERLAY.json").exists()

    def test_healthcare_declares_no_causal_graph(self):
        """POAM-2026-143: healthcare registers no causal tier, so it declares no graph.

        The declared path was checked for existence at startup and read by
        nothing in the domain.
        """
        from pathlib import Path

        from src.cage_healthcare.plugin import HealthcareCagePlugin

        assert HealthcareCagePlugin.domain_config.causal_graph_path is None
        healthcare_config = (
            Path(__file__).parent.parent / "src" / "cage_healthcare" / "config"
        )
        assert not (healthcare_config / "causal_graph.yaml").exists()

    def test_healthcare_opa_policy_exists(self):
        """Healthcare OPA policy file exists."""
        from pathlib import Path

        opa_policy = (
            Path(__file__).parent.parent
            / "src"
            / "cage_healthcare"
            / "opa"
            / "dosing_governance.rego"
        )
        assert opa_policy.exists()

    def test_healthcare_has_no_lua_scripts(self):
        """Healthcare plugin contains zero Lua scripts (all safety logic is kernel-owned)."""
        from pathlib import Path

        healthcare_dir = Path(__file__).parent.parent / "src" / "cage_healthcare"
        lua_files = list(healthcare_dir.rglob("*.lua"))

        assert len(lua_files) == 0, (
            f"Healthcare plugin should have zero Lua files, found: {lua_files}"
        )

    def test_healthcare_has_no_kms_calls(self):
        """Healthcare plugin contains no KMS imports (ground-truth verification is kernel-owned)."""
        from pathlib import Path

        healthcare_dir = Path(__file__).parent.parent / "src" / "cage_healthcare"

        kms_violations = []
        for py_file in healthcare_dir.rglob("*.py"):
            with open(py_file) as f:
                content = f.read()

            # Check for KMS-related imports
            if (
                "google.cloud.kms" in content
                or "from google.cloud import kms" in content
            ):
                kms_violations.append(str(py_file.relative_to(healthcare_dir.parent)))

        assert not kms_violations, (
            f"Healthcare plugin should have no KMS imports, found in: {kms_violations}"
        )

    def test_healthcare_capability_isolation_replaces_sloc_budget(self, tmp_path):
        """POAM-2026-310: enforce direct Layer 2 capability isolation instead of a 500-SLOC proxy.

        Verifies both that ``src/cage_healthcare/`` carries zero allowlist exemptions
        and zero violations under Gate G3's Layer 2 scanner, and that planted capability
        violations fail closed with self-explaining capability messages.
        """
        from pathlib import Path

        from scripts.check_import_boundaries import (
            LAYER_2_KMS_SIGNER_ALLOWLIST,
            LAYER_2_RECONCILIATION_ALLOWLIST,
            LAYER_2_REDIS_ALLOWLIST,
            check_layer2_boundaries,
        )

        for allowlist in (
            LAYER_2_KMS_SIGNER_ALLOWLIST,
            LAYER_2_RECONCILIATION_ALLOWLIST,
            LAYER_2_REDIS_ALLOWLIST,
        ):
            assert not any("cage_healthcare" in p for p in allowlist), allowlist

        healthcare_dir = Path(__file__).parent.parent / "src" / "cage_healthcare"
        violations = []
        for py_file in sorted(healthcare_dir.rglob("*.py")):
            violations.extend(check_layer2_boundaries(py_file))
        assert violations == [], (
            f"Unexpected healthcare capability violations: {violations}"
        )

        # Planted defects: every prohibited kernel capability and cross-layer import fails loudly.
        planted_dir = tmp_path / "src" / "cage_healthcare"
        planted_dir.mkdir(parents=True)
        for idx, (snippet, expected_rule) in enumerate(
            [
                ("import google.cloud.kms\n", "kms"),
                (
                    "from src.gateway.governance.kms_signer import KMSGovernanceSigner\n",
                    "kms_signer",
                ),
                (
                    "from src.gateway.governance.reconciliation.trust import verify_snapshot_signature\n",
                    "reconciliation",
                ),
                ("def probe(m): return m._is_fence_epoch_enabled()\n", "fence-epoch"),
                (
                    "from src.gateway.infrastructure.redis_client import sync_redis_client\n",
                    "Redis",
                ),
                ("LUA = \"redis.call('SET', KEYS[1], '1')\"\n", "Redis Lua"),
                (
                    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n",
                    "signing",
                ),
                (
                    "from src.gateway.governance.routing_seal import generate_seal\n",
                    "minting",
                ),
                ("import src.integrations.provider_01.provider\n", "Layer 2 → Layer 3"),
            ]
        ):
            bad_file = planted_dir / f"planted_{idx}.py"
            bad_file.write_text(snippet, encoding="utf-8")
            found = check_layer2_boundaries(bad_file)
            assert any(
                expected_rule.lower() in v.rule_violated.lower() for v in found
            ), (
                snippet,
                found,
            )

    @pytest.mark.asyncio
    async def test_healthcare_dose_barrier_end_to_end_via_governor(self):
        """DoseCeilingBarrier enforces serum concentration headroom through assemble_governor -> SymbolicGovernor."""
        from unittest.mock import AsyncMock, patch

        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis = pytest.importorskip("fakeredis.aioredis")

        from src.cage_healthcare.invariants import DoseCeilingBarrier
        from src.cage_healthcare.plugin import HealthcareCagePlugin
        from src.gateway.governance.env_posture import DeploymentPosture
        from src.gateway.governance.governor.assembly import (
            DecisionFlags,
            assemble_governor,
        )
        from src.gateway.governance.governor.pipeline import (
            Profile,
            StageContext,
            run_pipeline,
        )
        from src.gateway.governance.governor.reservation import ReservationScope
        from src.gateway.governance.governor.stages.domain_tiers import DomainTierStage
        from tests.fixtures.governor import allow_opa, clean_stpa

        barrier = DoseCeilingBarrier()
        assert barrier.invariant_id == "healthcare.serum_concentration"

        server = fakeredis_sync.FakeServer()
        sync_redis = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
        fake_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        # Seed initial serum concentration headroom = 15.0 mg/L (threshold = 5.0 mg/L, h = 10.0, gamma = 0.4 -> max delta = 4.0)
        await fake_redis.set(barrier.state_key, "15.0")
        await fake_redis.set("safety:fence_epoch", "0")

        mock_redis_mod = MagicMock()
        mock_redis_mod.get_raw_client = MagicMock(return_value=fake_redis)

        with (
            patch(
                "src.gateway.governance.safety.cbf_engine.redis_client", mock_redis_mod
            ),
            patch(
                "src.gateway.governance.safety.cbf_engine.sync_redis_client",
                sync_redis,
            ),
            patch("src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", False),
            patch(
                "src.gateway.governance.governor.sealing.issue_seal",
                AsyncMock(return_value="sealed-token"),
            ),
        ):
            from src.gateway.governance.jurisdiction import resolve_jurisdiction

            governor = assemble_governor(
                [HealthcareCagePlugin()],
                posture=DeploymentPosture.DEV,
                opa=allow_opa(),
                stpa_validator=clean_stpa(),
                flags=DecisionFlags(defer=False, narrow=False),
                jurisdiction=resolve_jurisdiction("US_FED"),
            )
            assert len(governor._components.ground_truth_providers) == 1
            for stage in governor.stages:
                if stage.name == "ftra":
                    stage.run = AsyncMock(return_value=[])  # type: ignore[method-assign]
            for tier in governor.domain_tiers:
                if tier.tier_name == "clinical_consensus":
                    tier.consensus_engine = MagicMock(
                        check_consensus=AsyncMock(return_value={"status": "APPROVED"})
                    )

            # Safe dose: 2.0 mg <= 4.0 mg max single-step depletion -> ALLOW via governor.validate_action
            safe_res = await governor.validate_action(
                "administer_dose",
                {
                    "patient_id": "P001",
                    "medication": "vancomycin",
                    "dose_mg": 2.0,
                    "confidence": 0.95,
                },
            )
            assert safe_res["verdict"] == "ALLOW"
            assert safe_res["violations"] == []

            # Unsafe dose: 12.0 mg breaches the therapeutic barrier -> DOSE_BARRIER_VIOLATED via governor.verify
            unsafe_verify = await governor.verify(
                "administer_dose",
                {
                    "patient_id": "P001",
                    "medication": "vancomycin",
                    "dose_mg": 12.0,
                    "confidence": 0.95,
                },
            )
            assert any(
                "DOSE_BARRIER_VIOLAT" in v.code for v in unsafe_verify["violations"]
            )

    @pytest.mark.asyncio
    async def test_administer_dose_enforces_governance_and_seal_consumption(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """ClinicalToolProvider / administer_dose_action enforces governor, consumes seal, dispatches actuator, and settles."""
        from unittest.mock import AsyncMock, patch

        import src.gateway.governance.jwks as jwks_mod
        import src.gateway.governance.kms_signer as ks
        from src.cage_healthcare.tools.dose_order import DoseOrder
        from src.cage_healthcare.tools.tool_provider import administer_dose_action
        from src.gateway.governance.commit_outcome import CommitOutcome, CommitStatus
        from src.gateway.governance.execution_idempotency import ExecutionLedger
        from src.gateway.governance.governor.sealing import SealedAction
        from src.gateway.governance.routing_seal import (
            SymbolicGovernorViolation,
            generate_seal,
        )

        provider = ks.SoftwareEd25519Provider(key_id="hc-plugin-test-k1")
        monkeypatch.setattr(ks, "_signer", ks.KMSGovernanceSigner(provider=provider))
        monkeypatch.setattr(jwks_mod, "_global_jwks", None)
        dose_key = "22222222-2222-4222-8222-222222222222"
        replay_key = "33333333-3333-4333-8333-333333333333"
        dose_params = {
            **DoseOrder(
                patient_id="P001",
                medication="vancomycin",
                dose_mg=2.0,
                idempotency_key=dose_key,
            ).model_dump(),
            "confidence": 0.99,
        }
        minted_seal = await generate_seal(
            "administer_dose", dose_params, record_hash="e" * 64
        )

        governor = MagicMock()
        governor.settle = AsyncMock(return_value=[])
        governor.components.execution_ledger = ExecutionLedger(None)

        with (
            patch(
                "src.cage_healthcare.tools.tool_provider.enforce_governance",
                AsyncMock(
                    return_value=SealedAction(
                        "administer_dose", minted_seal, dict(dose_params)
                    )
                ),
            ) as mock_enforce,
            patch(
                "src.cage_healthcare.tools.tool_provider.verify_and_consume_seal",
                AsyncMock(return_value=None),
            ) as mock_verify_seal,
        ):
            res = await administer_dose_action(
                patient_id="P001",
                medication="vancomycin",
                dose_mg=2.0,
                idempotency_key=dose_key,
                governor=governor,
            )

        assert isinstance(res, CommitOutcome)
        assert res.status is CommitStatus.EXECUTED
        assert "P001" in res.message
        assert "2.0mg" in res.message
        assert "Receipt ID:" in res.message
        mock_enforce.assert_awaited_once()
        mock_verify_seal.assert_awaited_once_with(
            minted_seal, "administer_dose", dose_params
        )
        governor.settle.assert_awaited_once_with(minted_seal, executed=True)

        # Replay / invalid seal blocks execution and settles with executed=False
        governor.settle.reset_mock()
        with (
            patch(
                "src.cage_healthcare.tools.tool_provider.enforce_governance",
                AsyncMock(
                    return_value=SealedAction(
                        "administer_dose", "seal-hc-replay", dict(dose_params)
                    )
                ),
            ),
            patch(
                "src.cage_healthcare.tools.tool_provider.verify_and_consume_seal",
                AsyncMock(
                    side_effect=SymbolicGovernorViolation(
                        "nonce already consumed", action="administer_dose"
                    )
                ),
            ),
        ):
            blocked = await administer_dose_action(
                patient_id="P001",
                medication="vancomycin",
                dose_mg=2.0,
                idempotency_key=replay_key,
                governor=governor,
            )

        assert isinstance(blocked, CommitOutcome)
        assert blocked.status is CommitStatus.REFUSED
        assert "BLOCKED:" in blocked.message
        governor.settle.assert_awaited_once_with("seal-hc-replay", executed=False)
