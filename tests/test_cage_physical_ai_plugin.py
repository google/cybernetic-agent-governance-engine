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

"""Physical AI plugin tests (unit & local markers).

Validates that the Physical AI domain plugin adheres to CAGE's Layer 2
plugin architecture and declarative invariant specification.
"""

from typing import Any

import pytest

from src.cage_physical_ai import create_physical_ai_tiers
from src.cage_physical_ai.constants import (
    CTRL_PHYS_001,
    CTRL_PHYS_002,
    CTRL_PHYS_003,
    CTRL_PHYS_004,
    PHYSICAL_AI_GOVERNED_ACTIONS,
)
from src.cage_physical_ai.invariants import (
    KinematicVelocityBarrier,
    SpatialSeparationBarrier,
    TorqueSaturationBarrier,
    physical_cost_resolver,
)
from src.cage_physical_ai.plugin import PhysicalAICagePlugin, get_plugin
from src.cage_physical_ai.tiers.kinematic_barrier_tier import KinematicBarrierTier
from src.cage_physical_ai.tiers.physical_consensus_tier import (
    PhysicalSafetyConsensusTier,
)

pytestmark = [pytest.mark.unit, pytest.mark.local, pytest.mark.physical_ai]


class TestPhysicalAIPlugin:
    """Physical AI plugin and invariant tests."""

    def test_plugin_metadata(self):
        """Plugin has expected metadata."""
        plugin = PhysicalAICagePlugin()
        assert plugin.name == "physical_ai"
        assert plugin.api_version == "2.0"
        assert isinstance(get_plugin(), PhysicalAICagePlugin)

    def test_control_constants(self):
        """Physical AI controls are defined."""
        assert CTRL_PHYS_001 == "CTRL_PHYS_001"
        assert CTRL_PHYS_002 == "CTRL_PHYS_002"
        assert CTRL_PHYS_003 == "CTRL_PHYS_003"
        assert CTRL_PHYS_004 == "CTRL_PHYS_004"
        assert "dispatch_trajectory" in PHYSICAL_AI_GOVERNED_ACTIONS
        assert "actuate_joint" in PHYSICAL_AI_GOVERNED_ACTIONS

    def test_spatial_barrier_declarative(self):
        """Spatial separation barrier is purely declarative."""
        barrier = SpatialSeparationBarrier()
        assert barrier.invariant_id == "physical_ai.spatial_separation"
        assert barrier.state_key == "safety:separation_distance_mm"
        assert barrier.threshold_key == "domains.physical_ai.min_separation_distance_mm"
        assert barrier.gamma == 0.5

    def test_kinematic_velocity_barrier_declarative(self):
        """Kinematic velocity barrier is purely declarative."""
        barrier = KinematicVelocityBarrier()
        assert barrier.invariant_id == "physical_ai.kinematic_velocity"
        assert barrier.state_key == "safety:end_effector_velocity_mm_s"
        assert barrier.threshold_key == "domains.physical_ai.max_velocity_mm_s"
        assert barrier.gamma == 0.4
        assert barrier.initial_state == 0.0

    def test_torque_saturation_barrier_declarative(self):
        """Torque saturation barrier is purely declarative."""
        barrier = TorqueSaturationBarrier()
        assert barrier.invariant_id == "physical_ai.torque_saturation"
        assert barrier.state_key == "safety:joint_torque_nm"
        assert barrier.threshold_key == "domains.physical_ai.max_joint_torque_nm"
        assert barrier.gamma == 0.3
        assert barrier.initial_state == 0.0

    def test_physical_cost_resolver(self):
        """Physical cost resolver parses velocity and rejects invalid inputs."""
        assert physical_cost_resolver("unrelated_action", {}) == 0.0

        cost = physical_cost_resolver(
            "dispatch_trajectory", {"target_velocity_mm_s": 250.0}
        )
        assert cost == 250.0

        with pytest.raises(ValueError, match="invalid target velocity"):
            physical_cost_resolver(
                "dispatch_trajectory", {"target_velocity_mm_s": -10.0}
            )

        with pytest.raises(ValueError, match="invalid target velocity"):
            physical_cost_resolver(
                "dispatch_trajectory", {"target_velocity_mm_s": float("nan")}
            )

        with pytest.raises(ValueError, match="boolean is not numeric"):
            from src.cage_physical_ai.invariants import spatial_cost_resolver

            spatial_cost_resolver("dispatch_trajectory", {"approach_distance_mm": True})

    def test_tier_factory(self):
        """Tier factory creates kinematic and consensus tiers."""
        tiers = create_physical_ai_tiers()
        assert len(tiers) == 2
        assert isinstance(tiers[0], KinematicBarrierTier)
        assert isinstance(tiers[1], PhysicalSafetyConsensusTier)

        kinematic_tier = tiers[0]
        assert kinematic_tier.tier_name == "kinematic_barrier"
        assert kinematic_tier.phase == 2
        assert kinematic_tier.order == 3
        assert kinematic_tier.claims_action("dispatch_trajectory", {}) is True
        assert kinematic_tier.claims_action("unknown_action", {}) is False

        consensus_tier = tiers[1]
        assert consensus_tier.tier_name == "physical_safety_consensus"
        assert consensus_tier.phase == 1
        assert consensus_tier.order == 5
        assert consensus_tier.claims_action("actuate_joint", {}) is True
        assert consensus_tier.claims_action("disengage_e_stop", {}) is True
        assert [c.role for c in consensus_tier.consensus_engine.critics] == [
            "Kinematics Safety Critic",
            "Proximity Safety Critic",
        ]

    def test_plugin_registration(self):
        """Plugin contributes invariants and tiers; assembly installs them on the governor."""
        from src.gateway.governance.env_posture import DeploymentPosture
        from src.gateway.governance.governor.assembly import (
            DecisionFlags,
            assemble_governor,
        )
        from tests.fixtures.governor import allow_opa, clean_stpa

        plugin = PhysicalAICagePlugin()
        contribution = plugin.contribute()

        assert contribution.domain == "physical_ai"
        # Invariants contributed
        assert len(contribution.invariants) == 3
        # Tiers contributed
        assert len(contribution.tiers) == 2

        # Assembly validates the invariants (V1-V4) and installs the tiers.
        governor = assemble_governor(
            [plugin],
            posture=DeploymentPosture.DEV,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
        )
        assert len(governor.components.invariants) == 3
        assert len(governor.components.ground_truth_providers) == 3
        assert {"kinematic_barrier", "physical_safety_consensus"} <= set(
            governor.registered_tier_names()
        )

    @pytest.mark.asyncio
    async def test_physical_ai_barriers_enforced_end_to_end_via_governor(self):
        """SpatialSeparationBarrier, KinematicVelocityBarrier, and TorqueSaturationBarrier enforce limits via SymbolicGovernor."""
        from unittest.mock import AsyncMock, MagicMock, patch

        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis = pytest.importorskip("fakeredis.aioredis")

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

        server = fakeredis_sync.FakeServer()
        sync_redis = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
        fake_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        await fake_redis.set("safety:separation_distance_mm", "1200.0")
        await fake_redis.set("safety:end_effector_velocity_mm_s", "50.0")
        await fake_redis.set("safety:joint_torque_nm", "10.0")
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
                [PhysicalAICagePlugin()],
                posture=DeploymentPosture.DEV,
                opa=allow_opa(),
                stpa_validator=clean_stpa(),
                flags=DecisionFlags(defer=False, narrow=False),
                jurisdiction=resolve_jurisdiction("US_FED"),
            )
            assert len(governor._components.ground_truth_providers) == 3
            for stage in governor.stages:
                if stage.name == "ftra":
                    stage.run = AsyncMock(return_value=[])  # type: ignore[method-assign]
            for tier in governor.domain_tiers:
                if tier.tier_name == "physical_safety_consensus":
                    tier.consensus_engine = MagicMock(
                        check_consensus=AsyncMock(return_value={"status": "APPROVED"})
                    )

            # 1. Safe trajectory within spatial, velocity, and torque envelopes -> ALLOW via governor.validate_action
            safe_res = await governor.validate_action(
                "dispatch_trajectory",
                {
                    "approach_distance_mm": 100.0,
                    "target_velocity_mm_s": 50.0,
                    "torque_nm": 5.0,
                    "confidence": 0.95,
                },
            )
            assert safe_res["verdict"] == "ALLOW"
            assert safe_res["violations"] == []

            # 2. Spatial separation breach -> KINEMATIC_BARRIER_VIOLATED via governor.verify
            spatial_breach = await governor.verify(
                "dispatch_trajectory",
                {
                    "approach_distance_mm": 900.0,
                    "target_velocity_mm_s": 20.0,
                    "confidence": 0.95,
                },
            )
            assert any(
                "KINEMATIC_BARRIER_VIOLAT" in v.code
                for v in spatial_breach["violations"]
            )

            # 3. Kinematic velocity breach -> KINEMATIC_BARRIER_VIOLATED via governor.verify
            velocity_breach = await governor.verify(
                "dispatch_trajectory",
                {
                    "approach_distance_mm": 10.0,
                    "target_velocity_mm_s": 300.0,
                    "confidence": 0.95,
                },
            )
            assert any(
                "KINEMATIC_BARRIER_VIOLAT" in v.code
                for v in velocity_breach["violations"]
            )

            # 4. Joint torque saturation breach -> KINEMATIC_BARRIER_VIOLATED via governor.verify
            torque_breach = await governor.verify(
                "actuate_joint",
                {
                    "torque_nm": 60.0,
                    "confidence": 0.95,
                },
            )
            assert any(
                "KINEMATIC_BARRIER_VIOLAT" in v.code
                for v in torque_breach["violations"]
            )


@pytest.mark.usefixtures("connected_evidence_sink")
class TestPhysicalAIUpperBoundSemantics:
    """POAM-2026-305 regression tests for upper-bound velocity & torque enforcement."""

    @staticmethod
    def _assemble_dev_governor(
        monkeypatch: pytest.MonkeyPatch,
        *,
        server: Any,
        sync_redis: Any,
        fake_redis: Any,
    ) -> Any:
        from unittest.mock import AsyncMock, MagicMock

        from src.gateway.governance.env_posture import DeploymentPosture
        from src.gateway.governance.governor.assembly import (
            DecisionFlags,
            assemble_governor,
        )
        from src.gateway.governance.jurisdiction import resolve_jurisdiction
        from tests.fixtures.governor import allow_opa, clean_stpa

        monkeypatch.setenv("CAGE_ENV", "development")
        monkeypatch.delenv("CAGE_CBF_STRICT_MODE", raising=False)

        mock_redis_mod = MagicMock()
        mock_redis_mod.get_raw_client = MagicMock(return_value=fake_redis)
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine.redis_client", mock_redis_mod
        )
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine.sync_redis_client", sync_redis
        )
        monkeypatch.setattr(
            "src.gateway.governance.governor.sealing.issue_seal",
            AsyncMock(return_value="sealed-token"),
        )

        governor = assemble_governor(
            [PhysicalAICagePlugin()],
            posture=DeploymentPosture.DEV,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=False, narrow=False),
            jurisdiction=resolve_jurisdiction("US_FED"),
        )
        for stage in governor.stages:
            if stage.name == "ftra":
                stage.run = AsyncMock(return_value=[])  # type: ignore[method-assign]
        for tier in governor.domain_tiers:
            if tier.tier_name == "physical_safety_consensus":
                tier.consensus_engine = MagicMock(
                    check_consensus=AsyncMock(return_value={"status": "APPROVED"})
                )
        return governor

    def test_plugin_wires_upper_bound_guards_and_zero_safe_provider_defaults(
        self,
    ) -> None:
        """Spatial stays on CBF; velocity & torque use UpperBoundEnvelopeGuard."""
        from src.cage_physical_ai.ground_truth import (
            SimulatedTorqueSensorProvider,
            SimulatedVelocitySensorProvider,
        )
        from src.cage_physical_ai.upper_bound_guard import UpperBoundEnvelopeGuard
        from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction

        contrib = PhysicalAICagePlugin().contribute()
        kinematic_tier = next(
            t for t in contrib.tiers if t.tier_name == "kinematic_barrier"
        )
        assert isinstance(kinematic_tier, KinematicBarrierTier)
        assert len(kinematic_tier._cbfs) == 3
        spatial_engine, vel_engine, torque_engine = kinematic_tier._cbfs
        assert isinstance(spatial_engine, ControlBarrierFunction)
        assert isinstance(vel_engine, UpperBoundEnvelopeGuard)
        assert isinstance(torque_engine, UpperBoundEnvelopeGuard)
        assert vel_engine.invariant.invariant_id == "physical_ai.kinematic_velocity"
        assert torque_engine.invariant.invariant_id == "physical_ai.torque_saturation"

        vel_provider = SimulatedVelocitySensorProvider()
        torque_provider = SimulatedTorqueSensorProvider()
        assert vel_provider.source.initial_scalar == 0.0
        assert vel_provider.source.barrier_floor == 0.0
        assert torque_provider.source.initial_scalar == 0.0
        assert torque_provider.source.barrier_floor == 0.0

    @pytest.mark.asyncio
    async def test_lowering_max_threshold_strictly_tightens_admission(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Lowering max_velocity_mm_s / max_joint_torque_nm narrows admission."""
        from unittest.mock import patch

        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis = pytest.importorskip("fakeredis.aioredis")

        from src.cage_physical_ai.upper_bound_guard import UpperBoundEnvelopeGuard
        from src.gateway.governance.governor.errors import GovernanceError
        from src.gateway.governance.schemas.thresholds import THRESHOLDS

        server = fakeredis_sync.FakeServer()
        sync_redis = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
        fake_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        await fake_redis.set("safety:separation_distance_mm", "2000.0")
        await fake_redis.set("safety:end_effector_velocity_mm_s", "50.0")
        await fake_redis.set("safety:joint_torque_nm", "10.0")
        await fake_redis.set("safety:fence_epoch", "0")

        governor = self._assemble_dev_governor(
            monkeypatch, server=server, sync_redis=sync_redis, fake_redis=fake_redis
        )
        vel_guard = UpperBoundEnvelopeGuard(invariant=KinematicVelocityBarrier())
        torque_guard = UpperBoundEnvelopeGuard(invariant=TorqueSaturationBarrier())

        assert vel_guard.evaluate_barrier(50.0) == pytest.approx(200.0)
        assert torque_guard.evaluate_barrier(10.0) == pytest.approx(40.0)
        assert await vel_guard.admissible_cost() == pytest.approx(200.0)
        assert await torque_guard.admissible_cost() == pytest.approx(40.0)

        mid_payload = {
            "approach_distance_mm": 0.0,
            "target_velocity_mm_s": 150.0,
            "torque_nm": 30.0,
            "confidence": 0.95,
        }
        allowed = await governor.validate_action("dispatch_trajectory", mid_payload)
        assert allowed["verdict"] == "ALLOW", allowed

        orig_resolve = THRESHOLDS.resolve

        def _tightened_resolve(key: str) -> Any:
            if key == "domains.physical_ai.max_velocity_mm_s":
                return 100.0
            if key == "domains.physical_ai.max_joint_torque_nm":
                return 20.0
            return orig_resolve(key)

        with patch.object(THRESHOLDS, "resolve", side_effect=_tightened_resolve):
            assert vel_guard.evaluate_barrier(50.0) == pytest.approx(50.0)
            assert torque_guard.evaluate_barrier(10.0) == pytest.approx(10.0)
            assert await vel_guard.admissible_cost() == pytest.approx(50.0)
            assert await torque_guard.admissible_cost() == pytest.approx(10.0)

            refused_verify = await governor.verify("dispatch_trajectory", mid_payload)
            assert any(
                v.code == "KINEMATIC_BARRIER_VIOLATED"
                for v in refused_verify["violations"]
            )
            with pytest.raises(GovernanceError, match="Upper-Bound Safety Violation"):
                await governor.validate_action("dispatch_trajectory", mid_payload)

            # Even a zero-cost action refuses if measured telemetry now exceeds lowered max.
            await fake_redis.set("safety:end_effector_velocity_mm_s", "150.0")
            zero_move = await governor.verify(
                "dispatch_trajectory", {"approach_distance_mm": 0.0, "confidence": 0.95}
            )
            assert any(
                v.code == "KINEMATIC_BARRIER_VIOLATED" for v in zero_move["violations"]
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("vel_scalar", "torque_scalar"),
        [
            ("450.0", "10.0"),  # legacy plugin-test masked velocity breach
            ("700.0", "10.0"),  # legacy invariant/provider masked velocity breach
            ("50.0", "85.0"),  # legacy plugin-test masked torque breach
            ("50.0", "150.0"),  # legacy invariant/provider masked torque breach
        ],
    )
    async def test_measured_value_above_max_refuses_even_zero_cost_action(
        self,
        monkeypatch: pytest.MonkeyPatch,
        vel_scalar: str,
        torque_scalar: str,
    ) -> None:
        """Already-breached velocity or torque refuses zero-cost and low-target actions."""
        from src.gateway.governance.governor.errors import GovernanceError

        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis = pytest.importorskip("fakeredis.aioredis")

        server = fakeredis_sync.FakeServer()
        sync_redis = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
        fake_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        await fake_redis.set("safety:separation_distance_mm", "2000.0")
        await fake_redis.set("safety:end_effector_velocity_mm_s", vel_scalar)
        await fake_redis.set("safety:joint_torque_nm", torque_scalar)
        await fake_redis.set("safety:fence_epoch", "0")

        governor = self._assemble_dev_governor(
            monkeypatch, server=server, sync_redis=sync_redis, fake_redis=fake_redis
        )

        zero_verify = await governor.verify(
            "dispatch_trajectory",
            {"approach_distance_mm": 0.0, "confidence": 0.95},
        )
        assert any(
            v.code == "KINEMATIC_BARRIER_VIOLATED" for v in zero_verify["violations"]
        )
        with pytest.raises(GovernanceError, match="Upper-Bound Safety Violation"):
            await governor.validate_action(
                "dispatch_trajectory",
                {"approach_distance_mm": 0.0, "confidence": 0.95},
            )

        low_target = await governor.verify(
            "dispatch_trajectory",
            {
                "approach_distance_mm": 0.0,
                "target_velocity_mm_s": 5.0,
                "torque_nm": 2.0,
                "confidence": 0.95,
            },
        )
        assert any(
            v.code == "KINEMATIC_BARRIER_VIOLATED" for v in low_target["violations"]
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_payload",
        [
            {"target_velocity_mm_s": 250.01},
            {"velocity_mm_s": 251.0},
            {"velocity": 300.0},
            {"velocity_delta_mm_s": 201.0},  # 50 measured + 201 = 251 > 250
            {"velocity_delta_mm_s": 1.0, "target_velocity_mm_s": 260.0},  # smuggled
            {"target_velocity_mm_s": 50.0, "velocity_mm_s": 120.0},  # conflicting
            {"target_torque_nm": 50.01},
            {"torque_nm": 55.0},
            {"torque_delta_nm": 41.0},  # 10 measured + 41 = 51 > 50
            {"torque_delta_nm": 1.0, "target_torque_nm": 60.0},  # smuggled
            {"target_torque_nm": 10.0, "torque_nm": 20.0},  # conflicting
            {"target_velocity_mm_s": -1.0},
            {"torque_nm": float("nan")},
            {"target_velocity_mm_s": True},
        ],
    )
    async def test_target_or_delta_over_max_refuses_regardless_of_history(
        self,
        monkeypatch: pytest.MonkeyPatch,
        bad_payload: dict[str, Any],
    ) -> None:
        """Any setpoint, increment, conflict, or invalid input over ceiling refuses."""
        from src.gateway.governance.governor.errors import GovernanceError

        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis = pytest.importorskip("fakeredis.aioredis")

        server = fakeredis_sync.FakeServer()
        sync_redis = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
        fake_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        await fake_redis.set("safety:separation_distance_mm", "2000.0")
        await fake_redis.set("safety:end_effector_velocity_mm_s", "50.0")
        await fake_redis.set("safety:joint_torque_nm", "10.0")
        await fake_redis.set("safety:fence_epoch", "0")

        governor = self._assemble_dev_governor(
            monkeypatch, server=server, sync_redis=sync_redis, fake_redis=fake_redis
        )
        verify_res = await governor.verify(
            "dispatch_trajectory",
            {"approach_distance_mm": 0.0, "confidence": 0.95, **bad_payload},
        )
        assert any(
            v.code == "KINEMATIC_BARRIER_VIOLATED" for v in verify_res["violations"]
        )
        with pytest.raises(GovernanceError):
            await governor.validate_action(
                "dispatch_trajectory",
                {"approach_distance_mm": 0.0, "confidence": 0.95, **bad_payload},
            )

    @pytest.mark.asyncio
    async def test_repeated_in_limit_actions_never_exhaust_headroom(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Repeated in-limit actions stay admitted without depleting velocity/torque state."""
        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis = pytest.importorskip("fakeredis.aioredis")

        from src.cage_physical_ai.upper_bound_guard import UpperBoundEnvelopeGuard
        from src.gateway.governance.governor.errors import GovernanceError

        server = fakeredis_sync.FakeServer()
        sync_redis = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
        fake_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        await fake_redis.set("safety:separation_distance_mm", "2000.0")
        await fake_redis.set("safety:end_effector_velocity_mm_s", "50.0")
        await fake_redis.set("safety:joint_torque_nm", "10.0")
        await fake_redis.set("safety:fence_epoch", "0")

        governor = self._assemble_dev_governor(
            monkeypatch, server=server, sync_redis=sync_redis, fake_redis=fake_redis
        )

        # Under old CBF semantics, 10x 200 mm/s moves would deplete velocity state and refuse on step 1.
        for _ in range(10):
            ok = await governor.validate_action(
                "dispatch_trajectory",
                {
                    "approach_distance_mm": 0.0,
                    "target_velocity_mm_s": 200.0,
                    "target_torque_nm": 40.0,
                    "confidence": 0.95,
                },
            )
            assert ok["verdict"] == "ALLOW", ok

        assert await fake_redis.get("safety:end_effector_velocity_mm_s") == "50.0"
        assert await fake_redis.get("safety:joint_torque_nm") == "10.0"

        over_verify = await governor.verify(
            "dispatch_trajectory",
            {
                "approach_distance_mm": 0.0,
                "target_velocity_mm_s": 250.01,
                "target_torque_nm": 40.0,
                "confidence": 0.95,
            },
        )
        assert any(
            v.code == "KINEMATIC_BARRIER_VIOLATED" for v in over_verify["violations"]
        )
        with pytest.raises(GovernanceError, match="Upper-Bound Safety Violation"):
            await governor.validate_action(
                "dispatch_trajectory",
                {
                    "approach_distance_mm": 0.0,
                    "target_velocity_mm_s": 250.01,
                    "target_torque_nm": 40.0,
                    "confidence": 0.95,
                },
            )

        guard = UpperBoundEnvelopeGuard(invariant=KinematicVelocityBarrier())
        safe_traj, records = guard.verify_trajectory(
            [
                {
                    "action": "dispatch_trajectory",
                    "params": {"target_velocity_mm_s": 200.0},
                }
            ]
            * 10,
            initial_state=0.0,
        )
        assert safe_traj is True
        assert len(records) == 10
        assert all(r["safe"] for r in records)

    @pytest.mark.asyncio
    async def test_enforcing_reconciled_snapshot_tampering_and_epoch_regression_fail_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """UpperBoundEnvelopeGuard enforces KMS trust, ceiling checks, and R-05 epochs."""
        import asyncio
        import json
        from unittest.mock import MagicMock

        fakeredis_sync = pytest.importorskip("fakeredis")
        fakeredis_aioredis = pytest.importorskip("fakeredis.aioredis")

        from src.cage_physical_ai.ground_truth import SimulatedVelocitySensorProvider
        from src.cage_physical_ai.upper_bound_guard import UpperBoundEnvelopeGuard
        from src.gateway.governance.reconciliation.daemon import (
            GroundTruthReconciler,
            reconciled_state_key,
        )
        from src.gateway.governance.safety.barrier_tier import BarrierFailureKind
        from tests.fixtures.enforcing_bootstrap import (
            install_hermetic_enforcing_bootstrap,
        )

        monkeypatch.setenv("CAGE_ENV", "staging")
        server = fakeredis_sync.FakeServer()
        boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=server)
        async_redis = fakeredis_aioredis.FakeRedis(server=server, decode_responses=True)
        raw_mod = MagicMock()
        raw_mod.get_raw_client.return_value = async_redis
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine.redis_client", raw_mod
        )
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine.sync_redis_client",
            boot.sync_redis,
        )
        boot.sync_redis.set("safety:fence_epoch", "1")
        boot.sync_redis.set("safety:fence_epoch_hwm", "1")

        guard = UpperBoundEnvelopeGuard(invariant=KinematicVelocityBarrier())

        # 1. Missing snapshot in enforcing posture fails closed.
        missing = await guard.check_barrier(
            "dispatch_trajectory", {"target_velocity_mm_s": 50.0}
        )
        assert missing.safe is False
        assert missing.failure_kind is BarrierFailureKind.RECONCILIATION_UNAVAILABLE
        assert await guard.admissible_cost() is None

        # 2. Signed compliant snapshot (120 mm/s <= 250) admits <=250 and refuses >250.
        boot.sync_redis.set("safety:end_effector_velocity_mm_s", "120.0")
        ok_provider = SimulatedVelocitySensorProvider(
            initial_scalar=120.0, barrier_floor=0.0
        )
        reconciler = GroundTruthReconciler(
            provider=ok_provider,
            redis_client=boot.sync_redis,
            signer=boot.reconciler_signer,
        )
        snap = await asyncio.to_thread(
            reconciler.reconcile, "physical_ai.kinematic_velocity"
        )
        assert snap.is_valid

        admitted = await guard.commit_barrier_checked(
            "dispatch_trajectory", {"target_velocity_mm_s": 200.0}
        )
        assert admitted.committed is True
        assert await guard.admissible_cost() == pytest.approx(130.0)

        over_target = await guard.commit_barrier_checked(
            "dispatch_trajectory", {"target_velocity_mm_s": 251.0}
        )
        assert over_target.committed is False
        assert over_target.failure_kind is BarrierFailureKind.BARRIER_BREACH

        # 3. Signed snapshot above ceiling (450 mm/s) refuses even low targets.
        boot.sync_redis.set("safety:end_effector_velocity_mm_s", "450.0")
        high_provider = SimulatedVelocitySensorProvider(
            initial_scalar=450.0, barrier_floor=0.0
        )
        high_reconciler = GroundTruthReconciler(
            provider=high_provider,
            redis_client=boot.sync_redis,
            signer=boot.reconciler_signer,
        )
        high_snap = await asyncio.to_thread(
            high_reconciler.reconcile, "physical_ai.kinematic_velocity"
        )
        assert high_snap.is_valid

        breached = await guard.check_barrier(
            "dispatch_trajectory", {"target_velocity_mm_s": 10.0}
        )
        assert breached.safe is False
        assert breached.failure_kind is BarrierFailureKind.BARRIER_BREACH
        assert await guard.admissible_cost() == 0.0

        # 4. Epoch regression refuses with RECONCILIATION_DRIFT.
        boot.sync_redis.set("safety:fence_epoch_hwm", "5")
        boot.sync_redis.set("safety:fence_epoch", "2")
        regressed = await guard.check_barrier(
            "dispatch_trajectory", {"target_velocity_mm_s": 10.0}
        )
        assert regressed.safe is False
        assert regressed.failure_kind is BarrierFailureKind.RECONCILIATION_DRIFT
        assert await guard.admissible_cost() is None

        # 5. Tampered signature in Redis fails closed during snapshot verification.
        boot.sync_redis.set("safety:fence_epoch", "5")
        snap_key = reconciled_state_key("physical_ai.kinematic_velocity")
        raw_snap = json.loads(boot.sync_redis.get(snap_key))
        raw_snap["state_scalar"] = 10.0
        boot.sync_redis.set(snap_key, json.dumps(raw_snap))
        tampered = await guard.check_barrier(
            "dispatch_trajectory", {"target_velocity_mm_s": 10.0}
        )
        assert tampered.safe is False
        assert tampered.failure_kind is BarrierFailureKind.RECONCILIATION_UNAVAILABLE
        assert await guard.admissible_cost() is None
