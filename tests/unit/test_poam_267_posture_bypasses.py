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

"""Regression tests for POAM-2026-267 posture-bypass remediations."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]


class TestCbfEnginePostureAndDynamicReplication:
    @pytest.mark.parametrize(
        "posture", ["staging", "production", "local", "unknown-posture", None]
    )
    def test_enforcing_posture_ignores_cbf_strict_mode_false_env(
        self, monkeypatch: pytest.MonkeyPatch, posture: str | None
    ) -> None:
        import src.gateway.governance.safety.cbf_engine as cbf_mod

        monkeypatch.setattr(cbf_mod, "_IS_PRODUCTION", None)
        monkeypatch.setattr(cbf_mod, "_CBF_STRICT_MODE", None)
        if posture is None:
            monkeypatch.delenv("CAGE_ENV", raising=False)
            monkeypatch.delenv("ENVIRONMENT", raising=False)
        else:
            monkeypatch.setenv("CAGE_ENV", posture)
        monkeypatch.setenv("CAGE_CBF_STRICT_MODE", "false")

        assert cbf_mod._is_cbf_strict_mode() is True

    @pytest.mark.asyncio
    async def test_commit_barrier_checked_reads_replication_flags_dynamically(
        self, monkeypatch: pytest.MonkeyPatch, make_cbf
    ) -> None:
        import src.gateway.governance.safety.cbf_engine as cbf_mod

        monkeypatch.setenv("CAGE_ENV", "staging")
        monkeypatch.setenv("CAGE_REDIS_WAIT_REPLICAS", "1")
        monkeypatch.setenv("CAGE_STRICT_REPLICATION", "true")
        monkeypatch.setenv("CAGE_REDIS_SYNCHRONOUS_REPLICATION", "true")

        # Keep module-level overrides matching _BOOT_* so dynamic resolution is exercised.
        monkeypatch.setattr(cbf_mod, "_WAIT_REPLICAS", cbf_mod._BOOT_WAIT_REPLICAS)
        monkeypatch.setattr(
            cbf_mod, "_STRICT_REPLICATION", cbf_mod._BOOT_STRICT_REPLICATION
        )
        monkeypatch.setattr(
            cbf_mod, "_FENCE_EPOCH_ENABLED", cbf_mod._BOOT_FENCE_EPOCH_ENABLED
        )

        mock_raw = AsyncMock()
        mock_raw.get = AsyncMock(return_value="1")
        mock_redis_mod = AsyncMock()
        mock_redis_mod.get_raw_client = MagicMock(return_value=mock_raw)

        enforcer, _ = make_cbf(gamma=0.1)
        enforcer._lua_sha = "deadbeef"
        enforcer._resolve_ground_truth_balance = AsyncMock(
            return_value=(100.0, {"fence_epoch": 1, "fence_epoch_hwm": 1})
        )
        enforcer._evalsha_with_noscript_retry = AsyncMock(
            return_value=[1, "OK", "90.0", 2, "100.0"]
        )
        enforcer.rollback_state = AsyncMock()
        enforcer._sync_to_replicas = AsyncMock(return_value=False)

        with patch(
            "src.gateway.governance.safety.cbf_engine.redis_client", mock_redis_mod
        ):
            result = await enforcer.commit_barrier_checked(
                action_name="execute_trade",
                payload={"amount": 10.0},
            )
        assert result.committed is False
        assert "REPLICATION_UNCONFIRMED" in result.message
        enforcer._sync_to_replicas.assert_awaited_once()
        enforcer.rollback_state.assert_awaited_once()


class TestAdvisorPolicyLoaderRetiredQuota:
    def test_direct_redis_quota_helpers_removed(self) -> None:
        import src.governed_financial_advisor.governance.policy_loader as loader_mod

        assert not hasattr(loader_mod, "_REDIS_QUOTA_FAIL_CLOSED")
        assert not hasattr(loader_mod, "get_redis_quota_snapshot")
        assert not hasattr(loader_mod, "with_redis_quota")


class TestSlaMonitorPostureAndProbeErrors:
    @pytest.mark.parametrize(
        "posture", ["staging", "production", "local", "unknown-posture", None]
    )
    @pytest.mark.asyncio
    async def test_sla_disable_flag_raises_in_enforcing_posture(
        self, monkeypatch: pytest.MonkeyPatch, posture: str | None
    ) -> None:
        from src.compliance_bridge.sla_monitor import _is_disabled, run_sla_monitor

        if posture is None:
            monkeypatch.delenv("CAGE_ENV", raising=False)
            monkeypatch.delenv("ENVIRONMENT", raising=False)
        else:
            monkeypatch.setenv("CAGE_ENV", posture)
        monkeypatch.setenv("EVIDENCE_SLA_DISABLED", "1")

        with pytest.raises(RuntimeError, match="EVIDENCE_SLA_DISABLED=1 is forbidden"):
            _is_disabled()
        with pytest.raises(RuntimeError, match="EVIDENCE_SLA_DISABLED=1 is forbidden"):
            await run_sla_monitor()

    @pytest.mark.parametrize(
        "posture", ["staging", "production", "local", "unknown-posture", None]
    )
    @pytest.mark.asyncio
    async def test_lula_deadman_disable_flag_raises_in_enforcing_posture(
        self, monkeypatch: pytest.MonkeyPatch, posture: str | None
    ) -> None:
        from src.compliance_bridge.sla_monitor import (
            _check_lula_audit_deadman,
            _is_lula_deadman_disabled,
            run_sla_monitor,
        )

        if posture is None:
            monkeypatch.delenv("CAGE_ENV", raising=False)
            monkeypatch.delenv("ENVIRONMENT", raising=False)
        else:
            monkeypatch.setenv("CAGE_ENV", posture)
        monkeypatch.delenv("EVIDENCE_SLA_DISABLED", raising=False)
        monkeypatch.setenv("LULA_AUDIT_DEADMAN_DISABLED", "1")

        with pytest.raises(
            RuntimeError, match="LULA_AUDIT_DEADMAN_DISABLED=1 is forbidden"
        ):
            _is_lula_deadman_disabled()
        with pytest.raises(
            RuntimeError, match="LULA_AUDIT_DEADMAN_DISABLED=1 is forbidden"
        ):
            await _check_lula_audit_deadman(startup_grace_active=False)
        with pytest.raises(
            RuntimeError, match="LULA_AUDIT_DEADMAN_DISABLED=1 is forbidden"
        ):
            await run_sla_monitor()

    @pytest.mark.asyncio
    async def test_aged_unknown_actuations_emits_alert_on_redis_error(self) -> None:
        from src.compliance_bridge.sla_monitor import _check_aged_unknown_actuations

        broken_redis = MagicMock()
        broken_redis.get_raw_client = None
        broken_redis.zrangebyscore.side_effect = ConnectionError("redis down")
        notifier = MagicMock()
        notifier.send_critical_alert = AsyncMock(return_value=True)

        with patch(
            "src.compliance_bridge.sla_monitor.create_notifier",
            return_value=notifier,
        ):
            finding = await _check_aged_unknown_actuations(
                now=500.0, redis_client=broken_redis
            )

        assert finding is not None
        assert finding.control_id == "SC-4"
        assert finding.result == "FAIL"
        assert finding.assessment_status == "aged_unknown_actuations_probe_error"
        assert finding.remarks is not None and "redis down" in finding.remarks
        notifier.send_critical_alert.assert_awaited_once()
