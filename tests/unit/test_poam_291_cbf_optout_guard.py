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

"""Anti-regression AST guard preventing new CBF ground-truth/strict opt-outs in tests/.

Enforces POAM-2026-291 Part (a): prevents ``requires_external_ground_truth=False``,
``skip_epoch_seed=True``, and ``_CBF_STRICT_MODE = False`` (or ``CAGE_CBF_STRICT_MODE=false``)
from silently re-entering integration, E2E, live, or unit test suites without an
explicitly reviewed, annotated exemption.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
TESTS_ROOT = REPO_ROOT / "tests"

FORBIDDEN_E2E_PREFIXES: tuple[str, ...] = (
    "tests/integration/",
    "tests/e2e/",
    "tests/live/",
)
FORBIDDEN_EXACT_PATHS: frozenset[str] = frozenset(
    {"tests/test_stream_invariants_oracle.py"}
)

# Exact (relative_path, enclosing_qualname, kind) exemptions with mandatory rationale.
# requires_external_ground_truth=False has ZERO exemptions anywhere in tests/.
EXEMPT_OPTOUTS: dict[tuple[str, str, str], str] = {
    (
        "tests/cage_finance/test_cbf_amount_validation.py",
        "test_atomic_verify_rejects_invalid_amount_without_mutating_balance",
        "skip_epoch_seed=True",
    ): "Unit test validating NaN/negative amount rejection in offline fake-redis CAS path.",
    (
        "tests/cage_finance/test_cbf_amount_validation.py",
        "test_do_verify_action_rejects_invalid_amount",
        "skip_epoch_seed=True",
    ): "Unit test validating amount validation with mocked Redis (no sync_redis_client).",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_atomic_commit_uses_reconciled_balance",
        "skip_epoch_seed=True",
    ): "Unit test mocking read_verified_balance and Redis evaluation in isolation.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_cbf_falls_back_to_redis_when_reconciliation_absent",
        "skip_epoch_seed=True",
    ): "Unit test exercising dev fallback when no reconciliation snapshot is present.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_cbf_uses_reconciliation_balance_when_available",
        "skip_epoch_seed=True",
    ): "Unit test exercising snapshot balance selection with mocked Redis client.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_debits_accumulate_in_ledger_within_cycle",
        "skip_epoch_seed=True",
    ): "Unit test inspecting debits ledger accumulation against async Mock Redis.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_fence_epoch_regression_rejected",
        "skip_epoch_seed=True",
    ): "Unit test injecting explicit fence_epoch directly on the barrier instance.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_kms_signature_verified_before_commit",
        "_CBF_STRICT_MODE=False",
    ): "Explicitly tests invalid reconciler KMS signature still fails closed in non-strict mode.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_kms_signature_verified_before_commit",
        "skip_epoch_seed=True",
    ): "Unit test with MagicMock Redis verifying reconciler KMS check prior to commit.",
    (
        "tests/cage_finance/test_cbf_reconciliation.py",
        "test_strict_mode_fails_closed_without_reconciliation",
        "skip_epoch_seed=True",
    ): "Unit test with MagicMock Redis verifying strict-mode denial without snapshot.",
    (
        "tests/cage_healthcare/test_clinical_actuator_and_barrier.py",
        "TestSerumConcentrationBarrierPolarity.test_headroom_polarity_depletes_toward_toxic_ceiling",
        "skip_epoch_seed=True",
    ): "Unit test checking serum concentration polarity math in isolation.",
    (
        "tests/fixtures/cbf.py",
        "make_cbf._factory",
        "skip_epoch_seed=True",
    ): "Unit-only offline factory helper (guarded against integration/E2E/live use below).",
    (
        "tests/governor/test_bound_hints.py",
        "_cbf",
        "skip_epoch_seed=True",
    ): "Governor bound-hints unit fixture mocking Redis without epoch seeding.",
    (
        "tests/governor/test_cbf_preview_purity.py",
        "_engine",
        "skip_epoch_seed=True",
    ): "Unit fixture asserting preview mode mutates zero Redis state.",
    (
        "tests/governor/test_commit_receipts.py",
        "test_engine_reports_the_magnitude_it_deducted",
        "skip_epoch_seed=True",
    ): "Unit test exercising CBF commit deduction magnitude with AsyncMock Redis.",
    (
        "tests/governor/test_dry_run_preview.py",
        "_engine",
        "skip_epoch_seed=True",
    ): "Unit fixture testing dry-run preview isolation without live Redis.",
    (
        "tests/infrastructure/test_memorystore_failover.py",
        "TestHaTierZoneFailover.test_replica_gateway_detects_lagging_epoch_after_zone_failover",
        "skip_epoch_seed=True",
    ): "Unit simulation testing lagging replica fence epoch detection in Lua CAS.",
    (
        "tests/infrastructure/test_memorystore_failover.py",
        "cbf_finance",
        "skip_epoch_seed=True",
    ): "Memorystore failover unit fixture constructing offline CBF over fake Redis.",
    (
        "tests/test_cage_physical_ai_plugin.py",
        "TestPhysicalAIPlugin.test_physical_ai_barriers_enforced_end_to_end_via_governor",
        "_CBF_STRICT_MODE=False",
    ): "Unit test exercising PhysicalAI plugin wiring under DeploymentPosture.DEV.",
    (
        "tests/test_cbf_atomic_cas.py",
        "cas_env",
        "_CBF_STRICT_MODE=False",
    ): "Unit fixture isolating Lua CAS self-reported decrement & epoch contention paths.",
    (
        "tests/test_cbf_atomic_cas.py",
        "cas_env",
        "skip_epoch_seed=True",
    ): "Unit fixture seeding safety:fence_epoch directly into async FakeRedis.",
    (
        "tests/test_cbf_atomic_cas.py",
        "test_cas_protects_against_time_of_check_to_time_of_use",
        "skip_epoch_seed=True",
    ): "Unit test for Lua TOCTOU check under mocked CAS evaluation.",
    (
        "tests/test_cbf_atomic_cas.py",
        "test_concurrent_commits_on_fakeredis_succeed_via_epoch_retry",
        "_CBF_STRICT_MODE=False",
    ): "Unit concurrency test verifying epoch retry on self-reported FakeRedis cash key.",
    (
        "tests/test_cbf_atomic_cas.py",
        "test_concurrent_commits_on_fakeredis_succeed_via_epoch_retry",
        "skip_epoch_seed=True",
    ): "Unit concurrency test seeding FakeRedis fence epoch directly.",
    (
        "tests/test_cbf_atomic_cas.py",
        "test_lua_script_execution_error",
        "skip_epoch_seed=True",
    ): "Unit negative test exercising Lua script execution error fail-closed handling.",
    (
        "tests/test_cbf_chaos.py",
        "_make_cbf",
        "skip_epoch_seed=True",
    ): "Unit chaos helper constructing CBF against injected failing Redis mocks.",
    (
        "tests/test_cbf_durability.py",
        "cbf_finance",
        "skip_epoch_seed=True",
    ): "Unit durability fixture testing Redis WAIT/replication contracts offline.",
    (
        "tests/test_cbf_negative_paths.py",
        "TestFenceEpochColdStartFailClosed.test_cbf_skip_epoch_seed_bypasses_all_redis_calls",
        "skip_epoch_seed=True",
    ): "Explicitly tests the skip_epoch_seed=True constructor behavior itself.",
    (
        "tests/test_cbf_negative_paths.py",
        "_make_cbf",
        "skip_epoch_seed=True",
    ): "Unit negative-path helper constructing CBF with FakeRedis without sync client.",
    (
        "tests/test_cbf_negative_paths.py",
        "test_get_h_returns_correct_barrier_value",
        "skip_epoch_seed=True",
    ): "Unit test checking pure barrier function h(x) computation offline.",
    (
        "tests/test_cbf_negative_paths.py",
        "test_update_state_retries_on_watch_error",
        "skip_epoch_seed=True",
    ): "Unit negative test exercising Redis WATCH retry behavior.",
    (
        "tests/test_cbf_negative_paths.py",
        "test_verify_action_drawdown_violation_returns_unsafe",
        "skip_epoch_seed=True",
    ): "Unit negative test checking drawdown violation detection on fake state.",
    (
        "tests/test_cbf_negative_paths.py",
        "test_verify_action_non_trade_action_is_always_safe",
        "skip_epoch_seed=True",
    ): "Unit negative test verifying zero-cost non-trade action short-circuit.",
    (
        "tests/test_cbf_negative_paths.py",
        "test_verify_action_trade_at_exact_floor_is_safe",
        "skip_epoch_seed=True",
    ): "Unit boundary test verifying exact floor admissibility offline.",
    (
        "tests/test_cbf_negative_paths.py",
        "test_verify_action_trade_below_floor_returns_unsafe",
        "skip_epoch_seed=True",
    ): "Unit boundary test verifying below-floor rejection offline.",
    (
        "tests/test_cbf_settlement_ledger.py",
        "_build_world",
        "skip_epoch_seed=True",
    ): "Unit world builder for two-phase settlement ledger unit tests.",
    (
        "tests/test_cbf_settlement_ledger.py",
        "_run_skewed_concurrent_pair",
        "skip_epoch_seed=True",
    ): "Unit concurrency helper testing skewed Lua epoch commits offline.",
    (
        "tests/test_cbf_settlement_ledger.py",
        "test_concurrent_trades_over_the_limit_admit_one",
        "skip_epoch_seed=True",
    ): "Unit settlement test racing two offline CBF instances over FakeRedis.",
    (
        "tests/test_cbf_settlement_ledger.py",
        "test_genuine_stale_replica_epoch_regression_still_fails_closed",
        "skip_epoch_seed=True",
    ): "Unit test checking stale replica epoch regression detection in Lua CAS.",
    (
        "tests/test_consequence_consumption_durability.py",
        "test_cbf_commit_does_not_resend_wait_after_connection_drop",
        "skip_epoch_seed=True",
    ): "Unit durability test inspecting pinned Redis connection calls.",
    (
        "tests/test_consequence_consumption_durability.py",
        "test_cbf_rollback_state_runs_lua_and_wait_on_one_pinned_connection",
        "skip_epoch_seed=True",
    ): "Unit durability test inspecting rollback Lua and WAIT connection pinning.",
    (
        "tests/test_consequence_consumption_durability.py",
        "test_cbf_sync_to_replicas_with_async_redis_and_no_socket_fails_closed",
        "skip_epoch_seed=True",
    ): "Unit durability test verifying missing WAIT socket fails closed.",
    (
        "tests/test_fence_epoch.py",
        "TestFenceEpochColdStartSeeding.test_cbf_skip_epoch_seed_flag_bypasses_redis",
        "skip_epoch_seed=True",
    ): "Explicitly tests the skip_epoch_seed=True constructor behavior itself.",
    (
        "tests/test_gateway_compliance_bridge_contract.py",
        "TestSafetyFilterProtocol._make_real",
        "skip_epoch_seed=True",
    ): "Contract unit test verifying ControlBarrierFunction SafetyFilter protocol surface.",
    (
        "tests/test_gateway_compliance_bridge_contract.py",
        "TestSafetyFilterProtocol.test_atomic_verify_and_commit_and_rollback",
        "_CBF_STRICT_MODE=False",
    ): "Contract unit test exercising dev self-reported commit/rollback protocol.",
    (
        "tests/test_governance_boundary_bypasses.py",
        "TestPoam211OnlinePreviewShadowStateIsolation.test_online_validate_action_and_govern_ignore_shadow_and_headroom_spoofing",
        "skip_epoch_seed=True",
    ): "Unit bypass regression test checking preview shadow/headroom isolation offline.",
    (
        "tests/test_governance_contracts.py",
        "test_concrete_safety_filter_satisfies_protocol",
        "skip_epoch_seed=True",
    ): "Protocol signature unit test requiring no live sync_redis_client connection.",
    (
        "tests/test_governance_contracts.py",
        "test_concrete_safety_filter_unsafe_response",
        "skip_epoch_seed=True",
    ): "Unit protocol test mocking balance lookup for unsafe response shape.",
    (
        "tests/test_governance_contracts_runtime.py",
        "TestSafetyFilterRuntimeBehavior.test_atomic_verify_and_commit_updates_and_rollback_restores",
        "_CBF_STRICT_MODE=False",
    ): "Unit test verifying non-enforcing atomic commit/rollback contract.",
    (
        "tests/test_governance_contracts_runtime.py",
        "_make_real_cbf",
        "skip_epoch_seed=True",
    ): "Unit contract helper creating CBF without live Redis epoch seeding.",
    (
        "tests/test_ground_truth_reconciler_faults.py",
        "test_every_fault_mode_fails_closed_across_all_domains",
        "skip_epoch_seed=True",
    ): "Unit fault matrix mocking reconciled reader while keeping strict mode True.",
    (
        "tests/test_healthcare_plugin.py",
        "TestHealthcarePlugin.test_dose_barrier_tier_properties",
        "skip_epoch_seed=True",
    ): "Unit test inspecting CBFTierPlugin properties for DoseBarrier.",
    (
        "tests/test_healthcare_plugin.py",
        "TestHealthcarePlugin.test_healthcare_dose_barrier_end_to_end_via_governor",
        "_CBF_STRICT_MODE=False",
    ): "Unit test exercising healthcare plugin wiring under DeploymentPosture.DEV.",
    (
        "tests/test_reconciler_chained_fences.py",
        "TestReconciliationFenceStreamInvariants.test_end_to_end_reconciler_fence_and_cbf_refusal_receipt_conform",
        "skip_epoch_seed=True",
    ): "Unit test mocking reconciler strict check against fake stream without sync client.",
    (
        "tests/test_reconciler_trust.py",
        "_wire_real_cbf",
        "skip_epoch_seed=True",
    ): "Unit test fixture mocking _resolve_ground_truth/strict snapshot trust offline.",
    (
        "tests/test_reconciliation_discrepancy_floor.py",
        "test_delta_above_floor_and_ratio_fails_closed",
        "skip_epoch_seed=True",
    ): "Unit test exercising strict discrepancy floor with mocked async Redis.",
    (
        "tests/test_redis_failover_chaos.py",
        "TestRealCBFIntegration.test_real_cbf_epoch_check_with_mock",
        "skip_epoch_seed=True",
    ): "Unit chaos test asserting mock epoch validation without sync_redis_client.",
    (
        "tests/test_redis_failover_chaos.py",
        "TestRealCBFIntegration.test_real_cbf_sync_to_replicas_disabled",
        "skip_epoch_seed=True",
    ): "Unit chaos test asserting replica-wait disabled behavior offline.",
    (
        "tests/test_redis_failover_chaos.py",
        "TestRealCBFIntegration.test_real_cbf_sync_to_replicas_timeout",
        "skip_epoch_seed=True",
    ): "Unit chaos test asserting WAIT timeout fail-closed path offline.",
    (
        "tests/test_replay_defense.py",
        "TestCBFSequenceValidation._cbf",
        "skip_epoch_seed=True",
    ): "Unit fixture isolating CBF sequence-number replay checks offline.",
    (
        "tests/test_replay_defense.py",
        "TestCBFSequenceValidation.test_sequence_zero_default_accepted_when_disabled",
        "skip_epoch_seed=True",
    ): "Unit test asserting behavior when sequence replay defense is explicitly disabled.",
    (
        "tests/test_replay_defense.py",
        "TestPoam2026238ReconcilerRestartSequenceContinuity.test_restarted_reconciler_advances_above_last_accepted_even_without_latest_key",
        "skip_epoch_seed=True",
    ): "Unit test testing monotonic sequence continuity across reconciler restarts offline.",
    (
        "tests/test_replay_defense.py",
        "TestReplayDefenseTelemetry.test_prometheus_counter_incremented_on_replay_rejection",
        "skip_epoch_seed=True",
    ): "Unit telemetry test verifying Prometheus replay counter offline.",
    (
        "tests/test_symbolic_governor_cbf_atomicity.py",
        "_make_cbf_with_fakeredis",
        "skip_epoch_seed=True",
    ): "Unit atomicity helper constructing CBF over FakeRedis offline.",
    (
        "tests/test_trade_governance_e2e.py",
        "gw",
        "skip_epoch_seed=True",
    ): "Unit MockRedis fixture for trade governance unit state-machine tests.",
    (
        "tests/unit/test_poam_267_posture_bypasses.py",
        "TestCbfEnginePostureAndDynamicReplication.test_enforcing_posture_ignores_cbf_strict_mode_false_env",
        "CAGE_CBF_STRICT_MODE=false",
    ): "Explicitly tests that CAGE_CBF_STRICT_MODE=false is ignored in enforcing posture.",
    (
        "tests/unit/test_proxy_quota_and_cbf_contention.py",
        "TestKG03CBFContentionAndReplicationClassification.test_four_concurrent_commits_exhaust_three_attempts_into_infrastructure_not_hard",
        "_CBF_STRICT_MODE=False",
    ): "Unit contention test running Lua commit retries against FakeRedis self-reported key.",
    (
        "tests/unit/test_proxy_quota_and_cbf_contention.py",
        "TestKG03CBFContentionAndReplicationClassification.test_four_concurrent_commits_exhaust_three_attempts_into_infrastructure_not_hard",
        "skip_epoch_seed=True",
    ): "Unit contention test seeding FakeRedis epoch without live sync_redis_client.",
    (
        "tests/unit/test_proxy_quota_and_cbf_contention.py",
        "TestKG03CBFContentionAndReplicationClassification.test_post_hitl_approval_preserved_and_execution_ledger_released_on_contention_or_wait_timeout",
        "_CBF_STRICT_MODE=False",
    ): "Unit contention test checking HITL preservation on self-reported FakeRedis key.",
    (
        "tests/unit/test_proxy_quota_and_cbf_contention.py",
        "TestKG03CBFContentionAndReplicationClassification.test_post_hitl_approval_preserved_and_execution_ledger_released_on_contention_or_wait_timeout",
        "skip_epoch_seed=True",
    ): "Unit contention test seeding FakeRedis epoch without live sync_redis_client.",
    (
        "tests/unit/test_proxy_quota_and_cbf_contention.py",
        "TestKG03CBFContentionAndReplicationClassification.test_true_barrier_breach_and_epoch_regression_remain_hard_violations",
        "skip_epoch_seed=True",
    ): "Unit classification test with mocked evalsha distinguishing HARD breach from retry.",
    (
        "tests/unit/test_redemption_and_stage_infra_split.py",
        "test_cause3_path_a2_trapdoor1_atomic_resolve_failure_rolls_back_phase2_and_preserves_approval",
        "skip_epoch_seed=True",
    ): "Unit phase-2 rollback test running CBF against FakeRedis without sync client.",
    (
        "tests/unit/test_redemption_and_stage_infra_split.py",
        "test_cause6_path_b1_cbf_db0_outage_preserves_db1_approval_while_fences_refuse_hard",
        "skip_epoch_seed=True",
    ): "Unit split-DB outage test asserting fail-closed behavior offline.",
    (
        "tests/unit/test_wave1b_kernel_governance.py",
        "test_kg06_reconciliation_snapshot_binds_invariant_id_and_namespaces_ledgers",
        "skip_epoch_seed=True",
    ): "Unit test verifying snapshot invariant_id binding offline.",
}


@dataclass(frozen=True)
class CbfOptOutFinding:
    """Single CBF verification or epoch opt-out detected by AST scan."""

    rel_path: str
    lineno: int
    qualname: str
    kind: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.rel_path, self.qualname, self.kind)


def _call_attr_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _is_bool_constant(node: ast.AST | None, expected: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is expected


def _is_false_string(node: ast.AST | None) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.strip().lower() == "false"
    )


def _kwarg_value(node: ast.Call, name: str) -> ast.AST | None:
    return next((kw.value for kw in node.keywords if kw.arg == name), None)


def _strict_mode_false_patch_kind(node: ast.Call) -> str | None:
    cname = _call_attr_name(node)
    args = node.args
    if cname in ("patch", "object", "setattr"):
        if (
            args
            and isinstance(args[0], ast.Constant)
            and isinstance(args[0].value, str)
            and args[0].value.endswith("_CBF_STRICT_MODE")
        ):
            val = args[1] if len(args) > 1 else _kwarg_value(node, "new")
            if _is_bool_constant(val, False):
                return "_CBF_STRICT_MODE=False"
        elif (
            len(args) > 1
            and isinstance(args[1], ast.Constant)
            and args[1].value == "_CBF_STRICT_MODE"
        ):
            val = args[2] if len(args) > 2 else _kwarg_value(node, "new")
            if _is_bool_constant(val, False):
                return "_CBF_STRICT_MODE=False"
    if (
        cname == "setenv"
        and len(args) >= 2
        and isinstance(args[0], ast.Constant)
        and args[0].value == "CAGE_CBF_STRICT_MODE"
        and _is_false_string(args[1])
    ):
        return "CAGE_CBF_STRICT_MODE=false"
    if cname == "dict":
        for candidate in args[1:]:
            if isinstance(candidate, ast.Dict):
                for key_node, val_node in zip(
                    candidate.keys, candidate.values, strict=True
                ):
                    if (
                        isinstance(key_node, ast.Constant)
                        and key_node.value == "CAGE_CBF_STRICT_MODE"
                        and _is_false_string(val_node)
                    ):
                        return "CAGE_CBF_STRICT_MODE=false"
    return None


def scan_file_for_cbf_optouts(
    path: Path, *, repo_root: Path = REPO_ROOT
) -> list[CbfOptOutFinding]:
    """Return every CBF ground-truth/strict/epoch opt-out inside ``path``."""
    rel = path.relative_to(repo_root).as_posix()
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    findings: list[CbfOptOutFinding] = []

    def _visit(node: ast.AST, scope: tuple[str, ...]) -> None:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            sub_scope = (*scope, node.name)
            qual = ".".join(sub_scope)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pos_and_reg = [*node.args.posonlyargs, *node.args.args]
                pad = len(pos_and_reg) - len(node.args.defaults)
                all_args = [*pos_and_reg, *node.args.kwonlyargs]
                all_defaults: list[ast.AST | None] = [
                    *([None] * pad),
                    *node.args.defaults,
                    *node.args.kw_defaults,
                ]
                for arg, default_node in zip(all_args, all_defaults, strict=True):
                    if arg.arg == "skip_epoch_seed" and _is_bool_constant(
                        default_node, True
                    ):
                        findings.append(
                            CbfOptOutFinding(
                                rel_path=rel,
                                lineno=node.lineno,
                                qualname=qual,
                                kind="skip_epoch_seed=True",
                            )
                        )
            for child in ast.iter_child_nodes(node):
                _visit(child, sub_scope)
            return

        qual = ".".join(scope) or "<module>"
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "requires_external_ground_truth" and _is_bool_constant(
                    kw.value, False
                ):
                    findings.append(
                        CbfOptOutFinding(
                            rel_path=rel,
                            lineno=node.lineno,
                            qualname=qual,
                            kind="requires_external_ground_truth=False",
                        )
                    )
                elif kw.arg == "skip_epoch_seed" and _is_bool_constant(kw.value, True):
                    findings.append(
                        CbfOptOutFinding(
                            rel_path=rel,
                            lineno=node.lineno,
                            qualname=qual,
                            kind="skip_epoch_seed=True",
                        )
                    )
            patch_kind = _strict_mode_false_patch_kind(node)
            if patch_kind is not None:
                findings.append(
                    CbfOptOutFinding(
                        rel_path=rel,
                        lineno=node.lineno,
                        qualname=qual,
                        kind=patch_kind,
                    )
                )
        elif isinstance(node, ast.Assign) and _is_bool_constant(node.value, False):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "_CBF_STRICT_MODE"
                ) or (isinstance(target, ast.Name) and target.id == "_CBF_STRICT_MODE"):
                    findings.append(
                        CbfOptOutFinding(
                            rel_path=rel,
                            lineno=node.lineno,
                            qualname=qual,
                            kind="_CBF_STRICT_MODE=False",
                        )
                    )
                elif (
                    isinstance(target, ast.Attribute)
                    and target.attr == "requires_external_ground_truth"
                ):
                    findings.append(
                        CbfOptOutFinding(
                            rel_path=rel,
                            lineno=node.lineno,
                            qualname=qual,
                            kind="requires_external_ground_truth=False",
                        )
                    )
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and _is_bool_constant(node.value, False)
            and (
                (
                    isinstance(node.target, ast.Attribute)
                    and node.target.attr == "_CBF_STRICT_MODE"
                )
                or (
                    isinstance(node.target, ast.Name)
                    and node.target.id == "_CBF_STRICT_MODE"
                )
            )
        ):
            findings.append(
                CbfOptOutFinding(
                    rel_path=rel,
                    lineno=node.lineno,
                    qualname=qual,
                    kind="_CBF_STRICT_MODE=False",
                )
            )

        for child in ast.iter_child_nodes(node):
            _visit(child, scope)

    _visit(tree, ())
    return findings


def validate_tests_cbf_optouts(
    tests_root: Path,
    *,
    repo_root: Path = REPO_ROOT,
    exemptions: dict[tuple[str, str, str], str] = EXEMPT_OPTOUTS,
) -> list[CbfOptOutFinding]:
    """Validate all CBF opt-outs under ``tests_root`` against ``exemptions``."""
    findings: list[CbfOptOutFinding] = []
    for path in sorted(tests_root.rglob("*.py")):
        findings.extend(scan_file_for_cbf_optouts(path, repo_root=repo_root))

    unexempted: list[CbfOptOutFinding] = []
    for f in findings:
        if f.kind == "requires_external_ground_truth=False":
            unexempted.append(f)
            continue
        if (
            f.rel_path.startswith(FORBIDDEN_E2E_PREFIXES)
            or f.rel_path in FORBIDDEN_EXACT_PATHS
        ):
            unexempted.append(f)
            continue
        if f.key not in exemptions:
            unexempted.append(f)

    if unexempted:
        formatted = "\n".join(
            f"  - {f.rel_path}:{f.lineno} ({f.qualname}): {f.kind}" for f in unexempted
        )
        raise AssertionError(
            "Unapproved CBF strict/ground-truth/epoch opt-out(s) detected in tests/:\n"
            f"{formatted}"
        )

    return findings


@pytest.mark.no_cover
def test_no_unapproved_cbf_optouts_in_tests() -> None:
    """Reject new requires_external_ground_truth=False, skip_epoch_seed=True, or _CBF_STRICT_MODE=False."""
    for key, reason in EXEMPT_OPTOUTS.items():
        rel_path, _qual, kind = key
        assert kind != "requires_external_ground_truth=False"
        assert not rel_path.startswith(FORBIDDEN_E2E_PREFIXES)
        assert rel_path not in FORBIDDEN_EXACT_PATHS
        assert len(reason.strip()) >= 20, f"Exemption {key} lacks rationale"

    findings = validate_tests_cbf_optouts(TESTS_ROOT, repo_root=REPO_ROOT)
    observed_keys = {f.key for f in findings}
    stale = sorted(set(EXEMPT_OPTOUTS) - observed_keys)
    assert not stale, f"Remove stale entries from EXEMPT_OPTOUTS: {stale}"


@pytest.mark.no_cover
def test_offline_make_cbf_fixture_not_used_in_e2e_or_integration() -> None:
    """Offline make_cbf fixture (skip_epoch_seed=True) must never be used in E2E/integration/live."""
    candidates = [
        p
        for prefix in FORBIDDEN_E2E_PREFIXES
        for p in sorted((REPO_ROOT / prefix).rglob("*.py"))
    ] + [REPO_ROOT / exact for exact in sorted(FORBIDDEN_EXACT_PATHS)]

    violations: list[str] = []
    for path in candidates:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                arg_names = [
                    a.arg
                    for a in (
                        *node.args.posonlyargs,
                        *node.args.args,
                        *node.args.kwonlyargs,
                    )
                ]
                if "make_cbf" in arg_names:
                    violations.append(
                        f"{path.relative_to(REPO_ROOT)}:{node.lineno} ({node.name})"
                    )
            elif (
                isinstance(node, ast.ImportFrom) and node.module == "tests.fixtures.cbf"
            ):
                violations.append(
                    f"{path.relative_to(REPO_ROOT)}:{node.lineno} (import)"
                )
    assert not violations, (
        f"make_cbf prohibited in integration/E2E/live tests: {violations}"
    )


@pytest.mark.parametrize(
    "snippet",
    [
        "cbf = ControlBarrierFunction(CashBarrier(requires_external_ground_truth=False))\n",
        "cbf = ControlBarrierFunction(CashBarrier(), skip_epoch_seed=True)\n",
        "cbf_mod._CBF_STRICT_MODE = False\n",
        (
            "with patch(\n"
            "    'src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE',\n"
            "    False,\n"
            "):\n"
            "    pass\n"
        ),
        "monkeypatch.setattr(cbf_mod, '_CBF_STRICT_MODE', False)\n",
        "monkeypatch.setenv('CAGE_CBF_STRICT_MODE', 'false')\n",
        "with patch.dict(os.environ, {'CAGE_CBF_STRICT_MODE': 'false'}):\n    pass\n",
    ],
)
def test_optout_guard_catches_every_regression_form(
    tmp_path: Path,
    snippet: str,
) -> None:
    """Mutation sensitivity: synthetic new opt-outs across all forms must fail closed."""
    tests_dir = tmp_path / "tests" / "unit"
    tests_dir.mkdir(parents=True)
    probe = tests_dir / "test_synthetic_regression.py"
    probe.write_text(
        f"def test_bad():\n    {snippet.replace(chr(10), chr(10) + '    ')}\n",
        encoding="utf-8",
    )

    with pytest.raises(
        AssertionError, match="Unapproved CBF strict/ground-truth/epoch opt-out"
    ):
        validate_tests_cbf_optouts(
            tmp_path / "tests", repo_root=tmp_path, exemptions={}
        )


def test_forbidden_paths_and_ground_truth_flag_ignore_exemptions(
    tmp_path: Path,
) -> None:
    """Integration/E2E paths and requires_external_ground_truth=False reject exemptions."""
    integ_dir = tmp_path / "tests" / "integration"
    integ_dir.mkdir(parents=True)
    probe_integ = integ_dir / "test_e2e_probe.py"
    probe_integ.write_text(
        "def test_e2e():\n    return ControlBarrierFunction(CashBarrier(), skip_epoch_seed=True)\n",
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="skip_epoch_seed=True"):
        validate_tests_cbf_optouts(
            tmp_path / "tests",
            repo_root=tmp_path,
            exemptions={
                (
                    "tests/integration/test_e2e_probe.py",
                    "test_e2e",
                    "skip_epoch_seed=True",
                ): ("Attempted integration exemption should still fail closed.")
            },
        )

    unit_dir = tmp_path / "tests" / "unit"
    unit_dir.mkdir(parents=True)
    probe_gt = unit_dir / "test_gt_probe.py"
    probe_gt.write_text(
        "def test_gt():\n    return CashBarrier(requires_external_ground_truth=False)\n",
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="requires_external_ground_truth=False"):
        validate_tests_cbf_optouts(
            tmp_path / "tests",
            repo_root=tmp_path,
            exemptions={
                (
                    "tests/unit/test_gt_probe.py",
                    "test_gt",
                    "requires_external_ground_truth=False",
                ): (
                    "Attempted ground-truth opt-out exemption should still fail closed."
                )
            },
        )
