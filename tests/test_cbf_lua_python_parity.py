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

"""Lua-vs-Python parity tests for ControlBarrierFunction (POAM-2026-305).

Verifies that Redis Lua execution (``LUA_ATOMIC_CBF`` via
``commit_barrier_checked()``), every Python evaluation path
(``evaluate_barrier()``, ``admits()``, ``verify_trajectory()``,
``check_barrier()``, ``verify_action()``, ``admissible_cost()``), and the
evidence-stream invariant oracle (``proof.stream_invariants._check_cbf_commit``)
agree identically across both ``reconciled`` and ``self_reported`` modes.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from typing import Any
from unittest.mock import MagicMock

import fakeredis
import fakeredis.aioredis
import pytest

from proof.stream_invariants import _check_cbf_commit, _check_cbf_rollback
from src.cage_finance.invariants import CashBarrier, finance_cost_resolver
from src.gateway.governance.safety.barrier_tier import BarrierFailureKind
from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction
from tests.fixtures.enforcing_bootstrap import (
    HermeticEnforcingBootstrap,
    install_hermetic_enforcing_bootstrap,
    seed_signed_cash_snapshot,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


class _EvidenceSinkRecorder:
    """In-memory EvidenceStreamSink test double capturing CBF_COMMIT records."""

    def __init__(self) -> None:
        self._redis = None
        self.is_running = True
        self.events: list[dict[str, Any]] = []

    async def ingest(self, event: dict[str, Any]) -> str:
        self.events.append(dict(event))
        return f"1-{len(self.events)}"


async def _setup_parity_engine(
    monkeypatch: pytest.MonkeyPatch,
    *,
    mode: str,
    effective_balance: float,
    threshold: float,
    gamma: float,
    prior_debits: float = 0.0,
) -> tuple[
    ControlBarrierFunction,
    fakeredis.aioredis.FakeRedis,
    _EvidenceSinkRecorder,
    HermeticEnforcingBootstrap | None,
]:
    """Configure ControlBarrierFunction in either reconciled or self_reported mode."""
    assert mode in ("reconciled", "self_reported")
    assert prior_debits >= 0.0

    server = fakeredis.FakeServer()
    boot: HermeticEnforcingBootstrap | None = None
    sink = _EvidenceSinkRecorder()

    if mode == "reconciled":
        boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=server)
        snapshot_scalar = effective_balance + prior_debits
        await asyncio.to_thread(
            seed_signed_cash_snapshot, boot, cash_balance=snapshot_scalar
        )
        sync_redis = boot.sync_redis
        async_redis = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", True
        )
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine._IS_PRODUCTION", True
        )
    else:
        monkeypatch.setenv("CAGE_ENV", "development")
        monkeypatch.delenv("CAGE_CBF_STRICT_MODE", raising=False)
        monkeypatch.setenv("CAGE_REDIS_WAIT_REPLICAS", "0")
        monkeypatch.setenv("CAGE_STRICT_REPLICATION", "false")
        sync_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
        async_redis = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
        await async_redis.set("safety:current_cash", repr(float(effective_balance)))
        await async_redis.set("safety:fence_epoch", "1")
        await async_redis.set("safety:fence_epoch_hwm", "1")
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", None
        )
        monkeypatch.setattr(
            "src.gateway.governance.safety.cbf_engine._IS_PRODUCTION", None
        )

    monkeypatch.setattr("src.gateway.governance.safety.cbf_engine._WAIT_REPLICAS", 0)
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine._STRICT_REPLICATION", False
    )
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine.sync_redis_client", sync_redis
    )

    redis_mod = MagicMock()
    redis_mod.get_raw_client = MagicMock(return_value=async_redis)
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine.redis_client", redis_mod
    )
    monkeypatch.setattr(
        "src.gateway.governance.evidence.stream.get_evidence_sink", lambda: sink
    )

    cbf = ControlBarrierFunction(
        invariant=replace(CashBarrier(gamma=0.5), gamma=gamma),
        cost_resolver=finance_cost_resolver,
        skip_epoch_seed=False,
    )
    cbf.threshold_value = threshold
    cbf.tracer = None
    assert cbf._last_seen_epoch == 1

    if mode == "reconciled" and prior_debits > 0.0:
        await async_redis.set(cbf._debit_ledger.DEBITS_TOTAL_KEY, repr(prior_debits))

    return cbf, async_redis, sink, boot


async def _assert_lua_python_parity(
    cbf: ControlBarrierFunction,
    async_redis: fakeredis.aioredis.FakeRedis,
    sink: _EvidenceSinkRecorder,
    *,
    mode: str,
    effective_balance: float,
    threshold: float,
    gamma: float,
    cost: float,
    expected_admitted: bool,
    prior_debits: float = 0.0,
) -> None:
    """Assert identical semantics between Lua, Python helpers, and stream invariants."""
    payload = {"symbol": "AAPL", "amount": cost}
    expected_h_t = float(effective_balance) - float(threshold)
    expected_h_next = float(effective_balance - cost) - float(threshold)
    expected_req = (1.0 - gamma) * expected_h_t
    expected_bound = max(0.0, expected_h_t - max(expected_req, 0.0))

    # 1. Pure Python helpers: evaluate_barrier(), admits(), verify_trajectory()
    assert cbf.evaluate_barrier(effective_balance) == pytest.approx(expected_h_t)
    assert cbf.evaluate_barrier(effective_balance - cost) == pytest.approx(
        expected_h_next
    )
    py_safe, py_h_next, py_req = cbf.admits(effective_balance, cost)
    assert py_safe is expected_admitted
    assert py_h_next == pytest.approx(expected_h_next)
    assert py_req == pytest.approx(expected_req)

    traj_safe, traj_records = cbf.verify_trajectory(
        [{"action": "execute_trade", "params": payload}],
        initial_state=effective_balance,
    )
    assert traj_safe is expected_admitted
    assert traj_records[0]["h_t"] == pytest.approx(expected_h_t)
    assert traj_records[0]["h_next"] == pytest.approx(expected_h_next)
    assert traj_records[0]["required_h_next"] == pytest.approx(expected_req)

    # 2. Async Python read paths against Redis: check_barrier(), verify_action(), admissible_cost()
    epoch_before = int(await async_redis.get("safety:fence_epoch") or "0")
    check_res = await cbf.check_barrier("execute_trade", payload)
    verdict_str = await cbf.verify_action("execute_trade", payload)
    bound = await cbf.admissible_cost()

    assert check_res.safe is expected_admitted
    assert (verdict_str == "SAFE") is expected_admitted
    if not expected_admitted:
        assert check_res.failure_kind == BarrierFailureKind.BARRIER_BREACH
    assert bound == pytest.approx(expected_bound)
    assert int(await async_redis.get("safety:fence_epoch") or "0") == epoch_before

    # 3. Atomic Redis Lua hop (LUA_ATOMIC_CBF)
    events_before = len(sink.events)
    commit_res = await cbf.commit_barrier_checked("execute_trade", payload)
    assert commit_res.committed is expected_admitted, (
        f"Lua vs Python divergence: python={py_safe}, lua={commit_res}"
    )

    epoch_after = int(await async_redis.get("safety:fence_epoch") or "0")
    if expected_admitted:
        assert commit_res.failure_kind is None
        assert commit_res.magnitude == pytest.approx(cost)
        assert epoch_after == epoch_before + 1
        assert len(sink.events) == events_before + 1

        event = sink.events[-1]
        assert _check_cbf_commit(event, {}) == []
        assert event["mode"] == mode
        assert event["state_before"] == pytest.approx(effective_balance)
        assert event["state_after"] == pytest.approx(effective_balance - cost)
        assert event["h_t"] == pytest.approx(expected_h_t)
        assert event["h_next"] == pytest.approx(expected_h_next)

        if mode == "reconciled":
            total_now = float(
                await async_redis.get(cbf._debit_ledger.DEBITS_TOTAL_KEY) or "0"
            )
            assert total_now == pytest.approx(prior_debits + cost)
        else:
            state_now = float(await async_redis.get("safety:current_cash") or "0")
            assert state_now == pytest.approx(effective_balance - cost)
    else:
        assert commit_res.failure_kind == BarrierFailureKind.BARRIER_BREACH
        assert "UNSAFE" in commit_res.message
        assert epoch_after == epoch_before
        assert len(sink.events) == events_before


_PARITY_CASES: list[tuple[str, float, float, float, float, float, bool]] = [
    # id, balance, prior_debits, threshold, gamma, cost, expected_admitted
    ("interior_safe", 2_000.0, 0.0, 1_000.0, 0.5, 200.0, True),
    ("exact_decay_boundary", 2_000.0, 0.0, 1_000.0, 0.5, 500.0, True),
    ("just_over_decay_boundary", 2_000.0, 0.0, 1_000.0, 0.5, 500.01, False),
    ("fractional_gamma_0_4_exact", 2_000.0, 0.0, 1_000.0, 0.4, 400.0, True),
    ("fractional_gamma_0_4_over", 2_000.0, 0.0, 1_000.0, 0.4, 400.01, False),
    ("fractional_gamma_0_3_exact", 2_000.0, 0.0, 1_000.0, 0.3, 300.0, True),
    ("fractional_gamma_0_3_over", 2_000.0, 0.0, 1_000.0, 0.3, 300.01, False),
    ("gamma_one_exact_floor", 1_500.0, 0.0, 1_000.0, 1.0, 500.0, True),
    ("gamma_one_past_floor", 1_500.0, 0.0, 1_000.0, 1.0, 500.01, False),
    ("at_exact_floor_positive_cost", 1_000.0, 0.0, 1_000.0, 0.5, 1.0, False),
    ("below_floor_positive_cost", 900.0, 0.0, 1_000.0, 0.5, 10.0, False),
    ("zero_cost_above_floor", 2_000.0, 0.0, 1_000.0, 0.5, 0.0, True),
    ("zero_cost_at_exact_floor", 1_000.0, 0.0, 1_000.0, 0.5, 0.0, True),
    ("with_unsettled_debits_safe", 2_000.0, 500.0, 1_000.0, 0.5, 500.0, True),
    ("with_unsettled_debits_unsafe", 2_000.0, 500.0, 1_000.0, 0.5, 500.01, False),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["reconciled", "self_reported"])
@pytest.mark.parametrize(
    ("case_id", "balance", "prior_debits", "threshold", "gamma", "cost", "admitted"),
    _PARITY_CASES,
    ids=[row[0] for row in _PARITY_CASES],
)
async def test_lua_and_python_paths_agree_across_matrix(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    case_id: str,
    balance: float,
    prior_debits: float,
    threshold: float,
    gamma: float,
    cost: float,
    admitted: bool,
) -> None:
    """LUA_ATOMIC_CBF and all Python CBF paths agree across safe, boundary, and breach inputs."""
    _ = case_id
    # For reconciled mode below floor without failing the reconciler's floor guard,
    # seed snapshot at max(balance, threshold) and deduct the remainder via debits.
    effective_debits = prior_debits
    if mode == "reconciled" and balance + prior_debits < threshold:
        effective_debits = (threshold - balance) + prior_debits

    cbf, async_redis, sink, _ = await _setup_parity_engine(
        monkeypatch,
        mode=mode,
        effective_balance=balance,
        threshold=threshold,
        gamma=gamma,
        prior_debits=effective_debits,
    )
    await _assert_lua_python_parity(
        cbf,
        async_redis,
        sink,
        mode=mode,
        effective_balance=balance,
        threshold=threshold,
        gamma=gamma,
        cost=cost,
        expected_admitted=admitted,
        prior_debits=effective_debits,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["reconciled", "self_reported"])
async def test_admissible_cost_sharp_boundary_parity_and_sequential_trajectory(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """admissible_cost() marks the exact Lua admission boundary across sequential steps."""
    cbf, async_redis, sink, _ = await _setup_parity_engine(
        monkeypatch,
        mode=mode,
        effective_balance=3_000.0,
        threshold=1_000.0,
        gamma=0.5,
    )

    bound_1 = await cbf.admissible_cost()
    assert bound_1 is not None
    assert bound_1 == pytest.approx(1_000.0)
    assert (
        await cbf.check_barrier("execute_trade", {"amount": bound_1 + 0.01})
    ).safe is False
    over_res = await cbf.commit_barrier_checked(
        "execute_trade", {"amount": bound_1 + 0.01}
    )
    assert over_res.committed is False

    # Commit exact admissible bound (1000.0 -> remaining effective balance 2000.0)
    await _assert_lua_python_parity(
        cbf,
        async_redis,
        sink,
        mode=mode,
        effective_balance=3_000.0,
        threshold=1_000.0,
        gamma=0.5,
        cost=1_000.0,
        expected_admitted=True,
    )

    # Step 2: Python admissible_cost() drops to 500.0; Lua matches on 500.01 vs 500.0
    bound_2 = await cbf.admissible_cost()
    assert bound_2 == pytest.approx(500.0)
    assert (await cbf.check_barrier("execute_trade", {"amount": 500.01})).safe is False
    step2_over = await cbf.commit_barrier_checked("execute_trade", {"amount": 500.01})
    assert step2_over.committed is False

    await _assert_lua_python_parity(
        cbf,
        async_redis,
        sink,
        mode=mode,
        effective_balance=2_000.0,
        threshold=1_000.0,
        gamma=0.5,
        cost=500.0,
        expected_admitted=True,
        prior_debits=1_000.0 if mode == "reconciled" else 0.0,
    )


@pytest.mark.asyncio
async def test_zero_cost_below_floor_records_known_lua_python_divergence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pins the existing cost == 0 below-floor difference without mutating cbf_engine.py.

    LUA_ATOMIC_CBF (and proof/stream_invariants._check_cbf_commit) reject h_next < 0
    unconditionally, whereas Python admits()/verify_trajectory() short-circuit cost <= 0
    (asserted by tests/test_cbf_negative_paths.py::test_verify_action_non_trade_action_is_always_safe).
    """
    cbf, async_redis, _sink, _ = await _setup_parity_engine(
        monkeypatch,
        mode="self_reported",
        effective_balance=900.0,
        threshold=1_000.0,
        gamma=0.5,
    )
    py_safe, py_h_next, _ = cbf.admits(900.0, 0.0)
    check_res = await cbf.check_barrier("market_analysis", {})
    lua_res = await cbf.commit_barrier_checked("market_analysis", {})

    assert py_h_next == pytest.approx(-100.0)
    assert py_safe is True
    assert check_res.safe is True
    assert lua_res.committed is False
    assert lua_res.failure_kind == BarrierFailureKind.BARRIER_BREACH
    assert int(await async_redis.get("safety:fence_epoch") or "0") == 1


@pytest.mark.asyncio
async def test_planted_python_lua_divergence_is_detected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Self-test: a one-sided Python change without updating Lua fails the parity check."""
    cbf, async_redis, sink, _ = await _setup_parity_engine(
        monkeypatch,
        mode="self_reported",
        effective_balance=2_000.0,
        threshold=1_000.0,
        gamma=0.5,
    )

    # Planted defect 1: flip evaluate_barrier polarity in Python only (h = threshold - x)
    monkeypatch.setattr(
        cbf,
        "evaluate_barrier",
        lambda state_scalar: float(cbf._resolve_threshold()) - float(state_scalar),
    )
    with pytest.raises(AssertionError):
        await _assert_lua_python_parity(
            cbf,
            async_redis,
            sink,
            mode="self_reported",
            effective_balance=2_000.0,
            threshold=1_000.0,
            gamma=0.5,
            cost=200.0,
            expected_admitted=True,
        )

    # Planted defect 2: strict <= comparison in admits() diverges on exact decay boundary
    cbf2, async_redis2, sink2, _ = await _setup_parity_engine(
        monkeypatch,
        mode="self_reported",
        effective_balance=2_000.0,
        threshold=1_000.0,
        gamma=0.5,
    )
    orig_eval = cbf2.evaluate_barrier
    monkeypatch.setattr(
        cbf2,
        "admits",
        lambda bal, c: (
            not (
                orig_eval(bal - c) <= (1.0 - cbf2.gamma) * orig_eval(bal)
                or orig_eval(bal - c) < 0
            ),
            orig_eval(bal - c),
            (1.0 - cbf2.gamma) * orig_eval(bal),
        ),
    )
    with pytest.raises(AssertionError):
        await _assert_lua_python_parity(
            cbf2,
            async_redis2,
            sink2,
            mode="self_reported",
            effective_balance=2_000.0,
            threshold=1_000.0,
            gamma=0.5,
            cost=500.0,
            expected_admitted=True,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["reconciled", "self_reported"])
async def test_rollback_restores_lua_and_python_parity(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """LUA_ROLLBACK_CBF restores headroom cleanly across reconciled and self_reported modes."""
    cbf, async_redis, sink, _ = await _setup_parity_engine(
        monkeypatch,
        mode=mode,
        effective_balance=2_000.0,
        threshold=1_000.0,
        gamma=0.5,
    )
    debit_id = "parity-rollback-debit-1"
    res = await cbf.commit_barrier_checked(
        "execute_trade", {"symbol": "AAPL", "amount": 400.0}, debit_id=debit_id
    )
    assert res.committed is True
    assert await cbf.admissible_cost() == pytest.approx(300.0)
    commit_event = sink.events[-1]
    assert _check_cbf_commit(commit_event, {}) == []

    await cbf.rollback_state(400.0, debit_id=debit_id)
    rollback_event = sink.events[-1]
    assert (
        _check_cbf_rollback(
            rollback_event,
            cbf_commits={debit_id: commit_event},
            rolled_back_debits=set(),
            genesis_complete=True,
        )
        == []
    )
    assert await cbf.admissible_cost() == pytest.approx(500.0)
    await _assert_lua_python_parity(
        cbf,
        async_redis,
        sink,
        mode=mode,
        effective_balance=2_000.0,
        threshold=1_000.0,
        gamma=0.5,
        cost=500.0,
        expected_admitted=True,
    )
