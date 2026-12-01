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
C4 Security Fix Test Suite: Atomic CAS Fence Epoch Validation

Tests the elimination of TOCTOU race conditions in CBF balance operations
by validating fence epoch atomically inside the Redis Lua script using
Compare-And-Swap (CAS) semantics.

Security Invariant:
All fence epoch validation happens atomically in Lua with no Python TOCTOU window.
Concurrent requests cannot double-spend due to CAS protection enforced at the
Redis script level.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import fakeredis.aioredis
import pytest

from src.cage_finance.invariants import CashBarrier, finance_cost_resolver
from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.fixture
async def cas_env():
    """Real FakeRedis backend with LUA_ATOMIC_CBF loaded and strict wait bypassed."""
    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=False)
    await fake_redis.set("safety:current_cash", "100000.0")
    await fake_redis.set("safety:fence_epoch", "1")
    cbf = ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5),
        cost_resolver=finance_cost_resolver,
        skip_epoch_seed=True,
    )
    cbf._lua_sha = await fake_redis.script_load(cbf.LUA_ATOMIC_CBF)
    with (
        patch("src.gateway.governance.safety.cbf_engine.redis_client", fake_redis),
        patch(
            "src.gateway.governance.safety.cbf_engine._get_raw_redis",
            AsyncMock(return_value=fake_redis),
        ),
        patch(
            "src.gateway.governance.reconciliation.daemon.read_verified_snapshot",
            return_value=None,
        ),
        patch("src.gateway.governance.safety.cbf_engine._WAIT_REPLICAS", 0),
        patch("src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", False),
    ):
        yield cbf, fake_redis


@pytest.mark.asyncio
async def test_sequential_operations_pass(cas_env):
    """Multiple sequential debits work when fence epoch increments monotonically."""
    cbf, fake_redis = cas_env

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
        )
    )
    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed is True
    assert msg == "COMMITTED"
    assert cbf._last_verified_fence_epoch == 2
    assert float(await fake_redis.get("safety:current_cash")) == 99000.0

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            99000.0,
            {"source": "reconciliation", "fence_epoch": 2, "sequence": 2},
        )
    )
    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "GOOGL", "amount": 1000.0}
    )
    assert committed is True
    assert msg == "COMMITTED"
    assert cbf._last_verified_fence_epoch == 3
    assert float(await fake_redis.get("safety:current_cash")) == 98000.0


@pytest.mark.asyncio
async def test_concurrent_race_prevented(cas_env):
    """Two requests reading fence_epoch=1: second loses CAS once fence advances to 2."""
    cbf, _fake_redis = cas_env

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
        )
    )
    committed_a, _msg_a, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed_a is True
    assert cbf._last_verified_fence_epoch == 2

    # Second concurrent caller still holds stale verified fence=1 while Redis is at 2
    committed_b, msg_b, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "GOOGL", "amount": 1000.0}
    )
    assert committed_b is False
    assert "Fence epoch regression" in msg_b


@pytest.mark.asyncio
async def test_fence_regression_rejected(cas_env):
    """Stale fence epoch causes rejection (failover or replay attack)."""
    cbf, fake_redis = cas_env
    await fake_redis.set("safety:fence_epoch", "5")

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 5, "sequence": 1},
        )
    )
    committed, _msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed is True
    assert cbf._last_verified_fence_epoch == 6

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 3, "sequence": 2},
        )
    )
    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "TSLA", "amount": 1000.0}
    )
    assert committed is False
    assert "Fence epoch regression" in msg


@pytest.mark.asyncio
async def test_balance_exactly_equal_to_cost(cas_env):
    """Boundary case: exact CBF decay boundary h_next == (1 - gamma) * h_t passes."""
    cbf, fake_redis = cas_env
    # threshold=1000, gamma=0.5, cash=2000 -> h_t=1000, required h_next=500 -> max step=500
    await fake_redis.set("safety:current_cash", "2000.0")

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            2000.0,
            {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
        )
    )
    committed_over, msg_over, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 501.0}
    )
    assert committed_over is False
    assert "UNSAFE" in msg_over

    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 500.0}
    )
    assert committed is True
    assert msg == "COMMITTED"
    assert float(await fake_redis.get("safety:current_cash")) == 1500.0


@pytest.mark.asyncio
async def test_negative_balance_prevented(cas_env):
    """h_next < 0 is rejected atomically inside LUA_ATOMIC_CBF."""
    cbf, fake_redis = cas_env
    await fake_redis.set("safety:current_cash", "900.0")

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            900.0,
            {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
        )
    )
    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed is False
    assert "UNSAFE" in msg
    assert float(await fake_redis.get("safety:current_cash")) == 900.0


@pytest.mark.asyncio
async def test_missing_fence_key_handled(cas_env):
    """Missing fence key in Redis defaults to 0 and increments to 1 on commit."""
    cbf, fake_redis = cas_env
    await fake_redis.delete("safety:fence_epoch")

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 0, "sequence": 1},
        )
    )
    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed is True
    assert msg == "COMMITTED"
    assert cbf._last_verified_fence_epoch == 1
    assert int(await fake_redis.get("safety:fence_epoch")) == 1


@pytest.mark.asyncio
async def test_lua_script_execution_error():
    """Malformed Redis/Lua execution propagates error cleanly."""
    mock_redis = MagicMock()
    mock_raw = MagicMock()
    mock_raw.script_load = AsyncMock(return_value="sha_err")
    mock_raw.evalsha = AsyncMock(side_effect=Exception("ERR Error running script"))
    with (
        patch("src.gateway.governance.safety.cbf_engine.redis_client", mock_redis),
        patch(
            "src.gateway.governance.safety.cbf_engine._get_raw_redis",
            AsyncMock(return_value=mock_raw),
        ),
        patch("src.gateway.governance.safety.cbf_engine._WAIT_REPLICAS", 0),
    ):
        cbf = ControlBarrierFunction(
            invariant=CashBarrier(gamma=0.5),
            cost_resolver=finance_cost_resolver,
            skip_epoch_seed=True,
        )
        cbf._lua_sha = "sha_err"
        cbf._resolve_ground_truth_balance = AsyncMock(
            return_value=(
                100000.0,
                {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
            )
        )
        with pytest.raises(Exception, match="ERR Error running script"):
            await cbf.atomic_verify_and_commit(
                "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
            )


@pytest.mark.asyncio
async def test_successful_commit_increments_fence(cas_env):
    """Verify fence monotonicity: successful commit increments fence epoch in Redis."""
    cbf, fake_redis = cas_env
    await fake_redis.set("safety:fence_epoch", "10")

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 10, "sequence": 1},
        )
    )
    committed, _msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed is True
    assert cbf._last_verified_fence_epoch == 11
    assert cbf._last_seen_epoch == 11
    assert int(await fake_redis.get("safety:fence_epoch")) == 11


@pytest.mark.asyncio
async def test_failed_verification_no_fence_increment(cas_env):
    """UNSAFE (CBF violation) leaves safety:fence_epoch untouched."""
    cbf, fake_redis = cas_env
    await fake_redis.set("safety:current_cash", "100.0")
    await fake_redis.set("safety:fence_epoch", "5")
    cbf._last_verified_fence_epoch = None

    cbf._resolve_ground_truth_balance = AsyncMock(
        return_value=(
            100.0,
            {"source": "reconciliation", "fence_epoch": 5, "sequence": 1},
        )
    )
    committed, msg, _ = await cbf.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed is False
    assert "UNSAFE" in msg
    assert int(await fake_redis.get("safety:fence_epoch")) == 5
    assert cbf._last_verified_fence_epoch is None


@pytest.mark.asyncio
async def test_cas_protects_against_time_of_check_to_time_of_use(cas_env):
    """Two separate CBF instances reading fence=1: second fails CAS when epoch=2."""
    cbf_a, fake_redis = cas_env
    cbf_b = ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5),
        cost_resolver=finance_cost_resolver,
        skip_epoch_seed=True,
    )
    cbf_b._lua_sha = cbf_a._lua_sha

    for inst in (cbf_a, cbf_b):
        inst._resolve_ground_truth_balance = AsyncMock(
            return_value=(
                100000.0,
                {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
            )
        )

    committed_a, _, _ = await cbf_a.atomic_verify_and_commit(
        "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
    )
    assert committed_a is True
    assert int(await fake_redis.get("safety:fence_epoch")) == 2

    with patch("src.gateway.governance.safety.cbf_engine._COMMIT_ATTEMPTS", 1):
        committed_b, msg_b, _ = await cbf_b.atomic_verify_and_commit(
            "execute_trade", {"symbol": "GOOGL", "amount": 1000.0}
        )
    assert committed_b is False
    assert (
        "Fence epoch regression" in msg_b
        or "FENCE_ADVANCED" in msg_b
        or "CBF_EPOCH_CONTENDED" in msg_b
    )


@pytest.mark.asyncio
async def test_forward_moved_fence_epoch_retries_with_full_reread_and_succeeds(
    cas_env,
):
    """When another writer advances fence 1 -> 2 before attempt 1 evalsha, real Lua
    returns FENCE_ADVANCED (2); retry calls _resolve_ground_truth_balance again and succeeds.
    """
    cbf, fake_redis = cas_env
    attempts = 0

    async def _resolve_with_midflight_advance(*_args, **_kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            await fake_redis.set("safety:current_cash", "99000.0")
            await fake_redis.set("safety:fence_epoch", "2")
            return (
                100000.0,
                {"source": "reconciliation", "fence_epoch": 1, "sequence": 1},
            )
        return (
            99000.0,
            {"source": "reconciliation", "fence_epoch": 2, "sequence": 1},
        )

    cbf._resolve_ground_truth_balance = AsyncMock(
        side_effect=_resolve_with_midflight_advance
    )
    with patch(
        "src.gateway.governance.safety.cbf_engine._COMMIT_RETRY_BASE_DELAY_SECONDS",
        0.0,
    ):
        committed, msg, cost = await cbf.atomic_verify_and_commit(
            "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
        )

    assert committed is True
    assert msg == "COMMITTED"
    assert cost == 1000.0
    assert attempts == 2
    assert cbf._last_verified_fence_epoch == 3
    assert int(await fake_redis.get("safety:fence_epoch")) == 3


@pytest.mark.asyncio
async def test_forward_moved_fence_epoch_exhausts_retries_and_returns_contended(
    cas_env,
):
    """When fence keeps advancing across all _COMMIT_ATTEMPTS, real Lua triggers CBF_EPOCH_CONTENDED."""
    from src.gateway.governance.contracts import ViolationKind
    from src.gateway.governance.safety.barrier_tier import commit_barrier

    cbf, fake_redis = cas_env
    attempt = 0

    async def _always_raced(*_args, **_kwargs):
        nonlocal attempt
        attempt += 1
        await fake_redis.set("safety:fence_epoch", str(attempt + 1))
        return (
            100000.0 - (attempt - 1) * 1000.0,
            {"source": "reconciliation", "fence_epoch": attempt, "sequence": 1},
        )

    cbf._resolve_ground_truth_balance = AsyncMock(side_effect=_always_raced)
    with (
        patch("src.gateway.governance.safety.cbf_engine._COMMIT_ATTEMPTS", 3),
        patch(
            "src.gateway.governance.safety.cbf_engine._COMMIT_RETRY_BASE_DELAY_SECONDS",
            0.0,
        ),
    ):
        violations, receipt = await commit_barrier(
            cbf,
            tier="safety",
            code="CBF_VIOLATION",
            action="execute_trade",
            params={"symbol": "AAPL", "amount": 1000.0},
        )

    assert receipt is None
    assert len(violations) == 1
    assert violations[0].kind == ViolationKind.INFRASTRUCTURE
    assert "CBF_EPOCH_CONTENDED" in violations[0].message
    assert attempt == 3


@pytest.mark.asyncio
async def test_true_epoch_regression_is_hard_and_never_retried(cas_env):
    """When Redis fence (3) < expected fence (5), real Lua returns status 0 and never retries."""
    cbf, fake_redis = cas_env
    await fake_redis.set("safety:fence_epoch", "3")
    resolve = AsyncMock(
        return_value=(
            100000.0,
            {"source": "reconciliation", "fence_epoch": 5, "sequence": 1},
        )
    )
    cbf._resolve_ground_truth_balance = resolve
    with patch("src.gateway.governance.safety.cbf_engine._COMMIT_ATTEMPTS", 3):
        committed, msg, _ = await cbf.atomic_verify_and_commit(
            "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
        )

    assert committed is False
    assert "Fence epoch regression" in msg
    assert resolve.await_count == 1


@pytest.mark.asyncio
async def test_concurrent_commits_on_fakeredis_succeed_via_epoch_retry():
    """N concurrent commits on one Redis fail only on a barrier or headroom limit,
    never on a forward-moved epoch when retry budget is sufficient."""
    fakeredis = pytest.importorskip("fakeredis.aioredis")
    fake = fakeredis.FakeRedis(decode_responses=False)
    await fake.set("safety:current_cash", "100000.0")
    await fake.set("safety:fence_epoch", "1")

    # Force all 3 instances to enter evalsha on attempt 1 with expected_fence="1"
    # by synchronizing right before evalsha runs on the first attempt.
    evalsha_barrier = asyncio.Event()
    evalsha_entered = 0
    orig_evalsha = fake.evalsha

    async def synced_evalsha(*args, **kwargs):
        nonlocal evalsha_entered
        evalsha_entered += 1
        if evalsha_entered <= 3:
            if evalsha_entered == 3:
                evalsha_barrier.set()
            await asyncio.wait_for(evalsha_barrier.wait(), timeout=2.0)
        return await orig_evalsha(*args, **kwargs)

    fake.evalsha = synced_evalsha  # type: ignore[method-assign]

    with (
        patch("src.gateway.governance.safety.cbf_engine.redis_client", fake),
        patch(
            "src.gateway.governance.safety.cbf_engine._get_raw_redis",
            AsyncMock(return_value=fake),
        ),
        patch(
            "src.gateway.governance.reconciliation.daemon.read_verified_snapshot",
            return_value=None,
        ),
        patch("src.gateway.governance.safety.cbf_engine._WAIT_REPLICAS", 0),
        patch("src.gateway.governance.safety.cbf_engine._CBF_STRICT_MODE", False),
        patch("src.gateway.governance.safety.cbf_engine._COMMIT_ATTEMPTS", 5),
        patch(
            "src.gateway.governance.safety.cbf_engine._COMMIT_RETRY_BASE_DELAY_SECONDS",
            0.0,
        ),
    ):
        cbfs = [
            ControlBarrierFunction(
                invariant=CashBarrier(gamma=0.5),
                cost_resolver=finance_cost_resolver,
                skip_epoch_seed=True,
            )
            for _ in range(3)
        ]
        # Pre-load the Lua script SHA so all 3 instances hit evalsha directly on attempt 1
        sha = await fake.script_load(cbfs[0].LUA_ATOMIC_CBF)
        for c in cbfs:
            c._lua_sha = sha

        results = await asyncio.gather(
            *(
                c.atomic_verify_and_commit(
                    "execute_trade", {"symbol": "AAPL", "amount": 1000.0}
                )
                for c in cbfs
            )
        )

        # All 3 concurrent commits must succeed (1000 each from 100,000 balance)
        for committed, msg, cost in results:
            assert committed is True, f"Expected commit after retry, got {msg}"
            assert msg == "COMMITTED"
            assert cost == 1000.0

        # 3 concurrent commits with synchronized first-attempt reads require at least 5 evalsha calls
        assert evalsha_entered >= 5
        final_cash = float(await fake.get("safety:current_cash"))
        final_epoch = int(await fake.get("safety:fence_epoch"))
        assert final_cash == 97000.0
        assert final_epoch == 4
