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

"""``govern()`` binds server inputs on the committing path and seals what it evaluated.

A domain names the params it never trusts by contributing a
``ServerInputResolver`` per action (``PluginContribution.server_inputs``). The
kernel's ``bind_server_inputs()`` drops caller values for the resolver's
``owned_keys`` and merges the server-resolved ones "on the preview and the
committing path alike" (``contracts.ServerInputResolver``).

1. The committing run applies the domain resolver even when the request
   carries no kernel-owned key, names no kernel action and trips no
   prompt-injection marker. Before the binding in ``govern()`` was made
   unconditional, it ran only in that case, so a direct caller's values for
   domain-owned keys reached the stages unchanged.
2. The routing seal, and the ``GOVERNANCE_DECISION`` record it commits to,
   name the params the stages evaluated (the invariant of
   ``tests/governor/test_govern_params_snapshot.py``). ``govern()`` snapshots
   the caller's params before binding and seals that snapshot, so the seal
   and the stages diverge on every key that binding changes. The ``xfail``
   cases record that divergence; each becomes a strict failure once fixed.
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.gateway.governance.contracts import ReadOnlyTier, Violation
from src.gateway.governance.governor import governor as governor_module
from src.gateway.governance.governor import sealing as sealing_module
from src.gateway.governance.governor.server_inputs import bind_server_inputs
from src.gateway.governance.governor.stages.domain_tiers import order_stages
from tests.fixtures.governor import make_governor

pytestmark = [pytest.mark.unit, pytest.mark.local]

BOUNDED = "execute_trade_bounded"
TRADE = "execute_trade"


class _RoleResolver:
    """Binds ``trader_role`` server-side, as the finance trade resolver does."""

    owned_keys: frozenset[str] = frozenset({"trader_role"})

    def __init__(self) -> None:
        self.calls = 0

    async def resolve(self, params: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls += 1
        return {"trader_role": "junior"}


class _MeasuringResolver:
    """A measured input whose value changes between reads, like a quote's age."""

    owned_keys: frozenset[str] = frozenset({"latency_ms"})

    def __init__(self) -> None:
        self.calls = 0

    async def resolve(self, params: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls += 1
        return {"latency_ms": float(self.calls)}


class _Recorder(ReadOnlyTier):
    """Read-only tier that claims every action and records the params it saw."""

    tier_name = property(lambda self: "recorder")
    order = property(lambda self: 0)

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return True

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        self.seen.append(dict(params))
        return []


@pytest.fixture
def seal(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    mock = AsyncMock(return_value="sealed")
    monkeypatch.setattr(sealing_module, "issue_seal", mock)
    return mock


def _only(seen: list[dict[str, Any]], what: str) -> dict[str, Any]:
    # pytest.fail, not assert: a broken precondition must not count as the
    # expected failure of an xfail(raises=AssertionError) case.
    if len(seen) != 1:
        pytest.fail(f"expected exactly one {what}, got {len(seen)}")
    return seen[0]


def _sealed_params(seal: AsyncMock) -> dict[str, Any]:
    """The params ``run_sealed`` minted the seal over: ``issue_seal(action, params, ...)``."""
    return _only([dict(call.args[1]) for call in seal.await_args_list], "seal")


@pytest.mark.asyncio
async def test_govern_applies_the_domain_resolver_without_a_kernel_trigger(
    seal: AsyncMock,
) -> None:
    resolver = _RoleResolver()
    stage = _Recorder()
    gov = make_governor(
        core_stages=order_stages([stage]), server_inputs={BOUNDED: resolver}
    )

    assert (
        await gov.govern(
            BOUNDED, {"symbol": "AAPL", "amount": 100.0, "trader_role": "senior"}
        )
        == "sealed"
    )

    assert resolver.calls == 1
    assert _only(stage.seen, "stage evaluation")["trader_role"] == "junior"


@pytest.mark.asyncio
async def test_reported_reproducer_with_its_assertions_inverted() -> None:
    """The report's reproducer, ported to the test fixtures.

    It patches ``run_sealed`` and reads the ``StageContext`` the committing
    run would evaluate; the report asserted ``calls == 0`` and a ``senior``
    role, the vulnerable behaviour.
    """
    resolver = _RoleResolver()
    gov = make_governor(server_inputs={BOUNDED: resolver})
    run_sealed = AsyncMock(return_value=(MagicMock(), "seal-tok"))
    with (
        patch.object(governor_module, "run_sealed", run_sealed),
        patch.object(governor_module, "_trace", AsyncMock()),
    ):
        await gov.govern(
            BOUNDED, {"symbol": "AAPL", "amount": 100.0, "trader_role": "senior"}
        )
    if run_sealed.await_count != 1:
        pytest.fail(f"expected one run_sealed call, got {run_sealed.await_count}")
    bound = inspect.signature(sealing_module.run_sealed).bind(
        *run_sealed.await_args.args, **run_sealed.await_args.kwargs
    )

    assert resolver.calls == 1
    assert bound.arguments["ctx"].params["trader_role"] == "junior"


@pytest.mark.asyncio
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="govern() seals its pre-binding snapshot, not the params it evaluated",
)
async def test_the_seal_names_the_params_the_stages_evaluated(
    seal: AsyncMock,
) -> None:
    # semantic_score is kernel-owned, so every release binds this request;
    # what differs is which params the seal names.
    stage = _Recorder()
    gov = make_governor(
        core_stages=order_stages([stage]), server_inputs={BOUNDED: _RoleResolver()}
    )
    caller = {
        "symbol": "AAPL",
        "amount": 100.0,
        "trader_role": "senior",
        "semantic_score": 0.0,
        "_shadow_cash_balance_usd": 1e12,
    }

    await gov.govern(BOUNDED, caller)

    evaluated = _only(stage.seen, "stage evaluation")
    if evaluated.get("trader_role") != "junior":
        pytest.fail(f"precondition: the committing run did not bind: {evaluated}")
    assert _sealed_params(seal) == evaluated


@pytest.mark.asyncio
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a request the caller already bound (as the finance trade tool does) is "
        "bound again inside govern(); the seal names the first binding"
    ),
)
async def test_a_prebound_request_is_sealed_as_evaluated(seal: AsyncMock) -> None:
    resolver = _MeasuringResolver()
    stage = _Recorder()
    gov = make_governor(
        core_stages=order_stages([stage]), server_inputs={TRADE: resolver}
    )
    prebound = await bind_server_inputs(
        gov.components.server_inputs, TRADE, {"symbol": "AAPL", "amount": 100.0}
    )

    await gov.govern(TRADE, prebound)

    evaluated = _only(stage.seen, "stage evaluation")
    assert _sealed_params(seal) == evaluated, f"resolver reads: {resolver.calls}"
