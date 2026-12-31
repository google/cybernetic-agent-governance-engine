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

"""Profile handling of the execution analyst node that the advisor graph runs."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.governed_financial_advisor.graph.nodes import agent_nodes

pytestmark = [pytest.mark.unit, pytest.mark.local]


def _plan(**profile: str) -> str:
    """Return a valid plan as the model would, with no trade ticker to quote."""
    return json.dumps(
        {
            "plan_id": "test",
            "rationale": "Collect what is needed before a trade is planned.",
            "steps": [
                {
                    "id": "1",
                    "action": "check_market_status",
                    "description": "Check that the market is open",
                }
            ],
            **profile,
        }
    )


async def _run(state: dict[str, Any], plan: str) -> tuple[str, dict[str, Any]]:
    """Run the node with a stub model. Return the prompt it sent and its update."""
    chain = MagicMock()
    chain.ainvoke = AsyncMock(return_value=MagicMock(content=plan))
    with (
        patch.object(agent_nodes, "create_execution_analyst_agent", return_value=chain),
        patch.object(agent_nodes, "get_tracer", return_value=MagicMock()),
    ):
        result = await agent_nodes.execution_analyst_node(state)

    chain.ainvoke.assert_awaited_once()
    return chain.ainvoke.await_args.args[0]["messages"][0].content, result


@pytest.mark.asyncio
async def test_missing_profile() -> None:
    """POAM-2026-278: Without a profile, the model is told to ask the user for it."""
    prompt, result = await _run(
        {"messages": [("human", "I want a trade strategy")]}, _plan()
    )

    assert "Risk Attitude: Unknown, Horizon: Unknown" in prompt
    assert "your plan should be to ask the user" in prompt
    # The node must not make up a profile that the user did not give.
    assert "risk_attitude" not in result
    assert "investment_period" not in result


@pytest.mark.asyncio
async def test_present_profile() -> None:
    """A complete profile reaches the model, and the parsed plan reaches the state."""
    prompt, result = await _run(
        {
            "messages": [("human", "I want a trade strategy")],
            "risk_attitude": "aggressive",
            "investment_period": "long-term",
        },
        _plan(),
    )

    assert "Risk Attitude: aggressive, Horizon: long-term" in prompt
    assert "I want a trade strategy" in prompt
    assert result["execution_plan_output"]["plan_id"] == "test"
    assert "risk profile (aggressive)" in result["messages"][0][1]


@pytest.mark.asyncio
async def test_profile_from_plan_is_saved() -> None:
    """A profile that the model reads from the conversation is saved to the state."""
    _, result = await _run(
        {"messages": [("human", "I am conservative and plan for the short term")]},
        _plan(user_risk_attitude="conservative", user_investment_period="short-term"),
    )

    assert result["risk_attitude"] == "conservative"
    assert result["investment_period"] == "short-term"
