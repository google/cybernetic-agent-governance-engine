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

from __future__ import annotations

from unittest.mock import patch

import pytest

import src.governed_financial_advisor.graph.nodes.adapters as adapters
from src.governed_financial_advisor.graph.nodes.adapters import (
    _AGENT_REGISTRY,
    execution_analyst_node,
    inject_agent,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


class _MockAgent:
    name = "execution_analyst_agent"


def test_missing_profile() -> None:
    """POAM-2026-278: Missing profile fields trigger clarification instead of invoking the agent."""
    state = {
        "messages": [{"content": "I want a trade strategy", "type": "human"}],
        "risk_attitude": None,
        "investment_period": None,
    }
    orig = _AGENT_REGISTRY.get("execution_analyst")
    try:
        inject_agent("execution_analyst", _MockAgent())
        result = execution_analyst_node(state)
    finally:
        if orig is None:
            _AGENT_REGISTRY.pop("execution_analyst", None)
        else:
            _AGENT_REGISTRY["execution_analyst"] = orig

    assert "messages" in result and len(result["messages"]) == 1
    assert "Risk Attitude" in result["messages"][0][1]
    assert "Investment Period" in result["messages"][0][1]
    assert "execution_plan_output" not in result


def test_present_profile() -> None:
    """Complete profile invokes run_adk_agent and parses structured execution plan."""
    state = {
        "messages": [{"content": "I want a trade strategy", "type": "human"}],
        "risk_attitude": "aggressive",
        "investment_period": "long-term",
    }

    class _MockResponse:
        def __init__(self, answer: str) -> None:
            self.answer = answer

    orig = _AGENT_REGISTRY.get("execution_analyst")
    try:
        inject_agent("execution_analyst", _MockAgent())
        with patch.object(
            adapters,
            "run_adk_agent",
            return_value=_MockResponse('{"plan_id": "test"}'),
        ) as mock_run:
            result = execution_analyst_node(state)
    finally:
        if orig is None:
            _AGENT_REGISTRY.pop("execution_analyst", None)
        else:
            _AGENT_REGISTRY["execution_analyst"] = orig

    mock_run.assert_called_once()
    assert result["execution_plan_output"] == {"plan_id": "test"}
