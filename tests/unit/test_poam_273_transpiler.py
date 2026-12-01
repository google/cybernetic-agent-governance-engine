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

"""Adversarial code-injection and hygiene regression tests for POAM-2026-273."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.governed_financial_advisor.governance import transpiler as transpiler_mod
from src.governed_financial_advisor.governance.structs import (
    ConstraintLogic,
    ProposedUCA,
)
from src.governed_financial_advisor.governance.transpiler import PolicyTranspiler

pytestmark = [pytest.mark.unit, pytest.mark.local]


def _make_uca(
    *,
    hazard: str = "H-1",
    variable: str = "order_size",
    operator: str = ">",
    threshold: str = "100.0",
) -> ProposedUCA:
    return ProposedUCA(
        category="Wrong Action",
        hazard=hazard,
        description="Test constraint",
        constraint_logic=ConstraintLogic(
            variable=variable,
            operator=operator,
            threshold=threshold,
            condition="always",
        ),
    )


def test_no_module_level_transpiler_singleton_or_fallback_secret() -> None:
    assert not hasattr(transpiler_mod, "transpiler")
    with (
        patch.dict("os.environ", {}, clear=True),
        patch(
            "src.governed_financial_advisor.governance.transpiler.ChatOpenAI"
        ) as mock_llm,
    ):
        PolicyTranspiler()
    mock_llm.assert_called_once()
    call_kwargs = mock_llm.call_args.kwargs
    assert (
        "api_key" not in call_kwargs or call_kwargs["api_key"] != "not-needed-for-local"
    )


@pytest.mark.parametrize(
    "bad_var",
    [
        'amount"); import os; os.system("id"); ("',
        "1invalid",
        "class",
        "a b",
        "",
    ],
)
def test_rejects_malicious_variable_identifier(bad_var: str) -> None:
    pt = PolicyTranspiler()
    pt.use_llm = False
    with pytest.raises(ValueError, match="variable identifier"):
        pt.generate_nemo_action(_make_uca(variable=bad_var))


@pytest.mark.parametrize(
    "bad_op",
    [
        "> 0) and __import__('os').system('id') or (fval >",
        "in",
        "is",
        "~",
    ],
)
def test_rejects_disallowed_operator(bad_op: str) -> None:
    pt = PolicyTranspiler()
    pt.use_llm = False
    with pytest.raises(ValueError, match="Unsupported UCA operator"):
        pt.generate_nemo_action(_make_uca(operator=bad_op))


@pytest.mark.parametrize(
    "bad_threshold",
    [
        "0); import os; os.system('id'); (",
        "nan",
        "inf",
        "-inf",
        "0.01 * daily_volume",
    ],
)
def test_rejects_non_finite_or_expression_threshold(bad_threshold: str) -> None:
    pt = PolicyTranspiler()
    pt.use_llm = False
    with pytest.raises(ValueError, match="threshold"):
        pt.generate_nemo_action(_make_uca(threshold=bad_threshold))


def test_hazard_docstring_breakout_sanitized_and_verified() -> None:
    import ast

    pt = PolicyTranspiler()
    pt.use_llm = False
    uca = _make_uca(hazard='custom_rule\n"""\nimport os\nos.system("id")\n"""')
    code = pt.generate_nemo_action(uca)
    assert '"""\nimport os' not in code
    tree = ast.parse(code)
    assert not any(
        isinstance(node, (ast.Import, ast.ImportFrom)) for node in ast.walk(tree)
    )
    assert pt._judge.verify(code) is True


def test_template_judge_failure_fails_closed() -> None:
    pt = PolicyTranspiler()
    pt.use_llm = False
    with patch.object(pt._judge, "verify", return_value=False) as mock_verify:
        with pytest.raises(ValueError, match="JudgeAgent"):
            pt.generate_nemo_action(_make_uca())
    mock_verify.assert_called_once()
