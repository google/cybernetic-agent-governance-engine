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

"""Regression and OPA 0.70 parity tests for POAM-2026-270 in stpa_compiler.py."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.gateway.governance.stpa_compiler import (
    ControlStructureModel,
    generate_langgraph,
    generate_opa,
    generate_python,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]


_OPA_SINGLE_PARAM_YAML = """\
system:
  name: "POAM-270 Parity System"
  version: "0.1"
  domain: "finance"
  description: "Single-param OPA/Python parity"
  controller: "Test Controller"
  controlled_process: "Test Process"

hazards:
  - id: H-1
    description: "Safety limit violated."
    severity: high

control_actions:
  - name: do_action
    description: "Controlled action."
    params:
      - name: score
        type: float
        required: true
        server_bound: true
      - name: min_conf
        type: float
        required: true
        server_bound: true
      - name: risk_ok
        type: bool
        required: true
        server_bound: true
      - name: status
        type: string
        required: true
        server_bound: true
      - name: dynamic_val
        type: float
        required: true
        server_bound: true

unsafe_control_actions:
  - id: UCA-GT
    action: do_action
    uca_type: unsafe_action
    hazard_refs: [H-1]
    description: "Score exceeds 100."
    condition:
      param: score
      operator: greater_than
      threshold: 100.0
    enforcement: [opa, python]
    opa_rule:
      decision: DENY
      message: "UCA-GT: score too high."
  - id: UCA-LT
    action: do_action
    uca_type: unsafe_action
    hazard_refs: [H-1]
    description: "Confidence below 0.9."
    condition:
      param: min_conf
      operator: less_than
      threshold: 0.9
    enforcement: [opa, python]
    opa_rule:
      decision: DENY
      message: "UCA-LT: min_conf too low."
  - id: UCA-FALSE
    action: do_action
    uca_type: unsafe_action
    hazard_refs: [H-1]
    description: "Risk check not completed."
    condition:
      param: risk_ok
      operator: is_false
    enforcement: [opa, python]
    opa_rule:
      decision: DENY
      message: "UCA-FALSE: risk_ok must be true."
  - id: UCA-EQ-STR
    action: do_action
    uca_type: unsafe_action
    hazard_refs: [H-1]
    description: "Sanctioned status."
    condition:
      param: status
      operator: equals
      threshold: "BLOCK"
    enforcement: [opa, python]
    opa_rule:
      decision: DENY
      message: "UCA-EQ-STR: sanctioned."
  - id: UCA-EQ-REF
    action: do_action
    uca_type: unsafe_action
    hazard_refs: [H-1]
    description: "Dynamic threshold matched."
    condition:
      param: dynamic_val
      operator: equals
      threshold_ref: stpa.max_latency_ms
    enforcement: [opa, python]
    opa_rule:
      decision: DENY
      message: "UCA-EQ-REF: matched threshold_ref."

safety_constraints: []
"""


def _eval_generated_opa(rego: str, input_doc: dict[str, Any], tmp_path: Path) -> bool:
    opa_bin = shutil.which("opa")
    assert opa_bin is not None, (
        "opa binary must be installed on PATH to evaluate compiled Rego policies (POAM-2026-263 / POAM-2026-301)"
    )
    policy_path = tmp_path / "stpa_generated.rego"
    policy_path.write_text(rego, encoding="utf-8")
    proc = subprocess.run(
        [
            opa_bin,
            "eval",
            "--format=json",
            "--data",
            str(policy_path),
            "--stdin-input",
            "data.stpa.generated.stpa_allow",
        ],
        input=json.dumps(input_doc).encode("utf-8"),
        capture_output=True,
        check=True,
    )
    payload = json.loads(proc.stdout.decode("utf-8"))
    return bool(payload["result"][0]["expressions"][0]["value"])


class TestOpaSingleParamFailClosedParity:
    """POAM-2026-270: single-param Rego rules fail closed on missing and wrong-type inputs."""

    def _safe_base_input(self) -> dict[str, Any]:
        return {
            "action": "do_action",
            "score": 50.0,
            "min_conf": 0.95,
            "risk_ok": True,
            "status": "OK",
            "dynamic_val": 10.0,
            "_thresholds": {"stpa_max_latency_ms": 500.0},
        }

    def test_valid_safe_inputs_allow_in_both_opa_and_python(
        self, tmp_path: Path
    ) -> None:
        cs = ControlStructureModel(**yaml.safe_load(_OPA_SINGLE_PARAM_YAML))
        rego = generate_opa(cs)
        assert _eval_generated_opa(rego, self._safe_base_input(), tmp_path) is True

        py = generate_python(cs)
        ns: dict[str, Any] = {}
        exec(compile(py, "<generated>", "exec"), ns)  # noqa: S102
        validator = ns["GeneratedSTPAValidator"]()
        assert validator.validate("do_action", self._safe_base_input()) == []

    @pytest.mark.parametrize(
        ("field", "bad_value", "omit"),
        [
            ("score", None, True),
            ("score", None, False),
            ("score", "100", False),
            ("score", True, False),
            ("min_conf", None, True),
            ("min_conf", "0.95", False),
            ("min_conf", False, False),
            ("risk_ok", None, True),
            ("risk_ok", None, False),
            ("risk_ok", "true", False),
            ("risk_ok", 1, False),
            ("status", None, True),
            ("status", 123, False),
            ("status", True, False),
            ("dynamic_val", None, True),
            ("dynamic_val", None, False),
        ],
    )
    def test_omitted_or_mistyped_inputs_fail_closed_in_opa(
        self,
        tmp_path: Path,
        field: str,
        bad_value: Any,
        omit: bool,
    ) -> None:
        cs = ControlStructureModel(**yaml.safe_load(_OPA_SINGLE_PARAM_YAML))
        rego = generate_opa(cs)
        doc = self._safe_base_input()
        if omit:
            doc.pop(field)
        else:
            doc[field] = bad_value

        assert _eval_generated_opa(rego, doc, tmp_path) is False


def test_generate_langgraph_mcp_wal_guards() -> None:
    src_yaml = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "cage_finance"
        / "config"
        / "stpa"
        / "trade_hazards.yaml"
    )
    cs = ControlStructureModel(**yaml.safe_load(src_yaml.read_text(encoding="utf-8")))
    code = generate_langgraph(cs)
    assert 'if outcome_status == "EXECUTED":' in code
    assert 'wal_status = "COMPLETED"' in code
    assert 'raise ValueError("idempotency_key must be a non-empty string")' in code
    assert "non-empty 'idempotency_key' is required for WAL execution" in code
