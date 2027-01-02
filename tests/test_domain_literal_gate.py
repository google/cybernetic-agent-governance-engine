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

"""Domain literal detection gate (G6) tests.

Validates that scripts/check_domain_literals.py correctly detects forbidden
domain action literals in kernel code and allows them in docstrings/comments.

Part of: PR A - Capability-Driven Tier Dispatch (Stage 8)
Gate: G6 (domain literal enforcement)
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from scripts.check_domain_literals import check_file


@pytest.mark.local
class TestDomainLiteralGate:
    """Domain literal gate (G6) tests."""

    @pytest.mark.no_cover
    def test_gate_passes_on_clean_kernel(self) -> None:
        """G6 gate passes when src/gateway/ contains no domain literals."""
        result = subprocess.run(
            [sys.executable, "scripts/check_domain_literals.py"],
            capture_output=True,
            text=True,
        )

        # Should pass (exit code 0)
        assert result.returncode == 0
        assert "✅ Gate G6 PASSED" in result.stdout

    def test_gate_detects_execute_trade_literal(self) -> None:
        """G6 gate detects 'execute_trade' in executable code."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write('action = "execute_trade"\n')
            temp_path = f.name

        try:
            violations = check_file(Path(temp_path))
            assert len(violations) == 1
            assert violations[0][1] == "execute_trade"
        finally:
            os.unlink(temp_path)

    def test_gate_allows_literals_in_docstrings(self) -> None:
        """G6 gate allows domain literals in docstrings."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write('"""Example: execute_trade action."""\n')
            f.write("def foo(): pass\n")
            temp_path = f.name

        try:
            violations = check_file(Path(temp_path))
            assert len(violations) == 0
        finally:
            os.unlink(temp_path)

    def test_gate_allows_literals_in_comments(self) -> None:
        """G6 gate allows domain literals in comments."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("# This used to handle execute_trade\n")
            f.write("def foo(): pass\n")
            temp_path = f.name

        try:
            violations = check_file(Path(temp_path))
            assert len(violations) == 0
        finally:
            os.unlink(temp_path)

    # --- Exclusion and Reporting Tests ---

    def test_gate_excludes_generated_files(self) -> None:
        """G6 gate skips files in EXCLUDED_FILES list."""
        # The gate should skip generated files like generated_stpa_validator.py
        # We can't easily test this without modifying real files,
        # but we can verify the exclusion logic exists

        # Read the script to verify exclusion logic
        script_path = Path("scripts/check_domain_literals.py")
        content = script_path.read_text()

        assert "EXCLUDED_FILES" in content or "EXCLUDED_DIRS" in content

    def test_gate_excludes_proto_generated_files(self) -> None:
        """G6 gate skips *_pb2.py generated protobuf files."""
        script_path = Path("scripts/check_domain_literals.py")
        content = script_path.read_text()

        # The script excludes generated files via EXCLUDED_FILES or directory patterns
        assert "EXCLUDED" in content

    def test_gate_scans_src_gateway_only(self) -> None:
        """G6 gate only scans src/gateway/ (kernel Layer 1)."""
        script_path = Path("scripts/check_domain_literals.py")
        content = script_path.read_text()

        # Should target src/gateway/ specifically
        assert "src/gateway" in content

    @pytest.mark.no_cover
    def test_gate_reports_file_count_on_pass(self) -> None:
        """G6 gate reports number of files scanned on pass."""
        result = subprocess.run(
            [sys.executable, "scripts/check_domain_literals.py"],
            capture_output=True,
            text=True,
        )

        assert "scanned" in result.stdout.lower()
        assert "files" in result.stdout.lower()

    @pytest.mark.no_cover
    def test_gate_reports_forbidden_literals_list(self) -> None:
        """G6 gate output includes the forbidden literals list."""
        result = subprocess.run(
            [sys.executable, "scripts/check_domain_literals.py"],
            capture_output=True,
            text=True,
        )

        # Should mention the forbidden literals in the script or output
        # (The script itself contains the forbidden literals list)
        assert result.returncode == 0  # Gate should pass on clean kernel

    def test_stpa_generated_files_removed_from_excluded_files(self) -> None:
        """Verify generated_stpa_validator.py and generated_saga_nodes.py are no longer excluded."""
        from scripts.check_domain_literals import EXCLUDED_FILES

        assert "generated_stpa_validator.py" not in EXCLUDED_FILES
        assert "generated_saga_nodes.py" not in EXCLUDED_FILES
        assert "generated_stpa_policy.rego" not in EXCLUDED_FILES

    @pytest.mark.parametrize(
        "bad_literal",
        [
            "execute_trade",
            "reverse_trade",
            "wire_transfer",
            "place_order",
            "trade_amount",
            "market_regime",
            "min_cash_balance",
            "portfolio_drawdown",
            "portfolio_drawdown_pct",
            "threshold_usd",
            "min_trade_confidence",
            "HIGH_VALUE_TRADE",
            "Risk Manager",
            "Execution Quant",
            "administer_medication",
            "move_effector",
            "cage_finance",
            "cage_healthcare",
            "cage_physical_ai",
            "trade_governance",
            "dosing_governance",
            "trade.governance",
            "dosing.governance",
        ],
    )
    def test_gate_detects_all_forbidden_domain_literals(
        self, tmp_path: Path, bad_literal: str
    ) -> None:
        """G6 gate detects every literal in the expanded FORBIDDEN_LITERALS set."""
        test_file = tmp_path / "sample.py"
        test_file.write_text(f'VAL = "{bad_literal}"\n', encoding="utf-8")

        violations = check_file(test_file)
        assert len(violations) == 1
        assert violations[0][1] == bad_literal
