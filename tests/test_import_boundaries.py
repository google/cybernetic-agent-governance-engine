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

"""Unit and integration tests for Gate G3 (scripts/check_import_boundaries.py)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from scripts.check_import_boundaries import (
    BoundaryViolation,
    check_file_boundaries,
    extract_imports,
    main,
)


@pytest.mark.unit
class TestImportBoundaryDetection:
    """Table-driven unit tests for boundary violation detection."""

    @pytest.mark.parametrize(
        ("code", "expected_rule", "expected_module"),
        [
            (
                "import src.cage_finance.ontology\n",
                "Layer 1 → Layer 2",
                "src.cage_finance.ontology",
            ),
            (
                "from cage_healthcare import rules\n",
                "Layer 1 → Layer 2",
                "cage_healthcare",
            ),
            (
                "import src.compliance_bridge.main\n",
                "Layer 1 → Layer 3",
                "src.compliance_bridge.main",
            ),
            (
                "from compliance_bridge.types import EvidenceRecord\n",
                "Layer 1 → Layer 3",
                "compliance_bridge.types",
            ),
            (
                "import src.governed_financial_advisor.server\n",
                "Layer 1 → Layer 4",
                "src.governed_financial_advisor.server",
            ),
            (
                "from governed_financial_advisor import agent\n",
                "Layer 1 → Layer 4",
                "governed_financial_advisor",
            ),
        ],
    )
    def test_gateway_layer_violations(
        self,
        tmp_path: Path,
        code: str,
        expected_rule: str,
        expected_module: str,
    ) -> None:
        """Verify Layer 1 files importing from forbidden layers are detected."""
        fake_gateway = tmp_path / "src" / "gateway" / "subpackage"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "test_module.py"
        test_file.write_text(code, encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert violations[0].imported_module == expected_module
        assert expected_rule in violations[0].rule_violated
        assert violations[0].line_number == 1

    @pytest.mark.parametrize(
        ("code", "expected_vendor"),
        [
            ("import google.cloud.storage\n", "google.cloud"),
            ("from google.cloud import kms\n", "google.cloud"),
            ("import boto3\n", "boto3"),
            ("from botocore.exceptions import ClientError\n", "botocore"),
            ("import azure.storage.blob\n", "azure"),
            ("import langfuse\n", "langfuse"),
            # LLM clients and model runtimes (POAM-2026-168)
            ("from openai import AsyncOpenAI\n", "openai"),
            ("import litellm\n", "litellm"),
            ("from anthropic import AsyncAnthropic\n", "anthropic"),
            ("from google.genai import Client\n", "google.genai"),
            ("from langchain_openai import ChatOpenAI\n", "langchain_openai"),
            ("import transformers\n", "transformers"),
            ("from huggingface_hub import hf_hub_download\n", "huggingface_hub"),
        ],
    )
    def test_evidence_kernel_vendor_sdk_violations(
        self,
        tmp_path: Path,
        code: str,
        expected_vendor: str,
    ) -> None:
        """Verify files in evidence kernel importing vendor SDKs are detected."""
        fake_evidence = tmp_path / "src" / "gateway" / "governance" / "evidence"
        fake_evidence.mkdir(parents=True)
        test_file = fake_evidence / "custom_sink.py"
        test_file.write_text(f"# header\n{code}", encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert "Evidence kernel vendor neutrality" in violations[0].rule_violated
        assert expected_vendor in violations[0].rule_violated
        assert violations[0].line_number == 2

    def test_clean_gateway_file_has_no_violations(self, tmp_path: Path) -> None:
        """Verify standard kernel imports raise no violations."""
        fake_gateway = tmp_path / "src" / "gateway"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "clean.py"
        test_file.write_text(
            "import os\n"
            "import sys\n"
            "from src.gateway.governance.evidence import get_cold_store\n"
            "from src.gateway.governance.routing_seal import generate_seal\n",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert violations == []

    def test_spi_contract_allowed_in_gateway_while_jurisdiction_packs_blocked(
        self, tmp_path: Path
    ) -> None:
        """PR 8a: Layer 1 may import cage_jurisdiction_spi strictly, never cage_jurisdiction_* packs."""
        fake_gateway = tmp_path / "src" / "gateway" / "governance"
        fake_gateway.mkdir(parents=True)

        allowed = fake_gateway / "spi_consumer.py"
        allowed.write_text(
            "import cage_jurisdiction_spi\n"
            "from cage_jurisdiction_spi.contracts import ReadOnlyTier\n",
            encoding="utf-8",
        )
        assert check_file_boundaries(allowed) == []

        for bad_mod in ("cage_jurisdiction_eu_ecb", "cage_jurisdiction_apac_mas"):
            blocked = fake_gateway / f"bad_{bad_mod}.py"
            blocked.write_text(f"import {bad_mod}\n", encoding="utf-8")
            violations = check_file_boundaries(blocked)
            assert len(violations) == 1
            assert violations[0].imported_module == bad_mod
            assert "Layer 1 → Layer 2" in violations[0].rule_violated


@pytest.mark.unit
class TestLayer1IntegrationsRule:
    """Test Layer 1 → Layer 3 integrations boundary enforcement (scope-aware)."""

    def test_module_scope_integrations_import_forbidden_in_gateway(
        self, tmp_path: Path
    ) -> None:
        """Module-scope src.integrations import in gateway must fail."""
        fake_gateway = tmp_path / "src" / "gateway" / "governance"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "some_kernel_file.py"
        test_file.write_text(
            "from src.integrations.provider_01 import Provider\n",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert (
            "module-scope src.integrations import forbidden"
            in violations[0].rule_violated
        )
        assert violations[0].line_number == 1

    def test_module_scope_import_forbidden_even_in_allowlisted_file(
        self, tmp_path: Path
    ) -> None:
        """Module-scope import is forbidden even in allowlisted factory files."""
        # Simulate allowlisted file by creating the exact path
        fake_factory = tmp_path / "src" / "gateway" / "governance"
        fake_factory.mkdir(parents=True)
        test_file = fake_factory / "normative_provider.py"
        test_file.write_text(
            "from src.integrations.provider_01 import Provider\n",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert (
            "module-scope src.integrations import forbidden"
            in violations[0].rule_violated
        )

    def test_function_scope_import_permitted_in_allowlisted_file(
        self, tmp_path: Path
    ) -> None:
        """Function-scope lazy import in allowlisted factory file is permitted."""
        fake_factory = tmp_path / "src" / "gateway" / "governance"
        fake_factory.mkdir(parents=True)
        test_file = fake_factory / "normative_provider.py"
        test_file.write_text(
            """
def get_provider(name: str):
    if name == "provider_01":
        from src.integrations.provider_01 import Provider
        return Provider()
    return None
""",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert violations == []

    def test_function_scope_import_forbidden_outside_allowlist(
        self, tmp_path: Path
    ) -> None:
        """Function-scope import in non-allowlisted file must fail."""
        fake_gateway = tmp_path / "src" / "gateway" / "core"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "some_other_file.py"
        test_file.write_text(
            """
def load_something():
    from src.integrations.provider_01 import Provider
    return Provider()
""",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert "outside the factory allowlist" in violations[0].rule_violated
        assert violations[0].line_number == 3

    def test_class_body_import_forbidden_even_in_allowlist(
        self, tmp_path: Path
    ) -> None:
        """Class-body imports are module-scope and forbidden even in allowlist."""
        fake_factory = tmp_path / "src" / "gateway" / "governance" / "evidence"
        fake_factory.mkdir(parents=True)
        test_file = fake_factory / "factory.py"
        test_file.write_text(
            """
class ColdStoreFactory:
    from src.integrations.storage_gcs import GcsColdStore
    
    def create(self):
        return self.GcsColdStore()
""",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert (
            "module-scope src.integrations import forbidden"
            in violations[0].rule_violated
        )

    def test_integrations_import_outside_gateway_ignored(self, tmp_path: Path) -> None:
        """Integrations imports outside src/gateway/ are not checked."""
        fake_other = tmp_path / "src" / "cage_finance"
        fake_other.mkdir(parents=True)
        test_file = fake_other / "plugin.py"
        test_file.write_text(
            "from src.integrations.provider_01 import Provider\n",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert violations == []

    def test_evidence_factory_lazy_imports_permitted(self, tmp_path: Path) -> None:
        """Evidence factory can lazy-load storage_gcs and storage_s3."""
        fake_evidence = tmp_path / "src" / "gateway" / "governance" / "evidence"
        fake_evidence.mkdir(parents=True)
        test_file = fake_evidence / "factory.py"
        test_file.write_text(
            """
def create_cold_store(backend: str):
    if backend == "gcs":
        from src.integrations.storage_gcs.cold_store import GcsColdStore
        return GcsColdStore()
    elif backend == "s3":
        from src.integrations.storage_s3.cold_store import S3ColdStore
        return S3ColdStore()
    return None
""",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert violations == []


@pytest.mark.unit
class TestRepoImportBoundaries:
    """Integration test verifying actual repository passes Gate G3."""

    @pytest.mark.no_cover
    def test_check_import_boundaries_script_passes(self) -> None:
        """Run scripts/check_import_boundaries.py against repository and assert exit code 0.

        This is the regression guard: ensures the allowlist and live tree stay in sync.
        The six legitimate lazy imports in normative_provider.py and evidence/factory.py
        must be permitted.
        """
        result = subprocess.run(
            [sys.executable, "scripts/check_import_boundaries.py", "--verbose"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, (
            f"Gate G3 failed:\n{result.stdout}\n{result.stderr}"
        )
        assert "All import boundaries respected" in result.stdout

    def test_six_legitimate_lazy_imports_pass(self) -> None:
        """Verify the six real lazy imports in the live tree generate zero violations."""
        from pathlib import Path

        from scripts.check_import_boundaries import check_file_boundaries

        # Test normative_provider.py (4 lazy imports)
        normative_provider = Path("src/gateway/governance/normative_provider.py")
        if normative_provider.exists():
            violations = check_file_boundaries(normative_provider)
            integrations_violations = [
                v for v in violations if "integrations" in v.imported_module
            ]
            assert integrations_violations == [], (
                f"normative_provider.py lazy imports should be permitted but got: {integrations_violations}"
            )


@pytest.mark.unit
class TestDynamicImportBoundaries:
    """Gate G3 dynamic-import detection under Layer 1 (src/gateway/)."""

    def test_dynamic_literal_layer2_import_module_blocked(self, tmp_path: Path) -> None:
        gw_file = tmp_path / "src" / "gateway" / "governance" / "dyn_literal.py"
        gw_file.parent.mkdir(parents=True)
        gw_file.write_text(
            'import importlib\nmod = importlib.import_module("src.cage_finance.plugin")\n',
            encoding="utf-8",
        )
        violations = check_file_boundaries(gw_file)
        assert any("Layer 1 → Layer 2" in v.rule_violated for v in violations), (
            violations
        )

    def test_dynamic_non_literal_and_dunder_import_blocked(
        self, tmp_path: Path
    ) -> None:
        gw_file = tmp_path / "src" / "gateway" / "governance" / "dyn_var.py"
        gw_file.parent.mkdir(parents=True)
        gw_file.write_text(
            "from importlib import import_module\n"
            "def load(name: str):\n"
            "    return import_module(name)\n"
            "def load_builtin(name: str):\n"
            '    return __import__("openai")\n',
            encoding="utf-8",
        )
        violations = check_file_boundaries(gw_file)
        assert any("DYNAMIC_IMPORT_ALLOWLIST" in v.rule_violated for v in violations)
        assert any(
            "forbidden vendor SDK: openai" in v.rule_violated for v in violations
        )

    def test_spec_from_file_location_and_exec_module_blocked(
        self, tmp_path: Path
    ) -> None:
        gw_file = tmp_path / "src" / "gateway" / "governance" / "dyn_loader.py"
        gw_file.parent.mkdir(parents=True)
        gw_file.write_text(
            "import importlib.util\n"
            "def load_file(path: str):\n"
            '    spec = importlib.util.spec_from_file_location("x", path)\n'
            "    mod = importlib.util.module_from_spec(spec)\n"
            "    spec.loader.exec_module(mod)\n"
            "    return mod\n",
            encoding="utf-8",
        )
        violations = check_file_boundaries(gw_file)
        assert len(violations) >= 3
        assert all("DYNAMIC_IMPORT_ALLOWLIST" in v.rule_violated for v in violations)

    def test_live_governance_init_and_posture_allowlisted_calls_pass(self) -> None:
        for rel in (
            "src/gateway/governance/__init__.py",
            "src/gateway/governance/governor/posture.py",
        ):
            assert check_file_boundaries(Path(rel)) == []

        # Test evidence/factory.py (2 lazy imports)
        evidence_factory = Path("src/gateway/governance/evidence/factory.py")
        if evidence_factory.exists():
            violations = check_file_boundaries(evidence_factory)
            integrations_violations = [
                v for v in violations if "integrations" in v.imported_module
            ]
            assert integrations_violations == [], (
                f"evidence/factory.py lazy imports should be permitted but got: {integrations_violations}"
            )


@pytest.mark.unit
@pytest.mark.local
class TestKernelAstPurityRules:
    """Negative AST tests for Gate G3 Rules 1-4 (§4b.17)."""

    @pytest.mark.parametrize(
        "bad_path",
        [
            "src/cage_finance/config/causal_graph.yaml",
            "/app/src/cage_healthcare/rules.py",
            "config/stpa/domains/finance.yaml",
            "config/stpa/domains",
            "cage_finance.plugin",
            "cage_healthcare",
            "cage_physical_ai.tiers",
        ],
    )
    def test_rule1_rejects_domain_path_literals_in_gateway(
        self, tmp_path: Path, bad_path: str
    ) -> None:
        """Rule 1: Non-docstring path literals referencing domain packages/dirs fail."""
        fake_gateway = tmp_path / "src" / "gateway" / "governance"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "leaky_path.py"
        test_file.write_text(f'CONFIG_PATH = "{bad_path}"\n', encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert any("Rule 1" in v.rule_violated for v in violations)

    def test_rule1_ignores_docstrings(self, tmp_path: Path) -> None:
        """Rule 1: Module, class, and function docstrings do not trigger path literal violations."""
        fake_gateway = tmp_path / "src" / "gateway" / "governance"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "docstring_only.py"
        test_file.write_text(
            '"""Module docstring mentioning src/cage_finance/foo.py."""\n'
            "class Foo:\n"
            '    """Class docstring mentioning config/stpa/domains/finance.yaml."""\n'
            "    def bar(self) -> int:\n"
            '        """Function docstring mentioning cage_healthcare."""\n'
            "        return 42\n",
            encoding="utf-8",
        )

        violations = check_file_boundaries(test_file)
        assert violations == []

    @pytest.mark.parametrize(
        "bad_literal",
        [
            "execute_trade",
            "reverse_trade",
            "wire_transfer",
            "place_order",
            "trade_amount",
            "trader_role",
            "market_regime",
            "balance_usd",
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
        ],
    )
    def test_rule2_rejects_forbidden_domain_literals_in_gateway(
        self, tmp_path: Path, bad_literal: str
    ) -> None:
        """Rule 2: Non-docstring domain action/field/role literals in src/gateway/ fail."""
        fake_gateway = tmp_path / "src" / "gateway" / "governance"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "leaky_literal.py"
        test_file.write_text(f'TOKEN = "{bad_literal}"\n', encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert "Rule 2" in violations[0].rule_violated
        assert violations[0].imported_module == bad_literal

    @pytest.mark.parametrize(
        ("code", "expected_symbol"),
        [
            ("class TradingKnowledgeGraph:\n    pass\n", "TradingKnowledgeGraph"),
            ("class FiscalGuard:\n    pass\n", "FiscalGuard"),
            ("class FiscalLimitGuard:\n    pass\n", "FiscalLimitGuard"),
            ("class AmountNarrower:\n    pass\n", "AmountNarrower"),
            ("class GCPKMSProvider:\n    pass\n", "GCPKMSProvider"),
            ("class AWSKMSProvider:\n    pass\n", "AWSKMSProvider"),
            ("class AzureKMSProvider:\n    pass\n", "AzureKMSProvider"),
            ("class PlaidLedgerProvider:\n    pass\n", "PlaidLedgerProvider"),
            ("class AnchorageLedgerProvider:\n    pass\n", "AnchorageLedgerProvider"),
            (
                "class GcsLedgerSnapshotProvider:\n    pass\n",
                "GcsLedgerSnapshotProvider",
            ),
            ("class S3LedgerSnapshotProvider:\n    pass\n", "S3LedgerSnapshotProvider"),
            ("class StubLedgerProvider:\n    pass\n", "StubLedgerProvider"),
            (
                "def generate_mock_telemetry():\n    return []\n",
                "generate_mock_telemetry",
            ),
        ],
    )
    def test_rule3_rejects_forbidden_kernel_definitions(
        self, tmp_path: Path, code: str, expected_symbol: str
    ) -> None:
        """Rule 3: Forbidden domain/vendor class and function definitions in src/gateway/ fail."""
        fake_gateway = tmp_path / "src" / "gateway" / "governance"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "leaky_def.py"
        test_file.write_text(code, encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert "Rule 3" in violations[0].rule_violated
        assert violations[0].imported_module == expected_symbol

    @pytest.mark.parametrize(
        ("code", "expected_vendor"),
        [
            ("import google.cloud.kms\n", "google.cloud"),
            ("def f():\n    import boto3\n", "boto3"),
            ("def f():\n    from botocore.client import BaseClient\n", "botocore"),
            ("import azure.identity\n", "azure"),
            ("def f():\n    from langfuse import Langfuse\n", "langfuse"),
        ],
    )
    def test_rule4_rejects_vendor_sdks_anywhere_in_gateway(
        self, tmp_path: Path, code: str, expected_vendor: str
    ) -> None:
        """Rule 4: Vendor SDK imports anywhere in src/gateway/ (module or function scope) fail."""
        fake_gateway = tmp_path / "src" / "gateway" / "server"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "any_gateway_module.py"
        test_file.write_text(code, encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert expected_vendor in violations[0].rule_violated

    @pytest.mark.parametrize(
        ("code", "expected_module"),
        [
            ("from src import eval_harness\n", "src.eval_harness"),
            ("from src import cage_finance\n", "src.cage_finance"),
            ("from src import integrations\n", "src.integrations"),
            ("from src import compliance_bridge\n", "src.compliance_bridge"),
            (
                "from src import governed_financial_advisor\n",
                "src.governed_financial_advisor",
            ),
            ("from google import cloud\n", "google.cloud"),
            ("from .. import cage_finance\n", "cage_finance"),
        ],
    )
    def test_from_namespace_and_relative_imports_detected(
        self, tmp_path: Path, code: str, expected_module: str
    ) -> None:
        """Verify `from src import ...`, `from google import cloud`, and relative imports are caught."""
        fake_gateway = tmp_path / "src" / "gateway" / "server"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "bypass_attempt.py"
        test_file.write_text(code, encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert violations[0].imported_module == expected_module

    def test_syntax_error_fails_closed(self, tmp_path: Path) -> None:
        """Verify SyntaxError in a Layer 1 file produces a BoundaryViolation rather than failing open."""
        fake_gateway = tmp_path / "src" / "gateway" / "server"
        fake_gateway.mkdir(parents=True)
        test_file = fake_gateway / "broken_syntax.py"
        test_file.write_text("def broken(:\n    pass\n", encoding="utf-8")

        violations = check_file_boundaries(test_file)
        assert len(violations) == 1
        assert violations[0].imported_module == "<SyntaxError>"


@pytest.mark.unit
class TestLayer2AllowlistRetirementAnchors:
    """Bijection and prerequisite-triggered retirement tests for Gate G3 Layer 2 allowlists."""

    @pytest.mark.no_cover
    def test_live_layer2_allowlist_specs_are_conditional_and_valid(self) -> None:
        from scripts.check_import_boundaries import (
            LAYER_2_ALLOWLIST_SPECS,
            LAYER_2_KMS_SIGNER_ALLOWLIST,
            LAYER_2_RECONCILIATION_ALLOWLIST,
            LAYER_2_REDIS_ALLOWLIST,
            check_layer2_allowlist_integrity,
        )

        assert check_layer2_allowlist_integrity() == []
        assert not any(
            "cage_healthcare" in e.file_path for e in LAYER_2_ALLOWLIST_SPECS
        )
        assert LAYER_2_KMS_SIGNER_ALLOWLIST == frozenset(
            e.file_path for e in LAYER_2_ALLOWLIST_SPECS if e.category == "kms_signer"
        )
        assert LAYER_2_RECONCILIATION_ALLOWLIST == frozenset(
            e.file_path
            for e in LAYER_2_ALLOWLIST_SPECS
            if e.category == "reconciliation"
        )
        assert LAYER_2_REDIS_ALLOWLIST == frozenset(
            e.file_path for e in LAYER_2_ALLOWLIST_SPECS if e.category == "redis"
        )
        for entry in LAYER_2_ALLOWLIST_SPECS:
            assert entry.permanence == "conditional"
            assert entry.retirement_condition.strip()
            assert entry.absent_prerequisite is not None

    def test_planted_kernel_prerequisites_trigger_retirement(
        self, tmp_path: Path
    ) -> None:
        from scripts.check_import_boundaries import (
            LAYER_2_ALLOWLIST_SPECS,
            check_layer2_allowlist_integrity,
        )

        # Anchor 1: kernel upper-bound barrier semantics triggers retirement for upper_bound_guard.py
        upper_bound = tmp_path / "src" / "cage_physical_ai" / "upper_bound_guard.py"
        upper_bound.parent.mkdir(parents=True)
        upper_bound.write_text(
            "from src.gateway.governance.reconciliation.trust import verify_snapshot_signature\n"
            "from src.gateway.infrastructure import redis_client\n"
            "LUA = \"redis.call('GET', KEYS[1])\"\n",
            encoding="utf-8",
        )
        cbf_engine = (
            tmp_path / "src" / "gateway" / "governance" / "safety" / "cbf_engine.py"
        )
        cbf_engine.parent.mkdir(parents=True)
        cbf_engine.write_text("class UpperBoundBarrier:\n    pass\n", encoding="utf-8")

        upper_bound_specs = [
            e
            for e in LAYER_2_ALLOWLIST_SPECS
            if e.file_path == "src/cage_physical_ai/upper_bound_guard.py"
        ]
        assert len(upper_bound_specs) == 2
        ub_violations = check_layer2_allowlist_integrity(
            upper_bound_specs, repo_root=tmp_path
        )
        assert len(ub_violations) == 2
        assert all(
            "retirement condition met" in v.rule_violated.lower() for v in ub_violations
        ), ub_violations

        # Anchor 2: Layer-2-safe signing seam triggers retirement for safety/bounding/contracts.py
        contracts_file = (
            tmp_path / "src" / "cage_finance" / "safety" / "bounding" / "contracts.py"
        )
        contracts_file.parent.mkdir(parents=True)
        contracts_file.write_text(
            "from src.gateway.governance.kms_signer import KMSGovernanceSigner\n",
            encoding="utf-8",
        )
        signing_seam = (
            tmp_path / "src" / "gateway" / "governance" / "seams" / "signing.py"
        )
        signing_seam.parent.mkdir(parents=True)
        signing_seam.write_text(
            "class GovernanceSignerProbe:\n    pass\n", encoding="utf-8"
        )

        contracts_specs = [
            e
            for e in LAYER_2_ALLOWLIST_SPECS
            if e.file_path == "src/cage_finance/safety/bounding/contracts.py"
        ]
        assert len(contracts_specs) == 1
        kms_violations = check_layer2_allowlist_integrity(
            contracts_specs, repo_root=tmp_path
        )
        assert len(kms_violations) == 1
        assert "retirement condition met" in kms_violations[0].rule_violated.lower()

    def test_planted_stale_allowlist_and_blank_condition_fail_closed(
        self, tmp_path: Path
    ) -> None:
        from scripts.check_import_boundaries import (
            LAYER_2_ALLOWLIST_SPECS,
            Layer2AllowlistEntry,
            check_layer2_allowlist_integrity,
        )

        # Removed coupling -> stale exemption caught by both marker and AST checks
        contracts_file = (
            tmp_path / "src" / "cage_finance" / "safety" / "bounding" / "contracts.py"
        )
        contracts_file.parent.mkdir(parents=True)
        contracts_file.write_text(
            "def clean_contract() -> bool:\n    return True\n", encoding="utf-8"
        )

        contracts_specs = [
            e
            for e in LAYER_2_ALLOWLIST_SPECS
            if e.file_path == "src/cage_finance/safety/bounding/contracts.py"
        ]
        stale_violations = check_layer2_allowlist_integrity(
            contracts_specs, repo_root=tmp_path
        )
        assert any(
            "stale layer 2 allowlist entry" in v.rule_violated.lower()
            for v in stale_violations
        ), stale_violations

        # Unanchored / blank retirement condition fails closed
        blank_spec = Layer2AllowlistEntry(
            category="kms_signer",
            file_path="src/cage_finance/safety/bounding/contracts.py",
            permanence="conditional",
            poam_ref="POAM-2026-310",
            rationale="legacy coupling",
            retirement_condition="   ",
            absent_prerequisite=None,
            coupling_marker=None,
        )
        blank_violations = check_layer2_allowlist_integrity(
            [blank_spec], repo_root=tmp_path
        )
        assert len(blank_violations) == 1
        assert "retirement_condition" in blank_violations[0].rule_violated
