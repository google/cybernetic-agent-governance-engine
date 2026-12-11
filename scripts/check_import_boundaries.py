#!/usr/bin/env python3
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

"""Import Boundary Enforcement — Gate G3 CI Check

Verifies layer isolation (clean architecture):
- Layer 1 (src/gateway/) must NOT import from Layer 2 (src/cage_*/)
- Layer 1 must NOT import from Layer 3 (src/compliance_bridge/)
- Layer 1 must NOT import from Layer 3 integrations (src/integrations/) at module scope
  (function-scope lazy imports are permitted only in allowlisted factory modules)
- Layer 1 must NOT import from Layer 4 (src/governed_financial_advisor/)
- Evidence kernel (src/gateway/governance/evidence/) must NOT import vendor SDKs:
  (google.cloud, boto3, botocore, azure, langfuse)

Forward compatibility note:
    src/gateway/governance/execution_actuator.py is the expected next allowlist entry
    when ActuatorRegistry lands (will instantiate actuator_01 via lazy factory pattern).

Usage:
    python scripts/check_import_boundaries.py
    python scripts/check_import_boundaries.py --verbose

Exit codes:
    0 - All boundaries respected
    1 - Boundary violation detected
"""

import argparse
import ast
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

# Layer definitions
LAYER_1_GATEWAY = Path("src/gateway")
LAYER_3_INTEGRATIONS = Path("src/integrations")
EVIDENCE_DIR = Path("src/gateway/governance/evidence")

# Forbidden import patterns for Layer 1
LAYER_2_CAGE_PATTERN = re.compile(r"^(src\.)?cage_\w+")
# Shared D4 jurisdiction SPI contract package is explicitly allowlisted for Layer 1
# (never cage_jurisdiction_* packs or Layer 2 domain plugins).
SPI_CONTRACT_ALLOWLIST_PATTERN = re.compile(r"^cage_jurisdiction_spi(?:\.|$)")
LAYER_3_BRIDGE_PATTERN = re.compile(r"^(src\.)?compliance_bridge")
LAYER_3_INTEGRATIONS_PATTERN = re.compile(r"^(src\.)?integrations\b")
LAYER_4_GFA_PATTERN = re.compile(r"^(src\.)?governed_financial_advisor")
OFFLINE_EVAL_PATTERN = re.compile(r"^(src\.)?eval_harness\b")

# Forbidden vendor SDKs for Layer 1 Kernel (src/gateway/)
FORBIDDEN_VENDOR_SDKS = (
    "google.cloud",
    "boto3",
    "botocore",
    "azure",
    "langfuse",
    "nemoguardrails",
    "presidio_analyzer",
    "presidio_anonymizer",
    # LLM clients and model runtimes (POAM-2026-168). No model sits in the
    # kernel's decision path, so no model client may be imported there.
    # scripts/check_model_free_install.py fails if any of these is removed.
    "openai",
    "litellm",
    "anthropic",
    "google.genai",
    "google.generativeai",
    "google.adk",
    "mistralai",
    "cohere",
    "langchain",
    "langchain_openai",
    "langchain_community",
    "transformers",
    "sentence_transformers",
    "vllm",
    "torch",
    "tiktoken",
    "tokenizers",
    "huggingface_hub",
    "onnxruntime",
    "fastembed",
)

# Rule 1: Forbidden path literals inside Layer 1 (src/gateway/)
PATH_LITERAL_PATTERN = re.compile(
    r"(?:^|/)(?:src/cage_\w+|config/stpa/domains(?:/|$))|^cage_(?:finance|healthcare|physical_ai)\b"
)

# Rule 2: Forbidden domain action / field / role literals inside Layer 1 (src/gateway/)
FORBIDDEN_DOMAIN_LITERALS = frozenset(
    {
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
        "financial-advisor",
    }
)

# Rule 3: Forbidden class / function definitions inside Layer 1 (src/gateway/)
FORBIDDEN_KERNEL_DEFINITIONS = frozenset(
    {
        "TradingKnowledgeGraph",
        "FiscalGuard",
        "FiscalLimitGuard",
        "AmountNarrower",
        "GCPKMSProvider",
        "AWSKMSProvider",
        "AzureKMSProvider",
        "PlaidLedgerProvider",
        "AnchorageLedgerProvider",
        "GcsLedgerSnapshotProvider",
        "S3LedgerSnapshotProvider",
        "StubLedgerProvider",
        "generate_mock_telemetry",
    }
)

# Allowlist for function-scope lazy imports of src.integrations in Layer 1
# These factory modules may lazy-load vendor adapters at instantiation time.
# Adding an entry requires deliberate architectural review — keep this small.
INTEGRATIONS_FACTORY_ALLOWLIST = frozenset(
    [
        "src/gateway/governance/normative_provider.py",  # lazy-loads provider_01/03/06
        "src/gateway/governance/estate_provider.py",  # lazy-loads provider_09
        "src/gateway/governance/evidence/factory.py",  # lazy-loads storage_gcs/storage_s3
        "src/compliance_bridge/main.py",  # lazy-loads provider_02.cer_index (B6 CER wiring)
        "src/gateway/governance/attestation_aggregator.py",  # lazy-loads provider_02/provider_05
        "src/gateway/governance/warrant/source_factory.py",  # lazy-loads provider_05 warrant source
        "src/gateway/governance/execution_actuator.py",  # lazy-loads actuator_01/02/03
        "src/gateway/governance/quarantine_actuator.py",  # lazy-loads actuator_03
        "src/gateway/governance/outbound_credential_factory.py",  # lazy-loads gcp/aws/azure credential providers
        "src/gateway/governance/signer_factory.py",  # lazy-loads gcp/aws/azure KMS providers
        "src/gateway/governance/telemetry_provider.py",  # lazy-loads telemetry_langfuse
        "src/gateway/governance/semantic_rail_factory.py",  # lazy-loads integrations.nemo semantic rail provider
        "src/gateway/governance/pii_redactor_factory.py",  # lazy-loads integrations.presidio PII redactor provider
        "src/gateway/governance/critic_backend_factory.py",  # lazy-loads integrations.inference_client critic backend
        "src/gateway/infrastructure/redis_credential_factory.py",  # lazy-loads gcp Memorystore IAM credential provider
    ]
)

# Allowlist for function-scope lazy imports of compliance_bridge in Layer 1
# OSCAL SSP exporter may lazy-load AssurancePosture for metadata injection (v3.1.5).
# Adding an entry requires deliberate architectural review — keep this minimal.
COMPLIANCE_BRIDGE_FACTORY_ALLOWLIST = frozenset(
    [
        "src/gateway/governance/oscal_ssp_exporter.py",  # lazy-loads AssurancePosture for SSP metadata
    ]
)

# Allowlist for non-literal or loader-based dynamic imports in Layer 1 (src/gateway/).
# Kept minimal so jurisdiction/plugin loading stays confined to reviewed seams.
DYNAMIC_IMPORT_ALLOWLIST = frozenset(
    [
        "src/gateway/governance/governor/posture.py",  # verifies tier.runtime_requirements modules
        "src/gateway/governance/jurisdiction/registry.py",  # loads content_tree_sha256-verified SPI obligation packs
    ]
)

_LOADER_DYNAMIC_CALLS = frozenset(
    {"spec_from_file_location", "module_from_spec", "exec_module"}
)


def _folded_str_constant(node: ast.AST) -> str | None:
    """Return string value for a string Constant or ``+``-folded string Constants."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _folded_str_constant(node.left)
        right = _folded_str_constant(node.right)
        if left is not None and right is not None:
            return left + right
    return None


@dataclass(frozen=True)
class BoundaryViolation:
    file_path: str
    line_number: int
    imported_module: str
    rule_violated: str


def _collect_docstring_node_ids(tree: ast.AST) -> set[int]:
    """Collect AST node IDs of module, class, and function docstrings."""
    docstring_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                docstring_ids.add(id(node.body[0].value))
    return docstring_ids


class ImportVisitor(ast.NodeVisitor):
    """AST visitor to extract all import statements and kernel purity violations.

    Emits (module_name, line_number, is_module_scope) triples for imports,
    plus string constants (excluding docstrings) and class/function definitions.
    Class-body imports are treated as module-scope for this rule.
    """

    def __init__(self, docstring_ids: set[int] | None = None) -> None:
        self.imports: list[tuple[str, int, bool]] = []
        self.from_import_targets: list[tuple[str, int, bool]] = []
        self.dynamic_imports: list[tuple[str | None, int, bool, str]] = []
        self.string_literals: list[tuple[str, int]] = []
        self.definitions: list[tuple[str, int, str]] = []
        self.symbol_refs: list[tuple[str, int]] = []
        self.syntax_error: tuple[int, str] | None = None
        self._scope_depth: int = 0
        self._docstring_ids: set[int] = docstring_ids or set()
        self._importlib_aliases: set[str] = set()
        self._importlib_util_aliases: set[str] = set()
        self._import_module_aliases: set[str] = set()
        self._loader_fn_aliases: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        """Visit `import x` statements."""
        is_module_scope = self._scope_depth == 0
        for alias in node.names:
            self.imports.append((alias.name, node.lineno, is_module_scope))
            bound_name = alias.asname or alias.name.split(".")[0]
            if alias.name == "importlib":
                self._importlib_aliases.add(bound_name)
            elif alias.name == "importlib.util":
                if alias.asname:
                    self._importlib_util_aliases.add(alias.asname)
                else:
                    self._importlib_aliases.add("importlib")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Visit `from x import y` statements."""
        is_module_scope = self._scope_depth == 0
        for alias in node.names:
            self.symbol_refs.append((alias.name, node.lineno))
        if node.module in {"src", "google"} and node.names:
            for alias in node.names:
                self.imports.append(
                    (f"{node.module}.{alias.name}", node.lineno, is_module_scope)
                )
        elif node.module:
            self.imports.append((node.module, node.lineno, is_module_scope))
            for alias in node.names:
                if alias.name != "*":
                    self.from_import_targets.append(
                        (f"{node.module}.{alias.name}", node.lineno, is_module_scope)
                    )
            if node.module == "importlib":
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "import_module":
                        self._import_module_aliases.add(bound)
                    elif alias.name == "util":
                        self._importlib_util_aliases.add(bound)
            elif node.module == "importlib.util":
                for alias in node.names:
                    if alias.name in ("spec_from_file_location", "module_from_spec"):
                        self._loader_fn_aliases.add(alias.asname or alias.name)
        else:
            for alias in node.names:
                self.imports.append((alias.name, node.lineno, is_module_scope))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Detect dynamic import calls (importlib.import_module, __import__, spec/exec_module)."""
        is_module_scope = self._scope_depth == 0
        func = node.func
        dynamic_kind: str | None = None

        if isinstance(func, ast.Name):
            if func.id == "__import__":
                dynamic_kind = "__import__"
            elif func.id in self._import_module_aliases:
                dynamic_kind = "importlib.import_module"
            elif func.id in self._loader_fn_aliases:
                dynamic_kind = f"importlib.util.{func.id}"
        elif isinstance(func, ast.Attribute):
            if (
                func.attr == "import_module"
                and isinstance(func.value, ast.Name)
                and func.value.id in self._importlib_aliases
            ):
                dynamic_kind = "importlib.import_module"
            elif func.attr in _LOADER_DYNAMIC_CALLS:
                is_util_attr = (
                    isinstance(func.value, ast.Name)
                    and func.value.id in self._importlib_util_aliases
                ) or (
                    isinstance(func.value, ast.Attribute)
                    and func.value.attr == "util"
                    and isinstance(func.value.value, ast.Name)
                    and func.value.value.id in self._importlib_aliases
                )
                if func.attr == "exec_module" or is_util_attr:
                    dynamic_kind = f"importlib.{func.attr}"

        if dynamic_kind is not None:
            if dynamic_kind in ("__import__", "importlib.import_module"):
                target_arg = node.args[0] if node.args else None
                if target_arg is None:
                    for kw in node.keywords:
                        if kw.arg == "name":
                            target_arg = kw.value
                            break
                target_literal = (
                    _folded_str_constant(target_arg) if target_arg is not None else None
                )
                self.dynamic_imports.append(
                    (target_literal, node.lineno, is_module_scope, dynamic_kind)
                )
            else:
                self.dynamic_imports.append(
                    (None, node.lineno, is_module_scope, dynamic_kind)
                )
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Track entry/exit of function scope and record function definitions."""
        self.definitions.append((node.name, node.lineno, "function"))
        self._scope_depth += 1
        self.generic_visit(node)
        self._scope_depth -= 1

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Track entry/exit of async function scope and record function definitions."""
        self.definitions.append((node.name, node.lineno, "async function"))
        self._scope_depth += 1
        self.generic_visit(node)
        self._scope_depth -= 1

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Track entry/exit of class scope and record class definitions.

        Note: class-body imports are NOT considered function-scope for this rule.
        """
        self.definitions.append((node.name, node.lineno, "class"))
        # Do NOT increment scope_depth — class-body imports are module-scope
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        self.symbol_refs.append((node.id, node.lineno))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.symbol_refs.append((node.attr, node.lineno))
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        """Visit string constants (excluding docstrings)."""
        if isinstance(node.value, str) and id(node) not in self._docstring_ids:
            self.string_literals.append((node.value, node.lineno))
        self.generic_visit(node)


def _analyze_ast(filepath: Path) -> ImportVisitor | None:
    """Parse a Python file and visit its AST with ImportVisitor."""
    try:
        with open(filepath, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=str(filepath))
        docstring_ids = _collect_docstring_node_ids(tree)
        visitor = ImportVisitor(docstring_ids=docstring_ids)
        visitor.visit(tree)
        return visitor
    except SyntaxError as exc:
        visitor = ImportVisitor()
        visitor.syntax_error = (exc.lineno or 1, exc.msg or "invalid syntax")
        return visitor
    except FileNotFoundError:
        return None


def extract_imports(filepath: Path) -> list[tuple[str, int, bool]]:
    """Extract all (import_module_name, line_number, is_module_scope) triples from a Python file."""
    visitor = _analyze_ast(filepath)
    return visitor.imports if visitor is not None else []


def check_file_boundaries(
    filepath: Path, verbose: bool = False
) -> list[BoundaryViolation]:
    """Check if a file violates import boundaries or kernel AST purity rules.

    Returns:
        List of BoundaryViolation instances.
    """
    violations: list[BoundaryViolation] = []
    visitor = _analyze_ast(filepath)
    if visitor is None:
        return violations
    filepath_str = filepath.as_posix()
    if visitor.syntax_error is not None:
        lineno, msg = visitor.syntax_error
        violations.append(
            BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module="<SyntaxError>",
                rule_violated=f"SyntaxError during AST boundary scan (fail-closed): {msg}",
            )
        )
        return violations
    imports = visitor.imports

    is_layer1 = False
    try:
        if filepath.is_relative_to(
            LAYER_1_GATEWAY
        ) or filepath.resolve().is_relative_to(LAYER_1_GATEWAY.resolve()):
            is_layer1 = True
    except (ValueError, FileNotFoundError):
        pass

    if not is_layer1:
        parts = filepath.parts
        for i in range(len(parts) - 1):
            if parts[i] == "src" and parts[i + 1] == "gateway":
                is_layer1 = True
                break

    if not is_layer1:
        return violations

    # Check if file is in the integrations factory allowlist
    is_in_factory_allowlist = any(
        filepath_str.endswith(allowed_path) or allowed_path in filepath_str
        for allowed_path in INTEGRATIONS_FACTORY_ALLOWLIST
    )

    # Check if file is in the compliance_bridge factory allowlist
    is_in_bridge_allowlist = any(
        filepath_str.endswith(allowed_path) or allowed_path in filepath_str
        for allowed_path in COMPLIANCE_BRIDGE_FACTORY_ALLOWLIST
    )

    is_in_dynamic_allowlist = any(
        filepath_str.endswith(allowed_path) or allowed_path in filepath_str
        for allowed_path in DYNAMIC_IMPORT_ALLOWLIST
    )

    all_import_targets = list(imports)
    for dyn_target, dyn_line, dyn_mod_scope, dyn_kind in visitor.dynamic_imports:
        if dyn_target is not None:
            all_import_targets.append((dyn_target, dyn_line, dyn_mod_scope))
        elif not is_in_dynamic_allowlist:
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=dyn_line,
                imported_module=f"<dynamic:{dyn_kind}>",
                rule_violated=(
                    f"Dynamic import ({dyn_kind}) outside DYNAMIC_IMPORT_ALLOWLIST "
                    "(forbidden in Layer 1 kernel)"
                ),
            )
            violations.append(v)
            if verbose:
                print(
                    f"❌ {filepath_str}:{dyn_line}: {dyn_kind}(...) ({v.rule_violated})"
                )

    for imp, lineno, is_module_scope in all_import_targets:
        # Check Layer 1 -> Layer 2 (allowlisting only the shared D4 SPI contract package)
        if LAYER_2_CAGE_PATTERN.match(imp) and not SPI_CONTRACT_ALLOWLIST_PATTERN.match(
            imp
        ):
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=imp,
                rule_violated="Layer 1 → Layer 2 (gateway must not import cage_*)",
            )
            violations.append(v)
            if verbose:
                print(f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})")

        # Check Layer 1 -> Layer 3 compliance_bridge (scope-aware with allowlist)
        if LAYER_3_BRIDGE_PATTERN.match(imp):
            if is_module_scope:
                # Module-scope compliance_bridge imports are ALWAYS forbidden
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 1 → Layer 3 (module-scope compliance_bridge import forbidden; use function-scope lazy import)",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )
            elif not is_in_bridge_allowlist:
                # Function-scope import but file not in allowlist
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 1 → Layer 3 (compliance_bridge import outside the factory allowlist)",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )
            # else: function-scope AND in allowlist → permitted (no violation)

        # Check Layer 1 -> Layer 3 integrations (scope-aware)
        if LAYER_3_INTEGRATIONS_PATTERN.match(imp):
            if is_module_scope:
                # Module-scope integrations imports are ALWAYS forbidden
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 1 → Layer 3 (module-scope src.integrations import forbidden; use a function-scope lazy factory import)",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )
            elif not is_in_factory_allowlist:
                # Function-scope import but file not in allowlist
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 1 → Layer 3 (src.integrations import outside the factory allowlist)",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )
            # else: function-scope AND in allowlist → permitted (no violation)

        # Check Layer 1 -> Layer 4
        if LAYER_4_GFA_PATTERN.match(imp):
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=imp,
                rule_violated="Layer 1 → Layer 4 (gateway must not import governed_financial_advisor)",
            )
            violations.append(v)
            if verbose:
                print(f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})")

        # Check Online Enforcement (Layer 1) -> Offline Evaluation System (src/eval_harness/)
        if OFFLINE_EVAL_PATTERN.match(imp):
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=imp,
                rule_violated="Online → Offline (gateway must not import offline eval_harness)",
            )
            violations.append(v)
            if verbose:
                print(f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})")

        # Rule 4: Vendor SDK imports forbidden across ALL of Layer 1 (src/gateway/)
        for vendor_sdk in FORBIDDEN_VENDOR_SDKS:
            if imp == vendor_sdk or imp.startswith(f"{vendor_sdk}."):
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated=f"Kernel vendor neutrality / Evidence kernel vendor neutrality (forbidden vendor SDK: {vendor_sdk})",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )
                break

    # Rule 1 & Rule 2: Non-docstring string literals in Layer 1
    for literal, lineno in visitor.string_literals:
        if PATH_LITERAL_PATTERN.search(literal):
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=literal,
                rule_violated="Rule 1: Forbidden domain path literal in Layer 1 kernel",
            )
            violations.append(v)
            if verbose:
                print(
                    f"❌ {filepath_str}:{lineno}: literal '{literal}' ({v.rule_violated})"
                )
        if literal in FORBIDDEN_DOMAIN_LITERALS:
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=literal,
                rule_violated=f"Rule 2: Forbidden domain literal '{literal}' in Layer 1 kernel",
            )
            violations.append(v)
            if verbose:
                print(
                    f"❌ {filepath_str}:{lineno}: literal '{literal}' ({v.rule_violated})"
                )

    # Rule 3: Forbidden class / function definitions in Layer 1
    for def_name, lineno, def_kind in visitor.definitions:
        if def_name in FORBIDDEN_KERNEL_DEFINITIONS:
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=def_name,
                rule_violated=f"Rule 3: Forbidden domain/vendor {def_kind} definition '{def_name}' in Layer 1 kernel",
            )
            violations.append(v)
            if verbose:
                print(
                    f"❌ {filepath_str}:{lineno}: {def_kind} {def_name} ({v.rule_violated})"
                )

    return violations


# Allowlist for specific Layer 3 integrations files that have justified cross-layer dependencies.
# Each entry requires explicit architectural justification — keep this minimal.
INTEGRATIONS_BOUNDARY_ALLOWLIST = frozenset(
    [
        # provider_02/cer_index.py implements the CERIndex Protocol defined in compliance_bridge
        # and is dependency-injected into compliance_bridge at FastAPI startup (B6 integration).
        # Importing Disclosure enum from the protocol it implements is legitimate coupling.
        "src/integrations/provider_02/cer_index.py",
    ]
)


def check_integrations_boundaries(
    filepath: Path, verbose: bool = False
) -> list[BoundaryViolation]:
    """Check if a Layer 3 integrations file imports from Layer 2/4.

    Layer 3 (src/integrations/) must NOT import from:
    - Layer 2 (src/cage_*) — except test files importing domain test fixtures
    - Layer 3 compliance_bridge (src/compliance_bridge/) — except allowlisted protocol implementations
    - Layer 4 (src/governed_financial_advisor/)

    Returns:
        List of BoundaryViolation instances.
    """
    violations: list[BoundaryViolation] = []
    imports = extract_imports(filepath)
    filepath_str = filepath.as_posix()

    # Check if file is in the integrations boundary allowlist
    is_in_boundary_allowlist = any(
        filepath_str.endswith(allowed_path) or allowed_path in filepath_str
        for allowed_path in INTEGRATIONS_BOUNDARY_ALLOWLIST
    )

    # Check if this is a test file (tests may import domain fixtures)
    is_test_file = "/tests/" in filepath_str or filepath_str.endswith("_test.py")

    for imp, lineno, _is_module_scope in imports:
        # Check Layer 3 integrations -> Layer 2 cage_*
        if LAYER_2_CAGE_PATTERN.match(imp):
            # Test files may import domain fixtures
            if not is_test_file:
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 3 integrations → Layer 2 (integrations must not import cage_*)",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )

        # Check Layer 3 integrations -> Layer 3 compliance_bridge
        if LAYER_3_BRIDGE_PATTERN.match(imp):
            # Allowlisted protocol implementations may import from compliance_bridge
            if not is_in_boundary_allowlist:
                v = BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 3 integrations → Layer 3 compliance_bridge (cross-Layer-3 coupling forbidden)",
                )
                violations.append(v)
                if verbose:
                    print(
                        f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})"
                    )

        # Check Layer 3 integrations -> Layer 4
        if LAYER_4_GFA_PATTERN.match(imp):
            v = BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module=imp,
                rule_violated="Layer 3 integrations → Layer 4 (integrations must not import governed_financial_advisor)",
            )
            violations.append(v)
            if verbose:
                print(f"❌ {filepath_str}:{lineno}: imports {imp} ({v.rule_violated})")

    return violations


# Layer 2 capability isolation (src/cage_*/): domain plugins must not
# reimplement kernel custody/KMS, reconciliation/fence-epoch checks, Lua
# execution, signing keys, or direct Redis state mutation. Existing legacy
# sites in cage_finance / cage_physical_ai are pinned by conditional
# Layer2AllowlistEntry specs with explicit retirement conditions and anchors;
# new Layer 2 files and src/cage_healthcare/ carry zero allowlists.
_LAYER_2_POAM_REF_RE = re.compile(r"^POAM-\d{4}-\d+$")
_LAYER_2_CATEGORY_RULE_TOKENS: dict[str, tuple[str, ...]] = {
    "kms_signer": ("kms_signer", "KMSGovernanceSigner"),
    "reconciliation": ("reconciliation", "fence-epoch"),
    "redis": ("Redis",),
}


@dataclass(frozen=True)
class Layer2AllowlistEntry:
    """Lifecycle-bound conditional exemption for a legacy Layer 2 coupling."""

    category: Literal["kms_signer", "reconciliation", "redis"]
    file_path: str
    permanence: Literal["conditional"]
    poam_ref: str
    rationale: str
    retirement_condition: str
    absent_prerequisite: tuple[str, str | None] | None = None
    coupling_marker: tuple[str, str] | None = None


LAYER_2_ALLOWLIST_SPECS: tuple[Layer2AllowlistEntry, ...] = (
    Layer2AllowlistEntry(
        category="kms_signer",
        file_path="src/cage_finance/safety/bounding/contracts.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "B9 contract probes KMSGovernanceSigner availability directly via "
            "src.gateway.governance.kms_signer."
        ),
        retirement_condition=(
            "Retire once src/gateway/governance/seams/signing.py exposes a "
            "Layer-2-safe governance signing capability seam so bounding contracts "
            "do not import KMSGovernanceSigner directly."
        ),
        absent_prerequisite=("src/gateway/governance/seams/signing.py", None),
        coupling_marker=(
            "src/cage_finance/safety/bounding/contracts.py",
            "from src.gateway.governance.kms_signer import KMSGovernanceSigner",
        ),
    ),
    Layer2AllowlistEntry(
        category="reconciliation",
        file_path="src/cage_physical_ai/upper_bound_guard.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "Non-conserved kinematic velocity and torque ceiling checks read "
            "active_fence_key and verify_snapshot_signature directly while the "
            "kernel CBF engine supports only conserved floor-headroom barriers."
        ),
        retirement_condition=(
            "Retire once src/gateway/governance/safety/cbf_engine.py provides "
            "native UpperBoundBarrier semantics with kernel-owned reconciliation "
            "fence and snapshot verification."
        ),
        absent_prerequisite=(
            "src/gateway/governance/safety/cbf_engine.py",
            "class UpperBoundBarrier",
        ),
        coupling_marker=(
            "src/cage_physical_ai/upper_bound_guard.py",
            "from src.gateway.governance.reconciliation.trust import verify_snapshot_signature",
        ),
    ),
    Layer2AllowlistEntry(
        category="redis",
        file_path="src/cage_physical_ai/upper_bound_guard.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "upper_bound_guard.py accesses infrastructure redis_client and inline "
            "redis.call(...) HWM checks while the kernel lacks native upper-bound "
            "barrier support."
        ),
        retirement_condition=(
            "Retire once src/gateway/governance/safety/cbf_engine.py provides "
            "native UpperBoundBarrier semantics with kernel-owned Redis evaluation."
        ),
        absent_prerequisite=(
            "src/gateway/governance/safety/cbf_engine.py",
            "class UpperBoundBarrier",
        ),
        coupling_marker=(
            "src/cage_physical_ai/upper_bound_guard.py",
            "redis.call(",
        ),
    ),
    Layer2AllowlistEntry(
        category="reconciliation",
        file_path="src/cage_finance/ground_truth.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "SimulatedCashLedgerProvider imports simulated_journal_from_env and "
            "simulated_settlement_lag_from_env directly from reconciliation.daemon."
        ),
        retirement_condition=(
            "Retire once simulated ledger helpers are exposed via "
            "src/gateway/governance/seams/ground_truth.py rather than reconciliation.daemon."
        ),
        absent_prerequisite=(
            "src/gateway/governance/seams/ground_truth.py",
            "def simulated_journal_from_env",
        ),
        coupling_marker=(
            "src/cage_finance/ground_truth.py",
            "from src.gateway.governance.reconciliation.daemon import",
        ),
    ),
    Layer2AllowlistEntry(
        category="redis",
        file_path="src/cage_finance/ground_truth.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "SimulatedCashLedgerProvider imports sync_redis_client directly when "
            "CAGE_SIM_LEDGER_BACKEND=redis."
        ),
        retirement_condition=(
            "Retire once shared simulated-ledger Redis journal wiring moves behind "
            "src/gateway/governance/seams/ground_truth.py."
        ),
        absent_prerequisite=(
            "src/gateway/governance/seams/ground_truth.py",
            "def shared_redis_ledger_client",
        ),
        coupling_marker=(
            "src/cage_finance/ground_truth.py",
            "from src.gateway.infrastructure.redis_client import sync_redis_client",
        ),
    ),
    Layer2AllowlistEntry(
        category="reconciliation",
        file_path="src/cage_finance/tools/trade_inputs.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale="Reads reconciliation.daemon.TTL_SECONDS directly for freshness bounds.",
        retirement_condition=(
            "Retire once reconciliation TTL configuration is exposed via kernel "
            "governance seams or contracts instead of reconciliation.daemon."
        ),
        absent_prerequisite=(
            "src/gateway/governance/seams/ground_truth.py",
            "RECONCILIATION_TTL_SECONDS",
        ),
        coupling_marker=(
            "src/cage_finance/tools/trade_inputs.py",
            "from src.gateway.governance.reconciliation.daemon import TTL_SECONDS",
        ),
    ),
    Layer2AllowlistEntry(
        category="redis",
        file_path="src/cage_finance/safety/fiscal_limit_guard.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "Rolling-window fiscal limit guard uses direct redis.call(...) Lua scripts "
            "and build_async_redis."
        ),
        retirement_condition=(
            "Retire once rolling-window fiscal reservation state and Lua scripts move "
            "into src/gateway/governance/safety/cbf_engine.py (RollingWindowCBF)."
        ),
        absent_prerequisite=(
            "src/gateway/governance/safety/cbf_engine.py",
            "class RollingWindowCBF",
        ),
        coupling_marker=(
            "src/cage_finance/safety/fiscal_limit_guard.py",
            "redis.call(",
        ),
    ),
    Layer2AllowlistEntry(
        category="redis",
        file_path="src/cage_finance/tools/tool_provider.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale=(
            "Reads/deletes receipt state directly from "
            "src.gateway.infrastructure.redis_client during execution cleanup."
        ),
        retirement_condition=(
            "Retire once receipt state cleanup delegates through a kernel "
            "barrier_tier confirmation hook."
        ),
        absent_prerequisite=(
            "src/gateway/governance/safety/barrier_tier.py",
            "def cleanup_receipt_state",
        ),
        coupling_marker=(
            "src/cage_finance/tools/tool_provider.py",
            "from src.gateway.infrastructure.redis_client import redis_client",
        ),
    ),
    Layer2AllowlistEntry(
        category="redis",
        file_path="src/cage_finance/tools/trade_executor.py",
        permanence="conditional",
        poam_ref="POAM-2026-310",
        rationale="Reads compatibility balance keys via direct infrastructure redis_client.",
        retirement_condition=(
            "Retire once trade executor state reads delegate through "
            "StructuredBarrierReader / cbf_engine instead of direct redis_client."
        ),
        absent_prerequisite=(
            "src/gateway/governance/safety/cbf_engine.py",
            "def read_committed_scalar",
        ),
        coupling_marker=(
            "src/cage_finance/tools/trade_executor.py",
            "from src.gateway.infrastructure.redis_client import redis_client",
        ),
    ),
)

LAYER_2_KMS_SIGNER_ALLOWLIST = frozenset(
    e.file_path for e in LAYER_2_ALLOWLIST_SPECS if e.category == "kms_signer"
)
LAYER_2_RECONCILIATION_ALLOWLIST = frozenset(
    e.file_path for e in LAYER_2_ALLOWLIST_SPECS if e.category == "reconciliation"
)
LAYER_2_REDIS_ALLOWLIST = frozenset(
    e.file_path for e in LAYER_2_ALLOWLIST_SPECS if e.category == "redis"
)

_LAYER_2_FORBIDDEN_KMS_VENDORS = (
    "google.cloud.kms",
    "google.cloud",
    "boto3",
    "botocore",
    "azure",
)
_LAYER_2_FORBIDDEN_SIGNING_MODULES = (
    "cryptography",
    "src.gateway.governance.jwks",
    "gateway.governance.jwks",
)
_LAYER_2_SIGNING_KEY_SYMBOLS = frozenset(
    {
        "Ed25519PrivateKey",
        "RSAPrivateKey",
        "ECPrivateKey",
        "SigningKey",
    }
)
_LAYER_2_SEAL_MINT_SYMBOLS = frozenset(
    {
        "generate_seal",
        "generate_seal_with_evidence",
    }
)
_LAYER_2_KMS_SIGNER_SYMBOLS = frozenset(
    {
        "KMSGovernanceSigner",
    }
)
_LAYER_2_RECONCILIATION_SYMBOLS = frozenset(
    {
        "verify_snapshot_signature",
        "active_fence_key",
        "_is_fence_epoch_enabled",
    }
)


def _matches_allowlist(filepath_str: str, allowlist: frozenset[str]) -> bool:
    return any(
        filepath_str.endswith(allowed_path) or allowed_path in filepath_str
        for allowed_path in allowlist
    )


def check_layer2_boundaries(
    filepath: Path,
    verbose: bool = False,
    *,
    _bypass_allowlist_categories: frozenset[str] = frozenset(),
) -> list[BoundaryViolation]:
    """Enforce kernel-capability and cross-layer boundaries on a Layer 2 (``src/cage_*``) module."""
    violations: list[BoundaryViolation] = []
    visitor = _analyze_ast(filepath)
    if visitor is None:
        return violations
    filepath_str = filepath.as_posix()
    if visitor.syntax_error is not None:
        lineno, msg = visitor.syntax_error
        violations.append(
            BoundaryViolation(
                file_path=filepath_str,
                line_number=lineno,
                imported_module="<SyntaxError>",
                rule_violated=f"SyntaxError during Layer 2 AST boundary scan (fail-closed): {msg}",
            )
        )
        return violations

    allow_kms_signer = (
        "kms_signer" not in _bypass_allowlist_categories
        and _matches_allowlist(filepath_str, LAYER_2_KMS_SIGNER_ALLOWLIST)
    )
    allow_recon = (
        "reconciliation" not in _bypass_allowlist_categories
        and _matches_allowlist(filepath_str, LAYER_2_RECONCILIATION_ALLOWLIST)
    )
    allow_redis = "redis" not in _bypass_allowlist_categories and _matches_allowlist(
        filepath_str, LAYER_2_REDIS_ALLOWLIST
    )

    all_import_targets = list(visitor.imports) + list(visitor.from_import_targets)
    for dyn_target, dyn_line, dyn_mod_scope, dyn_kind in visitor.dynamic_imports:
        if dyn_target is not None:
            all_import_targets.append((dyn_target, dyn_line, dyn_mod_scope))
        else:
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=dyn_line,
                    imported_module=f"<dynamic:{dyn_kind}>",
                    rule_violated=f"Layer 2 dynamic import ({dyn_kind}) is forbidden",
                )
            )

    for imp, lineno, _is_module_scope in all_import_targets:
        for sdk in _LAYER_2_FORBIDDEN_KMS_VENDORS:
            if imp == sdk or imp.startswith(f"{sdk}."):
                violations.append(
                    BoundaryViolation(
                        file_path=filepath_str,
                        line_number=lineno,
                        imported_module=imp,
                        rule_violated=f"Layer 2 forbidden cloud KMS/vendor SDK: {sdk}",
                    )
                )
                break
        for mod in _LAYER_2_FORBIDDEN_SIGNING_MODULES:
            if imp == mod or imp.startswith(f"{mod}."):
                violations.append(
                    BoundaryViolation(
                        file_path=filepath_str,
                        line_number=lineno,
                        imported_module=imp,
                        rule_violated="Layer 2 signing/key material module forbidden (signing is kernel-owned)",
                    )
                )
                break
        if imp in (
            "src.gateway.governance.kms_signer",
            "gateway.governance.kms_signer",
        ) or imp.startswith(
            ("src.gateway.governance.kms_signer.", "gateway.governance.kms_signer.")
        ):
            if not allow_kms_signer:
                violations.append(
                    BoundaryViolation(
                        file_path=filepath_str,
                        line_number=lineno,
                        imported_module=imp,
                        rule_violated="Layer 2 direct kms_signer import forbidden (KMS signing is kernel-owned)",
                    )
                )
        if imp in (
            "src.gateway.governance.reconciliation",
            "gateway.governance.reconciliation",
        ) or imp.startswith(
            (
                "src.gateway.governance.reconciliation.",
                "gateway.governance.reconciliation.",
            )
        ):
            if not allow_recon:
                violations.append(
                    BoundaryViolation(
                        file_path=filepath_str,
                        line_number=lineno,
                        imported_module=imp,
                        rule_violated="Layer 2 reconciliation/fence-epoch import forbidden (reconciliation is kernel-owned)",
                    )
                )
        if imp in (
            "redis",
            "aioredis",
            "src.gateway.infrastructure.redis_client",
            "gateway.infrastructure.redis_client",
        ) or imp.startswith(
            (
                "redis.",
                "aioredis.",
                "src.gateway.infrastructure.redis_client.",
                "gateway.infrastructure.redis_client.",
            )
        ):
            if not allow_redis:
                violations.append(
                    BoundaryViolation(
                        file_path=filepath_str,
                        line_number=lineno,
                        imported_module=imp,
                        rule_violated="Layer 2 direct Redis client/state mutation import forbidden (Redis state is kernel-owned)",
                    )
                )
        if LAYER_3_INTEGRATIONS_PATTERN.match(imp):
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 2 → Layer 3 (cage_* must not import integrations)",
                )
            )
        if LAYER_3_BRIDGE_PATTERN.match(imp):
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 2 → Layer 3 (cage_* must not import compliance_bridge)",
                )
            )
        if LAYER_4_GFA_PATTERN.match(imp):
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 2 → Layer 4 (cage_* must not import governed_financial_advisor)",
                )
            )
        if OFFLINE_EVAL_PATTERN.match(imp):
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=imp,
                    rule_violated="Layer 2 → Offline (cage_* must not import eval_harness)",
                )
            )

    for sym, lineno in visitor.symbol_refs:
        if sym in _LAYER_2_SIGNING_KEY_SYMBOLS:
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=sym,
                    rule_violated="Layer 2 signing-key primitive forbidden (signing keys are kernel-owned)",
                )
            )
        elif sym in _LAYER_2_SEAL_MINT_SYMBOLS:
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=sym,
                    rule_violated="Layer 2 routing-seal minting forbidden (domains verify/consume seals via verify_and_consume_seal)",
                )
            )
        elif sym in _LAYER_2_KMS_SIGNER_SYMBOLS and not allow_kms_signer:
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=sym,
                    rule_violated="Layer 2 direct KMSGovernanceSigner access forbidden",
                )
            )
        elif sym in _LAYER_2_RECONCILIATION_SYMBOLS and not allow_recon:
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module=sym,
                    rule_violated="Layer 2 fence-epoch / snapshot-signature inspection forbidden (reconciliation is kernel-owned)",
                )
            )

    for literal, lineno in visitor.string_literals:
        if "redis.call(" in literal and not allow_redis:
            violations.append(
                BoundaryViolation(
                    file_path=filepath_str,
                    line_number=lineno,
                    imported_module="redis.call(...)",
                    rule_violated="Layer 2 inline Redis Lua state mutation forbidden (CBF/ledger mutations are kernel-owned)",
                )
            )

    if violations:
        deduped: list[BoundaryViolation] = []
        seen_keys: set[tuple[int, str]] = set()
        for v in violations:
            key = (v.line_number, v.rule_violated)
            if key not in seen_keys:
                seen_keys.add(key)
                deduped.append(v)
        violations = deduped
    if verbose:
        for v in violations:
            print(
                f"❌ {v.file_path}:{v.line_number}: {v.imported_module} ({v.rule_violated})"
            )
    return violations


def check_layer2_allowlist_integrity(
    entries: Sequence[Layer2AllowlistEntry] = LAYER_2_ALLOWLIST_SPECS,
    repo_root: Path = Path("."),
    verbose: bool = False,
) -> list[BoundaryViolation]:
    """Verify every conditional Layer 2 allowlist entry is non-stale and anchored.

    Each entry must:
    1. Declare ``permanence == 'conditional'``, a valid ``POAM-YYYY-NNN`` reference,
       non-empty ``rationale`` + ``retirement_condition``, and an anchor.
    2. Still trigger its exempted capability when scanned un-exempted (bijective
       non-staleness so refactored couplings cannot leave orphan exemptions).
    3. Have an untriggered ``absent_prerequisite``; once the kernel prerequisite lands,
       Gate G3 fails closed so the legacy coupling is migrated and retired.
    """
    violations: list[BoundaryViolation] = []
    for entry in entries:
        target_path = repo_root / entry.file_path
        if entry.category not in _LAYER_2_CATEGORY_RULE_TOKENS:
            violations.append(
                BoundaryViolation(
                    file_path=entry.file_path,
                    line_number=1,
                    imported_module=entry.category,
                    rule_violated="Invalid Layer 2 allowlist category",
                )
            )
            continue
        if (
            entry.permanence != "conditional"
            or not _LAYER_2_POAM_REF_RE.match(entry.poam_ref)
            or not entry.rationale.strip()
            or not entry.retirement_condition.strip()
            or (entry.absent_prerequisite is None and entry.coupling_marker is None)
        ):
            violations.append(
                BoundaryViolation(
                    file_path=entry.file_path,
                    line_number=1,
                    imported_module=entry.category,
                    rule_violated=(
                        "Layer 2 allowlist entry must specify conditional permanence, "
                        "POAM-YYYY-NNN ref, rationale, retirement_condition, and anchor"
                    ),
                )
            )
            continue

        if not target_path.exists():
            violations.append(
                BoundaryViolation(
                    file_path=entry.file_path,
                    line_number=1,
                    imported_module=entry.category,
                    rule_violated=(
                        f"Stale Layer 2 allowlist entry ({entry.category}): target file "
                        "no longer exists; remove entry from LAYER_2_ALLOWLIST_SPECS"
                    ),
                )
            )
            continue

        if entry.absent_prerequisite is not None:
            prereq_rel, prereq_marker = entry.absent_prerequisite
            prereq_path = repo_root / prereq_rel
            if prereq_path.exists():
                prereq_satisfied = (
                    prereq_marker is None
                    or prereq_marker in prereq_path.read_text(encoding="utf-8")
                )
                if prereq_satisfied:
                    violations.append(
                        BoundaryViolation(
                            file_path=entry.file_path,
                            line_number=1,
                            imported_module=prereq_rel,
                            rule_violated=(
                                f"Layer 2 allowlist retirement condition met ({entry.category}): "
                                f"{entry.retirement_condition}"
                            ),
                        )
                    )

        if entry.coupling_marker is not None:
            marker_rel, marker_substr = entry.coupling_marker
            marker_path = repo_root / marker_rel
            if not marker_path.exists() or marker_substr not in marker_path.read_text(
                encoding="utf-8"
            ):
                violations.append(
                    BoundaryViolation(
                        file_path=entry.file_path,
                        line_number=1,
                        imported_module=marker_substr,
                        rule_violated=(
                            f"Stale Layer 2 allowlist entry ({entry.category}): documented "
                            f"coupling marker absent; {entry.retirement_condition}"
                        ),
                    )
                )

        unexempted = check_layer2_boundaries(
            target_path,
            verbose=False,
            _bypass_allowlist_categories=frozenset({entry.category}),
        )
        tokens = _LAYER_2_CATEGORY_RULE_TOKENS[entry.category]
        if not any(any(tok in v.rule_violated for tok in tokens) for v in unexempted):
            violations.append(
                BoundaryViolation(
                    file_path=entry.file_path,
                    line_number=1,
                    imported_module=entry.category,
                    rule_violated=(
                        f"Stale Layer 2 allowlist entry ({entry.category}): AST scan found "
                        "zero raw couplings; remove from LAYER_2_ALLOWLIST_SPECS"
                    ),
                )
            )

    if verbose:
        for v in violations:
            print(
                f"❌ {v.file_path}:{v.line_number}: {v.imported_module} ({v.rule_violated})"
            )
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Check layer import boundaries")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    args = parser.parse_args()

    print("🔍 Checking import boundaries (Gate G3)...")

    gateway_root = Path(LAYER_1_GATEWAY)
    if not gateway_root.exists():
        print(f"❌ Gateway layer not found: {gateway_root}")
        return 1

    all_violations: list[BoundaryViolation] = []
    scanned_count = 0

    # Forward scan: Layer 1 (gateway) must not import from Layer 2/3/4
    for py_file in gateway_root.rglob("*.py"):
        if "__pycache__" in str(py_file):
            continue
        scanned_count += 1
        violations = check_file_boundaries(py_file, verbose=args.verbose)
        all_violations.extend(violations)

    print(f"📊 Forward scan: {scanned_count} files in {LAYER_1_GATEWAY}/")

    # Reverse scan: Layer 3 (integrations) must not import from Layer 2/4
    integrations_root = Path(LAYER_3_INTEGRATIONS)
    if integrations_root.exists():
        integrations_count = 0
        for py_file in integrations_root.rglob("*.py"):
            if "__pycache__" in str(py_file):
                continue
            integrations_count += 1
            violations = check_integrations_boundaries(py_file, verbose=args.verbose)
            all_violations.extend(violations)
        print(f"📊 Reverse scan: {integrations_count} files in {LAYER_3_INTEGRATIONS}/")

    # Layer 2 capability isolation scan (src/cage_*/)
    layer2_dirs = sorted(
        p
        for p in Path("src").glob("cage_*")
        if p.is_dir() and "__pycache__" not in str(p)
    )
    layer2_count = 0
    for layer2_dir in layer2_dirs:
        for lua_file in sorted(layer2_dir.rglob("*.lua")):
            v = BoundaryViolation(
                file_path=lua_file.as_posix(),
                line_number=1,
                imported_module=lua_file.name,
                rule_violated="Layer 2 external .lua script forbidden (CBF Lua is kernel-owned)",
            )
            all_violations.append(v)
            if args.verbose:
                print(f"❌ {v.file_path}:1: {v.imported_module} ({v.rule_violated})")
        for py_file in sorted(layer2_dir.rglob("*.py")):
            if "__pycache__" in str(py_file):
                continue
            layer2_count += 1
            all_violations.extend(
                check_layer2_boundaries(py_file, verbose=args.verbose)
            )
    print(
        f"📊 Layer 2 capability scan: {layer2_count} files across {len(layer2_dirs)} domain plugin(s)"
    )
    all_violations.extend(check_layer2_allowlist_integrity(verbose=args.verbose))

    if all_violations:
        print(f"\n❌ BOUNDARY VIOLATIONS DETECTED ({len(all_violations)}):\n")
        for v in all_violations:
            print(f"  {v.file_path}:{v.line_number}")
            print(f"    └─ imports {v.imported_module} [{v.rule_violated}]\n")

        print("🚨 Layer 1 (gateway) must NOT import from Layer 2, Layer 3, or Layer 4.")
        print("🚨 Layer 1 module-scope imports of src.integrations are FORBIDDEN.")
        print(
            "🚨 Function-scope lazy imports of src.integrations require explicit allowlist entry."
        )
        print(
            "🚨 Layer 3 (integrations) must NOT import from Layer 2 (cage_*) or Layer 4."
        )
        print(
            "🚨 Layer 3 cross-coupling (integrations ↔ compliance_bridge) is forbidden."
        )
        print("🚨 Evidence kernel must NOT import proprietary vendor SDKs.")
        print()
        print("   Remediation:")
        print("   • Use dependency injection or canonical interfaces (Layer 2/4)")
        print("   • For vendor adapters: use function-scope lazy factory imports")
        print(
            "   • Adding to INTEGRATIONS_FACTORY_ALLOWLIST requires architectural review"
        )
        print(
            "   • Integrations must use kernel seams (NormativeProvider, AttestationProvider)"
        )
        return 1

    print("✅ All import boundaries respected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
