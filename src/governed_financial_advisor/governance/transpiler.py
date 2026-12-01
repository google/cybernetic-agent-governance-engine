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
Policy Transpiler — converts STPA Unsafe Control Actions (UCAs) into
NeMo Guardrails action stubs and OPA Rego policy fragments.

Uses an OpenAI-compatible LLM (via ChatOpenAI pointed at the local vLLM
inference stack) when credentials are available, otherwise falls back to
deterministic templates. Any OpenAI-compatible endpoint is supported —
set OPENAI_API_BASE / OPENAI_API_KEY in the environment.
"""

import ast
import keyword
import logging
import math
import os
import re
import textwrap

# ---------------------------------------------------------------------------
# C-05: Safe dispatch — replaces any exec() of LLM-generated code.
# Only functions in ALLOWED_FUNCTIONS may be dispatched; all arguments must
# be AST literals (no arbitrary expressions).  Raises ValueError on any
# attempt to call an unlisted function or pass non-literal arguments.
# ---------------------------------------------------------------------------

ALLOWED_FUNCTIONS = {
    "approve_trade",
    "deny_trade",
    "defer_trade",
    "flag_for_review",
    "set_position_limit",
    "set_risk_threshold",
}


def _safe_dispatch(generated_code: str, context: dict) -> dict:
    """Parse LLM output as a function call and dispatch to allowlisted functions only.

    This replaces any use of exec() for LLM-generated governance code.
    Only single function calls whose names appear in ALLOWED_FUNCTIONS are
    permitted.  All arguments must be AST literals — no arbitrary expressions.

    Args:
        generated_code: A single-expression Python function call string
                        produced by the LLM (e.g. ``"approve_trade(amount=500)"``).
        context:        Dict mapping function names to callables.

    Returns:
        The return value of the dispatched function.

    Raises:
        ValueError: If the code is not a single function call, the function is
                    not in the allowlist, or any argument is not a literal.
        SyntaxError: If the generated code cannot be parsed.
    """
    try:
        tree = ast.parse(generated_code.strip(), mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid generated code syntax: {exc}") from exc

    if not isinstance(tree.body, ast.Call):
        raise ValueError("Generated code must be a single function call")

    func_node = tree.body.func
    func_name = func_node.id if isinstance(func_node, ast.Name) else None
    if func_name not in ALLOWED_FUNCTIONS:
        raise ValueError(f"Function '{func_name}' is not in the governance allowlist")

    dispatch_map = {
        name: context[name] for name in ALLOWED_FUNCTIONS if name in context
    }
    if func_name not in dispatch_map:
        raise ValueError(f"Function '{func_name}' not available in current context")

    # Extract literal arguments only — no arbitrary expressions allowed.
    args = [ast.literal_eval(arg) for arg in tree.body.args]
    kwargs = {kw.arg: ast.literal_eval(kw.value) for kw in tree.body.keywords}

    return dispatch_map[func_name](*args, **kwargs)  # type: ignore[arg-type]


logger = logging.getLogger("governance.transpiler")

# Import LLM at module level so tests can patch it via
# "src.governed_financial_advisor.governance.transpiler.ChatOpenAI".
# If the library is absent (e.g. minimal test environment), the name is set to
# None and the transpiler falls back to deterministic templates.
try:
    from langchain_openai import ChatOpenAI
except ImportError:
    ChatOpenAI = None  # type: ignore[assignment,misc]


# ---------------------------------------------------------------------------
# Judge Agent — lightweight verifier that checks generated code quality
# ---------------------------------------------------------------------------


class JudgeAgent:
    """Evaluates LLM-generated policy code for correctness and safety.

    Uses AST-level parsing for Python output and structural token checks for
    Rego output.  The previous substring-match approach ("def " in code) was
    too permissive — any string containing those tokens would pass.

    Beyond structural validity, Python output is also scanned for a denylist
    of dangerous constructs (imports, dynamic execution, dunder/reflection
    access, filesystem/process/network primitives).  This is defense-in-depth:
    generated code is expected to undergo human review before deployment
    (see Makefile target), but the judge should not rubber-stamp code that is
    merely syntactically valid Python containing a function definition — that
    was the original weakness this class was built to close, and it applies
    equally to semantic payloads smuggled inside an otherwise well-formed
    function body.
    """

    # Rego-specific tokens that must ALL be present for a valid policy fragment.
    _REGO_REQUIRED_TOKENS: tuple[str, ...] = ("package", "default", "decision")

    # Names that must never be called or imported in generated governance code.
    _DENYLISTED_CALL_NAMES: frozenset[str] = frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
            "open",
            "input",
            "globals",
            "locals",
            "vars",
            "getattr",
            "setattr",
            "delattr",
            "exit",
            "quit",
            "breakpoint",
        }
    )

    # Module roots that must never be imported in generated governance code.
    _DENYLISTED_IMPORT_ROOTS: frozenset[str] = frozenset(
        {
            "os",
            "sys",
            "subprocess",
            "socket",
            "shutil",
            "pickle",
            "marshal",
            "ctypes",
            "importlib",
            "pty",
            "multiprocessing",
            "asyncio",
            "threading",
            "http",
            "urllib",
            "requests",
            "httpx",
        }
    )

    def verify(self, code: str) -> bool:
        """Return True if the generated code is structurally valid and safe.

        For Python: attempts ``ast.parse()``; requires at least one
        ``FunctionDef`` or ``AsyncFunctionDef`` node at the module level, and
        rejects the code outright if it contains any denylisted import,
        dynamic-execution call, or reflection/dunder access.

        For Rego: checks that all required Rego tokens are present (package
        declaration, default decision, decision rule).

        Returns False on any parse error, structural deficiency, or denylist
        violation.
        """
        if not code or not code.strip():
            return False

        stripped = code.strip()

        # Detect Rego by the mandatory package declaration
        if stripped.startswith("package "):
            return self._verify_rego(stripped)

        # Default: treat as Python
        return self._verify_python(stripped)

    def _verify_python(self, code: str) -> bool:
        """Parse *code* as Python, require a top-level function, and reject unsafe constructs."""
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            logger.warning("JudgeAgent: Python AST parse failed: %s", exc)
            return False

        has_function = any(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for node in ast.walk(tree)
        )
        if not has_function:
            logger.warning("JudgeAgent: Python code contains no function definitions")
            return False

        violation = self._find_unsafe_construct(tree)
        if violation:
            logger.warning(
                "JudgeAgent: rejecting generated code — unsafe construct: %s",
                violation,
            )
            return False

        return True

    def _find_unsafe_construct(self, tree: ast.AST) -> str | None:
        """Walk *tree* and return a description of the first unsafe construct found.

        Returns None if the tree contains no denylisted imports, dynamic-
        execution calls, or dunder/reflection attribute access.
        """
        for node in ast.walk(tree):
            # Reject any import of a denylisted module root.
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in self._DENYLISTED_IMPORT_ROOTS:
                        return f"import of denylisted module '{alias.name}'"
            elif isinstance(node, ast.ImportFrom):
                root = (node.module or "").split(".")[0]
                if root in self._DENYLISTED_IMPORT_ROOTS:
                    return f"import from denylisted module '{node.module}'"

            # Reject calls to dynamic-execution / reflection builtins.
            elif isinstance(node, ast.Call):
                func = node.func
                if (
                    isinstance(func, ast.Name)
                    and func.id in self._DENYLISTED_CALL_NAMES
                ):
                    return f"call to denylisted function '{func.id}'"
                if isinstance(func, ast.Attribute) and func.attr in (
                    "system",
                    "popen",
                    "spawn",
                    "fork",
                    "remove",
                    "unlink",
                    "rmdir",
                    "rmtree",
                ):
                    return f"call to denylisted method '.{func.attr}(...)'"

            # Reject dunder attribute access (reflection escape hatches like
            # __globals__, __subclasses__, __class__, __builtins__, etc.).
            elif isinstance(node, ast.Attribute):
                if node.attr.startswith("__") and node.attr.endswith("__"):
                    return f"dunder attribute access '.{node.attr}'"

        return None

    def _verify_rego(self, code: str) -> bool:
        """Structural token check for OPA Rego policy fragments.

        Rego has no Python-compatible parser available in the standard library,
        so we verify the mandatory structural tokens that every valid governance
        policy fragment must contain.
        """
        missing = [tok for tok in self._REGO_REQUIRED_TOKENS if tok not in code]
        if missing:
            logger.warning(
                "JudgeAgent: Rego fragment missing required keywords: %s",
                missing,
            )
            return False
        return True


# ---------------------------------------------------------------------------
# Policy Transpiler
# ---------------------------------------------------------------------------

_NEMO_ACTION_TEMPLATE = textwrap.dedent(
    """\
    def check_{func_name}(context: dict) -> bool:
        \"\"\"Auto-generated NeMo action for hazard: {hazard}.

        Constraint: {variable} {operator} {threshold}
        \"\"\"
        value = context.get("{variable}")
        if value is None or isinstance(value, bool):
            return False  # fail-closed
        try:
            fval = float(value)
        except (TypeError, ValueError):
            return False
        if fval != fval or fval in (float("inf"), float("-inf")):
            return False
        return not (fval {operator} {threshold})
    """
)

_REGO_POLICY_TEMPLATE = textwrap.dedent(
    """\
    package trade.governance

    import future.keywords.if

    default decision = "DENY"

    decision = "ALLOW" if {{
        input.action != "execute_trade"
    }}
    """
)


# ---------------------------------------------------------------------------
# Hazard-to-function-name mapping (merged from legacy src.governance.transpiler)
# ---------------------------------------------------------------------------

_HAZARD_TO_FUNC = {
    "slippage": "slippage_risk",
    "drawdown": "drawdown_limit",
    "latency": "data_latency",
    "approval": "approval_token",
    "atomic": "atomic_execution",
}


_VALID_OPERATORS: frozenset[str] = frozenset({">", ">=", "<", "<=", "==", "!="})
_FUNC_SUFFIX_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _validate_template_inputs(
    *,
    hazard: object,
    variable: object,
    operator: object,
    threshold: object,
) -> tuple[str, str, str, float]:
    """Validate and normalize ProposedUCA fields prior to Python template formatting."""
    if (
        not isinstance(variable, str)
        or not variable.isascii()
        or not variable.isidentifier()
        or keyword.iskeyword(variable)
    ):
        raise ValueError(f"Invalid UCA variable identifier: {variable!r}")
    if not isinstance(operator, str) or operator not in _VALID_OPERATORS:
        raise ValueError(f"Unsupported UCA operator: {operator!r}")
    if isinstance(threshold, bool):
        raise ValueError("UCA threshold must be numeric, not boolean")
    try:
        threshold_val = float(threshold)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"UCA threshold must be a finite float: {threshold!r}"
        ) from exc
    if not math.isfinite(threshold_val):
        raise ValueError(f"UCA threshold must be finite: {threshold!r}")

    hazard_clean = " ".join(str(hazard or "check").split())
    hazard_clean = hazard_clean.replace("\\", "").replace('"', "'")
    return hazard_clean, variable, operator, threshold_val


class PolicyTranspiler:
    """Converts ProposedUCA objects into executable governance artefacts."""

    # Known hazard→function name mappings (case-insensitive, substring match).
    # Merged from legacy src.governance.transpiler (R-03).
    _HAZARD_TO_FUNC = _HAZARD_TO_FUNC

    def __init__(self) -> None:
        self._llm = None
        self.use_llm: bool = False
        self._judge = JudgeAgent()

        # Attempt to initialise the LLM client; fail gracefully if creds absent.
        # ChatOpenAI is imported at module level so tests can patch it.
        # Supports any OpenAI-compatible endpoint (local vLLM, OpenAI, etc.) via
        # OPENAI_API_BASE and OPENAI_API_KEY environment variables.
        if ChatOpenAI is not None:
            try:
                api_key = os.environ.get("OPENAI_API_KEY", "").strip()
                api_base = os.environ.get("OPENAI_API_BASE") or os.environ.get(
                    "VLLM_FAST_API_BASE"
                )
                model = os.environ.get("TRANSPILER_MODEL") or os.environ.get(
                    "MODEL_FAST"
                )
                kwargs: dict = {"model": model}
                if api_key:
                    kwargs["api_key"] = api_key
                if api_base:
                    kwargs["base_url"] = api_base
                self._llm = ChatOpenAI(**kwargs)
                self.use_llm = True
                logger.debug(
                    "PolicyTranspiler: LLM initialised (model=%s, base_url=%s)",
                    model,
                    api_base,
                )
            except Exception as exc:
                logger.warning(
                    "PolicyTranspiler: LLM unavailable (%s) — using templates", exc
                )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _generate_with_llm(self, prompt: str) -> str:
        """Call the LLM with *prompt* and return the text content."""
        if not self._llm:
            raise RuntimeError("LLM is not initialised")
        response = self._llm.invoke(prompt)
        return response.content if hasattr(response, "content") else str(response)  # type: ignore[return-value]

    def _safe_func_name(self, text: str) -> str:
        """Return a deterministic Python identifier for *text*.

        Uses _HAZARD_TO_FUNC for well-known hazard keywords (merged from
        legacy src.governance.transpiler — R-03), then falls back to a
        generic slug for unknown hazards.
        """
        lower = text.lower()
        for keyword_str, func_suffix in self._HAZARD_TO_FUNC.items():
            if keyword_str in lower:
                return func_suffix
        slug = re.sub(r"[^a-z0-9_]", "_", lower)[:40].strip("_")
        if not slug:
            return "check"
        if not _FUNC_SUFFIX_RE.fullmatch(slug):
            return f"rule_{slug}"
        return slug

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_nemo_action(self, uca) -> str:  # type: ignore[no-untyped-def]
        """Generate a Python NeMo Guardrails action stub for *uca*.

        Args:
            uca: A ``ProposedUCA`` instance.

        Returns:
            Python source string containing the action function.
        """
        logic = uca.constraint_logic

        if self.use_llm:
            prompt = (
                f"Generate a Python NeMo Guardrails action function to enforce the following constraint.\n"
                f"Hazard: {uca.hazard}\n"
                f"Description: {uca.description}\n"
                f"Constraint: {logic.variable} {logic.operator} {logic.threshold}\n"
                f"Condition: {logic.condition or 'always'}\n\n"
                f"The function must be named 'check_{self._safe_func_name(uca.hazard)}' and return bool.\n"
                f"Fail-closed: return False on any missing or invalid input.\n"
                f"Output only the Python function, no explanation."
            )
            try:
                code = self._generate_with_llm(prompt)
                if self._judge.verify(code):
                    return code
                logger.warning(
                    "PolicyTranspiler: judge rejected LLM output, using template"
                )
            except Exception as exc:
                logger.warning(
                    "PolicyTranspiler: LLM call failed (%s), using template", exc
                )

        # Template fallback — strictly validate inputs and verify via JudgeAgent.
        func_name = self._safe_func_name(uca.hazard or "check")
        hazard_doc, variable, operator, threshold_val = _validate_template_inputs(
            hazard=uca.hazard,
            variable=logic.variable,
            operator=logic.operator,
            threshold=logic.threshold,
        )
        code = _NEMO_ACTION_TEMPLATE.format(
            func_name=func_name,
            hazard=hazard_doc,
            variable=variable,
            operator=operator,
            threshold=repr(threshold_val),
        )
        if not self._judge.verify(code):
            raise ValueError(
                "Generated NeMo action template failed JudgeAgent verification"
            )
        return code

    def generate_rego_policy(self, uca) -> str:  # type: ignore[no-untyped-def]
        """Generate an OPA Rego policy fragment for *uca*.

        Args:
            uca: A ``ProposedUCA`` instance.

        Returns:
            Rego source string.
        """
        if self.use_llm:
            logic = uca.constraint_logic
            prompt = (
                f"Generate an OPA Rego policy for the following financial governance constraint.\n"
                f"Hazard: {uca.hazard}\n"
                f"Description: {uca.description}\n"
                f"Constraint: {logic.variable} {logic.operator} {logic.threshold}\n\n"
                f"The policy must:\n"
                f"  - Start with 'package trade.governance'\n"
                f"  - Set 'default decision = \"DENY\"'\n"
                f"  - Use future.keywords if needed\n"
                f"Output only the Rego source, no explanation."
            )
            try:
                code = self._generate_with_llm(prompt)
                if self._judge.verify(code):
                    return code
                logger.warning(
                    "PolicyTranspiler: judge rejected LLM rego output, using template"
                )
            except Exception as exc:
                logger.warning(
                    "PolicyTranspiler: LLM rego call failed (%s), using template", exc
                )

        if not self._judge.verify(_REGO_POLICY_TEMPLATE):
            raise ValueError("Rego policy template failed JudgeAgent verification")
        return _REGO_POLICY_TEMPLATE
