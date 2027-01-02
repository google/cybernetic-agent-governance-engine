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

"""Bijective AST guard tracking schema-constrained vs. unconstrained LLM calls in src/.

Polices the premise of ``CM-10-RA-01`` (same-day correction to ``f88bb4d1`` /
``POAM-2026-261``): verifies every chat-completion client/factory invocation
under ``src/`` carries ``response_format`` or ``guided_json`` unless explicitly
registered in ``EXEMPT_UNCONSTRAINED_LLM_SITES`` under its owning POA&M row
(``POAM-2026-294``, ``POAM-2026-295``, or ``POAM-2026-296``).

Fails on both unapproved unconstrained call sites and stale exemption entries.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
POAM_DOC_PATH = REPO_ROOT / "docs" / "POAM.md"

_POAM_ID_RE = re.compile(r"^POAM-\d{4}-\d+$")

VALID_RISK_CLASSES = frozenset(
    {
        "shared_llm_factory",
        "compliance_evidence_prose",
        "advisor_interactive_prose",
        "advisor_tool_bound",
        "client_wrapper_optional_schema",
        "policy_generation",
        "pass_through_proxy",
    }
)


@dataclass(frozen=True)
class UnconstrainedLlmExemption:
    """Annotated exemption tying an unconstrained site to permanence or an open POA&M."""

    permanence: Literal["permanent", "temporary"]
    poam_ref: str | None
    risk_class: str
    rationale: str


# Exact bijection against all unconstrained LLM call/factory sites in src/.
# Every key is (relative_path, enclosing_qualname, kind).
# Permanent exemptions are restricted to shared_llm_factory (`chat_model`);
# every temporary exemption MUST cite an Open/In-Progress `POAM-YYYY-NNN` row
# in `docs/POAM.md` so closing its POA&M automatically retires the debt here.
EXEMPT_UNCONSTRAINED_LLM_SITES: dict[
    tuple[str, str, str], UnconstrainedLlmExemption
] = {
    (
        "src/governed_financial_advisor/infrastructure/llm/models.py",
        "chat_model",
        "ChatOpenAI",
    ): UnconstrainedLlmExemption(
        permanence="permanent",
        poam_ref=None,
        risk_class="shared_llm_factory",
        rationale="Central ChatOpenAI constructor forwarding caller-supplied model_kwargs; every caller of chat_model() is audited separately by this gate.",
    ),
    # POAM-2026-294 Tier 1 — Compliance-evidence prose emitters (CM-10 / AU-9 priority)
    (
        "src/compliance_bridge/aarm_report_generator.py",
        "generate_aarm_narrative",
        "completions.create",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="compliance_evidence_prose",
        rationale="Emits unconstrained prose narrative for AARM compliance assurance reports; Tier-1 CM-10/AU-9 remediation target.",
    ),
    (
        "src/compliance_bridge/audit_workflow.py",
        "_step5_one_control",
        "completions.create",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="compliance_evidence_prose",
        rationale="Calls chat.completions.create without response_format/guided_json to synthesize remediation advisories in audit workflow outputs.",
    ),
    # POAM-2026-294 Tier 2 — Advisor interactive/internal callers & client wrappers
    (
        "src/governed_financial_advisor/agents/explainer/agent.py",
        "create_explainer_agent",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_interactive_prose",
        rationale="Advisor Explainer node invokes chat_model() without guided_json or response_format for user-facing summary text.",
    ),
    (
        "src/governed_financial_advisor/graph/nodes/supervisor_node.py",
        "_build_reasoner_llm",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_interactive_prose",
        rationale="Supervisor reasoning factory constructs chat_model() without guided_json or response_format.",
    ),
    (
        "src/governed_financial_advisor/graph/nodes/supervisor_node.py",
        "_build_fast_llm",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_interactive_prose",
        rationale="Supervisor fast routing/chat factory constructs chat_model() without guided_json or response_format.",
    ),
    (
        "src/governed_financial_advisor/graph/subgraphs/data_analyst_graph.py",
        "analyst_thinker_node",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_interactive_prose",
        rationale="DataAnalyst thinker node constructs chat_model() for internal chain-of-thought extraction without guided_json.",
    ),
    (
        "src/governed_financial_advisor/graph/subgraphs/data_analyst_graph.py",
        "analyst_reporter_node",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_interactive_prose",
        rationale="DataAnalyst reporter node generates 3-4 sentence market summaries without response_format/guided_json.",
    ),
    (
        "src/governed_financial_advisor/graph/subgraphs/data_analyst_graph.py",
        "analyst_doer_node",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_tool_bound",
        rationale="Uses bind_tools() for MCP calls without FSM guided_json/response_format decoding constraint.",
    ),
    (
        "src/governed_financial_advisor/graph/subgraphs/governed_trader_graph.py",
        "executor_node",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_tool_bound",
        rationale="Uses bind_tools([execute_trade_action]) without FSM guided_json/response_format forcing structured output.",
    ),
    (
        "src/governed_financial_advisor/agents/evaluator/agent.py",
        "build_evaluator_agent",
        "chat_model",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="advisor_tool_bound",
        rationale="ReAct evaluator uses bind_tools/create_react_agent without guided_json or response_format schema enforcement.",
    ),
    (
        "src/governed_financial_advisor/infrastructure/gateway_client.py",
        "GatewayClient.chat",
        "http_chat_completions",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="client_wrapper_optional_schema",
        rationale="GatewayClient.chat() accepts arbitrary **extra kwargs without requiring response_format or guided_json.",
    ),
    (
        "src/integrations/inference_client/client.py",
        "InferenceClient.generate",
        "completions.create",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-294",
        risk_class="client_wrapper_optional_schema",
        rationale="InferenceClient.generate() forwards guided_json/guided_regex only when passed via optional **kwargs.",
    ),
    # POAM-2026-295 — Distinct governance-integrity risk class: unconstrained LLM policy synthesis
    (
        "src/governed_financial_advisor/governance/transpiler.py",
        "PolicyTranspiler.__init__",
        "ChatOpenAI",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-295",
        risk_class="policy_generation",
        rationale="PolicyTranspiler constructs direct ChatOpenAI(**kwargs) without response_format/guided_json when synthesizing governance policies.",
    ),
    # POAM-2026-296 — Distinct partner-breaking API decision: pass-through /v1/chat/completions proxy
    (
        "src/gateway/server/inference_proxy.py",
        "chat_completions",
        "http_chat_completions",
    ): UnconstrainedLlmExemption(
        permanence="temporary",
        poam_ref="POAM-2026-296",
        risk_class="pass_through_proxy",
        rationale="Gateway /v1/chat/completions pass-through proxy allows optional response_format/guided_json without failing closed on third-party requests.",
    ),
}


@dataclass(frozen=True)
class UnconstrainedLlmFinding:
    """Single detected unconstrained LLM call/factory site."""

    rel_path: str
    lineno: int
    qualname: str
    kind: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.rel_path, self.qualname, self.kind)


def _has_schema_key_in_ast(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and child.value in (
            "guided_json",
            "response_format",
        ):
            return True
    return False


def _call_has_schema_kwarg(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg in ("response_format", "guided_json"):
            return True
        if kw.arg in ("model_kwargs", "extra_body") and _has_schema_key_in_ast(
            kw.value
        ):
            return True
    return False


def _is_outbound_chat_completions_post(
    call: ast.Call, enclosing_fn: ast.AST, decorator_call_ids: set[int]
) -> bool:
    if id(call) in decorator_call_ids:
        return False
    fn = call.func
    if not (isinstance(fn, ast.Attribute) and fn.attr == "post"):
        return False
    for arg in list(call.args) + [kw.value for kw in call.keywords]:
        if (
            isinstance(arg, ast.Constant)
            and isinstance(arg.value, str)
            and "/chat/completions" in arg.value
        ):
            return True
    uses_target_url = any(
        isinstance(arg, ast.Name) and "target_url" in arg.id for arg in call.args
    )
    if uses_target_url:
        for child in ast.walk(enclosing_fn):
            if (
                isinstance(child, ast.Constant)
                and isinstance(child.value, str)
                and "/chat/completions" in child.value
            ):
                return True
    return False


def scan_file_for_unconstrained_llm_calls(
    path: Path, *, repo_root: Path = REPO_ROOT
) -> list[UnconstrainedLlmFinding]:
    """Scan one Python file under src/ for unconstrained LLM invocation sites."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    rel = path.relative_to(repo_root).as_posix()
    findings: list[UnconstrainedLlmFinding] = []
    seen_keys: set[tuple[str, str, str]] = set()

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.scope: list[str] = []
            self.class_methods: dict[str, dict[str, ast.AST]] = {}

        def _record(self, lineno: int, qual: str, kind: str) -> None:
            key = (rel, qual, kind)
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    UnconstrainedLlmFinding(
                        rel_path=rel, lineno=lineno, qualname=qual, kind=kind
                    )
                )

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.class_methods[node.name] = {
                stmt.name: stmt
                for stmt in node.body
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            self.scope.append(node.name)
            qual = ".".join(self.scope)

            decorator_call_ids: set[int] = set()
            for dec in node.decorator_list:
                for sub in ast.walk(dec):
                    if isinstance(sub, ast.Call):
                        decorator_call_ids.add(id(sub))

            has_prepare_schema = False
            if len(self.scope) >= 2 and self.scope[-2] in self.class_methods:
                methods = self.class_methods[self.scope[-2]]
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "self"
                    ):
                        callee = methods.get(sub.func.attr)
                        if callee is not None and _has_schema_key_in_ast(callee):
                            has_prepare_schema = True

            # Scan direct statements inside this function (skip nested def bodies;
            # nested defs get their own visit with exact inner qualname).
            def _walk_current_fn(cur: ast.AST) -> None:
                if cur is not node and isinstance(
                    cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    return
                if isinstance(cur, ast.Call):
                    fn = cur.func
                    if isinstance(fn, ast.Name) and fn.id in (
                        "chat_model",
                        "ChatOpenAI",
                    ):
                        if not _call_has_schema_kwarg(cur):
                            self._record(cur.lineno, qual, fn.id)
                    elif isinstance(fn, ast.Attribute) and fn.attr == "create":
                        fn_str = ast.unparse(fn)
                        if "completions" in fn_str and not _call_has_schema_kwarg(cur):
                            self._record(cur.lineno, qual, "completions.create")
                    elif _is_outbound_chat_completions_post(
                        cur, node, decorator_call_ids
                    ):
                        if not _call_has_schema_kwarg(cur) and not has_prepare_schema:
                            self._record(cur.lineno, qual, "http_chat_completions")

                for child in ast.iter_child_nodes(cur):
                    _walk_current_fn(child)

            _walk_current_fn(node)

            for child in ast.iter_child_nodes(node):
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    self.visit(child)

            self.scope.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._visit_fn(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._visit_fn(node)

    Visitor().visit(tree)
    return findings


def validate_src_llm_schema_constraints(
    src_root: Path,
    *,
    repo_root: Path = REPO_ROOT,
    exemptions: dict[tuple[str, str, str], UnconstrainedLlmExemption] = (
        EXEMPT_UNCONSTRAINED_LLM_SITES
    ),
) -> list[UnconstrainedLlmFinding]:
    """Validate that every unconstrained LLM call site in src/ has an exemption."""
    findings: list[UnconstrainedLlmFinding] = []
    for path in sorted(src_root.rglob("*.py")):
        findings.extend(
            scan_file_for_unconstrained_llm_calls(path, repo_root=repo_root)
        )

    unexempted = [f for f in findings if f.key not in exemptions]
    if unexempted:
        formatted = "\n".join(
            f"  - {f.rel_path}:{f.lineno} ({f.qualname}): {f.kind}" for f in unexempted
        )
        raise AssertionError(
            "Unapproved unconstrained LLM call site(s) detected in src/:\n"
            f"{formatted}\n"
            "Constrain output via response_format / guided_json or register an "
            "explicit POA&M exemption in EXEMPT_UNCONSTRAINED_LLM_SITES."
        )
    return findings


def _load_poam_parser() -> Any:
    script_path = REPO_ROOT / "scripts" / "check_poam_lula_divergence.py"
    spec = importlib.util.spec_from_file_location(
        "check_poam_lula_divergence", script_path
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def validate_exemption_poam_lifecycle(
    exemptions: dict[tuple[str, str, str], UnconstrainedLlmExemption],
    *,
    poam_path: Path = POAM_DOC_PATH,
) -> None:
    """Enforce that permanent exemptions are factory-only and temporary ones cite an open POA&M."""
    parser = _load_poam_parser()
    rows, parse_errs = parser._parse_primary_poam_text(
        poam_path.read_text(encoding="utf-8"), source_rel=str(poam_path)
    )
    assert not parse_errs, f"Failed parsing {poam_path}: {parse_errs}"
    open_ids = {
        r.finding_id for r in rows if not r.is_detail_section and r.status == "open"
    }
    closed_ids = {
        r.finding_id for r in rows if not r.is_detail_section and r.status == "closed"
    }

    for key, ex in exemptions.items():
        assert ex.risk_class in VALID_RISK_CLASSES, f"{key} invalid risk_class"
        assert len(ex.rationale.strip()) >= 20, f"{key} lacks clear rationale"
        if ex.permanence == "permanent":
            assert ex.risk_class == "shared_llm_factory", (
                f"{key}: only shared_llm_factory may be marked permanent"
            )
            assert ex.poam_ref is None, (
                f"{key}: permanent exemption must set poam_ref=None"
            )
        elif ex.permanence == "temporary":
            assert ex.poam_ref is not None and _POAM_ID_RE.match(ex.poam_ref), (
                f"{key}: temporary exemption must set valid poam_ref (got {ex.poam_ref!r})"
            )
            assert ex.poam_ref not in closed_ids, (
                f"{key}: temporary exemption cites closed {ex.poam_ref!r} — retire this entry"
            )
            assert ex.poam_ref in open_ids, (
                f"{key}: temporary exemption poam_ref {ex.poam_ref!r} is not an Open Findings row in {poam_path.name}"
            )
        else:
            raise AssertionError(f"{key}: invalid permanence={ex.permanence!r}")


@pytest.mark.no_cover
def test_cm10_unconstrained_llm_call_sites_match_poam_bijection() -> None:
    """Every unconstrained LLM site matches an exemption whose POA&M ref is open in docs/POAM.md."""
    validate_exemption_poam_lifecycle(
        EXEMPT_UNCONSTRAINED_LLM_SITES, poam_path=POAM_DOC_PATH
    )

    findings = validate_src_llm_schema_constraints(SRC_ROOT, repo_root=REPO_ROOT)
    observed = {f.key for f in findings}
    stale = sorted(set(EXEMPT_UNCONSTRAINED_LLM_SITES) - observed)
    assert not stale, (
        f"Stale entries in EXEMPT_UNCONSTRAINED_LLM_SITES — remove resolved sites: {stale}"
    )


def test_schema_guard_synthetic_negative_controls(tmp_path: Path) -> None:
    """Planted unconstrained calls fail closed; closed/missing poam_ref and stale entries fail closed."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()

    # 1. Planted constrained sites pass with zero exemptions
    ok_file = src_dir / "constrained.py"
    ok_file.write_text(
        """
class Governed:
    def _prepare(self, s):
        return {"guided_json": s}

    def run(self):
        payload = self._prepare(object)
        return self.http.post("/v1/chat/completions", json=payload)

def build_agent():
    return chat_model("fast", model_kwargs={"extra_body": {"guided_json": {}}})

def call_sdk(c):
    return c.chat.completions.create(model="x", messages=[], response_format={"type": "json_schema"})
""",
        encoding="utf-8",
    )
    assert (
        validate_src_llm_schema_constraints(src_dir, repo_root=tmp_path, exemptions={})
        == []
    )

    # 2. Planted unconstrained call fails closed
    bad_file = src_dir / "rogue.py"
    bad_file.write_text(
        """
def rogue_chat(c):
    return c.chat.completions.create(model="x", messages=[{"role": "user", "content": "hi"}])
""",
        encoding="utf-8",
    )
    with pytest.raises(
        AssertionError, match="src/rogue.py.*rogue_chat.*completions\\.create"
    ):
        validate_src_llm_schema_constraints(src_dir, repo_root=tmp_path, exemptions={})

    # 3. Direct ChatOpenAI() bypass fails closed
    bad_file.write_text(
        """
def rogue_lc():
    return ChatOpenAI(model="x")
""",
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="src/rogue.py.*rogue_lc.*ChatOpenAI"):
        validate_src_llm_schema_constraints(src_dir, repo_root=tmp_path, exemptions={})

    # 4. Stale exemption detection works cleanly (mirroring test_poam_291_cbf_optout_guard)
    stale_exemptions = {
        ("src/nonexistent.py", "missing_fn", "chat_model"): UnconstrainedLlmExemption(
            permanence="temporary",
            poam_ref="POAM-2026-294",
            risk_class="advisor_interactive_prose",
            rationale="Synthetic stale exemption for negative control verification.",
        )
    }
    observed = {
        f.key
        for f in scan_file_for_unconstrained_llm_calls(ok_file, repo_root=tmp_path)
    }
    assert sorted(set(stale_exemptions) - observed) == [
        ("src/nonexistent.py", "missing_fn", "chat_model")
    ]

    # 5. Self-retiring temporary debt: CLOSED or absent poam_ref fails closed
    synthetic_poam = tmp_path / "POAM.md"
    synthetic_poam.write_text(
        """## Open Findings

| ID | Control | Issue | Severity | Target Closure |
|----|---------|-------|----------|----------------|
| POAM-2026-999 | CM-10 | Open synthetic finding | Moderate | 2026-12-31 |

## Closed Findings

| ID | Control | Description | Closed |
|----|---------|-------------|--------|
| POAM-2026-998 | CM-10 | Closed synthetic finding covered by tests/x.py | 2026-12-04 |

### POAM-2026-998: Closed synthetic finding

**Control:** CM-10
**Status:** Closed (2026-12-04) — covered by tests/x.py
""",
        encoding="utf-8",
    )
    valid_temp = {
        ("src/a.py", "fn", "chat_model"): UnconstrainedLlmExemption(
            permanence="temporary",
            poam_ref="POAM-2026-999",
            risk_class="advisor_interactive_prose",
            rationale="Valid temporary exemption pointing to an open POA&M row.",
        )
    }
    validate_exemption_poam_lifecycle(valid_temp, poam_path=synthetic_poam)

    closed_ref = {
        ("src/a.py", "fn", "chat_model"): UnconstrainedLlmExemption(
            permanence="temporary",
            poam_ref="POAM-2026-998",
            risk_class="advisor_interactive_prose",
            rationale="Stale exemption still pointing to a closed POA&M row.",
        )
    }
    with pytest.raises(AssertionError, match="closed 'POAM-2026-998'"):
        validate_exemption_poam_lifecycle(closed_ref, poam_path=synthetic_poam)

    missing_ref = {
        ("src/a.py", "fn", "chat_model"): UnconstrainedLlmExemption(
            permanence="temporary",
            poam_ref="POAM-2026-997",
            risk_class="advisor_interactive_prose",
            rationale="Exemption pointing to nonexistent POA&M row.",
        )
    }
    with pytest.raises(AssertionError, match="not an Open Findings row"):
        validate_exemption_poam_lifecycle(missing_ref, poam_path=synthetic_poam)

    permanent_abuse = {
        ("src/a.py", "fn", "chat_model"): UnconstrainedLlmExemption(
            permanence="permanent",
            poam_ref=None,
            risk_class="advisor_interactive_prose",
            rationale="Attempted permanent exemption for an application caller.",
        )
    }
    with pytest.raises(AssertionError, match="only shared_llm_factory"):
        validate_exemption_poam_lifecycle(permanent_abuse, poam_path=synthetic_poam)
