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

"""Bijective AST/script guard for POAM-2026-257 dynamic command & encoding assembly.

Enforces ``none without an annotated exemption`` across ``src/``, ``scripts/``,
``packages/**/src/``, and ``infra/*.sh`` for:

1. ``shell=True`` subprocess execution (``shell_true``).
2. ``os.system`` / ``os.popen`` / ``pty.spawn`` shell calls (``os_shell``).
3. Bare Python ``eval(...)`` / ``exec(...)`` built-in calls (``py_eval_exec``).
4. Inline encoding-wrapper command execution such as ``CAGE_PROBE_SCRIPT_B64``
   ``base64.b64decode`` + ``exec(compile(...))`` (``encoding_wrapper_exec``).
5. Dynamic non-constant ``-c`` inline Python strings constructed via f-strings,
   ``%``, ``+``, or ``.format()`` inside command lists (``dynamic_inline_python``).
6. Shell script ``eval`` (``shell_eval``), ``printf -v`` / ``printf`` command
   assembly (``printf_cmd_assembly``), ``bash -c`` / ``sh -c`` variable
   interpolation (``dynamic_shell_c``), and ``base64 -d`` / ``xxd`` piped into a
   shell or guarded CLI sink (``encoding_wrapper_pipe``).

Both unexempted new instances AND stale entries in
:data:`EXEMPT_DYNAMIC_COMMAND_ASSEMBLY` fail CI.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
POAM_DOC_PATH = REPO_ROOT / "docs" / "POAM.md"

_POAM_ID_RE = re.compile(r"^POAM-\d{4}-\d+$")

VALID_PATTERN_CLASSES = frozenset(
    {
        "shell_true",
        "os_shell",
        "py_eval_exec",
        "encoding_wrapper_exec",
        "dynamic_inline_python",
        "shell_eval",
        "printf_cmd_assembly",
        "dynamic_shell_c",
        "encoding_wrapper_pipe",
    }
)


@dataclass(frozen=True)
class DynamicAssemblyExemption:
    """Annotated exemption pinning a legitimate dynamic-assembly site."""

    permanence: Literal["permanent", "temporary"]
    poam_ref: str | None
    pattern_class: str
    rationale: str


# Exact bijection against all dynamic command/encoding assembly sites in
# src/, scripts/, packages/**/src/, and infra/*.sh.
# Key format: (relative_path, enclosing_symbol, pattern_class).
EXEMPT_DYNAMIC_COMMAND_ASSEMBLY: dict[
    tuple[str, str, str], DynamicAssemblyExemption
] = {
    (
        "scripts/verify_sc4_ac3_live.py",
        "_build_job_manifest",
        "encoding_wrapper_exec",
    ): DynamicAssemblyExemption(
        permanence="permanent",
        poam_ref=None,
        pattern_class="encoding_wrapper_exec",
        rationale=(
            "Encodes verify_sc4_ac3_live.py into CAGE_PROBE_SCRIPT_B64 and decodes via "
            "base64.b64decode + exec(compile(...)) inside the ephemeral cage-advisor-sa Job "
            "container so cage-live-verifier satisfies ValidatingAdmissionPolicy "
            "cage-live-verifier-workload-scope without mutating ad-hoc ConfigMaps (POAM-2026-265/#1080)."
        ),
    ),
    (
        "scripts/read_worm_chain_anchor.py",
        "fetch_verify_report_kubectl",
        "dynamic_inline_python",
    ): DynamicAssemblyExemption(
        permanence="permanent",
        poam_ref=None,
        pattern_class="dynamic_inline_python",
        rationale=(
            "Formats validated integer timeout_s into an inline python3 -c urllib probe "
            "inside kubectl exec to read /v1/evidence/verify from deploy/compliance-bridge."
        ),
    ),
    (
        "scripts/staging_lifecycle.sh",
        "_pre_worm_exp",
        "shell_eval",
    ): DynamicAssemblyExemption(
        permanence="permanent",
        poam_ref=None,
        pattern_class="shell_eval",
        rationale=(
            "Evaluates export assignments emitted by scripts/read_worm_chain_anchor.py --format=export "
            "to populate TF_VAR_* staging WORM chain anchor variables in caller shell."
        ),
    ),
    (
        "scripts/deploy_bg.sh",
        "launch_background",
        "printf_cmd_assembly",
    ): DynamicAssemblyExemption(
        permanence="permanent",
        poam_ref=None,
        pattern_class="printf_cmd_assembly",
        rationale=(
            "Uses printf -v quoted_args '%q ' to shell-escape forwarding CLI flags before "
            "launching detached background deployment wrapper."
        ),
    ),
    (
        "scripts/deploy_bg.sh",
        "launch_background",
        "dynamic_shell_c",
    ): DynamicAssemblyExemption(
        permanence="permanent",
        poam_ref=None,
        pattern_class="dynamic_shell_c",
        rationale=(
            "Uses nohup bash -c with shell-escaped inner_cmd and REPO_ROOT to run detached "
            "staging deploy/build in a background subshell."
        ),
    ),
    (
        "scripts/port_forward.sh",
        "start_pf",
        "dynamic_shell_c",
    ): DynamicAssemblyExemption(
        permanence="permanent",
        poam_ref=None,
        pattern_class="dynamic_shell_c",
        rationale=(
            "Uses nohup bash -c inside start_pf() with validated NS/svc/port arguments to "
            "maintain a self-reconnecting kubectl port-forward supervision loop."
        ),
    ),
}

_SHELL_FUNC_DEF_RE = re.compile(
    r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{"
)
_SHELL_EVAL_LINE_RE = re.compile(r"(?:^|[;&|]\s*|\s)eval\s+")
_SHELL_PRINTF_V_RE = re.compile(r"\bprintf\s+-v\b")
_SHELL_DYNAMIC_C_RE = re.compile(r"\b(?:bash|sh|zsh|dash|ksh)\s+-c\s+")
_SHELL_ENCODING_PIPE_RE = re.compile(
    r"(?:\bbase64\s+(?:-[^\n]*d|--decode)\b|\bxxd\s+-r\b)[^\n]*\|\s*(?:sh|bash|zsh|dash|ksh|eval|xargs|git|gh|kubectl|gcloud|terraform)\b"
)


def _iter_python_files(repo_root: Path) -> Iterable[Path]:
    for root_name in ("src", "scripts"):
        root = repo_root / root_name
        if root.exists():
            for p in sorted(root.rglob("*.py")):
                if "__pycache__" not in p.parts:
                    yield p
    pkg_dir = repo_root / "packages"
    if pkg_dir.exists():
        for src_sub in sorted(pkg_dir.glob("*/src")):
            for p in sorted(src_sub.rglob("*.py")):
                if "__pycache__" not in p.parts:
                    yield p


def _iter_shell_files(repo_root: Path) -> Iterable[Path]:
    scripts_dir = repo_root / "scripts"
    if scripts_dir.exists():
        for p in sorted(scripts_dir.rglob("*.sh")):
            yield p
    infra_dir = repo_root / "infra"
    if infra_dir.exists():
        for p in sorted(infra_dir.glob("*.sh")):
            yield p


def _enclosing_qualnames(tree: ast.AST) -> dict[int, str]:
    """Map AST node id -> nearest enclosing function/method qualname."""
    node_owner: dict[int, str] = {}

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.stack: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def generic_visit(self, node: ast.AST) -> None:
            owner = ".".join(self.stack) if self.stack else "<module>"
            node_owner[id(node)] = owner
            super().generic_visit(node)

    _Visitor().visit(tree)
    return node_owner


def _is_dynamic_expr(node: ast.AST, const_vars: dict[str, ast.AST]) -> bool:
    """Return True if *node* dynamically formats/concatenates a command string."""
    if isinstance(node, ast.Name) and node.id in const_vars:
        node = const_vars[node.id]
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            return True
    return False


def scan_python_file(path: Path, rel_path: str) -> set[tuple[str, str, str]]:
    """Scan one Python file for POAM-2026-257 dynamic command/encoding assembly."""
    text = path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(text, filename=str(path))
    owners = _enclosing_qualnames(tree)
    findings: set[tuple[str, str, str]] = set()

    # Track local variable assignments within functions to inspect `-c <var>` idioms.
    assigned_exprs: dict[tuple[str, str], ast.AST] = {}

    class _AssignCollector(ast.NodeVisitor):
        def __init__(self) -> None:
            self.fn = "<module>"

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            prev = self.fn
            self.fn = node.name
            self.generic_visit(node)
            self.fn = prev

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            prev = self.fn
            self.fn = node.name
            self.generic_visit(node)
            self.fn = prev

        def visit_Assign(self, node: ast.Assign) -> None:
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigned_exprs[(self.fn, tgt.id)] = node.value
            self.generic_visit(node)

    _AssignCollector().visit(tree)

    for node in ast.walk(tree):
        owner = owners.get(id(node), "<module>")
        fn_short = owner.rsplit(".", 1)[-1]
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                findings.add((rel_path, owner, "py_eval_exec"))
            if isinstance(node.func, ast.Attribute) and isinstance(
                node.func.value, ast.Name
            ):
                if (
                    node.func.value.id == "os" and node.func.attr in ("system", "popen")
                ) or (node.func.value.id == "pty" and node.func.attr == "spawn"):
                    findings.add((rel_path, owner, "os_shell"))
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    findings.add((rel_path, owner, "shell_true"))

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            v = node.value
            if ("b64decode" in v or "urlsafe_b64decode" in v) and (
                "exec(" in v or "eval(" in v
            ):
                findings.add((rel_path, owner, "encoding_wrapper_exec"))

        if isinstance(node, (ast.List, ast.Tuple)):
            elts = node.elts
            for idx, elt in enumerate(elts[:-1]):
                if (
                    isinstance(elt, ast.Constant)
                    and elt.value == "-c"
                    and idx + 1 < len(elts)
                ):
                    # Check if preceding element looks like python/bash/sh rather than `-c <container>`
                    prev_text = ""
                    if idx >= 1:
                        prev_elt = elts[idx - 1]
                        if isinstance(prev_elt, ast.Constant):
                            prev_text = str(prev_elt.value)
                        else:
                            prev_text = ast.get_source_segment(text, prev_elt) or ""
                    if (
                        any(
                            tok in prev_text.lower()
                            for tok in ("python", "bash", "sh", "self.python")
                        )
                        or idx == 0
                    ):
                        local_map = {
                            k[1]: val
                            for k, val in assigned_exprs.items()
                            if k[0] == fn_short
                        }
                        if _is_dynamic_expr(elts[idx + 1], local_map):
                            findings.add((rel_path, owner, "dynamic_inline_python"))

    return findings


def _extract_quoted_after_c(
    lines: list[str], start_idx: int, col: int
) -> tuple[str | None, str]:
    """Return (quote_char, body_text) for the quoted argument right after `sh/bash -c`."""
    rest = lines[start_idx][col:]
    tail_text = "\n".join(
        [rest, *lines[start_idx + 1 : min(len(lines), start_idx + 25)]]
    )
    stripped = tail_text.lstrip()
    if not stripped:
        return None, ""
    q = stripped[0]
    if q not in ('"', "'"):
        # Unquoted token up to first whitespace
        return "", stripped.split(None, 1)[0]
    buf: list[str] = []
    escaped = False
    for ch in stripped[1:]:
        if q == '"' and escaped:
            buf.append(ch)
            escaped = False
            continue
        if q == '"' and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == q:
            return q, "".join(buf)
        buf.append(ch)
    return q, "".join(buf)


def scan_shell_file(path: Path, rel_path: str) -> set[tuple[str, str, str]]:
    """Scan one shell script for eval, printf-v, dynamic bash/sh -c, and encoding pipes."""
    findings: set[tuple[str, str, str]] = set()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    current_func = "<module>"
    for lineno, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        m_fn = _SHELL_FUNC_DEF_RE.match(line)
        if m_fn:
            current_func = m_fn.group(1)

        symbol = current_func
        if rel_path == "scripts/staging_lifecycle.sh" and "_pre_worm_exp" in line:
            symbol = "_pre_worm_exp"

        if _SHELL_EVAL_LINE_RE.search(line):
            findings.add((rel_path, symbol, "shell_eval"))
        if _SHELL_PRINTF_V_RE.search(line):
            findings.add((rel_path, symbol, "printf_cmd_assembly"))
        if _SHELL_ENCODING_PIPE_RE.search(line):
            findings.add((rel_path, symbol, "encoding_wrapper_pipe"))

        m_c = _SHELL_DYNAMIC_C_RE.search(line)
        if m_c:
            q, body = _extract_quoted_after_c(lines, lineno - 1, m_c.end())
            if q != "'" and ("$" in body or "`" in body):
                findings.add((rel_path, symbol, "dynamic_shell_c"))

    return findings


def collect_repo_dynamic_assembly_sites(
    repo_root: Path = REPO_ROOT,
) -> set[tuple[str, str, str]]:
    """Scan Python and shell targets across *repo_root*."""
    found: set[tuple[str, str, str]] = set()
    for p in _iter_python_files(repo_root):
        found |= scan_python_file(p, p.relative_to(repo_root).as_posix())
    for p in _iter_shell_files(repo_root):
        found |= scan_shell_file(p, p.relative_to(repo_root).as_posix())
    return found


def assert_bijection(
    found: set[tuple[str, str, str]],
    exemptions: dict[tuple[str, str, str], DynamicAssemblyExemption],
) -> None:
    """Assert exact set equality between *found* and *exemptions*."""
    unexempted = sorted(found - exemptions.keys())
    stale = sorted(exemptions.keys() - found)
    problems: list[str] = []
    if unexempted:
        lines = "\n  ".join(f"{p}:{s} [{k}]" for p, s, k in unexempted)
        problems.append(
            "Unexempted dynamic command/encoding assembly sites detected (POAM-2026-257):\n"
            f"  {lines}"
        )
    if stale:
        lines = "\n  ".join(f"{p}:{s} [{k}]" for p, s, k in stale)
        problems.append(
            "Stale EXEMPT_DYNAMIC_COMMAND_ASSEMBLY entries (remove from bijection table):\n"
            f"  {lines}"
        )
    if problems:
        raise AssertionError("\n\n".join(problems))


def test_dynamic_command_assembly_bijection() -> None:
    """All dynamic command/encoding assembly sites match EXEMPT_DYNAMIC_COMMAND_ASSEMBLY."""
    found = collect_repo_dynamic_assembly_sites(REPO_ROOT)
    assert_bijection(found, EXEMPT_DYNAMIC_COMMAND_ASSEMBLY)


def test_exemption_metadata_and_lifecycle_valid() -> None:
    """Every exemption has valid pattern_class, rationale, and permanence/poam_ref contract."""
    poam_text = (
        POAM_DOC_PATH.read_text(encoding="utf-8") if POAM_DOC_PATH.exists() else ""
    )
    for key, ex in EXEMPT_DYNAMIC_COMMAND_ASSEMBLY.items():
        rel_path, _, kind = key
        assert kind == ex.pattern_class
        assert ex.pattern_class in VALID_PATTERN_CLASSES
        assert (REPO_ROOT / rel_path).exists(), f"Missing target file {rel_path}"
        assert ex.rationale.strip(), f"Empty rationale for {key}"
        if ex.permanence == "permanent":
            assert ex.poam_ref is None
        else:
            assert ex.poam_ref and _POAM_ID_RE.match(ex.poam_ref)
            assert ex.poam_ref in poam_text


def test_planted_defects_fail_bijection(tmp_path: Path) -> None:
    """Planted dynamic-assembly defects and stale exemptions fail closed."""
    (tmp_path / "src").mkdir()
    (tmp_path / "scripts").mkdir()

    # 1. Unexempted encoding wrapper (like CAGE_PROBE_SCRIPT_B64 without exemption)
    bad_py = tmp_path / "scripts" / "evil_b64.py"
    bad_py.write_text(
        "def run():\n"
        "    return ['/app/.venv/bin/python', '-c', "
        "\"import base64,os; exec(compile(base64.b64decode(os.environ['PAYLOAD_B64']),'x','exec'))\"]\n",
        encoding="utf-8",
    )
    found_b64 = collect_repo_dynamic_assembly_sites(tmp_path)
    assert ("scripts/evil_b64.py", "run", "encoding_wrapper_exec") in found_b64
    with pytest.raises(
        AssertionError, match="Unexempted dynamic command/encoding assembly"
    ):
        assert_bijection(found_b64, {})

    # 2. shell=True + bare eval + dynamic f-string -c
    bad_py.write_text(
        "import subprocess\n"
        "def f(x):\n"
        "    cmd = f'print({x})'\n"
        "    subprocess.run(['python3', '-c', cmd], shell=True)\n"
        "    return eval('1+1')\n",
        encoding="utf-8",
    )
    found_multi = collect_repo_dynamic_assembly_sites(tmp_path)
    assert ("scripts/evil_b64.py", "f", "shell_true") in found_multi
    assert ("scripts/evil_b64.py", "f", "py_eval_exec") in found_multi
    assert ("scripts/evil_b64.py", "f", "dynamic_inline_python") in found_multi

    # 3. Shell eval, printf -v, dynamic bash -c, and base64 -d | bash
    bad_sh = tmp_path / "scripts" / "evil.sh"
    bad_sh.write_text(
        "#!/usr/bin/env bash\n"
        "run_it() {\n"
        "  printf -v q '%q ' \"$@\"\n"
        '  eval "$q"\n'
        '  bash -c "echo $q"\n'
        "  echo ZWNobyBoaQo= | base64 -d | bash\n"
        "}\n",
        encoding="utf-8",
    )
    found_sh = collect_repo_dynamic_assembly_sites(tmp_path)
    assert ("scripts/evil.sh", "run_it", "printf_cmd_assembly") in found_sh
    assert ("scripts/evil.sh", "run_it", "shell_eval") in found_sh
    assert ("scripts/evil.sh", "run_it", "dynamic_shell_c") in found_sh
    assert ("scripts/evil.sh", "run_it", "encoding_wrapper_pipe") in found_sh

    # 4. Stale exemption fails closed even when repo is clean
    bad_py.unlink()
    bad_sh.unlink()
    with pytest.raises(AssertionError, match="Stale EXEMPT_DYNAMIC_COMMAND_ASSEMBLY"):
        assert_bijection(
            collect_repo_dynamic_assembly_sites(tmp_path),
            EXEMPT_DYNAMIC_COMMAND_ASSEMBLY,
        )

    # 5. Clean static script and secret base64 decode without sink pass silently
    clean_sh = tmp_path / "scripts" / "clean.sh"
    clean_sh.write_text(
        "#!/usr/bin/env bash\n"
        "val=$(kubectl get secret s -o jsonpath='{.data.k}' | base64 -d)\n"
        "sh -c 'test -f /tmp/ok'\n",
        encoding="utf-8",
    )
    clean_py = tmp_path / "scripts" / "clean.py"
    clean_py.write_text(
        "import subprocess\n"
        "def ok():\n"
        "    subprocess.run(['python3', '-c', 'print(1)'], check=True)\n",
        encoding="utf-8",
    )
    assert collect_repo_dynamic_assembly_sites(tmp_path) == set()
