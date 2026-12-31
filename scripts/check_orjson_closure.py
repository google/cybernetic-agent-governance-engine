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

"""Self-enforcing closure & expiry gate for the excluded LangGraph/LangSmith & `orjson` cluster (POAM-2026-311, POAM-2026-316, POAM-2026-321).

CAGE bounds unpatched `orjson==3.11.9` advisories (`PYSEC-2026-4405` /
`CVE-2026-111189`, `PYSEC-2026-4403` / `CVE-2026-111182`, `PYSEC-2026-4406` /
`CVE-2026-120506`, plus CERT/CC VU#691395 companion `CVE-2026-120505`;
`POAM-2026-311`, expiring `2027-01-15`), bundled JS lockfile advisories in
`langgraph-api==0.16.9`'s `langgraph_api/js/yarn.lock` (`GHSA-p4f5-76q4-ffq7`
`vite@6.4.5`/`8.1.6`; `POAM-2026-316`), and verifies `POAM-2026-321` closure
for `packages/cage-client` via:

1. `orjson` AND the entire LangGraph/LangSmith cluster
   (`langgraph-api`, `langgraph-checkpoint-redis`, `langgraph-sdk`, `langsmith`)
   are absent from the base install, every shipped production container
   closure (`src/gateway/Dockerfile`, `src/compliance_bridge/Dockerfile`,
   `src/integrations/inference_stub/Dockerfile`), AND ALL closures/packages of
   `packages/cage-client/uv.lock` (`0.7.0` retired `[langgraph]`/`[all]` extras).
2. Zero `orjson` suppressions are permitted for `packages/cage-client` across
   any GitHub workflow.
3. Neither `src/` nor `packages/cage-client/src/` imports `orjson` directly,
   `src/governed_financial_advisor/` uses `GatewayCheckpointSaver` (`ormsgpack`)
   rather than `langgraph-checkpoint-redis`, `AgentState` holds zero `numpy`
   fields, and root `uv.lock` (`3.11.9`) sits outside the `3.12.0`-`3.13.0`
   `CVE-2026-111186` / `NumpyF64Array::write` window - bounding `POAM-2026-311`
   CI/dev acceptance (`expires 2027-01-15`) to root `3.11.9` local-dev/opt-in
   tracing only.
4. Upstream `orjson 3.13.0` (`2026-10-07`) shipped unfixed, maintainer
   engagement ceased after `2026-08-26`, and CERT/CC confirmed no patches were
   produced. Therefore `DEFAULT_SUPPRESSION_EXPIRY` (`2027-01-15`) is a hard
   re-decision / remediation deadline (failing closed inside required `Lint` on
   `2027-01-16`): workflow `pip-audit` (`--ignore-vuln` on root `uv.lock`),
   `.trivyignore` (`exp:2027-01-15` for `sbom.yml` advisor/nemo legs), and
   `scripts/generate_sbom.py` `run_grype_scan()` fail closed on expiry, version
   drift (`3.11.9`), or any upstream fix.

If a dependency change pulls `orjson` or any member of the LangGraph/LangSmith
cluster into the base install, a production image closure, or
`packages/cage-client/uv.lock`, introduces a new direct `orjson` dependent in
either lockfile, adds a suppression to `packages/cage-client`, drifts or omits
root `uv.lock` `pip-audit` suppressions, or lets the suppression pass
`2027-01-15`, this gate fails closed.
"""

from __future__ import annotations

import argparse
import re
import shlex
import sys
from collections.abc import Iterable, Iterator
from collections.abc import Set as AbstractSet
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import tomllib
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.check_model_free_install import (  # noqa: E402
    _instructions,
    _load_lock,
    closure,
    dockerfile_extras,
    normalize,
)

GATE_FINDING = "POAM-2026-311"
CLUSTER_FINDING = "POAM-2026-316"
CLIENT_SDK_FINDING = "POAM-2026-321"
DEFAULT_SUPPRESSION_EXPIRY = date(2027, 1, 15)
DEFAULT_WARNING_WINDOW_DAYS = 14
UNPATCHED_ORJSON_VERSION = "3.11.9"
SUPPRESSED_ORJSON_VULNS = frozenset(
    {
        "PYSEC-2026-4405",
        "PYSEC-2026-4403",
        "PYSEC-2026-4406",
    }
)
FORBIDDEN_CLIENT_SDK_SUPPRESSIONS = SUPPRESSED_ORJSON_VULNS | frozenset(
    {"PYSEC-2026-4404"}
)
SUPPRESSED_ORJSON_CVES = frozenset(
    {
        "CVE-2026-120505",
        "CVE-2026-120506",
        "CVE-2026-111182",
        "CVE-2026-111189",
    }
)
TRIVYIGNORE_ORJSON_CVES = SUPPRESSED_ORJSON_CVES
# 3.12.0-3.13.0-only advisory; never permitted in root uv.lock (3.11.9) .trivyignore.
UNSCOPED_ORJSON_CVES = frozenset({"CVE-2026-111186"})
# Exact GHSA aliases emitted by Grype alongside SUPPRESSED_ORJSON_CVES
# (CVE-2026-120506, CVE-2026-111182, CVE-2026-111189; see POAM-2026-311).
SUPPRESSED_ORJSON_GHSAS = frozenset(
    {
        "GHSA-x24x-6cph-g679",
        "GHSA-8w9h-qcf8-jg86",
        "GHSA-xx49-6mph-j9xm",
    }
)
PRODUCTION_IMAGE_DOCKERFILES: tuple[str, ...] = (
    "src/gateway/Dockerfile",
    "src/compliance_bridge/Dockerfile",
    "src/integrations/inference_stub/Dockerfile",
)
ALLOWED_ORJSON_DIRECT_PARENTS = frozenset(
    {
        "langgraph-api",
        "langgraph-checkpoint-redis",
        "langgraph-sdk",
        "langsmith",
    }
)
EXCLUDED_CLUSTER_PACKAGES = frozenset({"orjson"}) | ALLOWED_ORJSON_DIRECT_PARENTS
CLIENT_SDK_PROJECT = "cage-client"
CLIENT_SDK_CLEAN_EXTRAS: tuple[tuple[str, ...], ...] = ((), ("http2",))
CLIENT_SDK_EXCLUDED_PACKAGES = EXCLUDED_CLUSTER_PACKAGES
SUPPRESSION_WORKFLOWS: tuple[str, ...] = (
    ".github/workflows/dependency-review.yml",
    ".github/workflows/security-scan-nightly.yml",
    ".github/workflows/security-scan.yml",
)

_FORBIDDEN_PIP_PACKAGES = EXCLUDED_CLUSTER_PACKAGES
_WORD_BREAKS = " \t\n;|&()<>"
_IGNORE_VULN_RE = re.compile(r"(?<![\w-])--ignore-vuln(?:=|[ \t]+)([^\s;|&()<>]+)")


def _dockerfile_pip_packages(dockerfile: str, forbidden: AbstractSet[str]) -> list[str]:
    """Return any package from ``forbidden`` installed directly via ``pip install``."""
    found: list[str] = []
    for line in _instructions(dockerfile):
        if not re.search(r"\bpip\s+install\b", line):
            continue
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            tokens = line.split()
        for token in tokens:
            if token.startswith("-") or "://" in token or "/" in token:
                continue
            requirement = re.split(r"[\[<>=!~;@ ]", token, maxsplit=1)[0]
            norm = normalize(requirement) if requirement else ""
            if norm in forbidden:
                found.append(norm)
    return found


def _iter_run_scripts(node: Any) -> Iterator[str]:
    """Yield every ``run`` string inside a parsed GitHub Actions workflow."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "run" and isinstance(value, str):
                yield value
            else:
                yield from _iter_run_scripts(value)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_run_scripts(item)


def _strip_shell_comments(script: str) -> tuple[str, list[str]]:
    """Separate bash code from unquoted ``#`` comments, joining line continuations."""
    code: list[str] = []
    comments: list[str] = []
    quote = ""
    i = 0
    while i < len(script):
        char = script[i]
        if char == "\\" and quote != "'" and i + 1 < len(script):
            escaped = script[i + 1]
            code.append(" " if escaped == "\n" else char + escaped)
            i += 2
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "#" and (i == 0 or script[i - 1] in _WORD_BREAKS):
            end = script.find("\n", i)
            end = len(script) if end == -1 else end
            comments.append(script[i + 1 : end])
            i = end
            continue
        code.append(char)
        i += 1
    return "".join(code), comments


def _orjson_direct_parents(by_name: dict[str, list[dict[str, Any]]]) -> set[str]:
    """Return normalized names of all locked packages depending directly on ``orjson``."""
    parents: set[str] = set()
    for pkg_list in by_name.values():
        for pkg in pkg_list:
            pkg_name = normalize(pkg["name"])
            dep_lists: list[list[dict[str, Any]]] = [
                list(pkg.get("dependencies", [])),
                *[list(v) for v in pkg.get("optional-dependencies", {}).values()],
                *[list(v) for v in pkg.get("dev-dependencies", {}).values()],
            ]
            for deps in dep_lists:
                if any(normalize(dep["name"]) == "orjson" for dep in deps):
                    parents.add(pkg_name)
                    break
    return parents


def evaluate(
    root: Path,
    *,
    as_of: date | None = None,
    expiry: date = DEFAULT_SUPPRESSION_EXPIRY,
    warning_window_days: int = DEFAULT_WARNING_WINDOW_DAYS,
) -> tuple[list[str], list[str]]:
    """Return ``(violations, warnings)`` for the ``POAM-2026-311`` invariants."""
    check_date = as_of or date.today()
    violations: list[str] = []
    warnings: list[str] = []

    pyproject_path = root / "pyproject.toml"
    lock_path = root / "uv.lock"
    project = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))["project"]
    project_name = normalize(project["name"])
    by_name = _load_lock(lock_path)
    if project_name not in by_name:
        return (
            [f"uv.lock has no entry for the project ({project_name}); run `uv lock`"],
            warnings,
        )

    declared_extras = {
        normalize(extra)
        for package in by_name[project_name]
        for extra in package.get("optional-dependencies", {})
    }

    def check_closure(label: str, extras: Iterable[str]) -> None:
        paths = closure(by_name, project_name, extras)
        for pkg in sorted(EXCLUDED_CLUSTER_PACKAGES):
            if pkg in paths:
                violations.append(
                    f"{label} resolves {pkg} via {' -> '.join(paths[pkg])}"
                )

    check_closure("base install", ())

    for rel_df in PRODUCTION_IMAGE_DOCKERFILES:
        df_path = root / rel_df
        df_text = df_path.read_text(encoding="utf-8")
        extras, problems = dockerfile_extras(df_text)
        violations += [f"{rel_df}: {problem}" for problem in problems]
        unknown = sorted(
            normalize(extra)
            for extra in extras
            if normalize(extra) not in declared_extras
        )
        violations += [
            f"{rel_df}: extra {extra!r} is not declared in uv.lock" for extra in unknown
        ]
        check_closure(
            f"{rel_df} (extras: {', '.join(sorted(extras)) or 'none'})", extras
        )
        for pkg in _dockerfile_pip_packages(df_text, _FORBIDDEN_PIP_PACKAGES):
            violations.append(f"{rel_df}: `pip install` names {pkg}")

    unexpected_parents = sorted(
        _orjson_direct_parents(by_name) - ALLOWED_ORJSON_DIRECT_PARENTS
    )
    for parent in unexpected_parents:
        violations.append(
            f"uv.lock: {parent} depends directly on orjson outside allowlisted "
            f"LangGraph/LangSmith callers {sorted(ALLOWED_ORJSON_DIRECT_PARENTS)}"
        )

    client_lock_path = root / "packages" / "cage-client" / "uv.lock"
    if client_lock_path.is_file():
        client_by_name = _load_lock(client_lock_path)
        if CLIENT_SDK_PROJECT not in client_by_name:
            violations.append(
                f"packages/cage-client/uv.lock has no entry for {CLIENT_SDK_PROJECT}"
            )
        else:
            client_declared_extras = {
                normalize(extra)
                for package in client_by_name[CLIENT_SDK_PROJECT]
                for extra in package.get("optional-dependencies", {})
            }
            extras_to_check = list(CLIENT_SDK_CLEAN_EXTRAS) + [
                (extra,)
                for extra in sorted(client_declared_extras)
                if (extra,) not in CLIENT_SDK_CLEAN_EXTRAS
            ]
            for client_extras in extras_to_check:
                extra_suffix = (
                    f"[{','.join(client_extras)}]" if client_extras else " base install"
                )
                client_paths = closure(
                    client_by_name, CLIENT_SDK_PROJECT, client_extras
                )
                for pkg in sorted(EXCLUDED_CLUSTER_PACKAGES):
                    if pkg in client_paths:
                        violations.append(
                            f"packages/cage-client{extra_suffix} resolves {pkg} via "
                            f"{' -> '.join(client_paths[pkg])}"
                        )
        for pkg in sorted(CLIENT_SDK_EXCLUDED_PACKAGES):
            if pkg in client_by_name:
                violations.append(
                    f"packages/cage-client/uv.lock resolves {pkg} "
                    f"(excluded under {CLIENT_SDK_FINDING}/{CLUSTER_FINDING})"
                )
        for parent in sorted(_orjson_direct_parents(client_by_name)):
            violations.append(
                f"packages/cage-client/uv.lock: {parent} depends directly on orjson "
                f"(forbidden after {CLIENT_SDK_FINDING})"
            )

    locked_orjson = [str(pkg["version"]) for pkg in by_name.get("orjson", [])]
    workflows_dir = root / ".github" / "workflows"
    workflow_files = sorted(
        [*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")]
    )
    if not workflow_files:
        violations.append(f"no workflow files found under {workflows_dir}")
        return violations, warnings

    suppressed_by_workflow: dict[str, set[str]] = {}
    for wf_path in workflow_files:
        rel_wf = wf_path.relative_to(root).as_posix()
        parsed = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        for script in _iter_run_scripts(parsed):
            code, comments = _strip_shell_comments(script)
            run_ids = {
                match.group(1).strip("'\"") for match in _IGNORE_VULN_RE.finditer(code)
            }
            scoped_ids = run_ids & FORBIDDEN_CLIENT_SDK_SUPPRESSIONS
            if not scoped_ids:
                continue
            is_client_step = "packages/cage-client" in code or "client-sdk" in code
            if is_client_step:
                violations.append(
                    f"{rel_wf}: stale client-sdk orjson suppression(s) {sorted(scoped_ids)}; "
                    f"packages/cage-client resolves zero orjson ({CLIENT_SDK_FINDING})"
                )
                continue
            suppressed_by_workflow.setdefault(rel_wf, set()).update(scoped_ids)
            if scoped_ids != SUPPRESSED_ORJSON_VULNS:
                violations.append(
                    f"{rel_wf}: expected exact suppression set "
                    f"{sorted(SUPPRESSED_ORJSON_VULNS)}, got {sorted(scoped_ids)}"
                )
            comment_blob = "\n".join(comments)
            if GATE_FINDING not in comment_blob:
                violations.append(
                    f"{rel_wf}: --ignore-vuln comment must cite {GATE_FINDING}"
                )
            if expiry.isoformat() not in comment_blob:
                violations.append(
                    f"{rel_wf}: --ignore-vuln comment must record expiry {expiry.isoformat()}"
                )

    if suppressed_by_workflow:
        days_remaining = (expiry - check_date).days
        if check_date > expiry:
            violations.append(
                f"orjson pip-audit suppression expired on {expiry.isoformat()} "
                f"(checked as-of {check_date.isoformat()}); remove orjson "
                f"or re-authorize {GATE_FINDING}"
            )
        elif days_remaining <= warning_window_days:
            hard_stop = (expiry + timedelta(days=1)).isoformat()
            warnings.append(
                f"orjson pip-audit suppression ({GATE_FINDING}) expires in "
                f"{days_remaining} day(s) on {expiry.isoformat()} and will fail "
                f"closed on {hard_stop}; remove orjson or renew {GATE_FINDING}"
            )
        if locked_orjson != [UNPATCHED_ORJSON_VERSION]:
            violations.append(
                f"stale orjson suppression in {sorted(suppressed_by_workflow)}: "
                f"uv.lock has orjson={locked_orjson or ['absent']} instead of "
                f"[{UNPATCHED_ORJSON_VERSION!r}]"
            )
        for rel_wf, ids in sorted(suppressed_by_workflow.items()):
            if rel_wf not in SUPPRESSION_WORKFLOWS:
                violations.append(
                    f"{rel_wf}: unexpected workflow suppressing {sorted(ids)}"
                )
        for expected_wf in SUPPRESSION_WORKFLOWS:
            actual = suppressed_by_workflow.get(expected_wf, set())
            if actual != SUPPRESSED_ORJSON_VULNS:
                violations.append(
                    f"{expected_wf}: expected exact suppression set "
                    f"{sorted(SUPPRESSED_ORJSON_VULNS)}, got {sorted(actual)}"
                )

    trivyignore_path = root / ".trivyignore"
    if trivyignore_path.is_file():
        trivy_lines = trivyignore_path.read_text(encoding="utf-8").splitlines()
        trivy_comments = "\n".join(
            line for line in trivy_lines if line.strip().startswith("#")
        )
        trivy_orjson: dict[str, list[str]] = {}
        for raw_line in trivy_lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            tokens = stripped.split("#", 1)[0].split()
            if not tokens:
                continue
            vuln_id = tokens[0]
            if vuln_id in (SUPPRESSED_ORJSON_CVES | UNSCOPED_ORJSON_CVES):
                trivy_orjson[vuln_id] = tokens[1:]
        if trivy_orjson:
            expected_exp = f"exp:{expiry.isoformat()}"
            for vuln_id, trivy_extras in sorted(trivy_orjson.items()):
                if vuln_id not in TRIVYIGNORE_ORJSON_CVES:
                    violations.append(
                        f".trivyignore: unexpected orjson suppression {vuln_id}; "
                        f"expected subset of {sorted(TRIVYIGNORE_ORJSON_CVES)}"
                    )
                if expected_exp not in trivy_extras:
                    violations.append(
                        f".trivyignore: {vuln_id} must carry exact expiry {expected_exp}"
                    )
            if GATE_FINDING not in trivy_comments:
                violations.append(f".trivyignore: comment must cite {GATE_FINDING}")
            if expiry.isoformat() not in trivy_comments:
                violations.append(
                    f".trivyignore: comment must record expiry {expiry.isoformat()}"
                )
            days_remaining = (expiry - check_date).days
            if check_date > expiry:
                violations.append(
                    f"orjson .trivyignore suppression expired on {expiry.isoformat()} "
                    f"(checked as-of {check_date.isoformat()}); remove orjson "
                    f"or re-authorize {GATE_FINDING}"
                )
            elif days_remaining <= warning_window_days and not suppressed_by_workflow:
                hard_stop = (expiry + timedelta(days=1)).isoformat()
                warnings.append(
                    f"orjson .trivyignore suppression ({GATE_FINDING}) expires in "
                    f"{days_remaining} day(s) on {expiry.isoformat()} and will fail "
                    f"closed on {hard_stop}; remove orjson or renew {GATE_FINDING}"
                )
            if locked_orjson != [UNPATCHED_ORJSON_VERSION]:
                violations.append(
                    f"stale orjson suppression in .trivyignore: "
                    f"uv.lock has orjson={locked_orjson or ['absent']} instead of "
                    f"[{UNPATCHED_ORJSON_VERSION!r}]"
                )

    return violations, warnings


def check(
    root: Path,
    *,
    as_of: date | None = None,
    expiry: date = DEFAULT_SUPPRESSION_EXPIRY,
    warning_window_days: int = DEFAULT_WARNING_WINDOW_DAYS,
) -> list[str]:
    """Return every violation of the ``POAM-2026-311`` invariants."""
    violations, _ = evaluate(
        root,
        as_of=as_of,
        expiry=expiry,
        warning_window_days=warning_window_days,
    )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument(
        "--as-of",
        type=date.fromisoformat,
        default=None,
        help="Override current date (YYYY-MM-DD) for deterministic expiry checks.",
    )
    args = parser.parse_args(argv)
    violations, warnings = evaluate(args.root, as_of=args.as_of)
    for warning in warnings:
        print(f"::warning title={GATE_FINDING} orjson suppression expiring::{warning}")
        print(f"⚠️  {warning}")
    if violations:
        print(
            f"❌ LangGraph/LangSmith & orjson closure gate failed "
            f"({GATE_FINDING}, {CLUSTER_FINDING}):"
        )
        for violation in violations:
            print(f"   • {violation}")
        return 1
    print(
        f"✅ LangGraph/LangSmith & orjson closure gate ({GATE_FINDING}, {CLUSTER_FINDING}, {CLIENT_SDK_FINDING}): "
        f"base install, all {len(PRODUCTION_IMAGE_DOCKERFILES)} production images, and "
        f"packages/cage-client/uv.lock exclude all {sorted(EXCLUDED_CLUSTER_PACKAGES)}; "
        f"root uv.lock 3.11.9 suppression bounded through {DEFAULT_SUPPRESSION_EXPIRY.isoformat()}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
