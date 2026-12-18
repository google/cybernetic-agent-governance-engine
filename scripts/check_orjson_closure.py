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
`POAM-2026-311`, expiring `2027-01-15`), `packages/cage-client/uv.lock`
`orjson==3.12.0` exposure (including `3.12.0`-only `PYSEC-2026-4404` /
`CVE-2026-111186`; open remediation `POAM-2026-321`), and bundled JS lockfile
advisories in `langgraph-api==0.16.9`'s `langgraph_api/js/yarn.lock`
(`GHSA-p4f5-76q4-ffq7` `vite@6.4.5`/`8.1.6`; `POAM-2026-316`) via:

1. `orjson` AND the entire LangGraph/LangSmith cluster
   (`langgraph-api`, `langgraph-checkpoint-redis`, `langgraph-sdk`, `langsmith`)
   are absent from the base install, every shipped production container
   closure (`src/gateway/Dockerfile`, `src/compliance_bridge/Dockerfile`,
   `src/integrations/inference_stub/Dockerfile`), AND the bare / `[http2]`
   closures of `packages/cage-client/uv.lock`.
2. In `packages/cage-client/uv.lock` across all extras (including optional
   `[langgraph]` / `[all]`), `langgraph-api` and `langgraph-checkpoint-redis`
   remain absent (no `langgraph_api/js/yarn.lock` surface enters the SDK),
   while `[langgraph]` by design resolves upstream `langgraph-sdk` and
   `langsmith` (plus transitive `orjson==3.12.0`, confined strictly to
   `langgraph-sdk` and `langsmith` as direct `orjson` parents).
3. Neither `src/` nor `packages/cage-client/src/` imports `orjson` directly,
   `src/governed_financial_advisor/` uses `GatewayCheckpointSaver` (`ormsgpack`)
   rather than `langgraph-checkpoint-redis`, `AgentState` holds zero `numpy`
   fields, and root `uv.lock` (`3.11.9`) is outside the `3.12.0`-`3.13.0`
   `CVE-2026-111186` / `NumpyF64Array::write` window - bounding `POAM-2026-311`
   CI/dev acceptance (`expires 2027-01-15`) to root `3.11.9` local-dev/opt-in
   tracing only, while published `cage-client[langgraph]` (`3.12.0`, where
   `langgraph-sdk`/`langsmith` invoke `orjson.dumps(..., OPT_SERIALIZE_NUMPY)`
   on adopter payloads) is tracked separately as open remediation in
   `POAM-2026-321` (not accepted as safe).
4. Upstream `orjson 3.13.0` (`2026-10-07`) shipped unfixed, maintainer
   engagement ceased after `2026-08-26`, and CERT/CC confirmed no patches were
   produced. Therefore `DEFAULT_SUPPRESSION_EXPIRY` (`2027-01-15`) is a hard
   re-decision / remediation deadline (failing closed inside required `Lint` on
   `2027-01-16`): workflow `pip-audit` (`--ignore-vuln` across BOTH root
   `uv.lock` and `packages/cage-client/uv.lock`) and `scripts/generate_sbom.py`
   `run_grype_scan()` fail closed on expiry, version drift (`3.11.9` /
   `3.12.0`), or any upstream fix.

If a dependency change pulls `orjson` or any member of the LangGraph/LangSmith
cluster into the base install, a production image closure, or `cage-client`
bare/`[http2]` (even without `orjson`), introduces a new direct `orjson`
dependent in either lockfile, pulls `langgraph-api` or
`langgraph-checkpoint-redis` into `packages/cage-client/uv.lock`, drifts or
omits `pip-audit` suppressions for either lockfile, or lets the suppression
pass `2027-01-15`, this gate fails closed.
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
UNPATCHED_CLIENT_SDK_ORJSON_VERSION = "3.12.0"
SUPPRESSED_ORJSON_VULNS = frozenset(
    {
        "PYSEC-2026-4405",
        "PYSEC-2026-4403",
        "PYSEC-2026-4406",
    }
)
CLIENT_SDK_ONLY_ORJSON_VULNS = frozenset({"PYSEC-2026-4404"})
CLIENT_SDK_SUPPRESSED_ORJSON_VULNS = (
    SUPPRESSED_ORJSON_VULNS | CLIENT_SDK_ONLY_ORJSON_VULNS
)
SUPPRESSED_ORJSON_CVES = frozenset(
    {
        "CVE-2026-120505",
        "CVE-2026-120506",
        "CVE-2026-111182",
        "CVE-2026-111189",
        "CVE-2026-111186",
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
CLIENT_SDK_EXCLUDED_PACKAGES = frozenset(
    {"langgraph-api", "langgraph-checkpoint-redis"}
)
CLIENT_SDK_ALLOWED_ORJSON_PARENTS = frozenset({"langgraph-sdk", "langsmith"})
SUPPRESSION_WORKFLOWS: tuple[str, ...] = (
    ".github/workflows/dependency-review.yml",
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
    client_locked_orjson: list[str] = []
    if client_lock_path.is_file():
        client_by_name = _load_lock(client_lock_path)
        client_locked_orjson = [
            str(pkg["version"]) for pkg in client_by_name.get("orjson", [])
        ]
        if CLIENT_SDK_PROJECT not in client_by_name:
            violations.append(
                f"packages/cage-client/uv.lock has no entry for {CLIENT_SDK_PROJECT}"
            )
        else:
            for client_extras in CLIENT_SDK_CLEAN_EXTRAS:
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
                    f"(forbidden bundled JS lockfile / cluster surface in {CLUSTER_FINDING})"
                )
        client_unexpected_parents = sorted(
            _orjson_direct_parents(client_by_name) - CLIENT_SDK_ALLOWED_ORJSON_PARENTS
        )
        for parent in client_unexpected_parents:
            violations.append(
                f"packages/cage-client/uv.lock: {parent} depends directly on orjson "
                f"outside allowlisted [langgraph] callers "
                f"{sorted(CLIENT_SDK_ALLOWED_ORJSON_PARENTS)}"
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
    client_suppressed_by_workflow: dict[str, set[str]] = {}
    for wf_path in workflow_files:
        rel_wf = wf_path.relative_to(root).as_posix()
        parsed = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        for script in _iter_run_scripts(parsed):
            code, comments = _strip_shell_comments(script)
            run_ids = {
                match.group(1).strip("'\"") for match in _IGNORE_VULN_RE.finditer(code)
            }
            scoped_ids = run_ids & CLIENT_SDK_SUPPRESSED_ORJSON_VULNS
            if not scoped_ids:
                continue
            is_client_step = "packages/cage-client" in code or "client-sdk" in code
            expected_finding = CLIENT_SDK_FINDING if is_client_step else GATE_FINDING
            expected_step_ids = (
                CLIENT_SDK_SUPPRESSED_ORJSON_VULNS
                if is_client_step
                else SUPPRESSED_ORJSON_VULNS
            )
            target_map = (
                client_suppressed_by_workflow
                if is_client_step
                else suppressed_by_workflow
            )
            target_map.setdefault(rel_wf, set()).update(scoped_ids)
            if scoped_ids != expected_step_ids:
                violations.append(
                    f"{rel_wf}: expected exact suppression set "
                    f"{sorted(expected_step_ids)}, got {sorted(scoped_ids)}"
                )
            comment_blob = "\n".join(comments)
            if expected_finding not in comment_blob:
                violations.append(
                    f"{rel_wf}: --ignore-vuln comment must cite {expected_finding}"
                )
            if expiry.isoformat() not in comment_blob:
                violations.append(
                    f"{rel_wf}: --ignore-vuln comment must record expiry {expiry.isoformat()}"
                )

    if suppressed_by_workflow or client_suppressed_by_workflow:
        days_remaining = (expiry - check_date).days
        if check_date > expiry:
            violations.append(
                f"orjson pip-audit suppression expired on {expiry.isoformat()} "
                f"(checked as-of {check_date.isoformat()}); remove orjson "
                f"or re-authorize {GATE_FINDING}/{CLIENT_SDK_FINDING}"
            )
        elif days_remaining <= warning_window_days:
            hard_stop = (expiry + timedelta(days=1)).isoformat()
            warnings.append(
                f"orjson pip-audit suppression ({GATE_FINDING}) expires in "
                f"{days_remaining} day(s) on {expiry.isoformat()} and will fail "
                f"closed on {hard_stop}; remove orjson or renew "
                f"{GATE_FINDING}/{CLIENT_SDK_FINDING}"
            )
        if suppressed_by_workflow and locked_orjson != [UNPATCHED_ORJSON_VERSION]:
            violations.append(
                f"stale orjson suppression in {sorted(suppressed_by_workflow)}: "
                f"uv.lock has orjson={locked_orjson or ['absent']} instead of "
                f"[{UNPATCHED_ORJSON_VERSION!r}]"
            )
        if client_lock_path.is_file() and client_locked_orjson != [
            UNPATCHED_CLIENT_SDK_ORJSON_VERSION
        ]:
            violations.append(
                "stale orjson suppression in "
                f"{sorted(suppressed_by_workflow | client_suppressed_by_workflow)}: "
                "packages/cage-client/uv.lock has orjson="
                f"{client_locked_orjson or ['absent']} instead of "
                f"[{UNPATCHED_CLIENT_SDK_ORJSON_VERSION!r}]"
            )
        for rel_wf, ids in sorted(suppressed_by_workflow.items()):
            if rel_wf not in SUPPRESSION_WORKFLOWS:
                violations.append(
                    f"{rel_wf}: unexpected workflow suppressing {sorted(ids)}"
                )
        for rel_wf, ids in sorted(client_suppressed_by_workflow.items()):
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
            if client_lock_path.is_file() and client_locked_orjson == [
                UNPATCHED_CLIENT_SDK_ORJSON_VERSION
            ]:
                client_actual = client_suppressed_by_workflow.get(expected_wf, set())
                if client_actual != CLIENT_SDK_SUPPRESSED_ORJSON_VULNS:
                    violations.append(
                        f"{expected_wf}: expected exact client-sdk suppression set "
                        f"{sorted(CLIENT_SDK_SUPPRESSED_ORJSON_VULNS)}, got "
                        f"{sorted(client_actual)}"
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
        f"✅ LangGraph/LangSmith & orjson closure gate ({GATE_FINDING}, {CLUSTER_FINDING}): "
        f"base install, all {len(PRODUCTION_IMAGE_DOCKERFILES)} production images, and "
        f"cage-client base/[http2] exclude {sorted(EXCLUDED_CLUSTER_PACKAGES)}; "
        f"cage-client[langgraph] excludes {sorted(CLIENT_SDK_EXCLUDED_PACKAGES)}; "
        f"suppression bounded through {DEFAULT_SUPPRESSION_EXPIRY.isoformat()}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
