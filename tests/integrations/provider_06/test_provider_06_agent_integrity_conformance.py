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

from __future__ import annotations

import configparser
import hashlib
import json
import multiprocessing
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.integrations.provider_06.support.provider_06_agent_integrity_cli import (
    ARTIFACT_PATH,
    FIXTURE_ROOT,
    PROSE_PATH,
    PROTECTED_PATHS,
    REPO_ROOT,
    load_protected_baseline,
    run_bounded_process,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

# Node.js / ``npm ci`` conformance tests live in
# ``test_provider_06_agent_integrity_conformance_live.py`` (``@pytest.mark.toolchain_integration``).


def test_fixture_envelopes_exclude_cage_action_keys() -> None:
    forbidden = {"amount", "symbol", "magnitude", "context"}

    def visit(value: object) -> None:
        if isinstance(value, dict):
            assert forbidden.isdisjoint(value)
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    for path in sorted(FIXTURE_ROOT.glob("request-*.json")):
        visit(json.loads(path.read_text(encoding="utf-8"))["envelope"])


UPSTREAM_BASE_COMMIT = load_protected_baseline().upstream_base_commit


def _ensure_upstream_base_commit() -> None:
    try:
        subprocess.run(
            ["git", "cat-file", "-e", UPSTREAM_BASE_COMMIT],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError:
        pytest.skip(f"Base commit {UPSTREAM_BASE_COMMIT} not available (shallow clone)")


def test_protected_runtime_and_schema_files_match_pinned_baseline() -> None:
    """Protected bytes must equal the reviewed pin; needs no git history."""
    baseline = load_protected_baseline()
    assert set(baseline.protected_files) == set(PROTECTED_PATHS)
    for relative in PROTECTED_PATHS:
        assert re.fullmatch(r"[0-9a-f]{64}", baseline.protected_files[relative])
        actual = hashlib.sha256((REPO_ROOT / relative).read_bytes()).hexdigest()
        assert actual == baseline.protected_files[relative], (
            f"{relative} differs from protected_baseline.json; a change to a "
            "protected file requires an explicit, reviewed re-pin"
        )


def test_pinned_baseline_divergence_from_upstream_is_declared() -> None:
    """Every pinned file differing from the upstream base must be in a re-pin."""
    baseline = load_protected_baseline()
    assert re.fullmatch(r"[0-9a-f]{40}", baseline.upstream_base_commit)
    assert baseline.repinned_paths <= set(PROTECTED_PATHS)
    _ensure_upstream_base_commit()
    for relative in PROTECTED_PATHS:
        upstream = subprocess.run(
            ["git", "show", f"{UPSTREAM_BASE_COMMIT}:{relative}"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
        ).stdout
        if relative not in baseline.repinned_paths:
            assert (REPO_ROOT / relative).read_bytes() == upstream, (
                f"{relative} diverges from the upstream base without a declared re-pin"
            )


def _assert_no_provider_domain_registration(config_path: Path) -> None:
    """Inspect domain entry points, not unrelated references such as mypy modules."""
    text = config_path.read_text(encoding="utf-8")
    registrations: list[object] = []
    if config_path.name == "pyproject.toml":
        try:
            import tomllib
        except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
            import tomli as tomllib  # type: ignore[no-redef]

        document = tomllib.loads(text)
        project = document.get("project", {})
        assert "entry-points" not in project.get("dynamic", []), (
            "Cannot inspect dynamically supplied domain entry points"
        )
        registrations.append(project.get("entry-points", {}).get("cage.plugins", {}))
        poetry = document.get("tool", {}).get("poetry", {})
        registrations.append(poetry.get("plugins", {}).get("cage.plugins", {}))
    elif config_path.name == "setup.cfg":
        configuration = configparser.ConfigParser(interpolation=None)
        configuration.optionxform = str
        configuration.read_string(text)
        if configuration.has_section("options.entry_points"):
            registrations.append(
                configuration.get("options.entry_points", "cage.plugins", fallback="")
            )
    else:
        # setup.py is executable: retain its existing conservative text guard.
        # Do not execute packaging code merely to discover a registration.
        registrations.append(text)

    for registration in registrations:
        declaration = json.dumps(registration, ensure_ascii=False)
        for forbidden in ("provider_06", "agent_integrity"):
            assert forbidden not in declaration, (
                f"{config_path.name} contains a prohibited domain registration"
            )


@pytest.mark.parametrize(
    ("name", "content"),
    [
        (
            "pyproject.toml",
            '[project.entry-points."cage.plugins"]\n'
            'finance = "cage_finance.plugin:FinanceCagePlugin"\n'
            "[[tool.mypy.overrides]]\n"
            'module = "src.integrations.provider_06.adapter"\n'
            'disable_error_code = ["arg-type"]\n',
        ),
        (
            "setup.cfg",
            "[metadata]\ndescription = provider_06 and agent_integrity adapters\n"
            "[options.entry_points]\ncage.plugins =\n"
            "    finance = cage_finance.plugin:FinanceCagePlugin\n",
        ),
        (
            "setup.py",
            'setup(entry_points={"cage.plugins": '
            '["finance = cage_finance.plugin:FinanceCagePlugin"]})\n',
        ),
    ],
)
def test_domain_registration_guard_allows_nonregistration_references(
    tmp_path: Path, name: str, content: str
) -> None:
    config = tmp_path / name
    config.write_text(content, encoding="utf-8")
    _assert_no_provider_domain_registration(config)


@pytest.mark.parametrize(
    ("name", "content"),
    [
        (
            "pyproject.toml",
            '[project.entry-points."cage.plugins"]\n'
            'innocent = "src.integrations.provider_06.adapter:Plugin"\n',
        ),
        (
            "pyproject.toml",
            '[project.entry-points."cage.plugins"]\n'
            'provider_06 = "cage_finance.plugin:FinanceCagePlugin"\n',
        ),
        (
            "pyproject.toml",
            '[project.entry-points."cage.plugins"]\n'
            'innocent = "agent_integrity.plugin:Plugin"\n',
        ),
        (
            "pyproject.toml",
            '[tool.poetry.plugins."cage.plugins"]\n'
            'innocent = "src.integrations.provider_06.adapter:Plugin"\n',
        ),
        (
            "setup.cfg",
            "[options.entry_points]\ncage.plugins =\n"
            "    innocent = src.integrations.provider_06.adapter:Plugin\n",
        ),
        (
            "setup.cfg",
            "[options.entry_points]\ncage.plugins =\n"
            "    agent_integrity = cage_finance.plugin:FinanceCagePlugin\n",
        ),
        (
            "setup.py",
            'setup(entry_points={"cage.plugins": '
            '["innocent = src.integrations.provider_06.adapter:Plugin"]})\n',
        ),
        (
            "setup.py",
            'setup(entry_points={"cage.plugins": '
            '["agent_integrity = cage_finance.plugin:FinanceCagePlugin"]})\n',
        ),
    ],
)
def test_domain_registration_guard_rejects_prohibited_registrations(
    tmp_path: Path, name: str, content: str
) -> None:
    config = tmp_path / name
    config.write_text(content, encoding="utf-8")
    with pytest.raises(AssertionError, match="prohibited domain registration"):
        _assert_no_provider_domain_registration(config)


def test_domain_registration_guard_rejects_uninspectable_dynamic_entry_points(
    tmp_path: Path,
) -> None:
    config = tmp_path / "pyproject.toml"
    config.write_text('[project]\ndynamic = ["entry-points"]\n', encoding="utf-8")
    with pytest.raises(AssertionError, match="dynamically supplied"):
        _assert_no_provider_domain_registration(config)


def test_branch_diff_introduces_no_domain_plugin_registration() -> None:
    _ensure_upstream_base_commit()
    repo_root = REPO_ROOT
    diff = subprocess.run(
        [
            "git",
            "diff",
            "--no-ext-diff",
            "--unified=0",
            f"{UPSTREAM_BASE_COMMIT}...HEAD",
            "--",
            "src/integrations/provider_06/",
        ],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    added_by_path: dict[str, list[str]] = {}
    current_path = ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current_path = line.removeprefix("+++ b/")
        elif line.startswith("+") and not line.startswith("+++"):
            added_by_path.setdefault(current_path, []).append(line[1:])

    executable_added = "\n".join(
        line
        for path, lines in added_by_path.items()
        if path.startswith("src/integrations/provider_06/")
        and Path(path).suffix in {".py", ".toml", ".cfg", ".ini"}
        for line in lines
    )
    assert "GovernanceTierPlugin" not in executable_added
    assert "GovernanceTier" not in executable_added
    assert "ReadOnlyTier" not in executable_added
    assert "MutatingTier" not in executable_added
    assert "InvariantModel" not in executable_added
    assert "DomainToolProvider" not in executable_added

    for config_path in (
        repo_root / "pyproject.toml",
        repo_root / "setup.cfg",
        repo_root / "setup.py",
    ):
        if config_path.exists():
            _assert_no_provider_domain_registration(config_path)


def test_prose_result_matches_machine_readable_artifact() -> None:
    artifact_path = ARTIFACT_PATH
    prose_path = PROSE_PATH
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    prose = prose_path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"<!-- scenario:(?P<name>\S+) expected:(?P<expected>\S+) "
        r"actual:(?P<actual>\S+) findings:(?P<findings>\S+) passed:(?P<passed>true|false) -->"
    )
    rows = {match.group("name"): match.groupdict() for match in pattern.finditer(prose)}
    assert len(rows) == artifact["requiredScenariosTotal"]
    for scenario in artifact["scenarios"]:
        row = rows[scenario["name"]]
        assert (
            row["expected"]
            == f"{scenario['expected']['exitCode']}/{scenario['expected']['status']}"
        )
        assert (
            row["actual"]
            == f"{scenario['actual']['exitCode']}/{scenario['actual']['status']}"
        )
        assert row["findings"] == (",".join(scenario["actual"]["findingCodes"]) or "-")
        assert row["passed"] == str(scenario["passed"]).lower()

    build_policy = artifact["buildPolicy"]
    assert f"{build_policy['installCommand']}" in prose
    assert f"{build_policy['buildCommand']}" in prose
    for provenance_key in (
        "agentIntegrityTree",
        "agentIntegrityPackageLockSha256",
        "agentIntegrityCliBuildSha256",
        "cageEvidenceBinding",
        "generatorVersion",
        "protectedBaselineSha256",
    ):
        assert provenance_key in artifact["provenance"]


def test_bounded_process_kills_child_at_output_cap(tmp_path: Path) -> None:
    marker = tmp_path / "survived"
    script = (
        "import pathlib,sys,time; "
        "sys.stdout.buffer.write(b'x'*262144); sys.stdout.flush(); "
        "time.sleep(2); pathlib.Path(sys.argv[1]).write_text('bad')"
    )
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="exceeds"):
        run_bounded_process(
            [sys.executable, "-c", script, str(marker)],
            cwd=tmp_path,
            timeout_seconds=10,
            output_cap_bytes=4096,
        )
    assert time.monotonic() - started < 2
    time.sleep(0.2)
    assert not marker.exists()


def _lock_contender(lock_path: str, counter_path: str) -> None:
    from tests.integrations.provider_06.support.provider_06_agent_integrity_cli import (
        cross_process_lock,
    )

    with cross_process_lock(Path(lock_path), timeout_seconds=5):
        path = Path(counter_path)
        current = int(path.read_text())
        time.sleep(0.15)
        path.write_text(str(current + 1))


def test_build_lock_serializes_processes(tmp_path: Path) -> None:
    lock_path = tmp_path / "build.lock"
    counter_path = tmp_path / "counter"
    counter_path.write_text("0")
    processes = [
        multiprocessing.Process(
            target=_lock_contender, args=(str(lock_path), str(counter_path))
        )
        for _ in range(4)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(10)
        assert process.exitcode == 0
    assert counter_path.read_text() == "4"


def test_fixture_tree_is_allowlisted_and_contains_no_private_material() -> None:
    allowed = {
        "docs/source.md",
        "integrity/decisions.yaml",
        "integrity/policy.yaml",
        "integrity/trusted-config.json",
        "request-blocked.json",
        "request-pass.json",
        "request-review.json",
    }
    files = {
        path.relative_to(FIXTURE_ROOT).as_posix()
        for path in FIXTURE_ROOT.rglob("*")
        if path.is_file()
    }
    assert files == allowed
    forbidden = re.compile(
        rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
        rb"(?:pk-lf-|sk-|hf_)[A-Za-z0-9_-]{8,}"
    )
    for path in FIXTURE_ROOT.rglob("*"):
        if path.is_file():
            assert forbidden.search(path.read_bytes()) is None, path
