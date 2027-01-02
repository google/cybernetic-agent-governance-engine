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
# Regression coverage binding: POAM-2026-311, POAM-2026-316, POAM-2026-321

"""Self-enforcing closure & expiry gate tests for POAM-2026-311 and POAM-2026-316.

Copies real repository inputs (`pyproject.toml`, `uv.lock`, shipped container
Dockerfiles, `packages/cage-client/uv.lock`, and `.github/workflows/`) into
`tmp_path` and verifies that `scripts/check_orjson_closure.py` passes before
expiry on the clean tree while failing closed on every planted violation for
both `orjson` and the LangGraph/LangSmith cluster.
"""

from __future__ import annotations

import re
import shutil
from datetime import date
from pathlib import Path

import pytest

import scripts.check_orjson_closure as gate

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO = Path(__file__).resolve().parents[2]
_BEFORE_EXPIRY = date(2026, 12, 11)
_AFTER_EXPIRY = date(2027, 1, 16)

_STATIC_INPUTS = (
    "pyproject.toml",
    "uv.lock",
    "packages/cage-client/uv.lock",
    ".trivyignore",
    *gate.PRODUCTION_IMAGE_DOCKERFILES,
)


@pytest.fixture
def copy(tmp_path: Path) -> Path:
    for rel in _STATIC_INPUTS:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, target)
    workflows_dst = tmp_path / ".github" / "workflows"
    workflows_dst.mkdir(parents=True, exist_ok=True)
    for wf in sorted((REPO / ".github" / "workflows").glob("*.y*ml")):
        shutil.copyfile(wf, workflows_dst / wf.name)
    return tmp_path


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"fixture drift: {old!r} not in {path}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@pytest.mark.no_cover
def test_the_repository_passes() -> None:
    assert gate.check(REPO, as_of=_BEFORE_EXPIRY) == []
    assert gate.main(["--root", str(REPO), "--as-of", _BEFORE_EXPIRY.isoformat()]) == 0


def test_orjson_in_base_install_fails(copy: Path) -> None:
    lock = copy / "uv.lock"
    text = lock.read_text(encoding="utf-8")
    root = re.search(r'\[\[package\]\]\nname = "cybernetic-governance-engine"\n', text)
    assert root is not None
    deps = text.index("dependencies = [\n", root.end()) + len("dependencies = [\n")
    lock.write_text(
        text[:deps] + '    { name = "orjson" },\n' + text[deps:],
        encoding="utf-8",
    )

    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(v.startswith("base install resolves orjson") for v in violations)
    assert gate.main(["--root", str(copy), "--as-of", _BEFORE_EXPIRY.isoformat()]) == 1


def test_adding_advisor_extra_to_gateway_image_fails(copy: Path) -> None:
    _edit(
        copy / "src/gateway/Dockerfile",
        "--extra gateway",
        "--extra gateway --extra advisor",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "src/gateway/Dockerfile" in v and "resolves orjson" in v for v in violations
    )


def test_adding_advisor_extra_to_compliance_bridge_fails(copy: Path) -> None:
    _edit(
        copy / "src/compliance_bridge/Dockerfile",
        "--extra compliance --extra langfuse --extra inference",
        "--extra compliance --extra langfuse --extra inference --extra advisor",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "src/compliance_bridge/Dockerfile" in v and "resolves orjson" in v
        for v in violations
    )


def test_pip_install_orjson_in_compliance_bridge_fails(copy: Path) -> None:
    dockerfile = copy / "src/compliance_bridge/Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text(encoding="utf-8")
        + "\nRUN uv pip install --python /app/.venv orjson==3.11.9\n",
        encoding="utf-8",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "src/compliance_bridge/Dockerfile: `pip install` names orjson" in v
        for v in violations
    )


def _strip_orjson_deps(lock_text: str) -> str:
    return re.sub(r'^    \{ name = "orjson"[^\n]*\n', "", lock_text, flags=re.MULTILINE)


def test_cluster_membership_and_surface_sets_are_pinned() -> None:
    """POAM-2026-316 sole-control guard: stop the excluded set or surface shrinking quietly."""
    assert gate.EXCLUDED_CLUSTER_PACKAGES == frozenset(
        {
            "orjson",
            "langgraph-api",
            "langgraph-checkpoint-redis",
            "langgraph-sdk",
            "langsmith",
        }
    )
    assert gate.ALLOWED_ORJSON_DIRECT_PARENTS == frozenset(
        {
            "langgraph-api",
            "langgraph-checkpoint-redis",
            "langgraph-sdk",
            "langsmith",
        }
    )
    assert gate.CLIENT_SDK_EXCLUDED_PACKAGES == gate.EXCLUDED_CLUSTER_PACKAGES
    assert gate.FORBIDDEN_CLIENT_SDK_SUPPRESSIONS == frozenset(
        {
            "PYSEC-2026-4405",
            "PYSEC-2026-4403",
            "PYSEC-2026-4406",
            "PYSEC-2026-4404",
        }
    )
    assert gate.PRODUCTION_IMAGE_DOCKERFILES == (
        "src/gateway/Dockerfile",
        "src/compliance_bridge/Dockerfile",
        "src/integrations/inference_stub/Dockerfile",
    )
    assert gate.SUPPRESSED_ORJSON_CVES == frozenset(
        {
            "CVE-2026-120505",
            "CVE-2026-120506",
            "CVE-2026-111182",
            "CVE-2026-111189",
        }
    )


@pytest.mark.parametrize(
    "cluster_pkg",
    (
        "langgraph-api",
        "langgraph-checkpoint-redis",
        "langgraph-sdk",
        "langsmith",
    ),
)
def test_cluster_package_without_orjson_in_base_install_fails(
    copy: Path, cluster_pkg: str
) -> None:
    lock = copy / "uv.lock"
    text = _strip_orjson_deps(lock.read_text(encoding="utf-8"))
    root = re.search(r'\[\[package\]\]\nname = "cybernetic-governance-engine"\n', text)
    assert root is not None
    deps = text.index("dependencies = [\n", root.end()) + len("dependencies = [\n")
    lock.write_text(
        text[:deps] + f'    {{ name = "{cluster_pkg}" }},\n' + text[deps:],
        encoding="utf-8",
    )

    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(v.startswith(f"base install resolves {cluster_pkg}") for v in violations)
    assert not any("resolves orjson" in v for v in violations)


def test_cluster_package_without_orjson_in_gateway_image_fails(copy: Path) -> None:
    lock = copy / "uv.lock"
    text = _strip_orjson_deps(lock.read_text(encoding="utf-8"))
    root = re.search(r'\[\[package\]\]\nname = "cybernetic-governance-engine"\n', text)
    assert root is not None
    gw_extra = text.index("gateway = [\n", root.end()) + len("gateway = [\n")
    lock.write_text(
        text[:gw_extra] + '    { name = "langsmith" },\n' + text[gw_extra:],
        encoding="utf-8",
    )

    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "src/gateway/Dockerfile" in v and "resolves langsmith" in v for v in violations
    )
    assert not any("resolves orjson" in v for v in violations)


def test_pip_install_cluster_package_in_inference_stub_fails(copy: Path) -> None:
    dockerfile = copy / "src/integrations/inference_stub/Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text(encoding="utf-8")
        + "\nRUN uv pip install --python /app/.venv langgraph-api==0.16.9\n",
        encoding="utf-8",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "src/integrations/inference_stub/Dockerfile: `pip install` names langgraph-api"
        in v
        for v in violations
    )


@pytest.mark.parametrize(
    "excluded_pkg",
    (
        "orjson",
        "langgraph-api",
        "langgraph-checkpoint-redis",
        "langgraph-sdk",
        "langsmith",
    ),
)
def test_client_sdk_lockfile_pulling_excluded_pkg_fails(
    copy: Path, excluded_pkg: str
) -> None:
    client_lock = copy / "packages" / "cage-client" / "uv.lock"
    client_lock.write_text(
        client_lock.read_text(encoding="utf-8")
        + f'\n[[package]]\nname = "{excluded_pkg}"\nversion = "0.16.9"\n',
        encoding="utf-8",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        f"packages/cage-client/uv.lock resolves {excluded_pkg}" in v for v in violations
    )


def test_client_sdk_base_or_extra_pulling_langsmith_or_orjson_fails(copy: Path) -> None:
    client_lock = copy / "packages" / "cage-client" / "uv.lock"
    text = client_lock.read_text(encoding="utf-8")
    root = re.search(r'\[\[package\]\]\nname = "cage-client"\n', text)
    assert root is not None
    deps = text.index("dependencies = [\n", root.end()) + len("dependencies = [\n")
    client_lock.write_text(
        text[:deps]
        + '    { name = "langsmith" },\n'
        + text[deps:]
        + '\n[[package]]\nname = "langsmith"\nversion = "0.13.0"\ndependencies = [\n    { name = "orjson" },\n]\n'
        + '\n[[package]]\nname = "orjson"\nversion = "3.12.0"\n',
        encoding="utf-8",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "packages/cage-client base install resolves langsmith" in v for v in violations
    )
    assert any(
        "packages/cage-client base install resolves orjson" in v for v in violations
    )


@pytest.mark.parametrize("parent_pkg", ("httpx", "langgraph-sdk"))
def test_client_sdk_lockfile_any_direct_orjson_parent_fails(
    copy: Path, parent_pkg: str
) -> None:
    client_lock = copy / "packages" / "cage-client" / "uv.lock"
    text = client_lock.read_text(encoding="utf-8")
    if f'name = "{parent_pkg}"' in text:
        pkg = re.search(rf'\[\[package\]\]\nname = "{parent_pkg}"\n', text)
        assert pkg is not None
        deps = text.index("dependencies = [\n", pkg.end()) + len("dependencies = [\n")
        new_text = text[:deps] + '    { name = "orjson" },\n' + text[deps:]
    else:
        new_text = (
            text
            + f'\n[[package]]\nname = "{parent_pkg}"\nversion = "0.4.6"\ndependencies = [\n    {{ name = "orjson" }},\n]\n'
        )
    client_lock.write_text(
        new_text + '\n[[package]]\nname = "orjson"\nversion = "3.12.0"\n',
        encoding="utf-8",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        f"packages/cage-client/uv.lock: {parent_pkg} depends directly on orjson" in v
        for v in violations
    )


def test_new_direct_orjson_dependent_in_lockfile_fails(copy: Path) -> None:
    lock = copy / "uv.lock"
    text = lock.read_text(encoding="utf-8")
    fastapi_pkg = re.search(r'\[\[package\]\]\nname = "fastapi"\n', text)
    assert fastapi_pkg is not None
    deps = text.index("dependencies = [\n", fastapi_pkg.end()) + len(
        "dependencies = [\n"
    )
    lock.write_text(
        text[:deps] + '    { name = "orjson" },\n' + text[deps:],
        encoding="utf-8",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any("uv.lock: fastapi depends directly on orjson" in v for v in violations)


def test_expired_suppression_fails_closed(copy: Path) -> None:
    violations = gate.check(copy, as_of=_AFTER_EXPIRY)
    assert any("expired on 2027-01-15" in v for v in violations)
    assert gate.main(["--root", str(copy), "--as-of", _AFTER_EXPIRY.isoformat()]) == 1


@pytest.mark.parametrize(
    ("as_of", "expected_days"),
    [
        (date(2026, 12, 31), None),
        (date(2027, 1, 1), 14),
        (date(2027, 1, 15), 0),
    ],
)
def test_pre_expiry_warning_window(
    copy: Path,
    capsys: pytest.CaptureFixture[str],
    as_of: date,
    expected_days: int | None,
) -> None:
    violations, warnings = gate.evaluate(copy, as_of=as_of)
    assert violations == []
    rc = gate.main(["--root", str(copy), "--as-of", as_of.isoformat()])
    out = capsys.readouterr().out
    assert rc == 0
    if expected_days is None:
        assert warnings == []
        assert "::warning" not in out
    else:
        assert len(warnings) == 1
        assert f"expires in {expected_days} day(s) on 2027-01-15" in warnings[0]
        assert "::warning title=POAM-2026-311 orjson suppression expiring::" in out
        assert "will fail closed on 2027-01-16" in out


def test_stale_suppression_after_orjson_upgrade_fails_closed(copy: Path) -> None:
    _edit(
        copy / "uv.lock",
        'name = "orjson"\nversion = "3.11.9"',
        'name = "orjson"\nversion = "3.14.0"',
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any("stale orjson suppression" in v for v in violations)


def test_reintroducing_client_sdk_orjson_suppression_fails_closed(
    copy: Path,
) -> None:
    _edit(
        copy / ".github/workflows/dependency-review.yml",
        '"${RUNNER_TEMP}/client-sdk-venv/bin/python" -m pip_audit',
        '"${RUNNER_TEMP}/client-sdk-venv/bin/python" -m pip_audit --ignore-vuln PYSEC-2026-4404',
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "stale client-sdk orjson suppression(s)" in v and "PYSEC-2026-4404" in v
        for v in violations
    )

    _edit(
        copy / ".github/workflows/security-scan.yml",
        '"${RUNNER_TEMP}/client-sdk-venv/bin/python" -m pip_audit \\\n',
        '"${RUNNER_TEMP}/client-sdk-venv/bin/python" -m pip_audit \\\n            --ignore-vuln PYSEC-2026-4406 \\\n',
    )
    violations_sec = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        ".github/workflows/security-scan.yml: stale client-sdk orjson suppression(s)"
        in v
        for v in violations_sec
    )


def test_workflow_suppression_drift_or_missing_expiry_comment_fails(
    copy: Path,
) -> None:
    _edit(
        copy / ".github/workflows/dependency-review.yml",
        "            --ignore-vuln PYSEC-2026-4405 \\\n",
        "",
    )
    violations = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        ".github/workflows/dependency-review.yml: expected exact suppression set" in v
        for v in violations
    )

    _edit(
        copy / ".github/workflows/security-scan.yml",
        "# expires 2027-01-15, POAM-2026-311",
        "# no expiry date, POAM-2026-311",
    )
    violations_no_expiry = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        ".github/workflows/security-scan.yml: --ignore-vuln comment must record expiry 2027-01-15"
        in v
        for v in violations_no_expiry
    )


def test_trivyignore_missing_expiry_wrong_cve_or_stale_version_fails(
    copy: Path,
) -> None:
    _edit(
        copy / ".trivyignore",
        "CVE-2026-120506 exp:2027-01-15",
        "CVE-2026-120506",
    )
    violations_no_exp = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        ".trivyignore: CVE-2026-120506 must carry exact expiry exp:2027-01-15" in v
        for v in violations_no_exp
    )

    _edit(
        copy / ".trivyignore",
        "CVE-2026-120506",
        "CVE-2026-120506 exp:2027-01-15\nCVE-2026-111186 exp:2027-01-15",
    )
    violations_extra = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        ".trivyignore: unexpected orjson suppression CVE-2026-111186" in v
        for v in violations_extra
    )

    violations_expired = gate.check(copy, as_of=_AFTER_EXPIRY)
    assert any(
        "orjson .trivyignore suppression expired on 2027-01-15" in v
        for v in violations_expired
    )

    _edit(
        copy / "uv.lock",
        'name = "orjson"\nversion = "3.11.9"',
        'name = "orjson"\nversion = "3.14.0"',
    )
    violations_stale = gate.check(copy, as_of=_BEFORE_EXPIRY)
    assert any(
        "stale orjson suppression in .trivyignore" in v for v in violations_stale
    )
