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
# Regression coverage binding: POAM-2026-311

"""Self-enforcing closure & expiry gate tests for POAM-2026-311 (`orjson==3.11.9`).

Copies real repository inputs (`pyproject.toml`, `uv.lock`, shipped container
Dockerfiles, and `.github/workflows/`) into `tmp_path` and verifies that
`scripts/check_orjson_closure.py` passes before expiry on the clean tree while
failing closed on every planted violation.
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
