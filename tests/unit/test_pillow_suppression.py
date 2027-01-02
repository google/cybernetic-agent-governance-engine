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
# Regression coverage binding: POAM-2026-328

"""Enforce scope and re-review date for the pillow==13.0.0 suppression (POAM-2026-328).

Upstream ``pillow==13.0.0`` has ``fix_versions: []`` for ``CVE-2026-137940``
(``GHSA-rr9w-vmjp-9cg9``; ``ImageMath`` ``INT32_MIN / -1`` and ``% -1`` SIGFPE on
a crafted mode-``I`` TIFF). Because no upstream patch is promised,
``PILLOW_RE_REVIEW_DATE`` (``2027-03-25``) is a **90-day re-review date, not a
fix-by date** — failing closed in CI on ``2027-03-26`` so the acceptance is
actively revisited rather than left indefinitely in root ``pip-audit``.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.check_model_free_install import _load_lock
from scripts.check_orjson_closure import _iter_run_scripts, _strip_shell_comments
from scripts.generate_sbom import (
    LOCKED_PILLOW_VERSION,
    PILLOW_ALIAS_ID,
    PILLOW_POAM_ID,
    PILLOW_RE_REVIEW_DATE,
    PILLOW_VULN_ID,
    run_grype_scan,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
POAM_ID = PILLOW_POAM_ID
SUPPRESSION_WORKFLOWS: tuple[str, ...] = (
    ".github/workflows/dependency-review.yml",
    ".github/workflows/security-scan-nightly.yml",
    ".github/workflows/security-scan.yml",
)
NO_PIL_SCAN_DIRS: tuple[str, ...] = ("src", "scripts", "deployment", "packages")

_IGNORE_VULN_RE = re.compile(r"(?<![\w-])--ignore-vuln(?:=|[ \t]+)([^\s;|&()<>]+)")


def _pil_imports(root: Path) -> list[str]:
    """Return relative file paths importing ``PIL`` / ``ImageMath`` under scanned trees."""
    hits: list[str] = []
    for rel_dir in NO_PIL_SCAN_DIRS:
        base = root / rel_dir
        if not base.is_dir():
            continue
        for py_file in sorted(base.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    if any(
                        alias.name == "PIL" or alias.name.startswith("PIL.")
                        for alias in node.names
                    ):
                        hits.append(py_file.relative_to(root).as_posix())
                        break
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "PIL" or node.module.startswith("PIL."):
                        hits.append(py_file.relative_to(root).as_posix())
                        break
    return hits


def evaluate_pillow_suppression(
    root: Path,
    *,
    as_of: date | None = None,
    re_review_date: date = PILLOW_RE_REVIEW_DATE,
) -> list[str]:
    """Return every violation of the bounded ``POAM-2026-328`` pillow suppression."""
    check_date = as_of or date.today()
    violations: list[str] = []

    if check_date > re_review_date:
        violations.append(
            f"pillow {PILLOW_VULN_ID} re-review date passed on "
            f"{re_review_date.isoformat()} (checked as-of {check_date.isoformat()}; "
            f"this is a re-review date, not a fix-by date because fix_versions: []); "
            f"re-evaluate upstream status and renew or remove {POAM_ID}"
        )

    root_lock = _load_lock(root / "uv.lock")
    locked_pillow = [str(pkg["version"]) for pkg in root_lock.get("pillow", [])]
    if locked_pillow != [LOCKED_PILLOW_VERSION]:
        violations.append(
            f"stale pillow suppression ({POAM_ID}): uv.lock has "
            f"pillow={locked_pillow or ['absent']} instead of [{LOCKED_PILLOW_VERSION!r}]"
        )

    client_lock_path = root / "packages" / "cage-client" / "uv.lock"
    if client_lock_path.is_file():
        client_lock = _load_lock(client_lock_path)
        if "pillow" in client_lock:
            violations.append(
                f"packages/cage-client/uv.lock unexpectedly resolves pillow ({POAM_ID})"
            )

    for rel_path in _pil_imports(root):
        violations.append(
            f"{rel_path}: imports PIL while {PILLOW_VULN_ID} is suppressed ({POAM_ID})"
        )

    workflows_dir = root / ".github" / "workflows"
    found_workflows: set[str] = set()
    for wf_path in sorted(
        [*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")]
    ):
        rel_wf = wf_path.relative_to(root).as_posix()
        parsed = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        for script in _iter_run_scripts(parsed):
            code, comments = _strip_shell_comments(script)
            ids = {m.group(1).strip("'\"") for m in _IGNORE_VULN_RE.finditer(code)}
            if PILLOW_VULN_ID not in ids:
                continue
            if "packages/cage-client" in code or "client-sdk" in code:
                violations.append(
                    f"{rel_wf}: forbidden {PILLOW_VULN_ID} suppression on client-sdk"
                )
                continue
            found_workflows.add(rel_wf)
            comment_blob = "\n".join(comments)
            if POAM_ID not in comment_blob:
                violations.append(
                    f"{rel_wf}: {PILLOW_VULN_ID} comment must cite {POAM_ID}"
                )
            if re_review_date.isoformat() not in comment_blob:
                violations.append(
                    f"{rel_wf}: {PILLOW_VULN_ID} comment must record re-review date "
                    f"{re_review_date.isoformat()}"
                )
            if "re-review" not in comment_blob.lower():
                violations.append(
                    f"{rel_wf}: {PILLOW_VULN_ID} comment must label "
                    f"{re_review_date.isoformat()} as a re-review date"
                )

    for unexpected in sorted(found_workflows - set(SUPPRESSION_WORKFLOWS)):
        violations.append(
            f"{unexpected}: unexpected workflow suppressing {PILLOW_VULN_ID}"
        )
    for expected in SUPPRESSION_WORKFLOWS:
        if expected not in found_workflows:
            violations.append(
                f"{expected}: missing bounded {PILLOW_VULN_ID} suppression ({POAM_ID})"
            )

    trivyignore_path = root / ".trivyignore"
    if trivyignore_path.is_file():
        trivy_lines = trivyignore_path.read_text(encoding="utf-8").splitlines()
        trivy_comments = "\n".join(
            line for line in trivy_lines if line.strip().startswith("#")
        )
        expected_line = f"{PILLOW_VULN_ID} exp:{re_review_date.isoformat()}"
        active = [
            line.strip()
            for line in trivy_lines
            if line.strip() and not line.strip().startswith("#")
        ]
        if expected_line not in active:
            violations.append(
                f".trivyignore: missing explicit {expected_line!r} ({POAM_ID}; "
                "must rest on an acceptance decision, not current Trivy severity)"
            )
        if POAM_ID not in trivy_comments or "re-review" not in trivy_comments.lower():
            violations.append(
                f".trivyignore: comment must cite {POAM_ID} and label "
                f"{re_review_date.isoformat()} as a re-review date"
            )

    return violations


@pytest.fixture
def repo_copy(tmp_path: Path) -> Path:
    shutil.copyfile(REPO_ROOT / "uv.lock", tmp_path / "uv.lock")
    shutil.copyfile(REPO_ROOT / ".trivyignore", tmp_path / ".trivyignore")
    client_lock = tmp_path / "packages" / "cage-client" / "uv.lock"
    client_lock.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO_ROOT / "packages" / "cage-client" / "uv.lock", client_lock)
    wf_dst = tmp_path / ".github" / "workflows"
    wf_dst.mkdir(parents=True, exist_ok=True)
    for wf in sorted((REPO_ROOT / ".github" / "workflows").glob("*.y*ml")):
        shutil.copyfile(wf, wf_dst / wf.name)
    return tmp_path


@pytest.mark.no_cover
def test_repository_pillow_suppression_is_valid_and_unexpired() -> None:
    assert evaluate_pillow_suppression(REPO_ROOT) == []


def test_pillow_suppression_fails_closed_after_re_review_date(repo_copy: Path) -> None:
    violations = evaluate_pillow_suppression(repo_copy, as_of=date(2027, 3, 26))
    assert any(
        "re-review date passed on 2027-03-25" in v and "not a fix-by date" in v
        for v in violations
    )


def test_pillow_suppression_fails_on_version_drift_and_pil_import(
    repo_copy: Path,
) -> None:
    lock = repo_copy / "uv.lock"
    lock.write_text(
        lock.read_text(encoding="utf-8").replace(
            'name = "pillow"\nversion = "13.0.0"',
            'name = "pillow"\nversion = "13.1.0"',
            1,
        ),
        encoding="utf-8",
    )
    bad_mod = repo_copy / "src" / "uses_pil.py"
    bad_mod.parent.mkdir(parents=True, exist_ok=True)
    bad_mod.write_text("from PIL import ImageMath\n", encoding="utf-8")

    violations = evaluate_pillow_suppression(repo_copy, as_of=date(2026, 12, 25))
    assert any("stale pillow suppression" in v for v in violations)
    assert any("src/uses_pil.py: imports PIL" in v for v in violations)


def test_pillow_suppression_fails_on_client_sdk_or_missing_label(
    repo_copy: Path,
) -> None:
    client_lock = repo_copy / "packages" / "cage-client" / "uv.lock"
    client_lock.write_text(
        client_lock.read_text(encoding="utf-8")
        + '\n[[package]]\nname = "pillow"\nversion = "13.0.0"\n',
        encoding="utf-8",
    )
    sec_wf = repo_copy / ".github" / "workflows" / "security-scan.yml"
    sec_wf.write_text(
        sec_wf.read_text(encoding="utf-8").replace("re-review", "fix-by"),
        encoding="utf-8",
    )

    violations = evaluate_pillow_suppression(repo_copy, as_of=date(2026, 12, 25))
    assert any(
        "packages/cage-client/uv.lock unexpectedly resolves pillow" in v
        for v in violations
    )
    assert any("must label 2027-03-25 as a re-review date" in v for v in violations)


def test_pillow_suppression_requires_trivyignore_entry(repo_copy: Path) -> None:
    trivy = repo_copy / ".trivyignore"
    trivy.write_text(
        trivy.read_text(encoding="utf-8").replace(
            "CVE-2026-137940 exp:2027-03-25\n", ""
        ),
        encoding="utf-8",
    )
    violations = evaluate_pillow_suppression(repo_copy, as_of=date(2026, 12, 25))
    assert any(".trivyignore: missing explicit" in v for v in violations)


def test_pillow_grype_suppression_survives_rescore_and_fails_closed(
    tmp_path: Path,
) -> None:
    """Decision holds if rescored CRITICAL while unfixed & <= re-review date, fails otherwise."""
    sbom_file = tmp_path / "python-deps.cdx.json"
    sbom_file.write_text(
        '{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8"
    )

    rescored = {
        "matches": [
            {
                "vulnerability": {
                    "id": vuln_id,
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "not-fixed", "versions": []},
                },
                "artifact": {"name": "pillow", "version": LOCKED_PILLOW_VERSION},
            }
            for vuln_id in (PILLOW_VULN_ID, PILLOW_ALIAS_ID)
        ]
    }
    proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(rescored), stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=proc):
        _, has_critical = run_grype_scan(sbom_file, as_of=PILLOW_RE_REVIEW_DATE)
        assert has_critical is False

        _, has_critical_expired = run_grype_scan(sbom_file, as_of=date(2027, 3, 26))
        assert has_critical_expired is True

    fixed = {
        "matches": [
            {
                "vulnerability": {
                    "id": PILLOW_ALIAS_ID,
                    "severity": "Critical",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "fix": {"state": "fixed", "versions": ["13.0.1"]},
                },
                "artifact": {"name": "pillow", "version": LOCKED_PILLOW_VERSION},
            }
        ]
    }
    fixed_proc = subprocess.CompletedProcess(
        args=["grype"], returncode=1, stdout=json.dumps(fixed), stderr=""
    )
    with patch("scripts.generate_sbom.subprocess.run", return_value=fixed_proc):
        _, has_critical_fixed = run_grype_scan(sbom_file, as_of=PILLOW_RE_REVIEW_DATE)
        assert has_critical_fixed is True
