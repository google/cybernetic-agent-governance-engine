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

"""Packaging-seam contract tests for ``cage-jurisdiction-apac-mas`` (Phase 1 PR 6a)."""

from __future__ import annotations

import ast
import importlib.metadata
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib
import yaml

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_ROOT = REPO_ROOT / "packages" / "cage-jurisdiction-apac-mas"
SPI_PKG_ROOT = REPO_ROOT / "packages" / "cage-jurisdiction-spi"
EU_PKG_ROOT = REPO_ROOT / "packages" / "cage-jurisdiction-eu-ecb"
US_PKG_ROOT = REPO_ROOT / "packages" / "cage-jurisdiction-us-fed"

WORKSPACE_JURISDICTION_PACKAGES: tuple[tuple[Path, str, str, bool], ...] = (
    (PKG_ROOT, "cage-jurisdiction-apac-mas", "cage_jurisdiction_apac_mas", True),
    (SPI_PKG_ROOT, "cage-jurisdiction-spi", "cage_jurisdiction_spi", False),
    (EU_PKG_ROOT, "cage-jurisdiction-eu-ecb", "cage_jurisdiction_eu_ecb", True),
    (US_PKG_ROOT, "cage-jurisdiction-us-fed", "cage_jurisdiction_us_fed", True),
)

SIX_DOCKERFILES: tuple[Path, ...] = (
    REPO_ROOT / "Dockerfile",
    REPO_ROOT / "deployment" / "docker" / "Dockerfile.nemo",
    REPO_ROOT / "deployment" / "docker" / "Dockerfile.local-dev",
    REPO_ROOT / "src" / "gateway" / "Dockerfile",
    REPO_ROOT / "src" / "integrations" / "inference_stub" / "Dockerfile",
    REPO_ROOT / "src" / "compliance_bridge" / "Dockerfile",
)


def _joined_instructions(dockerfile: Path) -> list[str]:
    raw = dockerfile.read_text(encoding="utf-8").replace("\\\n", " ")
    return [
        line.strip()
        for line in raw.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def test_apac_mas_package_skeleton_and_lockfile_contract() -> None:
    """Package metadata, root pyproject pin, and uv.lock agree on non-editable packaging."""
    pkg_pyproject = tomllib.loads((PKG_ROOT / "pyproject.toml").read_text("utf-8"))
    assert pkg_pyproject["build-system"]["build-backend"] == "uv_build"
    assert pkg_pyproject["build-system"]["requires"] == ["uv_build>=0.12.2,<0.14"]

    pkg_project = pkg_pyproject["project"]
    assert pkg_project["name"] == "cage-jurisdiction-apac-mas"
    assert pkg_project["version"] == "0.1.0"
    assert pkg_project.get("dependencies", []) == []

    assert (PKG_ROOT / "LICENSE").is_file()
    import_pkg = PKG_ROOT / "src" / "cage_jurisdiction_apac_mas"
    assert (import_pkg / "__init__.py").is_file()
    assert (import_pkg / "data").is_dir()

    root_pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text("utf-8"))
    deps: list[str] = root_pyproject["project"]["dependencies"]
    assert any(d.startswith("cage-jurisdiction-apac-mas==") for d in deps), deps

    sources = root_pyproject["tool"]["uv"]["sources"]
    assert sources["cage-jurisdiction-apac-mas"] == {
        "path": "packages/cage-jurisdiction-apac-mas",
        "editable": False,
    }

    lock_data = tomllib.loads((REPO_ROOT / "uv.lock").read_text("utf-8"))
    matches = [
        pkg
        for pkg in lock_data.get("package", [])
        if pkg.get("name") == "cage-jurisdiction-apac-mas"
    ]
    assert len(matches) == 1
    assert matches[0]["version"] == "0.1.0"
    assert matches[0]["source"] == {"directory": "packages/cage-jurisdiction-apac-mas"}


def test_spi_and_eu_ecb_package_skeletons_and_lockfile_contract() -> None:
    """PR 8a: SPI and EU_ECB workspace packages follow the same non-editable contract."""
    root_pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text("utf-8"))
    deps: list[str] = root_pyproject["project"]["dependencies"]
    sources = root_pyproject["tool"]["uv"]["sources"]
    lock_data = tomllib.loads((REPO_ROOT / "uv.lock").read_text("utf-8"))

    for pkg_dir, dist_name, import_pkg, has_data in WORKSPACE_JURISDICTION_PACKAGES:
        pkg_pyproject = tomllib.loads((pkg_dir / "pyproject.toml").read_text("utf-8"))
        assert pkg_pyproject["build-system"]["build-backend"] == "uv_build"
        assert pkg_pyproject["build-system"]["requires"] == ["uv_build>=0.12.2,<0.14"]
        assert pkg_pyproject["project"]["name"] == dist_name
        assert pkg_pyproject["project"]["version"] == "0.1.0"
        assert (pkg_dir / "LICENSE").is_file()
        assert (pkg_dir / "src" / import_pkg / "__init__.py").is_file()
        if has_data:
            assert (pkg_dir / "src" / import_pkg / "data").is_dir()

        assert any(d.startswith(f"{dist_name}==") for d in deps), (dist_name, deps)
        assert sources[dist_name] == {
            "path": f"packages/{dist_name}",
            "editable": False,
        }
        matches = [
            pkg for pkg in lock_data.get("package", []) if pkg.get("name") == dist_name
        ]
        assert len(matches) == 1, dist_name
        assert matches[0]["version"] == "0.1.0"
        assert matches[0]["source"] == {"directory": f"packages/{dist_name}"}

        dist = importlib.metadata.distribution(dist_name)
        assert dist.version == "0.1.0"
        direct_url_raw = dist.read_text("direct_url.json")
        if direct_url_raw is not None:
            direct_url = json.loads(direct_url_raw)
            assert direct_url.get("dir_info", {}).get("editable") is not True, (
                direct_url
            )
        located = Path(str(dist.locate_file(import_pkg)))
        assert located.is_dir(), located
        if has_data:
            assert (located / "data").is_dir()


def test_installed_apac_mas_dist_exposes_data_without_importing_module() -> None:
    """D1: installed dist exposes data/ via importlib.metadata with no module import."""
    dist = importlib.metadata.distribution("cage-jurisdiction-apac-mas")
    assert dist.version == "0.1.0"

    direct_url_raw = dist.read_text("direct_url.json")
    if direct_url_raw is not None:
        direct_url = json.loads(direct_url_raw)
        assert direct_url.get("dir_info", {}).get("editable") is not True, direct_url

    located_root = Path(str(dist.locate_file("cage_jurisdiction_apac_mas")))
    assert located_root.is_dir(), located_root
    assert (located_root / "data").is_dir(), list(located_root.iterdir())

    probe = (
        "import importlib.metadata, pathlib, sys; "
        "dist = importlib.metadata.distribution('cage-jurisdiction-apac-mas'); "
        "root = pathlib.Path(str(dist.locate_file('cage_jurisdiction_apac_mas'))); "
        "assert (root / 'data').is_dir(); "
        "assert 'cage_jurisdiction_apac_mas' not in sys.modules"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_all_six_dockerfiles_wire_apac_mas_package_and_strip_builder_sources() -> None:
    """All 6 Dockerfiles COPY the package before uv sync and never ship /app/packages."""
    for dockerfile in SIX_DOCKERFILES:
        instructions = _joined_instructions(dockerfile)
        copy_idx = next(
            (
                i
                for i, line in enumerate(instructions)
                if line.startswith("COPY ")
                and "packages/cage-jurisdiction-apac-mas" in line
            ),
            None,
        )
        sync_idx = next(
            (
                i
                for i, line in enumerate(instructions)
                if line.startswith("RUN ") and re.search(r"\buv\s+sync\b", line)
            ),
            None,
        )
        rel = dockerfile.relative_to(REPO_ROOT).as_posix()
        for _, dist_name, _, _ in WORKSPACE_JURISDICTION_PACKAGES:
            pkg_rel = f"packages/{dist_name}"
            copy_idx = next(
                (
                    i
                    for i, line in enumerate(instructions)
                    if line.startswith("COPY ") and pkg_rel in line
                ),
                None,
            )
            assert copy_idx is not None, f"{rel} missing COPY for {dist_name}"
            assert copy_idx < sync_idx, f"{rel} must COPY {dist_name} before uv sync"

        for line in instructions:
            if line.startswith("COPY "):
                assert "{" not in line, f"{rel} uses brace expansion in COPY: {line}"

    # 3 images using COPY --from=builder /app /app + local-dev must strip /app/packages
    for dockerfile in (
        REPO_ROOT / "src" / "gateway" / "Dockerfile",
        REPO_ROOT / "deployment" / "docker" / "Dockerfile.nemo",
        REPO_ROOT / "src" / "integrations" / "inference_stub" / "Dockerfile",
        REPO_ROOT / "deployment" / "docker" / "Dockerfile.local-dev",
    ):
        instructions = _joined_instructions(dockerfile)
        assert any(
            "rm -rf" in line and "/app/packages" in line for line in instructions
        ), f"{dockerfile.relative_to(REPO_ROOT)} must remove /app/packages"

    # C2 offline build recipe for compliance_bridge
    cb_instructions = _joined_instructions(
        REPO_ROOT / "src" / "compliance_bridge" / "Dockerfile"
    )
    cb_sync = next(
        line
        for line in cb_instructions
        if line.startswith("RUN ") and re.search(r"\buv\s+sync\b", line)
    )
    for required_flag in (
        "--frozen",
        "--no-dev",
        "--no-install-project",
        "--no-build",
        "--no-install-package cage-jurisdiction-apac-mas",
        "--no-install-package cage-jurisdiction-spi",
        "--no-install-package cage-jurisdiction-eu-ecb",
        "--no-install-package cage-jurisdiction-us-fed",
        "--extra compliance",
        "--extra langfuse",
        "--extra inference",
    ):
        assert required_flag in cb_sync, cb_sync

    assert any(
        "uv build --wheel --out-dir /wheels packages/cage-jurisdiction-apac-mas" in line
        and "uv build --wheel --out-dir /wheels packages/cage-jurisdiction-spi" in line
        and "uv build --wheel --out-dir /wheels packages/cage-jurisdiction-eu-ecb"
        in line
        and "uv build --wheel --out-dir /wheels packages/cage-jurisdiction-us-fed"
        in line
        and "uv pip install --no-deps --python /app/.venv /wheels/*.whl" in line
        and "rm -rf /wheels /app/packages" in line
        for line in cb_instructions
    ), "compliance_bridge/Dockerfile missing C2 wheel build/install/cleanup step"


def test_sbom_workflow_verifies_built_images_omit_packages_and_expose_d1_metadata() -> (
    None
):
    """CI image builds must prove /app/packages is absent and D1 metadata works at runtime."""
    sbom_path = REPO_ROOT / ".github" / "workflows" / "sbom.yml"
    data = yaml.safe_load(sbom_path.read_text(encoding="utf-8"))
    steps = data["jobs"]["sbom-scan"]["steps"]
    names = [s.get("name") for s in steps if isinstance(s, dict)]

    build_idx = names.index("Build container image")
    verify_idx = names.index(
        "Verify built image omits /app/packages and exposes D1 metadata"
    )
    sbom_idx = names.index("Generate CycloneDX SBOM")
    assert build_idx < verify_idx < sbom_idx

    verify_step = steps[verify_idx]
    run_block = verify_step["run"]
    assert "${{" not in run_block
    assert "test ! -d /app/packages" in run_block
    assert "distribution(pkg)" in run_block or "cage-jurisdiction-apac-mas" in run_block
    assert "cage_jurisdiction_apac_mas" in run_block
    assert "cage-jurisdiction-spi" in run_block
    assert "cage-jurisdiction-eu-ecb" in run_block
    assert "cage-jurisdiction-us-fed" in run_block

    # Parse and execute the extracted Python -c payload so indentation/syntax errors fail locally.
    tokens = shlex.split(run_block)
    c_idx = tokens.index("/app/.venv/bin/python")
    assert tokens[c_idx + 2] == "-c"
    py_payload = tokens[c_idx + 3]
    ast.parse(py_payload)
    proc = subprocess.run(
        [sys.executable, "-c", py_payload],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_dockerfiles_omit_untested_d7_build_arg_conditionals() -> None:
    """Deferred D7 CAGE_BUILD_* pruning must not linger in Dockerfiles without CI coverage."""
    for dockerfile in SIX_DOCKERFILES:
        text = dockerfile.read_text(encoding="utf-8")
        rel = dockerfile.relative_to(REPO_ROOT).as_posix()
        assert "CAGE_BUILD_REGION" not in text, rel
        assert "CAGE_BUILD_DOMAIN" not in text, rel
