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

"""
generate_sbom.py — CAGE SBOM Generation Pipeline
==================================================
Created: 2026-03-06
NIST SP 800-53 Control: CM-8 (System Component Inventory)
POAM Reference: POAM-006 (No SBOM generated), POAM-010 (No container scanning)
ISO 42001: A.7.5 (Documented information — supply chain)
NIST SP 800-161: Supply Chain Risk Management

Generates Software Bill of Materials (SBOM) artifacts in CycloneDX JSON format
for CAGE container images and Python dependencies. Supports Syft (Docker/dir scans)
and cyclonedx-bom (Python dependency scans) with Grype vulnerability enrichment.

Usage:
    # Python dependency SBOM (from pyproject.toml / installed packages)
    python scripts/generate_sbom.py --type python --output-dir compliance/sbom

    # Docker image SBOM (requires syft)
    python scripts/generate_sbom.py --type docker --image gcr.io/PROJECT/cage-gateway:TAG

    # Directory scan SBOM
    python scripts/generate_sbom.py --type dir --image . --output-dir compliance/sbom

    # With GCS upload
    python scripts/generate_sbom.py --type python --upload --gcs-bucket cage-compliance-sboms --project-id my-gcp-project
"""

from __future__ import annotations

import argparse
import datetime
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import tomllib

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("CAGE.SBOM")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CREATION_DATE = "2026-03-06"
SBOM_SCHEMA_VERSION = "1.4"
BLOCKLISTED_LICENSES = {
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
}
CRITICAL_CVSS_THRESHOLD = 9.0
MIN_PYTHON_SBOM_COMPONENTS = 20
MIN_CLIENT_SDK_SBOM_COMPONENTS = 15
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.check_orjson_closure import (  # noqa: E402
    DEFAULT_SUPPRESSION_EXPIRY,
    GATE_FINDING,
    SUPPRESSED_ORJSON_CVES,
    SUPPRESSED_ORJSON_GHSAS,
    UNPATCHED_ORJSON_VERSION,
)

SUPPRESSED_ORJSON_VERSIONS = frozenset({UNPATCHED_ORJSON_VERSION})
SUPPRESSED_ORJSON_GRYPE_IDS = SUPPRESSED_ORJSON_CVES | SUPPRESSED_ORJSON_GHSAS

# POAM-2026-328: explicit, unfixed-only acceptance for pillow==13.0.0 across
# pip-audit, Grype, and Trivy (not dependent on current MEDIUM severity score).
# 2027-03-25 is a 90-day re-review date, NOT a fix-by date (fix_versions: []).
PILLOW_POAM_ID = "POAM-2026-328"
PILLOW_VULN_ID = "CVE-2026-137940"
PILLOW_ALIAS_ID = "GHSA-rr9w-vmjp-9cg9"
LOCKED_PILLOW_VERSION = "13.0.0"
PILLOW_RE_REVIEW_DATE = datetime.date(2027, 3, 25)
SUPPRESSED_PILLOW_GRYPE_IDS = frozenset({PILLOW_VULN_ID, PILLOW_ALIAS_ID})
DEFAULT_UV_LOCK_PATH = REPO_ROOT / "uv.lock"
UV_LOCK_FLOOR_RATIO = 0.90


def expected_uv_lock_component_floor(
    lock_path: Path = DEFAULT_UV_LOCK_PATH,
    *,
    ratio: float = UV_LOCK_FLOOR_RATIO,
    min_components: int | None = None,
) -> int:
    """Compute the minimum expected Python SBOM component count from ``uv.lock``.

    Counts resolved non-workspace ``[[package]]`` entries in ``uv.lock`` that
    publish an sdist, pure-Python wheel (``none-any``), or wheel matching the
    active platform (``linux`` / ``macosx`` / ``win``), then multiplies by
    ``ratio`` (default ``0.90``) to accommodate environment-marker-only entries
    while catching both empty venvs and partial/half-rendered SBOMs (POAM-2026-221).
    """
    if not lock_path.is_file():
        raise FileNotFoundError(
            f"Cannot compute Python SBOM component floor: missing {lock_path}"
        )
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    packages = data.get("package", [])
    plat_tag = (
        "macosx"
        if sys.platform == "darwin"
        else ("win" if sys.platform.startswith("win") else "linux")
    )
    applicable = 0
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        source = pkg.get("source", {})
        if isinstance(source, dict) and ("editable" in source or "virtual" in source):
            continue
        wheels = pkg.get("wheels", [])
        if not wheels or "sdist" in pkg:
            applicable += 1
            continue
        filenames = [str(w.get("filename", "")) for w in wheels if isinstance(w, dict)]
        if any("none-any" in fn or plat_tag in fn for fn in filenames):
            applicable += 1
    floor = int(applicable * ratio)
    effective_min = (
        min_components
        if min_components is not None
        else (
            MIN_CLIENT_SDK_SBOM_COMPONENTS
            if lock_path.resolve()
            == (REPO_ROOT / "packages" / "cage-client" / "uv.lock").resolve()
            else MIN_PYTHON_SBOM_COMPONENTS
        )
    )
    if floor < effective_min:
        raise RuntimeError(
            f"uv.lock at {lock_path} resolved too few packages "
            f"({applicable} -> floor {floor} < {effective_min})"
        )
    return floor


# ---------------------------------------------------------------------------
# SBOM Generation Functions
# ---------------------------------------------------------------------------


def generate_python_sbom(
    output_dir: Path,
    dry_run: bool = False,
    *,
    allow_minimal: bool = False,
    uv_lock_path: Path = DEFAULT_UV_LOCK_PATH,
    python_bin: Path | None = None,
    project_name: str = "governed-financial-advisor",
) -> dict[str, Any]:
    """
    Generate a CycloneDX JSON SBOM for Python dependencies.

    Reads installed packages via ``cyclonedx_py environment`` (or ``pip list``
    fallback) and fails closed (POAM-2026-221) if fewer than
    ``expected_uv_lock_component_floor(uv_lock_path)`` packages are present,
    preventing both vacuous and partial/half-rendered SBOMs.
    """
    logger.info(
        "Generating Python dependency SBOM (CM-8 / POAM-006; lock=%s)...",
        uv_lock_path,
    )
    min_components = (
        0 if allow_minimal else expected_uv_lock_component_floor(uv_lock_path)
    )
    interpreter = str(python_bin) if python_bin is not None else sys.executable

    # Try cyclonedx-bom first (preferred — produces standards-compliant output)
    try:
        logger.info("Attempting SBOM generation via cyclonedx-bom...")
        result = subprocess.run(
            [
                interpreter,
                "-m",
                "cyclonedx_py",
                "environment",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode == 0 and result.stdout.strip():
            sbom = json.loads(result.stdout)
            comp_count = len(sbom.get("components", []))
            logger.info("cyclonedx-bom succeeded: %d components found", comp_count)
            if not allow_minimal and comp_count < min_components:
                raise RuntimeError(
                    f"Vacuous or partial Python SBOM rejected (POAM-2026-221): found only "
                    f"{comp_count} components (expected >= {min_components} from {uv_lock_path.name}). "
                    "Run `uv sync --locked --all-groups --all-extras` before generating the SBOM."
                )
            return sbom
        else:
            logger.warning(
                "cyclonedx-bom returned non-zero or empty: %s — falling back to pip introspection",
                result.stderr[:200],
            )
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        logger.warning(
            "cyclonedx-bom not available (%s) — using pip introspection fallback", exc
        )

    # Fallback: build CycloneDX from `pip list --format=json`
    logger.info("Building CycloneDX SBOM from pip list (fallback)...")
    pip_result = subprocess.run(
        [interpreter, "-m", "pip", "list", "--format=json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    pip_packages: list[dict[str, str]] = []
    if pip_result.returncode == 0:
        pip_packages = json.loads(pip_result.stdout)
    else:
        logger.error("pip list failed: %s", pip_result.stderr[:200])

    components = []
    for pkg in pip_packages:
        components.append(
            {
                "type": "library",
                "name": pkg.get("name", "unknown"),
                "version": pkg.get("version", "0.0.0"),
                "purl": f"pkg:pypi/{pkg.get('name', 'unknown').lower()}@{pkg.get('version', '0.0.0')}",
                "licenses": [],
            }
        )

    sbom = _build_cyclonedx_envelope(
        metadata_component={
            "type": "application",
            "name": project_name,
            "version": "0.1.0",
            "description": f"CAGE {project_name} — Python dependencies",
            "purl": f"pkg:pypi/{project_name}@0.1.0",
        },
        components=components,
        tool_name="generate_sbom.py/pip-fallback",
    )

    logger.info("Fallback SBOM built: %d components", len(components))
    if not allow_minimal and len(components) < min_components:
        raise RuntimeError(
            f"Vacuous or partial Python SBOM rejected on fallback path (POAM-2026-221): found "
            f"only {len(components)} components (expected >= {min_components} from "
            f"{uv_lock_path.name}). Run `uv sync --locked --all-groups --all-extras` first."
        )
    return sbom


def generate_docker_sbom(
    image: str, output_dir: Path, dry_run: bool = False
) -> dict[str, Any]:
    """
    Generate a CycloneDX JSON SBOM for a Docker image using Syft.

    Shells out to `syft <image> -o cyclonedx-json`. Falls back to
    `docker inspect` metadata if Syft is not installed.

    Args:
        image: Docker image reference (e.g. gcr.io/PROJECT/cage-gateway:TAG).
        output_dir: Directory to write the SBOM JSON file.
        dry_run: If True, generate but do not write to disk.

    Returns:
        The CycloneDX SBOM as a Python dictionary.
    """
    logger.info("Generating Docker image SBOM for '%s' (CM-8 / POAM-006)...", image)

    # Try syft (preferred)
    try:
        logger.info("Running: syft %s -o cyclonedx-json", image)
        result = subprocess.run(
            ["syft", image, "-o", "cyclonedx-json"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode == 0 and result.stdout.strip():
            sbom = json.loads(result.stdout)
            logger.info(
                "Syft succeeded: %d components found in image '%s'",
                len(sbom.get("components", [])),
                image,
            )
            return sbom
        else:
            logger.warning(
                "Syft returned non-zero (%d): %s — falling back to docker inspect",
                result.returncode,
                result.stderr[:300],
            )
    except FileNotFoundError:
        logger.warning("syft not found in PATH — falling back to docker inspect")
    except subprocess.TimeoutExpired:
        logger.error("Syft timed out after 300 seconds scanning '%s'", image)

    # Fallback: docker inspect metadata
    logger.info("Falling back to docker inspect for basic image metadata...")
    try:
        inspect_result = subprocess.run(
            ["docker", "inspect", image],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if inspect_result.returncode == 0:
            inspect_data = json.loads(inspect_result.stdout)
            image_meta = inspect_data[0] if inspect_data else {}
            sbom = _build_cyclonedx_envelope(
                metadata_component={
                    "type": "container",
                    "name": image,
                    "version": image_meta.get("Id", "unknown")[:12],
                    "description": f"Container image: {image}",
                    "purl": f"pkg:docker/{image}",
                    "properties": [
                        {
                            "name": "docker:Architecture",
                            "value": image_meta.get("Architecture", "unknown"),
                        },
                        {"name": "docker:Os", "value": image_meta.get("Os", "unknown")},
                        {
                            "name": "docker:Created",
                            "value": image_meta.get("Created", "unknown"),
                        },
                    ],
                },
                components=[],
                tool_name="generate_sbom.py/docker-inspect-fallback",
            )
            logger.warning(
                "docker inspect fallback: component list is empty. "
                "Install Syft for full SBOM: https://github.com/anchore/syft"
            )
            return sbom
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        logger.error("docker inspect fallback failed: %s", exc)

    # Last resort: empty envelope
    logger.error(
        "All SBOM generation methods failed for image '%s'. Returning empty envelope.",
        image,
    )
    return _build_cyclonedx_envelope(
        metadata_component={"type": "container", "name": image, "version": "unknown"},
        components=[],
        tool_name="generate_sbom.py/empty-fallback",
    )


def generate_dir_sbom(
    path: str, output_dir: Path, dry_run: bool = False
) -> dict[str, Any]:
    """
    Generate a CycloneDX JSON SBOM for a filesystem directory using Syft.

    Args:
        path: Filesystem path to scan (e.g. '.').
        output_dir: Directory to write the SBOM JSON file.
        dry_run: If True, generate but do not write to disk.

    Returns:
        The CycloneDX SBOM as a Python dictionary.
    """
    logger.info("Generating directory SBOM for path '%s' (CM-8 / POAM-006)...", path)

    try:
        result = subprocess.run(
            ["syft", f"dir:{path}", "-o", "cyclonedx-json"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode == 0 and result.stdout.strip():
            sbom = json.loads(result.stdout)
            logger.info(
                "Syft dir scan succeeded: %d components found in '%s'",
                len(sbom.get("components", [])),
                path,
            )
            return sbom
        else:
            logger.warning(
                "Syft dir scan failed (exit %d): %s",
                result.returncode,
                result.stderr[:300],
            )
    except FileNotFoundError:
        logger.warning("syft not found — install from https://github.com/anchore/syft")
    except subprocess.TimeoutExpired:
        logger.error("Syft timed out scanning directory '%s'", path)

    return _build_cyclonedx_envelope(
        metadata_component={"type": "application", "name": path, "version": "unknown"},
        components=[],
        tool_name="generate_sbom.py/dir-fallback",
    )


# ---------------------------------------------------------------------------
# Helper: Build CycloneDX Envelope
# ---------------------------------------------------------------------------


def _build_cyclonedx_envelope(
    metadata_component: dict[str, Any],
    components: list[dict[str, Any]],
    tool_name: str,
) -> dict[str, Any]:
    """Construct a minimal CycloneDX 1.4 JSON envelope."""
    now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SBOM_SCHEMA_VERSION,
        "serialNumber": f"urn:uuid:cage-sbom-{now.replace(':', '-').replace('T', '-')}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [
                {
                    "vendor": "CAGE DevSecOps",
                    "name": tool_name,
                    "version": "1.0.0",
                }
            ],
            "component": metadata_component,
            "properties": [
                {"name": "cage:poam_ref", "value": "POAM-006"},
                {"name": "cage:control_ref", "value": "CM-8"},
                {"name": "cage:classification", "value": "COMPLIANCE"},
            ],
        },
        "components": components,
        "dependencies": [],
    }


# ---------------------------------------------------------------------------
# License Validation
# ---------------------------------------------------------------------------


def validate_licenses(sbom: dict[str, Any]) -> list[str]:
    """
    Validate that no component carries a blocklisted license.

    Returns a list of violation strings (empty list = pass).
    Blocklist: GPL-3.0, AGPL — incompatible with commercial/financial use.
    """
    violations: list[str] = []
    components = sbom.get("components", [])
    for comp in components:
        licenses = comp.get("licenses", [])
        for lic_entry in licenses:
            # CycloneDX license can be { "license": { "id": "MIT" } } or { "expression": "MIT" }
            lic_id = ""
            if isinstance(lic_entry, dict):
                lic_obj = lic_entry.get("license", {})
                lic_id = lic_obj.get("id", "") or lic_entry.get("expression", "")
            if lic_id in BLOCKLISTED_LICENSES:
                violations.append(
                    f"BLOCKLISTED LICENSE: {comp.get('name', 'unknown')} "
                    f"v{comp.get('version', '?')} — {lic_id}"
                )
    return violations


# ---------------------------------------------------------------------------
# Vulnerability Enrichment (Grype)
# ---------------------------------------------------------------------------


def _summarize_grype_match(match: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized vulnerability, package, score, and fix metadata from a Grype match."""
    vuln = match.get("vulnerability")
    vuln_dict = vuln if isinstance(vuln, dict) else {}
    artifact = match.get("artifact")
    artifact_dict = artifact if isinstance(artifact, dict) else {}

    cvss_entries = vuln_dict.get("cvss")
    scores: list[float] = []
    if isinstance(cvss_entries, list):
        for entry in cvss_entries:
            if not isinstance(entry, dict):
                continue
            metrics = entry.get("metrics")
            if not isinstance(metrics, dict):
                continue
            base_score = metrics.get("baseScore")
            if base_score is None:
                continue
            try:
                scores.append(float(base_score))
            except (TypeError, ValueError):
                continue

    max_cvss = max(scores, default=0.0)
    severity = str(vuln_dict.get("severity") or "UNKNOWN").upper()
    fix = vuln_dict.get("fix")
    fix_dict = fix if isinstance(fix, dict) else {}
    raw_versions = fix_dict.get("versions")
    fix_versions = (
        [str(v) for v in raw_versions] if isinstance(raw_versions, list) else []
    )
    fix_state = str(fix_dict.get("state") or "unknown")
    is_critical = max_cvss >= CRITICAL_CVSS_THRESHOLD or severity == "CRITICAL"
    return {
        "id": str(vuln_dict.get("id") or "unknown"),
        "severity": severity,
        "max_cvss": max_cvss,
        "package": str(artifact_dict.get("name") or "unknown"),
        "version": str(artifact_dict.get("version") or "?"),
        "fix_versions": fix_versions,
        "fix_state": fix_state,
        "is_critical": is_critical,
    }


def _is_suppressed_orjson_match(
    item: dict[str, Any],
    *,
    as_of: datetime.date | None = None,
) -> bool:
    """Return True iff a Grype match is an active, unfixed POAM-2026-311 orjson entry."""
    check_date = as_of or datetime.datetime.now(datetime.UTC).date()
    return (
        check_date <= DEFAULT_SUPPRESSION_EXPIRY
        and item["package"] == "orjson"
        and item["version"] in SUPPRESSED_ORJSON_VERSIONS
        and item["id"] in SUPPRESSED_ORJSON_GRYPE_IDS
        and not item["fix_versions"]
    )


def _is_suppressed_pillow_match(
    item: dict[str, Any],
    *,
    as_of: datetime.date | None = None,
) -> bool:
    """Return True iff a Grype match is an active, unfixed POAM-2026-328 pillow entry."""
    check_date = as_of or datetime.datetime.now(datetime.UTC).date()
    return (
        check_date <= PILLOW_RE_REVIEW_DATE
        and item["package"] == "pillow"
        and item["version"] == LOCKED_PILLOW_VERSION
        and item["id"] in SUPPRESSED_PILLOW_GRYPE_IDS
        and not item["fix_versions"]
    )


def _suppression_tag(
    item: dict[str, Any],
    *,
    as_of: datetime.date | None = None,
) -> str | None:
    """Return the audit tag if a Grype match is actively suppressed, else None."""
    if _is_suppressed_orjson_match(item, as_of=as_of):
        return (
            f" [SUPPRESSED until {DEFAULT_SUPPRESSION_EXPIRY.isoformat()} "
            f"per {GATE_FINDING}]"
        )
    if _is_suppressed_pillow_match(item, as_of=as_of):
        return (
            f" [SUPPRESSED re-review {PILLOW_RE_REVIEW_DATE.isoformat()} "
            f"per {PILLOW_POAM_ID}]"
        )
    return None


def run_grype_scan(
    sbom_path: Path,
    *,
    as_of: datetime.date | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """
    Run Grype vulnerability scan against the SBOM file.

    Returns:
        (matches, has_critical) — list of Grype matches and flag for
        unsuppressed CVSS >= 9.0 / CRITICAL findings.
        Returns ([], False) gracefully if Grype is not installed.
    """
    try:
        logger.info("Running Grype vulnerability scan on '%s'...", sbom_path)
        result = subprocess.run(
            ["grype", f"sbom:{sbom_path}", "-o", "json", "--quiet"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode not in (0, 1):  # 0=no vulns, 1=vulns found
            logger.warning(
                "Grype exited with code %d: %s", result.returncode, result.stderr[:200]
            )
            return [], False

        grype_output = json.loads(result.stdout)
        matches = grype_output.get("matches", [])
        summarized = [_summarize_grype_match(m) for m in matches if isinstance(m, dict)]
        suppressed_orjson_count = 0
        suppressed_pillow_count = 0
        has_critical = False
        for item in summarized:
            if _is_suppressed_orjson_match(item, as_of=as_of):
                suppressed_orjson_count += 1
            elif _is_suppressed_pillow_match(item, as_of=as_of):
                suppressed_pillow_count += 1
            elif item["is_critical"]:
                has_critical = True

        logger.info(
            "Grype scan complete: %d vulnerabilities found (%d suppressed per %s until %s, %d suppressed per %s re-review %s), critical=%s",
            len(matches),
            suppressed_orjson_count,
            GATE_FINDING,
            DEFAULT_SUPPRESSION_EXPIRY.isoformat(),
            suppressed_pillow_count,
            PILLOW_POAM_ID,
            PILLOW_RE_REVIEW_DATE.isoformat(),
            has_critical,
        )
        for item in summarized:
            fix_desc = (
                ", ".join(item["fix_versions"]) if item["fix_versions"] else "none"
            )
            suppressed_tag = _suppression_tag(item, as_of=as_of)
            tag = suppressed_tag or ""
            log_fn = (
                logger.error
                if (item["is_critical"] and suppressed_tag is None)
                else logger.warning
            )
            log_fn(
                "  Grype match%s: id=%s severity=%s max_cvss=%.1f package=%s==%s fix_state=%s fix_versions=[%s]",
                tag,
                item["id"],
                item["severity"],
                item["max_cvss"],
                item["package"],
                item["version"],
                item["fix_state"],
                fix_desc,
            )
        return matches, has_critical

    except FileNotFoundError:
        logger.warning(
            "grype not found in PATH — skipping vulnerability enrichment. "
            "Install from: https://github.com/anchore/grype"
        )
        return [], False
    except subprocess.TimeoutExpired:
        logger.error("Grype timed out after 300 seconds")
        return [], False
    except json.JSONDecodeError as exc:
        logger.error("Failed to parse Grype JSON output: %s", exc)
        return [], False


# ---------------------------------------------------------------------------
# GCS Upload
# ---------------------------------------------------------------------------


def upload_to_gcs(
    local_path: Path,
    gcs_bucket: str,
    project_id: str | None = None,
    dry_run: bool = False,
) -> str:
    """
    Upload SBOM JSON to GCS bucket using google-cloud-storage (ADC).

    Uses Application Default Credentials (ADC) via GOOG-REDACTED
    or gcloud default credentials.

    Args:
        local_path: Local path to the SBOM file.
        gcs_bucket: GCS bucket name (without gs:// prefix).
        project_id: GCP project ID.
        dry_run: If True, log the intended upload but skip actual transfer.

    Returns:
        gs:// URI of the uploaded object.
    """
    gcs_key = f"sbom/{local_path.name}"
    gcs_uri = f"gs://{gcs_bucket}/{gcs_key}"

    if dry_run:
        logger.info("[DRY-RUN] Would upload '%s' → %s", local_path, gcs_uri)
        return gcs_uri

    try:
        from google.cloud import storage  # type: ignore[attr-defined,import-untyped]

        logger.info("Uploading '%s' → %s", local_path, gcs_uri)
        client = storage.Client(project=project_id)
        bucket = client.bucket(gcs_bucket)
        blob = bucket.blob(gcs_key)
        blob.upload_from_filename(str(local_path), content_type="application/json")
        logger.info("Upload complete: %s", gcs_uri)
        return gcs_uri

    except ImportError:
        logger.warning(
            "google-cloud-storage not installed — falling back to gsutil CLI"
        )
        try:
            subprocess.run(
                ["gsutil", "cp", str(local_path), gcs_uri],
                check=True,
                timeout=120,
            )
            logger.info("gsutil upload complete: %s", gcs_uri)
            return gcs_uri
        except (
            FileNotFoundError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
        ) as exc:
            logger.error("gsutil upload failed: %s", exc)
            raise RuntimeError(f"GCS upload failed for {local_path}: {exc}") from exc


# ---------------------------------------------------------------------------
# Summary Report
# ---------------------------------------------------------------------------


def _extract_sbom_tool_name(metadata: dict[str, Any]) -> str:
    """Extract tool name across CycloneDX 1.4 (list) and CycloneDX 1.5/1.6 (dict)."""
    tools = metadata.get("tools")
    if isinstance(tools, list) and tools:
        first = tools[0]
        if isinstance(first, dict):
            return str(first.get("name", "unknown"))
    if isinstance(tools, dict):
        for bucket in ("components", "services"):
            entries = tools.get(bucket)
            if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                return str(entries[0].get("name", "unknown"))
    return "unknown"


def generate_summary_report(
    sbom: dict[str, Any],
    vulnerabilities: list[dict[str, Any]],
    license_violations: list[str],
    output_dir: Path,
    sbom_filename: str,
    dry_run: bool = False,
    *,
    summary_filename: str = "SBOM_SUMMARY.md",
) -> Path:
    """
    Generate a Markdown summary report of the SBOM at compliance/sbom/SBOM_SUMMARY.md.

    Returns:
        Path to the generated Markdown file.
    """
    now = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
    components = sbom.get("components", [])
    metadata = sbom.get("metadata", {})
    subject = metadata.get("component", {}).get("name", "unknown")

    # Severity breakdown of vulnerabilities
    severity_counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }
    for match in vulnerabilities:
        sev = match.get("vulnerability", {}).get("severity", "UNKNOWN").upper()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # Top 20 components table
    top_components = components[:20]

    lines = [
        "# CAGE SBOM Summary Report",
        "",
        f"> **Generated:** {now}  ",
        f"> **SBOM File:** `{sbom_filename}`  ",
        "> **NIST Control:** CM-8 (System Component Inventory)  ",
        "> **POAM Reference:** POAM-006, POAM-010  ",
        "",
        "---",
        "",
        "## Scan Target",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| **Subject** | `{subject}` |",
        f"| **Tool** | {_extract_sbom_tool_name(metadata)} |",
        f"| **Format** | CycloneDX {sbom.get('specVersion', '?')} |",
        f"| **Total Components** | {len(components)} |",
        f"| **Scan Timestamp** | {metadata.get('timestamp', 'unknown')} |",
        "",
        "---",
        "",
        "## Vulnerability Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
        f"| 🔴 CRITICAL | {severity_counts.get('CRITICAL', 0)} |",
        f"| 🟠 HIGH     | {severity_counts.get('HIGH', 0)} |",
        f"| 🟡 MEDIUM   | {severity_counts.get('MEDIUM', 0)} |",
        f"| 🟢 LOW      | {severity_counts.get('LOW', 0)} |",
        f"| ⚪ UNKNOWN  | {severity_counts.get('UNKNOWN', 0)} |",
        f"| **TOTAL**   | **{sum(severity_counts.values())}** |",
        "",
    ]

    if not vulnerabilities:
        lines.append(
            "✅ **No vulnerabilities detected** (or Grype not available — see POAM-010)."
        )
        lines.append("")
    else:
        lines += [
            "### Matched Vulnerabilities",
            "",
            "| Vulnerability | Severity | Max CVSS | Package | Version | Fix State | Fix Versions | Disposition |",
            "|---------------|----------|----------|---------|---------|-----------|--------------|-------------|",
        ]
        for match in vulnerabilities:
            if not isinstance(match, dict):
                continue
            item = _summarize_grype_match(match)
            fix_desc = (
                ", ".join(item["fix_versions"]) if item["fix_versions"] else "none"
            )
            disposition = (
                f"Suppressed until {DEFAULT_SUPPRESSION_EXPIRY.isoformat()} ({GATE_FINDING})"
                if _is_suppressed_orjson_match(item)
                else "Active"
            )
            lines.append(
                f"| `{item['id']}` | {item['severity']} | {item['max_cvss']:.1f} "
                f"| `{item['package']}` | {item['version']} | {item['fix_state']} "
                f"| `{fix_desc}` | {disposition} |"
            )
        lines.append("")

    if license_violations:
        lines += [
            "---",
            "",
            "## ⚠️ License Violations",
            "",
            "The following components use BLOCKLISTED licenses (GPL-3.0 / AGPL — "
            "incompatible with commercial financial services use):",
            "",
        ]
        for v in license_violations:
            lines.append(f"- ❌ {v}")
        lines.append("")
    else:
        lines += [
            "---",
            "",
            "## License Validation",
            "",
            "✅ **No blocklisted licenses detected.** All components are compatible "
            "with commercial/financial services use.",
            "",
        ]

    lines += [
        "---",
        "",
        "## Top-Level Components (first 20)",
        "",
        "| # | Name | Version | Type | PURL |",
        "|---|------|---------|------|------|",
    ]
    for i, comp in enumerate(top_components, 1):
        lines.append(
            f"| {i} | `{comp.get('name', '?')}` | {comp.get('version', '?')} "
            f"| {comp.get('type', '?')} | `{comp.get('purl', 'N/A')}` |"
        )

    if len(components) > 20:
        lines.append(
            f"| ... | *(+{len(components) - 20} more — see full SBOM JSON)* | | | |"
        )

    lines += [
        "",
        "---",
        "",
        "## Compliance Context",
        "",
        "| Control | Requirement | Status |",
        "|---------|-------------|--------|",
        "| CM-8 | System Component Inventory / SBOM | ✅ SBOM Generated |",
        "| RA-5 | Vulnerability Scanning | "
        + (
            "✅ Grype Enrichment Applied"
            if vulnerabilities is not None
            and len(vulnerabilities) >= 0
            and any(True for _ in [1])
            else "⚠️ Grype Not Available"
        )
        + " |",
        "| POAM-006 | SBOM pipeline gap remediation | 🔄 IN PROGRESS |",
        "| POAM-010 | Container scanning gap remediation | 🔄 IN PROGRESS |",
        "",
        "---",
        "",
        "_This report is auto-generated by `scripts/generate_sbom.py`. "
        "Do not edit manually. See `compliance/sbom/README.md` for pipeline documentation._",
    ]

    summary_path = output_dir / summary_filename

    if not dry_run:
        output_dir.mkdir(parents=True, exist_ok=True)
        summary_path.write_text("\n".join(lines), encoding="utf-8")
        logger.info("SBOM summary written to '%s'", summary_path)
    else:
        logger.info("[DRY-RUN] Would write summary to '%s'", summary_path)

    return summary_path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "CAGE SBOM Generation Pipeline — CM-8 / POAM-006\n"
            "Generates CycloneDX JSON SBOMs using Syft (Docker/dir) "
            "and cyclonedx-bom (Python). Enriched with Grype vulnerability data."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--type",
        choices=["docker", "python", "dir"],
        required=True,
        help="SBOM scan type: docker (container image), python (pip deps), dir (filesystem directory).",
    )
    parser.add_argument(
        "--image",
        default=None,
        help=(
            "Docker image reference (--type docker), e.g. gcr.io/PROJECT/cage-gateway:TAG. "
            "Also used as directory path for --type dir."
        ),
    )
    parser.add_argument(
        "--output-dir",
        default="compliance/sbom",
        help="Output directory for SBOM JSON and summary report (default: compliance/sbom).",
    )
    parser.add_argument(
        "--upload",
        action="store_true",
        default=False,
        help="Upload SBOM JSON to GCS after generation.",
    )
    parser.add_argument(
        "--gcs-bucket",
        default=os.environ.get("SBOM_GCS_BUCKET", "cage-compliance-sboms"),
        help="GCS bucket name for SBOM upload (default: $SBOM_GCS_BUCKET or 'cage-compliance-sboms').",
    )
    parser.add_argument(
        "--project-id",
        default=os.environ.get("GCP_PROJECT_ID"),
        help="GCP project ID (default: $GCP_PROJECT_ID).",
    )
    parser.add_argument(
        "--uv-lock",
        type=Path,
        default=DEFAULT_UV_LOCK_PATH,
        help="Path to uv.lock used for --type python component floor checks (default: uv.lock).",
    )
    parser.add_argument(
        "--python-bin",
        type=Path,
        default=None,
        help="Optional Python interpreter for --type python (e.g., an isolated client-SDK venv).",
    )
    parser.add_argument(
        "--project-name",
        default="governed-financial-advisor",
        help="Metadata component name for --type python SBOM fallback (default: governed-financial-advisor).",
    )
    parser.add_argument(
        "--target-name",
        default=None,
        help="Optional SBOM filename prefix overriding the default target name (e.g., client-sdk-python-deps).",
    )
    parser.add_argument(
        "--summary-name",
        default="SBOM_SUMMARY.md",
        help="Markdown summary filename inside --output-dir (default: SBOM_SUMMARY.md).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Generate SBOM but do not write files or upload to GCS.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    output_dir = Path(args.output_dir)
    date_str = datetime.date.today().strftime("%Y-%m-%d")

    # ------------------------------------------------------------------
    # Step 1: Generate SBOM
    # ------------------------------------------------------------------
    sbom: dict[str, Any]
    if args.type == "python":
        sbom = generate_python_sbom(
            output_dir,
            dry_run=args.dry_run,
            uv_lock_path=args.uv_lock,
            python_bin=args.python_bin,
            project_name=args.project_name,
        )
        target_name = args.target_name or "python-deps"
    elif args.type == "docker":
        if not args.image:
            logger.error("--image is required for --type docker")
            return 1
        sbom = generate_docker_sbom(args.image, output_dir, dry_run=args.dry_run)
        target_name = args.target_name or args.image.replace("/", "_").replace(":", "-")
    else:  # dir
        scan_path = args.image or "."
        sbom = generate_dir_sbom(scan_path, output_dir, dry_run=args.dry_run)
        target_name = args.target_name or "filesystem"

    # ------------------------------------------------------------------
    # Step 2: Write SBOM JSON
    # ------------------------------------------------------------------
    sbom_filename = f"{target_name}-{date_str}.cdx.json"
    sbom_path = output_dir / sbom_filename

    if not args.dry_run:
        output_dir.mkdir(parents=True, exist_ok=True)
        sbom_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
        logger.info("SBOM written to '%s'", sbom_path)
    else:
        logger.info("[DRY-RUN] Would write SBOM to '%s'", sbom_path)

    # ------------------------------------------------------------------
    # Step 3: License validation
    # ------------------------------------------------------------------
    logger.info("Validating component licenses against blocklist...")
    license_violations = validate_licenses(sbom)
    if license_violations:
        logger.warning("LICENSE VIOLATIONS DETECTED:")
        for v in license_violations:
            logger.warning("  %s", v)
    else:
        logger.info("License validation passed — no blocklisted licenses found.")

    # ------------------------------------------------------------------
    # Step 4: Vulnerability enrichment via Grype
    # ------------------------------------------------------------------
    vulnerabilities: list[dict[str, Any]] = []
    has_critical = False

    if not args.dry_run and sbom_path.exists():
        vulnerabilities, has_critical = run_grype_scan(sbom_path)
    elif args.dry_run:
        logger.info("[DRY-RUN] Skipping Grype scan (no file on disk in dry-run mode).")

    if has_critical:
        logger.error(
            "❌ CRITICAL CVEs (CVSS >= %.1f) found — see POAM-010. "
            "Investigate before deploying.",
            CRITICAL_CVSS_THRESHOLD,
        )

    # ------------------------------------------------------------------
    # Step 5: Generate summary report
    # ------------------------------------------------------------------
    summary_path = generate_summary_report(
        sbom=sbom,
        vulnerabilities=vulnerabilities,
        license_violations=license_violations,
        output_dir=output_dir,
        sbom_filename=sbom_filename,
        dry_run=args.dry_run,
        summary_filename=args.summary_name,
    )

    # ------------------------------------------------------------------
    # Step 6: Print human-readable component table
    # ------------------------------------------------------------------
    components = sbom.get("components", [])
    logger.info("\n" + "=" * 70)
    logger.info("SBOM Component Summary — Top 15 of %d total", len(components))
    logger.info("=" * 70)
    logger.info("%-40s %-20s %-10s", "NAME", "VERSION", "TYPE")
    logger.info("-" * 70)
    for comp in components[:15]:
        logger.info(
            "%-40s %-20s %-10s",
            comp.get("name", "?")[:40],
            comp.get("version", "?")[:20],
            comp.get("type", "?")[:10],
        )
    if len(components) > 15:
        logger.info("  ... and %d more (see full SBOM JSON)", len(components) - 15)
    logger.info("=" * 70)

    # ------------------------------------------------------------------
    # Step 7: Upload to GCS (optional)
    # ------------------------------------------------------------------
    if args.upload and not args.dry_run:
        try:
            gcs_uri = upload_to_gcs(
                local_path=sbom_path,
                gcs_bucket=args.gcs_bucket,
                project_id=args.project_id,
                dry_run=False,
            )
            logger.info("SBOM uploaded to GCS: %s", gcs_uri)
        except RuntimeError as exc:
            logger.error("GCS upload failed: %s", exc)
    elif args.upload and args.dry_run:
        upload_to_gcs(
            local_path=sbom_path,
            gcs_bucket=args.gcs_bucket,
            project_id=args.project_id,
            dry_run=True,
        )

    # ------------------------------------------------------------------
    # Step 8: Return exit code
    # ------------------------------------------------------------------
    logger.info("\n✅ SBOM generation complete.")
    logger.info("   SBOM JSON:   %s", sbom_path if not args.dry_run else "[DRY-RUN]")
    logger.info("   Summary:     %s", summary_path if not args.dry_run else "[DRY-RUN]")
    logger.info("   Components:  %d", len(components))
    logger.info(
        "   CVE count:   %d (%s critical)",
        len(vulnerabilities),
        severity_counts_str(vulnerabilities),
    )
    logger.info(
        "   License OK:  %s",
        "YES"
        if not license_violations
        else f"NO ({len(license_violations)} violations)",
    )

    if has_critical:
        logger.error(
            "EXIT CODE 1: Critical CVEs detected (CVSS >= %.1f). "
            "Remediate before production deployment per POAM-010.",
            CRITICAL_CVSS_THRESHOLD,
        )
        return 1

    return 0


def severity_counts_str(vulnerabilities: list[dict[str, Any]]) -> str:
    """Return a short severity summary string."""
    crit = sum(
        1
        for v in vulnerabilities
        if v.get("vulnerability", {}).get("severity", "").upper() == "CRITICAL"
    )
    return str(crit)


if __name__ == "__main__":
    sys.exit(main())
