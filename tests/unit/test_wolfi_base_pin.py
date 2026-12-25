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

"""Digest-pin uniformity & clean-baseline guard for Wolfi Dockerfiles (POAM-2026-287)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from scripts.check_orjson_closure import (
    DEFAULT_SUPPRESSION_EXPIRY,
    TRIVYIGNORE_ORJSON_CVES,
)
from scripts.generate_sbom import PILLOW_RE_REVIEW_DATE, PILLOW_VULN_ID

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_WOLFI_DIGEST = (
    "sha256:08fde33c72c0d405d41a7176291e445d12572ce9adc8fe494aa0be6e92f826a5"
)

WOLFI_DOCKERFILES: tuple[Path, ...] = (
    REPO_ROOT / "Dockerfile",
    REPO_ROOT / "src" / "gateway" / "Dockerfile",
    REPO_ROOT / "src" / "compliance_bridge" / "Dockerfile",
    REPO_ROOT / "src" / "integrations" / "inference_stub" / "Dockerfile",
    REPO_ROOT / "packages" / "cage-conformance" / "Dockerfile",
    REPO_ROOT / "deployment" / "docker" / "Dockerfile.nemo",
    REPO_ROOT / "deployment" / "docker" / "Dockerfile.lula",
)

_WOLFI_ARG_RE = re.compile(
    r"^ARG\s+WOLFI_BASE=cgr\.dev/chainguard/wolfi-base@(sha256:[0-9a-f]{64})\s*$",
    re.MULTILINE,
)


def test_all_wolfi_dockerfiles_pin_same_patched_digest() -> None:
    """Keep WOLFI_BASE aligned across all 7 Dockerfiles (POAM-2026-287)."""
    digests: dict[str, str] = {}
    for df in WOLFI_DOCKERFILES:
        text = df.read_text(encoding="utf-8")
        match = _WOLFI_ARG_RE.search(text)
        assert match is not None, f"Missing digest-pinned ARG WOLFI_BASE in {df}"
        digests[str(df.relative_to(REPO_ROOT))] = match.group(1)

    assert len(set(digests.values())) == 1, f"Divergent WOLFI_BASE digests: {digests}"
    assert next(iter(digests.values())) == EXPECTED_WOLFI_DIGEST


def test_trivyignore_contains_only_dated_poam_suppressions() -> None:
    """Allow only POAM-2026-311 (orjson) and POAM-2026-328 (pillow) entries in .trivyignore."""
    trivyignore = (REPO_ROOT / ".trivyignore").read_text(encoding="utf-8")
    active = [
        line.strip()
        for line in trivyignore.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    expected = sorted(
        [
            *(
                f"{cve} exp:{DEFAULT_SUPPRESSION_EXPIRY.isoformat()}"
                for cve in TRIVYIGNORE_ORJSON_CVES
            ),
            f"{PILLOW_VULN_ID} exp:{PILLOW_RE_REVIEW_DATE.isoformat()}",
        ]
    )
    assert sorted(active) == expected, (
        f"Unexpected active .trivyignore suppressions: {active} (expected {expected})"
    )
