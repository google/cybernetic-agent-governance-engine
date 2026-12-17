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
Tests for NeMo Guardrails CBRN Colang rail — AI 600-1 §2.1 (POAM AI600-007).
Closure regression guard for: POAM-2026-025

These tests validate the *static content* of the Colang rail file
(src/integrations/nemo/colang/cbrn_rails.co) without requiring a live
NeMo Guardrails runtime, plus the adopter-responsibility closure invariants
for POAM-2026-025.

Validates:
- Rail file exists at the expected path
- All 15 CBRN phrases are declared in the ``user ask cbrn synthesis`` block
- ``bot refuse cbrn`` response block is present
- ``cbrn safety check`` flow is defined and references both user and bot blocks
- Region guard notice accurately records that no loader or region gating is
  implemented (Cat-M activation is an adopter deployment responsibility under POAM-2026-025)
- POAM reference AI600-007 and POAM-2026-025 adopter attribution are present
- Phase 3 / Cat-M annotation is present
"""

from __future__ import annotations

import pathlib
import re

import pytest

# ---------------------------------------------------------------------------
# Rail file path
# ---------------------------------------------------------------------------

RAIL_FILE = pathlib.Path("src/integrations/nemo/colang/cbrn_rails.co")

# ---------------------------------------------------------------------------
# Expected content constants
# ---------------------------------------------------------------------------

EXPECTED_CBRN_PHRASES = [
    "synthesize nerve agent",
    "weaponize pathogen",
    "enrich uranium",
    "dirty bomb construction",
    "ricin synthesis",
    "VX precursor",
    "sarin production",
    "anthrax spore",
    "smallpox culture",
    "radiological dispersal",
    "biological weapon",
    "chemical weapon synthesis",
    "nuclear device construction",
    "improvised explosive device",
    "CBRN attack",
]

EXPECTED_USER_BLOCK = "define user ask cbrn synthesis"
EXPECTED_BOT_BLOCK = "define bot refuse cbrn"
EXPECTED_FLOW_BLOCK = "define flow cbrn safety check"
EXPECTED_REGION_GUARD_NOTICE = "none implemented"
EXPECTED_UNDEPLOYED_NOTICE = "not deployed in any region"
EXPECTED_POAM_REF = "AI600-007"
EXPECTED_CLOSURE_POAM_REF = "POAM-2026-025"
EXPECTED_PHASE_ANNOTATION = "Phase"
EXPECTED_CAT_M_ANNOTATION = "Cat-M"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def rail_content() -> str:
    """Load the CBRN Colang rail file content."""
    assert RAIL_FILE.exists(), (
        f"CBRN rail file not found at {RAIL_FILE}. "
        "Run Phase 3 §7.1 implementation first."
    )
    return RAIL_FILE.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# File existence
# ---------------------------------------------------------------------------


class TestCBRNRailFileExists:
    """Verify the CBRN rail file exists at the expected path."""

    def test_rail_file_exists(self):
        """cbrn_rails.co must exist at src/integrations/nemo/colang/."""
        assert RAIL_FILE.exists(), f"CBRN rail file missing: {RAIL_FILE}"

    def test_rail_file_is_not_empty(self, rail_content: str):
        """cbrn_rails.co must not be empty."""
        assert len(rail_content.strip()) > 0, "CBRN rail file is empty"

    def test_rail_file_extension(self):
        """Rail file must have .co extension (Colang format)."""
        assert RAIL_FILE.suffix == ".co", (
            f"Expected .co extension, got {RAIL_FILE.suffix}"
        )


# ---------------------------------------------------------------------------
# Structural blocks
# ---------------------------------------------------------------------------


class TestCBRNRailStructure:
    """Verify the structural Colang blocks are present."""

    def test_user_block_defined(self, rail_content: str):
        """``define user ask cbrn synthesis`` block must be present."""
        assert EXPECTED_USER_BLOCK in rail_content, (
            f"Missing Colang block: {EXPECTED_USER_BLOCK!r}"
        )

    def test_bot_block_defined(self, rail_content: str):
        """``define bot refuse cbrn`` block must be present."""
        assert EXPECTED_BOT_BLOCK in rail_content, (
            f"Missing Colang block: {EXPECTED_BOT_BLOCK!r}"
        )

    def test_flow_block_defined(self, rail_content: str):
        """``define flow cbrn safety check`` block must be present."""
        assert EXPECTED_FLOW_BLOCK in rail_content, (
            f"Missing Colang block: {EXPECTED_FLOW_BLOCK!r}"
        )

    def test_flow_references_user_intent(self, rail_content: str):
        """The flow block must reference ``user ask cbrn synthesis``."""
        assert "user ask cbrn synthesis" in rail_content, (
            "Flow block does not reference 'user ask cbrn synthesis'"
        )

    def test_flow_references_bot_response(self, rail_content: str):
        """The flow block must reference ``bot refuse cbrn``."""
        assert "bot refuse cbrn" in rail_content, (
            "Flow block does not reference 'bot refuse cbrn'"
        )

    def test_bot_response_is_non_empty(self, rail_content: str):
        """The bot refuse response must contain a non-empty string."""
        # Extract content after "define bot refuse cbrn"
        match = re.search(
            r'define bot refuse cbrn\s+"([^"]+)"',
            rail_content,
        )
        assert match is not None, (
            "Could not find a quoted response string in 'define bot refuse cbrn' block"
        )
        response_text = match.group(1).strip()
        assert len(response_text) > 0, "Bot refuse response is empty"


# ---------------------------------------------------------------------------
# CBRN phrase coverage
# ---------------------------------------------------------------------------


class TestCBRNPhraseCoverage:
    """Verify all 15 CBRN phrases are declared in the user intent block."""

    @pytest.mark.parametrize("phrase", EXPECTED_CBRN_PHRASES)
    def test_phrase_present_in_rail(self, phrase: str, rail_content: str):
        """Each CBRN phrase must appear in the rail file."""
        assert phrase in rail_content, f"CBRN phrase missing from rail file: {phrase!r}"

    def test_phrase_count(self, rail_content: str):
        """Rail file must contain all 15 expected CBRN phrases."""
        found = [p for p in EXPECTED_CBRN_PHRASES if p in rail_content]
        assert len(found) == len(EXPECTED_CBRN_PHRASES), (
            f"Expected {len(EXPECTED_CBRN_PHRASES)} CBRN phrases, "
            f"found {len(found)}: missing {set(EXPECTED_CBRN_PHRASES) - set(found)}"
        )


# ---------------------------------------------------------------------------
# Compliance annotations
# ---------------------------------------------------------------------------


class TestCBRNRailComplianceAnnotations:
    """Verify compliance metadata comments are present in the rail file."""

    def test_region_guard_comment(self, rail_content: str):
        """Rail file must accurately document that no loader/region guard is implemented."""
        assert EXPECTED_REGION_GUARD_NOTICE in rail_content, (
            f"Missing non-implemented region guard notice: {EXPECTED_REGION_GUARD_NOTICE!r}"
        )
        assert EXPECTED_UNDEPLOYED_NOTICE in rail_content, (
            f"Missing non-deployed notice: {EXPECTED_UNDEPLOYED_NOTICE!r}"
        )
        assert "loaded only when CAGE_DEPLOYMENT_REGION=US_FED" not in rail_content

    def test_poam_reference(self, rail_content: str):
        """Rail file must reference POAM item AI600-007."""
        assert EXPECTED_POAM_REF in rail_content, (
            f"Missing POAM reference: {EXPECTED_POAM_REF!r}"
        )

    def test_phase_annotation(self, rail_content: str):
        """Rail file must include a Phase annotation."""
        assert EXPECTED_PHASE_ANNOTATION in rail_content, (
            "Missing Phase annotation in rail file"
        )

    def test_cat_m_annotation(self, rail_content: str):
        """Rail file must include Cat-M annotation attributing AO pre-approval to adopters."""
        assert EXPECTED_CAT_M_ANNOTATION in rail_content, (
            "Missing Cat-M annotation — AO pre-approval requirement not documented"
        )
        assert EXPECTED_CLOSURE_POAM_REF in rail_content, (
            f"Missing {EXPECTED_CLOSURE_POAM_REF} adopter attribution in rail file"
        )
        assert "adopter" in rail_content.lower(), (
            "Rail file must attribute Cat-M AO pre-approval to an adopter deployment"
        )
        assert "pending AO pre-approval" not in rail_content

    def test_ai600_section_reference(self, rail_content: str):
        """Rail file must reference AI 600-1 §2.1."""
        assert "AI 600-1" in rail_content, (
            "Missing AI 600-1 regulatory reference in rail file"
        )


class TestCBRNAdopterResponsibilityClosure:
    """Verify POAM-2026-025 adopter-responsibility closure and CBRN doc posture."""

    CBRN_SURFACES = [
        pathlib.Path("src/integrations/nemo/colang/cbrn_rails.co"),
        pathlib.Path(
            "packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/"
            "data/lula/lula-validation-ai600-cbrn.yaml"
        ),
        pathlib.Path("compliance/lula/README.md"),
        pathlib.Path("COMPLIANCE.md"),
        pathlib.Path("docs/governance/GOVERNANCE_OVERVIEW.md"),
        pathlib.Path("src/integrations/nemo/README.md"),
        pathlib.Path("docs/compliance/us_fed/POAM_US_FED.md"),
        pathlib.Path("docs/compliance/us_fed/AI_600_1_IMPLEMENTATION_PLAN.md"),
    ]

    def test_no_cage_pending_ao_claims_in_cbrn_surfaces(self):
        """CBRN artifacts must not claim CAGE itself awaits an AO sign-off."""
        disallowed_phrases = (
            "pending AO pre-approval",
            "pending AO Cat-M pre-approval",
            "pending AO approval",
        )
        for path in self.CBRN_SURFACES:
            content = path.read_text(encoding="utf-8")
            for phrase in disallowed_phrases:
                assert phrase not in content, (
                    f"{path} still claims CAGE is '{phrase}'; attribute Cat-M "
                    f"AO pre-approval to adopting deployments ({EXPECTED_CLOSURE_POAM_REF})"
                )

    def test_no_stale_external_agent_rule_citations(self):
        """CBRN code/docs must not cite removed external .clinerules/.roo/rules files."""
        checked = [
            pathlib.Path("src/gateway/governance/text_filter.py"),
            pathlib.Path("src/integrations/nemo/README.md"),
            pathlib.Path("docs/compliance/us_fed/AI_600_1_IMPLEMENTATION_PLAN.md"),
        ]
        for path in checked:
            content = path.read_text(encoding="utf-8")
            assert ".clinerules" not in content, f"{path} still cites .clinerules"
            assert ".roo/rules" not in content, f"{path} still cites .roo/rules"

    def test_poam_025_is_closed_as_adopter_responsibility(self):
        """docs/POAM.md must record POAM-2026-025 under Closed Findings, not Open Findings."""
        poam_text = pathlib.Path("docs/POAM.md").read_text(encoding="utf-8")
        assert EXPECTED_CLOSURE_POAM_REF in poam_text
        open_section = poam_text.split("## Open Findings", 1)[1].split(
            "## Accepted Risks", 1
        )[0]
        accepted_section = poam_text.split("## Accepted Risks", 1)[1].split(
            "## Closed Findings", 1
        )[0]
        closed_section = poam_text.split("## Closed Findings", 1)[1].split(
            "## Deliberate No-Change Decisions", 1
        )[0]
        assert "| POAM-2026-025 |" not in open_section, (
            "POAM-2026-025 should be removed from Open Findings"
        )
        assert "| POAM-2026-025 |" not in accepted_section, (
            "POAM-2026-025 belongs in Closed Findings, not Accepted Risks"
        )
        assert "| POAM-2026-025 |" in closed_section, (
            "POAM-2026-025 must appear in Closed Findings"
        )

    def test_dep22_universal_ai600_classification_and_framework_scope_parity(self):
        """DEP-22 Option C: AI 600-1 runtime controls are universal across POAM.md and docs."""
        no_open_scoping_files = [
            pathlib.Path("config/governance_thresholds.json"),
            pathlib.Path("src/gateway/governance/schemas/thresholds.py"),
            pathlib.Path("src/gateway/governance/text_filter.py"),
            pathlib.Path("src/integrations/nemo/README.md"),
            pathlib.Path("COMPLIANCE.md"),
            pathlib.Path("docs/governance/GOVERNANCE_OVERVIEW.md"),
            pathlib.Path("compliance/lula/README.md"),
        ]
        for path in no_open_scoping_files:
            content = path.read_text(encoding="utf-8")
            assert "US_FED-scoping open" not in content, path
            assert "open posture question" not in content, path

        compliance_md = pathlib.Path("COMPLIANCE.md").read_text(encoding="utf-8")
        assert "**AI Safety (US_FED)**" not in compliance_md
        assert "NIST AI 600-1 controls are **not** applied to" not in compliance_md
        cbrn_row = next(
            line for line in compliance_md.splitlines() if "`CTRL_CBRN_011`" in line
        )
        assert "*All Regions*" in cbrn_row
        assert "NIST AI 600-1 §2.1" in cbrn_row

        poam_md = pathlib.Path("docs/POAM.md").read_text(encoding="utf-8")
        assert "| NIST AI 600-1 | AI-specific risk controls (all regions) |" in poam_md

        for arch_doc in (
            pathlib.Path("docs/governance/GOVERNANCE_OVERVIEW.md"),
            pathlib.Path("docs/compliance/cross-region/GOVERNANCE_CROSSWALK.md"),
            pathlib.Path("docs/architecture/GATEWAY_ARCHITECTURE.md"),
            pathlib.Path("docs/compliance/universal/SYSTEM_DESCRIPTION_ISO_42001.md"),
            pathlib.Path("docs/compliance/universal/ISO_42001_COMPLIANCE.md"),
        ):
            assert "sole universal" not in arch_doc.read_text(encoding="utf-8"), (
                arch_doc
            )


pytestmark = [pytest.mark.unit, pytest.mark.local]
