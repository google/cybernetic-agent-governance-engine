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

"""Regional HITL Constants Tests

Verifies that HITL regulatory constants are correctly loaded from regional
baseline JSONs and that regional behavior parity is maintained across
US_FED, EU_ECB, and APAC_MAS configurations.

These tests ensure that config/compliance/*_BASELINE.json files (the files
loaded by _load_hitl_constants_from_baselines) contain complete and well-formed
_hitl sections with region-specific citations, SLA hours, PII retention
authorities, and injection citations, and verify fail-closed refusal on missing
or malformed inputs (POAM-2026-306).

Markers: pytest.mark.local, pytest.mark.unit
"""

import importlib
import json
import logging
import shutil
from pathlib import Path
from typing import Any

import pytest

from src.gateway.governance import constants as const_mod
from src.gateway.governance.env_posture import SUPPORTED_REGIONS
from src.gateway.governance.jurisdiction.catalog import (
    compute_manifest_sha256,
    resolve_artifact,
)


def _compliance_baseline_path(region: str) -> Path:
    return resolve_artifact(region, f"config/compliance/{region}_BASELINE.json")


@pytest.mark.local
@pytest.mark.unit
class TestHitlConstantsInBaselines:
    """Verify that HITL constants are present in all regional compliance baselines."""

    @pytest.mark.parametrize("region", ["US_FED", "EU_ECB", "APAC_MAS"])
    def test_baseline_contains_hitl_section(self, region: str):
        """Verify that each regional baseline contains a _hitl section."""
        baseline_path = _compliance_baseline_path(region)
        assert baseline_path.exists(), f"Baseline not found: {baseline_path}"

        with open(baseline_path, encoding="utf-8") as f:
            baseline = json.load(f)

        assert "_hitl" in baseline, f"{region} baseline missing _hitl section"

    @pytest.mark.parametrize("region", ["US_FED", "EU_ECB", "APAC_MAS"])
    def test_hitl_section_has_required_keys(self, region: str):
        """Verify that _hitl section contains citation, sla_hours, etc."""
        baseline_path = _compliance_baseline_path(region)

        with open(baseline_path, encoding="utf-8") as f:
            baseline = json.load(f)

        hitl = baseline.get("_hitl", {})

        # Required keys in _hitl section
        required_keys = [
            "citation",
            "sla_hours",
            "pii_retention_authority",
            "injection_citation",
        ]

        for key in required_keys:
            assert key in hitl, f"{region} _hitl section missing key: {key}"

    @pytest.mark.parametrize(
        "region,expected_substring",
        [
            ("US_FED", "NIST AI 600-1 §2.7"),
            ("EU_ECB", "EU AI Act Art. 14"),
            ("APAC_MAS", "MAS FEAT Principles 7, 10-11"),
        ],
    )
    def test_hitl_citations_are_region_specific(
        self, region: str, expected_substring: str
    ):
        """Verify that HITL citations are region-specific."""
        baseline_path = _compliance_baseline_path(region)

        with open(baseline_path, encoding="utf-8") as f:
            baseline = json.load(f)

        hitl = baseline.get("_hitl", {})
        actual_citation = hitl.get("citation", "")

        assert expected_substring in actual_citation, (
            f"{region} citation mismatch: expected '{expected_substring}' in '{actual_citation}'"
        )

    @pytest.mark.parametrize("region", ["US_FED", "EU_ECB", "APAC_MAS"])
    def test_hitl_sla_hours_is_numeric(self, region: str):
        """Verify that sla_hours is a numeric value."""
        baseline_path = _compliance_baseline_path(region)

        with open(baseline_path, encoding="utf-8") as f:
            baseline = json.load(f)

        hitl = baseline.get("_hitl", {})
        sla_hours = hitl.get("sla_hours")

        assert isinstance(sla_hours, (int, float)), (
            f"{region} sla_hours must be numeric, got {type(sla_hours)}"
        )
        assert sla_hours > 0, f"{region} sla_hours must be positive"


@pytest.mark.local
@pytest.mark.unit
class TestHitlConstantsLoading:
    """Verify that HITL constants are correctly loaded from baselines."""

    def test_load_hitl_constants_from_baselines(self):
        """Invoke the real loader via catalog resolution and verify all regions populate."""
        const_mod.HITL_CITATIONS.clear()
        const_mod.HITL_SLA_HOURS.clear()
        const_mod.PII_RETENTION_AUTHORITY.clear()
        const_mod.INJECTION_CITATION.clear()

        const_mod._load_hitl_constants_from_baselines()

        expected_regions = set(SUPPORTED_REGIONS)
        assert set(const_mod.HITL_CITATIONS) == expected_regions
        assert set(const_mod.HITL_SLA_HOURS) == expected_regions
        assert set(const_mod.PII_RETENTION_AUTHORITY) == expected_regions
        assert set(const_mod.INJECTION_CITATION) == expected_regions

    def test_hitl_citations_are_nonempty_strings(self):
        """Verify that HITL_CITATIONS contains nonempty strings for all regions."""
        if not const_mod.HITL_CITATIONS:
            importlib.reload(const_mod)
        assert set(const_mod.HITL_CITATIONS) == set(SUPPORTED_REGIONS)

        for region, citation in const_mod.HITL_CITATIONS.items():
            assert isinstance(citation, str), f"{region} citation must be a string"
            assert len(citation.strip()) > 0, f"{region} citation must be non-empty"

    def test_hitl_sla_hours_are_positive_numbers(self):
        """Verify that HITL_SLA_HOURS contains positive numbers for all regions."""
        if not const_mod.HITL_SLA_HOURS:
            importlib.reload(const_mod)
        assert set(const_mod.HITL_SLA_HOURS) == set(SUPPORTED_REGIONS)

        for region, sla_hours in const_mod.HITL_SLA_HOURS.items():
            assert isinstance(sla_hours, (int, float)), (
                f"{region} SLA hours must be numeric"
            )
            assert sla_hours > 0, f"{region} SLA hours must be positive"

    def test_pii_retention_authority_are_nonempty_strings(self):
        """Verify that PII_RETENTION_AUTHORITY contains nonempty strings for all regions."""
        if not const_mod.PII_RETENTION_AUTHORITY:
            importlib.reload(const_mod)
        assert set(const_mod.PII_RETENTION_AUTHORITY) == set(SUPPORTED_REGIONS)

        for region, authority in const_mod.PII_RETENTION_AUTHORITY.items():
            assert isinstance(authority, str), (
                f"{region} PII authority must be a string"
            )
            assert len(authority.strip()) > 0, (
                f"{region} PII authority must be non-empty"
            )

    def test_injection_citation_are_nonempty_strings(self):
        """Verify that INJECTION_CITATION contains nonempty strings for all regions."""
        if not const_mod.INJECTION_CITATION:
            importlib.reload(const_mod)
        assert set(const_mod.INJECTION_CITATION) == set(SUPPORTED_REGIONS)

        for region, citation in const_mod.INJECTION_CITATION.items():
            assert isinstance(citation, str), (
                f"{region} injection citation must be a string"
            )
            assert len(citation.strip()) > 0, (
                f"{region} injection citation must be non-empty"
            )


@pytest.mark.local
@pytest.mark.unit
class TestRegionalBehaviorParity:
    """Verify that regional behavior is consistent across regions (G8)."""

    def test_all_regions_have_same_hitl_keys(self):
        """Verify that every supported region populates all four HITL/citation dicts."""
        if not const_mod.HITL_CITATIONS:
            importlib.reload(const_mod)

        expected_regions = set(SUPPORTED_REGIONS)
        assert set(const_mod.HITL_CITATIONS) == expected_regions
        assert set(const_mod.HITL_SLA_HOURS) == expected_regions
        assert set(const_mod.PII_RETENTION_AUTHORITY) == expected_regions
        assert set(const_mod.INJECTION_CITATION) == expected_regions

    def test_us_fed_baseline_has_expected_hitl_values(self):
        """Verify that US_FED compliance baseline JSON has expected HITL values."""
        from src.gateway.governance.jurisdiction.catalog import resolve_artifact

        baseline_path = resolve_artifact(
            "US_FED", "config/compliance/US_FED_BASELINE.json"
        )
        with open(baseline_path, encoding="utf-8") as fh:
            baseline = json.load(fh)

        hitl = baseline.get("_hitl", {})
        assert "NIST AI 600-1 §2.7" in hitl.get("citation", "")
        assert "SR 26-2 Footnote 3" in hitl.get("citation", "")
        assert hitl.get("sla_hours") == 4.0
        assert (
            hitl.get("injection_citation")
            == "AI 600-1 §2.9 (Information Security — prompt injection)"
        )

    def test_eu_ecb_baseline_has_expected_hitl_values(self):
        """Verify that EU_ECB compliance baseline JSON has expected HITL values."""
        from src.gateway.governance.jurisdiction.catalog import resolve_artifact

        baseline_path = resolve_artifact(
            "EU_ECB", "config/compliance/EU_ECB_BASELINE.json"
        )
        with open(baseline_path, encoding="utf-8") as fh:
            baseline = json.load(fh)

        hitl = baseline.get("_hitl", {})
        assert "EU AI Act Art. 14" in hitl.get("citation", "")
        assert "GDPR Art. 22(3)" in hitl.get("citation", "")
        assert hitl.get("sla_hours") == 4.0
        assert (
            hitl.get("injection_citation")
            == "EU AI Act Article 15 (accuracy, robustness and cybersecurity)"
        )

    def test_apac_mas_baseline_has_expected_hitl_values(self):
        """Verify that APAC_MAS compliance baseline JSON has expected HITL values."""
        from src.gateway.governance.jurisdiction.catalog import resolve_artifact

        baseline_path = resolve_artifact(
            "APAC_MAS", "config/compliance/APAC_MAS_BASELINE.json"
        )
        with open(baseline_path, encoding="utf-8") as fh:
            baseline = json.load(fh)

        hitl = baseline.get("_hitl", {})
        assert "MAS FEAT Principles 7, 10-11" in hitl.get("citation", "")
        assert hitl.get("sla_hours") == 4.0
        assert (
            hitl.get("injection_citation")
            == "MAS FEAT Principle 4 (AIDA decisions behave as designed)"
        )

    def test_unified_sla_hours_and_no_dead_hitl_duplicates(self):
        """POAM-2026-129: uniform 4.0h internal SLA matches DeferQueue._DEFAULT_TTL; no duplicate copies remain."""
        from src.gateway.governance.defer_queue import _DEFAULT_TTL

        if not const_mod.HITL_SLA_HOURS:
            importlib.reload(const_mod)

        expected_hours = _DEFAULT_TTL / 3600.0
        assert expected_hours == 4.0
        assert all(
            const_mod.HITL_SLA_HOURS[r] == expected_hours for r in SUPPORTED_REGIONS
        )

        repo_root = Path(__file__).parent.parent
        assert not (repo_root / "src" / "cage_finance" / "constants.py").exists()
        for region in SUPPORTED_REGIONS:
            thresh = json.loads(
                resolve_artifact(
                    region,
                    f"config/thresholds/{region}_BASELINE.json",
                    repo_root=repo_root,
                ).read_text(encoding="utf-8")
            )
            assert "_hitl" not in thresh, (
                f"Dead duplicate _hitl key must not remain in config/thresholds/{region}_BASELINE.json"
            )


def _copy_compliance_baselines(tmp_path: Path) -> Path:
    dst_dir = tmp_path / "compliance"
    dst_dir.mkdir(parents=True, exist_ok=True)
    for region in SUPPORTED_REGIONS:
        shutil.copy2(
            resolve_artifact(region, f"config/compliance/{region}_BASELINE.json"),
            dst_dir / f"{region}_BASELINE.json",
        )
    return dst_dir


@pytest.mark.local
@pytest.mark.unit
class TestHitlLoaderFailClosed:
    """Planted-defect tests proving _load_hitl_constants_from_baselines fails closed."""

    def test_missing_baseline_file_fails_closed_at_error_level(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        missing = comp_dir / "APAC_MAS_BASELINE.json"
        missing.unlink()
        before_pii = dict(const_mod.PII_RETENTION_AUTHORITY)

        with (
            caplog.at_level(logging.ERROR, logger="Gateway.Governance.Constants"),
            pytest.raises(RuntimeError, match="APAC_MAS_BASELINE.json"),
        ):
            const_mod._load_hitl_constants_from_baselines(comp_dir)

        assert any(
            rec.levelno >= logging.ERROR and "APAC_MAS_BASELINE.json" in rec.message
            for rec in caplog.records
        )
        # Failed load must be atomic and never partially overwrite module dicts.
        assert const_mod.PII_RETENTION_AUTHORITY == before_pii

    def test_malformed_json_fails_closed_at_error_level(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        bad = comp_dir / "EU_ECB_BASELINE.json"
        bad.write_text("{not valid json", encoding="utf-8")

        with (
            caplog.at_level(logging.ERROR, logger="Gateway.Governance.Constants"),
            pytest.raises(RuntimeError, match="EU_ECB_BASELINE.json"),
        ):
            const_mod._load_hitl_constants_from_baselines(comp_dir)

        assert any(
            rec.levelno >= logging.ERROR and "EU_ECB_BASELINE.json" in rec.message
            for rec in caplog.records
        )

    def test_non_object_json_root_fails_closed(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        bad = comp_dir / "US_FED_BASELINE.json"
        bad.write_text("[]", encoding="utf-8")

        with (
            caplog.at_level(logging.ERROR, logger="Gateway.Governance.Constants"),
            pytest.raises(RuntimeError, match="US_FED_BASELINE.json"),
        ):
            const_mod._load_hitl_constants_from_baselines(comp_dir)

        assert any(
            rec.levelno >= logging.ERROR and "US_FED_BASELINE.json" in rec.message
            for rec in caplog.records
        )

    @pytest.mark.parametrize("mode", ["absent", "empty", "non_dict"])
    def test_missing_or_invalid_hitl_section_fails_closed(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, mode: str
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        bad = comp_dir / "APAC_MAS_BASELINE.json"
        data = json.loads(bad.read_text(encoding="utf-8"))
        if mode == "absent":
            del data["_hitl"]
        elif mode == "empty":
            data["_hitl"] = {}
        else:
            data["_hitl"] = ["not-a-dict"]
        bad.write_text(json.dumps(data), encoding="utf-8")

        with (
            caplog.at_level(logging.ERROR, logger="Gateway.Governance.Constants"),
            pytest.raises(RuntimeError, match="_hitl"),
        ):
            const_mod._load_hitl_constants_from_baselines(comp_dir)

        assert any(
            rec.levelno >= logging.ERROR
            and "APAC_MAS_BASELINE.json" in rec.message
            and "_hitl" in rec.message
            for rec in caplog.records
        )

    @pytest.mark.parametrize(
        "key",
        ["citation", "sla_hours", "pii_retention_authority", "injection_citation"],
    )
    def test_missing_hitl_key_fails_closed_naming_file_and_key(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, key: str
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        bad = comp_dir / "APAC_MAS_BASELINE.json"
        data = json.loads(bad.read_text(encoding="utf-8"))
        del data["_hitl"][key]
        bad.write_text(json.dumps(data), encoding="utf-8")

        with (
            caplog.at_level(logging.ERROR, logger="Gateway.Governance.Constants"),
            pytest.raises(RuntimeError, match=key),
        ):
            const_mod._load_hitl_constants_from_baselines(comp_dir)

        assert any(
            rec.levelno >= logging.ERROR
            and "APAC_MAS_BASELINE.json" in rec.message
            and key in rec.message
            for rec in caplog.records
        )

    @pytest.mark.parametrize(
        ("key", "bad_value"),
        [
            ("citation", ""),
            ("citation", "   "),
            ("pii_retention_authority", None),
            ("injection_citation", 123),
            ("sla_hours", 0),
            ("sla_hours", -2.5),
            ("sla_hours", "four"),
            ("sla_hours", True),
        ],
    )
    def test_invalid_hitl_key_value_fails_closed(
        self, tmp_path: Path, key: str, bad_value: Any
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        bad = comp_dir / "EU_ECB_BASELINE.json"
        data = json.loads(bad.read_text(encoding="utf-8"))
        data["_hitl"][key] = bad_value
        bad.write_text(json.dumps(data), encoding="utf-8")

        with pytest.raises(RuntimeError, match=key):
            const_mod._load_hitl_constants_from_baselines(comp_dir)

    def test_import_time_default_path_resolution_fails_closed_when_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        comp_dir = _copy_compliance_baselines(tmp_path)
        (comp_dir / "APAC_MAS_BASELINE.json").unlink()
        target_dir = tmp_path / "config" / "compliance"
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(comp_dir), str(target_dir))
        fake_const = tmp_path / "src" / "gateway" / "governance" / "constants.py"
        fake_const.parent.mkdir(parents=True, exist_ok=True)
        fake_const.write_text("", encoding="utf-8")

        monkeypatch.setattr(const_mod, "__file__", str(fake_const))
        # Missing catalog fails closed immediately before baseline lookup
        with pytest.raises(RuntimeError, match="Jurisdiction catalog file not found"):
            const_mod._load_hitl_constants_from_baselines()

        # With catalog present as in-tree entries but APAC_MAS_BASELINE.json missing,
        # fails closed naming the baseline regardless of whether repo APAC_MAS is relocated.
        repo_root = Path(__file__).resolve().parents[1]
        cat_doc = json.loads(
            (repo_root / "config" / "jurisdictions.json").read_text(encoding="utf-8")
        )
        for entry in cat_doc.get("jurisdictions", {}).values():
            if isinstance(entry, dict) and entry.get("origin") == "package":
                for pkg_only_key in (
                    "kind",
                    "distribution",
                    "version",
                    "content_tree_sha256",
                    "artifacts",
                ):
                    entry.pop(pkg_only_key, None)
                entry["origin"] = "in_tree"
                entry["trust_tier"] = "core"
                if isinstance(entry.get("attestation"), dict):
                    entry["attestation"]["mode"] = "in_tree_git"
        cat_doc["manifest_sha256"] = compute_manifest_sha256(cat_doc["jurisdictions"])
        (tmp_path / "config" / "jurisdictions.json").write_text(
            json.dumps(cat_doc, indent=2) + "\n", encoding="utf-8"
        )
        with pytest.raises(RuntimeError, match="APAC_MAS_BASELINE.json"):
            const_mod._load_hitl_constants_from_baselines()
