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

"""Regional overlay of ``domains.<section>`` thresholds (kernel, domain-agnostic).

* The merge is a deep overlay with annotation keys stripped, and it fails
  closed on a missing file, a regional section without a global counterpart,
  or a shape change.
* Unknown keys introduced by a region fail governor assembly through the
  domain's own schema.
* Every region's effective finance values (confidence floor, CBF gamma,
  drawdown, consensus, STPA UCA-5/UCA-6/FIN-1/FIN-2) are the ones its
  baseline declares; the universal confidence band is identical everywhere.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.cage_finance.thresholds import FinanceThresholds
from src.gateway.governance.constants import SUPPORTED_REGIONS
from src.gateway.governance.contracts import PluginContribution
from src.gateway.governance.env_posture import DeploymentPosture
from src.gateway.governance.governor.assembly import (
    DecisionFlags,
    GovernorAssemblyError,
    assemble_governor,
)
from src.gateway.governance.jurisdiction import resolve_jurisdiction
from src.gateway.governance.schemas import thresholds as thresholds_module
from src.gateway.governance.schemas.regional_overlay import (
    REGIONAL_THRESHOLDS_DIR,
    RegionalOverlayError,
    load_regional_domains,
    overlay_domains,
)
from src.gateway.governance.schemas.thresholds import (
    GovernanceThresholds,
    load_and_validate_thresholds,
)
from tests.fixtures.governor import allow_opa, clean_stpa

pytestmark = [pytest.mark.unit, pytest.mark.local]

REGIONS = ("US_FED", "EU_ECB", "APAC_MAS")


# ── Merge semantics ──────────────────────────────────────────────────────────


def test_overlay_deep_merges_and_keeps_unset_global_values() -> None:
    base = {"alpha": {"limits": {"low": 1, "high": 9}, "mode": "a", "tags": [1, 2]}}
    overlay = {"alpha": {"limits": {"high": 5}, "tags": [3]}}

    merged = overlay_domains(base, overlay)

    assert merged == {
        "alpha": {"limits": {"low": 1, "high": 5}, "mode": "a", "tags": [3]}
    }


def test_overlay_does_not_mutate_its_inputs() -> None:
    base = {"alpha": {"limits": {"high": 9}}}
    overlay = {"alpha": {"limits": {"high": 5}}}

    overlay_domains(base, overlay)

    assert base == {"alpha": {"limits": {"high": 9}}}
    assert overlay == {"alpha": {"limits": {"high": 5}}}


def test_overlay_strips_annotation_keys_at_every_level() -> None:
    base = {"alpha": {"_comment": "g", "limits": {"high": 9, "_comment_high": "g"}}}
    overlay = {"_note": "r", "alpha": {"_comment": "r", "limits": {"_why": "r"}}}

    assert overlay_domains(base, overlay) == {"alpha": {"limits": {"high": 9}}}


def test_overlay_without_regional_sections_is_the_global_tree() -> None:
    base = {"alpha": {"x": 1}, "beta": {"y": 2}}
    assert overlay_domains(base, {}) == base


def test_overlay_rejects_section_absent_from_global() -> None:
    with pytest.raises(RegionalOverlayError, match="no global counterpart"):
        overlay_domains({"alpha": {"x": 1}}, {"gamma": {"x": 2}})


@pytest.mark.parametrize(
    ("base", "overlay"),
    [
        ({"alpha": {"limits": {"high": 9}}}, {"alpha": {"limits": 5}}),
        ({"alpha": {"high": 9}}, {"alpha": {"high": {"value": 5}}}),
    ],
    ids=["scalar-over-object", "object-over-scalar"],
)
def test_overlay_rejects_shape_change(base: Any, overlay: Any) -> None:
    with pytest.raises(RegionalOverlayError, match="changes shape"):
        overlay_domains(base, overlay)


# ── Regional file loading ────────────────────────────────────────────────────


@pytest.mark.covers(
    "src.gateway.governance.schemas.regional_overlay:load_regional_domains#cannot read regional threshold baseline"
)
def test_missing_regional_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(RegionalOverlayError, match="cannot read"):
        load_regional_domains("XX_NOWHERE", tmp_path)


@pytest.mark.covers(
    "src.gateway.governance.schemas.regional_overlay:load_regional_domains#cannot read regional threshold baseline"
)
def test_malformed_regional_file_fails_closed(tmp_path: Path) -> None:
    (tmp_path / "XX_BASELINE.json").write_text("{not json")
    with pytest.raises(RegionalOverlayError, match="cannot read"):
        load_regional_domains("XX", tmp_path)


@pytest.mark.parametrize(
    "domains", [["finance"], {"finance": 0.97}], ids=["list", "scalar-section"]
)
def test_regional_domains_must_be_object_of_objects(
    tmp_path: Path, domains: Any
) -> None:
    (tmp_path / "XX_BASELINE.json").write_text(json.dumps({"domains": domains}))
    with pytest.raises(RegionalOverlayError, match="must be an object"):
        load_regional_domains("XX", tmp_path)


def test_regional_file_without_domains_overlays_nothing(tmp_path: Path) -> None:
    (tmp_path / "XX_BASELINE.json").write_text(json.dumps({"_hitl": {}}))
    assert load_regional_domains("XX", tmp_path) == {}


@pytest.mark.parametrize("region", REGIONS)
def test_regional_baselines_carry_no_flat_finance_sections(region: str) -> None:
    """Finance values live under domains.finance, the only overlaid namespace."""
    from src.gateway.governance.jurisdiction.catalog import resolve_artifact

    raw = json.loads(
        resolve_artifact(
            region, f"config/thresholds/{region}_BASELINE.json"
        ).read_text()
    )
    flat = {"cbf", "drawdown", "stpa", "consensus", "confidence"} & raw.keys()
    assert not flat, (
        f"{region}: top-level finance sections {sorted(flat)} are never read"
    )


# ── Effective values per region (all four groups) ────────────────────────────

_EXPECTED: dict[str, dict[str, float | bool | str]] = {
    "US_FED": {
        "confidence.min_trade_confidence.value": 0.95,
        "confidence.min_trade_confidence.requires_warrant": False,
        "cbf.gamma": 0.5,
        "cbf.min_cash_balance": 1000.0,
        "drawdown.limit": 0.05,
        "consensus.threshold_usd": 10000.0,
        "stpa.uca5_drawdown_threshold_pct": 4.5,
        "stpa.uca6_max_order_volume_fraction": 0.01,
        "stpa.max_sell_portfolio_fraction": 0.1,
        "stpa.max_latency_ms": 200.0,
    },
    "EU_ECB": {
        "confidence.min_trade_confidence.value": 0.97,
        "confidence.min_trade_confidence.requires_warrant": True,
        "confidence.min_trade_confidence.governing_version": "cage-policy-2.1.0",
        "cbf.gamma": 0.5,
        "cbf.min_cash_balance": 1000.0,
        "drawdown.limit": 0.04,
        "consensus.threshold_usd": 7500.0,
        "stpa.uca5_drawdown_threshold_pct": 3.5,
        "stpa.uca6_max_order_volume_fraction": 0.005,
        "stpa.max_sell_portfolio_fraction": 0.08,
        "stpa.max_latency_ms": 150.0,
    },
    "APAC_MAS": {
        "confidence.min_trade_confidence.value": 0.96,
        "confidence.min_trade_confidence.requires_warrant": False,
        "cbf.gamma": 0.5,
        "cbf.min_cash_balance": 1000.0,
        "drawdown.limit": 0.045,
        "consensus.threshold_usd": 8500.0,
        "stpa.uca5_drawdown_threshold_pct": 4.0,
        "stpa.uca6_max_order_volume_fraction": 0.008,
        "stpa.max_sell_portfolio_fraction": 0.09,
        "stpa.max_latency_ms": 175.0,
    },
}


@pytest.mark.parametrize("region", REGIONS)
def test_effective_finance_values_per_region(region: str) -> None:
    thresholds = load_and_validate_thresholds(region=region)

    assert thresholds.region == region
    for path, expected in _EXPECTED[region].items():
        assert thresholds.resolve(f"domains.finance.{path}") == expected, (region, path)
    # The effective section is what the finance schema validates at assembly.
    FinanceThresholds.model_validate(thresholds.domains["finance"])


@pytest.mark.parametrize("region", REGIONS)
def test_universal_confidence_band_is_region_neutral(region: str) -> None:
    """The kernel band (EV-1/EV-2) never takes a regional value."""
    band = load_and_validate_thresholds(region=region).confidence
    assert band.agent_threshold == 0.95
    assert band.defer_floor == 0.70
    assert band.min_score == 0.95


def test_global_finance_section_is_the_us_fed_effective_section() -> None:
    """US_FED states only CTRL_AGT_001; every other value is the global one."""
    raw = json.loads(
        (
            Path(thresholds_module.__file__).parents[4]
            / "config"
            / "governance_thresholds.json"
        ).read_text()
    )
    global_finance = overlay_domains(raw["domains"], {})["finance"]
    assert (
        load_and_validate_thresholds(region="US_FED").domains["finance"]
        == global_finance
    )


def test_process_thresholds_use_the_active_region() -> None:
    """Hermetic runs are pinned to US_FED; THRESHOLDS carries that overlay."""
    from src.gateway.governance.schemas.thresholds import THRESHOLDS

    assert THRESHOLDS.region == "US_FED"
    assert "_comment" not in THRESHOLDS.domains["finance"]


# ── Fail closed at assembly on unknown keys ──────────────────────────────────


class _SectionPlugin:
    """Declares only a threshold section, validated by the real finance schema."""

    api_version = "2.0"
    name = "finance"
    domain_config = None

    def contribute(self) -> PluginContribution:
        return PluginContribution(
            domain="finance", threshold_sections={"finance": FinanceThresholds}
        )


def _assemble_with_overlay(
    monkeypatch: pytest.MonkeyPatch, regional_finance: dict[str, Any]
) -> Any:
    base = load_and_validate_thresholds(region="US_FED")
    effective = base.model_copy(
        update={"domains": overlay_domains(base.domains, {"finance": regional_finance})}
    )
    assert isinstance(effective, GovernanceThresholds)
    monkeypatch.setattr(thresholds_module, "THRESHOLDS", effective)
    return _assemble(resolve_jurisdiction("US_FED"))


def _assemble(jurisdiction: Any = None) -> Any:
    return assemble_governor(
        [_SectionPlugin()],
        posture=DeploymentPosture.TEST,
        opa=allow_opa(),
        stpa_validator=clean_stpa(),
        flags=DecisionFlags(defer=False, narrow=False),
        jurisdiction=jurisdiction,
    )


@pytest.mark.parametrize(
    "regional_finance",
    [
        {"confidence": {"min_trade_confidnce": 0.97}},
        {"cbf": {"gama": 0.6}},
        {"stpa": {"uca7_unknown": 1.0}},
        {"surprise": {"x": 1}},
    ],
    ids=["typo-confidence", "typo-cbf", "unknown-stpa-key", "unknown-group"],
)
def test_unknown_regional_key_fails_assembly(
    monkeypatch: pytest.MonkeyPatch, regional_finance: dict[str, Any]
) -> None:
    with pytest.raises(GovernorAssemblyError, match="failed validation"):
        _assemble_with_overlay(monkeypatch, regional_finance)


@pytest.mark.parametrize(
    "regional_finance",
    [
        {"confidence": {"min_trade_confidence": {"value": 1.5}}},
        {"confidence": {"min_trade_confidence": {"requires_warrant": True}}},
        {"confidence": {"min_trade_confidence": {"requires_warrant": "yes"}}},
        {"cbf": {"gamma": 0.0}},
        {"drawdown": {"limit": "4%"}},
    ],
    ids=[
        "confidence-above-one",
        "warranted-without-governing-version",
        "requires-warrant-not-a-bool",
        "gamma-zero",
        "drawdown-not-a-number",
    ],
)
def test_invalid_regional_value_fails_assembly(
    monkeypatch: pytest.MonkeyPatch, regional_finance: dict[str, Any]
) -> None:
    with pytest.raises(GovernorAssemblyError, match="failed validation"):
        _assemble_with_overlay(monkeypatch, regional_finance)


def test_valid_regional_override_assembles(monkeypatch: pytest.MonkeyPatch) -> None:
    governor = _assemble_with_overlay(
        monkeypatch, {"confidence": {"min_trade_confidence": {"value": 0.99}}}
    )
    assert governor is not None


# ── Fail closed at assembly on a thresholds/jurisdiction region mismatch ─────

_REGIONS = ("APAC_MAS", "EU_ECB", "US_FED")


@pytest.mark.parametrize(
    ("thresholds_region", "jurisdiction_region"),
    [(t, j) for t in _REGIONS for j in _REGIONS if t != j],
)
def test_region_mismatch_fails_assembly(
    monkeypatch: pytest.MonkeyPatch, thresholds_region: str, jurisdiction_region: str
) -> None:
    """An EU jurisdiction must never assemble on another region's limits."""
    monkeypatch.setattr(
        thresholds_module,
        "THRESHOLDS",
        load_and_validate_thresholds(region=thresholds_region),
    )
    with pytest.raises(GovernorAssemblyError, match="region mismatch") as exc:
        _assemble(resolve_jurisdiction(jurisdiction_region))
    assert thresholds_region in str(exc.value)
    assert jurisdiction_region in str(exc.value)


@pytest.mark.parametrize("region", _REGIONS)
def test_matching_explicit_region_assembles(
    monkeypatch: pytest.MonkeyPatch, region: str
) -> None:
    monkeypatch.setattr(
        thresholds_module, "THRESHOLDS", load_and_validate_thresholds(region=region)
    )
    governor = _assemble(resolve_jurisdiction(region))
    assert governor.components.jurisdiction.region == region


def test_default_jurisdiction_matches_pinned_region(each_region: str) -> None:
    """``jurisdiction=None`` resolves the active region, which the thresholds share."""
    assert thresholds_module.THRESHOLDS.region == each_region
    governor = _assemble()
    assert governor.components.jurisdiction.region == each_region


# ── Direction gate: regional cbf.gamma may never relax the global baseline ────

_SSP_BY_REGION = {
    "EU_ECB": (
        "system-security-plan-eu-ecb.yaml",
        "eu-ecb-comp-0005-4000-8000-000000000005",
    ),
    "APAC_MAS": (
        "system-security-plan-apac-mas.yaml",
        "apac-mas-comp-0004-4000-8000-000000000004",
    ),
}


def _repo_root() -> Path:
    return Path(thresholds_module.__file__).resolve().parents[4]


def _assert_regional_cbf_gamma_does_not_relax_global(
    regions: tuple[str, ...],
) -> None:
    """Fail if any region sets a looser (larger) domains.finance.cbf.gamma than global.

    The CBF engine admits a commit iff ``h_next >= (1 - gamma) * h_t``, so one
    commit may consume up to ``gamma * h_t`` of remaining margin above the floor.
    Larger ``gamma`` therefore relaxes the safety barrier.
    """
    raw = json.loads(
        (_repo_root() / "config" / "governance_thresholds.json").read_text(
            encoding="utf-8"
        )
    )
    global_finance = overlay_domains(raw["domains"], {})["finance"]
    global_gamma = float(global_finance["cbf"]["gamma"])

    violations: list[str] = []
    for region in regions:
        load_and_validate_thresholds.cache_clear()
        effective = load_and_validate_thresholds(region=region)
        regional_gamma = float(effective.resolve("domains.finance.cbf.gamma"))
        if regional_gamma > global_gamma:
            violations.append(
                f"{region}: effective domains.finance.cbf.gamma={regional_gamma} "
                f"> global={global_gamma} (larger gamma relaxes per-step CBF bound)"
            )
    if violations:
        raise AssertionError(
            "Regional cbf.gamma relaxes global baseline:\n" + "\n".join(violations)
        )


def test_regional_cbf_gamma_never_relaxes_global_baseline() -> None:
    """POAM-2026-304 gate: every supported region's effective cbf.gamma <= global."""
    assert set(REGIONS) <= set(SUPPORTED_REGIONS)
    try:
        _assert_regional_cbf_gamma_does_not_relax_global(
            tuple(sorted(SUPPORTED_REGIONS))
        )
    finally:
        load_and_validate_thresholds.cache_clear()


def test_planted_cbf_gamma_relaxation_fails_direction_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove the direction gate fails when any region sets cbf.gamma above global."""
    from src.gateway.governance.jurisdiction.catalog import resolve_artifact

    for region in sorted(SUPPORTED_REGIONS):
        path = resolve_artifact(
            region, f"config/thresholds/{region}_BASELINE.json", repo_root=_repo_root()
        )
        data = json.loads(path.read_text(encoding="utf-8"))
        if path.name == "EU_ECB_BASELINE.json":
            data["domains"]["finance"]["cbf"]["gamma"] = 0.6
        elif path.name == "APAC_MAS_BASELINE.json":
            data["domains"]["finance"]["cbf"]["gamma"] = 0.55
        (tmp_path / path.name).write_text(json.dumps(data), encoding="utf-8")

    monkeypatch.setattr(
        thresholds_module,
        "load_regional_domains",
        lambda region: load_regional_domains(region, directory=tmp_path),
    )
    load_and_validate_thresholds.cache_clear()
    try:
        with pytest.raises(AssertionError, match="relaxes global baseline") as exc:
            _assert_regional_cbf_gamma_does_not_relax_global(
                tuple(sorted(SUPPORTED_REGIONS))
            )
    finally:
        load_and_validate_thresholds.cache_clear()

    msg = str(exc.value)
    assert "EU_ECB" in msg and "0.6" in msg
    assert "APAC_MAS" in msg and "0.55" in msg


@pytest.mark.parametrize(("region", "ssp_target"), sorted(_SSP_BY_REGION.items()))
def test_regional_ssp_cbf_gamma_matches_effective_threshold(
    region: str, ssp_target: tuple[str, str]
) -> None:
    """Keep regional SSP cbf-gamma component props in sync with runtime baselines."""
    from src.gateway.governance.jurisdiction.catalog import resolve_artifact

    ssp_name, comp_uuid = ssp_target
    ssp_path = resolve_artifact(
        region, f"compliance/oscal/{ssp_name}", repo_root=_repo_root()
    )
    doc = yaml.safe_load(ssp_path.read_text(encoding="utf-8"))
    components = doc["system-security-plan"]["system-implementation"]["components"]
    comp = next(c for c in components if c.get("uuid") == comp_uuid)
    prop = next(p for p in comp["props"] if p.get("name") == "cbf-gamma")
    effective_gamma = float(
        load_and_validate_thresholds(region=region).resolve("domains.finance.cbf.gamma")
    )
    assert float(prop["value"]) == effective_gamma
