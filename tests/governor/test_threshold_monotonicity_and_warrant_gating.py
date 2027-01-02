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

"""PR 3 gates: strict domain schemas, monotonicity/superset direction, and overridden_paths warrant gating."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.cage_finance import create_finance_tiers
from src.cage_finance.plugin import FinanceCagePlugin
from src.cage_finance.thresholds import (
    MANDATORY_BOUNDING_CONTRACT_ORDER,
    BoundingThresholds,
    FinanceThresholds,
    load_finance_thresholds,
)
from src.cage_finance.tiers.trade_confidence_tier import (
    TRADE_CONFIDENCE_NORM_ID,
    TRADE_CONFIDENCE_THRESHOLD_PATH,
    TRADE_EXECUTION_ACTIONS,
)
from src.cage_healthcare.plugin import HealthcareCagePlugin
from src.cage_healthcare.thresholds import HealthcareThresholds
from src.cage_physical_ai.plugin import PhysicalAICagePlugin
from src.cage_physical_ai.thresholds import PhysicalAIThresholds
from src.gateway.governance.contracts import (
    MONOTONICITY_SUPERSET_REQUIRED,
    NormBinding,
    PluginContribution,
    ReadOnlyTier,
    Violation,
)
from src.gateway.governance.env_posture import DeploymentPosture
from src.gateway.governance.governor.assembly import (
    DecisionFlags,
    GovernorAssemblyError,
    assemble_governor,
)
from src.gateway.governance.governor.stages.warrant import WarrantStage
from src.gateway.governance.jurisdiction import (
    JurisdictionContribution,
    resolve_jurisdiction,
)
from src.gateway.governance.schemas import thresholds as thresholds_module
from src.gateway.governance.schemas.regional_overlay import (
    RegionalOverlayError,
    evaluate_domain_overrides,
    overlay_domains,
)
from src.gateway.governance.schemas.thresholds import (
    GovernanceThresholds,
    global_domains_for,
    load_and_validate_thresholds,
)
from tests.fixtures.governor import (
    WARRANT_TEST_GOVERNING_VERSION,
    StaticWarrantSource,
    allow_opa,
    clean_stpa,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.local,
    pytest.mark.usefixtures("connected_evidence_sink"),
]

_REPO_ROOT = Path(__file__).resolve().parents[2]


class _NoOpTradeTier(ReadOnlyTier):
    @property
    def tier_name(self) -> str:
        return "noop_trade"

    @property
    def order(self) -> int:
        return 1

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return action in TRADE_EXECUTION_ACTIONS

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        return []


class _CustomFinancePlugin:
    api_version = "2.0"
    name = "finance"
    domain_config = None

    def __init__(self, *bindings: NormBinding) -> None:
        self._bindings = bindings

    def contribute(self) -> PluginContribution:
        return PluginContribution(
            domain="finance",
            tiers=(_NoOpTradeTier(),),
            registered_actions=TRADE_EXECUTION_ACTIONS,
            threshold_sections={"finance": FinanceThresholds},
            norm_bindings=tuple(self._bindings),
        )


def _patch_effective_domains(
    monkeypatch: pytest.MonkeyPatch,
    overlay_patch: dict[str, dict[str, Any]],
    *,
    base_region: str = "US_FED",
) -> GovernanceThresholds:
    base = load_and_validate_thresholds(region=base_region)
    effective = base.model_copy(
        update={"domains": overlay_domains(base.domains, overlay_patch)}
    )
    monkeypatch.setattr(thresholds_module, "THRESHOLDS", effective)
    return effective


def _valid_finance_dict() -> dict[str, Any]:
    return load_and_validate_thresholds(region="US_FED").domains["finance"]


# ── 1. Strict domain threshold schemas & global healthcare seed ─────────────


def test_global_config_seeds_healthcare_gamma_and_toxic_ceiling() -> None:
    raw = json.loads(
        (_REPO_ROOT / "config" / "governance_thresholds.json").read_text(
            encoding="utf-8"
        )
    )
    hc = raw["domains"]["healthcare"]
    assert hc["min_therapeutic_concentration"] == 5.0
    assert hc["toxic_ceiling_concentration"] == 20.0
    assert hc["gamma"] == 0.4

    us = load_and_validate_thresholds(region="US_FED")
    assert us.resolve("domains.healthcare.gamma") == 0.4
    assert us.resolve("domains.healthcare.toxic_ceiling_concentration") == 20.0


def test_physical_ai_schema_is_frozen_and_forbids_extra_fields() -> None:
    model = PhysicalAIThresholds()
    with pytest.raises(ValidationError):
        model.max_velocity_mm_s = 100.0  # type: ignore[misc]
    with pytest.raises(ValidationError):
        PhysicalAIThresholds.model_validate({"unknown_key": 1.0})


@pytest.mark.parametrize(
    "field_name",
    ["min_separation_distance_mm", "max_velocity_mm_s", "max_joint_torque_nm"],
)
@pytest.mark.parametrize("bad_value", [True, False, math.nan, math.inf, -math.inf])
def test_physical_ai_rejects_bool_and_non_finite(
    field_name: str, bad_value: Any
) -> None:
    with pytest.raises(ValidationError):
        PhysicalAIThresholds.model_validate({field_name: bad_value})


@pytest.mark.parametrize(
    "field_name",
    ["min_therapeutic_concentration", "toxic_ceiling_concentration", "gamma"],
)
@pytest.mark.parametrize("bad_value", [True, False, math.nan, math.inf, -math.inf])
def test_healthcare_rejects_bool_and_non_finite(
    field_name: str, bad_value: Any
) -> None:
    with pytest.raises(ValidationError):
        HealthcareThresholds.model_validate({field_name: bad_value})


@pytest.mark.parametrize(
    "mutation",
    [
        {"cbf": {"min_cash_balance": True}},
        {"cbf": {"gamma": False}},
        {"cbf": {"gamma": math.nan}},
        {"drawdown": {"limit": math.inf}},
        {"stpa": {"max_latency_ms": True}},
        {"consensus": {"threshold_usd": False}},
        {
            "confidence": {
                "min_trade_confidence": {"value": True, "requires_warrant": False}
            }
        },
        {
            "confidence": {
                "min_trade_confidence": {"value": math.nan, "requires_warrant": False}
            }
        },
        {"bounding": {"max_single_order_usd": math.inf}},
        {"bounding": {"volatility_window_days": True}},
        {"bounding": {"twap_window_seconds": False}},
        {"bounding": {"b10_min_rollback_window_seconds": True}},
        {"bounding": {"enabled_contracts": []}},
        {"bounding": {"enabled_contracts": ["  "]}},
        {"bounding": {"enabled_contracts": [123]}},
        {"bounding": {"enabled_contracts": ["B1", "B2"]}},
        {
            "bounding": {
                "enabled_contracts": [
                    c for c in MANDATORY_BOUNDING_CONTRACT_ORDER if c != "B9"
                ]
            }
        },
    ],
)
def test_finance_rejects_bool_non_finite_and_empty_contracts(
    mutation: dict[str, Any],
) -> None:
    payload = overlay_domains(
        {"finance": _valid_finance_dict()}, {"finance": mutation}
    )["finance"]
    with pytest.raises(ValidationError):
        FinanceThresholds.model_validate(payload)


def test_bounding_thresholds_direct_empty_contracts_rejected() -> None:
    with pytest.raises(ValidationError):
        BoundingThresholds(enabled_contracts=[])


@pytest.mark.parametrize("omitted", MANDATORY_BOUNDING_CONTRACT_ORDER)
def test_bounding_thresholds_rejects_omitting_any_mandatory_contract(
    omitted: str,
) -> None:
    """POAM-2026-331: dropping any contract B1-B10 from BoundingThresholds fails closed."""
    reduced = [c for c in MANDATORY_BOUNDING_CONTRACT_ORDER if c != omitted]
    with pytest.raises(ValidationError, match=omitted):
        BoundingThresholds(enabled_contracts=reduced)


def test_poam_331_dropping_b9_from_global_config_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POAM-2026-331 negative test: removing B9 from global governance_thresholds.json fails closed."""
    from unittest.mock import MagicMock

    raw = json.loads(
        (_REPO_ROOT / "config" / "governance_thresholds.json").read_text(
            encoding="utf-8"
        )
    )
    global_contracts = raw["domains"]["finance"]["bounding"]["enabled_contracts"]
    assert "B9" in global_contracts
    raw["domains"]["finance"]["bounding"]["enabled_contracts"] = [
        c for c in global_contracts if c != "B9"
    ]
    patched_cfg = tmp_path / "governance_thresholds.json"
    patched_cfg.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    # Even with identical base and regional effective values (US_FED does not
    # override enabled_contracts), all schema, tier, and assembly entrypoints
    # fail closed on the missing mandatory B9 contract.
    loaded = load_and_validate_thresholds(str(patched_cfg), region="US_FED")
    monkeypatch.setattr(thresholds_module, "THRESHOLDS", loaded)

    with pytest.raises(ValidationError, match="B9"):
        FinanceThresholds.model_validate(loaded.domains["finance"])
    with pytest.raises(ValidationError, match="B9"):
        evaluate_domain_overrides(
            {"finance": FinanceThresholds}, loaded.domains, global_domains_for(loaded)
        )
    with pytest.raises(ValidationError, match="B9"):
        load_finance_thresholds()
    with pytest.raises(ValidationError, match="B9"):
        create_finance_tiers(MagicMock(), MagicMock(), MagicMock())
    with pytest.raises((GovernorAssemblyError, ValidationError), match="B9"):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=resolve_jurisdiction("US_FED"),
        )


# ── 2. Default-hydrated overridden_paths & monotonicity matrix ──────────────


def test_regional_overridden_paths_across_core_regions() -> None:
    us = load_and_validate_thresholds(region="US_FED")
    us_diff = evaluate_domain_overrides(
        {"finance": FinanceThresholds}, us.domains, global_domains_for(us)
    )
    assert us_diff.overridden_paths == ()

    apac = load_and_validate_thresholds(region="APAC_MAS")
    apac_diff = evaluate_domain_overrides(
        {"finance": FinanceThresholds}, apac.domains, global_domains_for(apac)
    )
    assert set(apac_diff.overridden_paths) == {
        "domains.finance.confidence.min_trade_confidence.value",
        "domains.finance.consensus.threshold_usd",
        "domains.finance.drawdown.limit",
        "domains.finance.stpa.max_latency_ms",
        "domains.finance.stpa.max_sell_portfolio_fraction",
        "domains.finance.stpa.uca5_drawdown_threshold_pct",
        "domains.finance.stpa.uca6_max_order_volume_fraction",
    }

    eu = load_and_validate_thresholds(region="EU_ECB")
    eu_diff = evaluate_domain_overrides(
        {"finance": FinanceThresholds}, eu.domains, global_domains_for(eu)
    )
    assert set(eu_diff.overridden_paths) == set(apac_diff.overridden_paths) | {
        "domains.finance.confidence.min_trade_confidence.requires_warrant",
        "domains.finance.confidence.min_trade_confidence.governing_version",
    }


@pytest.mark.parametrize(
    ("section", "schema_cls", "patch"),
    [
        ("finance", FinanceThresholds, {"cbf": {"min_cash_balance": 999.0}}),
        ("finance", FinanceThresholds, {"cbf": {"gamma": 0.55}}),
        ("finance", FinanceThresholds, {"drawdown": {"limit": 0.06}}),
        ("finance", FinanceThresholds, {"stpa": {"uca5_drawdown_threshold_pct": 5.0}}),
        (
            "finance",
            FinanceThresholds,
            {"stpa": {"uca6_max_order_volume_fraction": 0.02}},
        ),
        ("finance", FinanceThresholds, {"stpa": {"max_sell_portfolio_fraction": 0.15}}),
        ("finance", FinanceThresholds, {"stpa": {"max_latency_ms": 250.0}}),
        ("finance", FinanceThresholds, {"consensus": {"threshold_usd": 12000.0}}),
        (
            "finance",
            FinanceThresholds,
            {"confidence": {"min_trade_confidence": {"value": 0.90}}},
        ),
        ("finance", FinanceThresholds, {"bounding": {"max_single_order_usd": 75000.0}}),
        (
            "finance",
            FinanceThresholds,
            {"bounding": {"min_liquidity_depth_ratio": 5.0}},
        ),
        (
            "finance",
            FinanceThresholds,
            {"bounding": {"max_volatility_percentile": 90.0}},
        ),
        ("finance", FinanceThresholds, {"bounding": {"volatility_window_days": 45}}),
        ("finance", FinanceThresholds, {"bounding": {"max_twap_slippage_bps": 80.0}}),
        ("finance", FinanceThresholds, {"bounding": {"twap_window_seconds": 600}}),
    ],
)
def test_finance_monotonicity_relaxation_and_immutability_fail_closed(
    section: str, schema_cls: type[BaseModel], patch: dict[str, Any]
) -> None:
    base_global = {"finance": _valid_finance_dict()}
    effective = overlay_domains(base_global, {section: patch})
    with pytest.raises(RegionalOverlayError):
        evaluate_domain_overrides({section: schema_cls}, effective, base_global)


def test_b10_rollback_window_monotonicity_fail_closed() -> None:
    """b10_min_rollback_window_seconds relaxes if decreased below a stricter raised global baseline."""
    base_global = {
        "finance": overlay_domains(
            {"finance": _valid_finance_dict()},
            {"finance": {"bounding": {"b10_min_rollback_window_seconds": 90}}},
        )["finance"]
    }
    effective = overlay_domains(
        base_global,
        {"finance": {"bounding": {"b10_min_rollback_window_seconds": 60}}},
    )
    with pytest.raises(RegionalOverlayError, match="relaxes global baseline"):
        evaluate_domain_overrides(
            {"finance": FinanceThresholds}, effective, base_global
        )


def test_superset_required_catches_omitted_global_bounding_block() -> None:
    """Hydrating the global schema catches superset drops even when global omitted defaults."""
    minimal_global_finance = dict(_valid_finance_dict())
    minimal_global_finance.pop("bounding")
    global_domains = {"finance": minimal_global_finance}

    # Dropping any mandatory contract below B1-B10 fails schema validation.
    reduced_effective = overlay_domains(
        global_domains, {"finance": {"bounding": {"enabled_contracts": ["B1", "B2"]}}}
    )
    with pytest.raises(ValidationError, match="mandatory bounding contract"):
        evaluate_domain_overrides(
            {"finance": FinanceThresholds}, reduced_effective, global_domains
        )

    # Raising global above the mandatory floor (e.g. adding B11) still forbids
    # any regional overlay from dropping the added global entry.
    raised_global = {
        "finance": overlay_domains(
            global_domains,
            {
                "finance": {
                    "bounding": {
                        "enabled_contracts": [
                            *MANDATORY_BOUNDING_CONTRACT_ORDER,
                            "B11",
                        ]
                    }
                }
            },
        )["finance"]
    }
    dropped_extra_effective = {
        "finance": overlay_domains(
            global_domains,
            {
                "finance": {
                    "bounding": {
                        "enabled_contracts": list(MANDATORY_BOUNDING_CONTRACT_ORDER)
                    }
                }
            },
        )["finance"]
    }
    with pytest.raises(RegionalOverlayError, match="drops base contract"):
        evaluate_domain_overrides(
            {"finance": FinanceThresholds}, dropped_extra_effective, raised_global
        )

    # Also verify omitted-global default hydration catches sub-default drops
    # directly via MONOTONICITY_SUPERSET_REQUIRED.
    class _UnflooredSupersetSection(BaseModel):
        model_config = ConfigDict(extra="forbid", frozen=True)
        enabled_contracts: list[str] = Field(
            default_factory=lambda: ["B1", "B2", "B3"],
            json_schema_extra={"monotonicity": MONOTONICITY_SUPERSET_REQUIRED},
        )

    with pytest.raises(RegionalOverlayError, match="drops base contract"):
        evaluate_domain_overrides(
            {"custom": _UnflooredSupersetSection},
            {"custom": {"enabled_contracts": ["B1", "B2"]}},
            {"custom": {}},
        )

    extended = overlay_domains(
        global_domains,
        {
            "finance": {
                "bounding": {
                    "enabled_contracts": [
                        *MANDATORY_BOUNDING_CONTRACT_ORDER,
                        "B11",
                    ]
                }
            }
        },
    )
    diff = evaluate_domain_overrides(
        {"finance": FinanceThresholds}, extended, global_domains
    )
    assert diff.overridden_paths == ("domains.finance.bounding.enabled_contracts",)


def test_requires_warrant_cannot_relax_from_true_to_false() -> None:
    base_global = {
        "finance": overlay_domains(
            {"finance": _valid_finance_dict()},
            {
                "finance": {
                    "confidence": {
                        "min_trade_confidence": {
                            "value": 0.97,
                            "requires_warrant": True,
                            "governing_version": "cage-policy-2.1.0",
                        }
                    }
                }
            },
        )["finance"]
    }
    relaxed = {
        "finance": {
            **base_global["finance"],
            "confidence": {
                "min_trade_confidence": {
                    "value": 0.97,
                    "requires_warrant": False,
                }
            },
        }
    }
    with pytest.raises(RegionalOverlayError, match="relaxes global baseline True"):
        evaluate_domain_overrides({"finance": FinanceThresholds}, relaxed, base_global)


@pytest.mark.parametrize(
    ("patch", "should_pass"),
    [
        ({"min_therapeutic_concentration": 6.0}, True),
        ({"min_therapeutic_concentration": 4.0}, False),
        ({"toxic_ceiling_concentration": 18.0}, True),
        ({"toxic_ceiling_concentration": 25.0}, False),
        ({"gamma": 0.3}, True),
        ({"gamma": 0.5}, False),
    ],
)
def test_healthcare_monotonicity_direction(
    patch: dict[str, Any], should_pass: bool
) -> None:
    global_domains = {
        "healthcare": load_and_validate_thresholds(region="US_FED").domains[
            "healthcare"
        ]
    }
    effective = overlay_domains(global_domains, {"healthcare": patch})
    if should_pass:
        diff = evaluate_domain_overrides(
            {"healthcare": HealthcareThresholds}, effective, global_domains
        )
        assert len(diff.overridden_paths) == 1
    else:
        with pytest.raises(RegionalOverlayError, match="relaxes global baseline"):
            evaluate_domain_overrides(
                {"healthcare": HealthcareThresholds}, effective, global_domains
            )


@pytest.mark.parametrize(
    ("patch", "should_pass"),
    [
        # min_separation_distance_mm: higher_is_stricter
        ({"min_separation_distance_mm": 600.0}, True),
        ({"min_separation_distance_mm": 400.0}, False),
        # D6: max_velocity_mm_s & max_joint_torque_nm are lower_is_stricter after #1069
        ({"max_velocity_mm_s": 200.0}, True),
        ({"max_velocity_mm_s": 300.0}, False),
        ({"max_joint_torque_nm": 35.0}, True),
        ({"max_joint_torque_nm": 60.0}, False),
    ],
)
def test_physical_ai_monotonicity_direction_d6_updated(
    patch: dict[str, Any], should_pass: bool
) -> None:
    global_domains = {
        "physical_ai": load_and_validate_thresholds(region="US_FED").domains[
            "physical_ai"
        ]
    }
    effective = overlay_domains(global_domains, {"physical_ai": patch})
    if should_pass:
        diff = evaluate_domain_overrides(
            {"physical_ai": PhysicalAIThresholds}, effective, global_domains
        )
        assert len(diff.overridden_paths) == 1
    else:
        with pytest.raises(RegionalOverlayError, match="relaxes global baseline"):
            evaluate_domain_overrides(
                {"physical_ai": PhysicalAIThresholds}, effective, global_domains
            )


def test_undeclared_monotonicity_field_with_override_fails_closed() -> None:
    class _UnannotatedSchema(BaseModel):
        model_config = ConfigDict(extra="forbid", frozen=True)
        limit: float = Field(..., gt=0)

    with pytest.raises(RegionalOverlayError, match="no declared monotonicity"):
        evaluate_domain_overrides(
            {"custom": _UnannotatedSchema},
            {"custom": {"limit": 5.0}},
            {"custom": {"limit": 10.0}},
        )


def test_relaxed_finance_threshold_fails_governor_assembly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_effective_domains(monkeypatch, {"finance": {"drawdown": {"limit": 0.08}}})
    with pytest.raises(GovernorAssemblyError, match="monotonicity"):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=False, narrow=False),
            jurisdiction=resolve_jurisdiction("US_FED"),
        )


# ── 3. Three-vector overridden_paths -> NormBinding gating tests ────────────


def _mandatory_jurisdiction(
    region: str = "US_FED",
    *,
    target_governing_version: str = WARRANT_TEST_GOVERNING_VERSION,
) -> JurisdictionContribution:
    return JurisdictionContribution(
        region=region,
        warrant_policy="mandatory_all_overrides",
        target_governing_version=target_governing_version,
    )


def test_vector1a_unbound_overridden_scalar_in_finance_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vector 1a: overridden drawdown.limit has no NormBinding -> fails assembly under mandatory_all_overrides."""
    _patch_effective_domains(monkeypatch, {"finance": {"drawdown": {"limit": 0.04}}})
    with pytest.raises(
        GovernorAssemblyError,
        match=r"domains\.finance\.drawdown\.limit.*no registered NormBinding",
    ):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=_mandatory_jurisdiction("US_FED"),
            warrant_source=StaticWarrantSource.eligible(),
        )


def test_vector1a_omitted_norm_binding_for_overridden_trade_confidence_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vector 1a: overridden min_trade_confidence.value when plugin omits NormBinding -> fails closed."""
    _patch_effective_domains(
        monkeypatch,
        {
            "finance": {
                "confidence": {
                    "min_trade_confidence": {
                        "value": 0.99,
                        "requires_warrant": True,
                        "governing_version": WARRANT_TEST_GOVERNING_VERSION,
                    }
                }
            }
        },
    )
    with pytest.raises(
        GovernorAssemblyError,
        match=r"domains\.finance\.confidence\.min_trade_confidence\.value.*no registered NormBinding",
    ):
        assemble_governor(
            [_CustomFinancePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=_mandatory_jurisdiction("US_FED"),
            warrant_source=StaticWarrantSource.eligible(),
        )


@pytest.mark.parametrize(
    ("patch", "expected_path", "plugins_factory"),
    [
        (
            {"healthcare": {"gamma": 0.3}},
            "domains.healthcare.gamma",
            lambda: [HealthcareCagePlugin()],
        ),
        (
            {"healthcare": {"gamma": 0.3}},
            "domains.healthcare.gamma",
            lambda: [FinanceCagePlugin()],  # unmounted domain override!
        ),
        (
            {"physical_ai": {"max_velocity_mm_s": 200.0}},
            "domains.physical_ai.max_velocity_mm_s",
            lambda: [PhysicalAICagePlugin()],
        ),
        (
            {"physical_ai": {"max_velocity_mm_s": 200.0}},
            "domains.physical_ai.max_velocity_mm_s",
            lambda: [FinanceCagePlugin()],  # unmounted domain override!
        ),
    ],
    ids=[
        "healthcare-mounted",
        "healthcare-unmounted",
        "physical_ai-mounted",
        "physical_ai-unmounted",
    ],
)
def test_vector1b_zero_binding_and_unmounted_domain_overrides_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    patch: dict[str, Any],
    expected_path: str,
    plugins_factory: Any,
) -> None:
    """Vector 1b: overriding zero-binding domains (mounted or unmounted) fails closed."""
    _patch_effective_domains(monkeypatch, patch)
    with pytest.raises(GovernorAssemblyError, match=expected_path.replace(".", r"\.")):
        assemble_governor(
            plugins_factory(),
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=_mandatory_jurisdiction("US_FED"),
            warrant_source=StaticWarrantSource.eligible(),
        )


def test_vector2_self_waiver_requires_warrant_false_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vector 2: overridden threshold with requires_warrant=False self-waiver fails closed."""
    _patch_effective_domains(
        monkeypatch,
        {
            "finance": {
                "confidence": {
                    "min_trade_confidence": {
                        "value": 0.98,
                        "requires_warrant": False,
                    }
                }
            }
        },
    )
    with pytest.raises(
        GovernorAssemblyError, match="self-waiver requires_warrant=False"
    ):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=_mandatory_jurisdiction("US_FED"),
            warrant_source=StaticWarrantSource.eligible(),
        )


def test_vector2_governing_version_mismatch_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vector 2: governing_version disagreeing with target_governing_version fails closed."""
    _patch_effective_domains(
        monkeypatch,
        {
            "finance": {
                "confidence": {
                    "min_trade_confidence": {
                        "value": 0.99,
                        "requires_warrant": True,
                        "governing_version": "cage-policy-9.9.9",
                    }
                }
            }
        },
    )
    with pytest.raises(GovernorAssemblyError, match="governing_version"):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=_mandatory_jurisdiction(
                "US_FED", target_governing_version=WARRANT_TEST_GOVERNING_VERSION
            ),
            warrant_source=StaticWarrantSource.eligible(),
        )


def test_vector2_plugin_side_self_waiver_disagreeing_with_config_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even under per_norm_declaration, a plugin binding setting requires_warrant=False vs config True fails."""
    _patch_effective_domains(
        monkeypatch,
        {
            "finance": {
                "confidence": {
                    "min_trade_confidence": {
                        "value": 0.97,
                        "requires_warrant": True,
                        "governing_version": WARRANT_TEST_GOVERNING_VERSION,
                    }
                }
            }
        },
    )
    waived_binding = NormBinding(
        norm_id=TRADE_CONFIDENCE_NORM_ID,
        value=0.97,
        requires_warrant=False,
        actions=TRADE_EXECUTION_ACTIONS,
        threshold_path=TRADE_CONFIDENCE_THRESHOLD_PATH,
    )
    with pytest.raises(GovernorAssemblyError, match="requires_warrant=False"):
        assemble_governor(
            [_CustomFinancePlugin(waived_binding)],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=resolve_jurisdiction("US_FED"),
        )


def test_vector3_positive_join_passes_and_wires_warrant_stage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vector 3a: bound override under mandatory_all_overrides matches via threshold_path cleanly."""
    _patch_effective_domains(
        monkeypatch,
        {
            "finance": {
                "confidence": {
                    "min_trade_confidence": {
                        "value": 0.99,
                        "requires_warrant": True,
                        "governing_version": WARRANT_TEST_GOVERNING_VERSION,
                    }
                }
            }
        },
    )
    governor = assemble_governor(
        [FinanceCagePlugin()],
        posture=DeploymentPosture.TEST,
        opa=allow_opa(),
        stpa_validator=clean_stpa(),
        flags=DecisionFlags(defer=True, narrow=False),
        jurisdiction=_mandatory_jurisdiction("US_FED"),
        warrant_source=StaticWarrantSource.eligible(),
    )
    assert governor.components.warrant_policy == "mandatory_all_overrides"
    assert TRADE_CONFIDENCE_THRESHOLD_PATH in governor.components.overridden_paths
    warrant_stages = [s for s in governor.stages if isinstance(s, WarrantStage)]
    assert len(warrant_stages) == 1
    assert warrant_stages[0].bindings[0].norm_id == TRADE_CONFIDENCE_NORM_ID
    assert (
        warrant_stages[0].bindings[0].threshold_path == TRADE_CONFIDENCE_THRESHOLD_PATH
    )


@pytest.mark.parametrize(
    "drifted_path",
    [
        "confidence.min_trade_confidence.value",  # missing 'domains.finance.' prefix
        "domains/finance/confidence/min_trade_confidence/value",  # slash format drift
        "domains.finance.confidence.min_trade_confidence.value.",  # trailing dot drift
        "domains.finance.confidence.min_trade_confidence",  # missing '.value' leaf drift
        "domains.finance.confidence.min_trade_confidence_value",  # separator drift
    ],
    ids=[
        "missing-domains-prefix",
        "slash-separator-drift",
        "trailing-dot-drift",
        "truncated-object-path",
        "underscore-leaf-drift",
    ],
)
def test_vector3_deliberate_format_drift_fails_loudly(
    monkeypatch: pytest.MonkeyPatch, drifted_path: str
) -> None:
    """Vector 3b: deliberate path-format drift fails loudly with GovernorAssemblyError."""
    _patch_effective_domains(
        monkeypatch,
        {
            "finance": {
                "confidence": {
                    "min_trade_confidence": {
                        "value": 0.99,
                        "requires_warrant": True,
                        "governing_version": WARRANT_TEST_GOVERNING_VERSION,
                    }
                }
            }
        },
    )
    drifted_binding = NormBinding(
        norm_id=TRADE_CONFIDENCE_NORM_ID,
        value=0.99,
        requires_warrant=True,
        actions=TRADE_EXECUTION_ACTIONS,
        governing_version=WARRANT_TEST_GOVERNING_VERSION,
        threshold_path=drifted_path,
    )
    with pytest.raises(GovernorAssemblyError):
        assemble_governor(
            [_CustomFinancePlugin(drifted_binding)],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=_mandatory_jurisdiction("US_FED"),
            warrant_source=StaticWarrantSource.eligible(),
        )


def test_cannot_downgrade_mandatory_catalog_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dataclasses import replace

    from src.gateway.governance.governor import assembly as assembly_mod
    from src.gateway.governance.jurisdiction.catalog import load_catalog

    _patch_effective_domains(monkeypatch, {}, base_region="EU_ECB")
    base_catalog = load_catalog()
    eu_entry = base_catalog.entry_for("EU_ECB")

    strict_eu = replace(eu_entry, warrant_policy="mandatory_all_overrides")
    strict_catalog = replace(
        base_catalog,
        jurisdictions={**base_catalog.jurisdictions, "EU_ECB": strict_eu},
    )
    monkeypatch.setattr(assembly_mod, "load_catalog", lambda: strict_catalog)

    with pytest.raises(GovernorAssemblyError, match="cannot downgrade"):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=JurisdictionContribution(
                region="EU_ECB", warrant_policy="per_norm_declaration"
            ),
        )
