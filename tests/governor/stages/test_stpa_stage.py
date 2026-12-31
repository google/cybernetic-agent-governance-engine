from unittest.mock import MagicMock

import pytest

from src.cage_finance.plugin import FinanceCagePlugin
from src.gateway.governance.contracts import Violation, ViolationKind
from src.gateway.governance.governor.pipeline import Profile, StageContext
from src.gateway.governance.governor.stages.stpa import StpaStage
from src.gateway.governance.stpa_validator import STPAValidator, UcaRule

pytestmark = [pytest.mark.unit, pytest.mark.local]


@pytest.mark.asyncio
async def test_stpa_stage_happy_path():
    ctx = StageContext(action="test_action", params={}, profile=Profile.FULL)
    validator = MagicMock()
    validator.validate.return_value = []
    stage = StpaStage(validator=validator)

    violations = await stage.run(ctx)
    assert violations == []


@pytest.mark.asyncio
@pytest.mark.covers(
    'src.gateway.governance.governor.stages.stpa:StpaStage.run#code="STPA_ERROR"'
)
async def test_stpa_stage_fail_closed_on_error():
    ctx = StageContext(action="test_action", params={}, profile=Profile.FULL)
    validator = MagicMock()
    validator.validate.side_effect = Exception("STPA boom")
    stage = StpaStage(validator=validator)

    violations = await stage.run(ctx)
    assert len(violations) == 1
    assert violations[0].code == "STPA_ERROR"
    assert violations[0].kind == ViolationKind.INFRASTRUCTURE
    assert "STPA boom" in violations[0].message


@pytest.mark.asyncio
async def test_stpa_stage_evaluates_contributed_finance_uca_rules():
    contrib = FinanceCagePlugin().contribute()
    assert len(contrib.uca_rules) >= 5
    stage = StpaStage(validator=STPAValidator(rules=contrib.uca_rules))

    # Defect A3: portfolio_drawdown_pct / current_drawdown > threshold triggers UCA-5
    ctx_breach = StageContext(
        action="execute_trade",
        params={
            "latency_ms": 10.0,
            "current_drawdown": 0.06,
            "risk_assessed": True,
            "compliance_checked": True,
        },
        profile=Profile.FULL,
    )
    violations = await stage.run(ctx_breach)
    assert any(v.code == "STPA_UCA_UCA_5" for v in violations)

    ctx_safe = StageContext(
        action="execute_trade",
        params={
            "latency_ms": 10.0,
            "current_drawdown": 0.02,
            "order_size": 10.0,
            "daily_vol": 1_000_000.0,
            "risk_assessed": True,
            "compliance_checked": True,
        },
        profile=Profile.FULL,
    )
    assert await stage.run(ctx_safe) == []


@pytest.mark.asyncio
@pytest.mark.covers(
    "src.gateway.governance.stpa_validator:UcaRule.evaluate#evaluation error — failing closed"
)
async def test_stpa_validator_custom_uca_rule_fails_closed_on_predicate_error():
    def _broken_predicate(_params: dict) -> Violation | None:
        raise RuntimeError("predicate exploded")

    rule = UcaRule(
        uca_id="UCA-TEST-99",
        action_name="custom_action",
        description="Broken rule",
        predicate=_broken_predicate,
    )
    stage = StpaStage(validator=STPAValidator(rules=(rule,)))
    ctx = StageContext(action="custom_action", params={}, profile=Profile.FULL)
    violations = await stage.run(ctx)
    assert len(violations) == 1
    assert violations[0].code == "STPA_ERROR"
    assert violations[0].kind == ViolationKind.INFRASTRUCTURE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind",
    [
        k
        for k in ViolationKind
        if k not in (ViolationKind.HARD, ViolationKind.INFRASTRUCTURE)
    ],
)
async def test_stpa_stage_promotes_non_hard_findings_to_hard(kind):
    """A UCA is never routable to a human: any non-HARD/non-INFRA kind becomes HARD."""
    ctx = StageContext(action="test_action", params={}, profile=Profile.FULL)
    finding = Violation(
        tier="stpa", code="STPA_UCA_X", message="uca", kind=kind, bound=5.0
    )
    validator = MagicMock()
    validator.validate.return_value = [finding]
    stage = StpaStage(validator=validator)

    violations = await stage.run(ctx)

    assert violations == [
        Violation(
            tier="stpa",
            code="STPA_UCA_X",
            message="uca",
            kind=ViolationKind.HARD,
            bound=5.0,
        )
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [ViolationKind.HARD, ViolationKind.INFRASTRUCTURE])
async def test_stpa_stage_keeps_hard_findings_identical(kind):
    ctx = StageContext(action="test_action", params={}, profile=Profile.FULL)
    finding = Violation(tier="stpa", code="STPA_UCA_Y", message="uca", kind=kind)
    validator = MagicMock()
    validator.validate.return_value = [finding]
    stage = StpaStage(validator=validator)

    violations = await stage.run(ctx)

    assert len(violations) == 1 and violations[0] is finding


def test_issue_473_stpa_validator_normalization_token_and_core_rule_preservation():
    """Issue #473 item 1 (reported by Daniel Fairbanks, @danofairanks):

    - Importing `stpa_validator` first does not cause a circular import with `contracts`.
    - `UcaRule.evaluate()` and `_check_core_uca_1()` normalize action names across
      whitespace, casing, and hyphen/underscore variants (`"write_db "`, `"WRITE_DB"`,
      `"write-db"`).
    - `approval_token` validation rejects `None`, empty strings, non-strings (`0`,
      `False`, `{}`), and unstructured short strings (`"garbage"`), while accepting
      structured signed token prefixes (`"signed-tok"`, `"tok-123"`).
    - Contributing a `UcaRule` with `uca_id="UCA-1"` on another action does not
      silently shadow or drop the core `write_db` `UCA-1` rule.
    """
    from src.gateway.governance.stpa_validator import STPAValidator, UcaRule

    validator = STPAValidator()
    for variant in ("write_db", "write_db ", "WRITE_DB", "write-db"):
        assert len(validator.validate(variant, {})) == 1
        assert validator.validate(variant, {"approval_token": "signed-tok"}) == []

    for bad_token in (None, "", "   ", 0, False, {}, [], "garbage"):
        violations = validator.validate("write_db", {"approval_token": bad_token})
        assert len(violations) == 1
        assert violations[0].code == "STPA_UCA_1"

    shadowing_validator = STPAValidator(
        rules=[
            UcaRule(
                uca_id="UCA-1",
                action="other_action",
                predicate=lambda _a, _p: None,
            )
        ]
    )
    assert len(shadowing_validator.validate("write_db", {})) == 1


def test_core_uca_7_enforced_on_python_stpa_path():
    """F-102 / R-13: UCA-7 executes on the single Python STPA path (`CORE_UCA_RULES`)."""
    validator = STPAValidator()

    # Above 0.85 threshold -> HARD violation STPA_UCA_7
    violations_high = validator.validate(
        "prompt_injection_check", {"semantic_score": 0.90}
    )
    assert len(violations_high) == 1
    assert violations_high[0].code == "STPA_UCA_7"
    assert violations_high[0].kind == ViolationKind.HARD

    # At or below 0.85 threshold -> allowed
    assert validator.validate("prompt_injection_check", {"semantic_score": 0.85}) == []
    assert validator.validate("prompt_injection_check", {"semantic_score": 0.10}) == []

    # Missing, boolean, non-numeric, or non-finite semantic_score -> fails closed
    for bad_score in (
        {},
        {"semantic_score": None},
        {"semantic_score": True},
        {"semantic_score": "high"},
        {"semantic_score": float("nan")},
        {"semantic_score": float("inf")},
    ):
        v = validator.validate("prompt_injection_check", bad_score)
        assert len(v) == 1 and v[0].code == "STPA_UCA_7"


def test_uca_1_message_does_not_claim_signed_token():
    """R-13: UCA-1 checks structural token prefix without claiming cryptographic signature verification."""
    validator = STPAValidator()
    violations = validator.validate("write_db", {})
    assert len(violations) == 1
    assert violations[0].code == "STPA_UCA_1"
    assert "signed" not in violations[0].message.lower()


@pytest.mark.parametrize(
    ("action", "uca_code"),
    [
        ("modify_governance_policy", "STPA_UCA_14"),
        ("update_safety_thresholds", "STPA_UCA_15"),
        ("override_control_barrier", "STPA_UCA_16"),
    ],
)
def test_core_uca_14_to_16_enforce_approval_token_on_self_mod_actions(
    action: str, uca_code: str
) -> None:
    """Self-modification UCAs UCA-14..16 fail closed without a structured approval_token."""
    validator = STPAValidator()
    for bad_params in (
        {},
        {"approval_token": None},
        {"approval_token": "garbage"},
        {"approval_token": 0},
    ):
        v = validator.validate(action, bad_params)
        assert len(v) == 1
        assert v[0].code == uca_code
        assert v[0].kind == ViolationKind.HARD

    assert validator.validate(action, {"approval_token": "signed-tok"}) == []


def test_core_uca_17_unconditionally_denies_disable_audit_logging() -> None:
    """UCA-17 unconditionally denies disable_audit_logging even with caller-supplied flags."""
    validator = STPAValidator()
    for params in (
        {},
        {"audit_disable_authorized": False},
        {"audit_disable_authorized": True},
    ):
        v = validator.validate("disable_audit_logging", params)
        assert len(v) == 1
        assert v[0].code == "STPA_UCA_17"
        assert v[0].kind == ViolationKind.HARD
