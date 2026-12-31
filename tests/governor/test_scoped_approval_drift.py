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

"""Scoped APPROVAL_CONTEXT_DRIFT & structural dependency-slice verification."""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import fakeredis.aioredis
import pytest

from src.cage_finance.invariants import CashBarrier, finance_cost_resolver
from src.cage_finance.safety.bounding.providers import (
    StubMarketDataProvider,
    StubRollbackCapabilityProvider,
)
from src.cage_finance.safety.bounding.registry import BoundingContractRegistry
from src.cage_finance.safety.fiscal_limit_guard import FiscalLimitGuard
from src.cage_finance.tiers.bounding_tier import BoundingContractTierPlugin
from src.cage_finance.tiers.cbf_tier import CBFTierPlugin
from src.cage_finance.tiers.consensus_tier import (
    ConsensusTierPlugin,
    build_finance_consensus_gate,
)
from src.cage_finance.tiers.fiscal_tier import FiscalTierPlugin
from src.cage_finance.tiers.trade_confidence_tier import (
    TRADE_CONFIDENCE_NORM_ID,
    TradeConfidenceTier,
)
from src.cage_physical_ai.invariants import KinematicVelocityBarrier
from src.cage_physical_ai.tiers.kinematic_barrier_tier import KinematicBarrierTier
from src.cage_physical_ai.upper_bound_guard import UpperBoundEnvelopeGuard
from src.gateway.governance.constants import ControlRegistry, GovernanceControl
from src.gateway.governance.contracts import (
    CommitReceipt,
    MutatingTier,
    NormBinding,
    ReadOnlyTier,
    Violation,
    ViolationKind,
)
from src.gateway.governance.defer_queue import (
    ApprovalRecord,
    DeferQueue,
    DeferToken,
)
from src.gateway.governance.dependency_slice import (
    ABSENT_DEPENDENCY,
    MALFORMED_SLICE_KEY,
    MISSING_DEPENDENCY,
    dependency_values_equal,
)
from src.gateway.governance.governor.approval import PostHitlApproval
from src.gateway.governance.governor.assembly import kernel_stages
from src.gateway.governance.governor.errors import GovernanceError
from src.gateway.governance.governor.stages.warrant import WarrantStage
from src.gateway.governance.safety.cbf_engine import ControlBarrierFunction
from src.gateway.governance.schemas import thresholds as thresholds_mod
from src.gateway.governance.schemas.thresholds import (
    get_causal_p_value_threshold,
    get_confidence_defer_floor,
)
from src.gateway.governance.warrant import WarrantCache
from tests.fixtures.approval import SpendCounter, granted_approval
from tests.fixtures.governor import (
    WARRANT_TEST_GOVERNING_VERSION,
    WARRANT_TEST_NOW,
    StaticWarrantSource,
    allow_opa,
    clean_stpa,
    make_governor,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

_ACTION = "execute_trade"
_TRADE = {"confidence": 0.99, "amount": 60_000.0, "symbol": "AAPL"}
_MINT = "src.gateway.governance.routing_seal.generate_seal_with_evidence"
_REFUSAL = "src.gateway.governance.governor.verdicts.publish_refusal"
_SINK = "src.gateway.governance.evidence.stream.get_evidence_sink"
_PARK_QUEUE = "src.gateway.governance.defer_queue.open_defer_queue"


class _RecordingBarrier(MutatingTier):
    tier_name = "recording_barrier"
    order = 9

    def __init__(self, *, action: str = _ACTION) -> None:
        self.action = action
        self.commits: list[str] = []

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return action == self.action

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        return []

    async def commit(
        self, action: str, params: dict[str, Any]
    ) -> tuple[list[Violation], CommitReceipt | None]:
        self.commits.append(action)
        return [], CommitReceipt(tier=self.tier_name, magnitude=1.0, token="r-1")

    async def rollback(
        self, action: str, params: dict[str, Any], receipt: CommitReceipt
    ) -> None:
        return None

    async def confirm(
        self, action: str, params: dict[str, Any], receipt: CommitReceipt
    ) -> None:
        return None


def _helper_reads_thresholds() -> tuple[float, float, float, dict[str, Any]]:
    consensus_usd = float(
        thresholds_mod.THRESHOLDS.resolve("domains.finance.consensus.threshold_usd")
    )
    defer_floor = get_confidence_defer_floor()
    causal_p = get_causal_p_value_threshold()
    ctrl_meta = ControlRegistry().get_mapping(
        GovernanceControl.AGENT_CONFIDENCE_THRESHOLD
    )
    return consensus_usd, defer_floor, causal_p, ctrl_meta


class _HelperBackedHitlTier(ReadOnlyTier):
    """Tier that delegates threshold lookups to an unannotated helper."""

    tier_name = "helper_hitl"
    order = 1

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return action == "custom_action"

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        consensus_usd, _defer_floor, _causal_p, _meta = _helper_reads_thresholds()
        return [
            Violation(
                tier=self.tier_name,
                code="HELPER_HITL",
                message=f"needs approval above {consensus_usd}",
                kind=ViolationKind.HITL,
            )
        ]


def _approval_record(approver: str) -> ApprovalRecord:
    return ApprovalRecord(
        approver_urn=approver,
        approved_at_utc="2026-12-31T00:00:00Z",
        auth_method="OIDC",
        auth_principal_hash=hashlib.sha256(approver.encode("utf-8")).hexdigest(),
    )


def _sink() -> MagicMock:
    sink = MagicMock()
    sink.ingest = AsyncMock()
    sink.ingest_sync = AsyncMock()
    return sink


def _fake_open_queue(queue: DeferQueue):
    @asynccontextmanager
    async def _ctx():
        yield queue

    return _ctx


def _token_to_approval(
    token: DeferToken, queue: DeferQueue, evaluated_params: Mapping[str, Any]
) -> PostHitlApproval:
    async def _spend(evaluated: Mapping[str, Any]) -> bool:
        spent = await queue.consume_redemption(
            token.defer_id,
            action=str(token.opa_input_snapshot.get("action", "")),
            covers=lambda approved: dict(approved) == dict(evaluated),
        )
        return spent.token is not None

    def _covers(evaluated: Mapping[str, Any]) -> bool:
        return dict(token.opa_input_snapshot.get("params") or {}) == dict(evaluated)

    return PostHitlApproval(
        approval_id=token.defer_id,
        barrier_preview=token.barrier_preview,
        spend=_spend,
        covers=_covers,
        thread_id=token.thread_id,
        approved_holds=token.hitl_holds,
        dependency_slice=token.dependency_slice,
    )


async def test_helper_threshold_reads_captured_structurally_without_manifests() -> None:
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)
    governor = make_governor(
        domain_tiers=(
            _HelperBackedHitlTier(),
            _RecordingBarrier(action="custom_action"),
        )
    )

    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await governor.validate_action(
            "custom_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-helper"},
        )

    assert verdict["verdict"].value == "REQUIRE_APPROVAL"
    token = await queue.get(verdict["deferred_id"])
    assert token is not None
    deps = token.dependency_slice
    assert "thresholds:domains.finance.consensus.threshold_usd" in deps
    assert "thresholds:confidence.defer_floor" in deps
    assert "thresholds:causal.p_value_threshold" in deps
    assert "control:CTRL_AGT_001" in deps
    assert "thresholds:reconciliation.discrepancy_ratio" not in deps
    assert "thresholds:kms_batch.max_size" not in deps


async def test_drift_scoped_to_dependent_threshold_preserves_unrelated_approvals() -> (
    None
):
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)

    barrier_trade = _RecordingBarrier(action=_ACTION)
    gov_v1 = make_governor(
        domain_tiers=(
            ConsensusTierPlugin(build_finance_consensus_gate(threshold=50_000.0)),
            barrier_trade,
        )
    )
    gov_trade_only = make_governor(
        domain_tiers=(
            TradeConfidenceTier(
                NormBinding(
                    norm_id=TRADE_CONFIDENCE_NORM_ID,
                    value=0.95,
                    requires_warrant=False,
                    actions=frozenset({"trade_conf_only"}),
                    governing_version=WARRANT_TEST_GOVERNING_VERSION,
                )
            ),
            _RecordingBarrier(action="trade_conf_only"),
        )
    )
    # Give gov_trade_only an OPA MANUAL_REVIEW hold on action "trade_conf_only"
    opa_review = allow_opa()
    opa_review.evaluate_policy.return_value = "MANUAL_REVIEW"
    gov_trade_v1 = make_governor(
        opa=opa_review,
        domain_tiers=gov_trade_only.tiers,
    )

    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        v_consensus = await gov_v1.validate_action(
            _ACTION,
            {**_TRADE, "thread_id": "t-cons"},
        )
        v_unrelated = await gov_trade_v1.validate_action(
            "trade_conf_only",
            {"confidence": 0.99, "amount": 500.0, "thread_id": "t-conf"},
        )

    id_cons = v_consensus["deferred_id"]
    id_unrel = v_unrelated["deferred_id"]
    for did in (id_cons, id_unrel):
        await queue.approve(did, _approval_record("urn:op:1"))
        status, _ = await queue.approve(did, _approval_record("urn:op:2"))
        assert status.name == "QUORUM_REACHED"

    tok_cons = await queue.get(id_cons)
    tok_unrel = await queue.get(id_unrel)
    assert tok_cons is not None and tok_unrel is not None
    assert (
        tok_cons.dependency_slice["assembled:domains.finance.consensus.threshold_usd"]
        == 50_000.0
    )
    assert (
        "assembled:domains.finance.consensus.threshold_usd"
        not in tok_unrel.dependency_slice
    )

    # Reassemble governors with tightened finance consensus threshold (50k -> 25k)
    barrier_v2 = _RecordingBarrier(action=_ACTION)
    gov_v2 = make_governor(
        domain_tiers=(
            ConsensusTierPlugin(build_finance_consensus_gate(threshold=25_000.0)),
            barrier_v2,
        )
    )
    barrier_unrel_v2 = _RecordingBarrier(action="trade_conf_only")
    gov_trade_v2 = make_governor(
        opa=opa_review,
        domain_tiers=(
            ConsensusTierPlugin(build_finance_consensus_gate(threshold=25_000.0)),
            TradeConfidenceTier(
                NormBinding(
                    norm_id=TRADE_CONFIDENCE_NORM_ID,
                    value=0.95,
                    requires_warrant=False,
                    actions=frozenset({"trade_conf_only"}),
                    governing_version=WARRANT_TEST_GOVERNING_VERSION,
                )
            ),
            barrier_unrel_v2,
        ),
    )

    with (
        patch(_MINT, new=AsyncMock(return_value="seal-ok")),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
    ):
        with pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT") as exc_info:
            await gov_v2.revalidate_post_hitl(
                _ACTION,
                {**_TRADE, "thread_id": "t-cons"},
                approval=_token_to_approval(
                    tok_cons, queue, {**_TRADE, "thread_id": "t-cons"}
                ),
            )
        assert "domains.finance.consensus.threshold_usd" in str(exc_info.value)
        assert barrier_v2.commits == []
        # Token that hit drift was spent (cannot be replayed).
        redeemed = await queue.get(id_cons)
        assert redeemed is not None
        spent_again = await queue.consume_redemption(
            id_cons, action=_ACTION, covers=lambda _p: True
        )
        assert spent_again.token is None

        # Unrelated token (never touched consensus.threshold_usd) STILL redeems!
        sealed = await gov_trade_v2.revalidate_post_hitl(
            "trade_conf_only",
            {"confidence": 0.99, "amount": 500.0, "thread_id": "t-conf"},
            approval=_token_to_approval(
                tok_unrel,
                queue,
                {"confidence": 0.99, "amount": 500.0, "thread_id": "t-conf"},
            ),
        )
        assert sealed.seal == "seal-ok"
        assert barrier_unrel_v2.commits == ["trade_conf_only"]


async def test_config_edit_without_reassembly_does_not_manufacture_phantom_drift() -> (
    None
):
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)

    binding = NormBinding(
        norm_id=TRADE_CONFIDENCE_NORM_ID,
        value=0.95,
        requires_warrant=True,
        actions=frozenset({_ACTION}),
        governing_version=WARRANT_TEST_GOVERNING_VERSION,
    )
    opa = allow_opa()
    stpa = clean_stpa()
    warrant_stage = WarrantStage(
        [binding],
        WarrantCache(StaticWarrantSource.eligible(), max_age_seconds=60.0),
        jurisdiction="EU_ECB",
        clock=lambda: WARRANT_TEST_NOW,
    )
    barrier = _RecordingBarrier(action=_ACTION)
    gov_v1 = make_governor(
        opa=opa,
        stpa_validator=stpa,
        core_stages=(*kernel_stages(opa, stpa), warrant_stage),
        domain_tiers=(
            ConsensusTierPlugin(build_finance_consensus_gate(threshold=50_000.0)),
            TradeConfidenceTier(binding),
            barrier,
        ),
    )

    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov_v1.validate_action(
            _ACTION, {**_TRADE, "thread_id": "t-no-reassembly"}
        )

    did = verdict["deferred_id"]
    await queue.approve(did, _approval_record("urn:op:1"))
    await queue.approve(did, _approval_record("urn:op:2"))
    tok = await queue.get(did)
    assert tok is not None
    assert (
        tok.dependency_slice["assembled:domains.finance.consensus.threshold_usd"]
        == 50_000.0
    )
    assert (
        tok.dependency_slice[
            "assembled:domains.finance.confidence.min_trade_confidence.value"
        ]
        == 0.95
    )
    assert tok.dependency_slice["assembled:warrant.max_age_seconds"] == 60.0

    # Mutate THRESHOLDS in-process WITHOUT reassembling gov_v1.
    mutated = copy.deepcopy(thresholds_mod.THRESHOLDS._resolve())
    mutated.domains["finance"]["consensus"]["threshold_usd"] = 10_000.0
    mutated.domains["finance"]["confidence"]["min_trade_confidence"]["value"] = 0.99
    mutated.warrant.max_age_seconds = 15.0

    with (
        patch.object(thresholds_mod, "THRESHOLDS", mutated),
        patch(_MINT, new=AsyncMock(return_value="seal-same-governor")),
        patch(_SINK, return_value=_sink()),
    ):
        # Live requests on gov_v1 are STILL evaluated under 50k / 0.95 / 60s -> NO drift!
        sealed = await gov_v1.revalidate_post_hitl(
            _ACTION,
            {**_TRADE, "thread_id": "t-no-reassembly"},
            approval=_token_to_approval(
                tok, queue, {**_TRADE, "thread_id": "t-no-reassembly"}
            ),
        )
    assert sealed.seal == "seal-same-governor"
    assert barrier.commits == [_ACTION]


async def test_live_threshold_edit_without_reassembly_catches_drift_for_live_readers() -> (
    None
):
    opa_review = allow_opa()
    opa_review.evaluate_policy.return_value = "MANUAL_REVIEW"
    barrier = _RecordingBarrier(action=_ACTION)
    gov = make_governor(opa=opa_review, domain_tiers=(barrier,))

    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov.validate_action(
            _ACTION, {**_TRADE, "thread_id": "t-live-conf"}
        )

    tok = await queue.get(verdict["deferred_id"])
    assert tok is not None
    assert "thresholds:confidence.agent_threshold" in tok.dependency_slice

    mutated = copy.deepcopy(thresholds_mod.THRESHOLDS._resolve())
    mutated.confidence.agent_threshold = 0.995
    counter = SpendCounter()
    with (
        patch.object(thresholds_mod, "THRESHOLDS", mutated),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
    ):
        with pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"):
            await gov.revalidate_post_hitl(
                _ACTION,
                {**_TRADE, "thread_id": "t-live-conf"},
                approval=granted_approval(
                    tok.barrier_preview,
                    approval_id=tok.defer_id,
                    counter=counter,
                    approved_holds=tok.hitl_holds,
                    dependency_slice=tok.dependency_slice,
                ),
            )
    assert counter.spent is True
    assert barrier.commits == []


async def test_bounding_registry_and_fiscal_cap_slices_scoped() -> None:
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)

    reg_v1 = BoundingContractRegistry(
        thresholds={
            "bounding": {
                "enabled_contracts": ["B1", "B6"],
                "max_single_order_usd": 100_000.0,
                "max_twap_slippage_bps": 25.0,
            },
            "consensus": {"threshold_usd": 10_000.0},
        },
        market_data_provider=StubMarketDataProvider(),
        rollback_provider=StubRollbackCapabilityProvider(),
    )
    gov_v1 = make_governor(
        domain_tiers=(
            BoundingContractTierPlugin(reg_v1),
            FiscalTierPlugin(FiscalLimitGuard(redis, daily_cap_usd=200_000.0)),
            _RecordingBarrier(action="execute_trade_bounded"),
        )
    )
    params = {
        "confidence": 0.99,
        "amount": 15_000.0,
        "symbol": "AAPL",
        "venue": "NYSE",
        "counterparty": "BROKER_A",
        "thread_id": "t-b6",
    }
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov_v1.validate_action("execute_trade_bounded", params)

    tok = await queue.get(verdict["deferred_id"])
    assert tok is not None
    deps = tok.dependency_slice
    assert (
        deps["assembled:bounding_registry.bounding.max_single_order_usd"] == 100_000.0
    )
    assert deps["assembled:bounding_registry.consensus.threshold_usd"] == 10_000.0
    assert deps["assembled:fiscal.daily_cap_usd"] == 200_000.0
    # Unconsulted B8 TWAP slippage key is NOT recorded.
    assert "assembled:bounding_registry.bounding.max_twap_slippage_bps" not in deps

    # Changing unrelated B8 TWAP slippage allows redemption.
    reg_unrelated = BoundingContractRegistry(
        thresholds={
            "bounding": {
                "enabled_contracts": ["B1", "B6"],
                "max_single_order_usd": 100_000.0,
                "max_twap_slippage_bps": 5.0,
            },
            "consensus": {"threshold_usd": 10_000.0},
        },
        market_data_provider=StubMarketDataProvider(),
        rollback_provider=StubRollbackCapabilityProvider(),
    )
    gov_unrelated = make_governor(
        domain_tiers=(
            BoundingContractTierPlugin(reg_unrelated),
            FiscalTierPlugin(FiscalLimitGuard(redis, daily_cap_usd=200_000.0)),
            _RecordingBarrier(action="execute_trade_bounded"),
        )
    )
    with patch(_MINT, new=AsyncMock(return_value="seal-ok")):
        sealed = await gov_unrelated.revalidate_post_hitl(
            "execute_trade_bounded",
            params,
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-unrel",
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert sealed.seal == "seal-ok"

    # Changing fiscal daily cap refuses with APPROVAL_CONTEXT_DRIFT.
    gov_fiscal_changed = make_governor(
        domain_tiers=(
            BoundingContractTierPlugin(reg_unrelated),
            FiscalTierPlugin(FiscalLimitGuard(redis, daily_cap_usd=100_000.0)),
            _RecordingBarrier(action="execute_trade_bounded"),
        )
    )
    counter = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov_fiscal_changed.revalidate_post_hitl(
            "execute_trade_bounded",
            params,
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-fiscal",
                counter=counter,
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert counter.spent is True


async def test_corrupted_dependency_slice_fails_closed() -> None:
    token = DeferToken(
        thread_id="t-bad",
        defer_reason="HITL_REQUIRED",
        opa_input_snapshot={
            "action": _ACTION,
            "params": dict(_TRADE),
            "dependency_slice": ["tampered"],
        },
    )
    assert token.dependency_slice == {MALFORMED_SLICE_KEY: True}

    governor = make_governor(domain_tiers=(_RecordingBarrier(action=_ACTION),))
    counter = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await governor.revalidate_post_hitl(
            _ACTION,
            dict(_TRADE),
            approval=granted_approval(
                None,
                approval_id=token.defer_id,
                counter=counter,
                dependency_slice=token.dependency_slice,
            ),
        )
    assert counter.spent is True


def test_dependency_values_equal_rejects_bool_int_coercion() -> None:
    assert dependency_values_equal(True, 1) is False
    assert dependency_values_equal(False, 0) is False
    assert dependency_values_equal(50_000, 50_000.0) is True
    assert dependency_values_equal(float("nan"), float("nan")) is False


def test_dependency_values_equal_distinguishes_absent_none_and_missing() -> None:
    assert dependency_values_equal(ABSENT_DEPENDENCY, ABSENT_DEPENDENCY) is True
    assert dependency_values_equal({"__absent__": True}, ABSENT_DEPENDENCY) is True
    assert dependency_values_equal(None, None) is True
    assert dependency_values_equal(ABSENT_DEPENDENCY, None) is False
    assert dependency_values_equal(None, ABSENT_DEPENDENCY) is False
    assert dependency_values_equal(ABSENT_DEPENDENCY, 300) is False
    assert dependency_values_equal(ABSENT_DEPENDENCY, MISSING_DEPENDENCY) is False
    assert dependency_values_equal(None, MISSING_DEPENDENCY) is False
    assert dependency_values_equal(MISSING_DEPENDENCY, MISSING_DEPENDENCY) is False


class _OptionalDictThresholdTier(ReadOnlyTier):
    """Tier consulting an optional leaf key via ``THRESHOLDS.domains`` ``.get()``."""

    tier_name = "optional_dict_tier"
    order = 1

    def __init__(self, *, use_default_dict: bool = False) -> None:
        self.use_default_dict = use_default_dict

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return action == "custom_opt_action"

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        if self.use_default_dict:
            sub = thresholds_mod.THRESHOLDS.domains.get(
                "missing_section", {"inner": 99}
            )
            _ = sub.get("inner")
        else:
            sec = thresholds_mod.THRESHOLDS.domains["custom_sec"]
            _ = sec.get("opt_timeout", 300)
        return [
            Violation(
                tier=self.tier_name,
                code="OPT_HITL",
                message="optional lookup requires approval",
                kind=ViolationKind.HITL,
            )
        ]


async def test_thresholds_absent_none_and_deleted_parent_states_distinct() -> None:
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)

    # 1. Start with existing parent dict and absent leaf ("opt_timeout").
    base_absent = copy.deepcopy(thresholds_mod.THRESHOLDS._resolve())
    base_absent.domains["custom_sec"] = {"present_key": 10}
    gov = make_governor(
        domain_tiers=(
            _OptionalDictThresholdTier(),
            _RecordingBarrier(action="custom_opt_action"),
        )
    )
    with (
        patch.object(thresholds_mod, "THRESHOLDS", base_absent),
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov.validate_action(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-absent-1"},
        )
    tok_absent = await queue.get(verdict["deferred_id"])
    assert tok_absent is not None
    assert tok_absent.dependency_slice["thresholds:domains.custom_sec.opt_timeout"] == {
        "__absent__": True
    }

    # Unchanged absent leaf -> no phantom drift, seals cleanly!
    with (
        patch.object(thresholds_mod, "THRESHOLDS", base_absent),
        patch(_MINT, new=AsyncMock(return_value="seal-absent-ok")),
        patch(_SINK, return_value=_sink()),
    ):
        sealed = await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-absent-1"},
            approval=granted_approval(
                tok_absent.barrier_preview,
                approval_id="apr-absent-ok",
                approved_holds=tok_absent.hitl_holds,
                dependency_slice=tok_absent.dependency_slice,
            ),
        )
    assert sealed.seal == "seal-absent-ok"

    # Absent -> explicit None => drift!
    explicit_none = copy.deepcopy(base_absent)
    explicit_none.domains["custom_sec"]["opt_timeout"] = None
    counter_none = SpendCounter()
    with (
        patch.object(thresholds_mod, "THRESHOLDS", explicit_none),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-absent-1"},
            approval=granted_approval(
                tok_absent.barrier_preview,
                approval_id="apr-absent-to-none",
                counter=counter_none,
                approved_holds=tok_absent.hitl_holds,
                dependency_slice=tok_absent.dependency_slice,
            ),
        )
    assert counter_none.spent is True

    # Absent -> deleted parent => drift!
    deleted_parent = copy.deepcopy(base_absent)
    deleted_parent.domains.pop("custom_sec")
    counter_del = SpendCounter()
    with (
        patch.object(thresholds_mod, "THRESHOLDS", deleted_parent),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-absent-1"},
            approval=granted_approval(
                tok_absent.barrier_preview,
                approval_id="apr-absent-to-del-parent",
                counter=counter_del,
                approved_holds=tok_absent.hitl_holds,
                dependency_slice=tok_absent.dependency_slice,
            ),
        )
    assert counter_del.spent is True

    # 2. Start with explicit None -> unchanged (OK), deleted key/absent (drift), deleted parent (drift).
    with (
        patch.object(thresholds_mod, "THRESHOLDS", explicit_none),
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        v_none = await gov.validate_action(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-none-1"},
        )
    tok_none = await queue.get(v_none["deferred_id"])
    assert tok_none is not None
    assert (
        tok_none.dependency_slice["thresholds:domains.custom_sec.opt_timeout"] is None
    )

    with (
        patch.object(thresholds_mod, "THRESHOLDS", explicit_none),
        patch(_MINT, new=AsyncMock(return_value="seal-none-ok")),
        patch(_SINK, return_value=_sink()),
    ):
        sealed_none = await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-none-1"},
            approval=granted_approval(
                tok_none.barrier_preview,
                approval_id="apr-none-ok",
                approved_holds=tok_none.hitl_holds,
                dependency_slice=tok_none.dependency_slice,
            ),
        )
    assert sealed_none.seal == "seal-none-ok"

    # explicit None -> absent leaf key => drift!
    counter_none_abs = SpendCounter()
    with (
        patch.object(thresholds_mod, "THRESHOLDS", base_absent),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-none-1"},
            approval=granted_approval(
                tok_none.barrier_preview,
                approval_id="apr-none-to-absent",
                counter=counter_none_abs,
                approved_holds=tok_none.hitl_holds,
                dependency_slice=tok_none.dependency_slice,
            ),
        )
    assert counter_none_abs.spent is True

    # explicit None -> deleted parent => drift!
    counter_none_del = SpendCounter()
    with (
        patch.object(thresholds_mod, "THRESHOLDS", deleted_parent),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-none-1"},
            approval=granted_approval(
                tok_none.barrier_preview,
                approval_id="apr-none-to-del-parent",
                counter=counter_none_del,
                approved_holds=tok_none.hitl_holds,
                dependency_slice=tok_none.dependency_slice,
            ),
        )
    assert counter_none_del.spent is True


async def test_thresholds_missing_mapping_default_records_absent_section() -> None:
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)
    gov = make_governor(
        domain_tiers=(
            _OptionalDictThresholdTier(use_default_dict=True),
            _RecordingBarrier(action="custom_opt_action"),
        )
    )
    base = copy.deepcopy(thresholds_mod.THRESHOLDS._resolve())
    base.domains.pop("missing_section", None)

    with (
        patch.object(thresholds_mod, "THRESHOLDS", base),
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov.validate_action(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-def-dict"},
        )
    tok = await queue.get(verdict["deferred_id"])
    assert tok is not None
    assert tok.dependency_slice["thresholds:domains.missing_section"] == {
        "__absent__": True
    }
    assert "thresholds:domains.missing_section.inner" not in tok.dependency_slice

    # Still absent -> succeeds; adding section (even with same key) -> drift.
    with (
        patch.object(thresholds_mod, "THRESHOLDS", base),
        patch(_MINT, new=AsyncMock(return_value="seal-def-ok")),
        patch(_SINK, return_value=_sink()),
    ):
        sealed = await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-def-dict"},
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-def-ok",
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert sealed.seal == "seal-def-ok"

    added = copy.deepcopy(base)
    added.domains["missing_section"] = {"inner": 99}
    counter = SpendCounter()
    with (
        patch.object(thresholds_mod, "THRESHOLDS", added),
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov.revalidate_post_hitl(
            "custom_opt_action",
            {"confidence": 0.99, "amount": 50.0, "thread_id": "t-def-dict"},
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-def-added",
                counter=counter,
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert counter.spent is True


async def test_bounding_registry_absent_none_and_deleted_parent_states() -> None:
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)

    # B5 checks thresholds.get("telemetry", {}).get("max_staleness_seconds", 300).
    # Keep "telemetry" present as {} so max_staleness_seconds is an absent leaf.
    thresh_absent: dict[str, Any] = {
        "bounding": {
            "enabled_contracts": ["B1", "B5", "B6"],
            "max_single_order_usd": 100_000.0,
            "max_volatility_percentile": 95.0,
        },
        "consensus": {"threshold_usd": 10_000.0},
        "telemetry": {},
    }
    thresh_explicit_none: dict[str, Any] = {
        **copy.deepcopy(thresh_absent),
        "telemetry": {"max_staleness_seconds": None},
    }
    thresh_deleted_parent: dict[str, Any] = {
        k: v for k, v in thresh_absent.items() if k != "telemetry"
    }

    def _gov_for(thresh: dict[str, Any]) -> Any:
        reg = BoundingContractRegistry(
            thresholds=thresh,
            market_data_provider=StubMarketDataProvider(),
            rollback_provider=StubRollbackCapabilityProvider(),
        )
        return make_governor(
            domain_tiers=(
                BoundingContractTierPlugin(reg),
                _RecordingBarrier(action="execute_trade_bounded"),
            )
        )

    params = {
        "confidence": 0.99,
        "amount": 15_000.0,
        "symbol": "AAPL",
        "venue": "NYSE",
        "counterparty": "BROKER_A",
        "thread_id": "t-b5-absent",
    }
    gov_absent = _gov_for(thresh_absent)
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov_absent.validate_action("execute_trade_bounded", params)

    tok = await queue.get(verdict["deferred_id"])
    assert tok is not None
    assert tok.dependency_slice[
        "assembled:bounding_registry.telemetry.max_staleness_seconds"
    ] == {"__absent__": True}

    # Unchanged absent leaf -> seals cleanly.
    with patch(_MINT, new=AsyncMock(return_value="seal-b5-ok")):
        sealed = await gov_absent.revalidate_post_hitl(
            "execute_trade_bounded",
            params,
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-b5-ok",
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert sealed.seal == "seal-b5-ok"

    # Absent leaf -> explicit None => drift! (Direct resolver parity + governor enforcement)
    reg_none = BoundingContractRegistry(
        thresholds=thresh_explicit_none,
        market_data_provider=StubMarketDataProvider(),
        rollback_provider=StubRollbackCapabilityProvider(),
    )
    assert (
        reg_none.resolve_assembled_dependency(
            "bounding_registry.telemetry.max_staleness_seconds"
        )
        is None
    )
    counter_none = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await _gov_for(thresh_explicit_none).revalidate_post_hitl(
            "execute_trade_bounded",
            params,
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-b5-none",
                counter=counter_none,
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert counter_none.spent is True

    # Absent leaf -> deleted parent => drift!
    reg_deleted = BoundingContractRegistry(
        thresholds=thresh_deleted_parent,
        market_data_provider=StubMarketDataProvider(),
        rollback_provider=StubRollbackCapabilityProvider(),
    )
    assert (
        reg_deleted.resolve_assembled_dependency(
            "bounding_registry.telemetry.max_staleness_seconds"
        )
        is MISSING_DEPENDENCY
    )
    counter_del = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await _gov_for(thresh_deleted_parent).revalidate_post_hitl(
            "execute_trade_bounded",
            params,
            approval=granted_approval(
                tok.barrier_preview,
                approval_id="apr-b5-del",
                counter=counter_del,
                approved_holds=tok.hitl_holds,
                dependency_slice=tok.dependency_slice,
            ),
        )
    assert counter_del.spent is True


async def test_bounding_enabled_contracts_drift_detected_on_add_and_remove() -> None:
    """POAM-2026-331: changes to enabled_contracts must trigger APPROVAL_CONTEXT_DRIFT."""
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    queue = DeferQueue(redis)

    def _gov_with_contracts(enabled: list[str]) -> Any:
        reg = BoundingContractRegistry(
            thresholds={
                "bounding": {
                    "enabled_contracts": enabled,
                    "max_single_order_usd": 100_000.0,
                    "max_twap_slippage_bps": 25.0,
                },
                "consensus": {"threshold_usd": 10_000.0},
            },
            market_data_provider=StubMarketDataProvider(),
            rollback_provider=StubRollbackCapabilityProvider(),
        )
        return make_governor(
            domain_tiers=(
                BoundingContractTierPlugin(reg),
                _RecordingBarrier(action="execute_trade_bounded"),
            )
        )

    params = {
        "confidence": 0.99,
        "amount": 15_000.0,
        "symbol": "AAPL",
        "venue": "NYSE",
        "counterparty": "BROKER_A",
        "thread_id": "t-enabled-contracts",
    }
    gov_v1 = _gov_with_contracts(["B1", "B6"])
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        verdict = await gov_v1.validate_action("execute_trade_bounded", params)

    tok = await queue.get(verdict["deferred_id"])
    assert tok is not None
    assert tok.dependency_slice[
        "assembled:bounding_registry.bounding.enabled_contracts"
    ] == ["B1", "B6"]

    for updated_contracts in (["B1", "B6", "B8"], ["B1"]):
        counter = SpendCounter()
        with (
            patch(_REFUSAL, new=AsyncMock()),
            patch(_SINK, return_value=_sink()),
            pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
        ):
            await _gov_with_contracts(updated_contracts).revalidate_post_hitl(
                "execute_trade_bounded",
                params,
                approval=granted_approval(
                    tok.barrier_preview,
                    approval_id=f"apr-contracts-{len(updated_contracts)}",
                    counter=counter,
                    approved_holds=tok.hitl_holds,
                    dependency_slice=tok.dependency_slice,
                ),
            )
        assert counter.spent is True


class _HitlHoldTier(ReadOnlyTier):
    tier_name = "hitl_hold"
    order = 1

    def __init__(self, action: str) -> None:
        self._action = action

    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        return action == self._action

    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        return [
            Violation(
                tier=self.tier_name,
                code="FORCE_HITL",
                message="requires human sign-off",
                kind=ViolationKind.HITL,
            )
        ]


async def test_barrier_threshold_override_transitions_detected_both_ways(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Barrier _resolve_threshold() records assembled key whether config-backed or overridden."""
    import fakeredis as fakeredis_sync

    server = fakeredis_sync.FakeServer()
    fake_sync = fakeredis_sync.FakeRedis(server=server, decode_responses=True)
    fake_sync.set("safety:fence_epoch", "0")
    fake_sync.set("safety:fence_epoch_hwm", "0")
    sync_wrapper = MagicMock()
    sync_wrapper.get.side_effect = fake_sync.get
    sync_wrapper._get.return_value = fake_sync
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine.sync_redis_client",
        sync_wrapper,
    )
    fake_async = fakeredis.aioredis.FakeRedis(server=server, decode_responses=True)
    raw_mock = MagicMock()
    raw_mock.get_raw_client.return_value = fake_async
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine.redis_client", raw_mock
    )

    cbf_config = ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5),
        cost_resolver=finance_cost_resolver,
    )
    cbf_config.tracer = None
    await fake_async.set(cbf_config.redis_key, "100000.0")

    queue = DeferQueue(fakeredis.aioredis.FakeRedis(decode_responses=True))
    trade_params = {
        "confidence": 0.99,
        "amount": 100.0,
        "symbol": "AAPL",
        "thread_id": "t-cbf",
    }
    gov_config = make_governor(
        domain_tiers=(_HitlHoldTier(_ACTION), CBFTierPlugin(cbf_config))
    )
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        v_cfg = await gov_config.validate_action(_ACTION, trade_params)

    tok_cfg = await queue.get(v_cfg["deferred_id"])
    assert tok_cfg is not None
    assert (
        "assembled:barrier.finance.cash_balance.threshold" in tok_cfg.dependency_slice
    )

    # Unchanged config-backed CBF -> no drift, redeems cleanly!
    cbf_config_same = ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5),
        cost_resolver=finance_cost_resolver,
    )
    cbf_config_same.tracer = None
    with patch(_MINT, new=AsyncMock(return_value="seal-cbf-ok")):
        sealed = await make_governor(
            domain_tiers=(_HitlHoldTier(_ACTION), CBFTierPlugin(cbf_config_same))
        ).revalidate_post_hitl(
            _ACTION,
            trade_params,
            approval=granted_approval(
                tok_cfg.barrier_preview,
                approval_id="apr-cbf-same",
                approved_holds=tok_cfg.hitl_holds,
                dependency_slice=tok_cfg.dependency_slice,
            ),
        )
    assert sealed.seal == "seal-cbf-ok"

    # Config-backed (v1) -> _threshold_override set (v2) with THRESHOLDS unchanged => DRIFT!
    cbf_overridden = ControlBarrierFunction(
        invariant=CashBarrier(gamma=0.5),
        cost_resolver=finance_cost_resolver,
    )
    cbf_overridden.tracer = None
    cbf_overridden.threshold_value = 50.0
    counter_override = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await make_governor(
            domain_tiers=(_HitlHoldTier(_ACTION), CBFTierPlugin(cbf_overridden))
        ).revalidate_post_hitl(
            _ACTION,
            trade_params,
            approval=granted_approval(
                tok_cfg.barrier_preview,
                approval_id="apr-cbf-override",
                counter=counter_override,
                approved_holds=tok_cfg.hitl_holds,
                dependency_slice=tok_cfg.dependency_slice,
            ),
        )
    assert counter_override.spent is True

    # Overridden (v1) -> config-backed (v2) => DRIFT!
    gov_overridden = make_governor(
        domain_tiers=(_HitlHoldTier(_ACTION), CBFTierPlugin(cbf_overridden))
    )
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        v_ov = await gov_overridden.validate_action(_ACTION, trade_params)
    tok_ov = await queue.get(v_ov["deferred_id"])
    assert tok_ov is not None
    assert (
        tok_ov.dependency_slice["assembled:barrier.finance.cash_balance.threshold"]
        == 50.0
    )

    counter_back = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await gov_config.revalidate_post_hitl(
            _ACTION,
            trade_params,
            approval=granted_approval(
                tok_ov.barrier_preview,
                approval_id="apr-cbf-back-to-cfg",
                counter=counter_back,
                approved_holds=tok_ov.hitl_holds,
                dependency_slice=tok_ov.dependency_slice,
            ),
        )
    assert counter_back.spent is True

    # Same transition check on UpperBoundEnvelopeGuard (Physical AI KinematicBarrierTier).
    vel_cfg = UpperBoundEnvelopeGuard(invariant=KinematicVelocityBarrier())
    await fake_async.set(vel_cfg.redis_key, "50.0")
    kin_params = {
        "confidence": 0.99,
        "target_velocity_mm_s": 50.0,
        "thread_id": "t-kin",
    }
    gov_kin_cfg = make_governor(
        domain_tiers=(_HitlHoldTier("move_arm"), KinematicBarrierTier(vel_cfg))
    )
    with (
        patch(_PARK_QUEUE, _fake_open_queue(queue)),
        patch(_SINK, return_value=_sink()),
    ):
        v_kin = await gov_kin_cfg.validate_action("move_arm", kin_params)
    tok_kin = await queue.get(v_kin["deferred_id"])
    assert tok_kin is not None
    assert (
        "assembled:barrier.physical_ai.kinematic_velocity.threshold"
        in tok_kin.dependency_slice
    )

    vel_overridden = UpperBoundEnvelopeGuard(invariant=KinematicVelocityBarrier())
    vel_overridden.threshold_value = 999.0
    counter_kin = SpendCounter()
    with (
        patch(_REFUSAL, new=AsyncMock()),
        patch(_SINK, return_value=_sink()),
        pytest.raises(GovernanceError, match="APPROVAL_CONTEXT_DRIFT"),
    ):
        await make_governor(
            domain_tiers=(
                _HitlHoldTier("move_arm"),
                KinematicBarrierTier(vel_overridden),
            )
        ).revalidate_post_hitl(
            "move_arm",
            kin_params,
            approval=granted_approval(
                tok_kin.barrier_preview,
                approval_id="apr-kin-override",
                counter=counter_kin,
                approved_holds=tok_kin.hitl_holds,
                dependency_slice=tok_kin.dependency_slice,
            ),
        )
    assert counter_kin.spent is True
