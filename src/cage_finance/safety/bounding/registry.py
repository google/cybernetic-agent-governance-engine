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

"""Bounding contract registry and orchestration.

Phase 5 Master Plan: Config-driven registry that maps contract IDs (B1-B10)
to implementation functions and orchestrates evaluation across all enabled contracts.

Per Section 3 (Architecture):
- Registry is populated from governance_thresholds.json bounding.enabled_contracts
- Each contract is evaluated independently (fail-fast on first HARD_BLOCK failure)
- Severity aggregation: any HARD_BLOCK failure → block execution
- B10: a closed rollback window is a HITL_ESCALATE result like any other
"""

import logging
from collections.abc import Mapping
from typing import Any

from src.cage_finance.safety.bounding.contract import BoundingContractEnforcer
from src.cage_finance.safety.bounding.contracts import (
    contract_b1_max_notional,
    contract_b2_drawdown_breaker,
    contract_b3_liquidity_depth,
    contract_b4_counterparty_concentration,
    contract_b5_volatility_sizing,
    contract_b6_hitl_high_impact,
    contract_b7_audit_trail_sealing,
    contract_b8_twap_slippage,
    contract_b9_jurisdiction_filter,
    contract_b10_rollback_window,
)
from src.cage_finance.safety.bounding.models import (
    BoundedTradeRequest,
    ContractResult,
    ContractSeverity,
)
from src.cage_finance.safety.bounding.providers import (
    MarketDataProvider,
    RollbackCapabilityProvider,
)
from src.cage_finance.thresholds import MANDATORY_BOUNDING_CONTRACT_ORDER
from src.gateway.governance.dependency_slice import (
    ASSEMBLED_PREFIX,
    MISSING_DEPENDENCY,
    RecordedDictProxy,
    is_capturing_dependencies,
    record_dependency,
    resolve_dot_dependency,
)

logger = logging.getLogger(__name__)


class BoundingContractRegistry:
    """Registry and orchestrator for bounding contracts B1-B10.

    Per Phase 5 Master Plan Section 5:
    - Contracts are config-driven (enabled via governance_thresholds.json)
    - Evaluation order: B1, B2, B3, B4, B5, B6, B7, B8, B9, B10
    - Fail-fast: First HARD_BLOCK failure stops evaluation (optimization)
    - B10: a closed rollback window is HITL_ESCALATE (B10_ROLLBACK_WINDOW_CLOSED)

    Providers (dependency injection):
    - MarketDataProvider: Required for B3, B5, B8
    - RollbackCapabilityProvider: Required for B10
    - BoundingContractEnforcer: Required for B4, B9
    """

    def __init__(
        self,
        thresholds: dict[str, Any],
        market_data_provider: MarketDataProvider | None = None,
        rollback_provider: RollbackCapabilityProvider | None = None,
        enforcer: BoundingContractEnforcer | None = None,
    ):
        """Initialize bounding contract registry.

        Args:
            thresholds: Governance thresholds dictionary (from governance_thresholds.json)
            market_data_provider: Provider for B3, B5, B8 (optional, uses stub if None)
            rollback_provider: Provider for B10 (optional, uses stub if None)
            enforcer: BoundingContractEnforcer for B4, B9 (optional)
        """
        self.thresholds = thresholds
        self.market_data_provider = market_data_provider
        self.rollback_provider = rollback_provider
        self.enforcer = enforcer

        # Extract bounding contract configuration; fail closed rather than
        # disabling all contracts if omitted or explicitly empty (POAM-2026-331).
        self.bounding_config = thresholds.get("bounding", {})
        if "enabled_contracts" in self.bounding_config:
            raw_enabled = self.bounding_config["enabled_contracts"]
            if (
                isinstance(raw_enabled, (str, bytes))
                or not isinstance(raw_enabled, (list, tuple))
                or not raw_enabled
                or any(
                    not isinstance(contract_id, str) or not contract_id.strip()
                    for contract_id in raw_enabled
                )
            ):
                raise ValueError(
                    "enabled_contracts must contain non-empty contract IDs"
                )
            self.enabled_contracts = list(raw_enabled)
        else:
            self.enabled_contracts = list(MANDATORY_BOUNDING_CONTRACT_ORDER)

        logger.info(
            "BoundingContractRegistry initialized with %d enabled contracts: %s",
            len(self.enabled_contracts),
            self.enabled_contracts,
        )

    def evaluate_all(
        self,
        request: BoundedTradeRequest,
        *,
        current_drawdown: float | None = None,
    ) -> list[ContractResult]:
        """Evaluate every enabled contract in order (B1, B2, ..., B10).

        Stops at the first HARD_BLOCK failure (fail-fast).  A closed B10
        rollback window is an ordinary HITL_ESCALATE result.

        Args:
            request: Bounded trade request to validate
            current_drawdown: The portfolio's measured daily drawdown as a
                fraction (0.0-1.0), for B2. ``None`` (not measured) makes B2
                refuse.

        Returns:
            One ContractResult per evaluated contract.
        """
        # POAM-2026-331 (hole 3): record assembled enabled_contracts so adding/removing
        # contracts between park and POST_HITL triggers APPROVAL_CONTEXT_DRIFT.
        record_dependency(
            f"{ASSEMBLED_PREFIX}bounding_registry.bounding.enabled_contracts",
            list(self.enabled_contracts),
        )
        results: list[ContractResult] = []
        for contract_id in self.enabled_contracts:
            result = self._evaluate_contract(
                contract_id, request, current_drawdown=current_drawdown
            )
            results.append(result)
            if not result.admitted and result.severity == ContractSeverity.HARD_BLOCK:
                logger.info(
                    "Contract %s HARD_BLOCK failure — stopping evaluation (fail-fast)",
                    contract_id,
                )
                break
        return results

    def _evaluate_contract(
        self,
        contract_id: str,
        request: BoundedTradeRequest,
        *,
        current_drawdown: float | None = None,
    ) -> ContractResult:
        """Evaluate a single bounding contract.

        Args:
            contract_id: Contract identifier (B1-B10)
            request: Bounded trade request to validate
            current_drawdown: Measured daily drawdown fraction, for B2

        Returns:
            The contract's ContractResult

        Raises:
            ValueError: If contract_id is unknown or provider is missing
        """
        thresholds_view: dict[str, Any] = (
            RecordedDictProxy(
                self.thresholds, prefix=f"{ASSEMBLED_PREFIX}bounding_registry"
            )
            if is_capturing_dependencies()
            else self.thresholds
        )
        if contract_id == "B1":
            return contract_b1_max_notional(request, thresholds_view)

        elif contract_id == "B2":
            # B2 compares the server-measured drawdown with drawdown.limit.
            return contract_b2_drawdown_breaker(
                request, thresholds_view, current_drawdown=current_drawdown
            )

        elif contract_id == "B3":
            if self.market_data_provider is None:
                raise ValueError(
                    "Contract B3 requires MarketDataProvider but none was provided"
                )
            return contract_b3_liquidity_depth(
                request, thresholds_view, self.market_data_provider
            )

        elif contract_id == "B4":
            if self.enforcer is None:
                raise ValueError(
                    "Contract B4 requires BoundingContractEnforcer but none was provided"
                )
            return contract_b4_counterparty_concentration(request, self.enforcer)

        elif contract_id == "B5":
            if self.market_data_provider is None:
                raise ValueError(
                    "Contract B5 requires MarketDataProvider but none was provided"
                )
            return contract_b5_volatility_sizing(
                request, thresholds_view, self.market_data_provider
            )

        elif contract_id == "B6":
            return contract_b6_hitl_high_impact(request, thresholds_view)

        elif contract_id == "B7":
            return contract_b7_audit_trail_sealing(request)

        elif contract_id == "B8":
            if self.market_data_provider is None:
                raise ValueError(
                    "Contract B8 requires MarketDataProvider but none was provided"
                )
            return contract_b8_twap_slippage(
                request, thresholds_view, self.market_data_provider
            )

        elif contract_id == "B9":
            if self.enforcer is None:
                raise ValueError(
                    "Contract B9 requires BoundingContractEnforcer but none was provided"
                )
            return contract_b9_jurisdiction_filter(request, self.enforcer)

        elif contract_id == "B10":
            if self.rollback_provider is None:
                raise ValueError(
                    "Contract B10 requires RollbackCapabilityProvider but none was provided"
                )
            return contract_b10_rollback_window(
                request, thresholds_view, self.rollback_provider
            )

        else:
            raise ValueError(f"Unknown contract ID: {contract_id}")

    def resolve_assembled_dependency(self, subkey: str) -> Any:
        """Resolve an assembled ``bounding_registry.*`` threshold lookup."""
        if not subkey.startswith("bounding_registry."):
            return MISSING_DEPENDENCY
        dot_path = subkey[len("bounding_registry.") :]
        if dot_path == "bounding.enabled_contracts":
            return list(self.enabled_contracts)
        return resolve_dot_dependency(self.thresholds, dot_path)
