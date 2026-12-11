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

"""D4 single-source Service Provider Interface (SPI) contracts for jurisdictions.

Zero ``src.*`` dependencies: pure standard-library types and runtime hooks so
Layer 1 kernel and packaged jurisdiction wheels share identical class objects
(``isinstance(tier, ReadOnlyTier)``) without split definitions.
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

#: Upper bound on :attr:`MagnitudePath.minor_unit_digits`.
MAX_MINOR_UNIT_DIGITS = 18


class QuarantineTriggerReason(StrEnum):
    """Root causes triggering immediate out-of-band workload quarantine."""

    CRITICAL_CBF_BREACH = "CRITICAL_CBF_BREACH"
    FTRA_UNCONTAINABLE_TERMINAL = "FTRA_UNCONTAINABLE_TERMINAL"
    RECONCILIATION_STATE_DRIFT = "RECONCILIATION_STATE_DRIFT"
    SANDBOX_ESCAPE_ATTEMPT = "SANDBOX_ESCAPE_ATTEMPT"


class ViolationKind(StrEnum):
    """Classification of violation severity and disposition.

    Precedence: HARD > INFRASTRUCTURE > RELIANCE_INELIGIBLE > HITL > NARROWABLE > DEFERRABLE
    """

    HARD = "hard"
    INFRASTRUCTURE = "infrastructure"
    RELIANCE_INELIGIBLE = "reliance_ineligible"
    HITL = "hitl"
    DEFERRABLE = "deferrable"
    NARROWABLE = "narrowable"


def coerce_bound(value: object) -> float | None:
    """``value`` as a valid :attr:`Violation.bound`, else ``None`` (never a guess)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return float(value)


@dataclass(frozen=True)
class Violation:
    """Structured violation emitted by a governance tier or kernel stage."""

    tier: str
    code: str
    message: str
    kind: ViolationKind
    bound: float | None = None
    quarantine_trigger: QuarantineTriggerReason | None = None
    infra_dependency: str | None = None
    infra_error_code: str | None = None

    def __post_init__(self) -> None:
        if self.bound is None:
            return
        if (
            isinstance(self.bound, bool)
            or not isinstance(self.bound, (int, float))
            or not math.isfinite(self.bound)
            or self.bound < 0
        ):
            raise ValueError(
                f"Violation.bound must be a finite, non-negative number or None; got {self.bound!r}"
            )

    @property
    def narrowable(self) -> bool:
        """Return True when this violation is classified as NARROWABLE."""
        return self.kind == ViolationKind.NARROWABLE

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe form for API / MCP / agent-tool boundaries."""
        out: dict[str, Any] = {
            "tier": self.tier,
            "code": self.code,
            "message": self.message,
            "kind": self.kind.value,
        }
        if self.bound is not None:
            out["bound"] = self.bound
        return out


class GovernanceTier(ABC):
    """Abstract base for a domain- or jurisdiction-contributed governance tier."""

    @property
    @abstractmethod
    def tier_name(self) -> str:
        """Stable identifier for this tier (e.g. 'fria', 'cbf')."""

    @property
    @abstractmethod
    def order(self) -> int:
        """Explicit integer tier order within a phase."""

    @property
    @abstractmethod
    def phase(self) -> int:
        """1 for a :class:`ReadOnlyTier`, 2 for ``MutatingTier``."""

    @property
    def runtime_requirements(self) -> tuple[str, ...]:
        """Importable modules this tier needs to govern."""
        return ()

    @property
    def revalidated_after_approval(self) -> bool:
        """Whether the tier re-runs when an approved request is revalidated."""
        return self.phase == 2

    @abstractmethod
    def claims_action(self, action: str, params: dict[str, Any]) -> bool:
        """Return True if this tier has governance authority over the action."""

    @abstractmethod
    async def evaluate(self, action: str, params: dict[str, Any]) -> list[Violation]:
        """Read-only evaluation. Return violations (may be empty)."""


class ReadOnlyTier(GovernanceTier):
    """Phase-1 tier: ``evaluate()`` only. It holds and changes no state."""

    @property
    def phase(self) -> int:
        return 1


@dataclass(frozen=True)
class MagnitudePath:
    """Where one consequence magnitude sits in an action's ``params``."""

    keys: tuple[str, ...]
    minor_unit_digits: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.keys, tuple)
            or not self.keys
            or not all(isinstance(k, str) and k for k in self.keys)
        ):
            raise ValueError(
                "MagnitudePath.keys must be a non-empty tuple of non-empty "
                f"strings, got {self.keys!r}"
            )
        digits = self.minor_unit_digits
        if (
            isinstance(digits, bool)
            or not isinstance(digits, int)
            or not 0 <= digits <= MAX_MINOR_UNIT_DIGITS
        ):
            raise ValueError(
                f"MagnitudePath {self.dotted}: minor_unit_digits must be an int "
                f"in 0..{MAX_MINOR_UNIT_DIGITS}, got {digits!r}"
            )

    @property
    def dotted(self) -> str:
        """The path as written in refusals, e.g. ``params.amount``."""
        return ".".join(("params", *self.keys))


@dataclass(frozen=True)
class ConsequenceMagnitude:
    """The magnitudes one action's consequence carries, declared as data."""

    action: str
    paths: tuple[MagnitudePath, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action:
            raise ValueError(
                "ConsequenceMagnitude.action must be a non-empty string, "
                f"got {self.action!r}"
            )
        if not isinstance(self.paths, tuple) or not all(
            isinstance(p, MagnitudePath) for p in self.paths
        ):
            raise ValueError(
                f"ConsequenceMagnitude {self.action!r}: paths must be a tuple "
                f"of MagnitudePath, got {self.paths!r}"
            )
        keys = [p.keys for p in self.paths]
        for i, path in enumerate(keys):
            for other in keys[i + 1 :]:
                if path == other:
                    raise ValueError(
                        f"ConsequenceMagnitude {self.action!r}: path "
                        f"{'.'.join(path)!r} is declared twice"
                    )
                shorter, longer = sorted((path, other), key=len)
                if longer[: len(shorter)] == shorter:
                    raise ValueError(
                        f"ConsequenceMagnitude {self.action!r}: path "
                        f"{'.'.join(shorter)!r} contains path {'.'.join(longer)!r}"
                    )


__all__ = [
    "MAX_MINOR_UNIT_DIGITS",
    "ConsequenceMagnitude",
    "GovernanceTier",
    "MagnitudePath",
    "QuarantineTriggerReason",
    "ReadOnlyTier",
    "Violation",
    "ViolationKind",
    "coerce_bound",
]
