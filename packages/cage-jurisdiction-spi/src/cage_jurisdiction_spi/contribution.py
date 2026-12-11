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

"""Typed jurisdiction contribution contract shared across kernel and SPI packages."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cage_jurisdiction_spi.consequence_magnitude import ConsequenceMagnitudes
from cage_jurisdiction_spi.contracts import ReadOnlyTier

VALID_WARRANT_POLICIES: frozenset[str] = frozenset(
    {"per_norm_declaration", "mandatory_all_overrides"}
)


@dataclass(frozen=True)
class PostureRequirement:
    """A startup condition a jurisdiction imposes on an enforcing posture."""

    name: str
    check: Callable[[], None]


@dataclass(frozen=True)
class JurisdictionContribution:
    """The obligations one deployment region adds to every domain."""

    region: str
    tiers: tuple[ReadOnlyTier, ...] = ()
    runtime_requirements: tuple[PostureRequirement, ...] = ()
    consequence_magnitudes: ConsequenceMagnitudes | None = None
    warrant_policy: str | None = None
    target_governing_version: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "tiers", tuple(self.tiers))
        object.__setattr__(
            self, "runtime_requirements", tuple(self.runtime_requirements)
        )
        if self.warrant_policy is not None and (
            self.warrant_policy not in VALID_WARRANT_POLICIES
        ):
            raise ValueError(
                f"jurisdiction {self.region!r}: invalid warrant_policy {self.warrant_policy!r}; "
                f"expected one of {sorted(VALID_WARRANT_POLICIES)}"
            )
        if self.target_governing_version is not None and (
            not isinstance(self.target_governing_version, str)
            or not self.target_governing_version.strip()
        ):
            raise ValueError(
                f"jurisdiction {self.region!r}: target_governing_version must be a "
                "non-empty string or None"
            )
        if self.consequence_magnitudes is not None and not isinstance(
            self.consequence_magnitudes, ConsequenceMagnitudes
        ):
            raise TypeError(
                f"jurisdiction {self.region!r}: consequence_magnitudes must be a "
                "ConsequenceMagnitudes or None"
            )
        for tier in self.tiers:
            if not isinstance(tier, ReadOnlyTier):
                raise TypeError(
                    f"jurisdiction {self.region!r}: tier {getattr(tier, 'tier_name', tier)!r} "
                    "is not a ReadOnlyTier; jurisdiction tiers must be read-only (phase 1)"
                )
            if tier.revalidated_after_approval is not True:
                raise ValueError(
                    f"jurisdiction {self.region!r}: tier {tier.tier_name!r} is not "
                    "revalidated_after_approval; a jurisdiction assessment can change "
                    "while a human reviews the request, so it must be re-run after "
                    "approval"
                )


class JurisdictionFactory(Protocol):
    """Builds a region's contribution over the domain's declared magnitudes."""

    def __call__(
        self, *, consequence_magnitudes: ConsequenceMagnitudes | None
    ) -> JurisdictionContribution: ...


@runtime_checkable
class JurisdictionObligationModule(Protocol):
    """Typed module contract implemented by SPI jurisdiction obligation packages."""

    REGION: str

    def contribution(
        self,
        *,
        consequence_magnitudes: ConsequenceMagnitudes | None = None,
    ) -> JurisdictionContribution: ...


__all__ = [
    "VALID_WARRANT_POLICIES",
    "JurisdictionContribution",
    "JurisdictionFactory",
    "JurisdictionObligationModule",
    "PostureRequirement",
]
