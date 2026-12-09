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

"""The one table mapping a deployment region to its jurisdiction contribution."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Protocol

from src.gateway.governance.consequence_magnitude import ConsequenceMagnitudes
from src.gateway.governance.jurisdiction.catalog import load_catalog
from src.gateway.governance.jurisdiction.contribution import JurisdictionContribution


class JurisdictionFactory(Protocol):
    """Builds a region's contribution over the domain's declared magnitudes."""

    def __call__(
        self, *, consequence_magnitudes: ConsequenceMagnitudes | None
    ) -> JurisdictionContribution: ...


def _no_obligations(region: str) -> JurisdictionFactory:
    def build(
        *, consequence_magnitudes: ConsequenceMagnitudes | None
    ) -> JurisdictionContribution:
        # No tier here checks a consequence; the policy has nothing to reach.
        return JurisdictionContribution(region=region)

    return build


def _eu_ai_act(
    *, consequence_magnitudes: ConsequenceMagnitudes | None
) -> JurisdictionContribution:
    # Lazy: only an EU deployment resolves (and constructs) a normative provider.
    from src.gateway.governance.jurisdiction.eu_ai_act import contribution

    return contribution(consequence_magnitudes=consequence_magnitudes)


_OBLIGATION_FACTORIES: dict[str, Callable[[str], JurisdictionFactory]] = {
    "none": _no_obligations,
    "eu_ai_act": lambda _region: _eu_ai_act,
}


def _build_jurisdictions_map() -> dict[str, JurisdictionFactory]:
    catalog = load_catalog()
    built: dict[str, JurisdictionFactory] = {}
    for region, entry in catalog.jurisdictions.items():
        factory_builder = _OBLIGATION_FACTORIES.get(entry.obligation_factory)
        if factory_builder is None:
            raise ValueError(
                f"unknown obligation_factory {entry.obligation_factory!r} for region {region!r}"
            )
        built[region] = factory_builder(region)
    return built


#: Region → factory mapping derived from ``config/jurisdictions.json``.
JURISDICTIONS: Mapping[str, JurisdictionFactory] = MappingProxyType(
    _build_jurisdictions_map()
)


def active_region() -> str:
    """The region whose compliance profile ``ControlRegistry`` has loaded.

    Same reader as every other region-dependent control: the region is the one
    ``resolve_deployment_region()`` returned when the profile loaded, and an
    unknown ``CAGE_DEPLOYMENT_REGION`` is refused there, so none is in force here.
    """
    from src.gateway.governance.constants import ControlRegistry

    return ControlRegistry().active_region


def resolve_jurisdiction(
    region: str | None = None,
    *,
    consequence_magnitudes: ConsequenceMagnitudes | None = None,
) -> JurisdictionContribution:
    """Build the contribution for ``region`` (default: :func:`active_region`).

    ``consequence_magnitudes`` is the domain's declared policy, threaded to
    every tier and provider the region builds that checks a consequence
    (``assemble_governor()`` passes the one it assembled). Without it those
    tiers refuse every action.

    Raises:
        ValueError: ``region`` has no entry in the jurisdiction catalog — a
            region the kernel cannot attribute obligations to is refused
            rather than silently treated as obligation-free.
    """
    resolved = (region if region is not None else active_region()).strip().upper()
    catalog = load_catalog()
    catalog_entry = catalog.jurisdictions.get(resolved)
    if catalog_entry is None:
        raise ValueError(
            f"no jurisdiction entry for region {resolved!r}; known: {sorted(catalog.jurisdictions)}"
        )
    factory_builder = _OBLIGATION_FACTORIES.get(catalog_entry.obligation_factory)
    if factory_builder is None:
        raise ValueError(
            f"unknown obligation_factory {catalog_entry.obligation_factory!r} for region {resolved!r}"
        )
    factory = factory_builder(resolved)
    result = factory(consequence_magnitudes=consequence_magnitudes)
    return replace(
        result,
        warrant_policy=(
            result.warrant_policy
            if result.warrant_policy is not None
            else catalog_entry.warrant_policy
        ),
        target_governing_version=(
            result.target_governing_version
            if result.target_governing_version is not None
            else catalog_entry.target_governing_version
        ),
    )
