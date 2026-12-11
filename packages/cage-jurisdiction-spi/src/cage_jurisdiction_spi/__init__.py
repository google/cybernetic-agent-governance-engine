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

"""CAGE Jurisdiction Service Provider Interface (D4 single-source contract)."""

from __future__ import annotations

from cage_jurisdiction_spi.consequence_magnitude import (
    MAX_SAFE_MINOR_UNITS,
    ConsequenceMagnitudes,
    MagnitudeReason,
    MagnitudeViolation,
    describe,
    magnitude_violations,
)
from cage_jurisdiction_spi.contracts import (
    MAX_MINOR_UNIT_DIGITS,
    ConsequenceMagnitude,
    GovernanceTier,
    MagnitudePath,
    QuarantineTriggerReason,
    ReadOnlyTier,
    Violation,
    ViolationKind,
    coerce_bound,
)
from cage_jurisdiction_spi.contribution import (
    VALID_WARRANT_POLICIES,
    JurisdictionContribution,
    JurisdictionFactory,
    JurisdictionObligationModule,
    PostureRequirement,
)
from cage_jurisdiction_spi.controls import GovernanceControl
from cage_jurisdiction_spi.identity import (
    _VERIFIED_CLIENT_IDENTITY,
    current_client_identity,
)
from cage_jurisdiction_spi.normative import (
    EvidenceSeal,
    ExecutionStatus,
    FindingStatus,
    NormativeBaseline,
    NormativeProvider,
    ValidationResult,
    get_control_mapping_safe,
    get_normative_provider,
    is_stub_provider,
    register_artifact_resolver,
    register_control_mapping_lookup,
    register_normative_provider_hooks,
    register_profile_canonicalizer,
    register_runtime_initializer,
    resolve_artifact,
)

__version__ = "0.1.0"

__all__ = [
    "MAX_MINOR_UNIT_DIGITS",
    "MAX_SAFE_MINOR_UNITS",
    "VALID_WARRANT_POLICIES",
    "ConsequenceMagnitude",
    "ConsequenceMagnitudes",
    "EvidenceSeal",
    "ExecutionStatus",
    "FindingStatus",
    "GovernanceControl",
    "GovernanceTier",
    "JurisdictionContribution",
    "JurisdictionFactory",
    "JurisdictionObligationModule",
    "MagnitudePath",
    "MagnitudeReason",
    "MagnitudeViolation",
    "NormativeBaseline",
    "NormativeProvider",
    "PostureRequirement",
    "QuarantineTriggerReason",
    "ReadOnlyTier",
    "ValidationResult",
    "Violation",
    "ViolationKind",
    "__version__",
    "coerce_bound",
    "current_client_identity",
    "describe",
    "get_control_mapping_safe",
    "get_normative_provider",
    "is_stub_provider",
    "magnitude_violations",
    "register_artifact_resolver",
    "register_control_mapping_lookup",
    "register_normative_provider_hooks",
    "register_profile_canonicalizer",
    "register_runtime_initializer",
    "resolve_artifact",
]
