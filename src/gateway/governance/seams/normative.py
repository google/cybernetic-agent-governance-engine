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

"""
Normative Provider Seam — Vendor-Neutral Compliance Interface.

This module defines the contract between CAGE's governance kernel and external
normative compliance providers (Provider 01, Provider 03, Provider 06, etc.).

By extracting these symbols into a dedicated seam module with zero kernel imports,
we eliminate the circular dependency that previously forced provider_01, provider_03,
and provider_06 to use function-scope imports.

Architectural Invariant:
    This module must NEVER import from src.gateway.governance or any other kernel
    module. It defines pure data contracts and protocols only.
"""

from __future__ import annotations

from typing import Any

from cage_jurisdiction_spi.normative import (
    EvidenceSeal,
    ExecutionStatus,
    FindingStatus,
    NormativeBaseline,
    NormativeProvider,
    ValidationResult,
    register_profile_canonicalizer,
)


def _canonicalize_profile(profile: Any) -> bytes:
    # Method/lazy scope avoids module-level kernel dependency while keeping RFC 8785 JCS.
    from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan

    return jcs_canonicalize_plan(profile)


register_profile_canonicalizer(_canonicalize_profile)

__all__ = [
    "EvidenceSeal",
    "ExecutionStatus",
    "FindingStatus",
    "NormativeBaseline",
    "NormativeProvider",
    "ValidationResult",
]
