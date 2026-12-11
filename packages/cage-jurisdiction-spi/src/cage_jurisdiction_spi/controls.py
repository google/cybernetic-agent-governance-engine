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

"""Canonical internal GovernanceControl enum exposed on the D4 SPI boundary."""

from __future__ import annotations

from enum import Enum


class GovernanceControl(Enum):
    """Stable internal control identifiers.

    Values (CTRL_*) are permanent keys that never change regardless of which
    external frameworks are in effect.
    """

    AGENT_CONFIDENCE_THRESHOLD = "CTRL_AGT_001"
    """Minimum agentic model confidence required to execute a trade."""

    WAL_NODE_EXECUTION = "CTRL_WAL_002"
    """Atomic transaction guarantee via Write-Ahead Log and LIFO rollback."""

    TELEMETRY_LIVE_VALIDATION = "CTRL_TEL_003"
    """World-model validation must reflect live runtime telemetry."""

    TRADITIONAL_MRM_VALIDATION = "CTRL_MRM_004"
    """Traditional quantitative model validation (non-agentic components)."""

    OPA_POLICY_ENFORCEMENT = "CTRL_OPA_005"
    """OPA policy must ALLOW before any agentic action is executed."""

    FRIA_ASSESSMENT = "CTRL_FRIA_006"
    """Pre-market Fundamental Rights Impact Assessment (EU AI Act Art. 27).
    Only present in EU_ECB regional profile; raises KeyError in other regions."""

    TOKEN_QUOTA_ENFORCEMENT = "CTRL_TQP_007"
    """Per-session token and step-count quota enforcement via Redis atomic counters.
    ISO 42001 Annex A.4. Enforcement tier 2. Primary enforcer: TokenQuotaProxy."""

    AGENTIC_SCOPE_STATEMENT = "agentic_scope_statement"
    """Reference to the agentic scope statement document (SR 26-2 §3.1, AI 600-1 §2.7)."""

    FTRA_REACHABILITY_GATE = "CTRL_FTRA_001"
    """Forward-Looking Trajectory Reachability Analyzer — Tier 0.5 governance gate."""


__all__ = ["GovernanceControl"]
