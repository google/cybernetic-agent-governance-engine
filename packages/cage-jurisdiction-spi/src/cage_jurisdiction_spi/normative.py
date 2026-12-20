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

"""Normative Provider SPI contracts and fail-closed runtime delegation hooks."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from cage_jurisdiction_spi.consequence_magnitude import ConsequenceMagnitudes
from cage_jurisdiction_spi.controls import GovernanceControl


class ExecutionStatus(StrEnum):
    """Tri-state execution decision from the adaptive gating primitive."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    DEFER = "DEFER"


class FindingStatus(StrEnum):
    """OSCAL four-state assessment result vocabulary."""

    PASS = "pass"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
    ERROR = "error"


_PROFILE_CANONICALIZER: Callable[[Any], bytes] | None = None
_GET_NORMATIVE_PROVIDER: Callable[..., NormativeProvider] | None = None
_IS_STUB_PROVIDER: Callable[[object], bool] | None = None
_ARTIFACT_RESOLVER: Callable[[str, str | Path], Path] | None = None
_CONTROL_MAPPING_LOOKUP: (
    Callable[[GovernanceControl], Mapping[str, Any] | None] | None
) = None
_RUNTIME_INITIALIZER: Callable[[], None] | None = None
_FRIA_OBSERVATION_RECORDER: Callable[..., Any] | None = None


def register_runtime_initializer(initializer: Callable[[], None]) -> None:
    """Register a kernel runtime initializer invoked lazily by SPI delegation hooks."""
    global _RUNTIME_INITIALIZER
    _RUNTIME_INITIALIZER = initializer


def register_profile_canonicalizer(canonicalizer: Callable[[Any], bytes]) -> None:
    """Register the kernel JCS canonicalizer used by :attr:`NormativeBaseline.profile_hash`."""
    global _PROFILE_CANONICALIZER
    _PROFILE_CANONICALIZER = canonicalizer


def register_normative_provider_hooks(
    *,
    get_provider: Callable[..., NormativeProvider],
    is_stub: Callable[[object], bool],
) -> None:
    """Register the kernel's provider factory and stub predicate on the SPI."""
    global _GET_NORMATIVE_PROVIDER, _IS_STUB_PROVIDER
    _GET_NORMATIVE_PROVIDER = get_provider
    _IS_STUB_PROVIDER = is_stub


def register_artifact_resolver(
    resolver: Callable[[str, str | Path], Path],
) -> None:
    """Register the catalog-backed artifact path resolver on the SPI."""
    global _ARTIFACT_RESOLVER
    _ARTIFACT_RESOLVER = resolver


def register_control_mapping_lookup(
    lookup: Callable[[GovernanceControl], Mapping[str, Any] | None],
) -> None:
    """Register the safe control-registry mapping reader on the SPI."""
    global _CONTROL_MAPPING_LOOKUP
    _CONTROL_MAPPING_LOOKUP = lookup


def register_fria_observation_hook(recorder: Callable[..., Any]) -> None:
    """Register a best-effort non-secret telemetry recorder for FRIA outcomes."""
    global _FRIA_OBSERVATION_RECORDER
    _FRIA_OBSERVATION_RECORDER = recorder


def record_fria_observation(
    *,
    provider: object,
    region: str,
    admitted: bool,
    findings: Sequence[Mapping[str, Any]],
    error: str | None = None,
) -> None:
    """Notify the kernel telemetry hook of a completed ``validate_fria()`` call.

    No-op when no recorder is registered or when the provider errored. Failures
    never affect the governance decision.
    """
    if _FRIA_OBSERVATION_RECORDER is None or error is not None:
        return
    _FRIA_OBSERVATION_RECORDER(
        provider=provider,
        region=region,
        admitted=admitted,
        findings=findings,
    )


def _ensure_runtime() -> None:
    if _RUNTIME_INITIALIZER is not None:
        _RUNTIME_INITIALIZER()


@dataclass
class NormativeBaseline:
    """Fetched legal/regulatory baseline from an external provider."""

    region: str
    profile: dict[str, Any]
    fetched_at: float = field(default_factory=time.time)
    signature: str = ""
    etag: str = ""
    error: str | None = None

    @property
    def is_valid(self) -> bool:
        """True if the fetch succeeded and the profile is non-empty."""
        return self.error is None and bool(self.profile)

    @property
    def profile_hash(self) -> str:
        """RFC 8785 JCS SHA-256 hash of the profile for deterministic change detection."""
        if _PROFILE_CANONICALIZER is None:
            _ensure_runtime()
        if _PROFILE_CANONICALIZER is None:
            raise RuntimeError(
                "NormativeBaseline.profile_hash canonicalizer is not registered"
            )
        canonical = _PROFILE_CANONICALIZER(self.profile)
        return hashlib.sha256(canonical).hexdigest()


@dataclass
class ValidationResult:
    """FRIA validation response from external provider."""

    admitted: bool
    findings: list[dict[str, Any]] = field(default_factory=list)
    sealed_at: float = field(default_factory=time.time)
    error: str | None = None


@dataclass
class EvidenceSeal:
    """External attestation seal for the governance evidence chain."""

    thread_id: str
    seal_hash: str = ""
    sealed_at: float = field(default_factory=time.time)
    error: str | None = None


class NormativeProvider(Protocol):
    """3-endpoint contract matching §2.5.2 of EXTENSIBILITY_ARCHITECTURE.md."""

    async def fetch_baseline(self, region: str) -> NormativeBaseline:
        """GET /legal-baseline/{region} — Normative Data Supply."""
        ...  # pragma: no cover

    async def validate_fria(self, payload: dict[str, Any]) -> ValidationResult:
        """POST /validate/fria — External Jurisdiction Validation."""
        ...  # pragma: no cover

    async def submit_evidence(self, thread_id: str, evidence_hash: str) -> EvidenceSeal:
        """GET /evidence-chain/{thread_id} — Attestation Logging."""
        ...  # pragma: no cover


def is_stub_provider(provider: object) -> bool:
    """True if ``provider`` is the development stub (no independent ground truth)."""
    if _IS_STUB_PROVIDER is None:
        _ensure_runtime()
    if _IS_STUB_PROVIDER is None:
        raise RuntimeError(
            "is_stub_provider hook is not registered on cage_jurisdiction_spi"
        )
    return _IS_STUB_PROVIDER(provider)


def get_normative_provider(
    name: str | None = None,
    *,
    consequence_magnitudes: ConsequenceMagnitudes | None = None,
) -> NormativeProvider:
    """Resolve and instantiate a :class:`NormativeProvider` via registered kernel factory."""
    if _GET_NORMATIVE_PROVIDER is None:
        _ensure_runtime()
    if _GET_NORMATIVE_PROVIDER is None:
        raise RuntimeError(
            "get_normative_provider hook is not registered on cage_jurisdiction_spi"
        )
    return _GET_NORMATIVE_PROVIDER(name, consequence_magnitudes=consequence_magnitudes)


def resolve_artifact(region: str, logical_path: str | Path) -> Path:
    """Resolve a catalog-pinned logical artifact path for ``region``."""
    if _ARTIFACT_RESOLVER is None:
        _ensure_runtime()
    if _ARTIFACT_RESOLVER is None:
        raise RuntimeError(
            "resolve_artifact hook is not registered on cage_jurisdiction_spi"
        )
    return _ARTIFACT_RESOLVER(region, logical_path)


def get_control_mapping_safe(
    control: GovernanceControl,
) -> Mapping[str, Any] | None:
    """Return the active region's baseline mapping for ``control``, or ``None``."""
    if _CONTROL_MAPPING_LOOKUP is None:
        _ensure_runtime()
    if _CONTROL_MAPPING_LOOKUP is None:
        raise RuntimeError(
            "get_control_mapping_safe hook is not registered on cage_jurisdiction_spi"
        )
    return _CONTROL_MAPPING_LOOKUP(control)


__all__ = [
    "EvidenceSeal",
    "ExecutionStatus",
    "FindingStatus",
    "NormativeBaseline",
    "NormativeProvider",
    "ValidationResult",
    "get_control_mapping_safe",
    "get_normative_provider",
    "is_stub_provider",
    "record_fria_observation",
    "register_artifact_resolver",
    "register_control_mapping_lookup",
    "register_fria_observation_hook",
    "register_normative_provider_hooks",
    "register_profile_canonicalizer",
    "register_runtime_initializer",
    "resolve_artifact",
]
