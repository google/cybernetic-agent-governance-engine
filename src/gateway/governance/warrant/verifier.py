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
Warrant standing verifier (vendor-neutral kernel mechanism).

Governing Rule:
  A warrant failure removes CAGE's right to rely on that norm. It does not
  itself become an institutional ALLOW or DENY.

Precision:
  CAGE verifies the supplied warrant object is authentic, current, applicable,
  and eligible for reliance; it does not establish the underlying institutional
  truth.

Fail-closed invariant:
  The evaluation context must carry ``action``, ``jurisdiction`` and
  ``governing_version``, and callers must bind verification to an expected
  norm via ``expected_norm_id`` (or ``context['norm_id']``); absence is
  UNRESOLVED, never "in scope".
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

from src.gateway.governance.warrant.model import (
    REQUIRED_CONTEXT_KEYS,
    SCOPE_DIMENSIONS,
    RelianceStatus,
    StandingVerificationResult,
    Warrant,
    WarrantScope,
    WarrantStatus,
)
from src.gateway.governance.warrant.trust_anchor import VerifiedKeyManifest

#: Default maximum age (seconds) for issuer-declared ``state_as_of`` in v0.2.
DEFAULT_STATE_MAX_AGE_SECONDS: float = 60.0


def _values_match(declared: Any, expected: Any) -> bool:
    if isinstance(expected, bool) or isinstance(declared, bool):
        return str(declared).lower() == str(expected).lower()
    if isinstance(expected, int | float | Decimal):
        try:
            return Decimal(str(declared)) == Decimal(str(expected))
        except InvalidOperation:
            return False
    return str(declared) == str(expected)


def _resolve_norm_parameter_spec(warrant: Warrant) -> tuple[Any, str | None]:
    """Resolve the norm parameter specification for ``warrant.norm_id``.

    Prefers exact ``warrant.norm_id`` lookup without falling back on falsy values
    (e.g. ``{}`` under the full key must not be bypassed). Permits the legacy
    VEIP v0.2/v0.3 single-entry shorthand keyed by trailing leaf segment only
    when ``norm_parameters`` contains a single entry, rejecting ambiguous leaf
    fallbacks inside multi-entry parameter bundles.
    """
    params = warrant.norm_parameters
    if not isinstance(params, Mapping) or not params:
        return None, "Warrant norm_parameters is missing or empty"
    if warrant.norm_id in params:
        return params[warrant.norm_id], None

    leaf_key = warrant.norm_id.rsplit(".", 1)[-1]
    if len(params) == 1 and leaf_key and leaf_key in params:
        return params[leaf_key], None

    if len(params) > 1 and leaf_key and leaf_key in params:
        return None, (
            f"Ambiguous multi-entry warrant norm_parameters uses leaf key "
            f"{leaf_key!r} instead of full norm_id {warrant.norm_id!r}"
        )

    return None, f"Warrant norm_parameters has no value entry for {warrant.norm_id!r}"


class WarrantStandingVerifier:
    """CAGE verifier for checking standing and reliance eligibility of warrants.

    Check order (first failure wins):
      0. Presence: a warrant was supplied (else MISSING).
      1. Context: action, jurisdiction, governing_version, and expected norm
         binding (``expected_norm_id`` or ``context['norm_id']``) are supplied.
      2. Cryptographic Integrity & Authenticity:
         - v0.2: verified key manifest, ``kid`` resolution (UNKNOWN_KID fails
           closed), active key window, JCS digest, and Ed25519 signature over
           JCS(warrant_with_digest). Sets ``verification_status = "VERIFIED"``.
         - v0.1 (unsigned, no key manifest): JCS digest only;
           ``verification_status = "UNVERIFIED"``.
      2b. Norm Identity Binding: ``warrant.norm_id`` equals the bound norm ID
          (else UNRESOLVED).
      3. Status: ACTIVE (REVOKED -> REVOKED; SUSPENDED/unknown -> UNRESOLVED).
      4. Currency: evaluation time within [valid_from, valid_until].
      4b. State Freshness (v0.2): evaluation time within ``max_age_seconds`` of
          ``state_as_of`` (else STALE).
      5. Version & Norm Parameters: ``governing_version`` (and ``norm_parameters``
         value when ``norm_value`` is in context) match runtime expectations.
      6. Scope: well-formed four-dimension scope admits the context.
    """

    @classmethod
    def verify_standing(
        cls,
        warrant: Warrant | None,
        context: dict[str, Any] | None = None,
        now: datetime | None = None,
        *,
        expected_norm_id: str | None = None,
        key_manifest: VerifiedKeyManifest | None = None,
        max_age_seconds: float | None = None,
    ) -> StandingVerificationResult:
        """Evaluate standing and return reliance eligibility."""
        if key_manifest is not None and not isinstance(
            key_manifest, VerifiedKeyManifest
        ):
            raise TypeError(
                f"key_manifest must be a VerifiedKeyManifest, got "
                f"{type(key_manifest).__name__}"
            )
        context = context or {}
        current_time = now or datetime.now(timezone.utc)
        attested_at = current_time.isoformat()

        if warrant is None:
            return StandingVerificationResult(
                eligible=False,
                reliance_status=RelianceStatus.INELIGIBLE_MISSING,
                reason="Warrant is missing; cannot ground reliance on norm",
                attested_at=attested_at,
            )

        verified_status = "UNVERIFIED"

        def _ineligible(
            status: RelianceStatus, reason: str
        ) -> StandingVerificationResult:
            return StandingVerificationResult(
                eligible=False,
                reliance_status=status,
                reason=reason,
                attested_at=attested_at,
                warrant=warrant,
                warrant_id=warrant.warrant_id,
                warrant_digest=warrant.digest,
                verification_status=verified_status,
            )

        # 1. Context completeness
        missing_keys = [k for k in REQUIRED_CONTEXT_KEYS if not context.get(k)]
        if missing_keys:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                f"Evaluation context missing required keys: {missing_keys}",
            )

        raw_ctx_norm = context.get("norm_id")
        ctx_norm_id = raw_ctx_norm.strip() if isinstance(raw_ctx_norm, str) else ""
        if raw_ctx_norm is not None and not ctx_norm_id:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                "Evaluation context 'norm_id' must be a non-empty string",
            )
        kw_norm_id = (
            expected_norm_id.strip() if isinstance(expected_norm_id, str) else ""
        )
        if expected_norm_id is not None and not kw_norm_id:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                "expected_norm_id must be a non-empty string",
            )
        if kw_norm_id and ctx_norm_id and kw_norm_id != ctx_norm_id:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                f"Conflicting norm bindings: expected_norm_id={kw_norm_id!r} "
                f"vs context['norm_id']={ctx_norm_id!r}",
            )
        target_norm_id = kw_norm_id or ctx_norm_id
        if not target_norm_id:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                "Evaluation missing expected_norm_id (or context['norm_id']) binding",
            )

        # 2. Cryptographic integrity & authenticity
        if warrant.is_v02 or key_manifest is not None:
            if not warrant.is_v02:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    "Unsigned v0.1 warrant rejected: verified key manifest requires v0.2 signature",
                )
            if key_manifest is None:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    "Warrant carries v0.2 signature fields but no VerifiedKeyManifest was supplied",
                )
            if warrant.schema_version not in key_manifest.accepted_warrant_schemas:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_UNRESOLVED,
                    f"Unsupported warrant schema_version: {warrant.schema_version!r}",
                )
            if not key_manifest.is_valid_at(current_time):
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"Key manifest {key_manifest.manifest_id!r} is outside its validity window",
                )
            manifest_env = (getattr(key_manifest, "environment", None) or "").strip()
            warrant_env = (getattr(warrant, "environment", None) or "").strip()
            if manifest_env and warrant_env and warrant_env != manifest_env:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"ENVIRONMENT_MISMATCH: warrant environment {warrant_env!r} "
                    f"does not match key manifest environment {manifest_env!r}",
                )
            if not warrant.kid:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    "UNKNOWN_KID: warrant carries no kid",
                )
            key_entry = key_manifest.resolve_key(warrant.kid)
            if key_entry is None:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"UNKNOWN_KID: warrant kid {warrant.kid!r} not found in verified key manifest",
                )
            if not key_entry.matches_purpose("WARRANT"):
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"PURPOSE_MISMATCH: warrant kid {warrant.kid!r} bound to purpose "
                    f"{key_entry.purpose!r}, expected 'WARRANT'",
                )
            if not key_entry.is_active_at(current_time):
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"Issuer key {warrant.kid!r} is not active or outside validity window",
                )
            if warrant.alg != "Ed25519":
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"Unsupported warrant signature algorithm: {warrant.alg!r}",
                )
            if not warrant.digest:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    "Warrant carries no declared digest; integrity cannot be established",
                )
            computed_digest = warrant.compute_digest()
            if warrant.digest != computed_digest:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"Cryptographic digest mismatch: declared {warrant.digest} "
                    f"vs computed {computed_digest}",
                )
            if not warrant.signature or not key_entry.verify_signature(
                warrant.signature, warrant.to_signed_bytes()
            ):
                return _ineligible(
                    RelianceStatus.INELIGIBLE_AUTHENTICITY,
                    f"SIGNATURE_INVALID: Ed25519 signature verification failed for kid {warrant.kid!r}",
                )
            verified_status = "VERIFIED"
        else:
            if not warrant.digest:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_UNRESOLVED,
                    "Warrant carries no declared digest; integrity cannot be established",
                )
            computed_digest = warrant.compute_digest()
            if warrant.digest != computed_digest:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_UNRESOLVED,
                    f"Cryptographic digest mismatch: declared {warrant.digest} "
                    f"vs computed {computed_digest}",
                )

        # 2b. Norm identity binding (evaluated after authenticity/integrity)
        if warrant.norm_id != target_norm_id:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                f"Warrant norm_id {warrant.norm_id!r} does not match expected norm "
                f"{target_norm_id!r}",
            )

        # 3. Status
        if warrant.status == WarrantStatus.REVOKED:
            return _ineligible(
                RelianceStatus.INELIGIBLE_REVOKED,
                f"Warrant revoked: {warrant.revocation_ref or 'revocation basis recorded'}",
            )
        if warrant.status == WarrantStatus.SUSPENDED:
            return _ineligible(
                RelianceStatus.INELIGIBLE_SUSPENDED,
                f"Warrant suspended: {warrant.revocation_ref or 'suspension active'}",
            )
        if warrant.status != WarrantStatus.ACTIVE:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                f"Warrant has unrecognised status: {warrant.status}",
            )

        # 4. Currency
        try:
            from_dt = datetime.fromisoformat(warrant.valid_from.replace("Z", "+00:00"))
            until_dt = datetime.fromisoformat(
                warrant.valid_until.replace("Z", "+00:00")
            )
            out_of_window = current_time < from_dt or current_time > until_dt
        except (TypeError, ValueError) as dt_exc:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                f"Invalid temporal comparison: {dt_exc}",
            )
        if out_of_window:
            return _ineligible(
                RelianceStatus.INELIGIBLE_EXPIRED,
                f"Warrant temporal window invalid: current {attested_at} outside "
                f"[{warrant.valid_from}, {warrant.valid_until}]",
            )

        # 4b. Issuer state freshness (v0.2 state_as_of)
        if warrant.is_v02 and not warrant.state_as_of:
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                "Warrant state_as_of is missing",
            )
        if warrant.state_as_of:
            try:
                state_dt = datetime.fromisoformat(
                    warrant.state_as_of.replace("Z", "+00:00")
                )
                state_age = (current_time - state_dt).total_seconds()
            except (TypeError, ValueError) as dt_exc:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_UNRESOLVED,
                    f"Invalid state_as_of timestamp: {dt_exc}",
                )
            freshness_limit = (
                DEFAULT_STATE_MAX_AGE_SECONDS
                if max_age_seconds is None
                else max_age_seconds
            )
            if state_age < 0 or state_age > freshness_limit:
                return _ineligible(
                    RelianceStatus.INELIGIBLE_STALE,
                    f"Warrant state_as_of stale: {warrant.state_as_of} is "
                    f"{state_age:.3f}s old at {attested_at} (max {freshness_limit:g}s)",
                )

        # 5. Version & norm_parameters
        expected_version = context["governing_version"]
        if warrant.governing_version != expected_version:
            return _ineligible(
                RelianceStatus.INELIGIBLE_VERSION_MISMATCH,
                f"Governing version mismatch: expected {expected_version} "
                f"vs warrant {warrant.governing_version}",
            )
        if warrant.is_v02:
            if not isinstance(warrant.norm_parameters, Mapping) or not (
                warrant.norm_parameters
            ):
                return _ineligible(
                    RelianceStatus.INELIGIBLE_UNRESOLVED,
                    "Warrant norm_parameters is missing or empty",
                )
            if "norm_value" in context and context["norm_value"] is not None:
                param_spec, param_err = _resolve_norm_parameter_spec(warrant)
                if param_err is not None:
                    return _ineligible(
                        RelianceStatus.INELIGIBLE_UNRESOLVED,
                        param_err,
                    )
                if not isinstance(param_spec, Mapping) or "value" not in param_spec:
                    return _ineligible(
                        RelianceStatus.INELIGIBLE_UNRESOLVED,
                        f"Warrant norm_parameters has no value entry for {warrant.norm_id!r}",
                    )
                if not _values_match(param_spec["value"], context["norm_value"]):
                    return _ineligible(
                        RelianceStatus.INELIGIBLE_VERSION_MISMATCH,
                        f"Norm parameter value mismatch for {warrant.norm_id!r}: "
                        f"expected {context['norm_value']!r} vs warrant {param_spec['value']!r}",
                    )

        # 6. Scope
        if not isinstance(warrant.scope, WarrantScope):
            return _ineligible(
                RelianceStatus.INELIGIBLE_UNRESOLVED,
                f"Warrant scope malformed; all of {list(SCOPE_DIMENSIONS)} are required",
            )
        if not warrant.scope.contains(
            action=context["action"],
            jurisdiction=context["jurisdiction"],
            actor=context.get("actor"),
            system=context.get("system"),
        ):
            return _ineligible(
                RelianceStatus.INELIGIBLE_OUT_OF_SCOPE,
                f"Context ({context}) is outside warrant scope ({warrant.scope.to_dict()})",
            )

        return StandingVerificationResult(
            eligible=True,
            reliance_status=RelianceStatus.ELIGIBLE,
            reason="Warrant standing verified and active; norm eligible for reliance",
            attested_at=attested_at,
            warrant=warrant,
            warrant_id=warrant.warrant_id,
            warrant_digest=warrant.digest,
            verification_status=verified_status,
        )
