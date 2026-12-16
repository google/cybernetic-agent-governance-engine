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
CAGE Governance Envelope Builder.

This module provides the envelope structure for wrapping governance decisions
in a cryptographically signed, canonicalized format suitable for:

1. **Compliance Evidence**: Long-term archival with provenance chain
2. **Cross-Service Attestation**: Gateway → Actuator trust boundary
3. **Audit Trail**: RFC 8785 canonical JSON for deterministic hashing

Envelope Structure (RFC 8785 JCS-canonicalized):
    {
        "envelope_version": "2.0",
        "envelope_type": "cage_governance_decision",
        "issued_at": "2026-08-21T12:00:00.000Z",  # ISO 8601 UTC
        "expires_at": "2026-08-21T12:00:30.000Z", # ISO 8601 UTC
        "issuer": {
            "service": "cage-gateway",
            "instance_id": "gke-<cluster-name>-abc123",
            "region": "us-central1"
        },
        "subject": {
            "action": "execute_action",
            "action_hash": "sha256:...",            # request binding
            "evaluated_action_hash": "sha256:...",  # audit binding (optional)
            "agent_id": "advisor-prod-v3"
        },
        "governance_context": {
            "policy_version": "sha256:...",
            "tiers_passed": ["stpa", "cbf", "opa", "consensus"],
            "deployment_region": "US_FED"
        },
        "payload": { ... },  # Original governance decision
        "signature": {
            "algorithm": "ES256",
            "kid": "...",
            "value": "base64url(...)"
        }
    }

Usage:
    from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder

    builder = GovernanceEnvelopeBuilder()
    envelope = await builder.build(
        action="execute_action",
        params={"symbol": "AAPL", "amount": 1000},
        governance_result=result,
    )

    # Verify an envelope
    verified = builder.verify(envelope)

Subject hashes:
    ``subject.action_hash`` is the request binding: :func:`envelope_action_hash`
    over the action and the params the caller submitted, which a client
    recomputes to bind the verdict to its own request.
    ``subject.evaluated_action_hash`` (present when the decision evaluated
    server-bound params) is the audit binding: the same recipe over the params
    the stages evaluated, with the action's server inputs bound. A client
    cannot recompute it, because server inputs are not disclosed.
"""

from __future__ import annotations

import copy
import hashlib
import logging
import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from src.gateway.governance.env_posture import resolve_deployment_region
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.jurisdiction.catalog import current_jurisdiction_disclosure
from src.gateway.governance.seams.attestation import (
    AttestationStatus as AttestationStatus,
)
from src.gateway.governance.seams.attestation import (
    ExternalAttestation,
)

logger = logging.getLogger("Gateway.Governance.GovernanceEnvelope")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_ENVELOPE_VERSION = "3.0"
_ENVELOPE_TYPE = "cage_governance_decision"

# Instance identification (from environment or generated)
_SERVICE_NAME = os.environ.get("CAGE_SERVICE_NAME", "cage-gateway")
_INSTANCE_ID = os.environ.get("CAGE_INSTANCE_ID", f"local-{uuid.uuid4().hex[:8]}")

# Envelope TTL (default: 5 minutes for audit retention, not execution)
_ENVELOPE_TTL_S = int(os.environ.get("CAGE_ENVELOPE_TTL_S", "300"))


class EnvelopeType(str, Enum):
    """Envelope type identifiers for different governance artifacts."""

    GOVERNANCE_DECISION = "cage_governance_decision"
    EVIDENCE_RECORD = "cage_evidence_record"
    POLICY_ATTESTATION = "cage_policy_attestation"
    AUDIT_CHECKPOINT = "cage_audit_checkpoint"


# AttestationStatus is now imported from seams.attestation


def _json_leaves(value: Any) -> Any:
    """Recursively preserve JSON-native containers/scalars and stringify custom leaves."""
    if isinstance(value, (str, int, float, bool, type(None))):
        return value
    if isinstance(value, dict):
        return {str(k): _json_leaves(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_leaves(item) for item in value]
    return str(value)


def envelope_action_hash(action: str, params: Mapping[str, Any]) -> str:
    """``sha256:`` + the seal recipe's action hash over ``action`` and ``params``.

    Non-JSON-native leaves are stringified first; the hash is
    :func:`~src.gateway.governance.routing_seal.compute_action_hash` (RFC 8785
    JCS of ``{"action", "params"}``). The envelope uses it for
    ``subject.action_hash`` (the submitted params) and
    ``subject.evaluated_action_hash`` (the evaluated, server-bound params).
    """
    from src.gateway.governance.routing_seal import compute_action_hash

    return f"sha256:{compute_action_hash(action, _json_leaves(dict(params)))}"


@dataclass
class IssuerMetadata:
    """Metadata about the envelope issuer (gateway instance)."""

    service: str = _SERVICE_NAME
    instance_id: str = _INSTANCE_ID
    region: str = field(default_factory=resolve_deployment_region)

    def to_dict(self) -> dict[str, str]:
        return {
            "service": self.service,
            "instance_id": self.instance_id,
            "region": self.region,
        }


@dataclass
class SubjectMetadata:
    """Metadata about the governance subject (action being governed).

    ``action_hash`` binds the request the caller submitted (client
    verifiable). ``evaluated_action_hash``, when set, binds the params the
    stages evaluated, with server inputs bound (an audit binding; not client
    verifiable, since server inputs are not disclosed).
    """

    action: str
    action_hash: str
    agent_id: str | None = None
    consequence_ceiling: str = "LOW_INFORMATIONAL"
    target_route: str = "local://default"
    executor_id: str = "kernel"
    evaluated_action_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "action": self.action,
            "action_hash": self.action_hash,
            "consequence_ceiling": self.consequence_ceiling,
            "target_route": self.target_route,
            "executor_id": self.executor_id,
        }
        if self.agent_id:
            result["agent_id"] = self.agent_id
        if self.evaluated_action_hash is not None:
            result["evaluated_action_hash"] = self.evaluated_action_hash
        return result


_DISCLOSURE_UNSET: Any = object()


@dataclass
class GovernanceContext:
    """Context about the governance evaluation."""

    policy_version: str
    tiers_passed: list[str] = field(default_factory=list)
    deployment_region: str = field(default_factory=resolve_deployment_region)
    jurisdiction_disclosure: dict[str, Any] | None = field(default=_DISCLOSURE_UNSET)

    def __post_init__(self) -> None:
        if self.jurisdiction_disclosure is _DISCLOSURE_UNSET:
            self.jurisdiction_disclosure = current_jurisdiction_disclosure(
                self.deployment_region
            )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "policy_version": self.policy_version,
            "tiers_passed": self.tiers_passed,
            "deployment_region": self.deployment_region,
        }
        if self.jurisdiction_disclosure is not None:
            result["jurisdiction_disclosure"] = copy.deepcopy(
                self.jurisdiction_disclosure
            )
        return result


@dataclass
class SignatureBlock:
    """Cryptographic signature block."""

    algorithm: str
    kid: str
    value: str  # base64url-encoded signature

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "kid": self.kid,
            "value": self.value,
        }


# ExternalAttestation is now imported from seams.attestation


@dataclass
class GovernanceEnvelope:
    """The complete CAGE Governance Envelope."""

    envelope_version: str
    envelope_type: str
    envelope_id: str
    issued_at: str  # ISO 8601 UTC
    expires_at: str  # ISO 8601 UTC
    issuer: IssuerMetadata
    subject: SubjectMetadata
    governance_context: GovernanceContext
    payload: dict[str, Any]
    external_attestations: list[ExternalAttestation] = field(default_factory=list)
    signature: SignatureBlock | None = None

    def to_dict(self, include_signature: bool = True) -> dict[str, Any]:
        """Convert envelope to dictionary for serialization.

        Args:
            include_signature: Whether to include the signature block.
                              Set to False when computing the signature input.
        """
        result: dict[str, Any] = {
            "envelope_version": self.envelope_version,
            "envelope_type": self.envelope_type,
            "envelope_id": self.envelope_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "issuer": self.issuer.to_dict(),
            "subject": self.subject.to_dict(),
            "governance_context": self.governance_context.to_dict(),
            "payload": self.payload,
        }
        if self.external_attestations:
            result["external_attestations"] = [
                a.to_dict() for a in self.external_attestations
            ]
        if include_signature and self.signature:
            result["signature"] = self.signature.to_dict()
        return result

    def to_canonical_bytes(self, include_signature: bool = True) -> bytes:
        """Serialize envelope to RFC 8785 canonical JSON bytes."""
        return jcs_canonicalize_plan(self.to_dict(include_signature))

    def compute_digest(self, hash_algorithm: str = "sha256") -> bytes:
        """Compute the cryptographic digest of the unsigned envelope.

        Defaults to SHA-256; supports ``sha384`` and ``sha512`` for P-384/P-521
        and RS384/RS512/PS384/PS512 signing keys.
        """
        canonical = self.to_canonical_bytes(include_signature=False)
        normalized = hash_algorithm.strip().lower().replace("-", "")
        if normalized not in {"sha256", "sha384", "sha512"}:
            raise ValueError(f"Unsupported envelope hash algorithm: {hash_algorithm!r}")
        return hashlib.new(normalized, canonical).digest()

    def compute_digest_hex(self) -> str:
        """Compute the SHA-256 digest as a hex string."""
        return self.compute_digest().hex()


class GovernanceEnvelopeBuilder:
    """Builder for constructing signed governance envelopes.

    Usage:
        builder = GovernanceEnvelopeBuilder()

        # Build with automatic signing
        envelope = await builder.build(
            action="execute_action",
            params={"symbol": "AAPL"},
            governance_result=result,
        )

        # Or build unsigned for external signing
        envelope = builder.build_unsigned(
            action="execute_action",
            params={"symbol": "AAPL"},
            governance_result=result,
        )
        digest = envelope.compute_digest()
        # ... sign digest externally ...
        signed_envelope = builder.attach_signature(envelope, sig, kid, alg)
    """

    def __init__(
        self,
        issuer: IssuerMetadata | None = None,
        ttl_s: int = _ENVELOPE_TTL_S,
    ):
        self._issuer = issuer or IssuerMetadata()
        self._ttl_s = ttl_s

    def _get_policy_version(self) -> str:
        """Get the current policy version hash."""
        try:
            from src.gateway.governance.constants import ControlRegistry

            return f"sha256:{ControlRegistry().active_hash}"
        except Exception:
            return "sha256:unknown"

    def build_unsigned(
        self,
        action: str,
        params: dict[str, Any],
        governance_result: dict[str, Any],
        agent_id: str | None = None,
        tiers_passed: list[str] | None = None,
        envelope_type: EnvelopeType = EnvelopeType.GOVERNANCE_DECISION,
        external_attestations: list[ExternalAttestation] | None = None,
        consequence_ceiling: str = "LOW_INFORMATIONAL",
        target_route: str = "local://default",
        executor_id: str = "kernel",
        evaluated_action_hash: str | None = None,
        correlation_id: str | None = None,
        jurisdiction_disclosure: Mapping[str, Any] | None = None,
    ) -> GovernanceEnvelope:
        """Build an unsigned envelope for external signing.

        Args:
            action: The action name (e.g., "execute_action").
            params: The action parameters.
            governance_result: The governance decision payload.
            agent_id: Optional agent identifier.
            tiers_passed: List of governance tiers that passed.
            envelope_type: The type of envelope to create.
            external_attestations: Optional list of external attestation
                entries to embed in the envelope.  These are included in
                the JCS-canonicalized digest and therefore protected by
                the envelope's KMS signature.
            consequence_ceiling: Consequence tier ceiling (e.g., "LOW_INFORMATIONAL", "HIGH_FINANCIAL").
            target_route: Target route for execution (e.g., "synthetic://resource/alpha").
            executor_id: Executor/actuator identifier (e.g., "actuator_01", "synthetic_actuator_01").
            evaluated_action_hash: Optional :func:`envelope_action_hash` of the
                params the stages evaluated (server inputs bound), emitted as
                ``subject.evaluated_action_hash``; omitted when ``None``.
            correlation_id: Optional caller-supplied per-request correlation nonce.
                When provided, bound into ``payload["correlation_id"]`` so the
                JCS signature covers it against cross-call replay (`POAM-2026-241`).

        Returns:
            An unsigned GovernanceEnvelope ready for signing.
        """
        now = datetime.now(timezone.utc)
        expires = datetime.fromtimestamp(now.timestamp() + self._ttl_s, tz=timezone.utc)

        action_hash = envelope_action_hash(action, params)

        subject = SubjectMetadata(
            action=action,
            action_hash=action_hash,
            agent_id=agent_id,
            consequence_ceiling=consequence_ceiling,
            target_route=target_route,
            executor_id=executor_id,
            evaluated_action_hash=evaluated_action_hash,
        )

        active_region = resolve_deployment_region()
        disclosure_arg = (
            copy.deepcopy(dict(jurisdiction_disclosure))
            if jurisdiction_disclosure is not None
            else current_jurisdiction_disclosure(active_region)
        )
        context = GovernanceContext(
            policy_version=self._get_policy_version(),
            tiers_passed=tiers_passed or [],
            deployment_region=active_region,
            jurisdiction_disclosure=disclosure_arg,
        )

        payload_data = dict(governance_result)
        if correlation_id is not None:
            if not isinstance(correlation_id, str) or not correlation_id.strip():
                raise ValueError("correlation_id must be a non-empty string")
            cleaned_corr = correlation_id.strip()
            existing_corr = payload_data.get("correlation_id")
            if existing_corr is not None and existing_corr != cleaned_corr:
                raise ValueError("governance_result carries conflicting correlation_id")
            payload_data["correlation_id"] = cleaned_corr

        return GovernanceEnvelope(
            envelope_version=_ENVELOPE_VERSION,
            envelope_type=envelope_type.value,
            envelope_id=f"cage-{uuid.uuid4().hex}",
            issued_at=now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            expires_at=expires.isoformat(timespec="milliseconds").replace(
                "+00:00", "Z"
            ),
            issuer=self._issuer,
            subject=subject,
            governance_context=context,
            payload=payload_data,
            external_attestations=external_attestations or [],
            signature=None,
        )

    def attach_signature(
        self,
        envelope: GovernanceEnvelope,
        signature_bytes: bytes,
        kid: str,
        algorithm: str = "ES256",
    ) -> GovernanceEnvelope:
        """Attach a signature to an unsigned envelope.

        Args:
            envelope: The unsigned envelope.
            signature_bytes: The raw signature bytes.
            kid: The key ID used for signing.
            algorithm: The signing algorithm (e.g., "ES256", "RS256").

        Returns:
            A new envelope with the signature attached.
        """
        import base64

        # base64url encode the signature
        sig_b64 = base64.urlsafe_b64encode(signature_bytes).rstrip(b"=").decode("ascii")

        envelope.signature = SignatureBlock(
            algorithm=algorithm,
            kid=kid,
            value=sig_b64,
        )
        return envelope

    async def build(
        self,
        action: str,
        params: dict[str, Any],
        governance_result: dict[str, Any],
        agent_id: str | None = None,
        tiers_passed: list[str] | None = None,
        envelope_type: EnvelopeType = EnvelopeType.GOVERNANCE_DECISION,
        external_attestations: list[ExternalAttestation] | None = None,
        consequence_ceiling: str = "LOW_INFORMATIONAL",
        target_route: str = "local://default",
        executor_id: str = "kernel",
        evaluated_action_hash: str | None = None,
        correlation_id: str | None = None,
        jurisdiction_disclosure: Mapping[str, Any] | None = None,
    ) -> GovernanceEnvelope:
        """Build a signed envelope using the KMS signer.

        Args:
            action: The action name (e.g., "execute_action").
            params: The action parameters.
            governance_result: The governance decision payload.
            agent_id: Optional agent identifier.
            tiers_passed: List of governance tiers that passed.
            envelope_type: The type of envelope to create.
            external_attestations: Optional list of external attestation
                entries to embed in the envelope.
            consequence_ceiling: Consequence tier ceiling (e.g., "LOW_INFORMATIONAL", "HIGH_FINANCIAL").
            target_route: Target route for execution (e.g., "synthetic://resource/alpha").
            executor_id: Executor/actuator identifier (e.g., "actuator_01", "synthetic_actuator_01").
            evaluated_action_hash: Optional :func:`envelope_action_hash` of the
                evaluated params (see :meth:`build_unsigned`).
            correlation_id: Optional caller-supplied per-request correlation nonce
                bound into ``payload["correlation_id"]`` before signing.

        Returns:
            A signed GovernanceEnvelope.
        """
        envelope = self.build_unsigned(
            action=action,
            params=params,
            governance_result=governance_result,
            agent_id=agent_id,
            tiers_passed=tiers_passed,
            envelope_type=envelope_type,
            external_attestations=external_attestations,
            consequence_ceiling=consequence_ceiling,
            target_route=target_route,
            executor_id=executor_id,
            evaluated_action_hash=evaluated_action_hash,
            correlation_id=correlation_id,
            jurisdiction_disclosure=jurisdiction_disclosure,
        )

        try:
            from src.gateway.governance.env_posture import (
                is_enforcing,
                resolve_posture,
            )
            from src.gateway.governance.kms_signer import get_governance_signer

            signer = get_governance_signer()
            kms_active = bool(
                getattr(signer, "is_kms_active", False)
                and getattr(signer, "kms_active", True) is not False
            )
            if not kms_active:
                if is_enforcing(resolve_posture()):
                    raise RuntimeError(
                        "Cannot return unsigned governance envelope in enforcing posture: KMS signer is inactive"
                    )
                logger.warning("⚠️ KMS not active — envelope will be unsigned")
                return envelope

            # kid and alg come from the signer's cached public JWK
            jwk = signer.public_jwk
            kid = jwk["kid"]
            alg = jwk.get("alg", "ES256")

            alg_upper = alg.strip().upper()
            if alg_upper in {"EDDSA", "ED25519"} and hasattr(signer, "sign_raw_async"):
                canonical = envelope.to_canonical_bytes(include_signature=False)
                signature_bytes = await signer.sign_raw_async(canonical)
            else:
                if "384" in alg_upper:
                    digest_alg = "sha384"
                elif "512" in alg_upper or "521" in alg_upper:
                    digest_alg = "sha512"
                else:
                    digest_alg = "sha256"
                digest = envelope.compute_digest(digest_alg)
                sig_hex = await signer.sign_precomputed_digest_async(digest)
                signature_bytes = bytes.fromhex(sig_hex)

            return self.attach_signature(envelope, signature_bytes, kid, alg)

        except Exception as e:
            from src.gateway.governance.env_posture import (
                is_enforcing,
                resolve_posture,
            )

            logger.error("❌ Failed to sign envelope: %s", e)
            if is_enforcing(resolve_posture()):
                raise
            return envelope

    def verify(
        self,
        envelope: GovernanceEnvelope | dict[str, Any],
        *,
        verify_expiry: bool = True,
    ) -> bool:
        """Verify an envelope's signature.

        Args:
            envelope: The envelope to verify (GovernanceEnvelope or dict).
            verify_expiry: Whether to reject expired envelopes (default True).

        Returns:
            True if signature is valid, False otherwise.
        """
        if isinstance(envelope, dict):
            # Convert dict to envelope
            envelope = self._envelope_from_dict(envelope)

        if envelope.signature is None:
            logger.warning("⚠️ Envelope has no signature")
            return False

        if verify_expiry:
            if (
                not isinstance(envelope.expires_at, str)
                or not envelope.expires_at.strip()
            ):
                logger.warning(
                    "⚠️ Envelope missing mandatory expires_at: id=%s",
                    envelope.envelope_id,
                )
                return False
            try:
                raw_exp = envelope.expires_at.strip()
                if raw_exp.endswith("Z"):
                    raw_exp = raw_exp[:-1] + "+00:00"
                exp_dt = datetime.fromisoformat(raw_exp)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= exp_dt:
                    logger.warning(
                        "⚠️ Envelope expired at %s: id=%s",
                        envelope.expires_at,
                        envelope.envelope_id,
                    )
                    return False
            except ValueError:
                logger.warning(
                    "⚠️ Envelope has invalid expires_at=%r: id=%s",
                    envelope.expires_at,
                    envelope.envelope_id,
                )
                return False

        try:
            import base64

            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import (
                ec,
                ed25519,
                rsa,
                utils,
            )

            from src.gateway.governance.jwks import get_jwks

            # Get the verification key
            kid = envelope.signature.kid
            pem = get_jwks().get_pem(kid)

            if pem is None:
                # Unknown kid fails closed; never fall back to the local signer.
                logger.warning("⚠️ Envelope signed by unknown kid=%s", kid)
                return False

            # Load the public key
            public_key = serialization.load_pem_public_key(pem)
            alg = (envelope.signature.algorithm or "").strip().upper()

            # Decode signature
            sig_b64 = envelope.signature.value
            # Add padding if needed
            padding = 4 - len(sig_b64) % 4
            if padding != 4:
                sig_b64 += "=" * padding
            signature_bytes = base64.urlsafe_b64decode(sig_b64)

            # Verify based on key type and bind algorithm + hash + padding
            if isinstance(public_key, ec.EllipticCurvePublicKey):
                ec_alg_map: dict[str, tuple[int, str, hashes.HashAlgorithm]] = {
                    "ES256": (256, "sha256", hashes.SHA256()),
                    "ECDSA_P256_SHA256": (256, "sha256", hashes.SHA256()),
                    "ES384": (384, "sha384", hashes.SHA384()),
                    "ECDSA_P384_SHA384": (384, "sha384", hashes.SHA384()),
                    "ES512": (521, "sha512", hashes.SHA512()),
                    "ECDSA_P521_SHA512": (521, "sha512", hashes.SHA512()),
                }
                if alg not in ec_alg_map:
                    logger.warning(
                        "⚠️ Envelope algorithm %r incompatible with EC public key",
                        envelope.signature.algorithm,
                    )
                    return False
                expected_curve_bits, digest_name, hash_obj = ec_alg_map[alg]
                if public_key.curve.key_size != expected_curve_bits:
                    logger.warning(
                        "⚠️ Envelope EC curve size %d does not match algorithm %r",
                        public_key.curve.key_size,
                        alg,
                    )
                    return False
                digest = envelope.compute_digest(digest_name)
                # Convert IEEE P1363 signature to DER if needed
                key_size = (public_key.curve.key_size + 7) // 8
                if len(signature_bytes) == key_size * 2:
                    needs_encode = (
                        len(signature_bytes) > 0 and signature_bytes[0] != 0x30
                    )
                    if not needs_encode:
                        try:
                            utils.decode_dss_signature(signature_bytes)
                        except ValueError:
                            needs_encode = True
                    if needs_encode:
                        r = int.from_bytes(signature_bytes[:key_size], "big")
                        s = int.from_bytes(signature_bytes[key_size:], "big")
                        signature_bytes = utils.encode_dss_signature(r, s)

                public_key.verify(
                    signature_bytes,
                    digest,
                    ec.ECDSA(utils.Prehashed(hash_obj)),
                )
            elif isinstance(public_key, ed25519.Ed25519PublicKey):
                if alg not in {"EDDSA", "ED25519"}:
                    logger.warning(
                        "⚠️ Envelope algorithm %r incompatible with Ed25519 public key",
                        envelope.signature.algorithm,
                    )
                    return False
                # Ed25519 uses message, not digest
                canonical = envelope.to_canonical_bytes(include_signature=False)
                public_key.verify(signature_bytes, canonical)
            elif isinstance(public_key, rsa.RSAPublicKey):
                rsa_alg_map: dict[str, tuple[bool, str, hashes.HashAlgorithm]] = {
                    "RS256": (False, "sha256", hashes.SHA256()),
                    "RS384": (False, "sha384", hashes.SHA384()),
                    "RS512": (False, "sha512", hashes.SHA512()),
                    "PS256": (True, "sha256", hashes.SHA256()),
                    "PS384": (True, "sha384", hashes.SHA384()),
                    "PS512": (True, "sha512", hashes.SHA512()),
                    "RSA_SIGN_PKCS1_2048_SHA256": (False, "sha256", hashes.SHA256()),
                    "RSA_SIGN_PKCS1_3072_SHA256": (False, "sha256", hashes.SHA256()),
                    "RSA_SIGN_PKCS1_4096_SHA256": (False, "sha256", hashes.SHA256()),
                    "RSA_SIGN_PKCS1_4096_SHA512": (False, "sha512", hashes.SHA512()),
                    "RSA_SIGN_PSS_2048_SHA256": (True, "sha256", hashes.SHA256()),
                    "RSA_SIGN_PSS_3072_SHA256": (True, "sha256", hashes.SHA256()),
                    "RSA_SIGN_PSS_4096_SHA256": (True, "sha256", hashes.SHA256()),
                    "RSA_SIGN_PSS_4096_SHA512": (True, "sha512", hashes.SHA512()),
                }
                if alg not in rsa_alg_map:
                    logger.warning(
                        "⚠️ Envelope algorithm %r incompatible with RSA public key",
                        envelope.signature.algorithm,
                    )
                    return False
                from cryptography.hazmat.primitives.asymmetric import (
                    padding as rsa_padding,
                )

                use_pss, digest_name, hash_obj = rsa_alg_map[alg]
                digest = envelope.compute_digest(digest_name)
                rsa_pad: rsa_padding.AsymmetricPadding = (
                    rsa_padding.PSS(
                        mgf=rsa_padding.MGF1(hash_obj),
                        salt_length=rsa_padding.PSS.AUTO,
                    )
                    if use_pss
                    else rsa_padding.PKCS1v15()
                )
                public_key.verify(
                    signature_bytes,
                    digest,
                    rsa_pad,
                    utils.Prehashed(hash_obj),
                )
            else:
                raise ValueError(f"Unsupported public key type: {type(public_key)}")

            logger.debug("✅ Envelope signature verified: id=%s", envelope.envelope_id)
            return True

        except Exception as e:
            logger.warning("❌ Envelope signature verification failed: %s", e)
            return False

    def _envelope_from_dict(self, data: dict[str, Any]) -> GovernanceEnvelope:
        """Reconstruct a GovernanceEnvelope from a dictionary."""
        issuer_data = data.get("issuer", {})
        issuer = IssuerMetadata(
            service=issuer_data.get("service", _SERVICE_NAME),
            instance_id=issuer_data.get("instance_id", _INSTANCE_ID),
            region=(
                issuer_data["region"]
                if "region" in issuer_data
                else resolve_deployment_region()
            ),
        )

        subject_data = data.get("subject", {})
        subject = SubjectMetadata(
            action=subject_data.get("action", ""),
            action_hash=subject_data.get("action_hash", ""),
            agent_id=subject_data.get("agent_id"),
            consequence_ceiling=subject_data.get(
                "consequence_ceiling", "LOW_INFORMATIONAL"
            ),
            target_route=subject_data.get("target_route", "local://default"),
            executor_id=subject_data.get("executor_id", "kernel"),
            evaluated_action_hash=subject_data.get("evaluated_action_hash"),
        )

        context_data = data.get("governance_context", {})
        raw_disclosure = context_data.get("jurisdiction_disclosure")
        context = GovernanceContext(
            policy_version=context_data.get("policy_version", ""),
            tiers_passed=context_data.get("tiers_passed", []),
            deployment_region=(
                context_data["deployment_region"]
                if "deployment_region" in context_data
                else resolve_deployment_region()
            ),
            jurisdiction_disclosure=(
                copy.deepcopy(dict(raw_disclosure))
                if isinstance(raw_disclosure, Mapping)
                else None
            ),
        )

        sig_data = data.get("signature")
        signature = None
        if sig_data:
            signature = SignatureBlock(
                algorithm=sig_data.get("algorithm", "ES256"),
                kid=sig_data.get("kid", ""),
                value=sig_data.get("value", ""),
            )

        # Deserialize external attestations
        attestations_data = data.get("external_attestations", [])
        external_attestations: list[ExternalAttestation] = []
        for att in attestations_data:
            # Standard fields are extracted; everything else goes into metadata
            standard_keys = {
                "type",
                "status",
                "receipt_id",
                "attested_at",
                "provider_name",
            }
            metadata = {k: v for k, v in att.items() if k not in standard_keys}
            external_attestations.append(
                ExternalAttestation(
                    attestation_type=att.get("type", ""),
                    status=att.get("status", ""),
                    receipt_id=att.get("receipt_id", ""),
                    attested_at=att.get("attested_at", ""),
                    provider_name=att.get("provider_name", "unknown"),
                    metadata=metadata,
                )
            )

        return GovernanceEnvelope(
            envelope_version=data.get("envelope_version", _ENVELOPE_VERSION),
            envelope_type=data.get("envelope_type", _ENVELOPE_TYPE),
            envelope_id=data.get("envelope_id", ""),
            issued_at=data.get("issued_at", ""),
            expires_at=data.get("expires_at", ""),
            issuer=issuer,
            subject=subject,
            governance_context=context,
            payload=data.get("payload", {}),
            external_attestations=external_attestations,
            signature=signature,
        )


# ---------------------------------------------------------------------------
# Convenience Functions
# ---------------------------------------------------------------------------


def create_envelope_builder(
    issuer: IssuerMetadata | None = None,
    ttl_s: int = _ENVELOPE_TTL_S,
) -> GovernanceEnvelopeBuilder:
    """Create a new envelope builder with the given configuration.

    Args:
        issuer: Optional issuer metadata override.
        ttl_s: Envelope time-to-live in seconds.

    Returns:
        A configured GovernanceEnvelopeBuilder instance.
    """
    return GovernanceEnvelopeBuilder(issuer=issuer, ttl_s=ttl_s)


async def build_governance_envelope(
    action: str,
    params: dict[str, Any],
    governance_result: dict[str, Any],
    **kwargs: Any,
) -> GovernanceEnvelope:
    """Convenience function to build a signed governance envelope.

    Args:
        action: The action name.
        params: The action parameters.
        governance_result: The governance decision payload.
        **kwargs: Additional arguments passed to build().

    Returns:
        A signed GovernanceEnvelope.
    """
    builder = GovernanceEnvelopeBuilder()
    return await builder.build(
        action=action,
        params=params,
        governance_result=governance_result,
        **kwargs,
    )


def unwrap_governance_envelope(envelope_data: dict[str, Any]) -> dict[str, Any]:
    """Unwrap a GovernanceEnvelope response for upstream agent consumers.

    Upstream agent consumers (e.g. domain plugins, agent orchestrators) evaluate
    immediate execution decisions (verdict, seal, violations) while binding
    top-level envelope provenance (envelope_id, action_hash) into telemetry.

    External verification partners (actuators, attestation ledgers) MUST NOT
    unwrap envelopes and must consume the raw canonical dictionary to preserve
    RFC 8785 JCS signature verification.

    Args:
        envelope_data: The dictionary response received from the gateway.

    Returns:
        The unwrapped payload dictionary enriched with top-level envelope metadata.
    """
    if envelope_data.get("envelope_version") == "3.0" and "payload" in envelope_data:
        payload = dict(envelope_data.get("payload", {}))
        payload["envelope_id"] = envelope_data.get("envelope_id")
        payload["envelope_version"] = envelope_data.get("envelope_version")
        payload["issuer"] = envelope_data.get("issuer")
        payload["subject"] = envelope_data.get("subject")
        payload["signature"] = envelope_data.get("signature")
        payload["governance_context"] = envelope_data.get("governance_context")
        payload["external_attestations"] = envelope_data.get(
            "external_attestations", []
        )
        return payload
    return envelope_data
