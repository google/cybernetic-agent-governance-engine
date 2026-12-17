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

"""Hermetic ECDSA P-256 KMS, reconciler trust, Redis, and OTel bootstrap helper.

Lets ``bootstrap_governor()`` tests execute genuine ``assert_production_posture()``
checks under enforcing posture (``CAGE_ENV=staging``) offline without contacting
Cloud KMS or a live Redis cluster, while keeping ``KMSGovernanceSigner`` key
separation (seal key != reconciler key) and strict seal verification active.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import fakeredis
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)

from src.gateway.governance import jwks as jwks_mod
from src.gateway.governance import kms_signer as kms_mod
from src.gateway.governance import routing_seal as routing_seal_mod
from src.gateway.governance.kms_signer import BaseKMSProvider, KMSGovernanceSigner
from src.gateway.governance.reconciliation import trust as recon_trust
from src.gateway.governance.reconciliation.daemon import (
    GroundTruthReconciler,
    ReconciliationResult,
)

DEFAULT_SEAL_KID = (
    "projects/hermetic-test/locations/us-central1/keyRings/cage/"
    "cryptoKeys/gateway-seal/cryptoKeyVersions/1"
)
DEFAULT_RECONCILER_KID = (
    "projects/hermetic-test/locations/us-central1/keyRings/cage/"
    "cryptoKeys/reconciler-ground-truth/cryptoKeyVersions/1"
)
DEFAULT_GOVERNANCE_SALT = "hermetic-enforcing-test-governance-salt-0001"


class HermeticECDSAP256KMSProvider(BaseKMSProvider):
    """In-process ECDSA P-256 provider matching Cloud KMS DER + SHA-256 contract."""

    def __init__(self, key_id: str) -> None:
        self._key_id = key_id
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self._public_pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @property
    def provider_name(self) -> str:
        return "GCP_KMS_ECDSA_P256"

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def is_software_fallback(self) -> bool:
        return False

    def sign_digest(self, digest: bytes) -> bytes:
        return self._private_key.sign(
            digest, ec.ECDSA(asym_utils.Prehashed(hashes.SHA256()))
        )

    def sign_raw(self, message: bytes) -> bytes:
        return self._private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    def get_public_key_pem(self) -> bytes:
        return self._public_pem

    def get_public_keys_pem(self) -> dict[str, bytes]:
        return {self._key_id: self._public_pem}


class SyncFakeRedisShim:
    """Sync Redis facade implementing ``ping_ready()`` over ``fakeredis.FakeRedis``."""

    def __init__(self, inner: fakeredis.FakeRedis) -> None:
        self._inner = inner

    def ping_ready(self) -> None:
        if not self._inner.ping():
            raise RuntimeError("Hermetic FakeRedis PING returned falsy response")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


@dataclass
class HermeticEnforcingBootstrap:
    """Handles installed by :func:`install_hermetic_enforcing_bootstrap`."""

    seal_provider: HermeticECDSAP256KMSProvider
    seal_signer: KMSGovernanceSigner
    reconciler_provider: HermeticECDSAP256KMSProvider
    reconciler_signer: KMSGovernanceSigner
    sync_redis: fakeredis.FakeRedis
    gateway_jwks: jwks_mod.JWKSet


def install_hermetic_enforcing_bootstrap(
    monkeypatch: pytest.MonkeyPatch,
    *,
    redis_server: fakeredis.FakeServer | None = None,
    seal_kid: str = DEFAULT_SEAL_KID,
    reconciler_kid: str = DEFAULT_RECONCILER_KID,
    governance_salt: str = DEFAULT_GOVERNANCE_SALT,
) -> HermeticEnforcingBootstrap:
    """Wire all ``assert_production_posture()`` dependencies for hermetic tests."""
    from src.gateway.infrastructure import redis_client as redis_client_mod

    monkeypatch.setenv("KMS_GOVERNANCE_KEY", seal_kid)
    monkeypatch.setenv(recon_trust.RECONCILER_KMS_KEY_ENV, reconciler_kid)
    monkeypatch.delenv("EVIDENCE_KMS_KEY", raising=False)
    monkeypatch.setenv("RECONCILIATION_PROVIDER", "plaid")
    monkeypatch.setenv("GOVERNANCE_SALT", governance_salt)
    monkeypatch.setattr(routing_seal_mod, "_GOVERNANCE_SALT", governance_salt)
    monkeypatch.setattr(routing_seal_mod, "_USING_DEFAULT_SALT", False)
    monkeypatch.setattr(
        routing_seal_mod,
        "_HMAC_KEY",
        hashlib.sha256(governance_salt.encode("utf-8")).digest(),
    )
    monkeypatch.setenv("CAGE_SEAL_STRICT_MODE", "true")
    monkeypatch.setenv("CAGE_REQUIRE_EVIDENCE_BINDING", "true")
    monkeypatch.setenv("EVIDENCE_STREAM_ENABLED", "true")
    monkeypatch.setenv("EVIDENCE_CHAIN_BLOCKING", "true")
    monkeypatch.setenv("CAGE_REDIS_WAIT_REPLICAS", "0")
    monkeypatch.setenv("CAGE_STRICT_REPLICATION", "false")
    monkeypatch.delenv("CAGE_ALLOW_DEV_LOOPBACK_IDENTITY", raising=False)

    seal_provider = HermeticECDSAP256KMSProvider(seal_kid)
    seal_signer = KMSGovernanceSigner(
        provider=seal_provider,
        key_version_name=seal_kid,
        public_key_pem=seal_provider.get_public_key_pem(),
    )
    monkeypatch.setattr(kms_mod, "_signer", seal_signer)
    monkeypatch.setattr(kms_mod, "get_governance_signer", lambda: seal_signer)

    gateway_jwks = jwks_mod.JWKSet()
    assert (
        gateway_jwks.add_key(seal_provider.get_public_key_pem())
        == seal_signer.public_jwk["kid"]
    )
    monkeypatch.setattr(jwks_mod, "_global_jwks", gateway_jwks)

    reconciler_provider = HermeticECDSAP256KMSProvider(reconciler_kid)
    reconciler_signer = KMSGovernanceSigner(
        provider=reconciler_provider,
        key_version_name=reconciler_kid,
        public_key_pem=reconciler_provider.get_public_key_pem(),
    )
    recon_trust.reset_reconciler_trust()
    monkeypatch.setattr(
        recon_trust, "_build_reconciler_provider", lambda: reconciler_provider
    )

    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(InMemorySpanExporter()))

    def _hermetic_get_tracer(
        instrumenting_module_name: str,
        instrumenting_library_version: str | None = None,
        tracer_provider_override: Any = None,
        schema_url: str | None = None,
        attributes: Any = None,
    ) -> Any:
        target_provider = (
            tracer_provider_override
            if tracer_provider_override is not None
            else tracer_provider
        )
        return target_provider.get_tracer(
            instrumenting_module_name,
            instrumenting_library_version=instrumenting_library_version,
            schema_url=schema_url,
            attributes=attributes,
        )

    from src.gateway.governance.governor import governor as governor_mod
    from src.gateway.governance.governor.stages import (
        domain_tiers as domain_tiers_mod,
    )

    monkeypatch.setenv("OTEL_TRACES_EXPORTER", "memory")
    monkeypatch.setattr(otel_trace, "_TRACER_PROVIDER", tracer_provider)
    monkeypatch.setattr(otel_trace, "get_tracer", _hermetic_get_tracer)
    monkeypatch.setattr(otel_trace, "get_tracer_provider", lambda: tracer_provider)
    monkeypatch.setattr(
        governor_mod,
        "tracer",
        tracer_provider.get_tracer(governor_mod.__name__),
    )
    monkeypatch.setattr(
        domain_tiers_mod,
        "tracer",
        tracer_provider.get_tracer(domain_tiers_mod.__name__),
    )

    server = redis_server if redis_server is not None else fakeredis.FakeServer()
    sync_redis = fakeredis.FakeRedis(server=server, decode_responses=True)
    sync_shim = SyncFakeRedisShim(sync_redis)
    monkeypatch.setattr(redis_client_mod, "sync_redis_client", sync_shim)
    monkeypatch.setattr(redis_client_mod, "get_redis_client", lambda: sync_shim)

    return HermeticEnforcingBootstrap(
        seal_provider=seal_provider,
        seal_signer=seal_signer,
        reconciler_provider=reconciler_provider,
        reconciler_signer=reconciler_signer,
        sync_redis=sync_redis,
        gateway_jwks=gateway_jwks,
    )


class _HermeticCashProvider:
    """Deterministic ground-truth balance provider for hermetic reconciler snapshots."""

    invariant_id = "finance.cash_balance"

    def __init__(self, balance: float) -> None:
        self._balance = float(balance)

    def fetch_balance(self, account_id: str) -> ReconciliationResult:
        return ReconciliationResult(
            source="simulated:ground_truth",
            state_scalar=self._balance,
            verified_at=time.time(),
            invariant_id=self.invariant_id,
            source_verified=True,
        )


def seed_signed_cash_snapshot(
    boot: HermeticEnforcingBootstrap,
    *,
    cash_balance: float,
    account_id: str = "hermetic-test-desk",
    invariant_id: str = "finance.cash_balance",
) -> Any:
    """Write a KMS-signed reconciled cash snapshot and initialize fence epochs."""
    boot.sync_redis.set("safety:fence_epoch", "1")
    boot.sync_redis.set("safety:fence_epoch_hwm", "1")
    reconciler = GroundTruthReconciler(
        provider=_HermeticCashProvider(cash_balance),
        redis_client=boot.sync_redis,
        account_id=account_id,
        signer=boot.reconciler_signer,
    )
    snap = reconciler.reconcile(invariant_id)
    assert snap.is_valid, f"Failed seeding signed snapshot: {snap.error}"
    return snap


def install_hermetic_webauthn_credentials(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    operator_urns: Sequence[str] = ("urn:op:alice", "urn:op:bob"),
    rp_id: str = "console.cage.example.org",
    origin: str = "https://console.cage.example.org",
) -> dict[str, tuple[str, ec.EllipticCurvePrivateKey]]:
    """Provision out-of-band ES256 WebAuthn credentials for enforcing ApprovalRecord tests."""
    keys: dict[str, tuple[str, ec.EllipticCurvePrivateKey]] = {}
    entries: list[dict[str, str]] = []
    for idx, urn in enumerate(operator_urns):
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_pem = (
            priv.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )
        cred_id = (
            base64.urlsafe_b64encode(f"hermetic-webauthn-cred-{idx}".encode("ascii"))
            .rstrip(b"=")
            .decode("ascii")
        )
        keys[urn] = (cred_id, priv)
        entries.append(
            {
                "credential_id": cred_id,
                "operator_urn": urn,
                "alg": "ES256",
                "public_key_pem": pub_pem,
            }
        )

    creds_path = tmp_path / "webauthn_credentials.json"
    creds_path.write_text(
        json.dumps({"credentials": entries}, indent=2), encoding="utf-8"
    )
    monkeypatch.setenv("CAGE_WEBAUTHN_RP_ID", rp_id)
    monkeypatch.setenv("CAGE_WEBAUTHN_ALLOWED_ORIGINS", origin)
    monkeypatch.setenv("CAGE_WEBAUTHN_CREDENTIALS_FILE", str(creds_path))
    monkeypatch.delenv("CAGE_WEBAUTHN_CREDENTIALS_JSON", raising=False)
    return keys


def sign_webauthn_approval_fields(
    defer_id: str,
    approver_urn: str,
    *,
    cred_id: str,
    priv_key: ec.EllipticCurvePrivateKey,
    rp_id: str = "console.cage.example.org",
    origin: str = "https://console.cage.example.org",
) -> dict[str, str]:
    """Return signed WebAuthn fields accepted by ``ApprovalRecord`` in enforcing mode."""
    challenge_bytes = hashlib.sha256(
        f"cage-hitl-v1:{defer_id}:{approver_urn}".encode()
    ).digest()
    challenge_b64 = (
        base64.urlsafe_b64encode(challenge_bytes).rstrip(b"=").decode("ascii")
    )
    client_data = {
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": origin,
        "crossOrigin": False,
    }
    client_data_bytes = json.dumps(client_data, separators=(",", ":")).encode("utf-8")
    auth_data_bytes = (
        hashlib.sha256(rp_id.encode("utf-8")).digest()
        + b"\x05"
        + (1).to_bytes(4, "big")
    )
    sig_bytes = priv_key.sign(
        auth_data_bytes + hashlib.sha256(client_data_bytes).digest(),
        ec.ECDSA(hashes.SHA256()),
    )
    return {
        "credential_id": cred_id,
        "client_data_json": base64.urlsafe_b64encode(client_data_bytes)
        .rstrip(b"=")
        .decode("ascii"),
        "authenticator_data": base64.urlsafe_b64encode(auth_data_bytes)
        .rstrip(b"=")
        .decode("ascii"),
        "signature": base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii"),
        "challenge_binding": challenge_bytes.hex(),
    }
