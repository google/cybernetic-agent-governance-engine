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
Out-of-band Ed25519 key manifest client, resolved by ``kid``.

Shared by every partner adapter that verifies partner-signed artefacts
(receipts, attestations), so a fix to key resolution is applied once.

Trust Anchor Invariant:
    Keys are resolved ONLY from an independently fetched JWKS manifest, never
    from the signed document itself. An unknown ``kid`` returns ``None`` and the
    caller must fail closed.

Security properties:
- URL scheme allow-list (http/https/file, narrowable per caller) checked before
  any fetch (Bandit B310).
- Plaintext ``http://`` manifests are refused in enforcing postures
  (:func:`require_secure_trust_anchor_url`), so the trust anchor cannot be
  substituted by whoever answers on the network path.
- Only ``kty=OKP, crv=Ed25519`` keys are loaded.
- TTL-bounded in-memory cache with a single warm-cache refresh on unknown ``kid``
  so newly rotated keys verify immediately while rotated-out keys stop verifying.
"""

from __future__ import annotations

import base64
import json
import logging
import time
from pathlib import Path
from typing import Protocol
from urllib.parse import urlparse

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.gateway.governance.env_posture import is_enforcing, resolve_posture

logger = logging.getLogger("cage.integrations.trust.key_manifest")

_ALLOWED_SCHEMES = ("http", "https", "file")

#: Schemes that carry a manifest with no transport authentication, so whoever
#: answers on the path chooses the keys the caller then trusts.
_PLAINTEXT_SCHEMES = frozenset({"http"})


def require_secure_trust_anchor_url(url: str, *, label: str) -> None:
    """Refuse a plaintext ``http://`` trust-anchor URL in an enforcing posture.

    A key manifest decides whether a partner signature is genuine, so fetching
    it over ``http://`` lets anyone who can answer on that path serve their own
    JWKS under the expected ``kid`` and have forged artefacts verify. ``https://``
    and ``file://`` (an out-of-band mounted volume) keep that decision off the
    wire. ``http://`` stays available in ``dev``, ``test`` and ``ci`` for loopback
    sandboxes, conformance harnesses and hermetic tests.

    Mirrors :meth:`FileJWKSClient.__init__` in
    ``src/integrations/provider_06/jwks_client.py`` and
    :func:`validate_jwks_uri` in ``src/compliance_bridge/oidc_verifier.py``.

    Args:
        url: Trust-anchor URL to check. A value with no scheme is left alone;
            the fetch itself fails closed on it.
        label: What the URL configures, named in the error message.

    Raises:
        ValueError: ``url`` is plaintext ``http://`` and the posture enforces.
    """
    scheme = urlparse(url).scheme.lower()
    if scheme not in _PLAINTEXT_SCHEMES:
        return
    posture = resolve_posture()
    if not is_enforcing(posture):
        return
    raise ValueError(
        f"{label} must use https://, or file:// for an out-of-band mounted "
        f"manifest, in enforcing posture (posture={posture.value!r}, got {url!r}): "
        "plaintext http:// lets whoever answers on the path choose the keys "
        "this process then trusts."
    )


class Ed25519KeyResolver(Protocol):
    """Anything that resolves an Ed25519 public key by ``kid`` (None if unknown)."""

    async def get_key(self, kid: str) -> Ed25519PublicKey | None: ...


class Ed25519KeyManifestClient:
    """Fetch and cache Ed25519 public keys from a JWKS manifest by ``kid``."""

    def __init__(
        self,
        manifest_url: str,
        cache_ttl_seconds: int = 3600,
        timeout_seconds: float = 5.0,
        allowed_schemes: tuple[str, ...] = _ALLOWED_SCHEMES,
    ) -> None:
        """
        Args:
            manifest_url: JWKS manifest location (https://, file://, or http://
                outside an enforcing posture).
            cache_ttl_seconds: Cache lifetime before the manifest is re-fetched.
            timeout_seconds: HTTP fetch timeout.
            allowed_schemes: Non-empty subset of ``("http", "https", "file")``
                permitted for ``manifest_url`` (e.g. ``("http", "https")`` for
                remote-only adapters).

        Raises:
            ValueError: If ``allowed_schemes`` or the URL scheme is not allow-listed
                (Bandit B310), or if ``manifest_url`` is plaintext ``http://`` in
                an enforcing posture.
        """
        if not allowed_schemes or any(
            s not in _ALLOWED_SCHEMES for s in allowed_schemes
        ):
            raise ValueError(
                f"Invalid allowed_schemes {allowed_schemes!r}: must be a non-empty "
                f"subset of {_ALLOWED_SCHEMES!r}."
            )
        normalized_schemes = tuple(allowed_schemes)
        parsed = urlparse(manifest_url)
        if parsed.scheme not in normalized_schemes:
            schemes_str = ", ".join(repr(s) for s in normalized_schemes)
            raise ValueError(
                f"Invalid JWKS URL scheme: {parsed.scheme!r}. "
                f"Only {schemes_str} allowed (Bandit B310 compliance)."
            )
        require_secure_trust_anchor_url(manifest_url, label="Key manifest URL")

        self._manifest_url = manifest_url
        self._cache_ttl_seconds = cache_ttl_seconds
        self._timeout_seconds = timeout_seconds
        self._allowed_schemes = normalized_schemes
        self._key_cache: dict[str, Ed25519PublicKey] = {}
        self._cache_timestamp: float = 0.0

    async def get_key(self, kid: str) -> Ed25519PublicKey | None:
        """Resolve a public key by ``kid``; ``None`` if absent (fail closed).

        On a warm-cache miss (``kid`` not present before TTL expiry), refreshes
        the manifest at most once so newly rotated partner keys verify without
        waiting out the cache TTL.

        Raises:
            httpx.HTTPError: If the manifest fetch fails.
            ValueError: If the manifest is malformed.
        """
        cache_age = time.time() - self._cache_timestamp
        refreshed = False
        if cache_age > self._cache_ttl_seconds or not self._key_cache:
            await self._refresh_keys()
            refreshed = True

        key = self._key_cache.get(kid)
        if key is None and not refreshed:
            await self._refresh_keys()
            key = self._key_cache.get(kid)

        if key is None:
            logger.warning(
                "Unknown kid=%r in key manifest (url=%s); caller must fail closed.",
                kid,
                self._manifest_url,
            )
        return key

    async def _refresh_keys(self) -> None:
        logger.info(
            "Refreshing key manifest from %s (timeout=%.1fs)",
            self._manifest_url,
            self._timeout_seconds,
        )
        parsed = urlparse(self._manifest_url)
        if parsed.scheme not in self._allowed_schemes:
            raise ValueError(f"Invalid JWKS URL scheme: {parsed.scheme!r}")
        if parsed.scheme == "file":
            with open(Path(parsed.path), encoding="utf-8") as f:
                jwks_data = json.load(f)
        else:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                response = await client.get(self._manifest_url)
                response.raise_for_status()
                jwks_data = response.json()

        if not isinstance(jwks_data, dict) or not isinstance(
            jwks_data.get("keys"), list
        ):
            raise ValueError("Invalid JWKS manifest: missing 'keys' array")

        new_cache: dict[str, Ed25519PublicKey] = {}
        for jwk in jwks_data["keys"]:
            if not isinstance(jwk, dict):
                continue
            if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
                continue
            kid = jwk.get("kid")
            x_b64 = jwk.get("x")
            if (
                not isinstance(kid, str)
                or not kid
                or not isinstance(x_b64, str)
                or not x_b64
            ):
                logger.warning("Skipping JWK with missing kid or x")
                continue
            try:
                public_key_bytes = base64.urlsafe_b64decode(
                    x_b64 + "=" * (-len(x_b64) % 4)
                )
                new_cache[kid] = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            except Exception as exc:
                logger.warning("Failed to parse Ed25519 key kid=%s: %s", kid, exc)

        self._key_cache = new_cache
        self._cache_timestamp = time.time()
        logger.info(
            "Key manifest cache updated with %d keys (ttl=%ds)",
            len(new_cache),
            self._cache_ttl_seconds,
        )
