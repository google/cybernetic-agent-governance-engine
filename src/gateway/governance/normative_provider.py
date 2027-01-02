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
normative_provider.py — External Normative Provider Interface (CAGE v0.1.0)
===========================================================================

Implements §2.5 of EXTENSIBILITY_ARCHITECTURE.md: the 3-endpoint integration
surface for external normative providers (e.g. ``provider_01``).

Architecture
------------
All external provider interactions fall into three categories:

  1. **Normative Data Supply** — ``GET /legal-baseline/{region}``
     Boot-time fetch + periodic background refresh.  The hot path never
     touches the network; all lookups resolve against the in-memory
     ControlRegistry singleton.

  2. **External Validation** — ``POST /validate/fria``
     A jurisdiction obligation, not a universal gate: it is consulted only
     by the EU AI Act ``fria`` tier, which exists only when
     ``CAGE_DEPLOYMENT_REGION`` selects that jurisdiction (see
     ``src/gateway/governance/jurisdiction/``).  Model confidence never
     waives it.

  3. **Attestation Logging** — ``GET /evidence-chain/{thread_id}``
     Seam method for external sealing of governance evidence hashes.

Architectural precedent
-----------------------
This module mirrors the pattern proven in ``config/compliance/reconciliation_worker.py``:
  - Async external fetch → cryptographic signing → local cache with TTL
  - Fail-closed on stale/absent data
  - Pluggable provider interface with stub for dev/CI

Environment variables
---------------------
  CAGE_NORMATIVE_PROVIDER             — "static" (default), "provider_01", "provider_03", "provider_06", "provider_07", or "provider_08"
  CAGE_NORMATIVE_ENDPOINT             — Provider base URL
  CAGE_NORMATIVE_POLL_INTERVAL_HOURS  — Background refresh interval (default: 6)
  CAGE_NORMATIVE_BOOT_TIMEOUT_SECONDS — Max wait at container init (default: 10)
  CAGE_NORMATIVE_GATE_TIMEOUT_SECONDS — Max wait for sync blocking gate (default: 5)
  CAGE_NORMATIVE_API_KEY_SECRET       — Secret Manager path or direct API key

Vendor providers are isolated in ``src/integrations/{vendor}/`` and
lazy-loaded by the factory to enforce supply-chain separation.
"""

from __future__ import annotations

import asyncio
import atexit
import hashlib
import hmac
import json
import logging
import os
import shutil
import stat
import tempfile
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from cage_jurisdiction_spi.normative import (
    register_fria_observation_hook,
    register_normative_provider_hooks,
)

from src.gateway.governance.env_posture import (
    is_enforcing,
    resolve_deployment_region,
    resolve_posture,
    supported_regions,
)
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    resolve_artifact,
)
from src.gateway.governance.seams.normative import (
    EvidenceSeal,
    NormativeBaseline,
    NormativeProvider,
    ValidationResult,
)

if TYPE_CHECKING:
    from src.gateway.governance.consequence_magnitude import ConsequenceMagnitudes

logger = logging.getLogger("cage.normative_provider")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_PROVIDER_NAME: str = os.environ.get("CAGE_NORMATIVE_PROVIDER", "static")
_ENDPOINT: str = os.environ.get("CAGE_NORMATIVE_ENDPOINT", "")
_POLL_INTERVAL_HOURS: float = float(
    os.environ.get("CAGE_NORMATIVE_POLL_INTERVAL_HOURS", "6")
)
_BOOT_TIMEOUT_SECONDS: float = float(
    os.environ.get("CAGE_NORMATIVE_BOOT_TIMEOUT_SECONDS", "10")
)
_GATE_TIMEOUT_SECONDS: float = float(
    os.environ.get("CAGE_NORMATIVE_GATE_TIMEOUT_SECONDS", "5")
)
_API_KEY_SECRET: str = os.environ.get("CAGE_NORMATIVE_API_KEY_SECRET", "")

# Paths — read-only bundled baselines resolve through the jurisdiction catalog,
# while fetched provider updates write to a separate writable cache directory.
_REPO_ROOT: Path = Path(__file__).resolve().parents[3]
_DEFAULT_COMPLIANCE_DIR: Path = _REPO_ROOT / "config" / "compliance"
_COMPLIANCE_DIR: Path = _DEFAULT_COMPLIANCE_DIR
NORMATIVE_CACHE_DIR_ENV_VAR = "CAGE_NORMATIVE_CACHE_DIR"
_CACHE_IO_LOCK = threading.RLock()
_PROCESS_FALLBACK_CACHE_DIR: Path | None = None
_FALLBACK_CLEANUP_REGISTERED = False
_HEX_DIGITS = frozenset("0123456789abcdef")


def _cleanup_fallback_cache_dir() -> None:
    """Remove per-process private fallback cache dir created when env is unset."""
    global _PROCESS_FALLBACK_CACHE_DIR
    cache_dir = _PROCESS_FALLBACK_CACHE_DIR
    _PROCESS_FALLBACK_CACHE_DIR = None
    if cache_dir is not None:
        shutil.rmtree(cache_dir, ignore_errors=True)


def is_non_static_normative_provider_active() -> bool:
    """True when ``CAGE_NORMATIVE_PROVIDER`` selects a non-static provider."""
    raw = os.environ.get("CAGE_NORMATIVE_PROVIDER", "static")
    return canonicalize_normative_provider_name(raw) != "static"


def _validate_cache_region(region: str) -> str:
    """Validate and normalize region before building cached baseline filenames."""
    normalized = region.strip().upper()
    if (
        not normalized
        or any(bad in normalized for bad in ("/", "\\", ".."))
        or normalized not in supported_regions()
    ):
        raise PolicyIntegrityError(
            f"Refusing normative cache access for unsupported region {region!r}"
        )
    return normalized


def _validate_cache_dir(cache_dir: Path, *, create: bool = False) -> Path:
    """Ensure normative cache directory exists cleanly without symlinks or world write."""
    if cache_dir.is_symlink():
        raise PolicyIntegrityError(
            f"Refusing symlinked normative cache directory: {cache_dir}"
        )
    if create:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if cache_dir.is_symlink():
            raise PolicyIntegrityError(
                f"Refusing symlinked normative cache directory: {cache_dir}"
            )
    st = cache_dir.stat()
    if not stat.S_ISDIR(st.st_mode):
        raise PolicyIntegrityError(
            f"Normative cache path is not a directory: {cache_dir}"
        )
    if create and st.st_uid == os.geteuid() and (st.st_mode & 0o077) != 0:
        # Owner-only rwx directory permission (0o700) strictly tighter than 0o644 for groups/others.
        os.chmod(  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            cache_dir, stat.S_IRWXU
        )
        st = cache_dir.stat()
    if (st.st_mode & stat.S_IWOTH) != 0:
        raise PolicyIntegrityError(
            f"Refusing world-writable normative cache directory: {cache_dir}"
        )
    return cache_dir


def _atomic_write_private(target: Path, data: bytes) -> None:
    """Atomically write ``data`` to ``target`` with ``0o600`` permissions."""
    if target.is_symlink():
        raise PolicyIntegrityError(
            f"Refusing to write normative cache through symlink: {target}"
        )
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            os.fchmod(fh.fileno(), 0o600)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _normative_cache_dir() -> Path:
    """Return the writable private cache directory for provider-fetched baselines."""
    global _PROCESS_FALLBACK_CACHE_DIR, _FALLBACK_CLEANUP_REGISTERED
    if _COMPLIANCE_DIR != _DEFAULT_COMPLIANCE_DIR:
        return Path(_COMPLIANCE_DIR)
    configured = os.environ.get(NORMATIVE_CACHE_DIR_ENV_VAR, "").strip()
    if configured:
        return Path(configured)
    with _CACHE_IO_LOCK:
        if (
            _PROCESS_FALLBACK_CACHE_DIR is None
            or not _PROCESS_FALLBACK_CACHE_DIR.exists()
        ):
            _PROCESS_FALLBACK_CACHE_DIR = Path(
                tempfile.mkdtemp(prefix="cage-normative-cache-")
            )
            if not _FALLBACK_CLEANUP_REGISTERED:
                atexit.register(_cleanup_fallback_cache_dir)
                _FALLBACK_CLEANUP_REGISTERED = True
        return _PROCESS_FALLBACK_CACHE_DIR


def _baseline_read_path(region: str) -> Path:
    """Return the read-only bundled baseline path via explicit override or catalog."""
    if _COMPLIANCE_DIR != _DEFAULT_COMPLIANCE_DIR:
        return Path(_COMPLIANCE_DIR) / f"{region}_BASELINE.json"
    return resolve_artifact(region, f"config/compliance/{region}_BASELINE.json")


NormativeProviderTier = Literal[
    "static_stub",
    "reference_non_production",
    "partner_sandbox",
    "external_partner",
    "unverified",
]

_PROVIDER_ALIAS_MAP: dict[str, str] = {
    "p01": "provider_01",
    "p03": "provider_03",
    "p06": "provider_06",
    "p07": "provider_07",
    "agent_integrity": "provider_06",
    "agentintegrity": "provider_06",
    "p08": "provider_08",
}

_FINDING_CODE_LEAD_CHARS: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
_FINDING_CODE_CHARS: frozenset[str] = _FINDING_CODE_LEAD_CHARS | frozenset("_:-")
_NO_SUBSTANTIVE_REVIEW_CODES: frozenset[str] = frozenset(
    {"SUBSTANTIVE_REVIEW_NOT_EVALUATED"}
)

# Best-effort per-process tier cache populated at boot_fetch() discovery.
_DISCOVERED_PROVIDER_TIERS: dict[str, NormativeProviderTier] = {}


def canonicalize_normative_provider_name(raw_name: str | None) -> str:
    """Normalize provider identifier aliases (e.g. ``p08`` → ``provider_08``)."""
    cleaned = (raw_name or "static").split("#")[0].strip().lower() or "static"
    return _PROVIDER_ALIAS_MAP.get(cleaned, cleaned)


def _infer_provider_name(provider: object) -> str:
    if isinstance(provider, StubNormativeProvider):
        return "static"
    explicit = getattr(provider, "provider_name", None)
    if isinstance(explicit, str) and explicit.strip():
        return canonicalize_normative_provider_name(explicit)
    cls_name = type(provider).__name__
    for prefix, canonical in (
        ("Provider01", "provider_01"),
        ("Provider03", "provider_03"),
        ("Provider06", "provider_06"),
        ("Provider07", "provider_07"),
        ("Provider08", "provider_08"),
    ):
        if cls_name.startswith(prefix):
            return canonical
    return canonicalize_normative_provider_name(
        os.environ.get("CAGE_NORMATIVE_PROVIDER", _PROVIDER_NAME)
    )


def normalize_provider_tier(
    raw_tier: str | None,
    *,
    provider_name: str = "",
    is_stub: bool = False,
) -> NormativeProviderTier:
    """Map provider discovery metadata onto ``RegionPostureReport`` tier semantics.

    External providers without verified discovery metadata default to
    ``"unverified"`` rather than assuming production standing.
    """
    canonical_name = canonicalize_normative_provider_name(provider_name)
    if is_stub or canonical_name == "static":
        return "static_stub"
    normalized = (raw_tier or "").strip().lower().replace("-", "_")
    if normalized in {"public_sandbox", "sandbox", "partner_sandbox"}:
        return "partner_sandbox"
    if normalized in {
        "reference",
        "reference_non_production",
        "self_hosted_reference",
        "non_production",
    }:
        return "reference_non_production"
    if normalized in {"production", "external_partner", "prod"}:
        return "external_partner"
    return "unverified"


def normative_provider_posture_event(
    provider_name: str,
    provider_tier: NormativeProviderTier,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Build ``NORMATIVE_PROVIDER_POSTURE`` stream payload for Compliance Bridge."""
    return {
        "type": "NORMATIVE_PROVIDER_POSTURE",
        "schema_version": 1,
        "region": (region or resolve_deployment_region()).strip().upper(),
        "normative_provider": canonicalize_normative_provider_name(provider_name),
        "normative_provider_tier": provider_tier,
        "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
    }


def _is_safe_finding_code(token: str) -> bool:
    return (
        bool(token)
        and len(token) <= 64
        and token[0] in _FINDING_CODE_LEAD_CHARS
        and all(ch in _FINDING_CODE_CHARS for ch in token[1:])
    )


def _extract_safe_finding_codes(
    findings: Sequence[Mapping[str, Any]] | None,
) -> list[str]:
    codes: list[str] = []
    if not findings:
        return codes
    for item in findings:
        if not isinstance(item, Mapping):
            continue
        raw_code = item.get("code")
        if not isinstance(raw_code, str):
            continue
        token = raw_code.strip().upper()
        if _is_safe_finding_code(token) and token not in codes:
            codes.append(token)
    return codes


def fria_observation_event(
    *,
    provider: object,
    region: str,
    admitted: bool,
    findings: Sequence[Mapping[str, Any]] | None,
) -> dict[str, Any]:
    """Build non-secret ``GOVERNANCE_FRIA_OBSERVATION`` stream payload."""
    provider_name = _infer_provider_name(provider)
    is_stub = is_stub_provider(provider) or provider_name == "static"
    finding_codes = _extract_safe_finding_codes(findings)
    substantive_review_evaluated = (not is_stub) and not any(
        code in _NO_SUBSTANTIVE_REVIEW_CODES for code in finding_codes
    )
    event: dict[str, Any] = {
        "type": "GOVERNANCE_FRIA_OBSERVATION",
        "schema_version": 1,
        "region": region.strip().upper(),
        "normative_provider": provider_name,
        "substantive_review_evaluated": substantive_review_evaluated,
        "admitted": bool(admitted),
        "finding_codes": finding_codes,
        "timestamp_utc": datetime.now(tz=timezone.utc).isoformat(),
    }
    cached_tier = (
        "static_stub" if is_stub else _DISCOVERED_PROVIDER_TIERS.get(provider_name)
    )
    if cached_tier is not None and cached_tier != "unverified":
        event["normative_provider_tier"] = cached_tier
    return event


def _record_fria_observation(
    *,
    provider: object,
    region: str,
    admitted: bool,
    findings: Sequence[Mapping[str, Any]],
) -> None:
    """Enqueue ``GOVERNANCE_FRIA_OBSERVATION`` best-effort via running EvidenceSink."""
    try:
        from src.gateway.governance.evidence.stream import get_evidence_sink

        sink = get_evidence_sink()
        if getattr(sink, "_redis", None) is None and not getattr(
            sink, "is_running", False
        ):
            return
        event = fria_observation_event(
            provider=provider,
            region=region,
            admitted=admitted,
            findings=findings,
        )
        submit_fn = getattr(sink, "submit", None)
        if callable(submit_fn):
            submit_fn(event)
    except Exception as exc:  # noqa: BLE001 - telemetry never affects decision
        logger.debug("normative_provider: skipped FRIA observation enqueue: %s", exc)


# ---------------------------------------------------------------------------
# §0 — Policy Integrity (H-08)
# ---------------------------------------------------------------------------


class PolicyIntegrityError(RuntimeError):
    """Raised when a policy file's SHA-256 digest does not match its companion
    ``.sha256`` file.  Loading is aborted to prevent tampered policy injection.
    """


def _verify_policy_integrity(
    policy_path: Path, raw_bytes: bytes, *, require_digest: bool = False
) -> None:
    """Verify SHA-256 digest of *raw_bytes* against a companion digest file.

    The companion file is expected at ``{policy_path}.sha256`` and must contain
    the lowercase hex digest of the policy file (same format as ``sha256sum``).

    If the companion file is absent, a warning is logged and the load proceeds
    in non-enforcing posture unless ``require_digest=True`` (always required for
    mutable runtime cache files in ``CAGE_NORMATIVE_CACHE_DIR``).
    If the companion file is present and malformed or mismatches, or if either
    file is a symlink, ``PolicyIntegrityError`` is raised fail-closed.

    Args:
        policy_path: Filesystem path to the policy file (used to locate companion).
        raw_bytes: Raw bytes of the policy file already read from disk.
        require_digest: When True, fail closed even in non-enforcing posture if
            the companion ``.sha256`` file is absent.

    Raises:
        PolicyIntegrityError: If integrity verification fails.
    """
    if policy_path.is_symlink():
        raise PolicyIntegrityError(f"Refusing symlinked policy file: {policy_path}")
    digest_path = policy_path.with_suffix(policy_path.suffix + ".sha256")
    if digest_path.is_symlink():
        raise PolicyIntegrityError(
            f"Refusing symlinked integrity digest file: {digest_path}"
        )
    if not digest_path.exists():
        if require_digest or is_enforcing(resolve_posture()):
            raise PolicyIntegrityError(
                f"Missing integrity digest file {digest_path.name} for {policy_path.name}"
            )
        logger.warning(
            "normative_provider: no integrity digest found for %s — "
            "skipping verification (set CAGE_ENV=prod to enforce)",
            policy_path.name,
        )
        return

    tokens = digest_path.read_text(encoding="utf-8").strip().split()
    if not tokens:
        raise PolicyIntegrityError(
            f"Empty integrity digest file {digest_path.name} for {policy_path.name}"
        )
    expected_hex = tokens[0].lower()
    if len(expected_hex) != 64 or not all(ch in _HEX_DIGITS for ch in expected_hex):
        raise PolicyIntegrityError(
            f"Malformed SHA-256 digest in {digest_path.name} for {policy_path.name}"
        )
    actual_hex = hashlib.sha256(raw_bytes).hexdigest()
    if not hmac.compare_digest(actual_hex, expected_hex):
        raise PolicyIntegrityError(
            f"SHA-256 mismatch for {policy_path.name}: "
            f"expected={expected_hex[:16]}… actual={actual_hex[:16]}… — "
            "policy file may have been tampered with"
        )
    logger.debug(
        "normative_provider: integrity OK for %s (sha256=%s…)",
        policy_path.name,
        actual_hex[:16],
    )


def read_verified_cached_baseline(
    region: str, *, require_digest: bool = True
) -> tuple[dict[str, Any], Path] | None:
    """Read and verify the cached baseline for ``region`` if present.

    Returns ``(parsed_profile_dict, cache_path)`` when a verified cached file
    exists, or ``None`` when no cached file is present on disk. Raises
    ``PolicyIntegrityError`` fail-closed on symlinks, world-writable cache
    directories, missing required digests, digest mismatches, or non-object JSON.
    """
    normalized_region = _validate_cache_region(region)
    with _CACHE_IO_LOCK:
        cache_dir = _normative_cache_dir()
        if cache_dir.is_symlink():
            raise PolicyIntegrityError(
                f"Refusing symlinked normative cache directory: {cache_dir}"
            )
        if not cache_dir.exists():
            return None
        _validate_cache_dir(cache_dir, create=False)
        cache_path = cache_dir / f"{normalized_region}_BASELINE.json"
        if cache_path.is_symlink():
            raise PolicyIntegrityError(
                f"Refusing symlinked cached baseline file: {cache_path}"
            )
        if not cache_path.exists():
            return None
        raw_bytes = cache_path.read_bytes()
        _verify_policy_integrity(cache_path, raw_bytes, require_digest=require_digest)
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyIntegrityError(
                f"Corrupted cached baseline JSON at {cache_path}: {exc}"
            ) from exc
        if not isinstance(parsed, dict) or not parsed:
            raise PolicyIntegrityError(
                f"Cached baseline at {cache_path} must be a non-empty JSON object"
            )
        return parsed, cache_path


# ---------------------------------------------------------------------------
# §1 — Data Contracts (now imported from seams.normative)
# ---------------------------------------------------------------------------

# Seam contracts are imported from src.gateway.governance.seams.normative
# to eliminate circular dependencies with vendor adapters.


# ---------------------------------------------------------------------------
# §2 — Provider Protocol (now imported from seams.normative)
# ---------------------------------------------------------------------------

# NormativeProvider protocol is imported from src.gateway.governance.seams.normative


class StubNormativeProvider:
    """Development-only provider that returns local baselines and no-op validation.

    NEVER use in production — this defeats the entire purpose of external
    normative validation.  The stub exists solely for:
      - Unit tests that validate the adaptive gating logic
      - CI pipelines that cannot reach external APIs
      - Local development without provider credentials
      - Default behavior when CAGE_NORMATIVE_PROVIDER=static

    Set CAGE_NORMATIVE_PROVIDER=provider_01 to activate the production provider.
    """

    def __init__(self) -> None:
        import os as _os

        _cage_env = _os.getenv("CAGE_ENV", "production").lower()
        _is_production = _cage_env not in ("development", "test", "dev", "ci")

        # C-16 fix: raise at construction time if the stub is instantiated in
        # production.  The stub always returns admitted=True for validate_fria(),
        # which would make every jurisdiction assessment pass unconditionally.
        # The posture check of a jurisdiction that relies on validate_fria()
        # refuses an enforcing posture on the stub as well (is_stub_provider).
        if _is_production:
            raise RuntimeError(
                "StubNormativeProvider cannot be used in production "
                f"(CAGE_ENV={_cage_env!r}). "
                "Set CAGE_NORMATIVE_PROVIDER to a real provider name "
                "(e.g. CAGE_NORMATIVE_PROVIDER=provider_01) and ensure the "
                "provider credentials are configured."
            )

        logger.warning(
            "⚠️  StubNormativeProvider active (CAGE_ENV=%s) — external normative "
            "validation is NOT providing independent compliance ground truth. "
            "This provider must never be used in production.",
            _cage_env,
        )

    async def fetch_baseline(self, region: str) -> NormativeBaseline:
        """Read from local config/compliance/{REGION}_BASELINE.json.

        Verifies SHA-256 integrity of the policy file before loading (H-08).
        A companion ``{REGION}_BASELINE.json.sha256`` file must exist alongside
        the policy file.  If the digest file is absent the load proceeds with a
        warning (dev/CI tolerance); if the digest is present but mismatches the
        file content, the load is rejected to prevent tampered policy injection.
        """
        try:
            config_path = _baseline_read_path(region)
        except JurisdictionCatalogError as exc:
            return NormativeBaseline(
                region=region,
                profile={},
                error=f"Local profile not found for region {region!r}: {exc}",
            )
        if not config_path.exists():
            return NormativeBaseline(
                region=region,
                profile={},
                error=f"Local profile not found: {config_path}",
            )
        try:
            raw_bytes = config_path.read_bytes()
            _verify_policy_integrity(config_path, raw_bytes)
            profile = json.loads(raw_bytes)
            return NormativeBaseline(region=region, profile=profile)
        except PolicyIntegrityError as exc:
            logger.error("normative_provider: policy integrity check failed: %s", exc)
            return NormativeBaseline(region=region, profile={}, error=str(exc))
        except Exception as exc:
            return NormativeBaseline(region=region, profile={}, error=str(exc))

    async def validate_fria(self, payload: dict[str, Any]) -> ValidationResult:
        """Stub always admits — no external validation."""
        return ValidationResult(admitted=True)

    async def submit_evidence(self, thread_id: str, evidence_hash: str) -> EvidenceSeal:
        """Stub returns an empty seal — no external attestation."""
        return EvidenceSeal(thread_id=thread_id)


def is_stub_provider(provider: object) -> bool:
    """True if ``provider`` is the development stub (no independent ground truth)."""
    return isinstance(provider, StubNormativeProvider)


# ---------------------------------------------------------------------------
# §4 — Daemon (Boot-Time + Polling)
# ---------------------------------------------------------------------------


class NormativeProviderDaemon:
    """Manages the lifecycle of the external normative provider integration.

    Responsibilities:
      1. **Boot-time fetch:** At container startup, fetches the baseline via
         the provider and writes it to ``config/compliance/{REGION}_BASELINE.json``.
         Then calls ``ControlRegistry.reconfigure()`` to reload the profile.

      2. **Background polling:** An ``asyncio.Task`` that polls the provider
         every N hours.  On change (detected via etag or profile hash), writes
         the new profile and reconfigures the registry.

    Fallback chain (§2.5.2):
      Level 1: External provider HTTP API (provider reachable at boot)
      Level 2: Local cached copy (config/compliance/*.json) (provider unreachable)
      Level 3: Static bundled profile (committed to repo) (no cache; cold-start)
      Level 4: RuntimeError → container fails to start (no profile at any level)

    Args:
        provider:       NormativeProvider implementation.
        region:         Deployment region string.
        poll_interval:  Seconds between background polls.
        boot_timeout:   Seconds to wait for boot-time baseline fetch.
    """

    def __init__(
        self,
        provider: NormativeProvider,
        region: str | None = None,
        poll_interval: float = _POLL_INTERVAL_HOURS * 3600,
        boot_timeout: float = _BOOT_TIMEOUT_SECONDS,
        provider_name: str | None = None,
    ) -> None:
        self._provider = provider
        self._region = region if region is not None else resolve_deployment_region()
        self._poll_interval = poll_interval
        self._boot_timeout = boot_timeout
        self._last_hash: str = ""
        self._provider_name = (
            canonicalize_normative_provider_name(provider_name)
            if provider_name
            else _infer_provider_name(provider)
        )
        self._provider_tier: NormativeProviderTier = normalize_provider_tier(
            None,
            provider_name=self._provider_name,
            is_stub=is_stub_provider(provider),
        )

    @property
    def provider_tier(self) -> NormativeProviderTier:
        return self._provider_tier

    async def _discover_provider_tier(self) -> NormativeProviderTier:
        if is_stub_provider(self._provider) or self._provider_name == "static":
            self._provider_tier = "static_stub"
            return self._provider_tier
        raw_tier: str | None = None
        probe_fn = getattr(self._provider, "probe_metadata", None)
        if callable(probe_fn):
            try:
                meta = await asyncio.wait_for(
                    probe_fn(),
                    timeout=min(self._boot_timeout, 5.0),
                )
                if isinstance(meta, Mapping):
                    raw_val = meta.get("tier")
                    if isinstance(raw_val, str) and raw_val.strip():
                        raw_tier = raw_val.strip()
            except Exception as exc:  # noqa: BLE001 - discovery never blocks boot
                logger.debug("[NormativeDaemon] probe_metadata failed: %s", exc)
        tier = normalize_provider_tier(
            raw_tier,
            provider_name=self._provider_name,
            is_stub=False,
        )
        if tier == "unverified":
            env_tier = normalize_provider_tier(
                os.environ.get("CAGE_NORMATIVE_PROVIDER_TIER"),
                provider_name=self._provider_name,
                is_stub=False,
            )
            # Env may downgrade/self-identify non-production, never assert production.
            if env_tier in {"reference_non_production", "partner_sandbox"}:
                tier = env_tier
        self._provider_tier = tier
        if tier != "unverified":
            _DISCOVERED_PROVIDER_TIERS[self._provider_name] = tier
        return tier

    async def publish_posture(self, sink: Any = None) -> str | None:
        """Publish ``NORMATIVE_PROVIDER_POSTURE`` to the evidence stream at startup."""
        from src.gateway.governance.evidence.stream import get_evidence_sink

        target_sink = sink if sink is not None else get_evidence_sink()
        if getattr(target_sink, "_redis", None) is None and not getattr(
            target_sink, "is_running", False
        ):
            return None
        event = normative_provider_posture_event(
            self._provider_name,
            self._provider_tier,
            region=self._region,
        )
        result = await target_sink.ingest(event)
        return str(result) if result is not None else None

    async def boot_fetch(self) -> None:
        """Fetch the baseline at container startup.

        Blocks up to ``boot_timeout`` seconds.  On success, writes the profile
        to disk and reconfigures the ControlRegistry.  On failure, falls back
        to the existing local profile (if any).

        Raises:
            RuntimeError: If no profile is available at any fallback level.
        """
        logger.info(
            "[NormativeDaemon] Boot fetch starting: region=%s timeout=%.1fs",
            self._region,
            self._boot_timeout,
        )

        await self._discover_provider_tier()

        try:
            baseline = await asyncio.wait_for(
                self._provider.fetch_baseline(self._region),
                timeout=self._boot_timeout,
            )
        except asyncio.TimeoutError:
            logger.warning(
                "[NormativeDaemon] Boot fetch timed out after %.1fs — "
                "falling back to local cache.",
                self._boot_timeout,
            )
            baseline = NormativeBaseline(
                region=self._region,
                profile={},
                error="Boot fetch timeout",
            )
        except Exception as exc:
            logger.warning(
                "[NormativeDaemon] Boot fetch failed: %s — falling back to local cache.",
                exc,
            )
            baseline = NormativeBaseline(
                region=self._region,
                profile={},
                error=str(exc),
            )

        if baseline.is_valid:
            # Level 1: Provider returned a valid baseline
            self._write_profile(baseline)
            self._reconfigure_registry()
            self._last_hash = baseline.profile_hash
            logger.info(
                "✅ [NormativeDaemon] Boot fetch SUCCESS: region=%s hash=%s",
                self._region,
                self._last_hash[:12],
            )
        else:
            # Level 2/3: Fall back to verified writable cache, then read-only bundled baseline.
            cache_dir = _normative_cache_dir()
            cache_path = cache_dir / f"{self._region}_BASELINE.json"
            if cache_path.exists() or cache_path.is_symlink():
                require_cache_digest = (
                    _COMPLIANCE_DIR == _DEFAULT_COMPLIANCE_DIR
                    or is_enforcing(resolve_posture())
                )
                verified_cache = read_verified_cached_baseline(
                    self._region, require_digest=require_cache_digest
                )
                if verified_cache is not None:
                    cached, loaded_path = verified_cache
                    logger.warning(
                        "[NormativeDaemon] Using verified cached local profile: %s",
                        loaded_path,
                    )
                    self._last_hash = hashlib.sha256(
                        jcs_canonicalize_plan(cached)
                    ).hexdigest()
                    if (
                        _COMPLIANCE_DIR == _DEFAULT_COMPLIANCE_DIR
                        or is_non_static_normative_provider_active()
                    ):
                        self._reconfigure_registry()
                    return

            if _COMPLIANCE_DIR == _DEFAULT_COMPLIANCE_DIR:
                try:
                    fallback_path = _baseline_read_path(self._region)
                except JurisdictionCatalogError:
                    fallback_path = cache_path
            else:
                fallback_path = cache_path

            if fallback_path.exists():
                logger.warning(
                    "[NormativeDaemon] Using local bundled profile fallback: %s",
                    fallback_path,
                )
                raw_bytes = fallback_path.read_bytes()
                _verify_policy_integrity(fallback_path, raw_bytes)
                cached = json.loads(raw_bytes.decode("utf-8"))
                self._last_hash = hashlib.sha256(
                    jcs_canonicalize_plan(cached)
                ).hexdigest()
            else:
                # Level 4: No profile at any level
                raise RuntimeError(
                    f"[NormativeDaemon] No normative baseline available for "
                    f"region '{self._region}'. Provider returned: {baseline.error}. "
                    f"Local cache not found at {cache_path}. "
                    f"Cannot start governance engine without a valid profile."
                )

    async def start_polling(self) -> None:
        """Background polling loop — runs as an asyncio.Task.

        Polls the provider at the configured interval.  On change (detected
        via profile hash), writes the new profile and reconfigures the
        ControlRegistry.  On unchanged baseline, no-op.

        This coroutine runs indefinitely until cancelled.
        """
        logger.info(
            "[NormativeDaemon] Polling started: region=%s interval=%.0fs",
            self._region,
            self._poll_interval,
        )

        while True:
            await asyncio.sleep(self._poll_interval)

            try:
                baseline = await self._provider.fetch_baseline(self._region)
            except Exception as exc:
                logger.warning(
                    "[NormativeDaemon] Poll fetch failed: %s — retrying next cycle.",
                    exc,
                )
                continue

            if not baseline.is_valid:
                logger.warning(
                    "[NormativeDaemon] Poll returned invalid baseline: %s — "
                    "keeping current profile.",
                    baseline.error,
                )
                continue

            new_hash = baseline.profile_hash
            if new_hash == self._last_hash:
                logger.debug(
                    "[NormativeDaemon] Baseline unchanged (hash=%s). No reconfigure.",
                    new_hash[:12],
                )
                continue

            # Baseline changed — update
            logger.info(
                "[NormativeDaemon] Baseline CHANGED: old=%s new=%s — reconfiguring.",
                self._last_hash[:12],
                new_hash[:12],
            )
            self._write_profile(baseline)
            self._reconfigure_registry()
            self._last_hash = new_hash

    def _write_profile(self, baseline: NormativeBaseline) -> None:
        """Atomically write fetched baseline and SHA-256 digest with ``0o700``/``0o600`` perms."""
        region = _validate_cache_region(baseline.region)
        payload_bytes = (
            json.dumps(baseline.profile, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        digest_hex = hashlib.sha256(payload_bytes).hexdigest()
        try:
            with _CACHE_IO_LOCK:
                cache_dir = _validate_cache_dir(_normative_cache_dir(), create=True)
                output_path = cache_dir / f"{region}_BASELINE.json"
                digest_path = output_path.with_suffix(output_path.suffix + ".sha256")
                _atomic_write_private(output_path, payload_bytes)
                _atomic_write_private(
                    digest_path, f"{digest_hex}  {output_path.name}\n".encode()
                )
            logger.info("[NormativeDaemon] Profile written to %s", output_path)
        except PolicyIntegrityError:
            raise
        except Exception as exc:
            logger.error(
                "[NormativeDaemon] Failed to write profile to %s: %s",
                _normative_cache_dir() / f"{region}_BASELINE.json",
                exc,
            )

    def _reconfigure_registry(self) -> None:
        """Trigger ControlRegistry reconfiguration."""
        allow_cache = (
            not is_stub_provider(self._provider) and self._provider_name != "static"
        )
        try:
            from src.gateway.governance.constants import ControlRegistry

            ControlRegistry.reconfigure(self._region, allow_normative_cache=allow_cache)
            logger.info(
                "✅ [NormativeDaemon] ControlRegistry reconfigured for region=%s",
                self._region,
            )
        except PolicyIntegrityError:
            raise
        except Exception as exc:
            logger.error(
                "[NormativeDaemon] ControlRegistry reconfigure failed: %s", exc
            )

    @classmethod
    def from_env(cls) -> NormativeProviderDaemon:
        """Construct from environment variables.

        Reads:
            CAGE_NORMATIVE_PROVIDER             — provider name
            CAGE_DEPLOYMENT_REGION              — deployment region
            CAGE_NORMATIVE_POLL_INTERVAL_HOURS  — polling interval
            CAGE_NORMATIVE_BOOT_TIMEOUT_SECONDS — boot timeout
        """
        provider = get_normative_provider()
        region = resolve_deployment_region()
        return cls(
            provider=provider,
            region=region,
            poll_interval=_POLL_INTERVAL_HOURS * 3600,
            boot_timeout=_BOOT_TIMEOUT_SECONDS,
        )


# ---------------------------------------------------------------------------
# §5 — Provider Factory
# ---------------------------------------------------------------------------

_PROVIDERS: dict[str, type] = {
    "static": StubNormativeProvider,
    # Vendor providers are lazy-loaded from src/integrations/{vendor}/
    # to enforce supply-chain isolation. See §5 factory below.
}


def get_normative_provider(
    name: str | None = None,
    *,
    consequence_magnitudes: ConsequenceMagnitudes | None = None,
) -> NormativeProvider:
    """Resolve and instantiate a NormativeProvider by name.

    Args:
        name: Provider name.  If None, reads from CAGE_NORMATIVE_PROVIDER
              environment variable (default: "static").
        consequence_magnitudes: The domain's declared consequence-magnitude
              policy, passed to the providers that mint ConsequenceTokens
              (``provider_01``, ``provider_08``), which hand it to the kernel
              mint service. Without one, those providers mint nothing: every
              admission fails closed at minting.

    Supported providers:
        - "static"       — Local stub for dev/CI (kernel-resident)
        - "provider_01"  — Provider 01 legal baseline & FRIA API (alias: "p01")
        - "provider_03"  — Provider 03 JCS bind receipts & normative API (alias: "p03")
        - "provider_06"  — Provider 06 tri-state agent integrity verifier (alias: "p06")
        - "provider_07"  — Provider 07 Bayesian causal suitability oracle (alias: "p07")
        - "provider_08"  — Provider 08 runtime evidence provider (alias: "p08")

    Note: actuator_01 (see src/integrations/actuator_01/) implements the
    ExecutionActuator seam (KMS-signed envelope protocol), not NormativeProvider.

    Returns:
        An instantiated NormativeProvider.

    Raises:
        ValueError: If the provider name is not registered.
    """
    raw_name = name or os.environ.get("CAGE_NORMATIVE_PROVIDER", _PROVIDER_NAME)
    provider_name = raw_name.split("#")[0].strip().lower()

    # Provider alias normalization
    alias_map = {
        "p01": "provider_01",
        "p03": "provider_03",
        "p06": "provider_06",
        "p07": "provider_07",
        "agent_integrity": "provider_06",
        "agentintegrity": "provider_06",
        "p08": "provider_08",
    }
    provider_name = alias_map.get(provider_name, provider_name)

    # Provider 02 implements AttestationProvider, not NormativeProvider
    if provider_name == "provider_02":
        raise ValueError(
            "Provider 02 implements the AttestationProvider protocol, not NormativeProvider. "
            "Use AttestationAggregator.register(Provider02AttestationProvider()) instead. "
            "See src/gateway/governance/attestation_aggregator.py for usage."
        )

    # Kernel-resident providers
    if provider_name in _PROVIDERS:
        return _PROVIDERS[provider_name]()

    # Vendor providers — lazy-loaded from src/integrations/{provider}/
    if provider_name == "provider_01":
        from src.integrations.provider_01 import Provider01NormativeProvider

        return Provider01NormativeProvider(
            consequence_magnitudes=consequence_magnitudes
        )

    if provider_name == "provider_03":
        from src.integrations.provider_03 import Provider03NormativeProvider

        return Provider03NormativeProvider()

    if provider_name == "provider_06":
        from src.integrations.provider_06 import Provider06AgentIntegrityAdapter

        return Provider06AgentIntegrityAdapter()

    if provider_name == "provider_07":
        from src.integrations.provider_07 import Provider07NormativeProvider

        return Provider07NormativeProvider.from_env()
    if provider_name == "provider_08":
        from src.integrations.provider_08 import Provider08NormativeProvider

        return Provider08NormativeProvider.from_env(
            consequence_magnitudes=consequence_magnitudes
        )

    valid = [
        *_PROVIDERS.keys(),
        "provider_01",
        "provider_03",
        "provider_06",
        "provider_07",
        "provider_08",
    ]
    raise ValueError(
        f"Unknown normative provider: {provider_name!r}. Available providers: {valid}. "
        f"Note: provider_02 implements AttestationProvider — use AttestationAggregator instead."
    )


register_normative_provider_hooks(
    get_provider=get_normative_provider,
    is_stub=is_stub_provider,
)
register_fria_observation_hook(_record_fria_observation)
