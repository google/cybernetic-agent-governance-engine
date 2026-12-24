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

"""End-to-end PR 7 verification for ``trust_tier: 'external'`` (``kind: 'data'`` only).

Exercises a real built & installed non-editable ``.whl`` fixture carrying:
- ``origin: "package"``, ``trust_tier: "external"``, ``kind: "data"``,
  ``obligation_factory: "none"``, ``warrant_policy: "mandatory_all_overrides"``;
- separated D2 ``provenance``, ``attestation``, and ``endorsement``
  (``level: "unendorsed_third_party"``, ``legal_warranty: False``) surfaced in
  ``GovernanceEnvelope``, ``GOVERNANCE_DECISION`` / ``GOVERNANCE_DEFERRAL``
  evidence records, OSCAL SSP metadata, and OSCAL Assessment Results metadata;
- poisoned ``__init__.py`` proving zero package Python code is imported;
- Ed25519 v0.2 warrants verified against an out-of-band ``WarrantTrustAnchor``
  & ``VerifiedKeyManifest`` over canonical ``overridden_paths`` (``ALLOW`` when
  eligible, ``DEFER`` on warrant failure, ``DENY`` when a ``HARD`` OPA finding
  co-occurs); and
- fail-closed kernel gating on unbound scalar overrides, unmounted/zero-binding
  domain overrides (``healthcare``, ``physical_ai``), empty
  ``enabled_contracts``, ``requires_warrant=False`` self-waiver, and format drift.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import sys
import zipfile
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import fakeredis
import fakeredis.aioredis
import pytest

from src.cage_finance.plugin import FinanceCagePlugin
from src.cage_finance.tiers.trade_confidence_tier import (
    TRADE_CONFIDENCE_NORM_ID,
    TRADE_CONFIDENCE_THRESHOLD_PATH,
    TRADE_EXECUTION_ACTIONS,
)
from src.cage_healthcare.plugin import HealthcareCagePlugin
from src.cage_physical_ai.plugin import PhysicalAICagePlugin
from src.compliance_bridge.oscal_exporter import (
    OscalFinding,
    build_oscal_assessment_results,
)
from src.gateway.governance import constants as constants_mod
from src.gateway.governance import defer_queue as defer_queue_mod
from src.gateway.governance.contracts import NormBinding
from src.gateway.governance.decisions import GovernanceDecision
from src.gateway.governance.defer_queue import DeferQueue
from src.gateway.governance.env_posture import DeploymentPosture
from src.gateway.governance.evidence import stream as evidence_stream
from src.gateway.governance.governance_envelope import GovernanceEnvelopeBuilder
from src.gateway.governance.governor.assembly import (
    DecisionFlags,
    GovernorAssemblyError,
    assemble_governor,
)
from src.gateway.governance.governor.errors import GovernanceError
from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
from src.gateway.governance.jurisdiction import catalog as catalog_mod
from src.gateway.governance.jurisdiction.registry import (
    load_obligation_module,
    resolve_jurisdiction,
)
from src.gateway.governance.oscal_ssp_exporter import _build_metadata
from src.gateway.governance.routing_seal import verify_seal_against_evidence
from src.gateway.governance.schemas import thresholds as thresholds_mod
from src.gateway.governance.warrant import (
    Warrant,
    WarrantClock,
    WarrantTrustAnchor,
)
from src.gateway.governance.warrant.model import WARRANT_SCHEMA_VERSION_V02
from src.gateway.governance.warrant.trust_anchor import MANIFEST_SCHEMA_VERSION_V02
from tests.fixtures.governor import allow_opa, clean_stpa

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
EXT_REGION = "ZZ_EXT"
EXT_DIST = "cage-jurisdiction-zz-ext"
EXT_IMPORT_PKG = "cage_jurisdiction_zz_ext"
EXT_VERSION = "0.1.0"
EXT_GOVERNING_VERSION = "ext-policy-1.0.0"
EXT_NOW = datetime(2026, 8, 22, 12, 0, 0, tzinfo=timezone.utc)
_REAL_LOAD_CATALOG = catalog_mod.load_catalog
_REAL_CATALOG_PATH = REPO_ROOT / "config" / "jurisdictions.json"


def _ed25519_warrant_setup(
    *,
    norm_parameters: dict[str, Any],
    status: str = "ACTIVE",
    tamper_signature: bool = False,
) -> tuple[WarrantTrustAnchor, dict[str, Any], Warrant]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    root_priv = Ed25519PrivateKey.generate()
    root_raw = root_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    root_b64 = base64.b64encode(root_raw).decode("ascii")
    root_fp = f"sha256:{hashlib.sha256(root_raw).hexdigest()}"

    issuer_priv = Ed25519PrivateKey.generate()
    issuer_raw = issuer_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    issuer_b64u = base64.urlsafe_b64encode(issuer_raw).rstrip(b"=").decode("ascii")

    anchor = WarrantTrustAnchor(
        root_kid="ext-root-1",
        public_key_b64=root_b64,
        expected_fingerprint=root_fp,
        accepted_manifest_schemas=(MANIFEST_SCHEMA_VERSION_V02,),
    )
    unsigned_manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION_V02,
        "environment": EXT_REGION,
        "manifest_id": "manifest-ext-001",
        "issuer": "Partner Standards Consortium",
        "generated_at": "2026-08-01T00:00:00Z",
        "valid_until": "2026-12-31T23:59:59Z",
        "root_kid": "ext-root-1",
        "keys": [
            {
                "kid": "ext-k1",
                "alg": "Ed25519",
                "public_key_b64u": issuer_b64u,
                "status": "ACTIVE",
                "not_before": "2026-08-01T00:00:00Z",
                "not_after": "2026-12-31T23:59:59Z",
            }
        ],
    }
    manifest_digest = hashlib.sha256(
        jcs_canonicalize_plan(unsigned_manifest)
    ).hexdigest()
    signed_manifest = {**unsigned_manifest, "manifest_digest": manifest_digest}
    manifest_sig = (
        base64.urlsafe_b64encode(root_priv.sign(jcs_canonicalize_plan(signed_manifest)))
        .rstrip(b"=")
        .decode("ascii")
    )
    manifest_doc = {**signed_manifest, "signature": manifest_sig}

    fields: dict[str, Any] = {
        "schema_version": WARRANT_SCHEMA_VERSION_V02,
        "warrant_id": "warrant-zz-ext-001",
        "norm_id": TRADE_CONFIDENCE_NORM_ID,
        "issuing_authority": "Partner Standards Consortium",
        "authority_basis": "Partner Charter §4.2",
        "scope": {
            "actions": ["execute_trade"],
            "actors": ["*"],
            "systems": ["cage-gateway"],
            "jurisdictions": [EXT_REGION],
        },
        "valid_from": "2026-08-01T00:00:00Z",
        "valid_until": "2026-12-31T23:59:59Z",
        "governing_version": EXT_GOVERNING_VERSION,
        "status": status,
        "revocation_ref": "REV-EXT-01" if status == "REVOKED" else None,
        "residual_risk_ref": "RRR-EXT-01",
        "state_as_of": "2026-08-22T11:59:45Z",
        "norm_parameters": norm_parameters,
        "kid": "ext-k1",
        "alg": "Ed25519",
        "signature": "placeholder",
        "digest": "",
    }
    pre = Warrant(**fields)
    fields["digest"] = pre.compute_digest()
    with_digest = Warrant(**fields)
    sig_bytes = issuer_priv.sign(with_digest.to_signed_bytes())
    if tamper_signature:
        sig_bytes = bytes([sig_bytes[0] ^ 0xFF]) + sig_bytes[1:]
    fields["signature"] = (
        base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
    )
    return anchor, manifest_doc, Warrant(**fields)


class _Ed25519WarrantSource:
    """Test ``WarrantSource`` serving v0.2 Ed25519 warrants and signed manifests."""

    def __init__(
        self,
        *,
        trust_anchor: WarrantTrustAnchor,
        manifest: Mapping[str, Any],
        warrant: Warrant | None,
    ) -> None:
        self.trust_anchor = trust_anchor
        self._manifest = dict(manifest)
        self._warrant = warrant

    @property
    def provider_name(self) -> str:
        return "external_partner_warrant_source"

    async def fetch(self, norm_id: str) -> Warrant | None:
        if self._warrant is not None and self._warrant.norm_id == norm_id:
            return self._warrant
        return None

    async def fetch_key_manifest(self) -> Mapping[str, Any]:
        return self._manifest


def _build_and_install_external_data_wheel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    domain_patch: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Build a non-editable ``kind='data'`` ``.whl`` with poisoned ``__init__.py`` and mount its catalog."""
    staging = tmp_path / "wheel_src"
    pkg_dir = staging / EXT_IMPORT_PKG
    data_dir = pkg_dir / "data"
    (data_dir / "thresholds").mkdir(parents=True)
    (data_dir / "compliance").mkdir(parents=True)
    (data_dir / "jurisdictions").mkdir(parents=True)
    (data_dir / "oscal" / "framework_mappings").mkdir(parents=True)

    # Poison __init__.py: verifies kind="data" never executes package Python code.
    (pkg_dir / "__init__.py").write_text(
        'raise RuntimeError("external kind=data Python MUST NOT execute")\n',
        encoding="utf-8",
    )

    us_comp = json.loads(
        catalog_mod.resolve_artifact(
            "US_FED", "config/compliance/US_FED_BASELINE.json"
        ).read_text(encoding="utf-8")
    )
    us_comp["_region"] = EXT_REGION
    (data_dir / "compliance" / f"{EXT_REGION}_BASELINE.json").write_text(
        json.dumps(us_comp, indent=2) + "\n", encoding="utf-8"
    )

    us_thr = json.loads(
        catalog_mod.resolve_artifact(
            "US_FED", "config/thresholds/US_FED_BASELINE.json"
        ).read_text(encoding="utf-8")
    )
    us_thr["_region"] = EXT_REGION
    us_thr["jurisdiction"] = EXT_REGION
    us_thr["cage_deployment_region"] = EXT_REGION
    domains = us_thr.setdefault("domains", {})
    finance = domains.setdefault("finance", {})
    if domain_patch is None:
        finance.setdefault("confidence", {})["min_trade_confidence"] = {
            "value": 0.98,
            "requires_warrant": True,
            "governing_version": EXT_GOVERNING_VERSION,
        }
    else:
        for sec, body in domain_patch.items():
            domains[sec] = body
    (data_dir / "thresholds" / f"{EXT_REGION}_BASELINE.json").write_text(
        json.dumps(us_thr, indent=2) + "\n", encoding="utf-8"
    )

    us_rt = json.loads(
        catalog_mod.resolve_artifact(
            "US_FED", "config/jurisdictions/US_FED_RUNTIME.json"
        ).read_text(encoding="utf-8")
    )
    us_rt["region"] = EXT_REGION
    (data_dir / "jurisdictions" / f"{EXT_REGION}_RUNTIME.json").write_text(
        json.dumps(us_rt, indent=2) + "\n", encoding="utf-8"
    )

    us_fw = json.loads(
        catalog_mod.resolve_artifact(
            "US_FED", "config/oscal/framework_mappings/NIST_SP800_53.json"
        ).read_text(encoding="utf-8")
    )
    us_fw["_framework_id"] = "ZZ_EXT_FW"
    (data_dir / "oscal" / "framework_mappings" / "ZZ_EXT_FW.json").write_text(
        json.dumps(us_fw, indent=2) + "\n", encoding="utf-8"
    )

    tree_sha = catalog_mod.compute_content_tree_sha256(pkg_dir)

    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir(exist_ok=True)
    wheel_path = wheel_dir / f"{EXT_IMPORT_PKG}-{EXT_VERSION}-py3-none-any.whl"
    dist_info_rel = f"{EXT_IMPORT_PKG}-{EXT_VERSION}.dist-info"
    with zipfile.ZipFile(wheel_path, "w") as zf:
        for file_path in sorted(pkg_dir.rglob("*")):
            if file_path.is_file():
                zf.write(file_path, file_path.relative_to(staging).as_posix())
        zf.writestr(
            f"{dist_info_rel}/METADATA",
            f"Metadata-Version: 2.1\nName: {EXT_DIST}\nVersion: {EXT_VERSION}\n",
        )
        zf.writestr(
            f"{dist_info_rel}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        zf.writestr(f"{dist_info_rel}/RECORD", "")

    site_dir = tmp_path / "site_packages"
    site_dir.mkdir(exist_ok=True)
    with zipfile.ZipFile(wheel_path, "r") as zf:
        zf.extractall(site_dir)

    # PEP 610 non-editable archive_info direct_url.json targeting the built .whl
    (site_dir / dist_info_rel / "direct_url.json").write_text(
        json.dumps(
            {
                "url": wheel_path.resolve().as_uri(),
                "archive_info": {
                    "hash": f"sha256={hashlib.sha256(wheel_path.read_bytes()).hexdigest()}"
                },
            }
        ),
        encoding="utf-8",
    )

    live_catalog = json.loads(
        (REPO_ROOT / "config" / "jurisdictions.json").read_text(encoding="utf-8")
    )
    entries = copy.deepcopy(live_catalog["jurisdictions"])
    entries[EXT_REGION] = {
        "origin": "package",
        "trust_tier": "external",
        "kind": "data",
        "distribution": EXT_DIST,
        "version": EXT_VERSION,
        "content_tree_sha256": tree_sha,
        "framework_key": "ZZ_EXT_FW",
        "target_governing_version": EXT_GOVERNING_VERSION,
        "warrant_policy": "mandatory_all_overrides",
        "obligation_factory": "none",
        "runtime_metadata_path": f"config/jurisdictions/{EXT_REGION}_RUNTIME.json",
        "artifacts": [
            {
                "logical": f"config/thresholds/{EXT_REGION}_BASELINE.json",
                "resource": f"data/thresholds/{EXT_REGION}_BASELINE.json",
            },
            {
                "logical": f"config/compliance/{EXT_REGION}_BASELINE.json",
                "resource": f"data/compliance/{EXT_REGION}_BASELINE.json",
            },
            {
                "logical": f"config/jurisdictions/{EXT_REGION}_RUNTIME.json",
                "resource": f"data/jurisdictions/{EXT_REGION}_RUNTIME.json",
            },
            {
                "logical": "config/oscal/framework_mappings/ZZ_EXT_FW.json",
                "resource": "data/oscal/framework_mappings/ZZ_EXT_FW.json",
            },
        ],
        "provenance": {
            "author": "partner-jurisdiction-wg",
            "publisher": "partner-registry.example",
            "maintainer_standing": "partner",
        },
        "attestation": {
            "mode": "signed_manifest",
            "trust_anchor_ref": "sha256:" + ("a" * 64),
            "evidence_basis": "primary",
        },
        "endorsement": {
            "level": "unendorsed_third_party",
            "legal_warranty": False,
        },
    }
    catalog_doc = {
        "schema_version": "cage-jurisdictions/1",
        "manifest_sha256": catalog_mod.compute_manifest_sha256(entries),
        "jurisdictions": entries,
    }
    cat_path = tmp_path / "jurisdictions.json"
    cat_path.write_text(json.dumps(catalog_doc, indent=2) + "\n", encoding="utf-8")

    def _patched_load_catalog(
        catalog_path: Path | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> catalog_mod.JurisdictionCatalog:
        if (
            catalog_path is None
            or Path(catalog_path).resolve() == _REAL_CATALOG_PATH.resolve()
        ):
            return _REAL_LOAD_CATALOG(cat_path, env=env)
        return _REAL_LOAD_CATALOG(catalog_path, env=env)

    monkeypatch.syspath_prepend(str(site_dir))
    monkeypatch.setattr(catalog_mod, "DEFAULT_CATALOG_PATH", cat_path)
    monkeypatch.setattr(catalog_mod, "load_catalog", _patched_load_catalog)
    monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", EXT_REGION)
    constants_mod._load_hitl_constants_from_baselines()
    constants_mod.ControlRegistry.reconfigure(EXT_REGION)
    thresholds_mod.load_and_validate_thresholds.cache_clear()
    monkeypatch.setattr(
        thresholds_mod,
        "THRESHOLDS",
        thresholds_mod.load_and_validate_thresholds(region=EXT_REGION),
    )
    return cat_path, wheel_path


@pytest.fixture(autouse=True)
def _restore_global_region_state(monkeypatch: pytest.MonkeyPatch):
    """Restore ControlRegistry, cached thresholds, and HITL constants after each test."""
    orig_region = constants_mod.ControlRegistry().active_region
    yield
    monkeypatch.undo()
    thresholds_mod.load_and_validate_thresholds.cache_clear()
    constants_mod._load_hitl_constants_from_baselines()
    constants_mod.ControlRegistry.reconfigure(orig_region)


@pytest.fixture
def evidence_and_defer(monkeypatch: pytest.MonkeyPatch):
    from tests.fixtures.enforcing_bootstrap import (
        install_hermetic_enforcing_bootstrap,
        seed_signed_cash_snapshot,
    )

    monkeypatch.setenv("CAGE_ENV", "test")
    redis_server = fakeredis.FakeServer()
    boot = install_hermetic_enforcing_bootstrap(monkeypatch, redis_server=redis_server)
    seed_signed_cash_snapshot(boot, cash_balance=1_000_000.0)
    boot.sync_redis.set("safety:current_cash", "1000000.0")
    cbf_async = fakeredis.aioredis.FakeRedis(
        server=redis_server, decode_responses=False
    )
    raw_cbf = MagicMock()
    raw_cbf.get_raw_client.return_value = cbf_async
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine.redis_client", raw_cbf
    )
    monkeypatch.setattr(
        "src.gateway.governance.safety.cbf_engine.sync_redis_client", boot.sync_redis
    )
    seal_redis = fakeredis.aioredis.FakeRedis(
        server=redis_server, decode_responses=False
    )
    monkeypatch.setattr(
        "src.gateway.infrastructure.redis_client.redis_client", seal_redis
    )

    evidence_redis = fakeredis.aioredis.FakeRedis(
        server=redis_server, decode_responses=True
    )
    defer_redis = fakeredis.aioredis.FakeRedis(
        server=redis_server, decode_responses=True
    )
    fiscal_redis = fakeredis.aioredis.FakeRedis(
        server=redis_server, decode_responses=True
    )
    monkeypatch.setattr(
        "src.gateway.infrastructure.redis_client.build_async_redis",
        lambda *a, **k: fiscal_redis,
    )
    monkeypatch.setattr("redis.asyncio.from_url", lambda *a, **k: fiscal_redis)
    stream_key = f"cage:evidence:test:{EXT_REGION}"
    sink = evidence_stream.EvidenceStreamSink(stream_key=stream_key)
    sink._redis = evidence_redis
    sink._running = True
    monkeypatch.setattr(evidence_stream, "get_evidence_sink", lambda: sink)

    @asynccontextmanager
    async def _open_defer() -> AsyncIterator[DeferQueue]:
        yield DeferQueue(defer_redis)

    monkeypatch.setattr(defer_queue_mod, "open_defer_queue", _open_defer)
    try:
        yield evidence_redis, stream_key
    finally:
        sink._stopping = True
        sink._running = False
        sink._redis = None


class _FinancePluginCustomBinding(FinanceCagePlugin):
    def __init__(self, norm_binding: NormBinding) -> None:
        super().__init__()
        self._norm_binding = norm_binding

    def contribute(self):
        base = super().contribute()
        from dataclasses import replace

        return replace(base, norm_bindings=(self._norm_binding,))


async def test_external_data_wheel_loads_without_import_surfaces_disclosure_and_verifies_ed25519_warrant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    evidence_and_defer: tuple[Any, str],
) -> None:
    """External kind='data' wheel verifies non-editable .whl, never imports Python, surfaces D2 disclosure, and gates on Ed25519 v0.2 warrant."""
    evidence_redis, stream_key = evidence_and_defer
    _build_and_install_external_data_wheel(tmp_path, monkeypatch)
    assert EXT_IMPORT_PKG not in sys.modules

    with pytest.raises(ValueError, match="no obligation module"):
        load_obligation_module(EXT_REGION)
    assert EXT_IMPORT_PKG not in sys.modules

    # Catalog resolution succeeds with zero Python execution from wheel.
    jurisdiction = resolve_jurisdiction(EXT_REGION)
    assert jurisdiction.region == EXT_REGION
    assert jurisdiction.warrant_policy == "mandatory_all_overrides"
    assert jurisdiction.target_governing_version == EXT_GOVERNING_VERSION
    assert EXT_IMPORT_PKG not in sys.modules

    anchor, manifest_doc, valid_warrant = _ed25519_warrant_setup(
        norm_parameters={TRADE_CONFIDENCE_NORM_ID: {"value": 0.98}},
    )
    source = _Ed25519WarrantSource(
        trust_anchor=anchor, manifest=manifest_doc, warrant=valid_warrant
    )
    clock = WarrantClock(
        monotonic=lambda: 100.0,
        wall_clock=lambda: EXT_NOW,
    )
    governor = assemble_governor(
        [FinanceCagePlugin()],
        posture=DeploymentPosture.TEST,
        opa=allow_opa(),
        stpa_validator=clean_stpa(),
        flags=DecisionFlags(defer=True, narrow=False),
        jurisdiction=jurisdiction,
        warrant_source=source,
        warrant_clock=clock,
    )
    assert governor.components.warrant_policy == "mandatory_all_overrides"
    assert TRADE_CONFIDENCE_THRESHOLD_PATH in governor.components.overridden_paths

    params = {
        "symbol": "AAPL",
        "amount": 1000.0,
        "currency": "USD",
        "confidence": 0.99,
        "side": "BUY",
        "idempotency_key": "ext-allow-1",
    }
    sealed = await governor.govern("execute_trade", params)
    entries = [fields for _id, fields in await evidence_redis.xrange(stream_key)]
    decision_idx, decision = next(
        (idx, e)
        for idx, e in enumerate(entries)
        if e["event_type"] == "GOVERNANCE_DECISION"
    )
    prev_hash = entries[decision_idx - 1]["record_hash"] if decision_idx > 0 else ""
    decision_payload = json.loads(decision["payload_json"])
    assert decision_payload["jurisdiction_disclosure"]["trust_tier"] == "external"
    assert decision_payload["jurisdiction_disclosure"]["endorsement"] == {
        "level": "unendorsed_third_party",
        "legal_warranty": False,
    }
    assert decision_payload["jurisdiction_disclosure"]["provenance"] == {
        "author": "partner-jurisdiction-wg",
        "publisher": "partner-registry.example",
        "maintainer_standing": "partner",
    }
    (rel,) = decision_payload["reliance"]
    assert rel["reliance_status"] == "ELIGIBLE"
    assert rel["verification_status"] == "VERIFIED"
    assert sealed.seal.startswith("eyJ") and sealed.seal.count(".") == 2
    assert verify_seal_against_evidence(
        sealed.seal, "execute_trade", sealed.params, decision, prev_hash=prev_hash
    )

    # Disclosure surfaces in GovernanceEnvelope + SSP & Assessment Results compliance outputs.
    envelope = GovernanceEnvelopeBuilder().build_unsigned(
        action="execute_trade",
        params=params,
        governance_result={"verdict": "ALLOW"},
        tiers_passed=["finance_trade_confidence", "opa", "warrant"],
    )
    env_dict = envelope.to_dict()
    env_disc = env_dict["governance_context"]["jurisdiction_disclosure"]
    assert env_disc["trust_tier"] == "external"
    assert env_disc["endorsement"]["level"] == "unendorsed_third_party"
    assert env_disc["endorsement"]["legal_warranty"] is False

    ssp_meta = _build_metadata(EXT_REGION)
    assert "assurance-posture" not in ssp_meta
    assert "jurisdiction-disclosure" not in ssp_meta
    ssp_props = {p["name"]: p["value"] for p in ssp_meta["props"]}
    assert ssp_props["jurisdiction_trust_tier"] == "external"
    assert ssp_props["jurisdiction_endorsement_legal_warranty"] == "false"
    assert ssp_props["jurisdiction_endorsement_level"] == "unendorsed_third_party"
    sar = build_oscal_assessment_results(
        [OscalFinding(control_id="A.5.2", result="PASS", finding_id="f-ext-1")],
        audit_id="audit-ext-1",
    )
    sar_meta = sar["assessment-results"]["metadata"]
    assert "assurance-posture" not in sar_meta
    assert "jurisdiction-disclosure" not in sar_meta
    sar_props = {p["name"]: p["value"] for p in sar_meta["props"]}
    assert sar_props["jurisdiction_trust_tier"] == "external"
    assert EXT_IMPORT_PKG not in sys.modules


@pytest.mark.parametrize(
    ("status", "norm_params", "tamper", "expected_status"),
    [
        (
            "ACTIVE",
            {TRADE_CONFIDENCE_NORM_ID: {"value": 0.98}},
            True,
            "INELIGIBLE_AUTHENTICITY",
        ),
        (
            "ACTIVE",
            {TRADE_CONFIDENCE_NORM_ID: {"value": 0.97}},
            False,
            "INELIGIBLE_VERSION_MISMATCH",
        ),
        (
            "REVOKED",
            {TRADE_CONFIDENCE_NORM_ID: {"value": 0.98}},
            False,
            "INELIGIBLE_REVOKED",
        ),
        (
            "MISSING",
            {TRADE_CONFIDENCE_NORM_ID: {"value": 0.98}},
            False,
            "INELIGIBLE_MISSING",
        ),
    ],
    ids=["tampered-ed25519", "wrong-norm-parameter", "revoked", "missing"],
)
async def test_external_data_v02_warrant_failures_defer_and_never_mask_hard_deny(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    evidence_and_defer: tuple[Any, str],
    status: str,
    norm_params: dict[str, Any],
    tamper: bool,
    expected_status: str,
) -> None:
    """Ineligible v0.2 Ed25519 warrants yield DEFER with disclosure, never masking HARD DENY."""
    evidence_redis, stream_key = evidence_and_defer
    _build_and_install_external_data_wheel(tmp_path, monkeypatch)
    jurisdiction = resolve_jurisdiction(EXT_REGION)
    anchor, manifest_doc, warrant = _ed25519_warrant_setup(
        norm_parameters=norm_params,
        status="ACTIVE" if status == "MISSING" else status,
        tamper_signature=tamper,
    )
    source = _Ed25519WarrantSource(
        trust_anchor=anchor,
        manifest=manifest_doc,
        warrant=None if status == "MISSING" else warrant,
    )
    clock = WarrantClock(monotonic=lambda: 100.0, wall_clock=lambda: EXT_NOW)
    params = {
        "symbol": "AAPL",
        "amount": 1000.0,
        "currency": "USD",
        "confidence": 0.99,
        "side": "BUY",
        "idempotency_key": f"ext-{status}-{tamper}",
    }

    governor_defer = assemble_governor(
        [FinanceCagePlugin()],
        posture=DeploymentPosture.TEST,
        opa=allow_opa(),
        stpa_validator=clean_stpa(),
        flags=DecisionFlags(defer=True, narrow=False),
        jurisdiction=jurisdiction,
        warrant_source=source,
        warrant_clock=clock,
    )
    verdict = await governor_defer.validate_action("execute_trade", params)
    assert verdict["verdict"] == GovernanceDecision.DEFER
    assert verdict["reliance"][0]["reliance_status"] == expected_status
    entries = [fields for _id, fields in await evidence_redis.xrange(stream_key)]
    assert not any(e["event_type"] == "GOVERNANCE_DECISION" for e in entries)
    deferral = next(e for e in entries if e["event_type"] == "GOVERNANCE_DEFERRAL")
    deferral_payload = json.loads(deferral["payload_json"])
    assert deferral_payload["jurisdiction_disclosure"]["trust_tier"] == "external"

    # Co-occurring HARD domain finding (CBF cash-balance breach) cannot be masked by warrant failure.
    with pytest.raises(GovernanceError) as domain_exc:
        await governor_defer.validate_action(
            "execute_trade", {**params, "amount": 2_000_000.0}
        )
    assert domain_exc.value.receipt is not None
    assert domain_exc.value.receipt.reliance[0]["reliance_status"] == expected_status

    # Kernel OPA DENY stops ahead of warrant stage: DENY, never DEFER.
    deny_opa = allow_opa()
    deny_opa.evaluate_policy = AsyncMock(return_value="DENY")
    governor_deny = assemble_governor(
        [FinanceCagePlugin()],
        posture=DeploymentPosture.TEST,
        opa=deny_opa,
        stpa_validator=clean_stpa(),
        flags=DecisionFlags(defer=True, narrow=False),
        jurisdiction=jurisdiction,
        warrant_source=source,
        warrant_clock=clock,
    )
    with pytest.raises(GovernanceError) as exc_info:
        await governor_deny.validate_action("execute_trade", params)
    assert exc_info.value.receipt is not None
    assert exc_info.value.receipt.reliance == ()


def test_external_data_wheel_three_vector_override_and_drift_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mandatory override gating on external wheels rejects unbound, self-waived, empty contracts, and drifted paths."""
    anchor, manifest_doc, valid_warrant = _ed25519_warrant_setup(
        norm_parameters={TRADE_CONFIDENCE_NORM_ID: {"value": 0.98}},
    )
    source = _Ed25519WarrantSource(
        trust_anchor=anchor, manifest=manifest_doc, warrant=valid_warrant
    )

    # 1. Un-bound scalar override in finance fails assembly.
    _build_and_install_external_data_wheel(
        tmp_path / "v1_finance",
        monkeypatch,
        domain_patch={"finance": {"drawdown": {"limit": 0.04}}},
    )
    with pytest.raises(
        GovernorAssemblyError, match=r"domains\.finance\.drawdown\.limit"
    ):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=resolve_jurisdiction(EXT_REGION),
            warrant_source=source,
        )

    # 2. Override in zero-binding domain (healthcare / physical_ai) fails assembly.
    for idx, (domain_name, section_patch, plugin_factory) in enumerate(
        (
            ("healthcare", {"gamma": 0.3}, lambda: [HealthcareCagePlugin()]),
            (
                "physical_ai",
                {"max_velocity_mm_s": 200.0},
                lambda: [PhysicalAICagePlugin()],
            ),
            ("healthcare", {"gamma": 0.3}, lambda: [FinanceCagePlugin()]),
        )
    ):
        _build_and_install_external_data_wheel(
            tmp_path / f"v1_domain_{idx}",
            monkeypatch,
            domain_patch={domain_name: section_patch},
        )
        with pytest.raises(GovernorAssemblyError, match=rf"domains\.{domain_name}\."):
            assemble_governor(
                plugin_factory(),
                posture=DeploymentPosture.TEST,
                opa=allow_opa(),
                stpa_validator=clean_stpa(),
                flags=DecisionFlags(defer=True, narrow=False),
                jurisdiction=resolve_jurisdiction(EXT_REGION),
                warrant_source=source,
            )

    # 3. Empty enabled_contracts: [] fails schema validation during governor assembly.
    _build_and_install_external_data_wheel(
        tmp_path / "v_empty_contracts",
        monkeypatch,
        domain_patch={"finance": {"bounding": {"enabled_contracts": []}}},
    )
    with pytest.raises(Exception, match="enabled_contracts"):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=resolve_jurisdiction(EXT_REGION),
            warrant_source=source,
        )

    # 4. Self-waiver requires_warrant=False fails closed under mandatory_all_overrides.
    _build_and_install_external_data_wheel(
        tmp_path / "v2_self_waiver",
        monkeypatch,
        domain_patch={
            "finance": {
                "confidence": {
                    "min_trade_confidence": {"value": 0.98, "requires_warrant": False}
                }
            }
        },
    )
    with pytest.raises(
        GovernorAssemblyError, match="self-waiver requires_warrant=False"
    ):
        assemble_governor(
            [FinanceCagePlugin()],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=resolve_jurisdiction(EXT_REGION),
            warrant_source=source,
        )

    # 5. Canonical threshold_path passes, while deliberate format drift fails loudly.
    _build_and_install_external_data_wheel(tmp_path / "v3_drift", monkeypatch)
    drifted_binding = NormBinding(
        norm_id=TRADE_CONFIDENCE_NORM_ID,
        value=0.98,
        requires_warrant=True,
        actions=TRADE_EXECUTION_ACTIONS,
        governing_version=EXT_GOVERNING_VERSION,
        threshold_path="confidence.min_trade_confidence.value",
    )
    with pytest.raises(GovernorAssemblyError):
        assemble_governor(
            [_FinancePluginCustomBinding(drifted_binding)],
            posture=DeploymentPosture.TEST,
            opa=allow_opa(),
            stpa_validator=clean_stpa(),
            flags=DecisionFlags(defer=True, narrow=False),
            jurisdiction=resolve_jurisdiction(EXT_REGION),
            warrant_source=source,
        )
