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
Kernel warrant mechanism: model, standing verifier and evidence binding.

Vendor- and domain-neutral counterpart of the provider_05 contract suite. The
partner-published v0.1 vectors and their pinned digests stay in
``tests/integrations/provider_05/test_provider_05_v01_vectors.py``.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.gateway.governance.governance_envelope import (
    AttestationStatus,
    ExternalAttestation,
)
from src.gateway.governance.seams import warrant as warrant_seam
from src.gateway.governance.warrant import (
    RelianceStatus,
    Warrant,
    WarrantScope,
    WarrantStandingVerifier,
    WarrantStatus,
)
from src.gateway.governance.warrant.model import StandingVerificationResult
from src.gateway.governance.warrant.reliance import RelianceRecord

pytestmark = [pytest.mark.unit, pytest.mark.local]

EVAL_TIME = datetime(2026, 8, 22, 12, 0, 0, tzinfo=timezone.utc)
CONTEXT = {
    "action": "example.action",
    "jurisdiction": "REGION_A",
    "governing_version": "policy-1.0.0",
}


@pytest.fixture
def sample_warrant() -> Warrant:
    return Warrant.issue(
        warrant_id="warrant-example-001",
        norm_id="example.norm",
        issuing_authority="Example Oversight Committee",
        authority_basis="Example Instrument #1",
        scope=WarrantScope(
            actions=["example.action", "example.other_action"],
            actors=["*"],
            systems=["cage-gateway"],
            jurisdictions=["REGION_A"],
        ),
        valid_from="2026-08-01T00:00:00Z",
        valid_until="2026-12-31T23:59:59Z",
        governing_version="policy-1.0.0",
        status=WarrantStatus.ACTIVE,
        revocation_ref=None,
        residual_risk_ref="RRR-EXAMPLE-1",
    )


def _reissue(warrant: Warrant, **changes: object) -> Warrant:
    return Warrant.issue(**{**warrant.to_canonical_dict(), **changes})


def test_canonicalization_and_digest(sample_warrant: Warrant) -> None:
    canon_bytes = sample_warrant.to_canonical_bytes()
    digest = sample_warrant.compute_digest()
    assert len(digest) == 64
    assert digest == sample_warrant.digest
    assert hashlib.sha256(canon_bytes).hexdigest() == digest
    canonical = sample_warrant.to_canonical_dict()
    assert len(canonical) == 11
    assert canonical["status"] == "ACTIVE"


def test_active_warrant_is_eligible(sample_warrant: Warrant) -> None:
    result = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context={**CONTEXT, "actor": "urn:example:op", "system": "cage-gateway"},
        now=EVAL_TIME,
        expected_norm_id=sample_warrant.norm_id,
    )
    assert result.eligible is True
    assert result.reliance_status == RelianceStatus.ELIGIBLE
    assert result.warrant_id == sample_warrant.warrant_id
    assert result.warrant_digest == sample_warrant.digest


def test_failure_matrix(sample_warrant: Warrant) -> None:
    """Every failure state removes reliance eligibility."""
    verify = WarrantStandingVerifier.verify_standing
    cases = [
        (
            verify(None, CONTEXT, expected_norm_id=sample_warrant.norm_id),
            RelianceStatus.INELIGIBLE_MISSING,
        ),
        (
            verify(
                sample_warrant,
                CONTEXT,
                now=datetime(2027, 1, 15, tzinfo=timezone.utc),
                expected_norm_id=sample_warrant.norm_id,
            ),
            RelianceStatus.INELIGIBLE_EXPIRED,
        ),
        (
            verify(
                _reissue(sample_warrant, status="REVOKED", revocation_ref="Notice #1"),
                CONTEXT,
                now=EVAL_TIME,
                expected_norm_id=sample_warrant.norm_id,
            ),
            RelianceStatus.INELIGIBLE_REVOKED,
        ),
        (
            verify(
                sample_warrant,
                {**CONTEXT, "action": "unlisted"},
                now=EVAL_TIME,
                expected_norm_id=sample_warrant.norm_id,
            ),
            RelianceStatus.INELIGIBLE_OUT_OF_SCOPE,
        ),
        (
            verify(
                sample_warrant,
                {**CONTEXT, "governing_version": "policy-9.9.9"},
                now=EVAL_TIME,
                expected_norm_id=sample_warrant.norm_id,
            ),
            RelianceStatus.INELIGIBLE_VERSION_MISMATCH,
        ),
        (
            verify(
                Warrant(**{**sample_warrant.to_dict(), "digest": "0" * 64}),
                CONTEXT,
                now=EVAL_TIME,
                expected_norm_id=sample_warrant.norm_id,
            ),
            RelianceStatus.INELIGIBLE_UNRESOLVED,
        ),
        (
            verify(
                _reissue(sample_warrant, status="SUSPENDED"),
                CONTEXT,
                now=EVAL_TIME,
                expected_norm_id=sample_warrant.norm_id,
            ),
            RelianceStatus.INELIGIBLE_SUSPENDED,
        ),
    ]
    for result, expected in cases:
        assert result.eligible is False
        assert result.reliance_status == expected, result.reason


def _attest(
    standing: StandingVerificationResult, provider_name: str = "example"
) -> ExternalAttestation | None:
    return RelianceRecord(
        norm_id="example.norm",
        required_governing_version=CONTEXT["governing_version"],
        provider_name=provider_name,
        standing=standing,
    ).attestation()


def test_binding_is_unverified_and_names_the_source(sample_warrant: Warrant) -> None:
    standing = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context=CONTEXT,
        now=EVAL_TIME,
        expected_norm_id=sample_warrant.norm_id,
    )
    att = _attest(standing, provider_name="example_source")
    assert att is not None
    assert att.attestation_type == "WARRANT"
    assert att.status == AttestationStatus.UNVERIFIED.value
    assert att.provider_name == "example_source"
    assert att.receipt_id == sample_warrant.warrant_id
    assert att.attested_at == EVAL_TIME.isoformat()
    assert att.metadata["warrant_digest"] == sample_warrant.digest
    assert att.metadata["reliance_status"] == "ELIGIBLE"


def test_ineligible_binding_is_never_denied(sample_warrant: Warrant) -> None:
    revoked = _reissue(sample_warrant, status="REVOKED", revocation_ref="Notice #1")
    standing = WarrantStandingVerifier.verify_standing(
        revoked,
        context=CONTEXT,
        now=EVAL_TIME,
        expected_norm_id=revoked.norm_id,
    )
    att = _attest(standing, provider_name="example")
    assert att is not None
    assert att.status == AttestationStatus.UNVERIFIED.value
    assert att.metadata["reliance_status"] == "INELIGIBLE_REVOKED"


def test_binding_refuses_foreign_standing_result(sample_warrant: Warrant) -> None:
    other = _reissue(sample_warrant, warrant_id="other")
    standing = WarrantStandingVerifier.verify_standing(
        other,
        context=CONTEXT,
        now=EVAL_TIME,
        expected_norm_id=other.norm_id,
    )
    with pytest.raises(ValueError, match="does not belong"):
        _attest(dataclasses.replace(standing, warrant=sample_warrant))


def test_warrant_seam_has_no_runtime_kernel_import() -> None:
    """The seam may reference the kernel ``Warrant`` type for typing only."""
    source = Path(warrant_seam.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    type_checking_nodes: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Name)
            and node.test.id == "TYPE_CHECKING"
        ):
            type_checking_nodes.update(id(child) for child in ast.walk(node))
    runtime_kernel_imports = [
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and (node.module or "").startswith("src.")
        and id(node) not in type_checking_nodes
    ]
    assert runtime_kernel_imports == []


def test_norm_id_binding_rejects_omission_conflict_and_mismatch(
    sample_warrant: Warrant,
) -> None:
    """POAM-2026-315: verify_standing() fails closed unless bound to matching expected_norm_id."""
    missing = WarrantStandingVerifier.verify_standing(
        sample_warrant, context=CONTEXT, now=EVAL_TIME
    )
    assert missing.eligible is False
    assert missing.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED
    assert "expected_norm_id" in missing.reason

    blank_kw = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context=CONTEXT,
        now=EVAL_TIME,
        expected_norm_id="   ",
    )
    assert blank_kw.eligible is False
    assert blank_kw.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED

    blank_ctx = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context={**CONTEXT, "norm_id": ""},
        now=EVAL_TIME,
    )
    assert blank_ctx.eligible is False
    assert blank_ctx.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED

    conflict = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context={**CONTEXT, "norm_id": "example.norm"},
        now=EVAL_TIME,
        expected_norm_id="other.norm",
    )
    assert conflict.eligible is False
    assert conflict.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED
    assert "Conflicting" in conflict.reason

    mismatch = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context=CONTEXT,
        now=EVAL_TIME,
        expected_norm_id="healthcare.norm",
    )
    assert mismatch.eligible is False
    assert mismatch.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED
    assert "healthcare.norm" in mismatch.reason

    ctx_bound = WarrantStandingVerifier.verify_standing(
        sample_warrant,
        context={**CONTEXT, "norm_id": "example.norm"},
        now=EVAL_TIME,
    )
    assert ctx_bound.eligible is True
    assert ctx_bound.reliance_status == RelianceStatus.ELIGIBLE


def _build_signed_v02_fixture(norm_id: str, norm_parameters: dict[str, object]):
    """Build a cryptographically signed v0.2 warrant and VerifiedKeyManifest."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from src.gateway.governance.jcs_canonicalizer import jcs_canonicalize_plan
    from src.gateway.governance.warrant.model import WARRANT_SCHEMA_VERSION_V02
    from src.gateway.governance.warrant.trust_anchor import (
        MANIFEST_SCHEMA_VERSION_V02,
        VerifiedKeyManifest,
        WarrantTrustAnchor,
    )

    root_priv = Ed25519PrivateKey.generate()
    root_raw = root_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    root_b64 = base64.b64encode(root_raw).decode("ascii")
    root_fp = f"sha256:{hashlib.sha256(root_raw).hexdigest()}"

    issuer_priv = Ed25519PrivateKey.generate()
    issuer_raw = issuer_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    issuer_b64u = base64.urlsafe_b64encode(issuer_raw).rstrip(b"=").decode("ascii")

    anchor = WarrantTrustAnchor(
        root_kid="root-example-1",
        public_key_b64=root_b64,
        expected_fingerprint=root_fp,
        accepted_manifest_schemas=(MANIFEST_SCHEMA_VERSION_V02,),
    )
    unsigned_manifest: dict[str, object] = {
        "schema_version": MANIFEST_SCHEMA_VERSION_V02,
        "environment": "EXAMPLE",
        "manifest_id": "manifest-example-001",
        "issuer": "Example Oversight Committee",
        "generated_at": "2026-08-01T00:00:00Z",
        "valid_until": "2026-12-31T23:59:59Z",
        "root_kid": "root-example-1",
        "keys": [
            {
                "kid": "k1",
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
    verified_manifest = VerifiedKeyManifest.verify(
        {**signed_manifest, "signature": manifest_sig}, anchor, now=EVAL_TIME
    )

    fields: dict[str, object] = {
        "schema_version": WARRANT_SCHEMA_VERSION_V02,
        "warrant_id": "warrant-leaf-001",
        "norm_id": norm_id,
        "issuing_authority": "Example Oversight Committee",
        "authority_basis": "Example Instrument #1",
        "scope": {
            "actions": ["example.action"],
            "actors": ["*"],
            "systems": ["cage-gateway"],
            "jurisdictions": ["REGION_A"],
        },
        "valid_from": "2026-08-01T00:00:00Z",
        "valid_until": "2026-12-31T23:59:59Z",
        "governing_version": "policy-1.0.0",
        "status": "ACTIVE",
        "revocation_ref": None,
        "residual_risk_ref": "RRR-EXAMPLE-1",
        "state_as_of": "2026-08-22T11:59:30Z",
        "norm_parameters": norm_parameters,
        "kid": "k1",
        "alg": "Ed25519",
        "signature": "placeholder",
        "digest": "",
    }
    pre_warrant = Warrant(**fields)  # type: ignore[arg-type]
    digest = pre_warrant.compute_digest()
    fields["digest"] = digest
    warrant_with_digest = Warrant(**fields)  # type: ignore[arg-type]
    fields["signature"] = (
        base64.urlsafe_b64encode(
            issuer_priv.sign(warrant_with_digest.to_signed_bytes())
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    return Warrant(**fields), verified_manifest  # type: ignore[arg-type]


def test_leaf_key_fallback_rejects_falsy_full_key_and_multi_entry_bundles() -> None:
    """POAM-2026-315: leaf fallback stays limited to single-entry VEIP bundles; full-key {} never falls back."""
    from src.gateway.governance.warrant.verifier import _resolve_norm_parameter_spec

    ctx_gamma = {**CONTEXT, "norm_value": "0.2"}

    # 1. Single-entry VEIP leaf shorthand remains supported
    w_single, manifest_single = _build_signed_v02_fixture(
        "confidence.min_trade_confidence",
        {"min_trade_confidence": {"value": "0.97"}},
    )
    res_single = WarrantStandingVerifier.verify_standing(
        w_single,
        context={**CONTEXT, "norm_value": "0.97"},
        now=EVAL_TIME,
        expected_norm_id="confidence.min_trade_confidence",
        key_manifest=manifest_single,
    )
    assert res_single.eligible is True, res_single.reason
    assert res_single.reliance_status == RelianceStatus.ELIGIBLE, res_single.reason

    # 2. Multi-entry bundle resolves exact full norm_id key (never wrong sibling leaf)
    w_full, manifest_full = _build_signed_v02_fixture(
        "healthcare.gamma",
        {
            "cbf.gamma": {"value": "0.1"},
            "healthcare.gamma": {"value": "0.2"},
            "gamma": {"value": "0.9"},
        },
    )
    res_full = WarrantStandingVerifier.verify_standing(
        w_full,
        context=ctx_gamma,
        now=EVAL_TIME,
        expected_norm_id="healthcare.gamma",
        key_manifest=manifest_full,
    )
    assert res_full.eligible is True, res_full.reason
    assert res_full.reliance_status == RelianceStatus.ELIGIBLE, res_full.reason

    # 3. Falsy {} under the exact norm_id key MUST NOT fall back to leaf_key {"gamma": {"value": "0.9"}}
    w_falsy, manifest_falsy = _build_signed_v02_fixture(
        "healthcare.gamma",
        {"healthcare.gamma": {}, "gamma": {"value": "0.9"}},
    )
    res_falsy = WarrantStandingVerifier.verify_standing(
        w_falsy,
        context={**CONTEXT, "norm_value": "0.9"},
        now=EVAL_TIME,
        expected_norm_id="healthcare.gamma",
        key_manifest=manifest_falsy,
    )
    assert res_falsy.eligible is False
    assert res_falsy.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED

    # 4. Multi-entry bundle relying on bare leaf key must fail closed
    w_ambig, manifest_ambig = _build_signed_v02_fixture(
        "healthcare.gamma",
        {"cbf.gamma": {"value": "0.1"}, "gamma": {"value": "0.9"}},
    )
    res_ambig = WarrantStandingVerifier.verify_standing(
        w_ambig,
        context={**CONTEXT, "norm_value": "0.9"},
        now=EVAL_TIME,
        expected_norm_id="healthcare.gamma",
        key_manifest=manifest_ambig,
    )
    assert res_ambig.eligible is False
    assert res_ambig.reliance_status == RelianceStatus.INELIGIBLE_UNRESOLVED
    assert "Ambiguous multi-entry" in res_ambig.reason

    # 5. Direct helper check for unrelated multi-entry missing key
    w_missing, _ = _build_signed_v02_fixture(
        "healthcare.gamma",
        {"cbf.gamma": {"value": "0.1"}, "other.param": {"value": "0.9"}},
    )
    spec, err = _resolve_norm_parameter_spec(w_missing)
    assert spec is None
    assert err is not None and "no value entry" in err


def test_warrant_stage_delegates_norm_binding_to_verifier() -> None:
    """POAM-2026-315: WarrantStage._standing must not duplicate verify_standing()'s norm_id check."""
    stage_path = Path("src/gateway/governance/governor/stages/warrant.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(stage_path)
    standing_fn = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_standing"
    )
    src_segment = ast.get_source_segment(stage_path, standing_fn) or ""
    assert "warrant.norm_id" not in src_segment
    assert "expected_norm_id=binding.norm_id" in src_segment
