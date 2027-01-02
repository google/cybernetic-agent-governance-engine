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

"""packages/cage-conformance, the standalone verifier (W4).

Checks the properties the package exists for
(docs/architecture/CONFORMANCE_VERIFIER_SPEC.md):

* it applies exactly proof/'s checks: byte-identical copies, enforced by
  scripts/check_conformance_sync.py;
* it runs on the standard library alone, with no CAGE checkout;
* a self-declared runner can never claim counterparty or independent
  verification;
* a report names its inputs by SHA-256, never by local path, and its derived
  fields can't be edited without detection.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PACKAGE_ROOT = _REPO_ROOT / "packages" / "cage-conformance"
_PACKAGE_SRC = _PACKAGE_ROOT / "src"
if str(_PACKAGE_SRC) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_SRC))

import cage_conformance as cc  # noqa: E402
from cage_conformance import runner as runner_mod  # noqa: E402
from cage_conformance.cli import main as cli_main  # noqa: E402
from cage_conformance.stream_invariants import (  # noqa: E402
    compute_cage_audit_hash,
    jcs_bytes,
)
from cage_conformance.trace_conformance import Finding  # noqa: E402

from proof.trace_conformance import check_trace as repo_check_trace  # noqa: E402
from scripts import check_conformance_sync as sync  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.local]

_VECTOR = json.loads(
    (_PACKAGE_SRC / "cage_conformance" / "vectors" / "trace_v1.json").read_text(
        encoding="utf-8"
    )
)
_CONFORMANT: list[dict[str, Any]] = _VECTOR["conformant_trace"]
_INPUTS = (cc.InputDigest.of_bytes("trace.jsonl", jcs_bytes(_CONFORMANT)),)
_PROVENANCE_FLAGS = [
    "--provider-id",
    "cage-kernel",
    "--adapter-author-org",
    "Google LLC",
    "--counterparty-org",
    "Example Deployer",
    "--adapter-version",
    "5.0.0",
    "--adapter-commit",
    "5b0055ad",
    "--runner-org",
    "Google LLC",
    "--runner-identity",
    "ci@example.com",
]


def _adapter(**overrides: str) -> cc.AdapterUnderTest:
    fields = {
        "provider_id": "cage-kernel",
        "adapter_author_org": "Google LLC",
        "counterparty_org": "Example Deployer",
        "adapter_version": "5.0.0",
        "adapter_commit": "5b0055ad",
        "contract_profile": "trace-v1",
    }
    return cc.AdapterUnderTest(**(fields | overrides))


def _runner(org: str = "Google LLC", **overrides: str) -> cc.RunnerProvenance:
    fields = {
        "runner_org": org,
        "runner_identity": "ci@example.com",
        "cage_conformance_version": cc.__version__,
        "timestamp_utc": "2026-10-31T19:00:00+00:00",
    }
    return cc.RunnerProvenance(**(fields | overrides))


def _provenance(org: str = "Google LLC", mode: str = "trace") -> cc.Provenance:
    adapter = _adapter(contract_profile=cc.MODE_PROFILES[mode])
    return cc.build_provenance(adapter, _runner(org))


def _write_jsonl(path: Path, items: list[dict[str, Any]]) -> Path:
    path.write_text(
        "".join(json.dumps(item) + "\n" for item in items), encoding="utf-8"
    )
    return path


# ── One source of truth: proof/ and the package never diverge ────────────────


@pytest.mark.no_cover
def test_packaged_proof_modules_are_byte_identical_and_isolated() -> None:
    assert sync.sync_violations() == []
    assert sync.import_violations() == []


def test_sync_pairs_cover_every_proof_module_the_package_runs() -> None:
    assert {Path(copy).name for _, copy in sync.SYNC_PAIRS} == {
        "model.py",
        "trace_conformance.py",
        "stream_invariants.py",
    }
    for original, copy in sync.SYNC_PAIRS:
        assert Path(original).name == Path(copy).name


def test_sync_gate_catches_a_fork(tmp_path: Path) -> None:
    for original, copy in sync.SYNC_PAIRS:
        for target in (original, copy):
            (tmp_path / target).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(_REPO_ROOT / original, tmp_path / target)
    assert sync.sync_violations(tmp_path) == []

    original, copy = sync.SYNC_PAIRS[2]
    forked = tmp_path / copy
    forked.write_text(forked.read_text(encoding="utf-8") + "# fork\n", encoding="utf-8")
    assert sync.sync_violations(tmp_path) == [
        f"{copy} differs from {original}: copy it from proof/"
    ]


@pytest.mark.parametrize(
    "line",
    [
        "import src.gateway.governance",
        "from src import gateway",
        "from proof.model import TIERS",
        "import proof.stream_invariants",
    ],
)
def test_isolation_gate_rejects_checkout_imports(tmp_path: Path, line: str) -> None:
    package = tmp_path / "cage_conformance"
    package.mkdir()
    (package / "fine.py").write_text("import json\nfrom .model import TIERS\n")
    (package / "leak.py").write_text(f"{line}\n")
    (errors,) = sync.import_violations(package)
    assert "leak.py:1" in errors


def test_package_version_matches_its_metadata() -> None:
    metadata = (_PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(rf'^version = "{re.escape(cc.__version__)}"$', metadata, re.M)
    assert re.search(r"^dependencies = \[\]$", metadata, re.M), "must stay stdlib-only"


def test_runs_on_the_standard_library_alone(tmp_path: Path) -> None:
    """No site-packages and no CAGE checkout: only the package on sys.path."""
    site = tmp_path / "site"
    shutil.copytree(
        _PACKAGE_SRC / "cage_conformance",
        site / "cage_conformance",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    trace = _write_jsonl(tmp_path / "trace.jsonl", _CONFORMANT)
    report = tmp_path / "report.json"
    argv = [
        "verify",
        "--trace",
        str(trace),
        "--output",
        str(report),
        *_PROVENANCE_FLAGS,
    ]
    script = "\n".join(
        [
            "import sys",
            f"sys.path.insert(0, {str(site)!r})",
            "from cage_conformance.cli import main",
            f"code = main({argv!r})",
            "leaked = sorted(m for m in sys.modules if m.split('.')[0] in {'src', 'proof'})",
            "assert not leaked, leaked",
            "assert 'cryptography' not in sys.modules",
            "raise SystemExit(code)",
        ]
    )
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-I", "-S", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(report.read_text())["summary"]["conformant"] is True


# ── Posture: a self-declared runner never claims verification ────────────────


@pytest.mark.parametrize(
    ("runner_org", "posture"),
    [
        ("Google LLC", cc.VerificationPosture.AUTHOR_SELF_TEST),
        ("google-llc", cc.VerificationPosture.AUTHOR_SELF_TEST),
        ("Example Deployer", cc.VerificationPosture.UNVERIFIED_LOCAL),
        ("Example Auditor", cc.VerificationPosture.UNVERIFIED_LOCAL),
    ],
)
def test_a_self_declared_runner_never_claims_verification(
    runner_org: str, posture: cc.VerificationPosture
) -> None:
    provenance = _provenance(runner_org)
    assert provenance.verification_posture is posture
    assert provenance.verification_posture not in cc.ATTESTED_POSTURES
    assert provenance.independent_of_author is False
    assert provenance.third_party_independent is False


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (lambda: _adapter(adapter_author_org="--"), "letter or digit"),
        (lambda: _adapter(adapter_commit="abc"), "at least 7"),
        (lambda: _adapter(provider_id=" "), "non-blank"),
        (lambda: _runner(timestamp_utc="2026-10-31T19:00:00"), "UTC offset"),
        (lambda: _runner(timestamp_utc="2026-10-31T19:00:00+05:00"), "must be UTC"),
        (lambda: _runner(timestamp_utc="yesterday"), "ISO 8601"),
        (lambda: cc.InputDigest(name="trace.jsonl", sha256="AB" * 32), "lowercase hex"),
        (lambda: cc.InputDigest(name=" ", sha256="ab" * 32), "non-blank"),
    ],
)
def test_provenance_rejects_unusable_fields(build: Any, message: str) -> None:
    with pytest.raises(cc.ReportError, match=message):
        build()


# ── Reports: derived fields are checked, and edits are detected ──────────────


def _report() -> cc.ConformanceReport:
    return cc.verify_trace(_CONFORMANT, provenance=_provenance(), inputs=_INPUTS)


def test_report_round_trips_with_a_stable_digest() -> None:
    report = _report()
    parsed = cc.validate_report(json.loads(json.dumps(report.to_dict())))
    assert parsed == report
    assert parsed.digest() == report.digest()
    assert report.digest().startswith("sha256:") and len(report.digest()) == 71


def test_a_report_cannot_be_built_around_a_claimed_posture() -> None:
    """The posture is derived at construction, not only when parsing JSON."""
    derived = _provenance("Example Deployer")
    claimed = cc.Provenance(
        adapter_under_test=derived.adapter_under_test,
        runner=derived.runner,
        verification_posture=cc.VerificationPosture.COUNTERPARTY_VERIFIED,
        independent_of_author=True,
        third_party_independent=False,
    )
    with pytest.raises(cc.ReportError, match="build_provenance derives"):
        cc.verify_trace(_CONFORMANT, provenance=claimed, inputs=_INPUTS)
    with pytest.raises(cc.ReportError, match="at least one input"):
        cc.verify_trace(_CONFORMANT, provenance=derived, inputs=())


def _set(path: tuple[str | int, ...], value: Any) -> dict[str, Any]:
    raw = json.loads(json.dumps(_report().to_dict()))
    node = raw
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return raw


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (
            _set(("provenance", "verification_posture"), "COUNTERPARTY_VERIFIED"),
            "requires a verified runner identity",
        ),
        (
            _set(("provenance", "verification_posture"), "INDEPENDENT_PARTY_VERIFIED"),
            "requires a verified runner identity",
        ),
        (
            _set(("provenance", "verification_posture"), "UNVERIFIED_LOCAL"),
            "does not match the derived AUTHOR_SELF_TEST",
        ),
        (_set(("provenance", "independent_of_author"), True), "contradicts"),
        (_set(("provenance", "verification_posture"), "TRUSTED"), "unknown"),
        (
            _set(("provenance", "adapter_under_test", "contract_profile"), "stream-v1"),
            "is not the trace profile",
        ),
        (_set(("summary", "conformant"), False), "summary does not match"),
        (_set(("assertions", 1, "passed"), False), "summary does not match"),
        (_set(("checked",), True), "non-negative integer"),
        (_set(("mode",), "endpoint"), "is not an endpoint profile"),
        (_set(("mode",), "unknown"), "mode must be one of"),
        (_set(("mode",), ["trace"]), "mode must be one of"),
        (_set(("inputs",), []), "at least one input"),
        (_set(("inputs", 0), "trace.jsonl"), "must be a JSON object"),
        (_set(("inputs", 0, "sha256"), "0" * 63), "lowercase hex"),
        (_set(("schema_version",), "cage-conformance-report/0"), "schema_version"),
        (_set(("extra",), 1), "unknown fields"),
        (
            _set(("provenance", "runner", "timestamp_utc"), "2026-10-31T19:00:00"),
            "UTC offset",
        ),
    ],
)
def test_validate_report_rejects_edits(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(cc.ReportError, match=message):
        cc.validate_report(raw)


def test_any_assertion_or_input_edit_changes_the_digest() -> None:
    report = _report()
    raw = report.to_dict()
    raw["assertions"][1]["detail"] = "edited"
    assert cc.validate_report(raw).digest() != report.digest()
    raw = report.to_dict()
    raw["inputs"][0]["sha256"] = "0" * 64
    assert cc.validate_report(raw).digest() != report.digest()


# ── Trace mode ────────────────────────────────────────────────────────────────


def test_trace_vector_is_conformant_in_both_copies() -> None:
    assert repo_check_trace(_CONFORMANT) == []
    report = _report()
    assert report.conformant
    assert report.checked == 2
    assert [a.assertion_id for a in report.assertions] == [
        cc.INPUT_ASSERTION,
        *cc.TRACE_RULES,
    ]


@pytest.mark.parametrize(
    ("events", "failing"),
    [
        ([_CONFORMANT[1]], {"no_direct_bind"}),
        ([*_CONFORMANT, _CONFORMANT[1]], {"single_use"}),
        ([_CONFORMANT[0] | {"profile": "DRY_RUN"}], {"seal", "reachable"}),
        ([], {cc.INPUT_ASSERTION}),
    ],
)
def test_trace_violations_fail_their_rule(
    events: list[dict[str, Any]], failing: set[str]
) -> None:
    report = cc.verify_trace(events, provenance=_provenance(), inputs=_INPUTS)
    assert not report.conformant
    assert {a.assertion_id for a in report.assertions if not a.passed} == failing


def test_a_finding_under_an_unlisted_rule_still_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        runner_mod, "check_trace", lambda events: [Finding(0, "future_rule", "x")]
    )
    report = cc.verify_trace(_CONFORMANT, provenance=_provenance(), inputs=_INPUTS)
    assert not report.conformant
    (failed,) = [a for a in report.assertions if not a.passed]
    assert failed.assertion_id == "future_rule"
    assert failed.detail == "#0: x"


# ── Stream mode ───────────────────────────────────────────────────────────────


def _chain(payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    prev_hash = ""
    for sequence, payload in enumerate(payloads):
        payload_json = jcs_bytes(payload).decode("utf-8")
        fields = {
            "event_type": str(payload["type"]),
            "control_id": "AU-10",
            "trace_id": "0123456789abcdef0123456789abcdef",
            "chain_id": "chain-1",
        }
        record_hash = compute_cage_audit_hash(
            prev_hash=prev_hash,
            sequence=sequence,
            payload_json=payload_json,
            **fields,
        )
        records.append(
            {
                "schema": "cage-audit/3.0",
                "sequence": str(sequence),
                "timestamp_utc": "2026-10-31T19:00:00+00:00",
                "hash_algorithm": "SHA-256",
                "canonicalization": "RFC8785",
                "evidence_class": "GOVERNANCE",
                "prev_hash": prev_hash,
                "record_hash": record_hash,
                "payload_json": payload_json,
                **fields,
            }
        )
        prev_hash = record_hash
    return records


_NOTES = [{"type": "AUDIT_NOTE", "note": f"n{i}"} for i in range(3)]


def test_an_intact_stream_is_conformant() -> None:
    report = cc.verify_stream(
        _chain(_NOTES), provenance=_provenance(mode="stream"), inputs=_INPUTS
    )
    assert report.conformant, [a for a in report.assertions if not a.passed]
    assert report.mode == "stream"
    assert report.checked == 3


def test_stream_tampering_and_loss_fail_their_rules() -> None:
    provenance = _provenance(mode="stream")
    records = _chain(_NOTES)
    records[1] = records[1] | {"payload_json": '{"note":"edited","type":"AUDIT_NOTE"}'}
    tampered = cc.verify_stream(records, provenance=provenance, inputs=_INPUTS)
    assert "chain_hash" in {a.assertion_id for a in tampered.assertions if not a.passed}

    lossy = cc.verify_stream(
        _chain(_NOTES), provenance=provenance, inputs=_INPUTS, publish_failures=1
    )
    failed = [a for a in lossy.assertions if not a.passed]
    assert [a.assertion_id for a in failed] == ["evidence_loss"]
    assert failed[0].detail.startswith("stream: ")


# ── Endpoint mode ─────────────────────────────────────────────────────────────

_PROVIDER_01_REQUIRED_FIELDS = frozenset(
    {
        "approval_id",
        "platform",
        "execution_id",
        "scenario_id",
        "action",
        "target",
        "context",
        "actor_id",
        "actor_type",
        "actor_role",
        "actor_authenticated",
        "kya_status",
        "principal_id",
        "principal_name",
        "mandate_id",
        "mandate_status",
        "mandate_max_amount",
        "mandate_currency",
        "permitted_source_accounts",
        "permitted_counterparty_class",
        "mandate_valid_until",
        "magnitude",
        "currency",
        "source_account",
        "beneficiary",
        "purpose",
        "counterparty_status",
        "account_status",
        "risk_state",
        "approval_required",
        "screening_status",
        "screening_captured_at",
        "screening_max_age_seconds",
        "screening_source",
        "requested_execution_time",
    }
)
_PROVIDER_01_ALL_FIELDS = _PROVIDER_01_REQUIRED_FIELDS | frozenset(
    {"authority_resolution_path", "evidence_references"}
)


def _endpoint_provenance(profile: str = "substrate-v1") -> cc.Provenance:
    return cc.build_provenance(_adapter(contract_profile=profile), _runner())


def _substrate_requester(
    *,
    omit_thresholds_digest: bool = False,
    jwks_status: int = 200,
    well_known_status: int = 200,
    mismatch_well_known_jwks: bool = False,
    seen_headers: list[dict[str, str]] | None = None,
) -> cc.HttpRequester:
    def _req(
        method: str,
        url: str,
        headers: Any,
        body: bytes | None,
        timeout_s: float,
    ) -> cc.HttpResponse:
        if seen_headers is not None:
            seen_headers.append(dict(headers))
        assert method == "GET"
        if url.endswith("/governance/policy-version"):
            payload: dict[str, Any] = {"active_hash": "a" * 64}
            if not omit_thresholds_digest:
                payload["thresholds_digest"] = "b" * 64
            return cc.HttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                body=json.dumps(payload).encode("utf-8"),
            )
        if url.endswith("/governance/jwks"):
            return cc.HttpResponse(
                status_code=jwks_status,
                headers={"content-type": "application/json"},
                body=json.dumps({"keys": [{"kty": "OKP", "kid": "k1"}]}).encode(
                    "utf-8"
                ),
            )
        if url.endswith("/governance/.well-known/jwks.json"):
            kid = "drifted-kid" if mismatch_well_known_jwks else "k1"
            return cc.HttpResponse(
                status_code=well_known_status,
                headers={"content-type": "application/json"},
                body=json.dumps({"keys": [{"kty": "OKP", "kid": kid}]}).encode("utf-8"),
            )
        return cc.HttpResponse(status_code=404, headers={}, body=b"{}")

    return _req


def _provider_01_requester(
    *,
    break_case1a: bool = False,
    omit_record_id: bool = False,
    omit_receipt_id: bool = False,
    omit_replay_receipt_id: bool = False,
    top_level_receipt_id_only: bool = False,
    forged_422_decision: bool = False,
    seen_headers: list[dict[str, str]] | None = None,
    seen_urls: list[str] | None = None,
    seen_bodies: list[dict[str, Any]] | None = None,
) -> cc.HttpRequester:
    allow_calls = 0

    def _req(
        method: str,
        url: str,
        headers: Any,
        body: bytes | None,
        timeout_s: float,
    ) -> cc.HttpResponse:
        nonlocal allow_calls
        if seen_headers is not None:
            seen_headers.append(dict(headers))
        if seen_urls is not None:
            seen_urls.append(url)
        assert method == "POST"
        assert url.endswith("/cage/validate")
        assert not url.endswith("/cage/validate/cage/validate")

        req = json.loads((body or b"{}").decode("utf-8"))
        if seen_bodies is not None:
            seen_bodies.append(req)

        # Enforce exact 37-field FastAPI Pydantic extra="forbid" + required-fields contract
        if (
            not isinstance(req, dict)
            or not _PROVIDER_01_REQUIRED_FIELDS.issubset(req.keys())
            or not set(req.keys()).issubset(_PROVIDER_01_ALL_FIELDS)
        ):
            err_payload: dict[str, Any] = {
                "detail": [{"type": "missing_or_extra", "msg": "Validation error"}]
            }
            if forged_422_decision:
                err_payload["decision"] = "ALLOW"
            return cc.HttpResponse(
                status_code=422,
                headers={"content-type": "application/json"},
                body=json.dumps(err_payload).encode("utf-8"),
            )

        now_utc = datetime.now(timezone.utc)
        mandate_dt = datetime.fromisoformat(
            str(req["mandate_valid_until"]).replace("Z", "+00:00")
        )
        captured_dt = datetime.fromisoformat(
            str(req["screening_captured_at"]).replace("Z", "+00:00")
        )
        max_age = int(req["screening_max_age_seconds"])

        if req["action"] != "payment.release":
            resp_body: dict[str, Any] = {
                "decision": "REFUSE",
                "message": "Unsupported action",
            }
        elif mandate_dt <= now_utc:
            resp_body = {
                "decision": "REFUSE",
                "message": "Mandate expired",
            }
        elif (now_utc - captured_dt).total_seconds() > max_age:
            resp_body = {
                "decision": "ESCALATE",
                "message": "Stale screening evidence",
            }
        elif break_case1a:
            resp_body = {
                "decision": "REFUSE",
                "message": "Unexpected refusal",
            }
        else:
            allow_calls += 1
            # Live service is stateless and issues a fresh UUID receipt per call
            fresh_receipt_id = f"rcpt-{uuid.uuid4()}"
            resp_body = {
                "decision": "ALLOW",
                "authority_record_id": "" if omit_record_id else req["mandate_id"],
            }
            skip_rcpt = omit_receipt_id or (omit_replay_receipt_id and allow_calls >= 2)
            if not skip_rcpt:
                if top_level_receipt_id_only:
                    resp_body["authority_receipt_id"] = fresh_receipt_id
                else:
                    resp_body["authority_receipt"] = {"id": fresh_receipt_id}

        return cc.HttpResponse(
            status_code=200,
            headers={"content-type": "application/json"},
            body=json.dumps(resp_body).encode("utf-8"),
        )

    return _req


def test_substrate_v1_endpoint_conformance() -> None:
    seen_headers: list[dict[str, str]] = []
    report = cc.verify_endpoint(
        "https://gateway.example.test",
        profile="substrate-v1",
        provenance=_endpoint_provenance("substrate-v1"),
        api_key="gw-key",
        gcp_id_token="gw-bearer",
        http_requester=_substrate_requester(seen_headers=seen_headers),
    )
    assert report.conformant
    assert report.mode == "endpoint"
    assert report.checked == 3
    assert [a.assertion_id for a in report.assertions] == [
        "SUBSTRATE-POLICY-VERSION",
        "SUBSTRATE-JWKS",
        "SUBSTRATE-WELL-KNOWN-JWKS",
    ]
    assert seen_headers[0]["Authorization"] == "Bearer gw-bearer"
    assert seen_headers[0]["X-API-Key"] == "gw-key"
    assert "X-Serverless-Authorization" not in seen_headers[0]
    assert cc.validate_report(report.to_dict()) == report

    bad = cc.verify_endpoint(
        "https://gateway.example.test",
        profile="substrate-v1",
        provenance=_endpoint_provenance("substrate-v1"),
        http_requester=_substrate_requester(omit_thresholds_digest=True),
    )
    assert not bad.conformant
    assert [a.assertion_id for a in bad.assertions if not a.passed] == [
        "SUBSTRATE-POLICY-VERSION"
    ]

    missing_wk = cc.verify_endpoint(
        "https://gateway.example.test",
        profile="substrate-v1",
        provenance=_endpoint_provenance("substrate-v1"),
        http_requester=_substrate_requester(well_known_status=404),
    )
    assert not missing_wk.conformant
    assert [a.assertion_id for a in missing_wk.assertions if not a.passed] == [
        "SUBSTRATE-WELL-KNOWN-JWKS"
    ]

    drifted_wk = cc.verify_endpoint(
        "https://gateway.example.test",
        profile="substrate-v1",
        provenance=_endpoint_provenance("substrate-v1"),
        http_requester=_substrate_requester(mismatch_well_known_jwks=True),
    )
    assert not drifted_wk.conformant
    assert [a.assertion_id for a in drifted_wk.assertions if not a.passed] == [
        "SUBSTRATE-WELL-KNOWN-JWKS"
    ]
    assert "does not match SUBSTRATE-JWKS" in drifted_wk.assertions[2].detail

    broken_primary_jwks = cc.verify_endpoint(
        "https://gateway.example.test",
        profile="substrate-v1",
        provenance=_endpoint_provenance("substrate-v1"),
        http_requester=_substrate_requester(jwks_status=500),
    )
    assert not broken_primary_jwks.conformant
    assert [a.assertion_id for a in broken_primary_jwks.assertions if not a.passed] == [
        "SUBSTRATE-JWKS",
        "SUBSTRATE-WELL-KNOWN-JWKS",
    ]


def test_provider_01_v02_endpoint_conformance() -> None:
    assert len(_PROVIDER_01_ALL_FIELDS) == 37
    seen_headers: list[dict[str, str]] = []
    seen_urls: list[str] = []
    seen_bodies: list[dict[str, Any]] = []
    report = cc.verify_endpoint(
        "https://normative.example.test",
        profile="provider-01-v0.2",
        provenance=_endpoint_provenance("provider-01-v0.2"),
        api_key="test-key",
        gcp_id_token="test-id-token",
        http_requester=_provider_01_requester(
            seen_headers=seen_headers,
            seen_urls=seen_urls,
            seen_bodies=seen_bodies,
        ),
    )
    assert report.conformant, [a for a in report.assertions if not a.passed]
    assert report.checked == 6
    assert len(seen_bodies) == 6, "every assertion must represent a live HTTP call"
    assert [a.assertion_id for a in report.assertions] == [
        "CASE-1A",
        "CASE-1B",
        "CASE-1C",
        "CASE-1D",
        "CASE-1E",
        "CASE-1F",
    ]
    # Cloud Run DRS dual-header authentication
    assert seen_headers[0]["X-Serverless-Authorization"] == "Bearer test-id-token"
    assert seen_headers[0]["Authorization"] == "Bearer test-key"
    assert "X-API-Key" not in seen_headers[0]
    assert all(u == "https://normative.example.test/cage/validate" for u in seen_urls)
    # CASE-1A..CASE-1E send exact 37-field payload; CASE-1B replays identical bytes of CASE-1A
    for idx in range(5):
        assert set(seen_bodies[idx].keys()) == _PROVIDER_01_ALL_FIELDS
    assert seen_bodies[0] == seen_bodies[1]
    assert seen_bodies[5] == {"malformed_attack_vector": True}

    # Direct non-DRS endpoint (api_key only) and IAM-only endpoint (gcp_id_token only)
    key_only_headers: list[dict[str, str]] = []
    key_only_report = cc.verify_endpoint(
        "https://normative.example.test/cage/validate/",
        profile="provider-01-v0.2",
        provenance=_endpoint_provenance("provider-01-v0.2"),
        api_key="direct-only-key",
        http_requester=_provider_01_requester(
            top_level_receipt_id_only=True,
            seen_headers=key_only_headers,
        ),
    )
    assert key_only_report.conformant
    assert key_only_headers[0]["Authorization"] == "Bearer direct-only-key"
    assert "X-Serverless-Authorization" not in key_only_headers[0]

    iam_only_headers: list[dict[str, str]] = []
    iam_only_report = cc.verify_endpoint(
        "https://normative.example.test/cage/validate",
        profile="provider-01-v0.2",
        provenance=_endpoint_provenance("provider-01-v0.2"),
        gcp_id_token="iam-only-token",
        http_requester=_provider_01_requester(seen_headers=iam_only_headers),
    )
    assert iam_only_report.conformant
    assert iam_only_headers[0]["X-Serverless-Authorization"] == "Bearer iam-only-token"
    assert "Authorization" not in iam_only_headers[0]

    # Negative / mutation checks: missing ALLOW, missing record_id, missing receipt_id,
    # missing replay receipt_id, and 422 carrying a determination all fail closed
    for kwargs, expected_failed in (
        ({"break_case1a": True}, {"CASE-1A", "CASE-1B"}),
        ({"omit_record_id": True}, {"CASE-1A", "CASE-1B"}),
        ({"omit_receipt_id": True}, {"CASE-1A", "CASE-1B"}),
        ({"omit_replay_receipt_id": True}, {"CASE-1B"}),
        ({"forged_422_decision": True}, {"CASE-1F"}),
    ):
        broken = cc.verify_endpoint(
            "https://normative.example.test",
            profile="provider-01-v0.2",
            provenance=_endpoint_provenance("provider-01-v0.2"),
            http_requester=_provider_01_requester(**kwargs),
        )
        assert not broken.conformant, kwargs
        assert {
            a.assertion_id for a in broken.assertions if not a.passed
        } == expected_failed, kwargs


def test_endpoint_rejects_non_http_url_and_unknown_profile() -> None:
    with pytest.raises(ValueError, match="http:// or https://"):
        cc.verify_endpoint(
            "file:///etc/passwd",
            profile="substrate-v1",
            provenance=_endpoint_provenance("substrate-v1"),
            http_requester=_substrate_requester(),
        )
    with pytest.raises(cc.ReportError, match="is not an endpoint profile"):
        cc.verify_endpoint(
            "https://gateway.example.test",
            profile="trace-v1",
            provenance=_provenance(),
            http_requester=_substrate_requester(),
        )


# ── CLI ───────────────────────────────────────────────────────────────────────


def test_cli_verify_then_verify_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    trace = _write_jsonl(tmp_path / "trace.jsonl", _CONFORMANT)
    out = tmp_path / "report.json"
    argv = ["verify", "--trace", str(trace), "--output", str(out), *_PROVENANCE_FLAGS]
    assert cli_main(argv) == 0
    assert "CONFORMANT" in capsys.readouterr().out

    text = out.read_text()
    digest = hashlib.sha256(trace.read_bytes()).hexdigest()
    assert json.loads(text)["inputs"] == [{"name": "trace.jsonl", "sha256": digest}]
    assert str(tmp_path) not in text, "a report must not record local paths"

    assert cli_main(["verify-report", str(out)]) == 0
    assert "posture=AUTHOR_SELF_TEST" in capsys.readouterr().out

    raw = json.loads(text)
    raw["provenance"]["verification_posture"] = "COUNTERPARTY_VERIFIED"
    out.write_text(json.dumps(raw))
    assert cli_main(["verify-report", str(out)]) == 2
    assert "invalid report" in capsys.readouterr().err


def test_cli_reads_stdin_with_crlf_line_endings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = "".join(json.dumps(event) + "\r\n" for event in _CONFORMANT).encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    out = tmp_path / "report.json"
    argv = ["verify", "--trace", "-", "--output", str(out), *_PROVENANCE_FLAGS]
    assert cli_main(argv) == 0
    report = json.loads(out.read_text())
    assert report["checked"] == len(_CONFORMANT)
    assert report["inputs"] == [
        {"name": "<stdin>", "sha256": hashlib.sha256(data).hexdigest()}
    ]


def test_cli_stream_mode_and_failure_exit_codes(tmp_path: Path) -> None:
    stream = _write_jsonl(tmp_path / "stream.jsonl", _chain(_NOTES))
    assert cli_main(["verify", "--stream", str(stream), *_PROVENANCE_FLAGS]) == 0
    lossy = ["verify", "--stream", str(stream), "--publish-failures", "1"]
    assert cli_main([*lossy, *_PROVENANCE_FLAGS]) == 1
    executed_only = _write_jsonl(tmp_path / "bad.jsonl", [_CONFORMANT[1]])
    assert cli_main(["verify", "--trace", str(executed_only), *_PROVENANCE_FLAGS]) == 1
    missing = str(tmp_path / "absent.jsonl")
    assert cli_main(["verify", "--trace", missing, *_PROVENANCE_FLAGS]) == 2


def test_cli_endpoint_mode_and_verify_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import cage_conformance.cli as cli_mod

    monkeypatch.setattr(
        cli_mod,
        "verify_endpoint",
        lambda url, *, profile, provenance, api_key=None, gcp_id_token=None, timeout_s=15.0: (
            cc.verify_endpoint(
                url,
                profile=profile,
                provenance=provenance,
                api_key=api_key,
                gcp_id_token=gcp_id_token,
                timeout_s=timeout_s,
                http_requester=_substrate_requester(),
            )
        ),
    )
    key_file = tmp_path / "api.key"
    key_file.write_text("k-123\n", encoding="utf-8")
    out = tmp_path / "endpoint_report.json"
    argv = [
        "verify",
        "--endpoint",
        "https://gateway.example.test",
        "--profile",
        "substrate-v1",
        "--api-key-file",
        str(key_file),
        "--output",
        str(out),
        *_PROVENANCE_FLAGS,
    ]
    assert cli_main(argv) == 0
    assert "cage-conformance endpoint: CONFORMANT" in capsys.readouterr().out
    assert cli_main(["verify-report", str(out)]) == 0
    assert "mode=endpoint conformant=True" in capsys.readouterr().out

    # --endpoint without --profile returns exit code 2
    assert (
        cli_main(
            [
                "verify",
                "--endpoint",
                "https://gateway.example.test",
                *_PROVENANCE_FLAGS,
            ]
        )
        == 2
    )
    # --profile with --trace returns exit code 2
    trace = _write_jsonl(tmp_path / "trace.jsonl", _CONFORMANT)
    assert (
        cli_main(
            [
                "verify",
                "--trace",
                str(trace),
                "--profile",
                "substrate-v1",
                *_PROVENANCE_FLAGS,
            ]
        )
        == 2
    )


def test_cli_requires_every_identity_flag(tmp_path: Path) -> None:
    trace = _write_jsonl(tmp_path / "trace.jsonl", _CONFORMANT)
    without_runner = _PROVENANCE_FLAGS[:-4]
    with pytest.raises(SystemExit) as exc:
        cli_main(["verify", "--trace", str(trace), *without_runner])
    assert exc.value.code == 2


def test_cli_trace_mode_accepts_packaged_trace_v1_vector_bundle(
    tmp_path: Path,
) -> None:
    vec_path = _PACKAGE_SRC / "cage_conformance" / "vectors" / "trace_v1.json"
    out = tmp_path / "trace_bundle_report.json"
    assert (
        cli_main(
            [
                "verify",
                "--trace",
                str(vec_path),
                "--output",
                str(out),
                *_PROVENANCE_FLAGS,
            ]
        )
        == 0
    )
    parsed = cc.validate_report(json.loads(out.read_text(encoding="utf-8")))
    assert parsed.conformant is True
    assert parsed.checked == 2
    assert parsed.inputs == (
        cc.InputDigest.of_bytes("trace_v1.json", vec_path.read_bytes()),
    )


# ── Producer-contract parity (outside SYNC_PAIRS) ────────────────────────────


def test_substrate_v1_against_real_governance_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run substrate-v1 against the real FastAPI governance_app over ASGI TestClient."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from fastapi import FastAPI
    from starlette.testclient import TestClient

    from src.gateway.governance.jwks import JWKSet
    from src.gateway.server.governance_middleware import governance_app

    private_key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    test_jwks = JWKSet()
    test_jwks.add_key(pub_pem, kid="substrate-parity-test-kid")
    monkeypatch.setattr("src.gateway.governance.jwks.get_jwks", lambda: test_jwks)

    wrapper = FastAPI()
    wrapper.mount("/governance", governance_app)
    client = TestClient(wrapper)

    def _asgi_requester(
        method: str,
        url: str,
        headers: dict[str, str] | Any,
        body: bytes | None,
        _timeout_s: float,
    ) -> cc.HttpResponse:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        resp = client.request(method, path, headers=dict(headers), content=body)
        return cc.HttpResponse(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body=resp.content,
        )

    report = cc.verify_endpoint(
        "https://gateway.example.test",
        profile="substrate-v1",
        provenance=_endpoint_provenance("substrate-v1"),
        http_requester=_asgi_requester,
    )
    assert report.conformant is True, [
        f"{a.assertion_id}: {a.detail}" for a in report.assertions if not a.passed
    ]
    assert {a.assertion_id for a in report.assertions} == {
        "SUBSTRATE-POLICY-VERSION",
        "SUBSTRATE-JWKS",
        "SUBSTRATE-WELL-KNOWN-JWKS",
    }


def test_provider_01_v02_vector_matches_provider_builder() -> None:
    """Keep provider_01_v02.json aligned with provider_01's v0.2 request builder and vocabulary."""
    from src.integrations.provider_01.provider import (
        _PROVIDER_01_ALLOW,
        _PROVIDER_01_ESCALATE,
        _PROVIDER_01_REFUSE,
        _build_cage_authority_request,
    )

    vec_path = _PACKAGE_SRC / "cage_conformance" / "vectors" / "provider_01_v02.json"
    vector_doc = json.loads(vec_path.read_text(encoding="utf-8"))
    template = vector_doc["base_request_template"]

    built_v02 = _build_cage_authority_request(
        {
            "correlation_id": "exec-parity-001",
            "thread_id": "thread-parity-001",
            "action": "payment.release",
            "operator_urn": "agent-treasury-01",
            "params": {"target": "TREASURY_GATEWAY", "amount": 500000.0},
        },
        contract_version="v0.2",
    )
    assert set(template) == set(built_v02)
    assert len(template) == 37
    assert vector_doc["default_validate_path"] == "/cage/validate"

    allowed_decisions = {_PROVIDER_01_ALLOW, _PROVIDER_01_REFUSE, _PROVIDER_01_ESCALATE}
    for case in vector_doc["wire_vectors"]:
        if "expected_decision" in case:
            assert case["expected_decision"] in allowed_decisions


def test_audit_corroboration_contracts_match_repo_producers() -> None:
    """Verify audit_corroboration constants match src/ compliance and reconciliation schemas."""
    from src.compliance_bridge.evidence_custodian import (
        ATTESTATION_SCHEMA_V1,
        ATTESTATION_SCHEMA_V2,
    )
    from src.gateway.governance.evidence.stream import (
        RECONCILIATION_DISCREPANCY_FENCE_EVENT_TYPE,
    )

    assert cc.audit_corroboration.EVIDENCE_BATCH_SCHEMA_V1 == ATTESTATION_SCHEMA_V1
    assert cc.audit_corroboration.EVIDENCE_BATCH_SCHEMA_V2 == ATTESTATION_SCHEMA_V2
    assert (
        cc.audit_corroboration.DISCREPANCY_FENCE_TYPE
        == RECONCILIATION_DISCREPANCY_FENCE_EVENT_TYPE
    )
    assert set(cc.DEFAULT_EXPECTED_KEY_CALLERS) == set(cc.KNOWN_SIGNING_KEYS)
    assert cc.audit_corroboration.GOVERNANCE_NAMESPACE == "governance-stack"
