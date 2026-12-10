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

"""``cage-conformance``: verify exported traces, evidence streams, jurisdiction bundles, and live endpoints.

    cage-conformance verify --trace events.jsonl [provenance options]
    cage-conformance verify --stream evidence.jsonl [stream options] [provenance options]
    cage-conformance verify --jurisdiction bundle.json [provenance options]
    cage-conformance verify --endpoint https://partner.example --profile substrate-v1 [provenance options]
    cage-conformance audience report.json
    cage-conformance attest report.json --output attested.json [--token-file FILE]
    cage-conformance verify-report report.json [--parties parties.json]
    cage-conformance diagnose-receipt [receipt.json | -] [--json]
    cage-conformance verify-audit-corroboration --audit-logs audit.jsonl
        [--evidence attestations.jsonl] [--seals seals.jsonl] [--snapshots snapshots.jsonl]

Every identity field is required and has no default, so a report never claims
an identity the runner did not state. ``audience`` prints the audience an OIDC
token must carry to attest a report; ``attest`` verifies such a token (read
from ``--token-file`` or ``$CAGE_CONFORMANCE_OIDC_TOKEN``, never from the
command line) and binds it to the report. ``verify-audit-corroboration``
corroborates HSM-signed artifacts against exported Cloud Audit Logs (``AS-6``).
Exit codes: ``verify``, ``verify-audit-corroboration`` and
``diagnose-receipt`` return 0 on agreement/conformance, 1 on mismatch, 2 on
unreadable input or bad arguments. ``audience``, ``attest`` and
``verify-report`` return 0 on success and 2 otherwise.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, TextIO

from . import __version__
from .attestation import (
    ATTESTED_NOTICE,
    OIDC_ENV_VAR,
    AttestationError,
    UnpinnedPartyError,
    attest,
    attested_posture,
    audience_for,
    default_parties,
    fetch_key_set,
    is_attested,
    parse_parties,
    validate_attested_report,
)
from .audit_corroboration import (
    COMPLIANCE_EVIDENCE_KEY,
    DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    GATEWAY_SEAL_KEY,
    KNOWN_SIGNING_KEYS,
    RECONCILER_SNAPSHOT_KEY,
    SignedArtifactRef,
    expected_key_callers_for_project,
    extract_signed_artifacts,
    parse_json_documents,
    verify_audit_corroboration,
)
from .receipt_diagnostic import (
    add_diagnose_receipt_arguments,
    run_diagnose_receipt,
)
from .report import (
    ENDPOINT_PROFILES,
    MODE_PROFILES,
    AdapterUnderTest,
    ConformanceReport,
    InputDigest,
    ReportError,
    RunnerProvenance,
    build_provenance,
    validate_report,
)
from .runner import (
    iter_stream_records,
    iter_trace_events,
    parse_jurisdiction_bundle,
    verify_endpoint,
    verify_jurisdiction,
    verify_stream,
    verify_trace,
)

Loader = Callable[[TextIO, str], Iterator[dict[str, Any]]]

API_KEY_ENV_VAR = "CAGE_CONFORMANCE_API_KEY"
LEGACY_API_KEY_ENV_VAR = "CAGE_NORMATIVE_API_KEY_SECRET"
GCP_ID_TOKEN_ENV_VAR = "CAGE_CONFORMANCE_GCP_ID_TOKEN"
LEGACY_GCP_ID_TOKEN_ENV_VAR = "CAGE_NORMATIVE_GCP_ID_TOKEN"


def _read(
    paths: list[Path], loader: Loader
) -> tuple[list[dict[str, Any]], tuple[InputDigest, ...]]:
    """Parse every input and digest its bytes, recording file names, not paths."""
    items: list[dict[str, Any]] = []
    inputs: list[InputDigest] = []
    for path in paths:
        if str(path) == "-":
            name, source, data = "<stdin>", "<stdin>", sys.stdin.buffer.read()
        else:
            name, source, data = path.name, str(path), path.read_bytes()
        inputs.append(InputDigest.of_bytes(name, data))
        # newline=None reads universal newlines, as open() does.
        text = io.StringIO(data.decode("utf-8"), newline=None)
        items.extend(loader(text, source))
    return items, tuple(inputs)


def _read_optional_secret(
    secret_file: Path | None, env_vars: Sequence[str]
) -> str | None:
    """Read an optional credential from a file or environment, never from argv."""
    if secret_file is not None:
        val = secret_file.read_text(encoding="utf-8").strip()
        if not val:
            raise ValueError(f"secret file {secret_file} is empty")
        return val
    for env_name in env_vars:
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    return None


def _read_single_bytes(path: Path) -> tuple[bytes, InputDigest]:
    """Read raw bytes from ``path`` (or ``-`` stdin) and digest under filename only."""
    if str(path) == "-":
        name, data = "<stdin>", sys.stdin.buffer.read()
    else:
        name, data = path.name, path.read_bytes()
    return data, InputDigest.of_bytes(name, data)


def _add_verify_parser(subparsers: argparse._SubParsersAction) -> None:
    verify = subparsers.add_parser(
        "verify",
        help=(
            "Check a GOVERNANCE_TRACE export, an evidence stream, a "
            "jurisdiction bundle, or a live endpoint"
        ),
        allow_abbrev=False,
    )
    target = verify.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--trace",
        nargs="+",
        type=Path,
        metavar="JSONL",
        help="GOVERNANCE_TRACE events in emission order ('-' reads stdin)",
    )
    target.add_argument(
        "--stream",
        nargs="+",
        type=Path,
        metavar="JSONL",
        help="cage-audit/3.0 evidence stream records in order ('-' reads stdin)",
    )
    target.add_argument(
        "--jurisdiction",
        type=Path,
        default=None,
        metavar="JSON",
        help="cage-jurisdiction-bundle/1 JSON bundle ('-' reads stdin)",
    )
    target.add_argument(
        "--endpoint",
        default=None,
        metavar="URL",
        help="Live HTTP endpoint URL (requires --profile)",
    )

    endpoint = verify.add_argument_group("endpoint options")
    endpoint.add_argument(
        "--profile",
        choices=list(ENDPOINT_PROFILES),
        default=None,
        help="Endpoint contract profile (required with --endpoint)",
    )
    endpoint.add_argument(
        "--api-key-file",
        type=Path,
        default=None,
        help=(
            f"File holding the endpoint API key (default: ${API_KEY_ENV_VAR} "
            f"or ${LEGACY_API_KEY_ENV_VAR})"
        ),
    )
    endpoint.add_argument(
        "--gcp-id-token-file",
        type=Path,
        default=None,
        help=(
            f"File holding a GCP OIDC bearer token (default: "
            f"${GCP_ID_TOKEN_ENV_VAR} or ${LEGACY_GCP_ID_TOKEN_ENV_VAR})"
        ),
    )
    endpoint.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request HTTP timeout in seconds (default: 15.0)",
    )

    stream = verify.add_argument_group("stream options")
    stream.add_argument(
        "--expected-thresholds-digest",
        default=None,
        help="Expected 64-hex governance thresholds digest",
    )
    stream.add_argument(
        "--expected-refusal-hash",
        action="append",
        default=[],
        help="Refusal proof_hash that must appear on the stream (repeatable)",
    )
    stream.add_argument(
        "--expected-refusal-count",
        type=int,
        default=None,
        help="Minimum number of distinct refusal decisions on the stream",
    )
    stream.add_argument(
        "--publish-failures",
        type=int,
        default=0,
        help="Observed evidence publish failure count (fails if non-zero)",
    )
    stream.add_argument(
        "--require-thresholds-loaded",
        action="store_true",
        help="Require a GOVERNANCE_THRESHOLDS_LOADED record",
    )
    stream.add_argument(
        "--require-settled",
        action="store_true",
        help="Require every CBF_COMMIT to be confirmed or rolled back",
    )

    provenance = verify.add_argument_group("provenance (all required)")
    provenance.add_argument("--provider-id", required=True)
    provenance.add_argument("--adapter-author-org", required=True)
    provenance.add_argument("--counterparty-org", required=True)
    provenance.add_argument("--adapter-version", required=True)
    provenance.add_argument("--adapter-commit", required=True)
    provenance.add_argument("--runner-org", required=True)
    provenance.add_argument("--runner-identity", required=True)
    verify.add_argument(
        "--output", type=Path, default=None, help="Write the JSON report here"
    )


def _verify(args: argparse.Namespace) -> int:
    if args.endpoint is not None:
        if not args.profile:
            raise ValueError("--endpoint requires --profile")
        mode = "endpoint"
        contract_profile = args.profile
    else:
        if args.profile is not None:
            raise ValueError("--profile is only valid with --endpoint")
        if args.trace:
            mode = "trace"
        elif args.stream:
            mode = "stream"
        else:
            mode = "jurisdiction"
        contract_profile = MODE_PROFILES[mode]
    adapter = AdapterUnderTest(
        provider_id=args.provider_id,
        adapter_author_org=args.adapter_author_org,
        counterparty_org=args.counterparty_org,
        adapter_version=args.adapter_version,
        adapter_commit=args.adapter_commit,
        contract_profile=contract_profile,
    )
    runner = RunnerProvenance(
        runner_org=args.runner_org,
        runner_identity=args.runner_identity,
        cage_conformance_version=__version__,
        timestamp_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    provenance = build_provenance(adapter, runner)
    if args.endpoint is not None:
        api_key = _read_optional_secret(
            args.api_key_file, (API_KEY_ENV_VAR, LEGACY_API_KEY_ENV_VAR)
        )
        gcp_id_token = _read_optional_secret(
            args.gcp_id_token_file, (GCP_ID_TOKEN_ENV_VAR, LEGACY_GCP_ID_TOKEN_ENV_VAR)
        )
        assert isinstance(args.profile, str)
        report = verify_endpoint(
            args.endpoint,
            profile=args.profile,
            provenance=provenance,
            api_key=api_key,
            gcp_id_token=gcp_id_token,
            timeout_s=args.timeout,
        )
    elif args.trace:
        events, inputs = _read(args.trace, iter_trace_events)
        report = verify_trace(events, provenance=provenance, inputs=inputs)
    elif args.stream:
        records, inputs = _read(args.stream, iter_stream_records)
        report = verify_stream(
            records,
            provenance=provenance,
            inputs=inputs,
            expected_thresholds_digest=args.expected_thresholds_digest,
            expected_refusal_hashes=args.expected_refusal_hash,
            expected_refusal_count=args.expected_refusal_count,
            publish_failures=args.publish_failures,
            require_thresholds_loaded=args.require_thresholds_loaded,
            require_settled=args.require_settled,
        )
    else:
        assert args.jurisdiction is not None
        raw_bytes, digest = _read_single_bytes(args.jurisdiction)
        source_label = (
            "<stdin>" if str(args.jurisdiction) == "-" else str(args.jurisdiction)
        )
        bundle = parse_jurisdiction_bundle(raw_bytes, source_label)
        report = verify_jurisdiction(bundle, provenance=provenance, inputs=(digest,))
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
    _print(report)
    return 0 if report.conformant else 1


def _print(report: ConformanceReport) -> None:
    prov = report.provenance
    subject = prov.adapter_under_test
    status = "CONFORMANT" if report.conformant else "NOT CONFORMANT"
    print(f"cage-conformance {report.mode}: {status}")
    for item in report.inputs:
        print(f"  input:    {item.name} sha256:{item.sha256}")
    print(f"  checked:  {report.checked}")
    print(
        f"  subject:  {subject.provider_id} @ {subject.adapter_commit} "
        f"(author {subject.adapter_author_org}, counterparty {subject.counterparty_org})"
    )
    print(f"  runner:   {prov.runner.runner_identity} ({prov.runner.runner_org})")
    print(f"  posture:  {prov.verification_posture.value}")
    print(f"  digest:   {report.digest()}")
    for assertion in report.assertions:
        mark = "PASS" if assertion.passed else "FAIL"
        print(f"  [{mark}] {assertion.assertion_id}: {assertion.title}")
        if not assertion.passed and assertion.detail:
            print(f"         {assertion.detail}")


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_token(token_file: Path | None) -> str:
    """The OIDC token, from a file or the environment, never from argv."""
    if token_file is not None:
        token = token_file.read_text(encoding="utf-8").strip()
    else:
        token = os.environ.get(OIDC_ENV_VAR, "").strip()
    if not token:
        raise AttestationError(
            f"no OIDC token: pass --token-file or set {OIDC_ENV_VAR}"
        )
    return token


def _audience(args: argparse.Namespace) -> int:
    print(audience_for(validate_report(_load_json(args.report))))
    return 0


def _attest(args: argparse.Namespace) -> int:
    report = validate_report(_load_json(args.report))
    attested = attest(
        report, _read_token(args.token_file), resolve=fetch_key_set, now=time.time()
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(attested.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    identity = attested.identity
    print(f"attested by {identity.principal} ({identity.iss})")
    print(f"  report:   {report.digest()}")
    print(f"  notice:   {ATTESTED_NOTICE}")
    return 0


def _verify_report(args: argparse.Namespace) -> int:
    raw = _load_json(args.report)
    if not is_attested(raw):
        report = validate_report(raw)
        print(
            f"valid report (unattested): mode={report.mode} "
            f"conformant={report.conformant} "
            f"posture={report.provenance.verification_posture.value} "
            f"digest={report.digest()}"
        )
        return 0
    if args.parties:
        parties, pins = parse_parties(_load_json(args.parties)), args.parties.name
    else:
        parties, pins = default_parties(), "package-defaults"
    attested = validate_attested_report(raw, resolve=fetch_key_set, now=time.time())
    report = attested.report
    posture = attested_posture(
        attested.identity.principal,
        report.provenance.adapter_under_test.contract_profile,
        parties,
    )
    print(
        f"valid attested report: mode={report.mode} conformant={report.conformant} "
        f"posture={posture.value} attested_by={attested.identity.principal} "
        f"pins={pins} digest={report.digest()}"
    )
    return 0


def _diagnose_receipt(args: argparse.Namespace) -> int:
    return run_diagnose_receipt(args.receipt, as_json=args.as_json)


#: Artifact input flag and the signing key its documents were produced under.
_AUDIT_ARTIFACT_INPUTS: tuple[tuple[str, str], ...] = (
    ("evidence", COMPLIANCE_EVIDENCE_KEY),
    ("seals", GATEWAY_SEAL_KEY),
    ("snapshots", RECONCILER_SNAPSHOT_KEY),
)


def _add_audit_corroboration_parser(subparsers: argparse._SubParsersAction) -> None:
    corroborate = subparsers.add_parser(
        "verify-audit-corroboration",
        help=(
            "Corroborate HSM-signed CAGE artifacts against exported Cloud KMS "
            "AsymmetricSign and Admin Activity audit logs (AS-6)"
        ),
        allow_abbrev=False,
    )
    corroborate.add_argument(
        "--audit-logs",
        nargs="+",
        type=Path,
        required=True,
        metavar="FILE",
        help="Exported Cloud Audit Log entries as JSON or JSON Lines ('-' reads stdin)",
    )
    corroborate.add_argument(
        "--evidence",
        nargs="+",
        type=Path,
        default=[],
        metavar="FILE",
        help="cage-evidence-batch/1 or cage-evidence-batch/2 attestations (compliance-evidence key)",
    )
    corroborate.add_argument(
        "--seals",
        nargs="+",
        type=Path,
        default=[],
        metavar="FILE",
        help="Routing seals and governance decision records (gateway-seal key)",
    )
    corroborate.add_argument(
        "--snapshots",
        nargs="+",
        type=Path,
        default=[],
        metavar="FILE",
        help="Ground-truth snapshots and discrepancy fences (reconciler-snapshot key)",
    )
    corroborate.add_argument(
        "--project-id",
        default=None,
        help="Pin each key's caller to its exact workload service account here",
    )
    corroborate.add_argument(
        "--expected-caller",
        action="append",
        default=[],
        metavar="KEY=PRINCIPAL",
        help="Override one signing key's expected caller (repeatable)",
    )
    corroborate.add_argument(
        "--trusted-deployer",
        action="append",
        default=[],
        metavar="PRINCIPAL",
        help="Principal allowed to mutate the control plane (repeatable)",
    )
    corroborate.add_argument(
        "--key-family",
        action="append",
        choices=sorted(KNOWN_SIGNING_KEYS),
        default=[],
        help=(
            "Corroborate this key family in both directions (repeatable; "
            "default: the families whose artifacts are supplied)"
        ),
    )
    corroborate.add_argument(
        "--max-skew-seconds",
        type=float,
        default=DEFAULT_MAX_CLOCK_SKEW_SECONDS,
        help=(
            "Maximum artifact-to-AsymmetricSign timestamp skew "
            f"(default: {DEFAULT_MAX_CLOCK_SKEW_SECONDS:g}s)"
        ),
    )
    corroborate.add_argument(
        "--output", type=Path, default=None, help="Write the JSON report here"
    )
    corroborate.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Print the JSON report instead of the summary",
    )


def _read_documents(paths: Sequence[Path]) -> list[dict[str, Any]]:
    documents: list[dict[str, Any]] = []
    for path in paths:
        if str(path) == "-":
            documents.extend(parse_json_documents(sys.stdin.read(), "<stdin>"))
        else:
            documents.extend(
                parse_json_documents(path.read_text(encoding="utf-8"), str(path))
            )
    return documents


def _verify_audit_corroboration(args: argparse.Namespace) -> int:
    artifacts: list[SignedArtifactRef] = []
    supplied_families: set[str] = set()
    for attribute, key_family in _AUDIT_ARTIFACT_INPUTS:
        paths = getattr(args, attribute)
        if paths:
            supplied_families.add(key_family)
            artifacts.extend(
                extract_signed_artifacts(_read_documents(paths), key_family)
            )

    callers = (
        expected_key_callers_for_project(args.project_id) if args.project_id else {}
    )
    for spec in args.expected_caller:
        key_family, separator, principal = spec.partition("=")
        if (
            not separator
            or key_family.strip() not in KNOWN_SIGNING_KEYS
            or not principal.strip()
        ):
            raise ValueError(
                f"invalid --expected-caller {spec!r}; expected KEY=PRINCIPAL with "
                f"KEY in {sorted(KNOWN_SIGNING_KEYS)}"
            )
        callers[key_family.strip()] = principal.strip()

    report = verify_audit_corroboration(
        _read_documents(args.audit_logs),
        signed_artifacts=artifacts,
        expected_key_callers=callers,
        trusted_deployer_principals=args.trusted_deployer,
        corroborated_key_families=set(args.key_family) or supplied_families,
        max_skew_seconds=args.max_skew_seconds,
    )
    report_json = json.dumps(report.to_dict(), indent=2)
    if args.output is not None:
        args.output.write_text(report_json + "\n", encoding="utf-8")
    if args.as_json:
        print(report_json)
    else:
        print("\n".join(report.summary_lines("cage-conformance audit corroboration")))
    return 0 if report.corroborated else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cage-conformance",
        description="Verify CAGE governance traces and evidence streams",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    _add_verify_parser(subparsers)

    audience_parser = subparsers.add_parser(
        "audience",
        help="Print the audience an OIDC token needs to attest a report",
        allow_abbrev=False,
    )
    audience_parser.add_argument("report", type=Path)

    attest_parser = subparsers.add_parser(
        "attest", help="Bind a verified OIDC token to a report", allow_abbrev=False
    )
    attest_parser.add_argument("report", type=Path)
    attest_parser.add_argument("--output", type=Path, required=True)
    attest_parser.add_argument(
        "--token-file",
        type=Path,
        default=None,
        help=f"File holding the OIDC token (default: ${OIDC_ENV_VAR})",
    )

    report_parser = subparsers.add_parser(
        "verify-report",
        help="Check a report's integrity and derived posture",
        allow_abbrev=False,
    )
    report_parser.add_argument("report", type=Path)
    report_parser.add_argument(
        "--parties",
        type=Path,
        default=None,
        help="Your party pins for attested reports (default: the package's)",
    )

    diagnose_parser = subparsers.add_parser(
        "diagnose-receipt",
        help=(
            "Compare CAGE verify_partner_receipt() preimage and field requirements "
            "against actuator_01 partner receipt signing scheme"
        ),
        allow_abbrev=False,
    )
    add_diagnose_receipt_arguments(diagnose_parser)
    _add_audit_corroboration_parser(subparsers)

    args = parser.parse_args(argv)
    commands = {
        "verify": _verify,
        "audience": _audience,
        "attest": _attest,
        "verify-report": _verify_report,
        "diagnose-receipt": _diagnose_receipt,
        "verify-audit-corroboration": _verify_audit_corroboration,
    }
    try:
        return commands[args.command](args)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        # ReportError, AttestationError and JSONDecodeError are ValueErrors.
        if isinstance(exc, UnpinnedPartyError):
            kind = "no verified posture"
        elif isinstance(exc, ReportError):
            kind = "invalid report"
        else:
            kind = "error"
        print(f"{kind}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
