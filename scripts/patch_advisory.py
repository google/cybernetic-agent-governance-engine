#!/usr/bin/env python3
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

"""Guarded GitHub Security Advisory PATCH helper with credits-reset protection.

Why this script exists (``SECURITY.md`` Steps 2 & 5):

1. GitHub's repository security advisory ``PATCH`` endpoint resets an
   ``accepted`` reporter credit back to ``pending`` whenever a ``credits`` field
   is included again in the ``PATCH`` body. This script fetches the live
   advisory first and **refuses ``credits`` in any ``PATCH`` payload once any
   credit record already exists**.
2. Every ``PATCH`` payload is checked against an explicit field allowlist and
   validated (severity, CWE format, CVSS vector prefix, ``ecosystem="other"``
   vulnerability entries, and absence of ``<!--`` HTML comment placeholders
   when publishing).
3. Supports ``--dry-run`` before executing ``PATCH``, and asserts a ``GET``
   read-back after ``PATCH`` confirming requested fields landed and existing
   ``credits_detailed`` states remained intact.

Usage example::

    GH_TOKEN="$(gh auth token)" uv run python scripts/patch_advisory.py \\
        GHSA-xxxx-xxxx-xxxx --state published --dry-run
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_REPO = "google/cybernetic-agent-governance-engine"
_GHSA_RE = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_VALID_STATES = frozenset({"draft", "published"})

ALLOWED_PATCH_FIELDS = frozenset(
    {
        "summary",
        "description",
        "severity",
        "cvss_vector_string",
        "cwe_ids",
        "vulnerabilities",
        "state",
        "credits",
    }
)


class AdvisoryPatchError(RuntimeError):
    """Raised when an advisory PATCH fails validation, credit-safety, or read-back."""


def _validate_target(repo: str, ghsa_id: str) -> str:
    if not _REPO_SLUG_RE.fullmatch(repo):
        raise AdvisoryPatchError(f"Invalid GitHub repository slug {repo!r}")
    if not _GHSA_RE.fullmatch(ghsa_id):
        raise AdvisoryPatchError(f"Invalid GHSA identifier {ghsa_id!r}")
    return f"/repos/{repo}/security-advisories/{ghsa_id}"


def _resolve_token(*, required: bool) -> str:
    token = (
        os.environ.get("GH_TOKEN", "").strip()
        or os.environ.get("GITHUB_TOKEN", "").strip()
    )
    if required and not token:
        raise AdvisoryPatchError(
            "GH_TOKEN or GITHUB_TOKEN environment variable is required"
        )
    return token


def _api_request(
    method: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    token: str = "",
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    if not path.startswith("/repos/"):
        raise AdvisoryPatchError(f"Refusing unexpected GitHub API path {path!r}")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "cage-patch-advisory",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    body_bytes: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
        body_bytes = json.dumps(dict(payload)).encode("utf-8")

    conn = http.client.HTTPSConnection("api.github.com", timeout=timeout_s)
    try:
        conn.request(method, path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw_body = resp.read().decode("utf-8", errors="replace")
        status_code = resp.status
    except OSError as exc:
        raise AdvisoryPatchError(
            f"Failed to reach GitHub Security Advisories API ({method} {path}): {exc}"
        ) from exc
    finally:
        conn.close()

    if status_code >= 400:
        hint = (
            " (hint: set GH_TOKEN or GITHUB_TOKEN; draft advisories return 404 unauthenticated)"
            if status_code == 404 and not token
            else ""
        )
        raise AdvisoryPatchError(
            f"GitHub Security Advisories API returned HTTP {status_code} on "
            f"{method} {path}: {raw_body[:300]}{hint}"
        )

    try:
        parsed: Any = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise AdvisoryPatchError(
            f"Malformed JSON from GitHub API on {method} {path}"
        ) from exc
    if not isinstance(parsed, dict):
        raise AdvisoryPatchError(
            f"Expected JSON object from GitHub API on {method} {path}"
        )
    return parsed


def extract_credit_records(
    advisory: Mapping[str, Any],
) -> tuple[tuple[str, str, str], ...]:
    """Return ordered ``(login, type, state)`` tuples from ``credits_detailed``."""
    raw = advisory.get("credits_detailed")
    if not isinstance(raw, list):
        return ()
    records: list[tuple[str, str, str]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        user = item.get("user")
        login = (
            str(user.get("login") or "").strip()
            if isinstance(user, Mapping)
            else str(item.get("login") or "").strip()
        )
        credit_type = str(item.get("type") or "").strip().lower()
        credit_state = str(item.get("state") or "").strip().lower()
        records.append((login, credit_type, credit_state))
    return tuple(sorted(records))


def _validate_vulnerabilities(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise AdvisoryPatchError("'vulnerabilities' must be a non-empty list")
    validated: list[dict[str, Any]] = []
    for idx, entry in enumerate(value):
        if not isinstance(entry, Mapping):
            raise AdvisoryPatchError(f"vulnerabilities[{idx}] must be an object")
        pkg = entry.get("package")
        if not isinstance(pkg, Mapping):
            raise AdvisoryPatchError(
                f"vulnerabilities[{idx}].package must be an object"
            )
        ecosystem = str(pkg.get("ecosystem") or "").strip()
        name = str(pkg.get("name") or "").strip()
        if ecosystem != "other" or not name:
            raise AdvisoryPatchError(
                f"vulnerabilities[{idx}].package must set ecosystem='other' and non-empty name "
                f"(got ecosystem={ecosystem!r}, name={name!r})"
            )
        vuln_range = entry.get("vulnerable_version_range")
        if not isinstance(vuln_range, str) or not vuln_range.strip():
            raise AdvisoryPatchError(
                f"vulnerabilities[{idx}].vulnerable_version_range must be a non-empty string"
            )
        patched_versions = entry.get("patched_versions")
        if patched_versions is not None and (
            not isinstance(patched_versions, str) or not patched_versions.strip()
        ):
            raise AdvisoryPatchError(
                f"vulnerabilities[{idx}].patched_versions must be null or a non-empty string"
            )
        item_out: dict[str, Any] = {
            "package": {"ecosystem": "other", "name": name},
            "vulnerable_version_range": vuln_range.strip(),
            "patched_versions": (
                patched_versions.strip() if isinstance(patched_versions, str) else None
            ),
        }
        if "vulnerable_functions" in entry:
            item_out["vulnerable_functions"] = entry["vulnerable_functions"]
        validated.append(item_out)
    return validated


def validate_patch_payload(
    payload: Mapping[str, Any],
    current_advisory: Mapping[str, Any],
    *,
    allow_initial_credits: bool = False,
) -> dict[str, Any]:
    """Validate an advisory PATCH payload against allowlist and credits safety."""
    if not isinstance(payload, Mapping) or not payload:
        raise AdvisoryPatchError("PATCH payload must be a non-empty JSON object")

    unknown = sorted(set(payload.keys()) - ALLOWED_PATCH_FIELDS)
    if unknown:
        raise AdvisoryPatchError(
            f"Unsupported advisory PATCH field(s): {', '.join(unknown)}"
        )

    out: dict[str, Any] = {}
    current_state = str(current_advisory.get("state") or "").strip().lower()
    target_state = (
        str(payload["state"]).strip().lower() if "state" in payload else current_state
    )

    if "credits" in payload:
        existing_detailed = extract_credit_records(current_advisory)
        existing_raw_credits = current_advisory.get("credits")
        if existing_detailed or (
            isinstance(existing_raw_credits, list) and len(existing_raw_credits) > 0
        ):
            raise AdvisoryPatchError(
                "Refusing 'credits' in PATCH: advisory already has reporter credit(s) "
                f"({existing_detailed or existing_raw_credits}); re-sending 'credits' "
                "can reset accepted credit state back to 'pending'"
            )
        if not allow_initial_credits:
            raise AdvisoryPatchError(
                "Refusing 'credits' in PATCH without --allow-initial-credits"
            )
        raw_credits = payload["credits"]
        if not isinstance(raw_credits, list) or not raw_credits:
            raise AdvisoryPatchError("'credits' must be a non-empty list")
        cleaned_credits: list[dict[str, str]] = []
        for idx, item in enumerate(raw_credits):
            if not isinstance(item, Mapping):
                raise AdvisoryPatchError(f"credits[{idx}] must be an object")
            login = str(item.get("login") or "").strip()
            ctype = str(item.get("type") or "").strip().lower()
            if not login or not ctype:
                raise AdvisoryPatchError(
                    f"credits[{idx}] must specify non-empty 'login' and 'type'"
                )
            cleaned_credits.append({"login": login, "type": ctype})
        out["credits"] = cleaned_credits

    if "state" in payload:
        state = str(payload["state"]).strip().lower()
        if state not in _VALID_STATES:
            raise AdvisoryPatchError(
                f"Invalid state {payload['state']!r}; expected one of {sorted(_VALID_STATES)}"
            )
        if current_state == "published" and state == "draft":
            raise AdvisoryPatchError(
                "Refusing to transition an already-published advisory back to draft"
            )
        out["state"] = state

    if "summary" in payload:
        summary = payload["summary"]
        if not isinstance(summary, str) or not summary.strip():
            raise AdvisoryPatchError("'summary' must be a non-empty string")
        out["summary"] = summary.strip()

    if "description" in payload:
        desc = payload["description"]
        if not isinstance(desc, str) or not desc.strip():
            raise AdvisoryPatchError("'description' must be a non-empty string")
        if target_state == "published" and "<!--" in desc:
            raise AdvisoryPatchError(
                "Refusing 'description' containing HTML template comments ('<!--') on published advisory"
            )
        out["description"] = desc

    if "severity" in payload and "cvss_vector_string" in payload:
        raise AdvisoryPatchError(
            "Cannot set both 'severity' and 'cvss_vector_string' "
            "(GitHub derives severity from CVSS)"
        )

    if "severity" in payload:
        sev = str(payload["severity"]).strip().lower()
        if sev not in _VALID_SEVERITIES:
            raise AdvisoryPatchError(
                f"Invalid severity {payload['severity']!r}; expected one of {sorted(_VALID_SEVERITIES)}"
            )
        out["severity"] = sev

    if "cvss_vector_string" in payload:
        vec = payload["cvss_vector_string"]
        if not isinstance(vec, str) or not (
            vec.startswith("CVSS:3.") or vec.startswith("CVSS:4.")
        ):
            raise AdvisoryPatchError(
                f"Invalid cvss_vector_string {vec!r}; expected 'CVSS:3.*' or 'CVSS:4.*'"
            )
        out["cvss_vector_string"] = vec.strip()

    if "cwe_ids" in payload:
        cwes = payload["cwe_ids"]
        if not isinstance(cwes, list) or any(
            not isinstance(c, str) or not _CWE_RE.fullmatch(c.strip()) for c in cwes
        ):
            raise AdvisoryPatchError(
                "'cwe_ids' must be a list of 'CWE-<digits>' identifiers"
            )
        out["cwe_ids"] = [c.strip() for c in cwes]

    if "vulnerabilities" in payload:
        out["vulnerabilities"] = _validate_vulnerabilities(payload["vulnerabilities"])

    return out


def _extract_readback_cwes(advisory: Mapping[str, Any]) -> list[str]:
    raw_cwes = advisory.get("cwes")
    if isinstance(raw_cwes, list):
        return sorted(
            str(entry.get("cwe_id") or "").strip()
            for entry in raw_cwes
            if isinstance(entry, Mapping) and entry.get("cwe_id")
        )
    return []


def _extract_readback_cvss(advisory: Mapping[str, Any]) -> str:
    sevs = advisory.get("cvss_severities")
    if isinstance(sevs, Mapping):
        for ver_key in ("cvss_v3", "cvss_v4"):
            sub = sevs.get(ver_key)
            if isinstance(sub, Mapping) and sub.get("vector_string"):
                return str(sub["vector_string"]).strip()
    cvss = advisory.get("cvss")
    if isinstance(cvss, Mapping) and cvss.get("vector_string"):
        return str(cvss["vector_string"]).strip()
    return ""


def verify_patch_readback(
    payload: Mapping[str, Any],
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> None:
    """Assert GET read-back matches patched fields and preserves existing credits."""
    before_credits = extract_credit_records(before)
    after_credits = extract_credit_records(after)
    if "credits" not in payload and after_credits != before_credits:
        raise AdvisoryPatchError(
            "Credit read-back mismatch after PATCH without 'credits' field: "
            f"before={before_credits}, after={after_credits}"
        )
    for login, ctype, bstate in before_credits:
        if bstate == "accepted" and (login, ctype, "accepted") not in after_credits:
            raise AdvisoryPatchError(
                f"Accepted credit for {login!r} ({ctype}) was downgraded or dropped: {after_credits}"
            )

    for scalar_key in ("state", "severity", "summary", "description"):
        if scalar_key in payload:
            expected = payload[scalar_key]
            actual = after.get(scalar_key)
            if scalar_key in {"state", "severity"}:
                actual = str(actual or "").strip().lower()
            if actual != expected:
                raise AdvisoryPatchError(
                    f"Read-back mismatch on {scalar_key!r}: expected {expected!r}, got {actual!r}"
                )

    if "cvss_vector_string" in payload:
        actual_vec = _extract_readback_cvss(after)
        if actual_vec != payload["cvss_vector_string"]:
            raise AdvisoryPatchError(
                "Read-back mismatch on 'cvss_vector_string': "
                f"expected {payload['cvss_vector_string']!r}, got {actual_vec!r}"
            )

    if "cwe_ids" in payload:
        expected_cwes = sorted(payload["cwe_ids"])
        actual_cwes = _extract_readback_cwes(after)
        if actual_cwes != expected_cwes:
            raise AdvisoryPatchError(
                f"Read-back mismatch on 'cwe_ids': expected {expected_cwes}, got {actual_cwes}"
            )

    if "vulnerabilities" in payload:
        expected_vulns = payload["vulnerabilities"]
        actual_vulns = after.get("vulnerabilities")
        if not isinstance(actual_vulns, list) or len(actual_vulns) != len(
            expected_vulns
        ):
            raise AdvisoryPatchError(
                "Read-back mismatch on 'vulnerabilities' count: "
                f"expected {len(expected_vulns)}, got {actual_vulns!r}"
            )
        for idx, (exp_v, act_v) in enumerate(
            zip(expected_vulns, actual_vulns, strict=True)
        ):
            if not isinstance(act_v, Mapping):
                raise AdvisoryPatchError(
                    f"Read-back vulnerabilities[{idx}] is not an object"
                )
            exp_range = exp_v["vulnerable_version_range"]
            act_range = str(act_v.get("vulnerable_version_range") or "").strip()
            if act_range != exp_range:
                raise AdvisoryPatchError(
                    f"Read-back mismatch on vulnerabilities[{idx}].vulnerable_version_range: "
                    f"expected {exp_range!r}, got {act_range!r}"
                )
            exp_patched = exp_v.get("patched_versions") or ""
            act_patched = str(act_v.get("patched_versions") or "").strip()
            if act_patched != exp_patched:
                raise AdvisoryPatchError(
                    f"Read-back mismatch on vulnerabilities[{idx}].patched_versions: "
                    f"expected {exp_patched!r}, got {act_patched!r}"
                )


def patch_advisory(
    ghsa_id: str,
    payload: Mapping[str, Any],
    *,
    repo: str = DEFAULT_REPO,
    dry_run: bool = False,
    allow_initial_credits: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Fetch current advisory, guard payload, optionally PATCH, and verify read-back."""
    path = _validate_target(repo, ghsa_id)
    token = _resolve_token(required=not dry_run)
    before = _api_request("GET", path, token=token, timeout_s=timeout_s)
    sanitized = validate_patch_payload(
        payload,
        before,
        allow_initial_credits=allow_initial_credits,
    )
    before_credits = extract_credit_records(before)

    if dry_run:
        return {
            "dry_run": True,
            "ghsa_id": ghsa_id,
            "repo": repo,
            "before_state": before.get("state"),
            "before_credits": [list(c) for c in before_credits],
            "payload": sanitized,
        }

    _api_request("PATCH", path, payload=sanitized, token=token, timeout_s=timeout_s)
    after = _api_request("GET", path, token=token, timeout_s=timeout_s)
    verify_patch_readback(sanitized, before, after)
    return {
        "dry_run": False,
        "ghsa_id": ghsa_id,
        "repo": repo,
        "before_state": before.get("state"),
        "after_state": after.get("state"),
        "before_credits": [list(c) for c in before_credits],
        "after_credits": [list(c) for c in extract_credit_records(after)],
        "payload": sanitized,
    }


def _build_payload_from_args(args: argparse.Namespace) -> dict[str, Any]:
    inline_used = any(
        [
            args.state is not None,
            args.severity is not None,
            args.summary is not None,
            args.description_file is not None,
            args.cvss_vector is not None,
            bool(args.cwe_id),
            args.vulnerable_range is not None,
            args.patched_versions is not None,
            args.clear_patched_versions,
        ]
    )
    if args.payload_file is not None:
        if inline_used:
            raise AdvisoryPatchError(
                "--payload-file cannot be combined with individual field flags"
            )
        raw = args.payload_file.read_text(encoding="utf-8")
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AdvisoryPatchError(
                f"Invalid JSON in {args.payload_file}: {exc}"
            ) from exc
        if not isinstance(loaded, dict):
            raise AdvisoryPatchError(f"{args.payload_file} must contain a JSON object")
        return loaded

    if not inline_used:
        raise AdvisoryPatchError(
            "Provide --payload-file or at least one field update flag"
        )

    payload: dict[str, Any] = {}
    if args.state is not None:
        payload["state"] = args.state
    if args.severity is not None:
        payload["severity"] = args.severity
    if args.summary is not None:
        payload["summary"] = args.summary
    if args.description_file is not None:
        payload["description"] = args.description_file.read_text(encoding="utf-8")
    if args.cvss_vector is not None:
        payload["cvss_vector_string"] = args.cvss_vector
    if args.cwe_id:
        payload["cwe_ids"] = list(args.cwe_id)

    if args.patched_versions is not None and args.clear_patched_versions:
        raise AdvisoryPatchError(
            "--patched-versions and --clear-patched-versions are mutually exclusive"
        )
    if (
        args.vulnerable_range is not None
        or args.patched_versions is not None
        or args.clear_patched_versions
    ):
        if args.vulnerable_range is None:
            raise AdvisoryPatchError(
                "--vulnerable-range is required when updating vulnerabilities"
            )
        payload["vulnerabilities"] = [
            {
                "package": {"ecosystem": "other", "name": args.package_name},
                "vulnerable_version_range": args.vulnerable_range,
                "patched_versions": (
                    None if args.clear_patched_versions else args.patched_versions
                ),
            }
        ]
    return payload


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Guarded GitHub Security Advisory PATCH helper with credits-reset protection "
            "and post-PATCH GET read-back verification."
        )
    )
    parser.add_argument(
        "ghsa_id", help="Target GHSA identifier (e.g. GHSA-xxxx-xxxx-xxxx)"
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help="owner/repo slug")
    parser.add_argument(
        "--payload-file",
        type=Path,
        default=None,
        help="Path to JSON file containing PATCH fields",
    )
    parser.add_argument("--state", choices=sorted(_VALID_STATES), default=None)
    parser.add_argument("--severity", choices=sorted(_VALID_SEVERITIES), default=None)
    parser.add_argument("--summary", default=None)
    parser.add_argument("--description-file", type=Path, default=None)
    parser.add_argument("--cvss-vector", default=None)
    parser.add_argument("--cwe-id", action="append", default=[])
    parser.add_argument("--package-name", default="cybernetic-agent-governance-engine")
    parser.add_argument("--vulnerable-range", default=None)
    parser.add_argument("--patched-versions", default=None)
    parser.add_argument("--clear-patched-versions", action="store_true")
    parser.add_argument(
        "--allow-initial-credits",
        action="store_true",
        help="Allow setting 'credits' only if credits_detailed is currently empty",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--timeout", type=float, default=15.0)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        payload = _build_payload_from_args(args)
        result = patch_advisory(
            args.ghsa_id,
            payload,
            repo=args.repo,
            dry_run=args.dry_run,
            allow_initial_credits=args.allow_initial_credits,
            timeout_s=args.timeout,
        )
    except AdvisoryPatchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
