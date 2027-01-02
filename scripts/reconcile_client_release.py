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

"""Scheduled ``cage-client`` release & GHCR ``:latest`` lag reconciler.

Pure Python 3.12 stdlib script (zero third-party imports) safe to execute in
minimal GitHub Actions jobs without installing PyPI dependencies.

Because ``publish-client-sdk.yml`` deliberately separates pushing immutable
``cage-client:<version>`` manifests (on ``client-v*`` tags) from promoting
``cage-client:latest`` (opt-in ``workflow_dispatch`` after consumers migrate off
breaking changes such as ``SDK-06``), ``:latest`` can lag behind the newest
released ``client-v*`` version. This reconciler prevents that lag from going
unnoticed silently:

1. **GitHub Release asset parity:** Verifies the GitHub Release for the latest
   ``client-v<X.Y.Z>`` tag exists and attaches both wheel and sdist artifacts.
2. **GHCR ``:<version>`` & ``:latest`` digest tracking:** Verifies
   ``ghcr.io/<repo>/cage-client:<version>`` and ``:latest`` both exist. When
   ``:latest`` points to an older manifest digest, identifies which released
   ``client-v*`` tag ``:latest`` matches, records the lag duration against the
   latest ``client-v*`` tag timestamp, and emits ``GHCR_CLIENT_LATEST_LAGGING``
   once the lag reaches ``--latest-grace-hours`` (default ``672`` = 28 days, aligning
   with multi-week breaking-release migration windows such as ``SDK-06``).
3. **Durable GitHub issue sink (``--sync-github-issue``):** Opens/updates a
   trusted-actor issue labeled ``client-release-drift`` with the exact
   promotion command when findings exist and closes it once ``:latest`` is
   promoted (or when all checks pass).

Exit codes:
  - ``0``: release assets present and ``:latest`` aligned (or within grace window).
  - ``1``: missing release/GHCR artifact or ``:latest`` lag >= grace threshold.
  - ``2``: git, API, or operational failure (fail-closed).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

DEFAULT_REPO = "google/cybernetic-agent-governance-engine"
DEFAULT_LATEST_GRACE_HOURS = 672.0
DEFAULT_ISSUE_LABEL = "client-release-drift"
DEFAULT_ISSUE_LABEL_COLOR = "d93f0b"
DEFAULT_ISSUE_LABEL_DESCRIPTION = (
    "Durable client-v* GitHub Release and GHCR :latest lag status"
)
CLIENT_TAG_PREFIX = "client-v"
GITHUB_API_HOST = "api.github.com"
GHCR_HOST = "ghcr.io"
ALLOWED_HTTPS_HOSTS: frozenset[str] = frozenset({GITHUB_API_HOST, GHCR_HOST})
HTTP_TIMEOUT_SECONDS = 30.0
GIT_TIMEOUT_SECONDS = 20.0
MAX_TAG_SCAN_FOR_LATEST_MATCH = 10

# Recorded immutable GHCR manifest digests for released client-v* tags.
# Catches out-of-band overwrites on any published version tag or `:latest`
# resolving to a known version with an unexpected digest (including pre-POAM-2026-322
# releases prior to build-provenance attestation enforcement from 0.8.0 onward):
# - client-v0.7.0: commit 62f280e69a1ecc10ca88189d7803b2a0b30fab9a, run 50507562951
# - client-v0.7.2: commit 5a2727b414a3ebe666fac197dc3cc19ce5eec620, run 53335970182 (SLSA provenance attested)
EXPECTED_RELEASE_DIGESTS: Mapping[str, str] = MappingProxyType(
    {
        "client-v0.2.0": "sha256:1cff4ec87833f1d51f20399fad23a6830c2ca6a0973b4fc18be2cd9df7f15554",
        "client-v0.3.0": "sha256:5e1157f8d2bc6e1964a869e4ccffd199e98ffac5184b2ef8f2969c571d41c778",
        "client-v0.4.0": "sha256:124240a586bd6c4ca28a9c0563001c4d31c1684c19c1f060bf93c594d3647f0c",
        "client-v0.5.0": "sha256:50f72e658945fee2e4686f4d88c3831d1e4f04976f1f9847addb0ab85c59ea29",
        "client-v0.6.0": "sha256:cfd40e97793900001e2ae87986d8888515f7a69d58fb0ace56d83916d57feaea",
        "client-v0.7.0": "sha256:deee53e2f1064c5a7d293dd615291936c55b6fb9d6ad2da9f8a2dc6f353249fa",
        "client-v0.7.2": "sha256:6dfd9be84a4284dcd853ca019f150bc7abdad7fe38d62bde7c8e1f38eefa9d8f",
    }
)

# client-v0.1.0 predates GHCR packaging (HTTP 404); every client-v0.2.0+
# release publishes a GHCR manifest and must appear in EXPECTED_RELEASE_DIGESTS
# once marked status = "published" in packages/cage-client/pyproject.toml.
PRE_GHCR_CLIENT_TAGS: frozenset[str] = frozenset({"client-v0.1.0"})

# Immutable client-v* tags whose publish-client-sdk workflow failed before pushing
# any GHCR image or GitHub Release (cross-package sync race on simultaneous tag push;
# tag ruleset 25965917 forbids deletion, zero artifacts published, superseded):
# - client-v0.7.1: commit 8069b05b63a74b35029ba49b4b525483410818fe, run 53331962714
UNPUBLISHED_SUPERSEDED_CLIENT_TAGS: frozenset[str] = frozenset({"client-v0.7.1"})

TRUSTED_ISSUE_BOT_LOGINS: frozenset[str] = frozenset({"github-actions[bot]"})
TRUSTED_ISSUE_ASSOCIATIONS: frozenset[str] = frozenset(
    {"OWNER", "MEMBER", "COLLABORATOR"}
)

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


class ClientReconcilerOperationalError(RuntimeError):
    """Raised on git, API, or configuration error (exit code 2)."""


@dataclass(frozen=True)
class DriftFinding:
    """A single release artifact or GHCR ``:latest`` lag finding."""

    code: str
    detail: str


@dataclass(frozen=True)
class HttpResult:
    """Minimal HTTP response returned by ``HttpClient``."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


HttpClient = Callable[[str, str, Mapping[str, str], bytes | None], HttpResult]
GitRunner = Callable[[Sequence[str]], str]


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.fullmatch(version.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in ALLOWED_HTTPS_HOSTS:
        raise ClientReconcilerOperationalError(
            f"Refusing non-allowlisted URL {url!r}; allowed hosts={sorted(ALLOWED_HTTPS_HOSTS)}"
        )
    return url


def _default_http_client(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None = None,
) -> HttpResult:
    _validate_https_url(url)
    req = urllib.request.Request(
        url=url,
        data=body,
        headers=dict(headers),
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(  # nosec B310  # https:// and host allowlist validated in _validate_https_url
            req, timeout=HTTP_TIMEOUT_SECONDS
        ) as resp:
            norm_headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResult(
                status_code=int(resp.status),
                headers=norm_headers,
                body=resp.read(),
            )
    except urllib.error.HTTPError as exc:
        err_body = exc.read() if exc.fp is not None else b""
        norm_headers = (
            {k.lower(): v for k, v in exc.headers.items()}
            if exc.headers is not None
            else {}
        )
        return HttpResult(
            status_code=int(exc.code),
            headers=norm_headers,
            body=err_body,
        )
    except (OSError, urllib.error.URLError) as exc:
        raise ClientReconcilerOperationalError(
            f"HTTP {method} {url} failed: {exc}"
        ) from exc


def _make_git_runner(repo_root: Path) -> GitRunner:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise ClientReconcilerOperationalError("git executable not found on PATH")

    def _run(args: Sequence[str]) -> str:
        try:
            proc = subprocess.run(  # noqa: S603 - fixed git executable and argv
                [git_bin, *args],
                cwd=repo_root,
                capture_output=True,
                text=True,
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ClientReconcilerOperationalError(
                f"git {' '.join(args)} failed: {exc}"
            ) from exc
        if proc.returncode != 0:
            raise ClientReconcilerOperationalError(
                f"git {' '.join(args)} exited {proc.returncode}: {proc.stderr.strip()}"
            )
        return proc.stdout

    return _run


def select_latest_client_tag(
    tags: Sequence[str],
) -> tuple[str, tuple[int, int, int], list[tuple[tuple[int, int, int], str]]]:
    """Return ``(latest_tag, semver_tuple, sorted_desc_candidates)`` for ``client-v*`` tags."""
    candidates: list[tuple[tuple[int, int, int], str]] = []
    for raw in tags:
        tag = raw.strip()
        if not tag.startswith(CLIENT_TAG_PREFIX):
            continue
        parsed = _parse_semver(tag.removeprefix(CLIENT_TAG_PREFIX))
        if parsed is not None:
            candidates.append((parsed, tag))
    if not candidates:
        raise ClientReconcilerOperationalError(
            f"No semver {CLIENT_TAG_PREFIX}* tags found in repository"
        )
    candidates.sort(reverse=True)
    best_semver, best_tag = candidates[0]
    return best_tag, best_semver, candidates


def client_tag_digest_parity_violations(
    tags: Sequence[str],
    *,
    expected_release_digests: Mapping[str, str] = EXPECTED_RELEASE_DIGESTS,
    exempt_tags: AbstractSet[str] = frozenset(),
    check_missing_tags_for_pins: bool = True,
) -> list[str]:
    """Return parity violations between released ``client-v*`` tags and pinned GHCR digests."""
    semver_tags = {
        raw.strip()
        for raw in tags
        if raw.strip().startswith(CLIENT_TAG_PREFIX)
        and _parse_semver(raw.strip().removeprefix(CLIENT_TAG_PREFIX)) is not None
    }
    errors: list[str] = []
    missing_pins = sorted(
        semver_tags
        - PRE_GHCR_CLIENT_TAGS
        - UNPUBLISHED_SUPERSEDED_CLIENT_TAGS
        - set(exempt_tags)
        - set(expected_release_digests)
    )
    for tag in missing_pins:
        errors.append(
            f"Published client tag {tag!r} missing from "
            "scripts/reconcile_client_release.py EXPECTED_RELEASE_DIGESTS "
            "(pin the published GHCR manifest sha256 when setting status = 'published')"
        )
    if check_missing_tags_for_pins:
        for pinned_tag in sorted(set(expected_release_digests) - semver_tags):
            errors.append(
                f"EXPECTED_RELEASE_DIGESTS entry {pinned_tag!r} has no matching git tag"
            )
    return errors


def get_tag_epoch(git_run: GitRunner, *, tag: str) -> int:
    """Return tagger/committer Unix timestamp for ``tag``."""
    raw = git_run(
        ["for-each-ref", "--format=%(creatordate:unix)", f"refs/tags/{tag}"]
    ).strip()
    if not raw:
        raw = git_run(["log", "-1", "--format=%ct", f"{tag}^{{commit}}"]).strip()
    try:
        return int(raw.splitlines()[0].strip())
    except (IndexError, ValueError) as exc:
        raise ClientReconcilerOperationalError(
            f"Unable to parse Unix timestamp for tag {tag!r}: {raw!r}"
        ) from exc


def _github_headers(token: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "cage-client-release-reconciler",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def check_client_release_assets(
    http_client: HttpClient,
    *,
    repo: str,
    tag: str,
    version: str,
    github_token: str | None,
) -> list[DriftFinding]:
    """Verify the GitHub Release for ``tag`` exists and attaches wheel + sdist."""
    url = f"https://{GITHUB_API_HOST}/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}"
    resp = http_client("GET", url, _github_headers(github_token), None)
    if resp.status_code == 404:
        return [
            DriftFinding(
                "MISSING_GITHUB_RELEASE",
                f"GitHub Release for tag {tag!r} does not exist",
            )
        ]
    if resp.status_code != 200:
        raise ClientReconcilerOperationalError(
            f"GitHub Release query for {tag!r} returned HTTP {resp.status_code}"
        )
    doc = resp.json()
    assets = doc.get("assets", []) if isinstance(doc, dict) else []
    names = {
        str(a.get("name", ""))
        for a in assets
        if isinstance(a, Mapping) and a.get("name")
    }
    expected_wheel = f"cage_client-{version}-py3-none-any.whl"
    expected_sdist = f"cage_client-{version}.tar.gz"
    missing = [name for name in (expected_wheel, expected_sdist) if name not in names]
    if missing:
        return [
            DriftFinding(
                "MISSING_RELEASE_ASSETS",
                f"GitHub Release {tag!r} is missing asset(s): {', '.join(missing)}",
            )
        ]
    return []


def _fetch_ghcr_pull_token(
    http_client: HttpClient,
    *,
    repo_lower: str,
    github_token: str | None,
) -> str:
    scope = urllib.parse.quote(f"repository:{repo_lower}/cage-client:pull", safe="")
    url = f"https://{GHCR_HOST}/token?service={GHCR_HOST}&scope={scope}"
    headers: dict[str, str] = {"Accept": "application/json"}
    if github_token:
        raw_basic = base64.b64encode(f"x-access-token:{github_token}".encode()).decode(
            "ascii"
        )
        headers["Authorization"] = f"Basic {raw_basic}"
    resp = http_client("GET", url, headers, None)
    if resp.status_code != 200:
        raise ClientReconcilerOperationalError(
            f"GHCR token exchange failed with HTTP {resp.status_code}"
        )
    payload = resp.json()
    token = payload.get("token") if isinstance(payload, Mapping) else None
    if not isinstance(token, str) or not token.strip():
        raise ClientReconcilerOperationalError("GHCR token response missing 'token'")
    return token.strip()


def _fetch_ghcr_manifest(
    http_client: HttpClient,
    *,
    repo_lower: str,
    reference: str,
    bearer_token: str,
) -> tuple[str, dict[str, Any]]:
    url = (
        f"https://{GHCR_HOST}/v2/{repo_lower}/cage-client/manifests/"
        f"{urllib.parse.quote(reference, safe=':')}"
    )
    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "Accept": _MANIFEST_ACCEPT,
    }
    resp = http_client("GET", url, headers, None)
    if resp.status_code == 404:
        raise KeyError(reference)
    if resp.status_code != 200:
        raise ClientReconcilerOperationalError(
            f"GHCR manifest GET {reference!r} returned HTTP {resp.status_code}"
        )
    digest = resp.headers.get("docker-content-digest") or (
        "sha256:" + hashlib.sha256(resp.body).hexdigest()
    )
    doc = resp.json()
    if not isinstance(doc, dict):
        raise ClientReconcilerOperationalError(
            f"GHCR manifest {reference!r} is not a JSON object"
        )
    return str(digest), doc


def _resolve_latest_matching_tag(
    http_client: HttpClient,
    *,
    repo_lower: str,
    bearer_token: str,
    latest_digest: str,
    prior_candidates: Sequence[tuple[tuple[int, int, int], str]],
    digest_cache: dict[str, str | None] | None = None,
) -> str | None:
    """Return the ``client-v*`` tag whose GHCR manifest digest equals ``latest_digest``."""
    cache = digest_cache if digest_cache is not None else {}
    for _, candidate_tag in prior_candidates[:MAX_TAG_SCAN_FOR_LATEST_MATCH]:
        if candidate_tag in cache:
            cand_digest = cache[candidate_tag]
        else:
            cand_version = candidate_tag.removeprefix(CLIENT_TAG_PREFIX)
            try:
                cand_digest, _ = _fetch_ghcr_manifest(
                    http_client,
                    repo_lower=repo_lower,
                    reference=cand_version,
                    bearer_token=bearer_token,
                )
            except KeyError:
                cand_digest = None
            cache[candidate_tag] = cand_digest
        if cand_digest is not None and cand_digest == latest_digest:
            return candidate_tag
    return None


def _check_expected_release_digests(
    http_client: HttpClient,
    *,
    repo_lower: str,
    bearer_token: str,
    latest_tag: str,
    known_tags: set[str],
    expected_release_digests: Mapping[str, str],
    digest_cache: dict[str, str | None],
) -> tuple[list[DriftFinding], int]:
    """Verify every pinned published tag present in ``known_tags`` against its expected digest."""
    findings: list[DriftFinding] = []
    checked = 0
    for pinned_tag, expected_digest in sorted(expected_release_digests.items()):
        if not expected_digest.startswith("sha256:") or len(expected_digest) <= 7:
            raise ClientReconcilerOperationalError(
                f"Invalid expected digest {expected_digest!r} for {pinned_tag!r}"
            )
        if pinned_tag not in known_tags:
            continue
        checked += 1
        pinned_version = pinned_tag.removeprefix(CLIENT_TAG_PREFIX)
        if pinned_tag in digest_cache:
            actual_digest = digest_cache[pinned_tag]
        else:
            try:
                actual_digest, _ = _fetch_ghcr_manifest(
                    http_client,
                    repo_lower=repo_lower,
                    reference=pinned_version,
                    bearer_token=bearer_token,
                )
            except KeyError:
                actual_digest = None
            digest_cache[pinned_tag] = actual_digest
        if actual_digest is None:
            if pinned_tag != latest_tag:
                findings.append(
                    DriftFinding(
                        "MISSING_PINNED_GHCR_VERSION_TAG",
                        f"Pinned GHCR image ghcr.io/{repo_lower}/cage-client:{pinned_version} "
                        f"({pinned_tag}) does not exist (expected {expected_digest})",
                    )
                )
            continue
        if actual_digest != expected_digest:
            findings.append(
                DriftFinding(
                    "GHCR_RELEASE_DIGEST_MISMATCH",
                    f"GHCR ghcr.io/{repo_lower}/cage-client:{pinned_version} ({pinned_tag}) "
                    f"has digest {actual_digest}, expected {expected_digest}",
                )
            )
    return findings, checked


def check_client_ghcr_state(
    http_client: HttpClient,
    *,
    repo: str,
    latest_tag: str,
    version: str,
    prior_candidates: Sequence[tuple[tuple[int, int, int], str]],
    lag_hours: float,
    latest_grace_hours: float,
    github_token: str | None,
    expected_release_digests: Mapping[str, str] | None = None,
) -> tuple[list[DriftFinding], dict[str, Any]]:
    """Verify ``cage-client:<version>`` exists, validate pinned digests, and surface ``:latest`` lag."""
    repo_lower = repo.lower()
    bearer = _fetch_ghcr_pull_token(
        http_client, repo_lower=repo_lower, github_token=github_token
    )
    findings: list[DriftFinding] = []
    meta: dict[str, Any] = {
        "latest_grace_hours": round(latest_grace_hours, 2),
        "lag_hours": round(lag_hours, 2),
    }
    effective_expected = (
        EXPECTED_RELEASE_DIGESTS
        if expected_release_digests is None
        else expected_release_digests
    )
    digest_cache: dict[str, str | None] = {}
    known_tags = {latest_tag} | {tag for _, tag in prior_candidates}

    try:
        version_digest, _ = _fetch_ghcr_manifest(
            http_client,
            repo_lower=repo_lower,
            reference=version,
            bearer_token=bearer,
        )
        meta["version_digest"] = version_digest
        digest_cache[latest_tag] = version_digest
    except KeyError:
        digest_cache[latest_tag] = None
        findings.append(
            DriftFinding(
                "MISSING_GHCR_VERSION_TAG",
                f"GHCR image ghcr.io/{repo_lower}/cage-client:{version} does not exist",
            )
        )
        digest_findings, checked_count = _check_expected_release_digests(
            http_client,
            repo_lower=repo_lower,
            bearer_token=bearer,
            latest_tag=latest_tag,
            known_tags=known_tags,
            expected_release_digests=effective_expected,
            digest_cache=digest_cache,
        )
        findings.extend(digest_findings)
        meta["expected_digests_checked"] = checked_count
        meta["expected_digests_verified"] = (
            not digest_findings and latest_tag not in effective_expected
        )
        meta["latest_status"] = "missing_version_tag"
        return findings, meta

    digest_findings, checked_count = _check_expected_release_digests(
        http_client,
        repo_lower=repo_lower,
        bearer_token=bearer,
        latest_tag=latest_tag,
        known_tags=known_tags,
        expected_release_digests=effective_expected,
        digest_cache=digest_cache,
    )
    findings.extend(digest_findings)
    meta["expected_digests_checked"] = checked_count

    try:
        latest_digest, _ = _fetch_ghcr_manifest(
            http_client,
            repo_lower=repo_lower,
            reference="latest",
            bearer_token=bearer,
        )
        meta["latest_digest"] = latest_digest
    except KeyError:
        findings.append(
            DriftFinding(
                "MISSING_GHCR_LATEST_TAG",
                f"GHCR image ghcr.io/{repo_lower}/cage-client:latest does not exist",
            )
        )
        meta["expected_digests_verified"] = not digest_findings
        meta["latest_status"] = "missing_latest_tag"
        return findings, meta

    latest_digest_failed = False
    if latest_digest == version_digest:
        meta["latest_status"] = "aligned"
        meta["latest_resolved_tag"] = latest_tag
        meta["lag_hours"] = 0.0
        if (
            latest_tag in effective_expected
            and latest_digest != effective_expected[latest_tag]
        ):
            latest_digest_failed = True
            findings.append(
                DriftFinding(
                    "GHCR_LATEST_DIGEST_MISMATCH",
                    f"GHCR ghcr.io/{repo_lower}/cage-client:latest resolved to "
                    f"{latest_tag} with digest {latest_digest}, expected "
                    f"{effective_expected[latest_tag]}",
                )
            )
        meta["expected_digests_verified"] = not (
            digest_findings or latest_digest_failed
        )
        return findings, meta

    matched_tag = _resolve_latest_matching_tag(
        http_client,
        repo_lower=repo_lower,
        bearer_token=bearer,
        latest_digest=latest_digest,
        prior_candidates=prior_candidates,
        digest_cache=digest_cache,
    )
    meta["latest_status"] = "lagging"
    meta["latest_resolved_tag"] = matched_tag or "<unmatched>"
    if matched_tag is None:
        latest_digest_failed = True
        findings.append(
            DriftFinding(
                "GHCR_CLIENT_LATEST_UNMATCHED",
                f"GHCR ghcr.io/{repo_lower}/cage-client:latest digest "
                f"{latest_digest} does not match any released {CLIENT_TAG_PREFIX}* tag manifest",
            )
        )
    elif (
        matched_tag in effective_expected
        and latest_digest != effective_expected[matched_tag]
    ):
        latest_digest_failed = True
        findings.append(
            DriftFinding(
                "GHCR_LATEST_DIGEST_MISMATCH",
                f"GHCR ghcr.io/{repo_lower}/cage-client:latest resolved to "
                f"{matched_tag} with digest {latest_digest}, expected "
                f"{effective_expected[matched_tag]}",
            )
        )
    meta["expected_digests_verified"] = not (digest_findings or latest_digest_failed)

    resolved_desc = (
        f"matches {matched_tag}" if matched_tag else "unmatched prior manifest"
    )
    promote_cmd = (
        "gh workflow run publish-client-sdk.yml "
        f"-f promote_client_latest=true -f client_latest_version={version}"
    )
    meta["promote_command"] = promote_cmd

    if lag_hours >= latest_grace_hours:
        findings.append(
            DriftFinding(
                "GHCR_CLIENT_LATEST_LAGGING",
                f"GHCR ghcr.io/{repo_lower}/cage-client:latest ({resolved_desc}, "
                f"digest {latest_digest}) lags latest published {latest_tag} "
                f"({version_digest}) by {lag_hours:.1f}h (>= {latest_grace_hours:.1f}h grace). "
                f"Promote once consumers migrate: `{promote_cmd}`",
            )
        )
    return findings, meta


def _find_trusted_issue(
    http_client: HttpClient,
    *,
    repo: str,
    label: str,
    github_token: str,
) -> dict[str, Any] | None:
    encoded_label = urllib.parse.quote(label, safe="")
    url = (
        f"https://{GITHUB_API_HOST}/repos/{repo}/issues"
        f"?labels={encoded_label}&state=all&sort=updated&direction=desc&per_page=100"
    )
    resp = http_client("GET", url, _github_headers(github_token), None)
    if resp.status_code != 200:
        raise ClientReconcilerOperationalError(
            f"Failed to list GitHub issues for label {label!r}: HTTP {resp.status_code}"
        )
    issues = resp.json()
    if not isinstance(issues, list):
        return None
    for issue in issues:
        if not isinstance(issue, Mapping) or "pull_request" in issue:
            continue
        user = issue.get("user")
        login = str(user.get("login", "")) if isinstance(user, Mapping) else ""
        assoc = str(issue.get("author_association", ""))
        if login in TRUSTED_ISSUE_BOT_LOGINS or assoc in TRUSTED_ISSUE_ASSOCIATIONS:
            return dict(issue)
    return None


def _ensure_label(
    http_client: HttpClient,
    *,
    repo: str,
    label: str,
    github_token: str,
) -> None:
    url = f"https://{GITHUB_API_HOST}/repos/{repo}/labels"
    payload = json.dumps(
        {
            "name": label,
            "color": DEFAULT_ISSUE_LABEL_COLOR,
            "description": DEFAULT_ISSUE_LABEL_DESCRIPTION,
        }
    ).encode("utf-8")
    resp = http_client(
        "POST",
        url,
        {**_github_headers(github_token), "Content-Type": "application/json"},
        payload,
    )
    if resp.status_code not in (201, 422):
        raise ClientReconcilerOperationalError(
            f"Failed to create label {label!r}: HTTP {resp.status_code}"
        )


def sync_github_issue(
    http_client: HttpClient,
    *,
    repo: str,
    label: str,
    github_token: str,
    status_report: Mapping[str, Any],
    findings: Sequence[DriftFinding],
) -> None:
    """Create/update the durable drift issue on violations, or close it on PASS."""
    _ensure_label(http_client, repo=repo, label=label, github_token=github_token)
    existing = _find_trusted_issue(
        http_client, repo=repo, label=label, github_token=github_token
    )
    checked_at = status_report["checked_at"]
    latest_tag = status_report["latest_tag"]
    status = "FAIL" if findings else "PASS"

    lines = [
        f"<!-- client-release-reconciler status={status} -->",
        f"**Status:** `{status}`  ",
        f"**Last Checked (UTC):** `{checked_at}`  ",
        f"**Latest Published Tag:** `{latest_tag}` (`{status_report['latest_tag_sha'][:12]}`)  ",
        f"**Published At (UTC):** `{status_report['latest_tag_utc']}`  ",
        "",
    ]
    if findings:
        lines.append("### Findings")
        lines.append("")
        lines.append("| Code | Detail |")
        lines.append("|---|---|")
        for f in findings:
            lines.append(f"| `{f.code}` | {f.detail} |")
        lines.append("")

    ghcr_meta = status_report.get("ghcr", {})
    if ghcr_meta:
        lines.append("### GHCR Metadata")
        lines.append("")
        for key, val in sorted(ghcr_meta.items()):
            lines.append(f"- `{key}`: `{val}`")

    body = "\n".join(lines)
    title = f"[Client SDK Release Drift] {latest_tag} / GHCR :latest stale"

    if existing is None:
        if not findings:
            return
        create_url = f"https://{GITHUB_API_HOST}/repos/{repo}/issues"
        payload = json.dumps({"title": title, "body": body, "labels": [label]}).encode(
            "utf-8"
        )
        resp = http_client(
            "POST",
            create_url,
            {**_github_headers(github_token), "Content-Type": "application/json"},
            payload,
        )
        if resp.status_code not in (200, 201):
            raise ClientReconcilerOperationalError(
                f"Failed to create drift issue: HTTP {resp.status_code}"
            )
        return

    issue_number = existing["number"]
    issue_state = existing.get("state")
    if not findings and issue_state == "closed":
        return

    patch_payload: dict[str, Any] = {"body": body}
    if findings:
        patch_payload["title"] = title
        patch_payload["state"] = "open"
    else:
        patch_payload["state"] = "closed"

    patch_url = f"https://{GITHUB_API_HOST}/repos/{repo}/issues/{issue_number}"
    resp = http_client(
        "PATCH",
        patch_url,
        {**_github_headers(github_token), "Content-Type": "application/json"},
        json.dumps(patch_payload).encode("utf-8"),
    )
    if resp.status_code != 200:
        raise ClientReconcilerOperationalError(
            f"Failed to update drift issue #{issue_number}: HTTP {resp.status_code}"
        )


def reconcile_client_release(
    *,
    repo_root: Path,
    repo: str = DEFAULT_REPO,
    latest_grace_hours: float = DEFAULT_LATEST_GRACE_HOURS,
    check_release: bool = True,
    check_ghcr: bool = True,
    github_token: str | None = None,
    now_epoch: int | None = None,
    git_run: GitRunner | None = None,
    http_client: HttpClient | None = None,
    expected_release_digests: Mapping[str, str] | None = None,
) -> tuple[list[DriftFinding], dict[str, Any]]:
    """Run ``client-v*`` GitHub Release and GHCR ``:latest`` lag checks."""
    if not _REPO_SLUG_RE.fullmatch(repo):
        raise ClientReconcilerOperationalError(f"Invalid repository slug {repo!r}")
    if latest_grace_hours < 0:
        raise ClientReconcilerOperationalError(
            f"latest_grace_hours must be >= 0, got {latest_grace_hours}"
        )

    effective_git = git_run or _make_git_runner(repo_root)
    effective_http = http_client or _default_http_client
    effective_now = (
        int(datetime.now(timezone.utc).timestamp())
        if now_epoch is None
        else int(now_epoch)
    )

    tags_raw = effective_git(["tag", "-l", f"{CLIENT_TAG_PREFIX}*"]).splitlines()
    latest_tag, _, candidates = select_latest_client_tag(tags_raw)
    version = latest_tag.removeprefix(CLIENT_TAG_PREFIX)
    tag_sha = effective_git(["rev-list", "-n", "1", latest_tag]).strip()
    if not tag_sha:
        raise ClientReconcilerOperationalError(
            f"Unable to resolve commit for tag {latest_tag!r}"
        )
    tag_epoch = get_tag_epoch(effective_git, tag=latest_tag)
    lag_hours = max(0.0, (effective_now - tag_epoch) / 3600.0)

    findings: list[DriftFinding] = []
    if check_release:
        findings.extend(
            check_client_release_assets(
                effective_http,
                repo=repo,
                tag=latest_tag,
                version=version,
                github_token=github_token,
            )
        )

    ghcr_meta: dict[str, Any] = {}
    if check_ghcr:
        prior_candidates = [c for c in candidates if c[1] != latest_tag]
        ghcr_findings, ghcr_meta = check_client_ghcr_state(
            effective_http,
            repo=repo,
            latest_tag=latest_tag,
            version=version,
            prior_candidates=prior_candidates,
            lag_hours=lag_hours,
            latest_grace_hours=latest_grace_hours,
            github_token=github_token,
            expected_release_digests=expected_release_digests,
        )
        findings.extend(ghcr_findings)

    report: dict[str, Any] = {
        "checked_at": datetime.fromtimestamp(effective_now, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "repo": repo,
        "latest_tag": latest_tag,
        "latest_version": version,
        "latest_tag_sha": tag_sha,
        "latest_tag_utc": datetime.fromtimestamp(tag_epoch, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "latest_grace_hours": latest_grace_hours,
        "ghcr": ghcr_meta,
        "findings": [{"code": f.code, "detail": f.detail} for f in findings],
    }
    return findings, report


def _write_step_summary(
    summary_path: Path, report: Mapping[str, Any], findings: Sequence[DriftFinding]
) -> None:
    ghcr = report.get("ghcr", {})
    status = "FAIL" if findings else "PASS"
    latest_status = ghcr.get("latest_status", "skipped")
    resolved_tag = ghcr.get("latest_resolved_tag", "n/a")
    lag_hours = ghcr.get("lag_hours", "n/a")
    grace_hours = ghcr.get("latest_grace_hours", report.get("latest_grace_hours"))
    lines = [
        f"## Client SDK Release Reconciler ({status})",
        "",
        f"- **Latest published tag:** `{report['latest_tag']}` (`{report['latest_tag_utc']}`)",
        f"- **GHCR `:latest` status:** `{latest_status}` (points to `{resolved_tag}`, lag `{lag_hours}h` / grace `{grace_hours}h`)",
    ]
    if ghcr.get("promote_command"):
        lines.append(f"- **Promote command:** `{ghcr['promote_command']}`")
    if findings:
        lines.append("")
        lines.append("| Finding | Detail |")
        lines.append("|---|---|")
        for f in findings:
            lines.append(f"| `{f.code}` | {f.detail} |")
    lines.append("")
    with summary_path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check client-v* GitHub Release assets and GHCR :latest lag."
    )
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument(
        "--latest-grace-hours", type=float, default=DEFAULT_LATEST_GRACE_HOURS
    )
    parser.add_argument("--fail-on-lag", action="store_true")
    parser.add_argument("--issue-label", default=DEFAULT_ISSUE_LABEL)
    parser.add_argument("--skip-release-assets", action="store_true")
    parser.add_argument("--skip-ghcr", action="store_true")
    parser.add_argument("--sync-github-issue", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    repo_root = Path(__file__).resolve().parent.parent
    github_token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    effective_grace = 0.0 if args.fail_on_lag else args.latest_grace_hours

    try:
        findings, report = reconcile_client_release(
            repo_root=repo_root,
            repo=args.repo,
            latest_grace_hours=effective_grace,
            check_release=not args.skip_release_assets,
            check_ghcr=not args.skip_ghcr,
            github_token=github_token,
        )
        if args.sync_github_issue:
            if not github_token:
                raise ClientReconcilerOperationalError(
                    "--sync-github-issue requires GITHUB_TOKEN in environment"
                )
            sync_github_issue(
                _default_http_client,
                repo=args.repo,
                label=args.issue_label,
                github_token=github_token,
                status_report=report,
                findings=findings,
            )
    except ClientReconcilerOperationalError as exc:
        print(f"❌ operational error: {exc}", file=sys.stderr)
        return 2

    summary_raw = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_raw:
        _write_step_summary(Path(summary_raw), report, findings)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        ghcr_meta = report.get("ghcr", {})
        print(
            f"client-release-reconciler: tag={report['latest_tag']} "
            f"latest_status={ghcr_meta.get('latest_status', 'skipped')} "
            f"latest_resolved={ghcr_meta.get('latest_resolved_tag', 'n/a')} "
            f"lag_hours={ghcr_meta.get('lag_hours', 'n/a')} "
            f"findings={len(findings)}"
        )
        for finding in findings:
            print(f"❌ [{finding.code}] {finding.detail}", file=sys.stderr)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
