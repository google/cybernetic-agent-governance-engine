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

"""Unit tests for ``scripts/check_advisory_traces.py``."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_advisory_traces.py"

_spec = importlib.util.spec_from_file_location("check_advisory_traces", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
gate = importlib.util.module_from_spec(_spec)
sys.modules["check_advisory_traces"] = gate
_spec.loader.exec_module(gate)


def _init_git_repo(root: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    global_cfg = root / "gitconfig"
    global_cfg.write_text("", encoding="utf-8")
    env.update(
        HOME=str(root),
        GIT_CONFIG_GLOBAL=str(global_cfg),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Test",
        GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="Test",
        GIT_COMMITTER_EMAIL="test@example.com",
    )
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], env=env, check=True)
    return env


def _git_commit(root: Path, env: dict[str, str], msg: str) -> str:
    subprocess.run(
        ["git", "commit", "-q", "--allow-empty", "-m", msg],
        cwd=root,
        env=env,
        check=True,
    )
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, env=env, text=True
    ).strip()


def _write_security_md(path: Path, rows: list[tuple[str, str, str, str, str]]) -> None:
    lines = [
        "# Security Policy",
        "",
        "## Security Advisories",
        "",
        "| Advisory | Published | Severity | Fix on `main` | Summary |",
        "|---|---|---|---|---|",
    ]
    for gid, pub, sev, fix_col, summary in rows:
        lines.append(f"| `{gid}` | `{pub}` | {sev} | {fix_col} | {summary} |")
    lines.extend(["", "## Reporting a Vulnerability", "", "Report privately."])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_real_repository_security_md_passes_ancestry_gate(tmp_path: Path) -> None:
    """Committed SECURITY.md passes ancestry without a static advisory-count constant."""
    assert not hasattr(gate, "MIN_PUBLISHED_ADVISORIES")
    assert gate.MIN_TABLE_ROWS == 1
    rows = gate.parse_security_md_advisories(REPO_ROOT / "SECURITY.md")
    assert len(rows) >= gate.MIN_TABLE_ROWS
    # Use HEAD when running inside a detached snapshot where main may lag or match HEAD
    _, resolved = gate.verify_git_ancestry(rows, REPO_ROOT, main_ref="HEAD")
    assert len(resolved) == len(rows)
    assert any(r.ghsa_id == "GHSA-c9j3-q7hh-p95m" for r in rows)
    pf96 = next(r for r in rows if r.ghsa_id == "GHSA-pf96-cc98-qqg6")
    assert (
        pf96.is_unfixed
        and pf96.disclosed_date == "2026-11-23"
        and pf96.review_by == "2027-01-15"
        and pf96.unfixed_reason == "already public in `#868`"
        and pf96.fix_shas == ()
    )

    # 1-row offline table passes parser non-vacuity, while 0-row table fails closed
    one_row_md = tmp_path / "SECURITY_ONE.md"
    _write_security_md(
        one_row_md,
        [("GHSA-2222-3333-4444", "2026-11-19", "Medium", "`dd27b66b`", "Single row")],
    )
    assert len(gate.parse_security_md_advisories(one_row_md)) == 1

    zero_row_md = tmp_path / "SECURITY_ZERO.md"
    _write_security_md(zero_row_md, [])
    with pytest.raises(
        gate.AdvisoryTraceError, match="missing markdown advisory table"
    ):
        gate.parse_security_md_advisories(zero_row_md)


def test_non_ancestor_branch_commit_fails_closed(tmp_path: Path) -> None:
    """A commit that exists on a feature branch or orphan ref but NOT on main is rejected."""
    repo = tmp_path / "repo"
    repo.mkdir()
    env = _init_git_repo(repo)
    main_sha = _git_commit(repo, env, "feat: baseline on main")

    subprocess.run(
        ["git", "checkout", "-q", "-b", "feat/unmerged"], cwd=repo, env=env, check=True
    )
    branch_only_sha = _git_commit(repo, env, "fix: not on main yet")

    sec_md = repo / "SECURITY.md"
    _write_security_md(
        sec_md,
        [
            (
                "GHSA-2222-3333-4444",
                "2026-11-19",
                "Medium",
                f"`{main_sha[:8]}`",
                "Fixed issue",
            ),
            (
                "GHSA-hhhh-jjjj-mmmm",
                "2026-11-20",
                "High",
                f"`{branch_only_sha[:8]}`",
                "Branch-only SHA",
            ),
        ],
    )

    parsed = gate.parse_security_md_advisories(sec_md)
    with pytest.raises(
        gate.AdvisoryTraceError, match="is NOT an ancestor of refs/heads/main"
    ):
        gate.verify_git_ancestry(parsed, repo)


def test_github_parity_catches_missing_extra_and_mismatched_rows(
    tmp_path: Path,
) -> None:
    """verify_github_parity fails on empty API, missing published GHSA, phantom row, or SHA drift."""
    sec_md = tmp_path / "SECURITY.md"
    gids = [
        "GHSA-2222-3333-4444",
        "GHSA-3333-4444-5555",
    ]
    _write_security_md(
        sec_md,
        [
            (gids[0], "2026-11-19", "Medium", "`dd27b66b` (`#815`)", "Summary A"),
            (gids[1], "2026-11-19", "High", "`c145a9cc` (`#813`)", "Summary B"),
        ],
    )
    rows = gate.parse_security_md_advisories(sec_md)

    # 0. Empty API response fails closed (API-derived floor refuses vacuous parity)
    with pytest.raises(gate.AdvisoryTraceError, match="refusing vacuous parity check"):
        gate.verify_github_parity(rows, [])

    matching_api = [
        gate.PublishedAdvisory(
            ghsa_id=gids[0],
            published_date="2026-11-19",
            severity="medium",
            description="Fixed on main in dd27b66b (#815).",
            published_at="2026-11-19T12:00:00Z",
        ),
        gate.PublishedAdvisory(
            ghsa_id=gids[1],
            published_date="2026-11-19",
            severity="high",
            description="Fixed on main in c145a9cc (#813).",
            published_at="2026-11-19T12:05:00Z",
        ),
    ]
    assert gate.verify_github_parity(rows, matching_api) == []

    # 1. Published on GitHub, absent from SECURITY.md (exact GHSA-c9j3-q7hh-p95m failure mode)
    with pytest.raises(
        gate.AdvisoryTraceError, match="missing from SECURITY.md.*GHSA-c9j3-q7hh-p95m"
    ):
        gate.verify_github_parity(
            rows,
            [
                *matching_api,
                gate.PublishedAdvisory(
                    ghsa_id="GHSA-c9j3-q7hh-p95m",
                    published_date="2026-11-19",
                    severity="medium",
                    description="Fixed on main in dd27b66b (#815).",
                    published_at="2026-11-19T13:13:29Z",
                ),
            ],
        )

    # 2. Listed in SECURITY.md, absent from GitHub published advisories
    with pytest.raises(gate.AdvisoryTraceError, match="not published on GitHub"):
        gate.verify_github_parity(rows, matching_api[:1])

    # 3. GitHub advisory description does not corroborate the SECURITY.md SHA
    with pytest.raises(
        gate.AdvisoryTraceError, match="appear in the GitHub advisory description"
    ):
        gate.verify_github_parity(
            rows,
            [
                gate.PublishedAdvisory(
                    ghsa_id=gids[0],
                    published_date="2026-11-19",
                    severity="medium",
                    description="Fixed on main in deadbeef (#999).",
                    published_at="2026-11-19T12:00:00Z",
                ),
                matching_api[1],
            ],
        )


def test_t0_fix_in_flight_window_stays_green_then_fails_closed(tmp_path: Path) -> None:
    """Bounded <=24h 'Fix in flight in #<PR>' stays green at T=0, failing once stamped or >24h."""
    sec_md = tmp_path / "SECURITY.md"
    _write_security_md(
        sec_md,
        [("GHSA-2222-3333-4444", "2026-11-19", "Medium", "`dd27b66b`", "Summary A")],
    )
    rows = gate.parse_security_md_advisories(sec_md)
    baseline = gate.PublishedAdvisory(
        ghsa_id="GHSA-2222-3333-4444",
        published_date="2026-11-19",
        severity="medium",
        description="Fixed on main in dd27b66b (#815).",
        published_at="2026-11-19T12:00:00Z",
    )
    now = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)
    in_flight = gate.PublishedAdvisory(
        ghsa_id="GHSA-4444-5555-6666",
        published_date="2026-12-04",
        severity="medium",
        description="Remediation: Fix in flight in #850. Mitigation: disable flag.",
        published_at="2026-12-04T14:55:00Z",
    )
    notices = gate.verify_github_parity(rows, [baseline, in_flight], now=now)
    assert len(notices) == 1
    assert "#850" in notices[0]

    # Fails under --strict (allow_t0_in_flight=False)
    with pytest.raises(gate.AdvisoryTraceError, match="missing from SECURITY.md"):
        gate.verify_github_parity(
            rows, [baseline, in_flight], now=now, allow_t0_in_flight=False
        )

    # Fails once >24h elapses without landing SECURITY.md trace row
    expired_now = datetime(2026, 12, 5, 16, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(gate.AdvisoryTraceError, match="missing from SECURITY.md"):
        gate.verify_github_parity(rows, [baseline, in_flight], now=expired_now)

    # Fails immediately once 'Fixed on main in <SHA>' is stamped without SECURITY.md row
    stamped = gate.PublishedAdvisory(
        ghsa_id="GHSA-4444-5555-6666",
        published_date="2026-12-04",
        severity="medium",
        description="Fixed on main in abcdef12 (#850). Previously Fix in flight in #850.",
        published_at="2026-12-04T14:55:00Z",
    )
    with pytest.raises(gate.AdvisoryTraceError, match="missing from SECURITY.md"):
        gate.verify_github_parity(rows, [baseline, stamped], now=now)


def test_published_unfixed_row_is_validated_strictly(tmp_path: Path) -> None:
    """Published-and-unfixed rows pass offline/online parity only while unfixed with corroborated disclosure date."""
    repo = tmp_path / "repo"
    repo.mkdir()
    env = _init_git_repo(repo)
    main_sha = _git_commit(repo, env, "feat: baseline on main")

    sec_md = repo / "SECURITY.md"
    _write_security_md(
        sec_md,
        [
            (
                "GHSA-4444-5555-6666",
                "2026-12-30",
                "Medium",
                "`Unfixed` (already public in `#868` since `2026-11-23`; review by `2027-01-15`)",
                "Already public unfixed defect",
            ),
            (
                "GHSA-2222-3333-4444",
                "2026-11-19",
                "Medium",
                f"`{main_sha[:8]}` (`#815`)",
                "Fixed issue",
            ),
        ],
    )
    rows = gate.parse_security_md_advisories(sec_md, today=date(2026, 12, 30))
    assert rows[0].is_unfixed
    assert rows[0].disclosed_date == "2026-11-23"
    assert rows[0].review_by == "2027-01-15"
    assert rows[0].unfixed_reason == "already public in `#868`"
    assert rows[0].fix_shas == ()

    rows_on_deadline = gate.parse_security_md_advisories(
        sec_md, today=date(2027, 1, 15)
    )
    assert rows_on_deadline[0].is_unfixed
    with pytest.raises(gate.AdvisoryTraceError, match="has expired"):
        gate.parse_security_md_advisories(sec_md, today=date(2027, 1, 16))

    _, resolved = gate.verify_git_ancestry(rows, repo)
    assert resolved["GHSA-4444-5555-6666"] == ()
    assert len(resolved["GHSA-2222-3333-4444"]) == 1

    api_records = [
        gate.PublishedAdvisory(
            ghsa_id="GHSA-4444-5555-6666",
            published_date="2026-12-30",
            severity="medium",
            description="Status: Fix pending. Disclosed publicly on `2026-11-23` in `#868`.",
            published_at="2026-12-30T13:55:15Z",
            has_patched_version=False,
        ),
        gate.PublishedAdvisory(
            ghsa_id="GHSA-2222-3333-4444",
            published_date="2026-11-19",
            severity="medium",
            description=f"Fixed on main in {main_sha[:8]} (#815).",
            published_at="2026-11-19T12:00:00Z",
            has_patched_version=True,
        ),
    ]
    assert gate.verify_github_parity(rows, api_records, allow_t0_in_flight=False) == []

    # Fails if GitHub body omits the disclosed date.
    with pytest.raises(gate.AdvisoryTraceError, match="disclosure date"):
        gate.verify_github_parity(
            rows,
            [
                gate.PublishedAdvisory(
                    ghsa_id="GHSA-4444-5555-6666",
                    published_date="2026-12-30",
                    severity="medium",
                    description="Status: Fix pending.",
                    published_at="2026-12-30T13:55:15Z",
                ),
                api_records[1],
            ],
        )

    # Fails once GitHub records Fixed on main without replacing the Unfixed row.
    with pytest.raises(gate.AdvisoryTraceError, match="records 'Fixed on main'"):
        gate.verify_github_parity(
            rows,
            [
                gate.PublishedAdvisory(
                    ghsa_id="GHSA-4444-5555-6666",
                    published_date="2026-12-30",
                    severity="medium",
                    description="Fixed on main in abcdef12 (#999). Disclosed 2026-11-23.",
                    published_at="2026-12-30T13:55:15Z",
                ),
                api_records[1],
            ],
        )

    # Fails once GitHub sets patched_versions without replacing the Unfixed row.
    with pytest.raises(gate.AdvisoryTraceError, match="sets patched_versions"):
        gate.verify_github_parity(
            rows,
            [
                gate.PublishedAdvisory(
                    ghsa_id="GHSA-4444-5555-6666",
                    published_date="2026-12-30",
                    severity="medium",
                    description="Status: Fix pending. Disclosed 2026-11-23.",
                    published_at="2026-12-30T13:55:15Z",
                    has_patched_version=True,
                ),
                api_records[1],
            ],
        )


@pytest.mark.parametrize(
    ("fix_col", "expected_err"),
    [
        ("`Unfixed`", "carries no commit SHA"),
        (
            "`Unfixed` (disclosed `2026-11-23`; review by `2027-01-13`)",
            "carries no commit SHA",
        ),
        (
            "`Unfixed` (tbd since `2026-11-23`; review by `2027-01-13`)",
            "must explain why publication preceded the fix",
        ),
        (
            "`Unfixed` (already public in `#868` since `2026-11-23`)",
            "carries no commit SHA",
        ),
        (
            "`Unfixed` (already public in `#868` since `2026-02-30`; review by `2027-01-13`)",
            "not a valid calendar date",
        ),
        (
            "`Unfixed` (already public in `#868` since `2027-01-05`; review by `2027-01-13`)",
            "is after Published",
        ),
        (
            "`Unfixed` (already public in `#868` since `2026-11-23`; review by `2026-12-20`)",
            "precedes Published",
        ),
        (
            "`Unfixed` (already public in `#868` since `2026-11-23`; review by `2027-03-01`)",
            "exceeds 30-day ceiling",
        ),
        (
            "`Unfixed` (already public in `#868` `deadbeef` since `2026-11-23`; review by `2027-01-13`)",
            "mixes Unfixed marker",
        ),
    ],
)
def test_malformed_unfixed_rows_fail_closed(
    tmp_path: Path, fix_col: str, expected_err: str
) -> None:
    sec_md = tmp_path / "SECURITY.md"
    _write_security_md(
        sec_md,
        [("GHSA-4444-5555-6666", "2026-12-30", "Medium", fix_col, "Bad row")],
    )
    with pytest.raises(gate.AdvisoryTraceError, match=expected_err):
        gate.parse_security_md_advisories(sec_md, today=date(2026, 12, 30))


def test_fetch_published_advisories_follows_pagination_and_rejects_bad_url() -> None:
    """Pagination Link headers are followed and non-https / non-api.github.com URLs fail closed."""
    with pytest.raises(gate.AdvisoryTraceError, match="Refusing non-GitHub-API URL"):
        gate._validate_github_api_url("http://api.github.com/repos/foo/bar")
    with pytest.raises(gate.AdvisoryTraceError, match="Refusing non-GitHub-API URL"):
        gate._validate_github_api_url("https://evil.example.com/repos/foo/bar")

    class _FakeResp:
        def __init__(
            self, body: list[dict[str, Any]], link: str | None = None, status: int = 200
        ) -> None:
            self._raw = json.dumps(body).encode("utf-8")
            self._link = link
            self.status = status

        def read(self) -> bytes:
            return self._raw

        def getheader(self, name: str, default: str | None = None) -> str | None:
            if name.lower() == "link":
                return self._link
            return default

    responses = iter(
        [
            _FakeResp(
                [
                    {
                        "ghsa_id": "GHSA-2222-3333-4444",
                        "published_at": "2026-11-18T10:00:00Z",
                        "severity": "medium",
                        "description": "Fixed in 1aeed422",
                        "vulnerabilities": [{"patched_versions": None}],
                    }
                ],
                link='<https://api.github.com/repos/google/cybernetic-agent-governance-engine/security-advisories?state=published&per_page=100&after=cursor1>; rel="next"',
            ),
            _FakeResp(
                [
                    {
                        "ghsa_id": "GHSA-3333-4444-5555",
                        "published_at": "2026-11-19T13:13:29Z",
                        "severity": "high",
                        "description": "Fixed in c145a9cc",
                        "vulnerabilities": [{"patched_versions": "4.1.0"}],
                    }
                ],
                link=None,
            ),
        ]
    )

    class _FakeHTTPSConnection:
        def __init__(self, host: str, timeout: float = 15.0) -> None:
            assert host == "api.github.com"

        def request(
            self, method: str, url: str, headers: dict[str, str] | None = None
        ) -> None:
            assert method == "GET"
            assert url.startswith("/repos/")

        def getresponse(self) -> _FakeResp:
            return next(responses)

        def close(self) -> None:
            return None

    with patch.object(gate.http.client, "HTTPSConnection", _FakeHTTPSConnection):
        fetched = gate.fetch_published_advisories()
    assert [a.ghsa_id for a in fetched] == [
        "GHSA-2222-3333-4444",
        "GHSA-3333-4444-5555",
    ]
    assert [a.has_patched_version for a in fetched] == [False, True]

    empty_responses = iter([_FakeResp([], link=None)])

    class _EmptyHTTPSConnection(_FakeHTTPSConnection):
        def getresponse(self) -> _FakeResp:
            return next(empty_responses)

    with (
        patch.object(gate.http.client, "HTTPSConnection", _EmptyHTTPSConnection),
        pytest.raises(gate.AdvisoryTraceError, match="returned 0 published advisories"),
    ):
        gate.fetch_published_advisories()


def test_advisory_trace_gate_is_wired_into_ci_hooks_and_makefile() -> None:
    """Ensure check_advisory_traces.py is wired into ci.yml (offline + --verify-github), hooks, and Makefile."""
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    hooks_text = (REPO_ROOT / "scripts" / "setup_git_hooks.sh").read_text(
        encoding="utf-8"
    )
    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")

    assert "scripts/check_advisory_traces.py --verbose" in ci_text
    assert "scripts/check_advisory_traces.py --verify-github" in ci_text
    assert "scripts/check_advisory_traces.py" in hooks_text
    assert "scripts/check_advisory_traces.py" in makefile_text
