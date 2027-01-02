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

"""Unit tests for ``scripts/reconcile_client_release.py`` and client reconciler workflow."""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
import yaml

from scripts import reconcile_client_release as rec

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def _init_repo_with_client_tags(
    tmp_path: Path, *, versions: Sequence[str] = ("0.6.0", "0.7.0")
) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    pkg_dir = repo / "packages" / "cage-client"
    pkg_dir.mkdir(parents=True)

    for idx, ver in enumerate(versions, start=1):
        (pkg_dir / "pyproject.toml").write_text(
            f'[project]\nname = "cage-client"\nversion = "{ver}"\n',
            encoding="utf-8",
        )
        _git(repo, "add", "-A")
        _git(
            repo,
            "commit",
            "-q",
            "-m",
            f"release {ver}",
            "--date",
            f"2026-12-0{idx}T00:00:00Z",
        )
        _git(repo, "tag", f"client-v{ver}")
    return repo


class _FakeGitHubGhcrClient:
    """In-memory stub for GitHub Releases, Issues, and GHCR registry endpoints."""

    def __init__(
        self,
        *,
        tag_assets: dict[str, list[str]] | None = None,
        ghcr_digests: dict[str, str] | None = None,
        existing_issues: list[dict[str, object]] | None = None,
    ) -> None:
        self.tag_assets = tag_assets if tag_assets is not None else {}
        self.ghcr_digests = ghcr_digests if ghcr_digests is not None else {}
        self.issues = list(existing_issues or [])
        self.created_issues: list[dict[str, object]] = []
        self.patched_issues: list[tuple[int, dict[str, object]]] = []

    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> rec.HttpResult:
        if "/releases/tags/" in url:
            tag = url.rsplit("/releases/tags/", 1)[-1]
            if tag not in self.tag_assets:
                return rec.HttpResult(404, {}, b"{}")
            assets = [{"name": n} for n in self.tag_assets[tag]]
            return rec.HttpResult(
                200, {}, json.dumps({"tag_name": tag, "assets": assets}).encode("utf-8")
            )

        if url.startswith("https://ghcr.io/token?"):
            return rec.HttpResult(200, {}, b'{"token": "fake-bearer"}')

        if "/manifests/" in url:
            ref = url.rsplit("/manifests/", 1)[-1]
            if ref not in self.ghcr_digests:
                return rec.HttpResult(404, {}, b"{}")
            digest = self.ghcr_digests[ref]
            return rec.HttpResult(
                200,
                {"docker-content-digest": digest},
                json.dumps(
                    {"schemaVersion": 2, "config": {"digest": "sha256:cfg"}}
                ).encode("utf-8"),
            )

        if url.endswith("/labels") and method == "POST":
            return rec.HttpResult(201, {}, b"{}")

        if "/issues?" in url and method == "GET":
            return rec.HttpResult(200, {}, json.dumps(self.issues).encode("utf-8"))

        if url.endswith("/issues") and method == "POST":
            payload = json.loads((body or b"{}").decode("utf-8"))
            self.created_issues.append(payload)
            return rec.HttpResult(201, {}, json.dumps({"number": 42}).encode("utf-8"))

        if "/issues/" in url and method == "PATCH":
            num = int(url.rsplit("/issues/", 1)[-1])
            payload = json.loads((body or b"{}").decode("utf-8"))
            self.patched_issues.append((num, payload))
            return rec.HttpResult(200, {}, b"{}")

        raise AssertionError(f"Unexpected HTTP call: {method} {url}")


def test_select_latest_client_tag_picks_highest_semver() -> None:
    tag, semver, desc = rec.select_latest_client_tag(
        ["client-v0.6.0", "conformance-v0.9.9", "client-v0.7.0", "client-v0.6.1"]
    )
    assert tag == "client-v0.7.0"
    assert semver == (0, 7, 0)
    assert [t for _, t in desc] == ["client-v0.7.0", "client-v0.6.1", "client-v0.6.0"]


def test_aligned_latest_digest_passes_cleanly(tmp_path: Path) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.7.0": d_070,
            "latest": d_070,
            "0.6.0": d_060,
        },
    )
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=168.0,
        now_epoch=1_800_000_000,
        http_client=client,
    )
    assert findings == []
    assert report["latest_tag"] == "client-v0.7.0"
    assert report["ghcr"]["latest_status"] == "aligned"
    assert report["ghcr"]["lag_hours"] == 0.0
    assert report["ghcr"]["expected_digests_checked"] == 2
    assert report["ghcr"]["expected_digests_verified"] is True


def test_lagging_latest_within_grace_records_status_without_failing(
    tmp_path: Path,
) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    tag_epoch = rec.get_tag_epoch(rec._make_git_runner(repo), tag="client-v0.7.0")
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.7.0": d_070,
            "0.6.0": d_060,
            "latest": d_060,
        },
    )
    # 600h lag < 672h default grace (still inside 28-day migration window)
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=rec.DEFAULT_LATEST_GRACE_HOURS,
        now_epoch=tag_epoch + 600 * 3600,
        http_client=client,
    )
    assert findings == []
    assert report["ghcr"]["latest_status"] == "lagging"
    assert report["ghcr"]["latest_resolved_tag"] == "client-v0.6.0"
    assert report["ghcr"]["lag_hours"] == 600.0
    assert report["ghcr"]["expected_digests_verified"] is True
    assert "promote_client_latest=true" in report["ghcr"]["promote_command"]


def test_lagging_latest_past_grace_fails_and_opens_tracking_issue(
    tmp_path: Path,
) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    tag_epoch = rec.get_tag_epoch(rec._make_git_runner(repo), tag="client-v0.7.0")
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.7.0": d_070,
            "0.6.0": d_060,
            "latest": d_060,
        },
    )
    # 674h lag >= 672h default grace -> emits finding + opens issue
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=rec.DEFAULT_LATEST_GRACE_HOURS,
        now_epoch=tag_epoch + 674 * 3600,
        http_client=client,
    )
    assert [f.code for f in findings] == ["GHCR_CLIENT_LATEST_LAGGING"]
    assert "matches client-v0.6.0" in findings[0].detail
    assert "client_latest_version=0.7.0" in findings[0].detail

    rec.sync_github_issue(
        client,
        repo=rec.DEFAULT_REPO,
        label=rec.DEFAULT_ISSUE_LABEL,
        github_token="tok",
        status_report=report,
        findings=findings,
    )
    assert len(client.created_issues) == 1
    assert "client-v0.7.0" in str(client.created_issues[0]["title"])


def test_promoting_latest_closes_existing_drift_issue(tmp_path: Path) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={"0.7.0": d_070, "0.6.0": d_060, "latest": d_070},
        existing_issues=[
            {
                "number": 99,
                "state": "open",
                "author_association": "NONE",
                "user": {"login": "github-actions[bot]"},
            }
        ],
    )
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=0.0,
        http_client=client,
    )
    assert findings == []
    rec.sync_github_issue(
        client,
        repo=rec.DEFAULT_REPO,
        label=rec.DEFAULT_ISSUE_LABEL,
        github_token="tok",
        status_report=report,
        findings=findings,
    )
    assert client.patched_issues == [
        (
            99,
            {
                "body": client.patched_issues[0][1]["body"],
                "state": "closed",
            },
        )
    ]


def test_missing_latest_or_assets_fail_closed(tmp_path: Path) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.7.0",))
    client = _FakeGitHubGhcrClient(
        tag_assets={"client-v0.7.0": ["cage_client-0.7.0-py3-none-any.whl"]},
        ghcr_digests={"0.7.0": rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]},
    )
    findings, _ = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=168.0,
        http_client=client,
    )
    assert [f.code for f in findings] == [
        "MISSING_RELEASE_ASSETS",
        "MISSING_GHCR_LATEST_TAG",
    ]


def test_expected_release_digests_are_pinned_against_repo_tags() -> None:
    import tomllib

    sha256_re = re.compile(r"^sha256:[0-9a-f]{64}$")
    repo_tags = set(_git(REPO_ROOT, "tag", "-l", "client-v*").splitlines())
    merged_tags = set(
        _git(REPO_ROOT, "tag", "--merged", "HEAD", "-l", "client-v*").splitlines()
    )
    pkg_cfg = tomllib.loads(
        (REPO_ROOT / "packages" / "cage-client" / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    pkg_version = str(pkg_cfg["project"]["version"]).strip()
    release_status = str(pkg_cfg["tool"]["cage"]["release"]["status"]).strip()
    exempt = {f"client-v{pkg_version}"} if release_status == "unreleased" else set()

    assert "client-v0.7.0" in rec.EXPECTED_RELEASE_DIGESTS
    assert "client-v0.7.2" in rec.EXPECTED_RELEASE_DIGESTS
    assert rec.UNPUBLISHED_SUPERSEDED_CLIENT_TAGS == frozenset({"client-v0.7.1"})
    assert (
        rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
        == "sha256:deee53e2f1064c5a7d293dd615291936c55b6fb9d6ad2da9f8a2dc6f353249fa"
    )
    assert (
        rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.2"]
        == "sha256:6dfd9be84a4284dcd853ca019f150bc7abdad7fe38d62bde7c8e1f38eefa9d8f"
    )
    # 1. pinned <= repo_tags and well-formed digests
    for tag, digest in rec.EXPECTED_RELEASE_DIGESTS.items():
        assert tag in repo_tags, f"Pinned tag {tag!r} missing from git tags"
        assert sha256_re.fullmatch(digest), (
            f"Malformed sha256 digest for {tag}: {digest!r}"
        )
    # 2. (merged_tags - PRE_GHCR_CLIENT_TAGS - UNPUBLISHED_SUPERSEDED_CLIENT_TAGS - exempt) <= pinned
    assert (
        rec.client_tag_digest_parity_violations(
            sorted(merged_tags),
            expected_release_digests=rec.EXPECTED_RELEASE_DIGESTS,
            exempt_tags=exempt,
            check_missing_tags_for_pins=False,
        )
        == []
    )
    # Synthesizing an unpinned 0.8.0 published tag must fail (tags <= pinned).
    errs = rec.client_tag_digest_parity_violations(
        [*sorted(merged_tags), "client-v0.8.0"],
        expected_release_digests=rec.EXPECTED_RELEASE_DIGESTS,
    )
    assert any("client-v0.8.0" in err for err in errs)


def test_latest_resolving_to_tampered_known_version_fails_within_grace(
    tmp_path: Path,
) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    tag_epoch = rec.get_tag_epoch(rec._make_git_runner(repo), tag="client-v0.7.0")
    rogue_digest = "sha256:" + "a" * 64
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.7.0": rogue_digest,
            "0.6.0": d_060,
            "latest": rogue_digest,
        },
    )
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=rec.DEFAULT_LATEST_GRACE_HOURS,
        now_epoch=tag_epoch + 3600,
        http_client=client,
    )
    assert [f.code for f in findings] == [
        "GHCR_RELEASE_DIGEST_MISMATCH",
        "GHCR_LATEST_DIGEST_MISMATCH",
    ]
    assert report["ghcr"]["latest_resolved_tag"] == "client-v0.7.0"
    assert report["ghcr"]["expected_digests_verified"] is False


def test_overwritten_prior_published_tag_fails_even_when_latest_aligned(
    tmp_path: Path,
) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    rogue_digest = "sha256:" + "b" * 64
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.7.0": d_070,
            "0.6.0": rogue_digest,
            "latest": d_070,
        },
    )
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=rec.DEFAULT_LATEST_GRACE_HOURS,
        http_client=client,
    )
    assert [f.code for f in findings] == ["GHCR_RELEASE_DIGEST_MISMATCH"]
    assert "client-v0.6.0" in findings[0].detail
    assert report["ghcr"]["expected_digests_verified"] is False


def test_unmatched_latest_digest_fails_even_within_grace(tmp_path: Path) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    tag_epoch = rec.get_tag_epoch(rec._make_git_runner(repo), tag="client-v0.7.0")
    rogue_latest = "sha256:" + "c" * 64
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.7.0": [
                "cage_client-0.7.0-py3-none-any.whl",
                "cage_client-0.7.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.7.0": d_070,
            "0.6.0": d_060,
            "latest": rogue_latest,
        },
    )
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=rec.DEFAULT_LATEST_GRACE_HOURS,
        now_epoch=tag_epoch + 3600,
        http_client=client,
    )
    assert [f.code for f in findings] == ["GHCR_CLIENT_LATEST_UNMATCHED"]
    assert report["ghcr"]["latest_resolved_tag"] == "<unmatched>"
    assert report["ghcr"]["expected_digests_verified"] is False


def test_future_unpinned_release_passes_while_prior_pins_remain_enforced(
    tmp_path: Path,
) -> None:
    repo = _init_repo_with_client_tags(tmp_path, versions=("0.6.0", "0.7.0", "0.8.0"))
    d_060 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.6.0"]
    d_070 = rec.EXPECTED_RELEASE_DIGESTS["client-v0.7.0"]
    d_080 = "sha256:" + "8" * 64
    client = _FakeGitHubGhcrClient(
        tag_assets={
            "client-v0.8.0": [
                "cage_client-0.8.0-py3-none-any.whl",
                "cage_client-0.8.0.tar.gz",
            ]
        },
        ghcr_digests={
            "0.8.0": d_080,
            "0.7.0": d_070,
            "0.6.0": d_060,
            "latest": d_080,
        },
    )
    findings, report = rec.reconcile_client_release(
        repo_root=repo,
        latest_grace_hours=0.0,
        http_client=client,
    )
    assert findings == []
    assert report["ghcr"]["latest_status"] == "aligned"
    assert report["ghcr"]["expected_digests_checked"] == 2
    assert report["ghcr"]["expected_digests_verified"] is True


def test_rejects_non_allowlisted_urls() -> None:
    with pytest.raises(rec.ClientReconcilerOperationalError):
        rec._validate_https_url("https://evil.example.com/v2/")
    with pytest.raises(rec.ClientReconcilerOperationalError):
        rec._validate_https_url("http://api.github.com/repos/a/b")


def test_client_reconciler_workflow_follows_security_invariants() -> None:
    rec_wf = yaml.safe_load(
        (WORKFLOWS_DIR / "client-release-reconciler.yml").read_text(encoding="utf-8")
    )
    on_block = rec_wf.get("on", rec_wf.get(True, {}))
    assert "schedule" in on_block
    assert rec_wf["permissions"] == {}
    assert rec_wf["concurrency"]["cancel-in-progress"] is False
    job = rec_wf["jobs"]["reconcile-client-release"]
    assert (
        on_block["workflow_dispatch"]["inputs"]["latest_grace_hours"]["default"]
        == "672"
    )
    assert rec.DEFAULT_LATEST_GRACE_HOURS == 672.0
    assert job["permissions"] == {
        "contents": "read",
        "packages": "read",
        "issues": "write",
    }
    for step in job["steps"]:
        if "run" in step:
            assert "${{" not in step["run"]

    reconcile_step = next(
        s
        for s in job["steps"]
        if "reconcile_client_release.py" in str(s.get("run", ""))
    )
    sync_expr = str(reconcile_step["env"]["INPUT_SYNC_ISSUE"])
    assert "!= false" not in sync_expr
    assert "github.event_name != 'workflow_dispatch'" in sync_expr
    assert "inputs.sync_github_issue == true" in sync_expr
