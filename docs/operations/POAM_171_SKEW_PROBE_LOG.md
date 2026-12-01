# `POAM-2026-171` Criterion `(1)` Pre-Merge Skew & `repo-rules.yml` Probe Log

**Status:** Criterion `(1)` satisfied `2026-11-30` (live stale-base probe on [PR #987](https://github.com/google/cybernetic-agent-governance-engine/pull/987) + [`repo-rules.yml`](../../.github/workflows/repo-rules.yml) strictness guard).
**POA&M record:** [`POAM-2026-171`](../POAM.md#poam-2026-171-the-required-checks-do-not-test-the-commit-that-lands-on-main) (`CM-3` / `CM-3(2)`).
**Related runbooks & artifacts:** [`POAM_171_ABSENCE_PROBE_LOG.md`](POAM_171_ABSENCE_PROBE_LOG.md), [`POAM_171_RECONCILER_PROBE_LOG.md`](POAM_171_RECONCILER_PROBE_LOG.md), [`scripts/check_repo_rules.py`](../../scripts/check_repo_rules.py), [`.github/branch-protection-rules.md`](../../.github/branch-protection-rules.md).

---

## 1. Stale-Base PR Construction & Base Movement (`2026-11-30`, UTC)

1. **Probe PR opened against prior `main` (`54e9421459e04d2cbaa06d263096d132ca000375`):**
   - Opened [PR #987](https://github.com/google/cybernetic-agent-governance-engine/pull/987) (`spike/probe-171-skew`, `"docs(operations): link POAM-171 2b probe log from readback guide"`, `+1` line in [`ALERT_QUEUE_READBACK.md`](ALERT_QUEUE_READBACK.md)) at head `363d001b84ae12411f4c9c361577de521a6ed407` with `base.sha = 54e9421459e04d2cbaa06d263096d132ca000375`.
   - Required check `Pytest Logic Tests` ([run `46419655071` / job `141851215342`](https://github.com/google/cybernetic-agent-governance-engine/actions/runs/46419655071/job/141851215342)) checked out GitHub's synthetic merge against the earlier base (`2026-11-30T12:32:47.9588785Z HEAD is now at 7d74da8e Merge 363d001b84ae12411f4c9c361577de521a6ed407 into 54e9421459e04d2cbaa06d263096d132ca000375`).
   - All `44` executed checks succeeded (`0` failing, `0` cancelled, `0` pending; `5` skipped), including all `11` required contexts in `EXPECTED_REQUIRED_CHECKS`.
2. **`main` advanced past PR #987's base:**
   - [PR #988](https://github.com/google/cybernetic-agent-governance-engine/pull/988) squash-merged onto `main` at `2026-11-30T14:33:52Z`, moving `main` to `29e00d264d1b944c4405d71fdb5333c7bb26e788`.
   - `GET /repos/google/cybernetic-agent-governance-engine/compare/29e00d264d1b944c4405d71fdb5333c7bb26e788...363d001b84ae12411f4c9c361577de521a6ed407` reported `status = "diverged"`, `ahead_by = 1`, `behind_by = 1`, `merge_base_commit.sha = 54e9421459e04d2cbaa06d263096d132ca000375`.

---

## 2. Distinguishing Stale-Base Refusal from `REVIEW_REQUIRED`

Because PRs without an external approving review always carry `reviewDecision = "REVIEW_REQUIRED"`, observing a generic `BLOCKED` state alone would conflate review gating (ruleset `19769096`) with stale-base enforcement (ruleset `25966171`, `strict_required_status_checks_policy = true`, `bypass_actors = []`). Both before and after updating the branch onto `29e00d264d1b944c4405d71fdb5333c7bb26e788`, PR #987 held `reviewDecision = "REVIEW_REQUIRED"`, isolating the strict status-check signal:

| Phase (`reviewDecision = REVIEW_REQUIRED` in both) | Head / Merge Checked | REST `mergeable_state` | GraphQL `mergeStateStatus` | `gh pr merge 987 --squash` | `gh pr merge 987 --squash --admin` |
|---|---|---|---|---|---|
| **Before `update-branch` (stale base `54e94214`, `behind_by = 1`)** | `363d001b` (checked on `7d74da8e` = `363d001b` + `54e94214`, `44/44` green) | `"behind"` (`mergeable: true`) | `"BEHIND"` (`statusCheckRollup: SUCCESS`) | `exit 1`: `not mergeable: the head branch is not up to date with the base branch` | `exit 1`: `GraphQL: Repository rule violations found / 11 of 11 required status checks are expected. (mergePullRequest)` |
| **After `PUT .../pulls/987/update-branch` (`29e00d26`, `behind_by = 0`)** | `76c88b45` (checked on `ba005156` = `76c88b45` + `29e00d26`, `44/44` green) | `"blocked"` (`mergeable: true`) | `"BLOCKED"` (`statusCheckRollup: SUCCESS`) | `exit 1`: `not mergeable: the base branch policy prohibits the merge` | **Accepted** — squash-merged as `5d48d71335394bd164494500fb042a0b5dba7f9c` and deleted `spike/probe-171-skew` |

Key findings:
1. Prior to branch update, both REST (`mergeable_state = "behind"`) and GraphQL (`mergeStateStatus = "BEHIND"`) specifically surfaced the out-of-date branch condition while `statusCheckRollup.state == "SUCCESS"` and `mergeable == true`.
2. Attempting `--admin` merge (which bypasses ruleset `19769096`'s `pull_request` review rule) while stale still failed fail-closed inside ruleset `25966171` (`"11 of 11 required status checks are expected"`), proving GitHub refused the prior merge result solely because `main` had moved since `7d74da8e`.
3. Immediately after updating PR #987 onto `29e00d264d1b944c4405d71fdb5333c7bb26e788` and completing the refreshed checks on `ba005156` ([run `46441805240` / job `141928553806`](https://github.com/google/cybernetic-agent-governance-engine/actions/runs/46441805240/job/141928553806)), `mergeStateStatus` transitioned from `BEHIND` to `BLOCKED` (review-only block) and `gh pr merge 987 --squash --admin --delete-branch` succeeded.

---

## 3. `repo-rules.yml` Strict-Policy Enforcement & Regression Coverage

- **Live verification on `main`:** `python scripts/check_repo_rules.py` exited `0` confirming ruleset `25966171` enforces `strict_required_status_checks_policy = true`, `11` checks pinned to `integration_id = 15368`, and `bypass_actors = []` (also passing in [`repo-rules.yml`](../../.github/workflows/repo-rules.yml) run `46440351526` on `29e00d264d1b944c4405d71fdb5333c7bb26e788`).
- **Live unprotected-branch negative check:** `python scripts/check_repo_rules.py --branch spike/probe-171-skew` exited `1`, reporting all four expected rules (including `required_status_checks`) missing.
- **Planted strict-setting removal failure:** [`tests/test_check_repo_rules.py`](../../tests/test_check_repo_rules.py) (`test_main_rule_drift_is_reported["branches need not be up to date"]`, `39 passed in 13.97s`) sets `strict_required_status_checks_policy = False` via `_make_non_strict` and asserts [`main_rule_drift()`](../../scripts/check_repo_rules.py) reports `"strict_required_status_checks_policy is False, documented True"` and causes [`scripts/check_repo_rules.py`](../../scripts/check_repo_rules.py) to exit `1`.
