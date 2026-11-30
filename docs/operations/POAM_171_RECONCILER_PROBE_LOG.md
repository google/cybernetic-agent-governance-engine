# `POAM-2026-171` Criterion `(2a)` Reconciler Violation & Dual-Sink Probe Log

**Status:** Criterion `(2a)` satisfied `2026-11-30` (run `46427043913`, Issue `#874`, and `subscriptions/cage-staging-alerts-verify`).
**POA&M record:** [`POAM-2026-171`](../POAM.md#poam-2026-171-the-required-checks-do-not-test-the-commit-that-lands-on-main) (`CM-3` / `CM-3(2)`).
**Related runbooks & artifacts:** [`POAM_171_ABSENCE_PROBE_LOG.md`](POAM_171_ABSENCE_PROBE_LOG.md), [`ALERT_QUEUE_READBACK.md`](ALERT_QUEUE_READBACK.md), [`.github/workflows/main-result-reconciler.yml`](../../.github/workflows/main-result-reconciler.yml), [`scripts/reconcile_main_check_results.py`](../../scripts/reconcile_main_check_results.py).

---

## 1. Probe Construction & Grace-Window Timeline (`2026-11-30`, UTC)

1. **Base floor & isolated temporary probe ref (`spike/probe-171-2a`):**
   - Branched `spike/probe-171-2a` directly from `main` at `54e9421459e04d2cbaa06d263096d132ca000375` (`floor_sha`) so only the two probe commits sit between `head` and `floor_sha`.
   - Opened temporary draft [PR #986](https://github.com/google/cybernetic-agent-governance-engine/pull/986) (`closed` at `2026-11-30T12:33:00Z` after generating real GitHub Actions `app.id == 15368` check runs on both commits).
2. **Commit 1 — Deliberately cancelled check runs (`4b6cf45818094d9ba0383173f3d2fc6881dde028`, `committed_at = 2026-11-30T12:18:43Z`):**
   - Workflow run `46417986108` (`build`) was explicitly cancelled via `gh run cancel 46417986108` while required checks were `in_progress`, recording terminal `conclusion = "cancelled"` on:
     - `Pytest Logic Tests` (`run_id = 141845491668`, `suite_id = 125550823180`)
     - `Terraform Tests (gcp-gke, mock providers)` (`run_id = 141845492495`, `suite_id = 125550823180`)
3. **Commit 2 — Deliberately failing commit (`6ce558908f62eb03b355cd33c24e70af872a45ef`, `committed_at = 2026-11-30T12:28:22Z`):**
   - Planted a temporary red-team assertion under `tests/red_team/` (removed with the temporary probe branch deletion), triggering workflow run `46419291271` (`build`) and recording terminal `conclusion = "failure"` on:
     - `AI 600-1 Unit Tests` (`run_id = 141850045534`, `suite_id = 125554321928`)
     - `Pytest Logic Tests` (`run_id = 141849966870`, `suite_id = 125554321928`)
4. **Pre-grace vs. post-grace verification (`grace_minutes = 45`):**
   - **Pre-grace scan (`2026-11-30T12:45:37Z`):** `reconcile_main_check_results.py --ref spike/probe-171-2a --floor-sha 54e9421459e04d2cbaa06d263096d132ca000375 --no-ledger-check` returned `checked_commits = 0`, `in_grace_commits = 2`, `status = "PASS"`.
   - **Post-grace baseline read-back:** `Issue #874` was `CLOSED` (`status: PASS`, last cron run `46421313804` at `12:43:10Z`), and non-destructive inspection of `projects/<PROJECT_ID>/subscriptions/cage-staging-alerts-verify` showed `53` unique unacked messages (`0` acked, temporary leases cleared with `ackDeadlineSeconds=0`).
   - **Post-grace read-only dry run (`2026-11-30T13:17:50Z`, `49m28s` after Commit 2):** Confirmed `checked_commits = 2`, `in_grace_commits = 0`, `stopped_at_floor_sha = true`, `violation_count = 4` (`2` `failure` + `2` `cancelled`, exit `1`).

---

## 2. Live Dual-Sink Dispatch (`run 46427043913`)

Dispatched `.github/workflows/main-result-reconciler.yml` via `workflow_dispatch` on `main` (`ref = "spike/probe-171-2a"`, `grace_minutes = "45"`, `floor_sha = "54e9421459e04d2cbaa06d263096d132ca000375"`, `skip_ledger_check = true`):

- **Workflow execution:** Run [`46427043913`](https://github.com/google/cybernetic-agent-governance-engine/actions/runs/46427043913) (`2026-11-30T13:18:16Z`) exited `1` (`::error::[POAM-2026-171] FOUND VIOLATIONS (exit 1)`), after executing Step A (`--sync-github-issue`) and Step B (`--require-gcp-delivery`).
- **Sink A — Durable GitHub Issue `#874` (`main-check-reconciliation`):**
  - Reopened to `state = "OPEN"` at `2026-11-30T13:18:32Z` (`last-checked: 2026-11-30T13:18:30Z`, title `[POAM-2026-171] Post-merge required-check reconciliation: FAIL (4 violation(s) on spike/probe-171-2a)`).
  - Rendered all `4` violations (`6ce558908f62` `AI 600-1 Unit Tests` `failure`, `6ce558908f62` `Pytest Logic Tests` `failure`, `4b6cf4581809` `Pytest Logic Tests` `cancelled`, `4b6cf4581809` `Terraform Tests (gcp-gke, mock providers)` `cancelled`).
- **Sink B — GCP Pub/Sub `projects/<PROJECT_ID>/subscriptions/cage-staging-alerts-verify` (non-destructive pull, `55` unique messages, `0` acked, `ackDeadlineSeconds=0`):**
  - **`heartbeat` envelope:** `messageId = 23528726193201159` (`publishTime = 2026-11-30T13:18:33.786Z`, `ref = "spike/probe-171-2a"`, `checked_commits = 2`, `violation_count = 4`, `stopped_at_floor_sha = true`).
  - **`CRITICAL` `main_check_violation` envelope:** `messageId = 23538194944217231` (`publishTime = 2026-11-30T13:18:34.055Z`, `severity = "CRITICAL"`, `ref = "spike/probe-171-2a"`, `issue_url = "https://github.com/google/cybernetic-agent-governance-engine/issues/874"`, `violation_count = 4`, containing all four `failure`/`cancelled` violation records).

---

## 3. Clean Recovery & Ref Cleanup

1. Dispatched `main-result-reconciler.yml` on `main` (`run 46427332268`, `success` in `34s`, `updatedAt = 2026-11-30T13:20:35Z`), restoring Issue `#874` to `CLOSED` with `status: PASS` and `0` violations on `main`.
2. Deleted remote and local temporary branch `spike/probe-171-2a` (`git push origin --delete spike/probe-171-2a && git branch -D spike/probe-171-2a`).
