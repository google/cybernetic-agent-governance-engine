# POAM-2026-171 Criterion (2b) Absence Probe Log

> **Purpose:** Durable repository record of the live `POAM-2026-171` Closure Criterion `(2b)` absence-alarm and self-closure probe executed on `2026-11-29` against `cage-staging` (`<PROJECT_ID>`), preserving incident IDs, Pub/Sub `messageId`s (prior to subscription retention expiry), reconciler run records, and the Cloud Monitoring `condition_absent` lookback finding. Criterion `(2b)` alone does **not** close `POAM-2026-171`; Criteria `(1)` and `(2a)` remain Open.

---

## Baseline & Bounds (Recorded Ahead of `~16:50Z` Read-Back)

- **Last observed heartbeat (`main-check-reconciliation` Issue `#874`):** `2026-11-29T10:40:50Z` (head `00219b68112a3c68d386c42d3ab1f0f0bacd2f8b`, `15` commits checked)
- **Workflow disabled (`T0`):** `2026-11-29T12:28:43Z` ([`main-result-reconciler.yml`](../../.github/workflows/main-result-reconciler.yml), workflow ID `428373734`, `state = "disabled_manually"`)
- **Alert Policy:** `main_result_reconciler_absent` (`projects/<PROJECT_ID>/alertPolicies/1706391342094879720` in [`alert_routing.tf`](../../infra/targets/gcp-gke/alert_routing.tf), `condition_absent` `duration = "21600s"`, `alignmentPeriod = "300s"`, `auto_close = "1800s"`)
- **Expected Fire Windows:**
  - Series disappearance (`10:40:50Z + 21600s`): `~16:40:50Z`–`16:48Z`
  - Policy-observed absence (`12:28:43Z + 21600s`): `~18:28:43Z`–`18:40Z`

---

## Pre-Probe Floor & Drift Decision (`2026-11-29T14:41Z`)

- **Decision:** Keep `CAGE_MAIN_RECONCILER_FLOOR_SHA` pinned at `310dbeb1a8445d6e7e4d9cf283c2e6c0c5538ff9` (do **not** advance past the probe window) and record the `10:40:50Z` -> re-enable gap as the intentional Criterion `(2b)` absence window.
- **Empirical Verification (`reconcile_main_check_results.py --ref main --floor-sha 310dbeb1a8445d6e7e4d9cf283c2e6c0c5538ff9`):**
  - Read-only scan at `2026-11-29T14:41:29Z`: `checked_commits = 17` (`12cdc789..0343bb49`), `expected_check_count = 11`, `stopped_at_floor_sha = true`, **`violation_count = 0` (`status: "PASS"`)**.
  - Both `#963` (`8a064442`, completed `~12:30Z`) and `#964` (`12cdc789`, completed `~12:48Z`) already carried `11/11` green GitHub Actions (`app.id == 15368`) post-merge check runs on `main`, because disabling `main-result-reconciler.yml` paused only the 2-hourly observer, not `push` CI workflows.
  - Keeping `CAGE_MAIN_RECONCILER_FLOOR_SHA` unchanged avoided mutating `main` verifier state unnecessarily and let the first post-re-enable reconciler run verify `#963` and `#964` cleanly while recording the deliberate heartbeat absence gap.

```json
{
  "checked_commits": 17,
  "expected_check_count": 11,
  "floor_sha": "310dbeb1a8445d6e7e4d9cf283c2e6c0c5538ff9",
  "gcp_delivery": null,
  "github_issue": null,
  "head_sha": "12cdc78993ab40435ed6d58b1a46d0506ace7eba",
  "in_grace_commits": 0,
  "last_checked": "2026-11-29T14:41:29Z",
  "newest_checked_sha": "12cdc78993ab40435ed6d58b1a46d0506ace7eba",
  "oldest_checked_sha": "0343bb49e29fdc538098ea8ac705e4b90476bacd",
  "ref": "main",
  "repo": "google/cybernetic-agent-governance-engine",
  "require_ledger_check": true,
  "status": "PASS",
  "stopped_at_floor_sha": true,
  "violation_count": 0,
  "violations": []
}
```

---

## Execution Order & Isolation Protocol (`2026-11-29T16:48Z`–`17:00Z`)

1. Inspect live Cloud Monitoring incident on `alertPolicies/1706391342094879720` before re-enabling the reconciler.
2. Non-destructively pull `projects/<PROJECT_ID>/subscriptions/cage-staging-alerts-verify` (`modifyAckDeadline(ackDeadlineSeconds=0)`, zero acks) to capture the `open` Pub/Sub notification envelope.
3. Re-enable [`main-result-reconciler.yml`](../../.github/workflows/main-result-reconciler.yml) (`428373734`) and run a clean reconciliation pass so Issue `#874` and `custom.googleapis.com/cage/main_result_reconciler_heartbeat` resume.
4. Confirm self-closure on Cloud Monitoring and capture the `closed` Pub/Sub notification envelope before any unrelated `metrics_alerting.tf` Terraform changes (`POAM-2026-236`, `#966` `d7635755`) touched the staging monitoring stack.

---

## Observed Probe Execution Log (`2026-11-29T16:48Z`–`17:00Z`)

- **Step 1 — Cloud Monitoring Incident Capture (`16:48:16Z`, before re-enable):**
  - Alert `projects/<PROJECT_ID>/alerts/0.ofl79n40m4ir` **OPEN** at `openTime = 2026-11-29T16:47:43Z` (`started_at: 1795970863`) on policy `projects/<PROJECT_ID>/alertPolicies/1706391342094879720` (`cage-staging - Main Required-Check Reconciler Heartbeat Absent (CM-3 / CA-7)`, `CRITICAL`).
  - Heartbeat time series (`custom.googleapis.com/cage/main_result_reconciler_heartbeat`) confirmed silent from `2026-11-29T10:40:50Z` (`int64Value: 1`) through `16:48:19Z`.
- **Step 2 — Non-Destructive Pub/Sub Read-Back (`16:48:35Z`–`16:49:09Z`, before re-enable):**
  - Inspected `57` unique messages on `projects/<PROJECT_ID>/subscriptions/cage-staging-alerts-verify` (`0` acked, temporary `45s` leases cleared via `modifyAckDeadline(ackDeadlineSeconds=0)`).
  - Captured matching `open` Pub/Sub envelope **`messageId = 23576581638924739`**, `publishTime = 2026-11-29T16:47:45.039Z`, `incident_id = "0.ofl79n40m4ir"`, `state = "open"`, `summary = "The metric CAGE Main Required-Check Reconciler Liveness Heartbeat for <PROJECT_ID> with metric labels {ref=main} has not been seen for over 360 minutes."`.
- **Step 3 — Re-Enable & Dispatch (`16:49:22Z`–`16:53:35Z`):**
  - Confirmed Issue `#874` (`main-check-reconciliation`) still `CLOSED` with `last-checked: 2026-11-29T10:40:50Z` prior to re-enable.
  - Enabled `.github/workflows/main-result-reconciler.yml` (`428373734`) at `16:49:22Z` and dispatched `workflow_dispatch --ref main` -> run [`46286494973`](https://github.com/google/cybernetic-agent-governance-engine/actions/runs/46286494973) (`success`, `16:53:13Z`–`16:53:35Z`).
  - Issue `#874` updated (`16:53:31Z`): `last-checked: 2026-11-29T16:53:22Z`, `status: PASS`, `head-sha: 12cdc78993ab40435ed6d58b1a46d0506ace7eba`, `checked-commits: 17`, `violation-count: 0`, `stopped-at-floor: true` (`floor_sha: 310dbeb1a8445d6e7e4d9cf283c2e6c0c5538ff9` unchanged).
  - Heartbeat time series resumed: `('2026-11-29T16:53:22Z', {'int64Value': '1'})`.
- **Step 4 — Incident Self-Closure Confirmed (`16:56:40Z` / verified `17:00:47Z`):**
  - Cloud Monitoring alert `projects/<PROJECT_ID>/alerts/0.ofl79n40m4ir` transitioned to **`CLOSED`** on its own at **`closeTime = 2026-11-29T16:56:40Z`** (`ended_at: 1795971400`, `3m 18s` after the `16:53:22Z` heartbeat point resumed).
  - Non-destructive pull (`59` total unique messages inspected, `0` acked) captured matching `closed` Pub/Sub notification **`messageId = 23578309197055521`**, `publishTime = 2026-11-29T16:56:41.169Z`, `state = "closed"`, `summary = "The metric CAGE Main Required-Check Reconciler Liveness Heartbeat for <PROJECT_ID> with metric labels {ref=main} has started to come in again."`.
- **Step 5 — Downstream Unblock (`2026-11-29T17:11Z`+):**
  - Subsequent `POAM-2026-236` staging rollout (`#966` `d7635755`, `#965` `e900d626`, `#967` `867f5535`) proceeded only after Step 4 closed cleanly.

---

## Key Findings & Remaining `POAM-2026-171` Scope

- **`condition_absent` Semantics Resolved (`10:40:50Z` → `16:47:43Z` = `6h 06m 53s`):** Cloud Monitoring measured `duration = "21600s"` from the **last received metric sample** (`2026-11-29T10:40:50Z`, aligned over `alignmentPeriod = "300s"`), **not** from `T0` (`12:28:43Z` when the workflow was manually disabled). Reusable rule for future `condition_absent` policies: lookback clock anchors on last sample receipt, not producer shutdown time.
- **Why `57`–`59` Unacked Messages Sat on `cage-staging-alerts-verify` (Healthy Non-Destructive Read-Back Pool):** `subscriptions/cage-staging-alerts-verify` is intentionally a non-destructive inspection queue (see [`ALERT_QUEUE_READBACK.md`](ALERT_QUEUE_READBACK.md) and [`verify_alert_delivery.py`](../../scripts/verify_alert_delivery.py#L562-L653)). Scheduled `alert-delivery-check.yml` runs prune synthetic `alert_pipeline_heartbeat` messages and retain only the newest periodic `compliance-bridge` and `main_result_reconciler` `heartbeat` envelopes, while deliberately preserving (`nack` / `modifyAckDeadline=0`) historical operational incidents (including `0.ofl79n40m4ir` open + closed) and `main_check_violation` alerts within Pub/Sub retention.
- **`POAM-2026-171` Closure Criteria Status (`2b` alone does NOT close `171`):**
  - **Criterion `(1)` [OPEN]:** Pre-merge PR-skew refusal probe under ruleset `25966171` (`strict_required_status_checks_policy: true`).
  - **Criterion `(2a)` [OPEN]:** Observed dual-sink delivery (Issue `#874` + `cage-staging-alerts-verify` `main_check_violation`) from both a deliberately failing commit and a deliberately cancelled check run on a temporary probe ref.
  - **Criterion `(2b)` [SATISFIED `2026-11-29`]:** Observed incident open (`0.ofl79n40m4ir` at `16:47:43Z`), Pub/Sub `open` envelope (`23576581638924739`), heartbeat resumption (`16:53:22Z`, run `46286494973`), self-closure (`16:56:40Z`), and Pub/Sub `closed` envelope (`23578309197055521`).
  - **Criterion `(2c)` [ACTIVE / CONTINUOUS]:** [`repo-rules.yml`](../../.github/workflows/repo-rules.yml) enforcement on `main`.
  - **Decision Rule (`2026-11-30`):** If Criterion `(2a)` has not started by midday `2026-11-30`, both `(1)` and `(2a)` re-target to `2026-12-08` alongside `POAM-2026-193`.

---

## Side Effect Recorded After Step 5 (`2026-11-29T17:11Z`)

Applying `#966` (`d7635755`, PR head `5ab233bf`) via `deploy_all.sh --target gcp-gke --env staging` without `--var enable_e2e_advisor=true` removed four prior opt-in resources (`module.governed_advisor[0]` Deployment/Service and `module.inference_stub[0]` Deployment/Service), returning `cage-staging` to `staging.tfvars` defaults (`inference_backend = "none"`). [`staging_lifecycle.sh`](../../scripts/staging_lifecycle.sh#L281-L295) re-provisions `enable_e2e_advisor=true` automatically during Gate W / `W6`, whereas standalone `make test-gke-e2e` requires deploying with `--var enable_e2e_advisor=true`.
