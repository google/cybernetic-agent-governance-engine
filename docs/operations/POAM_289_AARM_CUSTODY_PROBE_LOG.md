# POAM-2026-289 Live AARM Report Latency, Lula Verification & Out-of-Window Fail-Closed Probe Log

> **Purpose:** Durable repository evidence record for closure of [`POAM-2026-289`](../POAM.md) against `cage-staging` (`us-central1-a`, `<PROJECT_ID>`, namespace `governance-stack`, `CAGE_DEPLOYMENT_REGION=US_FED`). Documents pre-fix failure measurements (`> 120s` timeouts, `42–49 min` archive scans), intermediate live rollout findings caught during remediation (`EVIDENCE_VERIFY_PREFIX="evidence"` window-prefix mismatch and `200m` CPU / `40`-thread pool starvation), post-fix live `GET /v1/aarm/conformance-report` latency (`1.94s`), `job.batch/lula-audit-verify` passing `lula-validation-aarm-vectors` (`25/26 satisfied`, `0 failed`), `custody_disclosure` surfacing `declared_gaps_outside_window: 1`, and live out-of-window tamper cache invalidation (`HTTP 409 EVIDENCE_CUSTODY_UNVERIFIED`).

---

## Before Baseline (`7d54c950` / `c113148e` Images, Pre-Fix)

- **Lula CronJob (`job.batch/lula-audit-verify`, `lula-audit-29936520`, `lula-audit-29936880`):** `22/26 satisfied`, `failed_count: 1` (`lula-validation-aarm-vectors` timed out against Lula's 30 s HTTP client timeout; `3` controls in `insufficient_traffic` tracked separately under `POAM-2026-284`).
- **`deploy/compliance-bridge` live profiling (`2026-12-02`):**
  - `GET http://127.0.0.1:3001/v1/aarm/conformance-report` timed out past `35s` and `120s` even immediately after `GET /v1/metrics/A.5.2` returned in `0.71s`.
  - Background `CustodyVerifier.verify_all()` ran `42–49 min` per cycle across `21,740+` historical batches back to `2026-10-02` (`gaps=1`, pre-F-94 `2026-11-09` `v1` `CHAIN_ROTATION` where `fda55cc0-0022-4991-b7f6-5dba329ffb3f` genesis links continuously to `81e05d86-195b-4788-8673-157295ab13a8` tail `previous_last_sequence=1812`, `previous_last_record_hash=7ffb272a...`).
  - Cold `24h` WORM read in `metrics.py` took `273.40s` (`2,601` batches on Python's 6-thread default executor), `list_keys` took `16.09s` (`5,220` keys) on `_raw_custody_cache` expiry, and `17`-control deduplication took `6.90s` warm.

---

## Remediation Rollouts & Intermediate Live Findings

1. **`#1024` (`23e19aad` — window scoping, disclosure, GCS pool, AARM pre-warm):**
   - Rolled via Cloud Build `0d1e9aaa-aa59-48b4-bff4-1143aeecdbcc` (`compliance-bridge:23e19aad`, `sha256:84dab814...`) onto `compliance-bridge-676f7b99c9-lxd29`.
   - **Live catch:** Returned `HTTP 409` (`evidence: archive contains no signed, verified evidence batches`) in `0.31s` because Terraform wires `EVIDENCE_VERIFY_PREFIX="evidence"` while objects live under `evidence-stream/YYYY/MM/DD/`, so `_date_prefixes_for_window("evidence", ...)` listed `evidence/2026/12/01/` (`0` keys) and missed `evidence-stream/2026/12/01/` (`2,860` keys in `1.31s`, `12/02`: `2,638` keys in `1.19s`). Cold `verify_window(24)` on `evidence-stream/` took `323.10s` at `cpu: 200m` and `sem=16`.
2. **`#1025` (`9d9ef0ec` — un-trailed `"evidence"` prefix resolution + startup warmup):**
   - Rolled via Cloud Build `6d7f2a51-3b23-4526-bf4d-e732a0110acf` (`compliance-bridge:9d9ef0ec`, `sha256:9611d48f...`) onto `compliance-bridge-7cff97bcbc-5fhws`.
   - **Live catch:** First AARM call returned `200 OK` (`294.00s`), confirming `verified_batches_in_window: 2783`, but still hit `25.0s` `asyncio.wait_for()` `gather` timeout (`DEGRADED u=11`), followed by `25.21s` on Call 2 and `> 30s` hangs on `/v1/metrics/A.5.3`. Live `kubectl top pod` measured `200m/200m` CPU saturation (`177.84` CPU-seconds burned over 17 min) and standalone cold `_read_cold_store_records_async` took `359.10s` (`2,837` batches at `pool: 16`), leaving orphaned `asyncio.to_thread()` workers blocked on `flight_lock` and exhausting `anyio`'s 40-thread pool.
3. **`#1026` (`bd78fb41` — single-flight cold `metrics.py`, `1000m` CPU limit, ordered boot warm, `A.5.3` pre-warm first):**
   - Rolled via Cloud Build `c3145f94-7db9-40e1-963e-c3302244b534` (`compliance-bridge:bd78fb41`, `sha256:58a70a07...`) + `terraform apply` (`module.compliance_bridge` + `module.lula_cron`) onto `compliance-bridge-b8f96f6fd-d2ghw` (`2/2 Running`).

---

## After Baseline (`bd78fb41`, `compliance-bridge-b8f96f6fd-d2ghw`, `2026-12-03T00:20Z–00:32Z`)

### 1. Startup Warmup & Endpoint Latency

| Probe | Before (`c113148e`) | After Boot Warm (`bd78fb41`, scan=`pending`) | After Full Scan (`bd78fb41`, scan=`complete`) |
|---|---|---|---|
| `CustodyVerifier` startup 24h window | n/a | `33s` (`00:20:55Z -> 00:21:28Z`, `1,434` batches) | Background full scan (`21,991` batches): **`~8m37s`** (`00:21:57Z -> 00:30:05Z`, vs `42–49 min`) |
| Startup `_warm_metrics_after_custody()` | n/a (`300s` wait) | `29s` (`00:21:28Z -> 00:21:57Z`) | Pre-warmed continuously (`600s` `_cold_store_custody_cache` TTL) |
| `GET /v1/aarm/conformance-report` | `> 120s` timeout | `2.68s` (first call), `1.49s` (second call) | **`1.94s`** (`status=200`) |
| `GET /v1/metrics/A.5.3` | `> 30s` hang (post-timeout) | `0.23s` (`total=8 rate=1.0`) | `0.23s` |
| `GET /v1/oscal/assessment-results` | `> 120s` timeout | `2.03s` | **`0.06s`** (`status=200`) |

### 2. Full-Archive `custody_disclosure` & OSCAL Properties (`2026-12-03T00:32:18Z`)

- `EvidenceVerifier` log (`00:30:05Z`):
  ```text
  [EvidenceVerifier] prefix=evidence verified=21991 failures=0 gaps=1 unsigned=0 posture=unstamped_v1
  ```
- `GET /v1/aarm/conformance-report` `custody_disclosure`:
  ```json
  {
    "custody_verified_window": "24h",
    "verified_batches_in_window": 1446,
    "declared_gaps_outside_window": 1,
    "declared_gaps_outside_window_details": [
      "2026-11-09 CHAIN_ROTATION (81e05d86-195b-4788-8673-157295ab13a8[1813..?])"
    ],
    "failures_outside_window": 0,
    "full_archive_scan_status": "complete",
    "summary": "custody_verified_window: 24h; declared_gaps_outside_window: 1 (2026-11-09 CHAIN_ROTATION (81e05d86-195b-4788-8673-157295ab13a8[1813..?]))"
  }
  ```
- `GET /v1/oscal/assessment-results` props: `evidence-custody-verified-batches="1446"`, `evidence-custody-verified-window="24h"`, `evidence-custody-declared-gaps-outside-window="1"`, `evidence-custody-full-archive-scan-status="complete"`.

### 3. Live Kubernetes Lula Job (`job.batch/lula-audit-verify`, `2026-12-03T00:23:11Z–00:24:07Z`)

- **`lula-validation-aarm-vectors`:** `Control ID: aarm-vectors | Status: satisfied` (`PASS: lula-validation-aarm-vectors`, `56s` total Job wall-clock runtime).
- **WORM Receipt (`cage_lula_audit_receipt_v1`):**
  ```json
  {
    "status": "INGESTED",
    "record_hash": "990a930cce31d5ab42c34b20ad2fb90a1ab5f4a8d384d8d101f679e9afe9c836",
    "summary": "lula_audit INSUFFICIENT_SAMPLE: 25/26 satisfied (1 not-satisfied [insufficient_sample]: lula-validation-a53)",
    "evaluated_count": 26,
    "satisfied_count": 25,
    "failed_count": 0,
    "insufficient_traffic_count": 0,
    "insufficient_sample_count": 1,
    "startup_grace_count": 2,
    "satisfied_controls": ["...","lula-validation-aarm-vectors","..."]
  }
  ```
  (`lula-validation-a53` `insufficient_sample` under `total_traces=8` and `startup_grace_count=2` remain tracked separately under `POAM-2026-284` and `POAM-2026-292`.)

### 4. Live Out-of-Window Tamper & Warm Cache Invalidation Probe — Cold-Boot Scope (`2026-12-03T00:31:57Z`)

Executed inside `compliance-bridge-b8f96f6fd-d2ghw` with a fresh `CustodyVerifier.from_env()` instance connected to live `gs://<PROJECT_ID>-evidence-worm-staging` and Cloud KMS trust anchors (`projects/<PROJECT_ID>/locations/us-central1/keyRings/cage-signing-staging/cryptoKeys/compliance-evidence/cryptoKeyVersions/1`), using a non-destructive in-memory read overlay for one historical object so the staging WORM bucket was not mutated:

1. Warm `await v.verify_for_citation(window_hours=24)`: `ok=True`, `verified=1438` (populating `v._verified_batches` only for `2026-12-02..12/03`), `elapsed=32.16s`.
2. Repeat cached `await v.verify_for_citation(window_hours=24)`: `ok=True`, `cache_len=1`, `elapsed=0.02ms`.
3. Overlay `evidence-stream/2026/10/02/81e05d86-195b-4788-8673-157295ab13a8/000000000000-000000000000.ndjson` (not yet in `v._verified_batches`) with tampered bytes -> `await v.verify_all(use_cache=True)` returned `ok=False`, `failures=2` (`content SHA-256 does not match the attestation` + chain sequence break), alongside `verified=21993`, `gaps=1`.
4. Subsequent non-fresh `await v.verify_for_citation(window_hours=24)` wiped the warm cache (`cache_len=0`) and raised `EvidenceVerificationError`, mapped by `_map_custody_verification_http_error()` to `HTTP 409 {"error": "EVIDENCE_CUSTODY_UNVERIFIED", ...}` — proving out-of-window tampering fails closed cleanly rather than falling under out-of-window rotation exclusion. Because `v` was freshly instantiated and had not cached `2026-10-02` prior to overlay injection, this probe exercised **Regime 1 (cold-boot / first-scan) detection**, not steady-state Cycle 2+ detection of an already-cached historical object.
5. Job `lula-audit-verify` deleted after verification (`zero` leftover test jobs in `governance-stack`).

---

### 5. Background Full-Archive Detection Regimes & Staging vs. Prod WORM Retention Verification

1. **Two detection regimes in `CustodyVerifier.run_forever()` ([`src/compliance_bridge/evidence_verifier.py`](../../src/compliance_bridge/evidence_verifier.py)):**
   - **Regime 1 — Cold-boot Cycle 1 (`O(chain_length)`):** On pod startup, `_verified_batches` contains only the warmed `24h` window, so the initial background `verify_all(use_cache=True)` downloads and KMS/hash-verifies every remaining historical batch (`~8m37s` measured across `21,991` batches at `1000m` CPU and `concurrency=32`). Cold-boot out-of-window time-to-detect is linear in total archive length (`detection latency ≈ Cycle 1 duration ≈ O(chain_length)`).
   - **Regime 2 — Steady-state Cycle 2+ (`O(keys)` listing + `O(new_batches)` reads every `_interval_s`):** Subsequent cycles call `verify_all(use_cache=True)`, and `_scan_keys()` (`evidence_verifier.py`, lines `1024–1026`) skips re-downloading `(attestation_key)` entries already in `_verified_batches`. Key listings and `_check_continuity()` still detect deletions or sequence breaks in `O(keys)`, whereas in-place content mutation of an already-cached batch between pod restarts is only prevented if bucket WORM retention forbids overwrite for that object's age (otherwise detection waits until a pod restart clears `_verified_batches`).
2. **Verified live staging WORM bucket lock (`gs://<PROJECT_ID>-evidence-worm-staging`, `2026-12-02`):**
   - `gcloud storage buckets describe gs://<PROJECT_ID>-evidence-worm-staging` and `gsutil retention get` verified:
     - `retention_policy.isLocked: true`, **`retention_policy.retentionPeriod: "86400"` (`1 Day` / `24h`)**, `effectiveTime: "2026-09-29T02:43:30.729000+00:00"`
     - `versioning_enabled: true`, `soft_delete_policy.retentionDurationSeconds: "604800"`, `public_access_prevention: "enforced"`, `uniform_bucket_level_access: true`
     - `default_kms_key: projects/<PROJECT_ID>/locations/us-central1/keyRings/cage-evidence-custody-keyring-staging/cryptoKeys/cage-evidence-cmek-key`
   - Per [`infra/targets/gcp-gke/main.tf`](../../infra/targets/gcp-gke/main.tf#L274) (`local.evidence_retention_period_seconds`) and [`infra/modules/worm_bucket/main.tf`](../../infra/modules/worm_bucket/main.tf#L62-L67), `prod` enforces `retentionPeriod = 220752000` (`7 years`, `isLocked = true`) so Regime 2 holds across the entire 7-year horizon, whereas `staging` uses the intentional short `86400s` (`24h`) locked retention window — objects older than `24h` in `staging` have aged out of bucket retention lock (`versioning_enabled = true`) and rely on Cycle 1 re-verification at pod restart rather than intra-pod Regime 2 re-reads.

