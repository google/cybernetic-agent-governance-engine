# RMF Step 7.6 System Disposition & Decommission Checklist (`POAM-2026-262`)

This runbook defines the CAGE system disposition procedure under **NIST SP 800-37 Rev 2 Step 7.6**, **NIST SP 800-53 `MP-6`, `AU-11`, `IA-4`, `AC-2`, `CA-6`**, and **NIST SP 800-88 Rev 1**. Automated execution and read-back verification are implemented in [`deployment/teardown.py`](../deployment/teardown.py).

---

## 1. Architectural Custody Split (`AU-11` vs. `MP-6`)

1. **Evidentiary WORM Custody Outlives Workload Decommission (`AU-11` / `AU-9(4)`):**
   In `prod` and `certification_mode = true`, [`infra/targets/gcp-gke/main.tf`](../infra/targets/gcp-gke/main.tf) (`terraform_data.evidence_domain_isolation_guard`) and [`infra/modules/evidence_domain/main.tf`](../infra/modules/evidence_domain/main.tf) require `evidence_project_id != project_id` (or `external_evidence_domain_enabled = true`):
   - `module.worm_bucket` (`<EVIDENCE_PROJECT_ID>-evidence-worm-<env>`) and `audit_logs_worm` (`<EVIDENCE_PROJECT_ID>-audit-logs-worm-<env>`) lock retention at `220752000` seconds (`2,555` days / 7 years) with `is_locked = true` and `prevent_destroy = true`.
   - `google_kms_crypto_key.evidence_cmek` (`destroy_scheduled_duration = "10368000s"`, 120 days) and content-addressed public signing key archives (`trust-anchors/signing-key-manifest-<sha256>.json`) live inside `<EVIDENCE_PROJECT_ID>`.
   - `offline_verifier_principal` is enforced never to reside in ephemeral workload `project_id`, guaranteeing 7-year read and offline signature verification after workload deletion.
2. **Operational Telemetry (`langfuse_event_upload`) Reclassification:**
   [`compliance/oscal/sp800-53-component-definition.yaml`](../compliance/oscal/sp800-53-component-definition.yaml) (`au-11`, `abd3ab8a-f0cf-439c-a0ee-8537cbf42b2b`) and Lula validations cite evidentiary WORM custody only — never Langfuse. Operational telemetry (`google_storage_bucket.langfuse_event_upload`) in [`infra/targets/gcp-gke/main.tf`](../infra/targets/gcp-gke/main.tf) therefore uses `7776000` seconds (`90` days, matching [`ISCM_STRATEGY.md`](../compliance/continuous-monitoring/ISCM_STRATEGY.md#L70)) in `prod`, `86400` seconds (`1` day) in non-prod enforcing postures, and unlocked `220752000` seconds in permissive `dev`.
3. **Locked-Bucket Early Sanitization Rule (`MP-6` / SP 800-88 Cryptographic Erasure):**
   When a retention-locked workload bucket (`langfuse-event-upload-*` within its `90`-day/`1`-day lock, or a historical legacy bucket under `2033` retention lock) is decommissioned before lock expiry, Google Cloud Storage prohibits deleting the ciphertext or bucket shell. Early sanitization **must** be performed via CMEK key-version destruction (`--crypto-erase-workload-cmek` destroying `cage-cmek-<env>` key versions) and **must** be recorded honestly as:
   > **`key destroyed, ciphertext retained under lien until <expiry_date>`** (`key_destroyed_ciphertext_retained_under_lien`)
   Never record a retention-locked bucket whose ciphertext remains on disk as media-wiped.

---

## 2. Authorizing Official (AO) Pre-Decommission Checklist

Confirm and record each gate before running destructive teardown:

- [ ] **AO Sign-Off (`CA-6`):** Obtain signed AO disposition authorization (`--ao-signoff-ref <TICKET_OR_MEMO_ID>`, mandatory for `--env prod`).
- [ ] **External Custody Boundary Verified (`AU-11`):** Confirm `<EVIDENCE_PROJECT_ID>` differs from workload `<PROJECT_ID>`, holds the intact `signing-key-manifest`, and grants read access to an out-of-project `offline_verifier_principal`.
- [ ] **Final Evidence Flush & Offline Read-Back:** Scale traffic writers down, allow `ComplianceBridge` WORM batching to flush remaining `cage:evidence:stream` records, and archive the terminal `CustodyVerifier` report + offline `BOUND_CHAIN_ROTATION` anchor.
- [ ] **Dry-Run Plan Review:** Execute [`deployment/teardown.py`](../deployment/teardown.py) with `--dry-run` first to verify detached persistent custody state addresses and scoped workload targets.

---

## 3. Execution Procedure ([`deployment/teardown.py`](../deployment/teardown.py))

1. **Dry-run review:**
   ```bash
   uv run python deployment/teardown.py \
     --project-id=<PROJECT_ID> \
     --evidence-project-id=<EVIDENCE_PROJECT_ID> \
     --env=prod \
     --region=us-central1 \
     --var-file=infra/targets/gcp-gke/prod.tfvars \
     --dry-run
   ```
2. **Execute decommission (workload compute, Cloud SQL, Memorystore, Secret Manager secrets, workload SAs/IAM revocation on persistent evidence bucket, and SP 800-88 CMEK erasure + signer disablement):**
   ```bash
   uv run python deployment/teardown.py \
     --project-id=<PROJECT_ID> \
     --evidence-project-id=<EVIDENCE_PROJECT_ID> \
     --env=prod \
     --region=us-central1 \
     --var-file=infra/targets/gcp-gke/prod.tfvars \
     --ao-signoff-ref=<AO_SIGNOFF_REF> \
     --crypto-erase-workload-cmek \
     --disable-workload-signers \
     --confirm-decommission=<PROJECT_ID> \
     --report-out=artifacts/decommission-<PROJECT_ID>.json
   ```
3. **Standalone post-teardown verification (`--verify-only`):**
   ```bash
   uv run python deployment/teardown.py \
     --project-id=<PROJECT_ID> \
     --evidence-project-id=<EVIDENCE_PROJECT_ID> \
     --env=prod \
     --region=us-central1 \
     --verify-only \
     --report-out=artifacts/post-teardown-<PROJECT_ID>.json
   ```

---

## 4. Post-Teardown Verification Criteria (`mp6_decommission_report_v1`)

[`deployment/teardown.py`](../deployment/teardown.py) fails closed (`exit 1`, `overall_status = "FAIL"`) unless read-back enumeration confirms all six workload disposition gates plus evidence custody survival:

1. **Compute (`kubernetes`):** Zero surviving GKE clusters (`clusters == []`) and zero surviving non-token Kubernetes Secrets.
2. **Cloud SQL (`cloud_sql`):** Zero surviving Cloud SQL instances and backups (`instances == []`).
3. **Memorystore (`memorystore`):** Zero surviving Redis / Valkey instances (`instances == []`).
4. **Secrets (`secret_manager`):** Zero surviving `cage-*`, `langfuse-*`, `compliance-*`, `gateway-*`, or `oscal-*` secrets in GCP Secret Manager.
5. **IAM & Service Accounts (`iam` / `evidence_custody`):** Zero surviving workload `cage-*` / `sa-cage-*` service accounts in `<PROJECT_ID>` (`IA-4` / `AC-2`), and zero `@<PROJECT_ID>.iam.gserviceaccount.com` bindings left on `<EVIDENCE_PROJECT_ID>-evidence-worm-<env>`. (Worked live rehearsal: `#1039` `35d3e0ea` verified `7` retired AgentSight resources destroyed and `cage-agentsight@<PROJECT_ID>.iam.gserviceaccount.com` removed with `0` WORM bucket bindings and `0` drift under `terraform plan -detailed-exitcode`.)
6. **GCS & KMS (`gcs` / `kms`):** Zero unexcused buckets or objects (including noncurrent versions), any locked telemetry bucket explicitly verified as `key_destroyed_ciphertext_retained_under_lien` (`cage-cmek-*` key versions `DESTROY_SCHEDULED` / `DESTROYED`), and `<EVIDENCE_PROJECT_ID>` WORM bucket confirmed present and `is_locked == true`.
