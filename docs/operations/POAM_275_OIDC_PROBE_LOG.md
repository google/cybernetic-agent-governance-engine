# POAM-2026-275 / POAM-2026-281 Live HITL OIDC & WebAuthn Probe Log

> **Purpose:** Append-only durable operational probe log (following the [`POAM_171_ABSENCE_PROBE_LOG.md`](POAM_171_ABSENCE_PROBE_LOG.md) convention) recording repeated live human-operator HITL authentication probes against `cage-staging` (`<PROJECT_ID>`): the initial OIDC commissioning baseline, future post-rebuild image regression runs, credential/OAuth-client rotations, and future WebAuthn ceremony runs under `POAM-2026-281`. Keeping this history here avoids accumulating ongoing operational evidence inside closed finding [`POAM-2026-275`](../POAM.md).

---

## Expected Regression Baseline (`allow_uncommissioned_webauthn = true`)

Because [`defer_escalate`](../../src/compliance_bridge/main.py) evaluates `require_human_operator_identity` and `ensure_human_operator_principal` **before** WebAuthn field presence, WebAuthn trust configuration (`load_webauthn_verifier_config_from_env()`), and Redis / `DeferQueue`, all four probes below exercise the live OIDC stack against a nonexistent deferral ID (`probe-nonexistent`) without mutating any deferral record.

Tunnel command (local port `3001` matches `DEFAULT_BRIDGE_URL` in [`scripts/cage_hitl_review.py`](../../scripts/cage_hitl_review.py); Service port `8085` forwards to `container_port = 3001` in [`infra/modules/compliance_bridge/main.tf`](../../infra/modules/compliance_bridge/main.tf)):

```bash
kubectl port-forward -n governance-stack svc/compliance-bridge 3001:8085
```

Target endpoint: `POST http://127.0.0.1:3001/v1/defer/probe-nonexistent/escalate`

| Probe | Request | Expected HTTP | Expected Error / Detail Substring | Invariant Verified |
|---|---|---|---|---|
| **1** | No token, body `{}` | `401` | `No verified operator identity found` | Unauthenticated requests fail closed |
| **2** | Valid JWT with 1 char flipped in JWS signature segment (segment 3), body `{}` | `401` | `JWT verification failed (InvalidSignatureError)` | Live out-of-band `kid` lookup + `RS256` signature check (not a malformed-header short-circuit) |
| **3** | Valid human OIDC JWT, body `{}` (no WebAuthn fields) | `400` | `WEBAUTHN_BINDING_REQUIRED` | `CAGE_OPERATOR_IDENTITY_ALLOW_OIDC=true`, live `FQDNNetworkPolicy` egress to `www.googleapis.com/oauth2/v3/certs`, out-of-band `kid` resolution, `RS256` verification, `iss`, `aud`, `exp`/`nbf`, and `sub` allowlist match all succeeded |
| **3b (CLI)** | `python3 scripts/cage_hitl_review.py --bridge-url http://127.0.0.1:3001 --oidc-token "$TOK" approve probe-nonexistent` | `400` | `WEBAUTHN_BINDING_REQUIRED` | End-to-end CLI approval path reaches the exact same WebAuthn gate |
| **4** | Valid human OIDC JWT + 5 dummy non-empty WebAuthn fields (`credential_id`, `client_data_json`, `authenticator_data`, `signature`, `challenge_binding`) | `503` | `WEBAUTHN_TRUST_UNCONFIGURED` (`CAGE_WEBAUTHN_RP_ID is not configured`) | `allow_uncommissioned_webauthn = true` fails closed at runtime before touching Redis |
| **6 (schema)** | Valid human OIDC JWT + unexpected body keys (e.g. `action`, `reason`) | `422` | `extra_forbidden` | Pydantic strict request schema enforced post-OIDC auth |

*(Once a browser HITL approval UI with a registered HTTPS domain is commissioned under `POAM-2026-281` and `allow_uncommissioned_webauthn = false`, update Probe 4's expected failure from `503 WEBAUTHN_TRUST_UNCONFIGURED` to cryptographic assertion rejection, and add a real WebAuthn ceremony probe.)*

---

## Run 1 — Initial Live Staging OIDC Commissioning Baseline (`2026-12-01T23:40Z`)

- **Cluster:** `cage-staging` (`us-central1-a`, `<PROJECT_ID>`)
- **Terraform config SHA:** `5ff65036` (post-`#1007` `5145c5c7`, `#1006` `697f3db2`, `#1008` `e8ab7d61`, `#1009` `5ff65036`)
- **Container image tag:** `5ab233bf` (`2026-11-29`, deliberate config-only apply isolating OIDC config from `44` subsequent commits on `main`)
- **Apply summary:** `Apply complete! Resources: 3 added, 9 changed, 1 destroyed.` (stale aborted `OperationTypePlan` GCS lock `1796149079034495` from `2026-12-01T18:17:58Z` cleared first after verifying zero running local `terraform` processes; `module.gke` unchanged; both live `authorized_networks` CIDRs preserved)
- **Rollout health (`0` restarts across all 4 rolled-out deployments):**
  - `compliance-bridge-69dccd5fbc-tmkst` — `2/2 Running`
  - `gateway-f74d679d7-25jw7` — `3/3 Running`
  - `reconciliation-worker-67c4f94f99-6zjp4` — `2/2 Running`
  - `gateway-canary-666cffd8f8-lnllc` — `2/2 Running`
- **Active staging OIDC posture (set in gitignored `terraform.auto.tfvars` under `infra/targets/gcp-gke/`):**
  - `operator_oidc_issuer`: `https://accounts.google.com`
  - `operator_jwks_uri`: `https://www.googleapis.com/oauth2/v3/certs` (`www.googleapis.com` added to `compliance_bridge_egress_allowed_fqdns` in the same apply)
  - `operator_oidc_audience`: `32555940559.apps.googleusercontent.com` (shared public `gcloud` CLI client ID — staging only; `prod`/`production` refused by precondition added in `#1010` `0d88cbfa`; single-control / cross-service replay caveat recorded under `POAM-2026-275`)
  - `trusted_operator_identities`: `["1033****"]` (`21`-digit numeric Google OIDC `sub`, masked)
  - `allow_uncommissioned_webauthn`: `true` (`CAGE_WEBAUTHN_RP_ID` / `CAGE_WEBAUTHN_ALLOWED_ORIGINS` cleared from `console.cage.example` to empty/`null`)
- **Linkerd finding:** Linkerd inbound policy did **not** block `kubectl port-forward` to `svc/compliance-bridge:8085`.
- **Negative port-forward proof (`2026-12-01T23:40Z`):** `kubectl port-forward -n governance-stack svc/compliance-bridge 3002:3001` exited with `error: Service compliance-bridge does not have a service port 3001`, empirically confirming the stale `3001:3001` invocation in [`scripts/cage_hitl_review.py`](../../scripts/cage_hitl_review.py) and [`docs/architecture/DEFERRAL_QUEUE.md`](../architecture/DEFERRAL_QUEUE.md) (fixed to `3001:8085`).

### Observed Results (`2026-12-01T23:40Z`)

| Probe | Observed HTTP | Observed Response (Masked) | Result |
|---|---|---|---|
| **1** (no token) | `401` | `No verified operator identity found. Required: OIDC JWT (if CAGE_OPERATOR_IDENTITY_ALLOW_OIDC=true)...` | **PASS** |
| **2** (flipped JWS sig) | `401` | `OIDC JWT validation failed: JWT verification failed (InvalidSignatureError)` | **PASS** |
| **3** (valid OIDC, `{}`) | `400` | `{"detail":{"error":"WEBAUTHN_BINDING_REQUIRED",...,"defer_id":"probe-nonexistent"}}` | **PASS** |
| **3b** (CLI `approve`) | `400` | `{"detail":{"defer_id":"probe-nonexistent","error":"WEBAUTHN_BINDING_REQUIRED",...}}` | **PASS** |
| **4** (valid OIDC + 5 dummy WebAuthn fields) | `503` | `{"detail":{"error":"WEBAUTHN_TRUST_UNCONFIGURED","message":"CAGE_WEBAUTHN_RP_ID is not configured; cannot verify WebAuthn assertion","defer_id":"probe-nonexistent"}}` | **PASS** |
| **6** (valid OIDC + extra body keys) | `422` | `extra_forbidden` (`action`, `reason`) | **PASS** |

### Pod Log Excerpt (`deploy/compliance-bridge -c compliance-bridge`, Masked)

```text
INFO:     127.0.0.1:42298 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 401 Unauthorized
2026-12-01 23:40:47,535 WARNING [src.compliance_bridge.oidc_verifier] OIDC JWT signature/claim verification failed: InvalidSignatureError
2026-12-01 23:40:47,536 WARNING [compliance_bridge.auth] OIDC operator assertion rejected: JWT verification failed (InvalidSignatureError)
INFO:     127.0.0.1:42312 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 401 Unauthorized
INFO:     127.0.0.1:42318 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 400 Bad Request
2026-12-01 23:40:48,030 ERROR [compliance_bridge] [defer/escalate] Out-of-band WebAuthn trust configuration unavailable: CAGE_WEBAUTHN_RP_ID is not configured; cannot verify WebAuthn assertion
INFO:     127.0.0.1:42322 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 503 Service Unavailable
```

- **Cleanup verified:** `port-forward` terminated in `trap`; zero running `port-forward` processes remained.
- **Note on `POAM-2026-282`:** Not yet remediated at Run 1 (`5ab233bf` images); once `POAM-2026-282` lands and images are rebuilt via Cloud Build, append **Run 2** below (and optionally add a Service Account `.gserviceaccount.com` rejection check).

---

## Run 2 — Post-Rebuild Regression Run on `c113148e` Images (`2026-12-02T02:08Z`)

- **Cluster:** `cage-staging` (`us-central1-a`, `<PROJECT_ID>`)
- **Terraform config SHA:** `c113148e`
- **Container image tag:** `c113148e` (Cloud Build + Binary Authorization attested via `scripts/build_images.sh` for `gateway`, `agentsight-ui`, `compliance-bridge`, `lula`; third-party images unchanged from `staging.tfvars`):
  - `compliance-bridge` & `reconciliation-worker`: `gcr.io/<PROJECT_ID>/compliance-bridge@sha256:50852009b25419835acd9c0aad5c950e3c4782497de135f9087676158b7a37b7`
  - `gateway` & `gateway-canary`: `gcr.io/<PROJECT_ID>/gateway@sha256:a3a351e3d61a4b4e74a2b5a5f4aa8add26abfc8a22539ac7c01642d478410e53`
  - `agentsight-ui`: `gcr.io/<PROJECT_ID>/agentsight-ui@sha256:9c3a444e9be6f96c6b673c06150bab568772a391f4060a2b63559c536f4ce4e1`
  - `lula`: `gcr.io/<PROJECT_ID>/lula@sha256:9a078696e0774de3780712fcb52adea9a028ac41a25d1df8790fe7b46fa55967`
- **Apply summary:** `Apply complete! Resources: 0 added, 7 changed, 0 destroyed.` (ships `44`+ commits since `5ab233bf`, including `POAM-2026-267..280`, `#1007` `5145c5c7`, and `#1013` `3ba5b386`; `dataplane_v2_network_logging` Helm release also updated in-place).
- **Rollout health (`0` restarts across all 5 rolled-out deployments):**
  - `compliance-bridge-696bb9c46d-mfjm7` — `2/2 Running`
  - `gateway-568577c79f-zw2rq` — `3/3 Running`
  - `gateway-canary-5d8b67879d-zgg6h` — `2/2 Running`
  - `agentsight-ui-595849cf48-p2f9v` — `2/2 Running`
  - `reconciliation-worker-6598c94d68-5lt8m` — `2/2 Running`
- **Significance of Probe 3 on `c113148e` (`POAM-2026-280` / `#1007`):** Because `c113148e` is the first running `compliance-bridge` image with the `DEFAULT_OPERATOR_OIDC_AUDIENCE` fallback removed (`#1007` `5145c5c7`), Probe 3 reaching `400 WEBAUTHN_BINDING_REQUIRED` proves `CAGE_OPERATOR_OIDC_AUDIENCE` is genuinely configured and enforced at runtime rather than falling back to a compiled default (which Run 1 on `5ab233bf` could not prove).

### Observed Regression Results (`2026-12-02T02:08Z`)

| Probe | Baseline (Run 1) | Observed HTTP (Run 2) | Observed Response (Masked) | Result |
|---|---|---|---|---|
| **1** (no token) | `401` | `401` | `No verified operator identity found. Required: OIDC JWT (if CAGE_OPERATOR_IDENTITY_ALLOW_OIDC=true)...` | **PASS (no regression)** |
| **2** (flipped JWS sig) | `401` (`InvalidSignatureError`) | `401` | `OIDC JWT validation failed: JWT verification failed (InvalidSignatureError)` | **PASS (no regression)** |
| **3** (valid OIDC, `{}`) | `400` (`WEBAUTHN_BINDING_REQUIRED`) | `400` | `{"detail":{"error":"WEBAUTHN_BINDING_REQUIRED",...,"defer_id":"probe-nonexistent"}}` | **PASS (proves `#1007` live)** |
| **3b** (CLI `approve`) | `400` (`WEBAUTHN_BINDING_REQUIRED`) | `400` | `{"detail":{"defer_id":"probe-nonexistent","error":"WEBAUTHN_BINDING_REQUIRED",...}}` | **PASS (no regression)** |
| **4** (valid OIDC + 5 dummy WebAuthn fields) | `503` (`WEBAUTHN_TRUST_UNCONFIGURED`) | `503` | `{"detail":{"error":"WEBAUTHN_TRUST_UNCONFIGURED","message":"CAGE_WEBAUTHN_RP_ID is not configured; cannot verify WebAuthn assertion","defer_id":"probe-nonexistent"}}` | **PASS (no regression)** |
| **6** (valid OIDC + extra body keys) | `422` (`extra_forbidden`) | `422` | `extra_forbidden` (`action`, `reason`) | **PASS (no regression)** |

### Pod Log Excerpt (`deploy/compliance-bridge -c compliance-bridge`, Masked)

```text
INFO:     127.0.0.1:52844 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 401 Unauthorized
2026-12-02 02:08:11,751 WARNING [src.compliance_bridge.oidc_verifier] OIDC JWT signature/claim verification failed: InvalidSignatureError
2026-12-02 02:08:11,751 WARNING [compliance_bridge.auth] OIDC operator assertion rejected: JWT verification failed (InvalidSignatureError)
INFO:     127.0.0.1:52848 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 401 Unauthorized
INFO:     127.0.0.1:52858 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 400 Bad Request
2026-12-02 02:08:12,177 ERROR [compliance_bridge] [defer/escalate] Out-of-band WebAuthn trust configuration unavailable: CAGE_WEBAUTHN_RP_ID is not configured; cannot verify WebAuthn assertion
INFO:     127.0.0.1:52864 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 503 Service Unavailable
INFO:     127.0.0.1:52866 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 422 Unprocessable Entity
INFO:     127.0.0.1:44844 - "POST /v1/defer/probe-nonexistent/escalate HTTP/1.1" 400 Bad Request
```

- **Live `POAM-2026-282` (`#1013`) SA `.gserviceaccount.com` check — unconstructable by outer controls (defense in depth working, not a verification gap):** Proving `#1013`'s `email`-claim rejection *independently* of the `sub` allowlist on `cage-staging` would require (a) minting an SA ID token via `--impersonate-service-account` and (b) enrolling that SA's numeric `sub` in `CAGE_TRUSTED_OPERATOR_IDENTITIES`. Both preconditions are blocked by outer controls: least-privilege IAM refuses user accounts `iam.serviceAccountTokenCreator` (`gcloud auth print-identity-token --impersonate-service-account=...` returned `PERMISSION_DENIED` across `sa-cage-deployer`, `cage-alert-verifier`, `cage-partner-harness`, `cage-cloudbuild-staging`, and `cage-gateway`), and the human-only enrollment invariant (`POAM-2026-196` / `POAM-2026-282`, backed by Terraform refusing `.gserviceaccount.com` entries in `trusted_operator_identities`) forbids placing an SA principal into `CAGE_TRUSTED_OPERATOR_IDENTITIES`. In short, the outer controls prevent constructing the misconfigured state that the inner runtime `email`-claim guard covers; that inner invariant (`HTTP 403` when an SA's numeric `sub` *is* in the allowlist) is verified directly by [`test_gserviceaccount_email_with_numeric_sub_refused_even_when_allowlisted`](../../tests/unit/governance/test_hitl_operator_identity.py#L622-L683).
- **Cleanup verified:** `port-forward` terminated in `trap`; zero running `kubectl port-forward` processes remained.

---

## Run 3 — Live `lula-audit-verify` Post-RBAC Apply (`POAM-2026-283`, `2026-12-02T13:20Z`)

- **Cluster:** `cage-staging` (`us-central1-a`, `<PROJECT_ID>`)
- **Container images unchanged (`c113148e`):** Targeted Terraform apply updated `module.lula_cron[0]` only (`terraform -chdir=infra/targets/gcp-gke apply -var-file=staging.tfvars -var-file=image_digests.c113148e.tfvars.json -target=module.lula_cron`: `Apply complete! Resources: 0 added, 3 changed, 0 destroyed.` — updated `kubernetes_cluster_role_v1.lula_reader`, `kubernetes_config_map_v1.lula_specs` [`cage.io/lula-specs-sha256`: `0e67ee24...` -> `f6266742...`], and `kubernetes_cron_job_v1.lula_audit`).
- **Live RBAC Subject Access Reviews (`system:serviceaccount:governance-stack:cage-lula-sa`):**
  - `kubectl auth can-i list validatingadmissionpolicies.admissionregistration.k8s.io`: `yes` (previously `no`)
  - `kubectl auth can-i list servers.policy.linkerd.io -n governance-stack`: `yes`
  - `kubectl auth can-i list authorizationpolicies.policy.linkerd.io -n governance-stack`: `yes`
  - `kubectl auth can-i get secrets/gateway-secrets -n governance-stack`: `yes`
  - `kubectl auth can-i list secrets -n governance-stack`: `no` (proves `#1000`'s least-privilege Role narrowing remains intact)
- **Trigger command:** `kubectl create job -n governance-stack lula-audit-verify --from=cronjob/lula-audit` (pod `lula-audit-verify-zhvjh`, completed audit pass at `2026-12-02T13:20:09Z`; sealed WORM receipt `record_hash=12d5acc46597d21c6c43b55eb48a97953c65f0e8ba616125f76b939f9fc0ef07`).

### Before vs. After (`cage-staging`, Same `c113148e` Runtime Deployments)

| Run | Satisfied | `ia3` | `ia5` | Remaining `not-satisfied` (Separate Open Items) |
|---|---|---|---|---|
| **Before:** `job.batch/lula-audit-29936880` (`12:00Z`) | `20/26` | `not-satisfied` (`NOT evaluated` RBAC `403` on CRDs) | `not-satisfied` (`NOT evaluated` `LIST secrets` `403`) | `aarm-vectors` (`failed`: 30s timeout), `a52`/`a53`/`a92` (`insufficient_traffic`, `POAM-2026-284`) |
| **After:** `job.batch/lula-audit-verify` (`13:20Z`) | `22/26` | **`satisfied`** (`PASS: lula-validation-ia3`) | **`satisfied`** (`PASS: lula-validation-ia5`) | `aarm-vectors` (`1 failed`: 30s timeout), `a52`/`a53`/`a92` (`3 insufficient_traffic`, `POAM-2026-284`) |

### `lula-audit` Receipt & Control Excerpt (`job.batch/lula-audit-verify`)

```text
Control ID | Status
ia3        | satisfied
  •  OSCAL artifact written to: /tmp/lula-validation-ia3.yaml
PASS: lula-validation-ia3

Control ID | Status
ia5        | satisfied
  •  OSCAL artifact written to: /tmp/lula-validation-ia5.yaml
PASS: lula-validation-ia5

Sealed lula_audit assessment-results via /v1/infra/events: status=INGESTED record_hash=12d5acc46597d21c6c43b55eb48a97953c65f0e8ba616125f76b939f9fc0ef07 (22/26 satisfied, 4 not-satisfied)
{"cage_lula_audit_receipt_v1":{"status":"INGESTED","record_hash":"12d5acc46597d21c6c43b55eb48a97953c65f0e8ba616125f76b939f9fc0ef07","summary":"lula_audit FAIL: 22/26 satisfied (1 failed: lula-validation-aarm-vectors; 3 insufficient_traffic: lula-validation-a52,lula-validation-a53,lula-validation-a92)","evaluated_count":26,"satisfied_count":22,"failed_count":1,"insufficient_traffic_count":3,"insufficient_sample_count":0,"startup_grace_count":0,"satisfied_controls":[...,"lula-validation-ia3","lula-validation-ia5",...],"startup_grace_controls":[]}}
```

