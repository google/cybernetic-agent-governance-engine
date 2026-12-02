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
