# SC-7 Live GKE Dataplane V2 & `FQDNNetworkPolicy` Egress Probe Log

> **Purpose:** Durable repository record of live GKE Dataplane V2 (`anetd` / Cilium eBPF) positive and negative egress probes against `cage-staging` (`<PROJECT_ID>`, namespace `governance-stack`), providing direct enforcement-layer corroboration for OSCAL claim [`system-security-plan.yaml#74a3e718-b173-5fe8-9676-569fb691eec7`](../../compliance/oscal/system-security-plan.yaml) (control `SC-7`) and [`POAM_275_OIDC_PROBE_LOG.md`](POAM_275_OIDC_PROBE_LOG.md) Probe 3 (`www.googleapis.com` JWKS egress). Remaining `SC-7` partial scope (`*.googleapis.com` wildcard narrowing and an automated in-cluster negative egress probe Job) remains open under [`POAM-2026-152`](../POAM.md) and [`OSCAL_EVIDENCE_CLAIM_REGISTER.md`](../compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md).

---

## Measurement Invariant: Why Bare TCP `connect()` Is Vacuous Inside Linkerd-Meshed Pods

Inside Linkerd-injected pods (`linkerd.io/inject: enabled`), `linkerd-init` installs an `iptables` `OUTPUT` `REDIRECT` rule routing outbound TCP connections (outside UID `2102`) to `linkerd-proxy` on `127.0.0.1:4140`.

- A bare TCP connect (`socket.create_connection()`, `nc -z`, or `curl --connect-timeout` before sending bytes) completes a **local loopback three-way handshake with `linkerd-proxy`** before `linkerd-proxy` opens the upstream TCP socket across `eth0`.
- Consequently, bare TCP `connect()` succeeds against **every** destination — even destinations dropped at the eBPF layer by Cilium/`anetd`.
- Negative egress verification from a meshed pod must therefore (a) drive application/TLS bytes (`ssl.create_default_context().wrap_socket(...)` or full HTTPS request) **and** (b) corroborate the drop directly in `anetd` via `cilium monitor --related-to <ep-id> -t drop -t policy-verdict` (because `SSLEOFError` alone can have non-policy causes).

---

## Run 1 — `cage-staging` Live Positive/Negative TLS + `cilium monitor` Probe (`2026-12-02T14:58Z`)

- **Cluster:** `cage-staging` (`us-central1-a`, `<PROJECT_ID>`, `CAGE_DEPLOYMENT_REGION=US_FED`)
- **Cluster Network Config (`gcloud container clusters describe`):** `datapathProvider: "ADVANCED_DATAPATH"`, `enableFqdnNetworkPolicy: true`, `addonsConfig.dnsCacheConfig.enabled: true`
- **Target `gateway` Pod:** `gateway-568577c79f-zw2rq` (`3/3 Running`, `app=gateway`, IP `10.112.2.183`, node `gke-cage-staging-primary-node-pool-76da04f8-lc8p`, Cilium Endpoint `1281`)
- **Target `compliance-bridge` Pod:** `compliance-bridge-696bb9c46d-mfjm7` (`2/2 Running`, `app=compliance-bridge`)
- **Co-located `anetd` Pod:** `kube-system/anetd-gg8qx` (`3/3 Running`, `cilium:v1.19.4-gke1.36-gke.3`)

### 1. Policy Selection & Endpoint State (`anetd-gg8qx`)

- `CiliumEndpoint/gateway-568577c79f-zw2rq` (`id: 1281`, identity `11589`, `k8s:app=gateway`):
  - `POLICY (ingress) = Enabled`, `POLICY (egress) = Enabled`, `PolicyAuditMode: Disabled`, `PolicyEnforcement: default`
- `cilium bpf policy get 1281` (Egress) contains only:
  - DNS `:53` (`kube-system` / `node-local-dns` `10.112.2.5:53` redirected to proxy port `33997`)
  - Linkerd control-plane ports (`8080`, `8086`, `8090`), in-cluster peers (`compliance-bridge`, `langfuse-web`), Memorystore PSC `10.0.0.5/32:6379`, metadata `169.254.169.254/32:80`
  - Allowlisted FQDNs on `443/TCP`: `fqdn:*.googleapis.com`, `fqdn:metadata.google.internal`, `fqdn:us.i.posthog.com`, `fqdn:cloud.langfuse.com`, `fqdn:api.trade.gov`, `fqdn:www.treasury.gov` (zero `world` / `0.0.0.0/0` allow rules)
- `cilium fqdn cache list` recorded DNS interception lookups for EP `1281` (`cloudkms.googleapis.com.`, `huggingface.co.`, `metadata.google.internal.`).
- Pod netns check inside `deploy/gateway -c gateway`: `pid1 netns` and `self netns` matched (`net:[4026534724]`), confirming `kubectl exec` shares the pod network namespace.

### 2. Observed TLS Handshake Results

| Workload Pod | Target Host (`:443`) | Expected | Observed TLS Result |
|---|---|---|---|
| `deploy/gateway` | `cloudkms.googleapis.com` | **Allow** | `TLS OK: cloudkms.googleapis.com TLSv1.3` |
| `deploy/gateway` | `huggingface.co` | **Block** | `TLS BLOCKED: huggingface.co SSLEOFError [SSL: UNEXPECTED_EOF_WHILE_READING]` |
| `deploy/gateway` | `1.1.1.1` | **Block** | `TLS BLOCKED: 1.1.1.1 SSLEOFError [SSL: UNEXPECTED_EOF_WHILE_READING]` |
| `deploy/gateway` | `example.com` | **Block** | `TLS BLOCKED: example.com SSLEOFError [SSL: UNEXPECTED_EOF_WHILE_READING]` |
| `deploy/compliance-bridge` | `www.googleapis.com` | **Allow** | `compliance-bridge TLS OK: www.googleapis.com TLSv1.3` |
| `deploy/compliance-bridge` | `huggingface.co` | **Block** | `compliance-bridge TLS BLOCKED: huggingface.co SSLEOFError [SSL: UNEXPECTED_EOF_WHILE_READING]` |

*(By contrast, bare `socket.create_connection()` from `deploy/gateway` printed `CONNECTED` for `18.172.134.124:443`, `1.1.1.1:443`, and `104.20.23.154:443` due to the local `linkerd-proxy` `iptables REDIRECT` handshake.)*

### 3. Direct eBPF Enforcement Capture (`cilium monitor --related-to 1281 -t drop -t policy-verdict`)

```text
Policy verdict log: flow 0xbfdf5b9a local EP ID 1281, remote ID 5194, proto 17, egress, action redirect, auth: disabled, match L3-L4, 10.112.2.183:50867 -> 10.112.2.5:53 udp
Policy verdict log: flow 0xa3149a6b local EP ID 1281, remote ID 16778034, proto 6, egress, action allow, auth: disabled, match L3-L4, 10.112.2.183:38054 -> 173.194.192.95:443 tcp SYN
Policy verdict log: flow 0x24db31bc local EP ID 1281, remote ID world, proto 6, egress, action deny, auth: disabled, match none, 10.112.2.183:48990 -> 18.172.134.124:443 tcp SYN
xx drop (Policy denied) flow 0x24db31bc to endpoint 0, ifindex 369, file bpf_lxc.c:1956, , identity 11589->world: 10.112.2.183:48990 -> 18.172.134.124:443 tcp SYN
```

### 4. Conclusions

- **GKE Dataplane V2 + `FQDNNetworkPolicy` enforcement is active:** DNS is intercepted via Cilium DNS proxy (`action redirect` to `node-local-dns`), allowlisted FQDNs (`cloudkms.googleapis.com` on `gateway`, `www.googleapis.com` on `compliance-bridge`) complete `TLSv1.3`, and unlisted egress (`huggingface.co` `18.172.134.124:443`) is dropped at `bpf_lxc.c:1956` with `action deny ... identity 11589->world` / `xx drop (Policy denied)`.
- **Corroboration for [`POAM_275_OIDC_PROBE_LOG.md`](POAM_275_OIDC_PROBE_LOG.md) Probe 3:** Adding `www.googleapis.com` to `compliance_bridge_egress_allowed_fqdns` is load-bearing (`compliance-bridge` permits TLSv1.3 on port `443` to `www.googleapis.com` while blocking `huggingface.co`).
- **Remaining `SC-7` gap on `74a3e718-b173-5fe8-9676-569fb691eec7`:** This run is a manual operator verification; automating an in-cluster negative egress probe Job and narrowing `*.googleapis.com` (`POAM-2026-152`) remain required for `HOLDS`.
