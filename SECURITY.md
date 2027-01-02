# Security Policy

## Supported Versions

Security fixes land exclusively on `main`; older release tags do not receive backports.

| Version | Supported |
|---|---|
| `main` (post-`v4.2.1`) | ✅ Active (receives all security fixes) |
| `4.2.1` | ⚠️ Update to `main` (or the next release) for fixes published after `v4.2.1` |
| `< 4.2.1` (`4.2.0`, `4.1.4`, `4.1.3`, `4.1.2`, `4.1.1`, `4.1.0`, `4.0.x`, `3.x`, `2.x`) | ❌ No |

## Security Advisories

Published security advisories, affected ranges, CVSS vectors, and fix commits are maintained canonically on GitHub:

- **[Published GitHub Security Advisories](https://github.com/google/cybernetic-agent-governance-engine/security/advisories)**

Every published GitHub Security Advisory has an in-repository trace row below, mechanically verified against GitHub's `security-advisories?state=published` API and `main` git ancestry by [`scripts/check_advisory_traces.py`](scripts/check_advisory_traces.py) (remediated advisories cite `main` commit SHAs; advisories published ahead of a fix — e.g. already-public disclosures — carry `` `Unfixed` (<why> since `YYYY-MM-DD`; review by `YYYY-MM-DD`) `` with a bounded review deadline until fixed):

| Advisory | Published | Severity | Fix on `main` | Summary |
|---|---|---|---|---|
| `GHSA-hq43-7vrg-6v42` | `2027-01-02` | Medium | `8069b05b` (`#1236`, `v4.2.1`, `conformance-v0.5.2`, **PH-01** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | `Profile.POST_HITL` restricted [`POST_HITL_READ_ONLY_STAGES`](src/gateway/governance/governor/pipeline.py) to `{"opa", "warrant"}`, skipped telemetry/state-dependent Phase 1 domain tiers (`revalidated_after_approval = False`), and [`trace_conformance.py`](proof/trace_conformance.py) `_coverage()` checked only `"opa"` under `POST_HITL`; expanded post-approval revalidation to `"stpa"`, `"confidence"`, and all six dynamic Phase 1 domain tiers and enforced `"stpa"`/`"opa"`/`"confidence"` coverage in `cage-conformance >= 0.5.2` (workloads must be re-executed against `>= 4.2.1`) |
| `GHSA-vmqg-g76q-9mxg` | `2027-01-02` | Medium | `e47c382d` (`#1234`, `v4.2.1`, `client-v0.7.2`, **VG-01** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | `_check_expected_binding()` in [`commit_outcome.py`](src/gateway/governance/commit_outcome.py) and [`outcomes.py`](packages/cage-client/src/cage_client/outcomes.py) skipped comparison when `tool_name` or `idempotency_key` was `None` (or allowed blank expectations), letting unbound wire payloads satisfy `expected_tool_name`/`expected_idempotency_key`; now fails closed on `None` or whitespace-only values |
| `GHSA-v2v6-f2p7-43h5` | `2027-01-02` | Medium | `e47c382d` (`#1234`, `v4.2.1`, **VG-01** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | Pre-wrapped empty/non-string `requestId`, `idempotencyKey`, `bundleId`, blank `nonce`, invalid `timestamp_ms`, untrusted error-payload `requestId` overrides, and missing `thread_id`/`evidence_hash` checks weakened correlation and receipt verification in [`provider_06/adapter.py`](src/integrations/provider_06/adapter.py) (alongside [`provider_07`](src/integrations/provider_07/adapter.py), [`provider_08`](src/integrations/provider_08/adapter.py), [`actuator_02`](src/integrations/actuator_02/adapter.py), and [`actuator_03`](src/integrations/actuator_03/adapter.py)); hardened upfront type/non-empty validation and re-pinned `protected_baseline.json` (`sequence: 8`) |
| `GHSA-qrqh-vfv3-m234` | `2027-01-02` | Medium | `e47c382d` (`#1234`, `v4.2.1`, **VG-01** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | `_check_policy_pin()` in [`governor.py`](src/gateway/governance/governor/governor.py) checked `if policy_version_id is not None:` without rejecting blank/whitespace strings or uninitialized `ControlRegistry().active_hash == ""`, letting empty pins match an uninitialized registry (`"" == ""`); now rejects non-string/whitespace `policy_version_id` and fails closed when `active_hash` is empty |
| `GHSA-8836-rxmp-xcw6` | `2027-01-02` | Medium | `c6d8b700` (`#1230`, `v4.2.0`) | [`scrub_pii()`](src/gateway/infrastructure/privacy.py) compiled only four plaintext patterns without IBAN, Luhn PAN, BIC, credential, or bounded encoded-layer (Base64/hex/URL) detection, so encoded PII and plaintext IBANs passed [`inference_proxy.py`](src/gateway/server/inference_proxy.py) `_scrub_outbound_body()` and `_mask_output()` unchanged while emitting `INFERENCE_PROXY_PII_SCRUB_PASS`; unified with [`PIISanitizer`](src/gateway/governance/pii_sanitizer.py) via single-pass [`sanitize_pii_text()`](src/gateway/governance/pii_sanitizer.py) sharing [`scan_projections()`](src/gateway/governance/scan_normalization.py) caches (reported and initial fix prototyped by `@Bhavesh189`) |
| `GHSA-pf96-cc98-qqg6` | `2026-12-30` | Medium | `3bc5d6bf` (`#1201`, `v4.2.0`) | [`scan_projections()`](src/gateway/governance/scan_normalization.py) and [`scan_projections_with_map()`](src/gateway/governance/scan_normalization.py) delegated digit folding solely to `NFKC`, leaving `60` non-compatibility Unicode `Nd` blocks (`600` code points, e.g. Arabic-Indic, Devanagari) un-folded while regex `\d` matched all `Nd` scripts and validators checked ASCII `0`–`9` (allowing redaction/Stage 1 bypass and false SSN redaction); fixed with `_DECIMAL_DIGIT_FOLD` folding all Unicode `Nd` blocks to ASCII (`#868` Phase 2, reported by `@oyesanyf`, fix contributed by `@imshubhampy`) |
| `GHSA-fxjh-42v5-m4pv` | `2026-12-29` | Medium | `005e95e4` (`#1191`, `v4.1.4`), `83cb9876` (`#1192`, `v4.1.4`, **PE-2** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | [`submit_evidence()`](src/integrations/provider_08/adapter.py) returned `seal_hash` without validating echoed `evidence_hash` or `thread_id`, kept `seal_hash`/`sealed_at` on `PROVIDER_08_ANCHOR_DEFERRED` errors, accepted blank `evidence_hash`, and leaked `TypeError` on non-object JSON responses (reported and initial `evidence_hash` binding contributed by `@Icon369`) |
| `GHSA-cj47-j7m9-7fx5` | `2026-12-29` | Medium | `005e95e4` (`#1191`, `v4.1.4`) | [`scan_projections()`](src/gateway/governance/scan_normalization.py) and `ProjectionMap` left `55` non-whitespace `Cc` controls, unassigned `Cn` default-ignorables (`U+FFF0`–`U+FFF8`, `U+E0080`–`U+E00FF`, `U+E01F0`–`U+E0FFF`), and `U+1D159` intact (`isascii()` fast-path skew on `.sub()` PII redaction); stripped consistently across `_ALWAYS_STRIP_RE`, `BLANK_GLYPHS`, and `ProjectionMap` |
| `GHSA-c93v-98g5-gxfm` | `2026-12-29` | Medium | `005e95e4` (`#1191`, `v4.1.4`) | [`inference_proxy.py`](src/gateway/server/inference_proxy.py) exempted `_BINARY_CONTENT_KEYS` (`data`/`file`/`audio`/`image_url`/`input_audio`) unconditionally by key name and omitted `messages[*].role` and tool-call IDs from input scanning; gated media skips strictly on verified content-part binary payloads, enforced `_ALLOWED_MESSAGE_ROLES`, scrubbed allowlisted outbound payload fields, and failed closed on empty/zero-choice SSE streams |
| `GHSA-c6j2-2frw-5rxp` | `2026-12-26` | Medium | `a683b059` (`#1186`, `v4.1.3`, **IP-01** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | Regex `.sub()` PII and credential redactors ran on raw unnormalized text, allowing invisible/fullwidth evasions and partial redactions (`ali\u200bce@example.com`) reporting success while leaving PII prefixes; fixed with run-length `ProjectionMap` substitution and `128 KiB` default proxy body cap (`POAM-2026-332` open for synchronous `uvloop` scrubbing) |
| `GHSA-4632-wrcr-rfcr` | `2026-12-26` | Medium | `1e987550` (`#1183`, `v4.1.2`) | `trigger_safety_intervention("")` cleared an active `safety_violation` kill switch and skipped Redis TTL on `redis.asyncio` (`inspect.iscoroutinefunction` returned `False`), while `_check_safety_interrupt()` treated `""` as unlocked |
| `GHSA-3m8h-v8pc-2g7q` | `2026-12-26` | Medium | `2b5923e0` (`#1184`, `v4.1.2`) | `inference_proxy` forwarded outbound prompt/message bodies unscrubbed while unconditionally emitting `INFERENCE_PROXY_PII_SCRUB_PASS` (`A.9.2`) with no failure event type; `lula-validation-a92.yaml` overstated active Presidio Colang output flows |
| `GHSA-mg6c-vq9j-4jcq` | `2026-11-28` | Medium | `f8380e4d` (`#960`, `v4.1.1`) | Deterministic Stage 1 text scanners and offline eval screens: blank glyphs (`U+2800`, `U+115F`, `U+1160`, `U+3164`, `U+FFA0`) and non-ASCII whitespace (`U+2028`, `U+2029`, `U+1680`) evaded pattern checks lacking shared [`scan_projections()`](src/gateway/governance/scan_normalization.py) normalization and AST adoption gate [`check_scan_normalization.py`](scripts/check_scan_normalization.py) |
| `GHSA-xm4c-x85r-38fp` | `2026-11-23` | Medium | `c05d11f7` (`#836`), `aa50d17d` (`#814`), `127eebc2` (`#789`) | Governed inference proxy: streaming SSE `str.splitlines()` framing differential on `U+2028`/`U+2029`/`U+0085` skipped PII masking with false `pii_redacted=False` evidence; streaming `choices[1:]` and legacy `messages[*].function_call` input scanning omitted |
| `GHSA-gg2p-q2qw-3wx3` | `2026-11-23` | Medium | `0cba3eee` (`#842`, **SE-01**–**SE-03** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)), `f32c0e5b` (`#798`) | `SymbolicGovernor.govern()`: domain `ServerInputResolver` skipped on direct calls without kernel server-input keys, and committing-run `RoutingSeal` / `GovernanceEnvelope` parameter hashes bound pre-binding caller params instead of evaluated params |
| `GHSA-8r4c-xx89-28w5` | `2026-11-23` | Low | `f23855f3` (`#839`), `dd999924` (`#837`), `f32c0e5b` (`#798`), `127eebc2` (`#789`) | `compliance_bridge` & `gateway`: `/v1/defer/{id}/escalate` WebAuthn assertion gate & decision challenge binding (`POAM-2026-210`), empty `CAGE_NEMO_APPROVER_IDENTITIES` fail-open, and missing `SC-7` quarantine checks on `/governance/state-commitments` and `/v1/nemo/*` |
| `GHSA-gc2v-v2jw-q499` | `2026-11-19` | Medium | `3feffdf6` (`#820`, `client-v0.4.0`) | `cage-client <= 0.3.0` and `GatewayClient`: HTTP `403` refusals and `202`/`409`/`422` deferrals accepted without `GovernanceEnvelope` signature verification |
| `GHSA-c9j3-q7hh-p95m` | `2026-11-19` | Medium | `dd27b66b` (`#815`, **AP-1** in [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)) | Governed financial advisor: `CAGE_ALLOW_ASSERTED_PRINCIPAL` accepted unverified end-user identities in enforcing postures (`production`/`staging`) despite documentation stating it was ignored there |
| `GHSA-5c7p-g73w-v4m3` | `2026-11-19` | Medium | `aa50d17d` (`#814`) | Governed inference proxy: non-`content` response fields bypassed output governance and PII redaction |
| `GHSA-797p-rrgm-4p56` | `2026-11-19` | High | `c145a9cc` (`#813`) | Governed financial advisor: `require_api_key()` accepted end-user OIDC tokens on service-only routes |
| `GHSA-cxxx-6xfq-vvp4` | `2026-11-18` | Medium | `f6313b20` (`#809`) | `provider_05` three-axiom attestation providers accepted live `/v0.3/` responses as `VERIFIED` when `v0.3` signature fields were stripped |
| `GHSA-5438-3wwf-qvcq` | `2026-11-18` | Medium | `1ad49289` (`#808`) | `actuator_03` quarantine adapter settled unsigned or unverifiable receipts as `ACCEPTED` without `ACTUATOR_03_REQUIRE_SIGNED_RECEIPTS=true` |
| `GHSA-348p-gfpg-qqm9` | `2026-11-18` | Medium | `1aeed422` (`#799`) | `provider_06` evidence adapter sealed receipts not bound to the submitted evidence and returned unverified seals without a key manifest |
| `GHSA-c8pw-f3g3-xg7c` | `2026-10-26` | Medium | `be23480b` (`v4.0.0`) | Finance causal tier risk boundary tripped `10,000x` too high and zero-variance placebo refutation could not fail |
| `GHSA-f6xq-23f7-9grm` | `2026-10-26` | Medium | `863d4092` (`v3.3.0`) | `EU_ECB` FRIA revocation not re-checked on `POST_HITL`; `execute_trade_bounded` and `BTC` case variants bypassed `trade_governance.rego` |
| `GHSA-w39v-5v7h-fxg9` | `2026-10-24` | Medium | `cec7ab29` (`#529`, `v3.3.0`) | Model-controlled `trader_role` raised OPA fiscal limits on the committing trade path |

Earlier fixes resolved through public issues, internal audits, or pre-publication tracker entries are recorded in [`CHANGELOG.md`](CHANGELOG.md) and [`docs/POAM.md`](docs/POAM.md).

> **⚠️ Reference architecture notice:** CAGE is a reference architecture and is
> not deployed to production. Advisories are published and fixed to ensure the
> codebase accurately represents the security posture claimed in associated
> research and compliance artifacts.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or PR comments** — those disclose the vulnerability publicly rather than privately.

GitHub's private security advisory intake is the **only monitored private disclosure channel** for this repository:

- **[Report a Vulnerability (GitHub Security Advisories)](https://github.com/google/cybernetic-agent-governance-engine/security/advisories/new)**

Direct email to personal or maintainer addresses is **not** monitored for security disclosures and may go unseen. Please include in your advisory submission:

- A description of the vulnerability and its potential impact
- Steps to reproduce the issue
- Any proof-of-concept code (if applicable)
- Your suggested fix (if you have one)

You should receive an acknowledgement within **5 business days**. If you do not receive a response, please follow up directly on the advisory thread (or confirm there rather than switching to unmonitored email) to make sure it was seen.

## Disclosure Policy

We follow a **coordinated disclosure** model:

1. You report the vulnerability privately.
2. We confirm receipt and begin investigation within 5 business days.
3. We develop and test a fix.
4. We release the fix and publish a security advisory.
5. You may publicly disclose the vulnerability after the fix is released, or
   after 90 days from the initial report — whichever comes first.

## Landing an Advisory Fix (Maintainers)

### When this flow applies vs. a direct public PR

The test is not product-versus-reference-architecture — it is whether there is an exposure window for a deployer or consumer to manage before public disclosure:

- **Use the private-fork `T=0` advisory flow below** whenever a defect would be exploitable against a deployed instance or a distributed artifact (`cage-client` / `cage-conformance` via GitHub Releases, or container images via GHCR — not PyPI) — whether or not a live deployment exists today — or alters a security, authentication, authorization, cryptographic, PII-redaction, or governance-tier boundary in `main` enforcement/policy code such that the PR diff exposes a real bypass or forgeability gap in prior commits or releases (for example, `GHSA-gg2p-q2qw-3wx3`, `GHSA-348p-gfpg-qqm9`, `GHSA-4632-wrcr-rfcr`, `GHSA-3m8h-v8pc-2g7q`, or `GHSA-c6j2-2frw-5rxp`).
- **Use a direct public PR and POA&M row (no advisory)** for unwired controls or false/stale compliance claims (no attacker, no victim, no exploitable runtime target — the injured party is a reader of an assessor-facing artifact, remediated openly by wiring the control, correcting the claim, and shrinking the caller-reachability ratchet), as well as hygiene cleanups, test-only or CI-gate additions, documentation updates, or structural refactors that close no bypass in any shipped artifact or `main` enforcement path. The assumption that there is no live deployer applies **only** to the unwired-control / false-compliance-claim clause of this second branch (never to defects exploitable against a deployed instance): once a deployment runs this code, an unwired or falsely claimed control becomes an active exposure rather than only a documentation gap. When uncertain whether an exposure warrants an advisory, default to the `T=0` flow.

### Procedure

GitHub Actions does not run on pull requests in temporary private forks, and
ruleset 25966171 (`Require status checks on main`, no bypass actor) enforces the
required GitHub Actions checks recorded in
[`.github/branch-protection-rules.md`](.github/branch-protection-rules.md)
(verified live against GitHub by
[`scripts/check_repo_rules.py`](scripts/check_repo_rules.py)) — including
`Approved review or recorded bypass`, whose post-merge
[`review-bypass-ledger.yml`](.github/workflows/review-bypass-ledger.yml)
check fails on `main` if a merge lacks a pre-merge review or Sigstore bypass
record. **Do not disable ruleset 25966171 or add a bypass actor.** Ruleset
26377312 (blocking non-fast-forward updates and deletion) also stays enabled
throughout.

Because pushing a fix branch to the public repository exposes the vulnerability
path before publication, publish first at `T=0` and land via normal public
pull request(s):

1. **Develop, review, and rehearse off-public:** Stage fixes in the advisory's
   temporary private fork or a local isolated worktree. Before `T=0`, rebase onto
   current `origin/main`, run deterministic pre-commit checks and targeted
   security regression tests, and perform an **adversarial fix-completeness
   review** across the full input, allowlist, and scanner surface before ever
   stamping `patched_versions`. Whenever a fix guards an allowlist,
   normalization table, or scanner surface, pair the fix with a **mechanical
   gate** (such as a field-coverage canary test or AST enforcement script) so
   new keys or bypass siblings fail CI automatically. When landing multiple
   advisories together verify conflict-free multi-way merging across
   `git merge-tree --write-tree` (including shared files such as
   [`docs/BREAKING_CHANGES.md`](docs/BREAKING_CHANGES.md)).
2. **Pre-stage draft advisory metadata via [`scripts/patch_advisory.py`](scripts/patch_advisory.py):**
   Before `T=0`, update each draft on
   `repos/google/cybernetic-agent-governance-engine/security-advisories/<GHSA_ID>`
   through [`scripts/patch_advisory.py`](scripts/patch_advisory.py) (`--dry-run`
   first) with its final public description (including a concrete non-code
   mitigation and with any `<!-- ... -->` comment templates removed),
   `ecosystem: "other"` structured range (`patched_versions: null` when
   remediating on `main` ahead of a tag), and verified CVSS 3.1 vector. Set
   reporter `.credits` once before acceptance, and **omit `credits` from all
   subsequent `PATCH` payloads once any credit entry exists (`credits_detailed`)**
   (passing `credits` again resets an `accepted` credit record back to
   `pending`). [`scripts/patch_advisory.py`](scripts/patch_advisory.py) rejects
   `credits` when `credits_detailed` is non-empty and performs `GET` read-back
   verification so `T=0` requires only a state transition.
3. **Close all open PRs in the temporary private fork before publishing:**
   GitHub's advisory publish endpoint rejects `{"state": "published"}` with HTTP
   `422` while any pull request in the temporary private fork remains open.
   Close open private-fork PRs before switching the advisory state (temporary
   advisory forks restrict GraphQL `addComment`, so close without `--comment`
   or via REST `PATCH .../pulls/<n>`).
4. **At `T=0`, publish first, then open public PR(s):**
   - `PATCH` each draft with `{"state": "published"}` only (leaving `.credits`
     and pre-staged metadata untouched). Because GitHub locks comments on an
     advisory upon publication (`POST .../comments` returns HTTP `422`), post
     any final reporter notice before flipping `state`, or follow up via a
     still-draft advisory, the public PR, or email.
   - Immediately push the pre-verified fix branch(es) to `origin` and open
     public pull request(s) against `main`, then `PATCH` each live advisory's
     remediation line to cite the open PR (`Fix in flight in #<PR>` alongside
     the immediate mitigation, omitting `credits`). While a newly published
     advisory is `<= 24h` old and carries `Fix in flight in #<PR>` (before
     `Fixed on main in`), [`scripts/check_advisory_traces.py`](scripts/check_advisory_traces.py)
     (`--verify-github`) treats it as in-flight so `#<PR>`'s own CI stays green
     before its squash-merge commit SHA exists on `main`.
5. **Run all checks, squash-merge, stamp, and verify read-back:**
   - Wait for all automated checks in ruleset 25966171 (see
     [`.github/branch-protection-rules.md`](.github/branch-protection-rules.md),
     checked live by [`scripts/check_repo_rules.py`](scripts/check_repo_rules.py),
     for the current check set and `strict_required_status_checks_policy`
     setting; when strict up-to-date checking is enabled, update/rebase each
     remaining PR onto `main` after the preceding PR merges). Never bypass a
     failing or pending check; rerun transient runner flakes, and if a PR stays
     stalled on CI past the disclosure window, update the in-flight advisory
     note to cite the staged PR commit SHA explicitly.
   - Squash-merge once checks pass (`gh pr merge <PR> --squash --admin`, where
     `--admin` in single-maintainer posture bypasses only ruleset 19769096's
     review rule while all required checks in ruleset 25966171 pass).
   - **In a multi-advisory batch, stamp every advisory only after the last fix
     merges, immediately before opening the `SECURITY.md` trace-row PR**
     (stamping an earlier advisory mid-batch closes its `<= 24h` in-flight
     window and fails `Published Advisory Fix-Trace Parity` on subsequent PR
     rebases; never walk `Fixed on main` back to `Fix in flight` to reopen the
     window). Complete the Step 1 adversarial fix-completeness review before
     stamping any `patched_versions` field, apply the update via
     [`scripts/patch_advisory.py`](scripts/patch_advisory.py) (`description`
     only — never pass `credits`) to stamp **`Fixed on main in <SHA> (#<PR>)`**
     onto each published advisory and verify via `GET` read-back that
     `state == "published"`, the landed `main` SHA, and `credits_detailed`
     states are preserved, then land the matching row in `## Security Advisories`
     above so [`scripts/check_advisory_traces.py`](scripts/check_advisory_traces.py)
     (`--verify-github --strict`) passes on `main`. Delete temporary branches
     and worktrees after post-merge checks pass on `main`.

### Pre-remediated batch disclosures (fixes already on `main`)

When one or more draft advisories are held for a coordinated release date after
their fix commits have already landed on `main`:

1. **Pre-stage the `SECURITY.md` trace branch locally before `T=0`:** Add the
   new `## Security Advisories` row(s) citing each already-merged `main` fix SHA
   and the scheduled publication date, and run
   `uv run python scripts/check_advisory_traces.py --verbose` locally to confirm
   every SHA is already an ancestor of `origin/main` (do not open the PR before
   publishing, or `--verify-github` will reject unpublished GHSA IDs).
2. **Publish and open the trace PR back-to-back at `T=0`:** `PATCH` each draft
   advisory with `{"state": "published"}` only (never passing `credits`), verify
   `state == "published"` and `credits_detailed[].state == "accepted"` via `GET`
   read-back, and immediately push and open the pre-staged `SECURITY.md` PR. On
   that PR's CI run, the API's newly published set matches `SECURITY.md` 1-to-1
   with zero missing rows, keeping `advisory-trace-parity` green throughout the
   disclosure.

### Published unfixed advisories (already-disclosed gaps)

When a vulnerability is already publicly disclosed before a fix is ready (for
example, a pre-existing public issue or closed un-CLA'd PR where keeping it
undisclosed would hide an active gap), publish the advisory ahead of remediation
and track it explicitly in `## Security Advisories` using
`` `Unfixed` (<why> since `YYYY-MM-DD`; review by `YYYY-MM-DD`) `` in the
`Fix on main` column (stating *why* publication preceded the fix — e.g.
``already public in `#868` `` — plus the original disclosure date and a
bounded `review by` re-check deadline `<= 30` days out), and record the same
disclosure date in the GitHub advisory body.
[`scripts/check_advisory_traces.py`](scripts/check_advisory_traces.py) verifies
the reason, dates, and disclosure-date match against the advisory description
and fails closed if the review deadline expires (`today > review_by`) or if the
GitHub advisory already records `Fixed on main in` or a non-null
`patched_versions`; once the remediation PR merges to `main` and the GitHub
advisory is stamped `Fixed on main in <SHA> (#<PR>)`, update the `Unfixed` cell
to cite the landed commit SHA(s).

## Package Distribution Channels

`cage-client` and `cage-conformance` are distributed exclusively via **GitHub Releases** (`client-v*` / `conformance-v*` tags with attached wheels/sdists) and **GitHub Packages (GHCR)** — **not** PyPI. `PYPI_TRUSTED_PUBLISHING_ENABLED` in [`.github/workflows/publish-client-sdk.yml`](.github/workflows/publish-client-sdk.yml) is intentionally left unset/disabled due to Google branding and package-publishing policy and must not be enabled without explicit branding sign-off. Security advisories therefore use `ecosystem: "other"` with commit-SHA / GitHub Release remediation, and [`scripts/check_client_sdk_sync.py`](scripts/check_client_sdk_sync.py) enforces `[tool.cage.release]` parity against GitHub release tags.

## Scope

The following are **in scope** for security reports:

- Remote code execution in the governance gateway or compliance bridge
- Authentication/authorisation bypass in the governance pipeline
- Governance tier bypass (violations of the NoDirectBind invariant)
- Injection vulnerabilities (prompt injection, SQL injection, etc.)
- Cryptographic weaknesses in the Cloud KMS signing, kid-resolved trust anchors,
  development-only software signers (Ed25519 / HMAC-SHA256), routing seals, or
  the SHA-256 hash-chain implementation
- Control Barrier Function (CBF) race conditions or invariant violations
- Secrets or credentials exposed in the repository

The following are **out of scope**:

- Vulnerabilities in third-party dependencies (report these upstream)
- Denial-of-service attacks requiring physical access
- Social engineering attacks
- Issues in documentation only

## Security Hardening Notes

CAGE is a domain-agnostic governance substrate designed for regulated
environments generally; `finance` ([`src/cage_finance/`](src/cage_finance/)) is
the sole finalized, production-eligible domain plugin (`healthcare` in
[`src/cage_healthcare/`](src/cage_healthcare/) and `physical_ai` in
[`src/cage_physical_ai/`](src/cage_physical_ai/) ship as non-production
reference stubs; `POAM-2026-076`–`078`, `POAM-2026-198`), and the jurisdictional
region (`US_FED`, `EU_ECB` or `APAC_MAS`, set by `CAGE_DEPLOYMENT_REGION` and
read only by [`resolve_deployment_region()`](src/gateway/governance/env_posture.py);
unknown values are refused, and an unset value is refused in enforcing postures
and resolves to `US_FED` only in `dev`, `test` and `ci`) determines which
regulatory controls are in scope for a given deployment. Key security controls are documented in:

- [`docs/POAM.md`](docs/POAM.md) — open findings and accepted risks;
  [`OSCAL_EVIDENCE_CLAIM_REGISTER.md`](docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md)
  — whether each control claim's evidence holds;
  [`compliance/gate_w_certification.json`](compliance/gate_w_certification.json) —
  what was last certified, at which commit
- [`docs/security/SECURITY_STATUS.md`](docs/security/SECURITY_STATUS.md) — a
  superseded v3.0.1 snapshot (2026-08-28), kept because other documents link to
  it; do not cite it as current status
- [`docs/operations/KEY_ROTATION.md`](docs/operations/KEY_ROTATION.md) — cryptographic key lifecycle and rotation runbooks (SC-12 / IA-5)
- [`docs/architecture/GATEWAY_ARCHITECTURE.md`](docs/architecture/GATEWAY_ARCHITECTURE.md)
- [`infra/targets/gcp-gke/network_policy.tf`](infra/targets/gcp-gke/network_policy.tf) — Kubernetes `NetworkPolicy` & GKE Dataplane V2 `FQDNNetworkPolicy` isolation
- [`COMPLIANCE.md`](COMPLIANCE.md)

### Implemented Controls Summary

| Control | Census Claim ID | Implementation |
|---|---|---|
| Governance signing | `sp800-53-component-definition.yaml#61c43f8a-6693-4049-ae09-edd8b22f500a` | Cloud KMS asymmetric signing (cloud providers in `src/integrations/{gcp,aws,azure}/kms_provider.py`, loaded via `signer_factory.py`); separate keys per role (gateway seal, reconciler snapshot, compliance-bridge evidence) with kid-resolved verification. Software Ed25519 / HMAC signers are refused under an enforcing posture and allowed only in dev/test/CI. 90-day rotation cadence per `KEY_ROTATION.md` |
| Routing seal (v3) | `sp800-53-component-definition.yaml#0c2d40d7-0d19-4b9d-9afa-6c80967b31b4` | Single-use JWT signed by the gateway's governance signer (Cloud KMS in enforcing postures), verified by `kid` against an independently resolved trust anchor and bound to the SHA-256 evidence `record_hash`. The HMAC v2 4-tuple is a legacy path `verify_seal()` rejects while `CAGE_SEAL_STRICT_MODE` is true (the default) and always in production. Internal to `/tools/execute` and `ConsequenceGateway` — **not** used for caller authentication (partially-implemented: hermetic round-trip verified in `test_routing_seal_asymmetric_roundtrip.py`; strict-mode and live KMS round-trip read-back open under `POAM-2026-235`) |
| TLS & Transport Security | `sp800-53-component-definition.yaml#230de322-4b76-4a0d-b07d-267f4fa23769` | Redis TLS 1.2+ enforcement (`src/gateway/infrastructure/redis_client.py`), OIDC JWKS `verify=True` enforcement, and Linkerd mTLS across meshed pods (`tests/test_tls_enforcement.py`). Outbound HTTP client wiring for `create_hardened_client_context()` (`src/gateway/infrastructure/tls_context.py`) is open under reopened `POAM-2026-011` (`docs/POAM.md`) |
| Base Image Hardening | `system-security-plan.yaml#88e932d0-443f-5129-9379-8b97e21402c6` | Advisor, gateway, compliance-bridge and NeMo Guardrails images use two-stage builds on a digest-pinned Wolfi base (`cgr.dev/chainguard/wolfi-base`) with no compiler, util-linux or package-manager cache in the runtime stage and a build-time `apk upgrade`; images are tagged by git SHA and their digests signed for Binary Authorization at build time (`scripts/build_images.sh`) (`lula-validation-si2.yaml` active; `SI-3` runtime admission stub open) |
| Prompt injection detection | `sp800-53-component-definition.yaml#8e46d991-dd78-416a-897d-f909cb63be8d` | Aho-Corasick O(n) scan; 14+ patterns (partially-implemented: Stage 1 deterministic scan active; semantic tier opt-in) |
| PII protection | `component-definition.yaml#fedb50f0-0874-5368-82db-04fc0a2583a2` | Presidio; 12 identity entity types (input) + regex `scrub_pii` (output) (`POAM-2026-146` closed `2026-11-12`, `POAM-2026-147` closed `2026-11-24`) |
| Human-in-the-loop | `component-definition.yaml#7c21b184-d805-5015-9e83-600eecc14001` | Redis-persisted checkpoint; TOCTOU remediation via `post_hitl_rehydrate` + `post_hitl_revalidate` (advisor calls the gateway's `POST /governance/revalidate-post-hitl`) (`POAM-2026-196` open) |
| Control Barrier Function | `sp800-53-component-definition.yaml#943496c8-5b07-48e4-a175-731366d416fa` | Atomic Redis Lua (`atomic_verify_and_commit()`) with synchronous replica `WAIT` barrier, monotonic `safety:fence_epoch` with a shared high-water mark (`safety:fence_epoch_hwm`), and fail-closed state rollback |
| Evidence chain integrity | `sp800-53-component-definition.yaml#80d95b3a-12ae-4dd4-8db4-b52661335fa4` | SHA-256 hash-chained NDJSON & Redis Streams db=1 (`noeviction`, Lua compare-and-append); enforced blocking durability in production (`validate_evidence_stream_preconditions()`); compliance-bridge `EvidenceCustodian` KMS batch attestation (`EVIDENCE_KMS_KEY`) to WORM storage and `CustodyVerifier` read-back verification (`kid`-resolved trust anchors, `assert_citable()` OSCAL citation gate) |
| mTLS | `sp800-53-component-definition.yaml#5f386745-cdda-431b-adec-850cdd899f3e` | Linkerd mTLS with a Google CAS trust anchor and `defaultInboundPolicy = "all-authenticated"` (`infra/modules/service_mesh`); per-workload Linkerd `Server` / `HTTPRoute` / `AuthorizationPolicy` across gateway, compliance-bridge, `:9090` metrics, and `:4191` admin ports (`POAM-2026-007`, `POAM-2026-080`, `POAM-2026-195` closed `2026-11-13`; component-definition census `WEAKER` pending restatement) |
| Caller identity | `sp800-53-component-definition.yaml#ca8f96e2-69a3-4d6b-980c-962e73e075d8` | Gateway ingress requires a Linkerd-verified `l5d-client-id` that matches `CAGE_TRUSTED_CLIENT_IDENTITIES` ([`WorkloadIdentityMiddleware`](src/gateway/server/workload_identity.py)); enforced in every environment, **no** header/body identity fallback, fail-closed 403. An RFC 9449 `DPoPValidator` (`src/gateway/server/dpop_validator.py`) ships and is unit-tested but is **not yet wired into any ingress path**. See [`docs/architecture/AGENT_IDENTITY_BINDING_SPEC.md`](docs/architecture/AGENT_IDENTITY_BINDING_SPEC.md) (partially-implemented: SVID binding enforced; DPoP unwired) |
| Egress credentials (v3.1.0, seam only — `POAM-2026-072`) | `system-security-plan.yaml#3d5ab88e-87e3-59c6-8533-96751d2826c9` | `CredentialBrokerAdapter` `Protocol` in Layer 1 (`src/gateway/governance/seams/credential_broker.py`); when a concrete broker is supplied to `Actuator01BindingAdapter`, credentials are fetched per dispatch, masked in logs, excluded from `ActuationReceipt`, and fail closed on `CredentialNotFound` / `CredentialAccessDenied` via `ingest_actuation_receipt()`. At HEAD no concrete `CredentialBrokerAdapter` ships in `src/` and `BrokerActuator` reads `BROKER_API_KEY` from `os.environ` (`POAM-2026-072` reopened) |
| Egress lockdown | `system-security-plan.yaml#74a3e718-b173-5fe8-9676-569fb691eec7` | GKE Dataplane V2 `NetworkPolicy` & `FQDNNetworkPolicy` resources in `infra/targets/gcp-gke/network_policy.tf` (`POAM-2026-190`, `POAM-2026-195` closed; L3/L4 FQDN wildcard scope open under `POAM-2026-152`) |
| Token quota enforcement | `component-definition.yaml#afd3dd7b-5312-5065-bb52-21ee9d0489f2` | Per-session step-count (≤12) and token (≤100k) via Redis atomic Lua counters; fail-closed (partially-implemented: Lua quota enforced; `lula-validation-tqp007.yaml` is rated Stub: it checks only that the gateway is ready with a `REDIS_URL`, not fail-closed behaviour, POAM-2026-219) |

> **Note:** CAGE is a reference architecture. Regulated-environment deployers
> must conduct their own risk assessment before production use. For current
> status see [`docs/POAM.md`](docs/POAM.md) and the security and compliance
> status section of the root [`README.md`](README.md).

### KMS Cryptographic Signing Security

> **Replay-attack closure:** KMS-signed reconciliation payloads embed a `signed_at` Unix timestamp. The verifier (`KMSGovernanceSigner.verify()` in `kms_signer.py`) rejects any payload where `now - signed_at > 300 s` (`MAX_KMS_PAYLOAD_AGE_SECONDS`).

### Redis / Data-Layer Security

> **Strict Replication & Fence Epoch Hardening:** In production (`CAGE_ENV=prod`), `ControlBarrierFunction` asserts synchronous replica replication (`CAGE_STRICT_REPLICATION=true`). If replica synchronization fails during `WAIT`, the local balance debit is automatically rolled back (`rollback_state(cost)`) and fails closed. Monotonic `safety:fence_epoch` counters prevent stale-replica balance replays.

### Evidence Stream Precondition Hardening & Custody Verification

> **Audit Durability & Citation Guarantee:** `validate_evidence_stream_preconditions()` is posture-based: under an enforcing posture (anything but dev/test/ci; an unset `CAGE_ENV` is production) it halts startup if `EVIDENCE_STREAM_ENABLED=false`, or if `EVIDENCE_CHAIN_BLOCKING=false` without an explicit `CAGE_ALLOW_NONBLOCKING_PROD=true`. The gateway lifespan also starts the sink via `start_evidence_sink()` and fails closed, so no routing seal or `ConsequenceGateway` `EXECUTE` verdict is issued without durable evidence commitment to the tamper-evident log. In the compliance bridge, `EvidenceCustodian` signs batches with `EVIDENCE_KMS_KEY` and writes them via `put_if_absent()` to WORM cold storage, while `CustodyVerifier` (`evidence_verifier.py`) re-verifies the archive on `EVIDENCE_VERIFY_INTERVAL_S` against `kid`-resolved trust anchors and gates OSCAL assessment citations (`OSCAL_REQUIRE_VERIFIED_CUSTODY=true`).

### Zero-Trust Caller Identity

> **Header-spoofing closure:** Caller identity is never read from application-layer
> data. `X-Agent-ID` headers, body-supplied `agent_id` fields, and the
> `X-CAGE-Routing-Seal` header are not accepted as authentication. The sole source of
> truth is the `l5d-client-id` header, which the Linkerd inbound proxy sets from the
> verified mTLS peer certificate (or strips when there is none). The gateway accepts
> exactly one such header matching `CAGE_TRUSTED_CLIENT_IDENTITIES`, in every
> environment; anything else fails closed with 403 rather than falling back to an
> anonymous principal. The mesh `AuthorizationPolicy` independently admits only the
> advisor's service account (`POAM-2026-080` & `POAM-2026-167`, closed in certified Gate W `8956f505`).

### Egress Credential Brokerage Seam (v3.1.0 — `POAM-2026-072` Open)

> **Seam contract (concrete broker open under `POAM-2026-072`):** [`CredentialBrokerAdapter`](src/gateway/governance/seams/credential_broker.py) defines the Layer 1 per-dispatch credential seam: when a concrete broker is injected into [`Actuator01BindingAdapter`](src/integrations/actuator_01/adapter.py), credentials are requested per dispatch keyed on the calling agent's SVID and tool name, injected as request headers only in local scope, and excluded from `ActuationReceipt`, findings, and HTTP response bodies (`test_credential_headers_not_in_audit_record`). At HEAD zero concrete `CredentialBrokerAdapter` implementations ship in `src/`, `Actuator01BindingAdapter` skips the broker step when `broker=None`, and [`BrokerActuator`](src/cage_finance/actuators/broker_actuator.py) reads `BROKER_API_KEY` from `os.environ` (reopened `POAM-2026-072` in [`docs/POAM.md`](docs/POAM.md)).
>
> **Masking is prefix-preserving, not total.** Log masking applies `value[:8] + "****"`.
> For an `Authorization: Bearer <token>` header only the scheme survives, but a broker
> that returns a bare-token header will leak the first 8 characters of the secret into
> logs. Brokers should return scheme-prefixed header values.

## Prohibited Security Anti-Patterns

The following patterns are strictly forbidden in production code and will be rejected in review:

### 1. Hardcoded Cryptographic Secrets (CWE-798)
- **PROHIBITED:** `secret = os.environ.get("API_KEY", "default-secret")`
- **REQUIRED:** Fail-closed validation asserting `os.environ["API_KEY"]` exists and meets minimum entropy length (>= 32 chars).

### 2. Shell Injection Vectors (CWE-78)
- **PROHIBITED:** `subprocess.run(command, shell=True)`
- **REQUIRED:** `subprocess.run(shlex.split(command))` with direct argument lists.

### 3. TLS/SSL Verification Bypass (CWE-295)
- **PROHIBITED:** `requests.get(url, verify=False)`
- **REQUIRED:** Explicit TLS certificate verification (`verify=True`).

### 4. Insecure Deserialization (CWE-502)
- **PROHIBITED:** `pickle.loads(data)` or unconstrained `yaml.load(data)`
- **REQUIRED:** `json.loads(data)` or `yaml.safe_load(data)`.

## Enforcement
All prohibited patterns are enforced via static grep checks, pre-commit hooks, CI security jobs, and targeted unit regression suites in `tests/test_*_security.py`.

## Security Research Acknowledgments

The CAGE maintainers thank the following researchers for reporting security and governance boundary observations with reproducible test cases:

- **Daniel Fairbanks (`@danofairanks`)** — Boundary analyses and hardening reports across CAGE's runtime governance, provenance, and offline evaluation planes (`#379`, `#405`, `#406`, `#463`, `#464`, `#465`, `#472`, `#473`, `#511`, `#512`, `#513`, `#514`, `#516`), including trajectory `NARROW` vs. `ALLOW` metric separation, multi-turn shadow-state tier parity, `RefusalReceipt` `proof_hash` verification and DPO `chosen`-argument sanitization, offline drawback-detector, `SKILL.md` static-linter, rollout-runner symbol/HTTP bounds, fail-closed Stage 2 certification gating (`--stage0-only`), positive-lift and drawback enforcement in `run_certification_gate()`, `STPAValidator` action normalization / approval-token validation / core-rule preservation, `actuator_02` signed-receipt enforcement, FTRA `NaN`-confidence guards, FTRA registry `expires_at` enforcement, retry-safe evidence stream appends and chain-truncation detection, stage- and evidence-bound `.cer` skill-certification receipts (`cage.skill.cer.v2`), full-order routing-verdict reuse and multi-step trade plan previews, MCP send-phase retry boundaries and `ExecutionLedger` trade idempotency, and explicit end-user principal assertion boundaries.
- **`@moiznationzz`** — Reported the compliance-bridge dual-control quorum bypass via unverified `x-cage-source-principal` headers, `CAGE_ENV` default authentication bypass in `de5534ac:deployment/k8s/compliance-bridge.yaml`, and uninvoked `verify_webauthn_challenge()` in `DeferQueue.approve()` (`GHSA-529c-23c8-3m42`).
- **`@Zorta-Zenith`** — Independently reported the `x-cage-source-principal` multi-party quorum forgery and OIDC fallback gap in `src/compliance_bridge/auth.py` (`GHSA-qrg7-27x4-mq39`).
- **`@m0ssser`** — Reported the `docker-compose.yml` entrypoint override exposing `mcp_tool_server.py`'s `POST /tools/execute` (`trigger_safety_intervention`) without `WorkloadIdentityMiddleware` (`GHSA-4x3x-w2m3-8mfh`).
- **`@ArksherX`** — Reported Control Barrier Function (CBF) ground-truth balance verification and atomic reservation boundary findings (`GHSA-cmwm-295c-gjf6`, `GHSA-w7g7-wjj9-6j97`, `GHSA-w7f4-8grh-2xv8`).
- **`@uwezkhan`** — Reported the inference proxy multi-role / streaming governance bypass (`GHSA-hfqj-24cj-693g`) and `/governance/validate-action` ingress authentication boundary (`GHSA-v3h4-8458-5ww3`).
- **Dominik Blain (`@dom-omg`), Ironproof** — Reported, with step-by-step reproductions, that a normative-provider determination revoked during human review was never re-checked after approval (the EU_ECB `fria` tier did not run under POST_HITL), that `execute_trade_bounded` and case or whitespace variants of `BTC` bypassed `trade_governance.rego`, and that the FRIA payload named no caller and the provider_01 request relied on self-asserted mandate facts (`GHSA-f6xq-23f7-9grm`, POAM-2026-113). Thank you for a careful, clearly reasoned report.
- **`@kitkatt7`** — Reported and submitted remediations for partner adapter verification boundaries across `provider_06` evidence-hash binding (`GHSA-348p-gfpg-qqm9`, `#799`), `actuator_03` signed quarantine receipt enforcement (`GHSA-5438-3wwf-qvcq`, `#808`), and `provider_05` live `/v0.3/` attestation signatures (`GHSA-cxxx-6xfq-vvp4`, `#809`), as well as earlier public hardening submissions (`#517`; `#662`, consolidated into `#742`).
- **`@katesaikishore`** — Reported that non-content OpenAI-compatible response fields (`reasoning` aliases, `refusal`, `audio`, `annotations`, `logprobs`, legacy `function_call`, and raw SSE replay) bypassed governed inference proxy output governance and PII redaction (`GHSA-5c7p-g73w-v4m3`, fixed via explicit egress-allowlist response reconstruction in `#814`).
- **`@oyesanyf`** — Reported that `require_api_key()` in the governed financial advisor accepted end-user OIDC tokens on service-only routes (`GHSA-797p-rrgm-4p56`, fixed in `#813`).
- **Bhavesh (`@Bhavesh189`)** — Reported and prototyped remediation for the inference proxy `scrub_pii()` encoded-layer (Base64/hex/URL) and IBAN egress/output bypass (`GHSA-8836-rxmp-xcw6`, unified onto single-pass [`PIISanitizer`](src/gateway/governance/pii_sanitizer.py) in `#1230`).
