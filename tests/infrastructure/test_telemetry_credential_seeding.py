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
"""Cross-module OTLP/Langfuse operational telemetry credential seeding gate (POAM-2026-236).

Discovers every workload container and Kubernetes Secret carrying
``OTEL_EXPORTER_OTLP_HEADERS``, ``LANGFUSE_*_KEY``, or ``TELEMETRY_*_KEY``
across ``infra/targets/gcp-gke/`` and ``infra/modules/`` by reference (never
from a hand-maintained workload allowlist) and verifies two invariants:

1. **Plane Isolation (F-84 / F-92 / POAM-019):** Each plane's operational
   telemetry credentials (advisor, gateway, compliance) resolve to distinct
   credential expressions in ``infra/targets/gcp-gke/``.
2. **Langfuse Seeding Parity (POAM-2026-236):** Every operational telemetry
   credential pair emitted to a workload Secret is wired into ``module.langfuse``,
   stored in ``Secret/langfuse-secrets``, exported to ``Deployment/langfuse-web``,
   and idempotently seeded into ``api_keys`` with ``api-key:<fastHash>`` Redis
   cache invalidation.

Regression coverage binding: POAM-2026-236
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
GCP_GKE_DIR = REPO_ROOT / "infra" / "targets" / "gcp-gke"
MODULES_DIR = REPO_ROOT / "infra" / "modules"

TELEMETRY_CREDENTIAL_ENV_RE = re.compile(
    r"^(?:OTEL_EXPORTER_OTLP_HEADERS|(?:LANGFUSE|TELEMETRY)_[A-Z0-9_]*_KEY)$"
)

_OPEN = {"{": "}", "[": "]", "(": ")"}
_HEREDOC_RE = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")


def _heredoc_end(text: str, i: int) -> int | None:
    m = _HEREDOC_RE.match(text, i)
    if not m:
        return None
    pos = m.end()
    while True:
        nl = text.find("\n", pos)
        line = text[pos:] if nl == -1 else text[pos:nl]
        if line.strip() == m.group(1):
            return len(text) if nl == -1 else nl
        if nl == -1:
            raise AssertionError(f"unterminated heredoc {m.group(1)!r}")
        pos = nl + 1


def _string_end(text: str, i: int) -> int:
    i += 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        elif c in "$%" and text.startswith(c + c + "{", i):
            i += 3
        elif c in "$%" and text.startswith(c + "{", i):
            i = _matching_close(text, i + 1) + 1
        else:
            i += 1
    raise AssertionError("unterminated string")


def _matching_close(text: str, i: int) -> int:
    stack = [_OPEN[text[i]]]
    i += 1
    while i < len(text):
        c = text[i]
        if c == '"':
            i = _string_end(text, i)
            continue
        if c == "<" and (end := _heredoc_end(text, i)) is not None:
            i = end
            continue
        if c in _OPEN:
            stack.append(_OPEN[c])
        elif c in "}])":
            if c != stack.pop():
                raise AssertionError(f"mismatched delimiter {c!r}")
            if not stack:
                return i
        i += 1
    raise AssertionError("unbalanced brackets")


def _strip_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"':
            end = _string_end(text, i)
        elif c == "<" and (heredoc := _heredoc_end(text, i)) is not None:
            end = heredoc
        elif c == "#" or text.startswith("//", i):
            nl = text.find("\n", i)
            end = len(text) if nl == -1 else nl
            out.append(" " * (end - i))
            i = end
            continue
        elif text.startswith("/*", i):
            close = text.find("*/", i + 2)
            if close == -1:
                raise AssertionError("unterminated /* comment")
            out.append(re.sub(r"[^\n]", " ", text[i : close + 2]))
            i = close + 2
            continue
        else:
            end = i + 1
        out.append(text[i:end])
        i = end
    return "".join(out)


def _read_hcl_dir(directory: Path) -> str:
    return "\n".join(
        _strip_comments(p.read_text(encoding="utf-8"))
        for p in sorted(directory.glob("*.tf"))
    )


def _extract_named_blocks(text: str, header_re: re.Pattern[str]) -> dict[str, str]:
    blocks: dict[str, str] = {}
    for m in header_re.finditer(text):
        brace_idx = m.end() - 1
        end = _matching_close(text, brace_idx)
        blocks[m.group(1)] = text[brace_idx + 1 : end]
    return blocks


def _extract_assignments(body: str) -> dict[str, str]:
    """Extract top-level ``key = expr`` assignments inside a flat HCL block body."""
    assignments: dict[str, str] = {}
    i = 0
    n = len(body)
    key_re = re.compile(r'(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*=[ \t]*')
    while i < n:
        if body[i] in " \t\r\n":
            i += 1
            continue
        m = key_re.match(body, i)
        if m:
            key = m.group(1) or m.group(2)
            pos = m.end()
            while pos < n and body[pos] in " \t\r\n":
                pos += 1
            start = pos
            while pos < n:
                ch = body[pos]
                if ch == '"':
                    pos = _string_end(body, pos)
                elif ch == "<" and (h_end := _heredoc_end(body, pos)) is not None:
                    pos = h_end
                elif ch in _OPEN:
                    pos = _matching_close(body, pos) + 1
                elif ch == "\n":
                    frag = body[start:pos].rstrip()
                    if frag.endswith(("=", "?", ":", "+", "-", "&&", "||", ",")):
                        pos += 1
                        continue
                    break
                else:
                    pos += 1
            assignments[key] = body[start:pos].strip()
            i = pos + 1
            continue
        # Skip sub-blocks cleanly without descending into their inner keys.
        nl = body.find("\n", i)
        line_end = n if nl == -1 else nl
        j = i
        skipped = False
        while j < line_end:
            ch = body[j]
            if ch == '"':
                j = _string_end(body, j)
                continue
            if ch in _OPEN:
                i = _matching_close(body, j) + 1
                skipped = True
                break
            j += 1
        if not skipped:
            i = line_end + 1
    return assignments


def _resolve_locals(text: str) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for m in re.finditer(r"(?m)^locals\s*\{", text):
        end = _matching_close(text, m.end() - 1)
        resolved.update(_extract_assignments(text[m.end() : end]))
    return resolved


def _expand_local_expr(
    expr: str, locals_map: dict[str, str], seen: frozenset[str] = frozenset()
) -> str:
    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in seen or name not in locals_map:
            return match.group(0)
        return (
            "(" + _expand_local_expr(locals_map[name], locals_map, seen | {name}) + ")"
        )

    return re.sub(r"\blocal\.([A-Za-z_][A-Za-z0-9_]*)\b", _sub, expr)


def _strip_quotes(expr: str) -> str:
    expr = expr.strip()
    if len(expr) >= 2 and expr[0] == '"' and expr[-1] == '"' and "${" not in expr:
        return expr[1:-1]
    return expr


@dataclass(frozen=True)
class SecretSpec:
    module_name: str
    resource_label: str
    secret_name: str
    data_exprs: dict[str, str]


@dataclass(frozen=True)
class WorkloadCredentialRef:
    module_name: str
    env_var: str
    secret_expr: str
    key_expr: str | None  # None when injected wholesale via env_from / secret_ref


def _discover_kubernetes_secrets(module_name: str, text: str) -> list[SecretSpec]:
    secrets: list[SecretSpec] = []
    for m in re.finditer(
        r'(?m)^resource\s+"kubernetes_secret(?:_v1)?"\s+"([^"]+)"\s*\{',
        text,
    ):
        label = m.group(1)
        end = _matching_close(text, m.end() - 1)
        body = text[m.end() : end]

        meta_name = ""
        meta_m = re.search(r"(?m)^\s*metadata\s*\{", body)
        if meta_m:
            meta_end = _matching_close(body, meta_m.end() - 1)
            meta_assign = _extract_assignments(body[meta_m.end() : meta_end])
            meta_name = _strip_quotes(meta_assign.get("name", ""))

        data_exprs: dict[str, str] = {}
        data_m = re.search(r"(?m)^\s*data\s*=\s*(?:merge\s*\(|\{)", body)
        if data_m:
            opener_idx = (
                body.find("(", data_m.start())
                if "merge" in data_m.group(0)
                else body.find("{", data_m.start())
            )
            d_end = _matching_close(body, opener_idx)
            data_slice = body[opener_idx + 1 : d_end]
            for kv in re.finditer(r'"([A-Za-z0-9_.-]+)"\s*=\s*([^\n}]+)', data_slice):
                data_exprs[kv.group(1)] = kv.group(2).strip().rstrip(",")

        secrets.append(
            SecretSpec(
                module_name=module_name,
                resource_label=label,
                secret_name=meta_name,
                data_exprs=data_exprs,
            )
        )
    return secrets


def _discover_workload_credential_refs(
    module_name: str, text: str
) -> list[WorkloadCredentialRef]:
    """Reference-discover every container env / envFrom reading telemetry credentials."""
    refs: list[WorkloadCredentialRef] = []

    # 1a. HCL block form: env { name = "..." value_from { secret_key_ref { name = ... key = ... } } }
    for m in re.finditer(r"\benv\s*\{", text):
        end = _matching_close(text, m.end() - 1)
        block = text[m.end() : end]
        name_m = re.search(r'\bname\s*=\s*"([^"]+)"', block)
        if not name_m:
            continue
        env_var = name_m.group(1)
        if not TELEMETRY_CREDENTIAL_ENV_RE.match(env_var):
            continue
        skr_m = re.search(r"\bsecret_key_ref\s*\{", block)
        if skr_m:
            skr_end = _matching_close(block, skr_m.end() - 1)
            assigns = _extract_assignments(block[skr_m.end() : skr_end])
            refs.append(
                WorkloadCredentialRef(
                    module_name=module_name,
                    env_var=env_var,
                    secret_expr=_strip_quotes(assigns.get("name", "")),
                    key_expr=_strip_quotes(assigns.get("key", "")),
                )
            )

    # 1b. HCL block form: env_from { secret_ref { name = ... } }
    for m in re.finditer(r"\benv_from\s*\{", text):
        end = _matching_close(text, m.end() - 1)
        block = text[m.end() : end]
        sr_m = re.search(r"\bsecret_ref\s*\{", block)
        if sr_m:
            sr_end = _matching_close(block, sr_m.end() - 1)
            assigns = _extract_assignments(block[sr_m.end() : sr_end])
            refs.append(
                WorkloadCredentialRef(
                    module_name=module_name,
                    env_var="*",
                    secret_expr=_strip_quotes(assigns.get("name", "")),
                    key_expr=None,
                )
            )

    # 2a. Manifest object form: { name = "..." valueFrom = { secretKeyRef = { name = ... key = ... } } }
    for m in re.finditer(r'\bname\s*=\s*"([^"]+)"', text):
        env_var = m.group(1)
        if not TELEMETRY_CREDENTIAL_ENV_RE.match(env_var):
            continue
        # Only inspect if inside an object map near valueFrom / secretKeyRef.
        window = text[m.end() : m.end() + 400]
        if not re.match(r"\s*\n?\s*valueFrom\s*=", window):
            continue
        skr_m = re.search(r"\bsecretKeyRef\s*=\s*\{", window)
        if skr_m:
            skr_start = m.end() + skr_m.end() - 1
            skr_end = _matching_close(text, skr_start)
            assigns = _extract_assignments(text[skr_start + 1 : skr_end])
            refs.append(
                WorkloadCredentialRef(
                    module_name=module_name,
                    env_var=env_var,
                    secret_expr=_strip_quotes(assigns.get("name", "")),
                    key_expr=_strip_quotes(assigns.get("key", "")),
                )
            )

    # 2b. Manifest object form: secretRef = { name = ... }
    for m in re.finditer(r"\bsecretRef\s*=\s*\{", text):
        sr_end = _matching_close(text, m.end() - 1)
        assigns = _extract_assignments(text[m.end() : sr_end])
        refs.append(
            WorkloadCredentialRef(
                module_name=module_name,
                env_var="*",
                secret_expr=_strip_quotes(assigns.get("name", "")),
                key_expr=None,
            )
        )

    return refs


def _verify_repo_telemetry_credential_seeding(
    *,
    root_text: str,
    module_texts: dict[str, str],
) -> None:
    root_locals = _resolve_locals(root_text)
    root_modules = _extract_named_blocks(
        root_text, re.compile(r'(?m)^module\s+"([^"]+)"\s*\{')
    )
    assert "langfuse" in root_modules, "gcp-gke must instantiate module.langfuse"
    assert "app_secrets" in root_modules, "gcp-gke must instantiate module.app_secrets"

    langfuse_args = {
        k: _expand_local_expr(v, root_locals)
        for k, v in _extract_assignments(root_modules["langfuse"]).items()
    }
    app_secrets_args = {
        k: _expand_local_expr(v, root_locals)
        for k, v in _extract_assignments(root_modules["app_secrets"]).items()
    }
    module_calls_by_source: dict[str, dict[str, str]] = {}
    for _mod_label, body in root_modules.items():
        assigns = _extract_assignments(body)
        src = _strip_quotes(assigns.get("source", ""))
        if src.startswith("../../modules/"):
            mod_name = src.removeprefix("../../modules/").strip("/")
            module_calls_by_source[mod_name] = {
                k: _expand_local_expr(v, root_locals) for k, v in assigns.items()
            }

    all_secrets: list[SecretSpec] = []
    all_refs: list[WorkloadCredentialRef] = []
    for mod_name, text in module_texts.items():
        all_secrets.extend(_discover_kubernetes_secrets(mod_name, text))
        all_refs.extend(_discover_workload_credential_refs(mod_name, text))

    # Non-vacuous corpus floors on reference discovery.
    telemetry_secrets_by_name: dict[str, SecretSpec] = {}
    for sec in all_secrets:
        if any(
            TELEMETRY_CREDENTIAL_ENV_RE.match(k)
            or k
            in {
                "public-key",
                "secret-key",
                "compliance-public-key",
                "compliance-secret-key",
                "gateway-public-key",
                "gateway-secret-key",
            }
            for k in sec.data_exprs
        ):
            telemetry_secrets_by_name[sec.secret_name] = sec

    assert {
        "advisor-secrets",
        "gateway-secrets",
        "langfuse-compliance-secrets",
        "langfuse-secrets",
    }.issubset(telemetry_secrets_by_name.keys()), (
        f"Incomplete telemetry Secret discovery: {sorted(telemetry_secrets_by_name)}"
    )

    consumer_modules = {ref.module_name for ref in all_refs}
    assert {"gateway", "governed_advisor", "compliance_bridge"}.issubset(
        consumer_modules
    ), f"Incomplete workload telemetry consumer discovery: {sorted(consumer_modules)}"

    # Resolve every discovered workload reference back to its Secret and root credential inputs.
    def _resolve_secret_name(ref: WorkloadCredentialRef) -> str:
        expr = ref.secret_expr
        if expr.startswith("var."):
            var_name = expr.removeprefix("var.")
            caller_args = module_calls_by_source.get(ref.module_name, {})
            if var_name in caller_args:
                return _strip_quotes(caller_args[var_name])
            # Fallback to variable default in module
            mod_text = module_texts[ref.module_name]
            var_blocks = _extract_named_blocks(
                mod_text, re.compile(r'(?m)^variable\s+"([^"]+)"\s*\{')
            )
            if var_name in var_blocks:
                return _strip_quotes(
                    _extract_assignments(var_blocks[var_name]).get("default", expr)
                )
        return expr

    secret_consumer_map: dict[str, set[str]] = {}
    for ref in all_refs:
        resolved_secret = _resolve_secret_name(ref)
        secret_consumer_map.setdefault(resolved_secret, set()).add(ref.module_name)

    # 1. Plane isolation checks discovered by reference:
    assert "advisor-secrets" not in secret_consumer_map.get("gateway-secrets", set())
    assert "gateway" not in secret_consumer_map.get("advisor-secrets", set()), (
        "F-84 / F-92 violation: gateway must never consume advisor-secrets"
    )
    assert "governed_advisor" not in secret_consumer_map.get(
        "gateway-secrets", set()
    ), "F-84 / F-92 violation: governed_advisor must never consume gateway-secrets"
    assert "gateway" not in secret_consumer_map.get(
        "langfuse-compliance-secrets", set()
    ), "POAM-019 violation: gateway must never consume langfuse-compliance-secrets"

    # 2. Trace gateway-secrets credential expressions in app_secrets and verify
    #    both plane isolation AND matching seeding in module.langfuse!
    gateway_sec = telemetry_secrets_by_name["gateway-secrets"]
    for req_key in (
        "TELEMETRY_PUBLIC_KEY",
        "TELEMETRY_SECRET_KEY",
        "OTEL_EXPORTER_OTLP_HEADERS",
    ):
        assert req_key in gateway_sec.data_exprs, f"gateway-secrets missing {req_key}"

    gw_pk_var = gateway_sec.data_exprs["TELEMETRY_PUBLIC_KEY"].removeprefix("var.")
    gw_sk_var = gateway_sec.data_exprs["TELEMETRY_SECRET_KEY"].removeprefix("var.")
    gw_pk_root_expr = app_secrets_args[gw_pk_var]
    gw_sk_root_expr = app_secrets_args[gw_sk_var]

    # Gateway telemetry keys must NOT share advisor or compliance key expressions.
    adv_pk_root_expr = app_secrets_args["langfuse_public_key"]
    comp_pk_root_expr = app_secrets_args["langfuse_compliance_public_key"]
    assert gw_pk_root_expr != adv_pk_root_expr, (
        "gateway and advisor public key expressions must be distinct"
    )
    assert gw_pk_root_expr != comp_pk_root_expr, (
        "gateway and compliance public key expressions must be distinct"
    )

    # Cross-module seeding parity (POAM-2026-236): module.langfuse MUST receive
    # the exact gateway public/secret key expressions used by gateway-secrets!
    assert "langfuse_gateway_project_id" in langfuse_args, (
        "POAM-2026-236: module.langfuse missing langfuse_gateway_project_id"
    )
    assert langfuse_args.get("langfuse_gateway_public_key") == gw_pk_root_expr, (
        "POAM-2026-236: module.langfuse.langfuse_gateway_public_key does not match gateway-secrets TELEMETRY_PUBLIC_KEY"
    )
    assert langfuse_args.get("langfuse_gateway_secret_key") == gw_sk_root_expr, (
        "POAM-2026-236: module.langfuse.langfuse_gateway_secret_key does not match gateway-secrets TELEMETRY_SECRET_KEY"
    )

    # Compliance and advisor keys must also be seeded in module.langfuse.
    assert (
        langfuse_args.get("langfuse_compliance_public_key")
        == app_secrets_args["langfuse_compliance_public_key"]
    )
    assert (
        langfuse_args.get("langfuse_compliance_secret_key")
        == app_secrets_args["langfuse_compliance_secret_key"]
    )
    assert langfuse_args.get("langfuse_public_key") == "var.langfuse_public_key"
    assert langfuse_args.get("langfuse_secret_key") == "var.langfuse_secret_key"

    # 3. Verify langfuse_stack stores gateway keys in Secret/langfuse-secrets,
    #    exports LANGFUSE_GATEWAY_INIT_* to langfuse-web, seeds api_keys via prisma,
    #    and deletes stale api-key:<fastHash> cache entries from Redis!
    langfuse_sec = telemetry_secrets_by_name["langfuse-secrets"]
    assert "gateway-public-key" in langfuse_sec.data_exprs
    assert "gateway-secret-key" in langfuse_sec.data_exprs
    assert (
        langfuse_sec.data_exprs["gateway-public-key"]
        == "var.langfuse_gateway_public_key"
    )
    assert (
        langfuse_sec.data_exprs["gateway-secret-key"]
        == "var.langfuse_gateway_secret_key"
    )

    langfuse_text = module_texts["langfuse_stack"]
    for env_var in (
        "LANGFUSE_GATEWAY_INIT_PROJECT_ID",
        "LANGFUSE_GATEWAY_INIT_PUBLIC_KEY",
        "LANGFUSE_GATEWAY_INIT_SECRET_KEY",
    ):
        assert env_var in langfuse_text, (
            f"langfuse_stack missing {env_var} env injection"
        )
    assert "prisma" in langfuse_text and "INSERT INTO api_keys" in langfuse_text
    assert (
        '"api-key:" + h' in langfuse_text or '"api-key:" + fastHash' in langfuse_text
    ), (
        "POAM-2026-236: langfuse_stack must DEL stale api-key:<fastHash> entries from Redis"
    )


def _load_infra_texts() -> tuple[str, dict[str, str]]:
    root_text = _read_hcl_dir(GCP_GKE_DIR)
    module_texts = {
        mod_dir.name: _read_hcl_dir(mod_dir)
        for mod_dir in sorted(MODULES_DIR.iterdir())
        if mod_dir.is_dir() and list(mod_dir.glob("*.tf"))
    }
    return root_text, module_texts


def test_cross_module_telemetry_credential_seeding_and_isolation() -> None:
    """POAM-2026-236: every operational OTLP/Langfuse credential is isolated and seeded."""
    root_text, module_texts = _load_infra_texts()
    _verify_repo_telemetry_credential_seeding(
        root_text=root_text,
        module_texts=module_texts,
    )


@pytest.mark.covers_exempt(
    reason="non-src-target: verifies Terraform HCL cross-module credential seeding across infra/targets/gcp-gke/ and infra/modules/langfuse_stack/ outside --cov=src/ scope"
)
def test_unseeded_gateway_key_mutation_fails_closed() -> None:
    """POAM-2026-236 regression check: reproduces d5646d90 unseeded gateway key failure."""
    root_text, module_texts = _load_infra_texts()

    # Mutation 1: drop langfuse_gateway_* inputs from module.langfuse (d5646d90 state).
    mutated_root = re.sub(
        r"(?m)^\s*langfuse_gateway_(?:project_id|public_key|secret_key)\s*=.*$",
        "",
        root_text,
    )
    with pytest.raises(AssertionError, match="POAM-2026-236"):
        _verify_repo_telemetry_credential_seeding(
            root_text=mutated_root,
            module_texts=module_texts,
        )

    # Mutation 2: drop api-key:<fastHash> Redis DEL cache invalidation.
    mutated_langfuse = module_texts["langfuse_stack"].replace(
        '"api-key:"', '"stale-disabled:"'
    )
    mutated_modules = dict(module_texts)
    mutated_modules["langfuse_stack"] = mutated_langfuse
    with pytest.raises(AssertionError, match="api-key:<fastHash>"):
        _verify_repo_telemetry_credential_seeding(
            root_text=root_text,
            module_texts=mutated_modules,
        )
