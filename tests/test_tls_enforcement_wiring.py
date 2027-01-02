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

"""Production TLS 1.2+ wiring, MemoryBIO handshake, and AST gate (POAM-2026-011 / SC-8)."""

from __future__ import annotations

import ast
import datetime
import ssl
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.gateway.governance.http_client_factory import (
    create_async_client,
    create_sync_client,
)
from src.gateway.infrastructure.tls_context import (
    create_hardened_client_context,
    resolve_httpx_verify,
)

pytestmark = [pytest.mark.unit, pytest.mark.local]

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"

_TLS_FACTORY_REL = "src/gateway/infrastructure/tls_context.py"
_HTTP_FACTORY_REL = "src/gateway/governance/http_client_factory.py"
_REQUESTS_EXEMPT_KFP = {
    "src/governed_financial_advisor/pipelines/green_stack_pipeline.py",
}


def _write_temp_cert_and_key(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _pump_memory_bio_handshake(
    client_ctx: ssl.SSLContext, server_ctx: ssl.SSLContext
) -> str | None:
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    c_obj = client_ctx.wrap_bio(c_in, c_out, server_hostname="localhost")
    s_obj = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    for _ in range(32):
        out_c = c_out.read()
        if out_c:
            s_in.write(out_c)
        out_s = s_out.read()
        if out_s:
            c_in.write(out_s)
        c_done = False
        s_done = False
        try:
            c_obj.do_handshake()
            c_done = True
        except ssl.SSLWantReadError:
            pass
        try:
            s_obj.do_handshake()
            s_done = True
        except ssl.SSLWantReadError:
            pass
        if c_done and s_done:
            return c_obj.version()
    raise AssertionError("TLS handshake did not complete within 32 BIO pumps")


@pytest.mark.covers(
    "src.gateway.infrastructure.tls_context:create_hardened_client_context"
)
def test_hardened_context_refuses_tls11_and_allows_tls12_and_tls13(
    tmp_path: Path,
) -> None:
    """MemoryBIO handshake verifies TLS 1.1 refusal while TLS 1.2/1.3 negotiate cleanly."""
    cert_path, key_path = _write_temp_cert_and_key(tmp_path)

    # TLS 1.1-only server must be rejected cleanly with ssl.SSLError.
    srv_tls11 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_tls11.load_cert_chain(str(cert_path), str(key_path))
    srv_tls11.maximum_version = ssl.TLSVersion.TLSv1_1
    srv_tls11.set_ciphers("DEFAULT:@SECLEVEL=0")
    client_ctx = create_hardened_client_context(cafile=cert_path)
    with pytest.raises(ssl.SSLError):
        _pump_memory_bio_handshake(client_ctx, srv_tls11)

    # TLS 1.2-only server with trusted CA bundle negotiates TLSv1.2.
    srv_tls12 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_tls12.load_cert_chain(str(cert_path), str(key_path))
    srv_tls12.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_tls12.maximum_version = ssl.TLSVersion.TLSv1_2
    assert _pump_memory_bio_handshake(client_ctx, srv_tls12) == "TLSv1.2"

    # TLS 1.3-capable server negotiates TLSv1.3.
    srv_tls13 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_tls13.load_cert_chain(str(cert_path), str(key_path))
    srv_tls13.minimum_version = ssl.TLSVersion.TLSv1_3
    assert _pump_memory_bio_handshake(client_ctx, srv_tls13) == "TLSv1.3"


def test_resolve_httpx_verify_upgrades_bool_none_and_ca_bundle(tmp_path: Path) -> None:
    """resolve_httpx_verify upgrades True/None/Path to hardened TLS 1.2+ SSLContext."""
    cert_path, _ = _write_temp_cert_and_key(tmp_path)

    for raw in (None, True, cert_path, str(cert_path)):
        ctx = resolve_httpx_verify(raw)
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        assert bool(ctx.options & ssl.OP_NO_TLSv1)
        assert bool(ctx.options & ssl.OP_NO_TLSv1_1)

    assert resolve_httpx_verify(False) is False
    custom = ssl.create_default_context()
    assert resolve_httpx_verify(custom) is custom


@pytest.mark.asyncio
async def test_http_client_factory_enforces_hardened_ssl_context(
    tmp_path: Path,
) -> None:
    """create_async_client and create_sync_client wire TLS 1.2+ context by default."""
    cert_path, _ = _write_temp_cert_and_key(tmp_path)

    async with create_async_client(verify=str(cert_path)) as async_client:
        pool_ctx = async_client._transport._pool._ssl_context
        assert isinstance(pool_ctx, ssl.SSLContext)
        assert pool_ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    with create_sync_client() as sync_client:
        pool_ctx = sync_client._transport._pool._ssl_context
        assert isinstance(pool_ctx, ssl.SSLContext)
        assert pool_ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    # Ensure httpx AsyncClient works cleanly even with custom transport alongside verify.
    async with httpx.AsyncClient(
        verify=create_hardened_client_context(),
        transport=httpx.MockTransport(lambda req: httpx.Response(200)),
    ) as client:
        resp = await client.get("https://example.invalid/ping")
        assert resp.status_code == 200


def test_provider_01_and_02_resolve_tls_context_with_and_without_ca_bundle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Provider 01/02 HTTP builders wrap default and CA-bundle trust in TLS 1.2+ context."""
    from src.integrations.provider_01.provider import Provider01NormativeProvider
    from src.integrations.provider_02.adapter import Provider02Client
    from src.integrations.provider_02.provider import Provider02AttestationProvider
    from src.integrations.provider_02.resolver import Provider02CERResolver

    cert_path, _ = _write_temp_cert_and_key(tmp_path)

    p1 = Provider01NormativeProvider(
        endpoint="https://p1.invalid", ca_bundle=str(cert_path)
    )
    p1_ctx = p1._resolved_client_kwargs()["verify"]
    assert isinstance(p1_ctx, ssl.SSLContext)
    assert p1_ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    monkeypatch.setenv("PROVIDER_02_CA_BUNDLE", str(cert_path))
    p2_cli = Provider02Client(endpoint="https://p2.invalid")
    assert isinstance(p2_cli._build_httpx_kwargs()["verify"], ssl.SSLContext)

    p2_prov = Provider02AttestationProvider(endpoint="https://p2.invalid")
    assert isinstance(p2_prov._build_httpx_kwargs()["verify"], ssl.SSLContext)

    res = Provider02CERResolver(base_url="https://p2.invalid", verify=str(cert_path))
    assert isinstance(resolve_httpx_verify(res._verify), ssl.SSLContext)


def _iter_production_python_files() -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for py_file in sorted(_SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(_REPO_ROOT).as_posix()
        if "/tests/" in f"/{rel}":
            continue
        files.append((rel, py_file))
    return files


def _call_dotted_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parent = _call_dotted_name(func.value)
        return f"{parent}.{func.attr}" if parent else func.attr
    return ""


@pytest.mark.no_cover
def test_ast_all_production_http_and_tls_clients_use_hardened_context() -> None:
    """Gate POAM-2026-011: no unhardened ssl/httpx/urlopen/requests calls in src/."""
    violations: list[str] = []

    for rel, path in _iter_production_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            dotted = _call_dotted_name(node.func)

            if dotted == "ssl.create_default_context" and rel != _TLS_FACTORY_REL:
                violations.append(
                    f"{rel}:{node.lineno}: bare ssl.create_default_context() outside tls_context.py"
                )

            if dotted == "urllib.request.urlopen":
                has_context = any(kw.arg == "context" for kw in node.keywords)
                if not has_context:
                    violations.append(
                        f"{rel}:{node.lineno}: urllib.request.urlopen() missing hardened context="
                    )

            if dotted in {
                "requests.get",
                "requests.post",
                "requests.put",
                "requests.delete",
                "requests.Session",
            }:
                if rel not in _REQUESTS_EXEMPT_KFP:
                    violations.append(
                        f"{rel}:{node.lineno}: {dotted}() outside documented KFP component exemption"
                    )

            if dotted in {
                "httpx.AsyncClient",
                "httpx.Client",
                "_httpx.AsyncClient",
                "_httpx.Client",
            }:
                if rel == _HTTP_FACTORY_REL:
                    continue
                verify_kw = next(
                    (kw for kw in node.keywords if kw.arg == "verify"), None
                )
                has_starred_kwargs = any(kw.arg is None for kw in node.keywords)
                if verify_kw is not None:
                    if isinstance(
                        verify_kw.value, ast.Constant
                    ) and verify_kw.value.value in (
                        True,
                        False,
                    ):
                        violations.append(
                            f"{rel}:{node.lineno}: {dotted}(verify={verify_kw.value.value!r}) bypasses hardened SSLContext"
                        )
                elif not has_starred_kwargs:
                    violations.append(
                        f"{rel}:{node.lineno}: {dotted}() missing verify=create_hardened_client_context()"
                    )
                else:
                    # Starred kwargs builders (e.g. provider_01/02) must call resolve_httpx_verify or create_hardened_client_context.
                    file_text = path.read_text(encoding="utf-8")
                    if (
                        "resolve_httpx_verify(" not in file_text
                        and "create_hardened_client_context(" not in file_text
                    ):
                        violations.append(
                            f"{rel}:{node.lineno}: {dotted}(**kwargs) lacks resolve_httpx_verify/create_hardened_client_context"
                        )

    assert not violations, "Unhardened production HTTP/TLS clients:\n" + "\n".join(
        violations
    )
