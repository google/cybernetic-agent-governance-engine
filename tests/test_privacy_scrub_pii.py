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

import time

import pytest

from src.gateway.infrastructure.privacy import scrub_pii


@pytest.mark.local
def test_email_redacted():
    assert "[REDACTED-EMAIL-UCA-3]" in scrub_pii("reach me at user@example.com")


@pytest.mark.local
def test_multi_label_email_redacted():
    assert "[REDACTED-EMAIL-UCA-3]" in scrub_pii(
        "first.last+tag@mail.sub.example.co.uk"
    )


@pytest.mark.local
def test_clean_text_unchanged():
    assert scrub_pii("no pii in this line") == "no pii in this line"


@pytest.mark.local
def test_email_pattern_no_quadratic_backtracking():
    # "a@a.a.a.…!" has no valid TLD and used to trigger O(n^2) backtracking in
    # the unbounded email regex. scrub_pii runs inline on unauthenticated
    # /v1/chat/completions message content, so this is a pre-auth stall vector.
    # With length-bounded quantifiers the scan is linear.
    payload = "a@" + "a." * 60_000 + "!"
    start = time.perf_counter()
    result = scrub_pii(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, (
        f"scrub_pii took {elapsed:.2f}s — regex backtracking regressed"
    )
    assert result == payload  # no email present, nothing redacted


@pytest.mark.local
def test_canonical_uuid_with_16_digit_prefix_or_suffix_is_not_corrupted_as_credit_card():
    # Regression for 84119661-6585-4371-ab77-f4f1ecb70374: an 8-4-4 all-digit
    # UUID prefix has 16 decimal digits before '-ab77-...' and previously matched
    # PII_PATTERNS['CREDIT_CARD'] via the '-' word boundary, corrupting defer_id.
    payload = (
        '{"deferred_id": "84119661-6585-4371-ab77-f4f1ecb70374", '
        '"oscal_uuid": "00000000-0000-4000-8000-000000000001", '
        '"card": "4111-1111-1111-1111"}'
    )
    scrubbed = scrub_pii(payload)
    assert '"deferred_id": "84119661-6585-4371-ab77-f4f1ecb70374"' in scrubbed
    assert '"oscal_uuid": "00000000-0000-4000-8000-000000000001"' in scrubbed
    assert '"card": "[REDACTED-CREDIT_CARD-UCA-3]"' in scrubbed
    # Malformed hyphen-concatenated card+UUID must NOT bypass redaction:
    joined = scrub_pii("4111-1111-1111-1111-84119661-6585-4371-ab77-f4f1ecb70374")
    assert "[REDACTED-CREDIT_CARD-UCA-3]" in joined


@pytest.mark.unit
@pytest.mark.local
def test_privacy_shares_single_canonical_patterns_with_pii_sanitizer() -> None:
    """privacy.py and pii_sanitizer.py must share one set of compiled regex objects."""
    from src.gateway.governance import pii_sanitizer
    from src.gateway.infrastructure import privacy

    assert privacy._CANONICAL_UUID_RE is pii_sanitizer.CANONICAL_UUID_RE
    assert privacy._COMPILED_PII_PATTERNS["SSN"] is pii_sanitizer.SSN_PATTERN
    assert (
        privacy._COMPILED_PII_PATTERNS["CREDIT_CARD"]
        is pii_sanitizer.CREDIT_CARD_PATTERN
    )
    assert privacy._COMPILED_PII_PATTERNS["EMAIL"] is pii_sanitizer.EMAIL_PATTERN
    assert privacy._COMPILED_PII_PATTERNS["PHONE"] is pii_sanitizer.PHONE_PATTERN


@pytest.mark.unit
@pytest.mark.local
@pytest.mark.parametrize(
    ("payload", "token", "leaked_fragment"),
    [
        ("contact ali\u200bce@example.com", "[REDACTED-EMAIL-UCA-3]", "ali"),
        ("contact \u200balice@example.com", "[REDACTED-EMAIL-UCA-3]", "alice"),
        ("contact alice\uff20example.com", "[REDACTED-EMAIL-UCA-3]", "alice"),
        ("ssn 123\u200b-45-6789", "[REDACTED-SSN-UCA-3]", "123"),
        ("ssn 123\u00ad-45-6789", "[REDACTED-SSN-UCA-3]", "6789"),
        ("ssn 123\uff0d45\uff0d6789", "[REDACTED-SSN-UCA-3]", "123"),
        ("ssn 123\u2800-45-6789", "[REDACTED-SSN-UCA-3]", "6789"),
        ("tel 555\u200b-123-4567", "[REDACTED-PHONE-UCA-3]", "555"),
        ("card 41\u200b11-1111-1111-1111", "[REDACTED-CREDIT_CARD-UCA-3]", "41"),
        (
            "card 4111\uff0d1111\uff0d1111\uff0d1111",
            "[REDACTED-CREDIT_CARD-UCA-3]",
            "4111",
        ),
    ],
)
def test_scrub_pii_blocks_unicode_evasion_without_partial_redaction(
    payload: str, token: str, leaked_fragment: str
) -> None:
    out = scrub_pii(payload)
    assert token in out
    assert leaked_fragment not in out


@pytest.mark.unit
@pytest.mark.local
def test_pii_sanitizer_and_telemetry_scrub_obfuscated_credentials_and_bic() -> None:
    import base64

    from src.gateway.governance.pii_sanitizer import PIISanitizer
    from src.gateway.infrastructure.telemetry_client import scrub_span_text

    sanitizer = PIISanitizer()
    bearer_out = sanitizer.sanitize("Bearer eyJ\u200babcdef.123456")
    assert "[REDACTED_" in bearer_out
    assert "eyJ" not in bearer_out
    assert "[REDACTED_API_KEY]" in sanitizer.sanitize("sk-\u200babcdefghijklmnop123456")

    # Failed Luhn PAN (dot-separated so it hits _redact_luhn_pan, not CREDIT_CARD_PATTERN)
    # with zero-width char stays byte-identical (callable no-op), while valid Luhn redacts.
    non_luhn = "ref 41\u200b11.1111.1111.1112 ok"
    assert sanitizer.sanitize(non_luhn) == non_luhn
    assert "[REDACTED_CC]" in sanitizer.sanitize("ref 41\u200b11.1111.1111.1111 ok")

    # Dict and list standalone BIC keys redact across ZWSP.
    sanitized = sanitizer.sanitize_dict(
        {"bic": "DEUT\u200bDEFF", "swift_list": ["BNPA\u200bFRPPXXX"]}
    )
    assert sanitized["bic"] == "[REDACTED_SWIFT]"
    assert sanitized["swift_list"] == ["[REDACTED_SWIFT]"]

    # Base64-encoded SSN split by ZWSP is redacted.
    b64_ssn = base64.b64encode(b"123-45-6789").decode("ascii")
    obfuscated_b64 = b64_ssn[:4] + "\u200b" + b64_ssn[4:]
    assert "[REDACTED_ENCODED_PII]" in sanitizer.sanitize(obfuscated_b64)

    # Telemetry span scrubber redacts obfuscated Bearer headers before global_scrub.
    span_out = scrub_span_text(
        "Authorization: Bearer\u200b eyJhbGciOiJIUzI1NiJ9.abcdef"
    )
    assert "[REDACTED_BEARER_TOKEN]" in span_out
    assert "eyJhbGciOi" not in span_out


@pytest.mark.unit
@pytest.mark.local
def test_scrub_pii_redacts_encoded_pii_iban_luhn_bic_and_credentials() -> None:
    """GHSA-8836-rxmp-xcw6: encoded PII, IBANs, Luhn PANs, BIC, and secrets redact cleanly."""
    import base64

    b64_email = base64.b64encode(b"alice.dummy@example.com").decode("ascii")
    b64_url_ssn = base64.urlsafe_b64encode(b"123-45-6789").decode("ascii").rstrip("=")
    b64_nested = base64.b64encode(b64_email.encode("ascii")).decode("ascii")
    hex_email = b"alice@example.com".hex()
    prefixed_hex = f"0x{b'123-45-6789'.hex()}"
    url_email = "alice%40example.com"
    url_iban = "DE89%203704%200044%200532%200130%2000"
    url_path_b64 = f"https://evil.example/leak/{b64_email}"
    rel_path_b64 = f"/api/export/{b64_email}"
    obfuscated_b64 = b64_email[:6] + "\u200b" + b64_email[6:]
    blank_iban = "DE89\u2800370400440532013000"

    samples = [
        (f"enc {b64_email}", b64_email, "[REDACTED_ENCODED_PII]"),
        (f"u={b64_url_ssn}", b64_url_ssn, "[REDACTED_ENCODED_PII]"),
        (f"d2={b64_nested}", b64_nested, "[REDACTED_ENCODED_PII]"),
        (f"hex {hex_email}", hex_email, "[REDACTED_ENCODED_PII]"),
        (f"h2 {prefixed_hex}", prefixed_hex, "[REDACTED_ENCODED_PII]"),
        (f"url {url_email}", url_email, "[REDACTED_ENCODED_PII]"),
        (f"iban_u {url_iban}", "DE89", "[REDACTED_ENCODED_PII]"),
        (url_path_b64, b64_email, "https://evil.example/leak/[REDACTED_ENCODED_PII]"),
        (rel_path_b64, b64_email, "/api/export/[REDACTED_ENCODED_PII]"),
        (f"`{b64_email}`", b64_email, "`[REDACTED_ENCODED_PII]`"),
        (f"|{b64_email}|", b64_email, "|[REDACTED_ENCODED_PII]|"),
        (f"**{b64_email}**", b64_email, "**[REDACTED_ENCODED_PII]**"),
        (f"zw {obfuscated_b64}", "YWxp", "[REDACTED_ENCODED_PII]"),
        ("iban DE89370400440532013000 ok", "DE893704", "[REDACTED_IBAN]"),
        ("iban DE89 3704 0044 0532 0130 00 ok", "3704", "[REDACTED_IBAN]"),
        # Visa-digit IBANs must redact as a single [REDACTED_IBAN], not partial card.
        ("wire DE95 4111 1111 1111 1111 00 ok", "DE95", "[REDACTED_IBAN]"),
        ("wire FR80 4000 6000 0112 3456 7890 189", "7890", "[REDACTED_IBAN]"),
        (f"blank {blank_iban}", "3704", "[REDACTED_IBAN]"),
        ("luhn 4111.1111.1111.1111 ok", "4111", "[REDACTED-CREDIT_CARD-UCA-3]"),
        ("BIC: DEUTDEFF APPROVED", "DEUTDEFF", "[REDACTED_SWIFT]"),
        ("key=sk-proj-" + ("a" * 28), "aaaa", "[REDACTED_API_KEY]"),
    ]
    for raw, leaked, expected in samples:
        out = scrub_pii(raw)
        assert leaked not in out, f"{leaked!r} leaked in {out!r}"
        assert expected in out, f"expected {expected!r} in {out!r}"
        assert scrub_pii(out) == out, f"scrub_pii not idempotent on {out!r}"

    # Combined message preserves UUIDs, UCA-3 plaintext markers, and extra markers together.
    corr = "84119661-6585-4371-ab77-f4f1ecb70374"
    mixed = f"id={corr} plain=alice@example.com enc={b64_email} iban=DE89370400440532013000 bic=BIC: DEUTDEFF APPROVED"
    out_mixed = scrub_pii(mixed)
    assert corr in out_mixed
    assert "[REDACTED-EMAIL-UCA-3]" in out_mixed
    assert "[REDACTED_ENCODED_PII]" in out_mixed
    assert "[REDACTED_IBAN]" in out_mixed
    assert "[REDACTED_SWIFT]" in out_mixed
    assert "APPROVED" in out_mixed
    assert "alice@example.com" not in out_mixed
    assert b64_email not in out_mixed
    assert "DE893704" not in out_mixed
    assert scrub_pii(out_mixed) == out_mixed
