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

"""
pii_sanitizer.py — Pre-Ledger PII Sanitization Pipeline
=========================================================
Implements ISO 42001 Annex A.6 (Data Lineage and PII Leak Mitigation).

Every UCA compliance record written to the WORM ledger passes through this
pipeline before serialization.  The sanitizer applies five regex patterns
sequentially to redact SSNs, credit card numbers, email addresses, phone
numbers, and API keys / Bearer tokens.

Design decisions
----------------
- Patterns are compiled once at module import time (no per-call overhead).
- All patterns use ``re.sub()`` — no stateful regex objects per call.
- False-positive resistance: SSN pattern excludes invalid ranges (000, 666,
  9xx) per IRS rules; CC pattern requires Luhn-compatible prefix ranges.
- The sanitizer is intentionally conservative: it may redact some non-PII
  strings that match the patterns (e.g. a 9-digit product code that looks
  like an SSN).  This is the correct trade-off for a WORM audit ledger.

Usage::

    from src.gateway.governance.pii_sanitizer import PIISanitizer

    sanitizer = PIISanitizer()
    clean = sanitizer.sanitize("Contact user@example.com or 123-45-6789")
    # → "Contact [REDACTED_EMAIL] or [REDACTED_SSN]"
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from src.gateway.governance.env_posture import (
    SUPPORTED_REGIONS,
    DeploymentRegionError,
    resolve_deployment_region,
)
from src.gateway.governance.scan_normalization import (
    ProjectionMap,
    scan_projections,
    sub_across_projections,
    sub_sequence_across_projections,
    sub_sequence_with_projections,
)

# ---------------------------------------------------------------------------
# FINDING-08 (MEDIUM) — Jurisdictional retention authority citation map
#
# pii_audit_log() previously cited "FISMA AU-11" as the universal retention
# authority with no CAGE_DEPLOYMENT_REGION guard.  Added a ``region`` parameter
# so the correct citation is emitted based on the active deployment region.
# The underlying retention values are also sourced from the THRESHOLDS
# singleton (pii_audit_retention_days / pii_audit_retention_authority), which
# is itself region-aware — see src/gateway/governance/schemas/thresholds.py.
#
# The citation strings themselves live in constants.py (PII_RETENTION_AUTHORITY),
# which is intentionally excluded from the "no hardcoded regulatory strings"
# architecture guardrail (see test_governance_architecture.py) — this module
# imports the map rather than embedding citation literals directly.
# ---------------------------------------------------------------------------

logger = logging.getLogger("Gateway.Governance.PIISanitizer")

_ACTIVE_DETECTIONS: ContextVar[list[dict[str, Any]] | None] = ContextVar(
    "_pii_active_detections", default=None
)
_SPAN_BASE_OFFSET: ContextVar[int] = ContextVar("_pii_span_base_offset", default=0)
_IN_PII_AUDIT: ContextVar[bool] = ContextVar("_in_pii_audit", default=False)
_ALLOWED_DETECTION_KEYS: frozenset[str] = frozenset(
    {"pattern_type", "offset", "length"}
)


def current_span_base_offset() -> int:
    """Return the active string offset across UUID-preserved span splitting."""
    return _SPAN_BASE_OFFSET.get()


def _record_pii_detection(
    pattern_type: str,
    offset: int,
    length: int,
    *,
    allow_zero_length: bool = False,
) -> None:
    sink = _ACTIVE_DETECTIONS.get()
    if sink is None:
        return
    if length < 0 or (length == 0 and not allow_zero_length):
        return
    sink.append(
        {
            "pattern_type": pattern_type,
            "offset": _SPAN_BASE_OFFSET.get() + offset,
            "length": length,
        }
    )


def _current_trace_id() -> str:
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx is not None and ctx.is_valid and ctx.trace_id:
            return f"{ctx.trace_id:032x}"
    except Exception:
        pass
    return "local-no-trace"


def _emit_pii_audit_if_enabled(detections: Sequence[Mapping[str, Any]]) -> None:
    """Emit a ``pii_audit_log`` record when ``THRESHOLDS.pii_audit_log_enabled`` holds."""
    if not detections or _IN_PII_AUDIT.get():
        return
    from src.gateway.governance.schemas.thresholds import THRESHOLDS

    if not bool(THRESHOLDS.pii_audit_log_enabled):
        return
    entity_types = list(
        dict.fromkeys(str(entry["pattern_type"]) for entry in detections)
    )
    audit_tok = _IN_PII_AUDIT.set(True)
    try:
        pii_audit_log(
            trace_id=_current_trace_id(),
            entity_types=entity_types,
            redacted=True,
            detections=detections,
        )
    finally:
        _IN_PII_AUDIT.reset(audit_tok)


def _get_region() -> str:
    return resolve_deployment_region()


# ---------------------------------------------------------------------------
# AI600-002 — Presidio score threshold (configurable per jurisdiction).
#
# Presidio's entity recognizer returns a confidence score in [0.0, 1.0].
# Entities with score < PRESIDIO_SCORE_THRESHOLD are treated as non-PII.
# Default: 0.5 (balanced precision/recall for US_FED financial data).
# EU_ECB / APAC_MAS deployments may use a higher threshold (e.g. 0.65) to
# reduce false positives in multilingual contexts.
#
# Set PRESIDIO_SCORE_THRESHOLD env var to override at runtime.
# POAM: AI600-002 — Langfuse PII scrubbing policy: see docs/PII_SCRUBBING_POLICY.md
# ---------------------------------------------------------------------------

PRESIDIO_SCORE_THRESHOLD: float = float(
    os.environ.get("PRESIDIO_SCORE_THRESHOLD", "0.5")
)

# TELEMETRY_PII_SCRUBBING_ENABLED: When set to "true", the pii_audit_log()
# function applies the PIISanitizer to Langfuse span input/output fields
# before emitting them.  This prevents PII from appearing in compliance
# audit traces, satisfying AI 600-1 §2.4 and GDPR Art. 25 data minimisation.
# See docs/PII_SCRUBBING_POLICY.md for the full scrubbing field policy.
_TELEMETRY_PII_SCRUBBING_ENABLED: bool = (
    os.environ.get("TELEMETRY_PII_SCRUBBING_ENABLED", "true").lower() == "true"
)


# ---------------------------------------------------------------------------
# Compiled PII patterns — ordered from most-specific to least-specific to
# avoid partial matches (e.g. SSN before phone, CC before generic numbers).
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# M-14: SWIFT/BIC (ISO 9362) detection
# ---------------------------------------------------------------------------
# A BIC is 4 bank letters + an ISO 3166-1 alpha-2 country code + 2 alphanumeric
# location characters + an optional 3-character alphanumeric branch. The
# previous shape-only pattern (any 8 or 11 upper-case characters) redacted
# ordinary upper-case vocabulary, e.g. APPROVED, REJECTED, ESCALATE, and
# governance verdicts recorded in the evidence stream. Requiring a valid
# country code at positions 5-6 is not enough on its own: ESCALATE ("AT"),
# DEPOSITS ("SI"), CONFIRMS ("IR") and many other words still pass. So a BIC is
# redacted only with a contextual cue:
#   * in free text, a preceding "BIC" / "SWIFT" label ("BIC: DEUTDEFF",
#     "SWIFT code DEUTDEFF500", "SWIFT/BIC BNPAFRPPXXX"); or
#   * in a dict, a value under a BIC/SWIFT key (``bic``, ``swift_code``,
#     ``beneficiaryBic``; see :func:`_is_bic_key`).
# In both cases the country code must also be valid.
# Trade-off: an unlabelled BIC in prose ("route via DEUTDEFF") is no longer
# redacted. A BIC identifies a bank, not a natural person, so a missed
# unlabelled BIC leaks much less than corrupted verdicts, which damage audit
# integrity and make distinct states hash the same.
# ---------------------------------------------------------------------------

# ISO 3166-1 alpha-2 officially assigned codes, plus XK (Kosovo, used by SWIFT).
_ISO_3166_ALPHA2: frozenset[str] = frozenset(
    """
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ
    BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR
    CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
    GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU
    ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ
    LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
    MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF
    PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI
    SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR
    TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK
    """.split()
)

_BIC_REDACTION = "[REDACTED_SWIFT]"
_BIC_SHAPE = r"[A-Z]{4}(?P<cc>[A-Z]{2})[A-Z0-9]{2}(?:[A-Z0-9]{3})?"
_BIC_END = r"(?![A-Za-z0-9_])"

# "BIC", "SWIFT", "SWIFT/BIC", "SWIFT code", "BIC no.", ... (case-insensitive),
# then ":", "=", "#" or whitespace, then an upper-case BIC.
# Label chain and separator runs are length-bounded to guarantee O(n) scanning
# on repeated label tokens without a trailing BIC (issue #405).
_BIC_LABELLED = re.compile(
    r"(?P<label>(?i:\b(?:swift|bic)(?:[ \t/_-]{0,3}(?:swift|bic|code|address|id|number|no\.?)){0,4})"
    r"(?:[ \t]{0,16}[:=#][ \t]{0,16}|[ \t]{1,16}))"
    rf"(?P<bic>{_BIC_SHAPE}){_BIC_END}"
)
_BIC_STANDALONE = re.compile(rf"(?<![A-Za-z0-9_])(?P<bic>{_BIC_SHAPE}){_BIC_END}")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_BIC_KEY = re.compile(r"(?:^|[^a-z])(?:bic|swift)(?:$|[^a-z]|code)")


def _redact_labelled_bic(match: re.Match[str]) -> str:
    if match.group("cc") not in _ISO_3166_ALPHA2:
        return match.group(0)
    return match.group("label") + _BIC_REDACTION


def _redact_standalone_bic(match: re.Match[str]) -> str:
    if match.group("cc") not in _ISO_3166_ALPHA2:
        return match.group(0)
    return _BIC_REDACTION


def _is_bic_key(key: str) -> bool:
    """True for dict keys that label a BIC (``bic``, ``swift_code``, ``payeeBIC``)."""
    snake = _CAMEL_BOUNDARY.sub("_", key).lower()
    return bool(_BIC_KEY.search(snake))


CANONICAL_UUID_RE: re.Pattern[str] = re.compile(
    r"(?<![0-9A-Za-z-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9A-Za-z-])"
)

# SSN: 9 digits in NNN-NN-NNNN or NNNNNNNNN format.
# Excludes invalid ranges: 000, 666, 9xx area codes.
SSN_PATTERN: re.Pattern[str] = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b"
)

# Credit card: Visa, MC (51-55 and 2221-2720), Amex, Discover, JCB, Diners.
# Allows optional spaces or dashes between 4-digit groups (e.g. 4111-1111-1111-1111).
CREDIT_CARD_PATTERN: re.Pattern[str] = re.compile(
    r"\b(?:"
    # Visa: 16 digits in four 4-digit groups separated by [-\s]?. A
    # 12-digit form is not a valid Visa length and matched UUID
    # segments (e.g. "4365-4282-8412" inside a uuid4), corrupting
    # identifiers in evidence records.
    r"4\d{3}(?:[-\s]?\d{4}){3}"
    # Mastercard: 51-55 or 2221-2720 + 12 more digits
    r"|(?:5[1-5]\d{2}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720))(?:[-\s]?\d{4}){3}"
    # Amex: 34 or 37 + 13 more digits (15 total, groups 4-6-5)
    r"|3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}"
    # Diners: 300-305, 36 or 38 prefix, 14 digits, with optional separators
    # split 4-6-4 ("3056 930902 5904") or 4-4-4-2 ("3056 9309 0259 04").
    r"|3(?:0[0-5]|[68]\d)\d(?:[-\s]?\d{6}[-\s]?\d{4}|(?:[-\s]?\d{4}){2}[-\s]?\d{2})"
    # Diners: 300-305, 36 or 38-39 prefix, 16 digits in four 4-digit groups.
    # 17-19 digit numbers in these ranges are not matched.
    r"|3(?:0[0-5]|[689]\d)\d(?:[-\s]?\d{4}){3}"
    # Discover: 6011, 644-649 or 65 prefix + 12 more digits (16 total)
    r"|6(?:011|4[4-9]\d|5\d{2})(?:[-\s]?\d{4}){3}"
    # JCB: 35xx, 16 digits in four 4-digit groups
    r"|35\d{2}(?:[-\s]?\d{4}){3}"
    # JCB: 2131 or 1800, 15 digits, optional separators split 4-6-5 as for Amex
    r"|(?:2131|1800)[-\s]?\d{6}[-\s]?\d{5}"
    r")\b"
)

# Email address: RFC 5321 simplified. Local part and domain are length-bounded
# (RFC 5321: local <=64, domain <=255) — the unbounded ``+`` form let a crafted
# no-TLD string ("a@a.a.a.…!") drive O(n^2) backtracking in re.sub.
EMAIL_PATTERN: re.Pattern[str] = re.compile(
    r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,}\b"
)

# Phone: US/international formats with optional country code (+1 or 1).
# Uses (?<!\w) instead of \b so that '+' before the digit is included in the match.
PHONE_PATTERN: re.Pattern[str] = re.compile(
    r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
)

# ---------------------------------------------------------------------------
# Hardened deterministic credential, payment-card, IBAN, and encoded-layer
# sanitization primitives (pure stdlib, linear O(n) bounded scanning).
# ---------------------------------------------------------------------------

_MAX_PEM_BODY_LEN: int = 16_384
_PEM_PRIVATE_KEY_HEADER_PATTERN: re.Pattern[str] = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_PRIVATE_KEY_END_PATTERN: re.Pattern[str] = re.compile(
    r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----"
)
_TRUNCATED_PEM_LINE = (
    r"(?:(?=[^\r\n]*[A-Z0-9+/=])[A-Za-z0-9+/=]{1,}|[A-Za-z0-9+/=]{16,})"
)
_TRUNCATED_PEM_BODY_PATTERN: re.Pattern[str] = re.compile(
    r"(?:"
    r"(?:[ \t]*\r?\n[A-Za-z0-9][A-Za-z0-9_\-]{0,31}:[^\r\n]{0,256})*"
    r"(?:(?:[ \t]*\r?\n)+[ \t]*" + _TRUNCATED_PEM_LINE + r")+[ \t]*"
    r"|"
    r"[ \t]+(?=[^\s]*[A-Z0-9+/=])[A-Za-z0-9+/=]{16,}"
    r"(?:[ \t]+(?=[^\s]*[A-Z0-9+/=])[A-Za-z0-9+/=]{16,})*"
    r")"
)


def _redact_pem_private_keys(text: str) -> str:
    """Scrub PEM/PGP private key blocks and truncated headers in linear O(n) time."""
    if not text:
        return text
    best_projection: str | None = None
    best_count = 0
    for candidate in scan_projections(text, preserve_lines=True):
        count = 0
        pos = 0
        while True:
            hit = _PEM_PRIVATE_KEY_HEADER_PATTERN.search(candidate, pos)
            if hit is None:
                break
            count += 1
            pos = hit.end()
        if count > best_count:
            best_count = count
            best_projection = candidate
    if best_projection is None:
        return text
    out_parts: list[str] = []
    cursor = 0
    text_len = len(best_projection)
    while cursor < text_len:
        begin_match = _PEM_PRIVATE_KEY_HEADER_PATTERN.search(best_projection, cursor)
        if begin_match is None:
            out_parts.append(best_projection[cursor:])
            break
        out_parts.append(best_projection[cursor : begin_match.start()])
        max_end = min(text_len, begin_match.end() + _MAX_PEM_BODY_LEN)
        next_begin = best_projection.find("-----BEGIN ", begin_match.end(), max_end)
        search_limit = next_begin if next_begin != -1 else max_end
        end_match = _PEM_PRIVATE_KEY_END_PATTERN.search(
            best_projection, begin_match.end(), search_limit
        )
        out_parts.append("[REDACTED_PRIVATE_KEY]")
        if end_match is not None:
            cursor = end_match.end()
        else:
            body_match = _TRUNCATED_PEM_BODY_PATTERN.match(
                best_projection, begin_match.end(), search_limit
            )
            cursor = body_match.end() if body_match is not None else begin_match.end()
        _record_pii_detection(
            "PRIVATE_KEY",
            begin_match.start(),
            cursor - begin_match.start(),
        )
    return "".join(out_parts)


_URL_USERINFO_CREDENTIAL_PATTERN: re.Pattern[str] = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^:\s/\"'@]{1,128}):([^@\s/\"']{1,256})@([^\s\"']{1,255})"
)


def _redact_url_userinfo(match: re.Match[str]) -> str:
    if match.group(2) == "[REDACTED_PASSWORD]":
        return match.group(0)
    return f"{match.group(1)}:[REDACTED_PASSWORD]@{match.group(3)}"


def _luhn_valid(digits: str) -> bool:
    """Return True if *digits* is a 13-19 digit string satisfying ISO/IEC 7812 Luhn."""
    if not (13 <= len(digits) <= 19) or not digits.isascii() or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


# Additive Luhn-validated payment card matcher for obfuscated (dot-separated,
# irregular-grouped) and international 13-19 digit cards (IIN 2-6).
_LUHN_PAN_CANDIDATE_PATTERN: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_])([2-6](?:[ \-.]?\d){12,18})(?![A-Za-z0-9_])"
)


def _redact_luhn_pan_with_marker(match: re.Match[str], marker: str) -> str:
    raw = match.group(1)
    seps = {ch for ch in raw if ch in " -."}
    if len(seps) > 1:
        return raw
    if len(seps) == 1:
        sep = next(iter(seps))
        groups = raw.split(sep)
        # Preserve single-dot floating-point decimals (e.g. "3.141592653589793")
        # and single-digit dotted sequences.
        if sep == "." and len(groups) < 3:
            return raw
        if any(len(group) < 2 for group in groups):
            return raw
    digits = "".join(ch for ch in raw if ch.isdigit())
    if _luhn_valid(digits):
        return marker
    return raw


def _redact_luhn_pan(match: re.Match[str]) -> str:
    return _redact_luhn_pan_with_marker(match, "[REDACTED_CC]")


def _redact_luhn_pan_uca3(match: re.Match[str]) -> str:
    return _redact_luhn_pan_with_marker(match, "[REDACTED-CREDIT_CARD-UCA-3]")


# Official ISO 13616 IBAN lengths by ISO 3166-1 alpha-2 country code.
_IBAN_LENGTHS: dict[str, int] = {
    "AD": 24,
    "AE": 23,
    "AL": 28,
    "AT": 20,
    "AZ": 28,
    "BA": 20,
    "BE": 16,
    "BG": 22,
    "BH": 22,
    "BI": 27,
    "BR": 29,
    "BY": 28,
    "CH": 21,
    "CR": 22,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DJ": 27,
    "DK": 18,
    "DO": 28,
    "EE": 20,
    "EG": 29,
    "ES": 24,
    "FI": 18,
    "FK": 18,
    "FO": 18,
    "FR": 27,
    "GB": 22,
    "GE": 22,
    "GI": 23,
    "GL": 18,
    "GR": 27,
    "GT": 28,
    "HN": 28,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IL": 23,
    "IQ": 23,
    "IS": 26,
    "IT": 27,
    "JO": 30,
    "KW": 30,
    "KZ": 20,
    "LB": 28,
    "LC": 32,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "LY": 25,
    "MC": 27,
    "MD": 24,
    "ME": 22,
    "MK": 19,
    "MN": 20,
    "MR": 27,
    "MT": 31,
    "MU": 30,
    "NI": 28,
    "NL": 18,
    "NO": 15,
    "OM": 23,
    "PK": 24,
    "PL": 28,
    "PS": 29,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "RS": 22,
    "RU": 33,
    "SA": 24,
    "SC": 31,
    "SD": 18,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
    "SO": 23,
    "ST": 25,
    "SV": 28,
    "TL": 23,
    "TN": 24,
    "TR": 26,
    "UA": 29,
    "VA": 22,
    "VG": 24,
    "XK": 20,
    "YE": 30,
}

_SPACED_IBAN_CANDIDATE_PATTERN: re.Pattern[str] = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[ \-][A-Z0-9]{1,4}){3,8}\b"
)


def _iban_mod97_valid(compact: str) -> bool:
    """Validate a contiguous uppercase IBAN via ISO 13616 length and Mod-97."""
    if not (15 <= len(compact) <= 34):
        return False
    expected_len = _IBAN_LENGTHS.get(compact[:2])
    if expected_len is None or len(compact) != expected_len:
        return False
    if not compact[2:4].isdigit() or not compact[4:].isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for ch in rearranged:
        if "0" <= ch <= "9":
            remainder = (remainder * 10 + (ord(ch) - 48)) % 97
        elif "A" <= ch <= "Z":
            remainder = (remainder * 100 + (ord(ch) - 55)) % 97
        else:
            return False
    return remainder == 1


def _redact_spaced_iban(match: re.Match[str]) -> str:
    raw = match.group(0)
    expected_len = _IBAN_LENGTHS.get(raw[:2])
    if expected_len is None:
        return raw
    compact_chunks: list[str] = []
    compact_len = 0
    consumed_end = 0
    idx = 0
    raw_len = len(raw)
    while idx < raw_len:
        group_start = idx
        while idx < raw_len and raw[idx] not in " -":
            idx += 1
        chunk = raw[group_start:idx]
        compact_chunks.append(chunk)
        compact_len += len(chunk)
        if compact_len == expected_len:
            consumed_end = idx
            break
        if compact_len > expected_len:
            return raw
        if idx < raw_len:
            idx += 1
    if consumed_end == 0:
        return raw
    if not _iban_mod97_valid("".join(compact_chunks)):
        return raw
    return "[REDACTED_IBAN]" + raw[consumed_end:]


_NAMED_CREDENTIAL_PATTERNS: list[
    tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [
    # Compact JWS/JWT tokens (KG-05 / R5: ConsequenceToken & routing_seal leakage
    # mitigation). MUST run BEFORE generic Bearer redaction so ``Bearer eyJ...``
    # scrubs the entire 3-segment JWS instead of leaving ``.<payload>.<sig>``.
    (
        "JWS",
        re.compile(
            r"(?:(?i:\bBearer)\s+)?\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?![A-Za-z0-9_\-])"
        ),
        "[REDACTED_JWS]",
    ),
    # Redis / Valkey connection URLs carrying embedded credentials.
    (
        "REDIS_URL",
        re.compile(r"\brediss?://[^:\s/\"']*:[^@\s\"']+@[^\s\"']+"),
        "[REDACTED_REDIS_URL]",
    ),
    # Generic URL userinfo credentials (runs after Redis URL scrubbing so
    # ``rediss?://`` retains ``[REDACTED_REDIS_URL]``).
    (
        "URL_USERINFO_CREDENTIAL",
        _URL_USERINFO_CREDENTIAL_PATTERN,
        _redact_url_userinfo,
    ),
    # API keys and Bearer tokens: telemetry keys (pk-lf-*, sk-lf-*), model-hub
    # tokens (hf_*), cloud/VCS/messaging provider keys (GOOG*, AIza*,
    # AKIA*/ASIA*/ABIA*/ACCA*, gh[pousr]_*, github_pat_*, sk-*, xox[abprs]-*),
    # and generic Bearer tokens (run before UUID preservation so opaque
    # ``Bearer <uuid>`` tokens are scrubbed).
    (
        "API_KEY",
        re.compile(
            r"\b(?:"
            r"pk-lf-[A-Za-z0-9_\-]{8,}"
            r"|sk-lf-[A-Za-z0-9_\-]{8,}"
            r"|hf_[A-Za-z0-9_\-]{8,}"
            r"|GOOG[A-Za-z0-9_\-]{12,}"
            r"|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{20,255}"
            r"|github_pat_[A-Za-z0-9_]{20,255}"
            r"|sk-(?:proj-|live-|ant-)?[A-Za-z0-9_\-]{20,255}"
            r"|xox[abprs]-[A-Za-z0-9\-]{10,255}"
            r"|AIza[0-9A-Za-z_\-]{35}"
            r"|(?i:Bearer)\s+[A-Za-z0-9_\-\.=]{8,}"
            r")(?![A-Za-z0-9_\-])"
        ),
        "[REDACTED_API_KEY]",
    ),
]

_CREDENTIAL_PATTERNS: list[
    tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [(pattern, repl) for _, pattern, repl in _NAMED_CREDENTIAL_PATTERNS]

_COMPACT_IBAN_PATTERN: re.Pattern[str] = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b")


def _build_named_span_pii_patterns(
    *,
    ssn_marker: str,
    card_marker: str,
    luhn_redactor: Callable[[re.Match[str]], str],
    email_marker: str,
    phone_marker: str,
) -> list[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]]]:
    return [
        # ISO 13616 Mod-97 validated space/hyphen-grouped IBANs MUST run before
        # credit-card patterns so multi-group IBANs (e.g. FR76 3000 6000 ...) are
        # never partially mangled as payment cards.
        ("IBAN", _SPACED_IBAN_CANDIDATE_PATTERN, _redact_spaced_iban),
        ("SSN", SSN_PATTERN, ssn_marker),
        ("CREDIT_CARD", CREDIT_CARD_PATTERN, card_marker),
        ("CREDIT_CARD", _LUHN_PAN_CANDIDATE_PATTERN, luhn_redactor),
        # M-14: IBAN — International Bank Account Number (up to 34 alphanumeric chars).
        # Format: 2-letter country code + 2 check digits + up to 30 BBAN chars.
        ("IBAN", _COMPACT_IBAN_PATTERN, "[REDACTED_IBAN]"),
        # M-14: SWIFT/BIC code (ISO 9362), only when labelled — see _BIC_LABELLED.
        ("BIC", _BIC_LABELLED, _redact_labelled_bic),
        ("EMAIL", EMAIL_PATTERN, email_marker),
        ("PHONE", PHONE_PATTERN, phone_marker),
    ]


_NAMED_SPAN_PII_PATTERNS = _build_named_span_pii_patterns(
    ssn_marker="[REDACTED_SSN]",
    card_marker="[REDACTED_CC]",
    luhn_redactor=_redact_luhn_pan,
    email_marker="[REDACTED_EMAIL]",
    phone_marker="[REDACTED_PHONE]",
)

_SPAN_PII_PATTERNS: list[
    tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [(pattern, repl) for _, pattern, repl in _NAMED_SPAN_PII_PATTERNS]

_NAMED_UCA3_SPAN_PII_PATTERNS = _build_named_span_pii_patterns(
    ssn_marker="[REDACTED-SSN-UCA-3]",
    card_marker="[REDACTED-CREDIT_CARD-UCA-3]",
    luhn_redactor=_redact_luhn_pan_uca3,
    email_marker="[REDACTED-EMAIL-UCA-3]",
    phone_marker="[REDACTED-PHONE-UCA-3]",
)

_UCA3_SPAN_PII_PATTERNS: list[
    tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [(pattern, repl) for _, pattern, repl in _NAMED_UCA3_SPAN_PII_PATTERNS]


def _wrap_tracked_replacement(
    pattern_type: str,
    replacement: str | Callable[[re.Match[str]], str],
) -> Callable[[re.Match[str]], str]:
    def _repl(match: re.Match[str]) -> str:
        repl = (
            replacement(match) if callable(replacement) else match.expand(replacement)
        )
        if repl != match.group(0) and match.end() > match.start():
            _record_pii_detection(
                pattern_type, match.start(), match.end() - match.start()
            )
        return repl

    return _repl


_TRACKED_CREDENTIAL_PATTERNS: list[
    tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [
    (pattern, _wrap_tracked_replacement(kind, repl))
    for kind, pattern, repl in _NAMED_CREDENTIAL_PATTERNS
]

_TRACKED_SPAN_PII_PATTERNS: list[
    tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [
    (pattern, _wrap_tracked_replacement(kind, repl))
    for kind, pattern, repl in _NAMED_SPAN_PII_PATTERNS
]

_TRACKED_UCA3_SPAN_PII_PATTERNS: list[
    tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]
] = [
    (pattern, _wrap_tracked_replacement(kind, repl))
    for kind, pattern, repl in _NAMED_UCA3_SPAN_PII_PATTERNS
]

_PII_PATTERNS: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    *_SPAN_PII_PATTERNS,
    *_CREDENTIAL_PATTERNS,
]

_MAX_UNWRAP_DEPTH: int = 3
_MAX_ENCODED_TOKEN_LEN: int = 4096
_MIN_B64_TOKEN_LEN: int = 12
_MIN_HEX_TOKEN_LEN: int = 18

_ENCODED_SPAN_PATTERN: re.Pattern[str] = re.compile(r"[^\s\"'<>()\[\]{},;*`|\\]{6,}")
_QUERY_SPLIT_PATTERN: re.Pattern[str] = re.compile(r"([?&])")
_URL_PCT_ESCAPE_RE: re.Pattern[str] = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX_TOKEN_RE: re.Pattern[str] = re.compile(r"^[0-9A-Fa-f]+$")
_B64_TOKEN_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


def _is_printable_text(text: str) -> bool:
    if not text:
        return False
    return all(ch in "\t\n\r" or (ord(ch) >= 32 and ch.isprintable()) for ch in text)


def _try_decode_one_layer(token: str) -> str | None:
    if "%" in token and _URL_PCT_ESCAPE_RE.search(token):
        decoded = unquote(token)
        if decoded != token and _is_printable_text(decoded):
            return decoded

    raw_hex = token[2:] if token.startswith(("0x", "0X")) else token
    if (
        len(raw_hex) >= _MIN_HEX_TOKEN_LEN
        and len(raw_hex) % 2 == 0
        and _HEX_TOKEN_RE.fullmatch(raw_hex)
    ):
        try:
            hex_decoded = bytes.fromhex(raw_hex).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            hex_decoded = ""
        if hex_decoded and _is_printable_text(hex_decoded):
            return hex_decoded

    if len(token) >= _MIN_B64_TOKEN_LEN and _B64_TOKEN_RE.fullmatch(token):
        stripped = token.rstrip("=")
        mod = len(stripped) % 4
        if mod == 1:
            return None
        has_std = "+" in stripped or "/" in stripped
        has_url = "-" in stripped or "_" in stripped
        if has_std and has_url:
            return None
        padded = stripped + ("=" * ((4 - mod) % 4))
        try:
            raw_bytes = (
                base64.urlsafe_b64decode(padded.encode("ascii"))
                if has_url
                else base64.b64decode(padded.encode("ascii"), validate=True)
            )
            b64_decoded = raw_bytes.decode("utf-8")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return None
        if b64_decoded != token and _is_printable_text(b64_decoded):
            return b64_decoded

    return None


def _apply_credential_patterns_cached(
    text: str,
) -> tuple[str, tuple[ProjectionMap, ...] | None]:
    result = _redact_pem_private_keys(text)
    rules = (
        _TRACKED_CREDENTIAL_PATTERNS
        if _ACTIVE_DETECTIONS.get() is not None
        else _CREDENTIAL_PATTERNS
    )
    return sub_sequence_with_projections(rules, result, preserve_lines=True)


def _apply_credential_patterns(text: str) -> str:
    result, _ = _apply_credential_patterns_cached(text)
    return result


def _span_rules(
    *, uca3_tokens: bool = False
) -> list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]]:
    tracked = _ACTIVE_DETECTIONS.get() is not None
    if uca3_tokens:
        return _TRACKED_UCA3_SPAN_PII_PATTERNS if tracked else _UCA3_SPAN_PII_PATTERNS
    return _TRACKED_SPAN_PII_PATTERNS if tracked else _SPAN_PII_PATTERNS


def _apply_plaintext_span_pii_patterns(span: str) -> str:
    return sub_sequence_across_projections(_span_rules(), span, preserve_lines=True)


def _classify_decoded_layer(decoded: str) -> str | None:
    # Suppress audit detection recording on temporary decoded buffers; the
    # outer encoded token emits a single ENCODED_* detection at source offset.
    tok = _ACTIVE_DETECTIONS.set(None)
    try:
        if _apply_credential_patterns(decoded) != decoded:
            return "CREDENTIAL"
        if (
            redact_preserving_uuids(decoded, _apply_plaintext_span_pii_patterns)
            != decoded
        ):
            return "PII"
        return None
    finally:
        _ACTIVE_DETECTIONS.reset(tok)


def _classify_encoded_token(token: str, cache: dict[str, str | None]) -> str | None:
    if token in cache:
        return cache[token]
    if (
        len(token) < 6
        or len(token) > _MAX_ENCODED_TOKEN_LEN
        or token.startswith(("REDACTED_", "REDACTED-"))
    ):
        cache[token] = None
        return None

    current = token
    for _ in range(_MAX_UNWRAP_DEPTH):
        decoded = _try_decode_one_layer(current)
        if decoded is None:
            break
        kind = _classify_decoded_layer(decoded)
        if kind is not None:
            cache[token] = kind
            return kind
        current = decoded

    cache[token] = None
    return None


def _redact_encoded_atom(
    atom: str,
    cache: dict[str, str | None],
    *,
    base_offset: int = 0,
    allow_url_path_split: bool = True,
) -> str:
    core = atom.rstrip(".,!?")
    trailing = atom[len(core) :]
    if len(core) < 6 or len(core) > _MAX_ENCODED_TOKEN_LEN:
        return atom

    eq_idx = core.find("=")
    if eq_idx > 0:
        rhs = core[eq_idx + 1 :]
        if rhs and set(rhs) != {"="}:
            rhs_kind = _classify_encoded_token(rhs, cache)
            if rhs_kind is not None:
                _record_pii_detection(
                    f"ENCODED_{rhs_kind}", base_offset + eq_idx + 1, len(rhs)
                )
                return f"{core[: eq_idx + 1]}[REDACTED_ENCODED_{rhs_kind}]{trailing}"

    if "://" not in core:
        colon_idx = core.find(":")
        if colon_idx > 0:
            rhs = core[colon_idx + 1 :]
            if rhs:
                rhs_kind = _classify_encoded_token(rhs, cache)
                if rhs_kind is not None:
                    _record_pii_detection(
                        f"ENCODED_{rhs_kind}", base_offset + colon_idx + 1, len(rhs)
                    )
                    return f"{core[: colon_idx + 1]}[REDACTED_ENCODED_{rhs_kind}]{trailing}"

    kind = _classify_encoded_token(core, cache)
    if kind is not None:
        _record_pii_detection(f"ENCODED_{kind}", base_offset, len(core))
        return f"[REDACTED_ENCODED_{kind}]{trailing}"

    if allow_url_path_split:
        path_start = -1
        if "://" in core:
            scheme_end = core.find("://") + 3
            slash_idx = core.find("/", scheme_end)
            if slash_idx != -1:
                path_start = slash_idx + 1
        elif core.startswith("/") and "/" in core[1:]:
            path_start = 1
        if path_start != -1:
            prefix = core[:path_start]
            path = core[path_start:]
            segments = path.split("/")
            seg_cursor = base_offset + path_start
            new_segments: list[str] = []
            seg_changed = False
            for seg in segments:
                if len(seg) >= 6:
                    redacted_seg = _redact_encoded_atom(
                        seg,
                        cache,
                        base_offset=seg_cursor,
                        allow_url_path_split=False,
                    )
                    if redacted_seg != seg:
                        seg_changed = True
                    new_segments.append(redacted_seg)
                else:
                    new_segments.append(seg)
                seg_cursor += len(seg) + 1
            if seg_changed:
                return f"{prefix}{'/'.join(new_segments)}{trailing}"

    return atom


def _make_encoded_span_replacer(
    cache: dict[str, str | None] | None = None,
) -> Callable[[re.Match[str]], str]:
    token_cache = cache if cache is not None else {}

    def _replace_span(match: re.Match[str]) -> str:
        token = match.group(0)
        if (len(token) < _MIN_B64_TOKEN_LEN and "%" not in token) or len(
            token
        ) > _MAX_ENCODED_TOKEN_LEN:
            return token
        if "?" in token or "&" in token:
            parts = _QUERY_SPLIT_PATTERN.split(token)
            redacted_parts: list[str] = []
            offset_cursor = match.start()
            for part in parts:
                if part in ("?", "&"):
                    redacted_parts.append(part)
                else:
                    redacted_parts.append(
                        _redact_encoded_atom(
                            part, token_cache, base_offset=offset_cursor
                        )
                    )
                offset_cursor += len(part)
            return "".join(redacted_parts)
        return _redact_encoded_atom(token, token_cache, base_offset=match.start())

    return _replace_span


def _redact_encoded_tokens(span: str) -> str:
    """Detect and redact bounded Base64/Hex/URL-encoded PII or credentials."""
    return sub_across_projections(
        _ENCODED_SPAN_PATTERN,
        _make_encoded_span_replacer(),
        span,
        preserve_lines=True,
    )


def redact_preserving_uuids(
    text: str,
    transform_span: Callable[[str], str],
    *,
    transform_whole: Callable[[str], str] | None = None,
) -> str:
    """Apply ``transform_span`` to non-UUID text spans while preserving canonical UUIDs.

    Shared by :class:`PIISanitizer` and :func:`src.gateway.infrastructure.privacy.scrub_pii`
    so correlation identifiers (``defer_id``, ``trace_id``, ``transaction_id``,
    OSCAL UUIDs) whose ``8-4-4`` or ``4-12`` hex groups contain only decimal digits
    are never mangled by credit-card or numeric PII patterns.
    """
    if transform_whole is not None and CANONICAL_UUID_RE.search(text) is None:
        return transform_whole(text)
    base = _SPAN_BASE_OFFSET.get()
    out_parts: list[str] = []
    cursor = 0
    for match in CANONICAL_UUID_RE.finditer(text):
        if match.start() > cursor:
            span_tok = _SPAN_BASE_OFFSET.set(base + cursor)
            try:
                out_parts.append(transform_span(text[cursor : match.start()]))
            finally:
                _SPAN_BASE_OFFSET.reset(span_tok)
        out_parts.append(match.group(0))
        cursor = match.end()
    if cursor < len(text):
        span_tok = _SPAN_BASE_OFFSET.set(base + cursor)
        try:
            out_parts.append(transform_span(text[cursor:]))
        finally:
            _SPAN_BASE_OFFSET.reset(span_tok)
    return "".join(out_parts)


# ---------------------------------------------------------------------------
# R5: Key-based redaction denylist for CONSEQUENCE_TOKEN findings
# ---------------------------------------------------------------------------
# Field names whose values should be unconditionally redacted, regardless of
# content. This complements the regex patterns above: a JWS that survives
# format changes (e.g. whitespace-padded base64) is still caught when emitted
# under a known-sensitive key.
#
# ConsequenceToken findings attach the raw JWS under the "token" key. Other
# governance contexts may use "consequence_token", "jws", or similar keys.
# Add keys in lowercase (the sanitizer normalizes before comparison).
# ---------------------------------------------------------------------------

_KEY_DENYLIST: set[str] = {
    "token",
    "consequence_token",
    "jws",
    "jwt",
    "bearer_token",
}


def _apply_span_pii_patterns(span: str, *, uca3_tokens: bool = False) -> str:
    cache: dict[str, str | None] = {}
    rules = [
        *_span_rules(uca3_tokens=uca3_tokens),
        (_ENCODED_SPAN_PATTERN, _make_encoded_span_replacer(cache)),
    ]
    return sub_sequence_across_projections(rules, span, preserve_lines=True)


def sanitize_pii_text(
    text: str,
    *,
    uca3_tokens: bool = False,
    emit_audit: bool = True,
) -> tuple[str, tuple[str, ...]]:
    """Run the unified credential, IBAN, plaintext PII, and encoded-layer sanitizer.

    Shared by :class:`PIISanitizer` and :func:`src.gateway.infrastructure.privacy.scrub_pii`
    so every egress and ingress boundary enforces the same ordered pattern set
    while preserving UCA-3 token labels where legacy proxy/rail callers expect them.
    """
    if not text:
        return text, ()

    existing_sink = _ACTIVE_DETECTIONS.get()
    detections: list[dict[str, Any]] = []
    start_idx = 0 if existing_sink is None else len(existing_sink)
    tok = _ACTIVE_DETECTIONS.set(detections) if existing_sink is None else None
    try:
        cred_result, cached_projections = _apply_credential_patterns_cached(text)
        cache: dict[str, str | None] = {}
        span_rules = [
            *_span_rules(uca3_tokens=uca3_tokens),
            (_ENCODED_SPAN_PATTERN, _make_encoded_span_replacer(cache)),
        ]

        def _whole_transform(whole_text: str) -> str:
            out, _ = sub_sequence_with_projections(
                span_rules,
                whole_text,
                preserve_lines=True,
                cached_projections=cached_projections,
            )
            return out

        def _part_transform(part_text: str) -> str:
            return sub_sequence_across_projections(
                span_rules, part_text, preserve_lines=True
            )

        result = redact_preserving_uuids(
            cred_result, _part_transform, transform_whole=_whole_transform
        )
        recorded = detections if existing_sink is None else existing_sink[start_idx:]
        entity_types = tuple(
            dict.fromkeys(str(entry["pattern_type"]) for entry in recorded)
        )
    finally:
        if tok is not None:
            _ACTIVE_DETECTIONS.reset(tok)

    if emit_audit and existing_sink is None and detections:
        _emit_pii_audit_if_enabled(detections)

    return result, entity_types


class PIISanitizer:
    """Pre-ledger regex sanitization pipeline for ISO 42001 Annex A.6.

    Applies credential patterns followed by UUID-preserving PII span redaction.
    Thread-safe: all state is in compiled regex objects (immutable after init).
    """

    def sanitize(self, text: str) -> str:
        """Sanitize *text* by redacting all detected PII patterns while preserving canonical UUIDs."""
        if not text:
            return text

        result, _ = sanitize_pii_text(text, uca3_tokens=False, emit_audit=True)
        if result != text:
            logger.debug(
                "PIISanitizer: redacted PII from %d-char string "
                "(original_len=%d, sanitized_len=%d)",
                len(text),
                len(text),
                len(result),
            )
        return result

    def sanitize_dict(self, data: Mapping) -> dict:
        """Recursively sanitize all string values in a mapping.

        Useful for sanitizing an entire request body or UCA record before
        WORM persistence.  Non-string values are passed through unchanged.

        **R5 mitigation (key-based redaction):** If a key (case-insensitive)
        matches any entry in ``_KEY_DENYLIST``, its value is unconditionally
        redacted to ``[REDACTED_TOKEN]``, regardless of content. This ensures
        ConsequenceToken JWS strings are scrubbed even if the JWS regex
        pattern fails to match (e.g. due to format variations).

        Args:
            data: A mapping (possibly nested) to sanitize.

        Returns:
            A new dict with all string values sanitized.
        """
        owns_collector = _ACTIVE_DETECTIONS.get() is None
        detections: list[dict[str, Any]] | None = [] if owns_collector else None
        tok = _ACTIVE_DETECTIONS.set(detections) if owns_collector else None
        result: dict = {}
        try:
            for key, value in data.items():
                # R5: Key-based redaction for known-sensitive keys
                if str(key).lower() in _KEY_DENYLIST:
                    if isinstance(value, str):
                        result[key] = "[REDACTED_TOKEN]"
                        _record_pii_detection(
                            "KEY_DENYLIST",
                            0,
                            len(value),
                            allow_zero_length=True,
                        )
                        logger.debug(
                            "PIISanitizer: redacted value for key-denylisted field '%s'",
                            key,
                        )
                    else:
                        # Non-string value under a denylisted key: redact type but preserve shape
                        result[key] = f"[REDACTED_TOKEN:{type(value).__name__}]"
                        _record_pii_detection(
                            "KEY_DENYLIST", 0, 0, allow_zero_length=True
                        )
                        logger.debug(
                            "PIISanitizer: redacted non-string value for key-denylisted field '%s' (type=%s)",
                            key,
                            type(value).__name__,
                        )
                elif isinstance(value, str):
                    result[key] = self.sanitize(value)
                    if _is_bic_key(str(key)):
                        # The key is the contextual cue for an unlabelled BIC value.
                        bic_repl = (
                            _wrap_tracked_replacement("BIC", _redact_standalone_bic)
                            if _ACTIVE_DETECTIONS.get() is not None
                            else _redact_standalone_bic
                        )
                        result[key] = sub_across_projections(
                            _BIC_STANDALONE,
                            bic_repl,
                            result[key],
                            preserve_lines=True,
                        )
                elif isinstance(value, Mapping):
                    result[key] = self.sanitize_dict(value)
                elif isinstance(value, tuple):
                    result[key] = tuple(
                        self._sanitize_list(list(value), bic_key=_is_bic_key(str(key)))
                    )
                elif isinstance(value, list):
                    result[key] = self._sanitize_list(
                        value, bic_key=_is_bic_key(str(key))
                    )
                else:
                    result[key] = value
        finally:
            if tok is not None:
                _ACTIVE_DETECTIONS.reset(tok)
        if detections:
            _emit_pii_audit_if_enabled(detections)
        return result

    def _sanitize_list(self, items: list | tuple, bic_key: bool = False) -> list:
        """Sanitize list/tuple items, recursing into nested lists, tuples, and mappings.

        Nested lists and tuples (e.g. table-shaped agent state) are recursively
        sanitized.
        """
        out: list = []
        for item in items:
            if isinstance(item, str):
                redacted = self.sanitize(item)
                if bic_key:
                    bic_repl = (
                        _wrap_tracked_replacement("BIC", _redact_standalone_bic)
                        if _ACTIVE_DETECTIONS.get() is not None
                        else _redact_standalone_bic
                    )
                    redacted = sub_across_projections(
                        _BIC_STANDALONE,
                        bic_repl,
                        redacted,
                        preserve_lines=True,
                    )
                out.append(redacted)
            elif isinstance(item, Mapping):
                out.append(self.sanitize_dict(item))
            elif isinstance(item, tuple):
                out.append(tuple(self._sanitize_list(list(item), bic_key=bic_key)))
            elif isinstance(item, list):
                out.append(self._sanitize_list(item, bic_key=bic_key))
            else:
                out.append(item)
        return out


# ---------------------------------------------------------------------------
# pii_audit_log — AI 600-1 §2.4 structured audit record
# ---------------------------------------------------------------------------


def _normalize_audit_detections(
    detections: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Validate and copy detection descriptors; forbid raw matched spans."""
    if detections is None:
        return []
    if isinstance(detections, (str, bytes, Mapping)):
        raise ValueError(
            "pii_audit_log: detections must be a sequence of mappings, not str/bytes/Mapping"
        )
    normalized: list[dict[str, Any]] = []
    for entry in detections:
        if not isinstance(entry, Mapping):
            raise ValueError(
                "pii_audit_log: each detection entry must be a mapping with keys "
                "{'pattern_type', 'offset', 'length'}"
            )
        keys = set(entry.keys())
        if keys != _ALLOWED_DETECTION_KEYS:
            raise ValueError(
                "pii_audit_log: detection entries must carry only "
                "{'pattern_type', 'offset', 'length'} (never matched spans); "
                f"got {sorted(keys)!r}"
            )
        pattern_type = entry["pattern_type"]
        offset = entry["offset"]
        length = entry["length"]
        if not isinstance(pattern_type, str) or not pattern_type:
            raise ValueError(
                "pii_audit_log: detection 'pattern_type' must be a non-empty str"
            )
        if (
            isinstance(offset, bool)
            or not isinstance(offset, int)
            or offset < 0
            or isinstance(length, bool)
            or not isinstance(length, int)
            or length < 0
        ):
            raise ValueError(
                "pii_audit_log: detection 'offset' and 'length' must be non-negative ints"
            )
        normalized.append(
            {
                "pattern_type": pattern_type,
                "offset": offset,
                "length": length,
            }
        )
    return normalized


def pii_audit_log(
    trace_id: str,
    entity_types: list[str],
    redacted: bool,
    region: str | None = None,
    *,
    detections: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a structured audit record for PII detection events.

    Produces a JSON-serialisable dict suitable for writing to the WORM ledger
    (GCS WORM bucket, CMEK-encrypted) or emitting to a structured log sink.

    FINDING-08 (MEDIUM): the retention authority citation is jurisdiction-aware
    — US_FED cites FISMA AU-11, EU_ECB cites GDPR Art. 5(1)(e), APAC_MAS cites
    MAS Notice 655 §4.3. When ``region`` is omitted, ``resolve_deployment_region()``
    resolves it (refusing unknown values and unset enforcing postures); an
    unrecognised explicit ``region`` argument falls back to ISO 42001 A.9.2.

    Args:
        trace_id:     Langfuse trace ID for the governed request.
        entity_types: List of detected PII entity types
                      (e.g. ["PERSON", "EMAIL_ADDRESS"]).
        redacted:     True if PII was redacted from the request.
        region:       One of "US_FED", "EU_ECB", "APAC_MAS". If None,
                      ``resolve_deployment_region()``.

    Returns:
        A dict with the following schema:
        {
            "event": "pii_detected",
            "trace_id": str,
            "entity_types": list[str],
            "redacted": bool,
            "timestamp": str,  # ISO 8601 UTC, e.g. "2026-06-15T12:00:00.000000Z"
            "retention_authority": str,  # jurisdiction-specific citation
        }

    Raises:
        ValueError: If ``redacted=True`` but ``entity_types`` is empty
                    (a redaction without detected entities is a logic error).
    """
    if redacted and not entity_types:
        raise ValueError(
            "pii_audit_log: entity_types must not be empty when redacted=True. "
            "A redaction event must identify at least one PII entity type."
        )

    from src.gateway.governance.constants import PII_RETENTION_AUTHORITY

    active_region = region.strip().upper() if region is not None else _get_region()
    if active_region not in SUPPORTED_REGIONS:
        raise DeploymentRegionError(
            f"pii_audit_log: {active_region!r} is not a supported region; expected "
            f"one of {sorted(SUPPORTED_REGIONS)}"
        )
    if active_region not in PII_RETENTION_AUTHORITY:
        logger.error(
            "PII_RETENTION_AUTHORITY has no loaded entry for supported region %r",
            active_region,
        )
        raise RuntimeError(
            f"PII_RETENTION_AUTHORITY has no loaded entry for region {active_region!r}"
        )
    retention_authority = PII_RETENTION_AUTHORITY[active_region]

    normalized_detections = _normalize_audit_detections(detections)
    timestamp = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    record: dict[str, Any] = {
        "event": "pii_detected",
        "trace_id": trace_id,
        "entity_types": entity_types,
        "redacted": redacted,
        "detections": normalized_detections,
        "timestamp": timestamp,
        "retention_authority": retention_authority,
    }

    logger.info("PII_AUDIT %s", json.dumps(record, sort_keys=True))

    return record


# ---------------------------------------------------------------------------
# Module-level singleton (lazy init)
# ---------------------------------------------------------------------------

import threading

_pii_sanitizer: PIISanitizer | None = None
_pii_sanitizer_lock = threading.Lock()


def _get_pii_sanitizer() -> PIISanitizer:
    """Return the module-level PIISanitizer singleton (thread-safe lazy init)."""
    global _pii_sanitizer
    if _pii_sanitizer is None:
        with _pii_sanitizer_lock:
            if _pii_sanitizer is None:
                _pii_sanitizer = PIISanitizer()
    return _pii_sanitizer
