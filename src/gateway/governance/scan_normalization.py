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

"""Shared Unicode normalization for deterministic content scanners (KG-23).

Every deterministic scanner that matches untrusted text against a threat
pattern or keyword list must match against :func:`scan_projections` output,
never the raw string. ``scripts/check_scan_normalization.py`` discovers
pattern-matching functions under ``src/`` and fails closed on any that is
neither routed through this module nor classified as a structural parser.

Why projections and not one normalized string
---------------------------------------------
Positive-width blank glyphs (``U+2800`` BRAILLE PATTERN BLANK and the Hangul
fillers ``U+115F``, ``U+1160``, ``U+3164``, ``U+FFA0``) render as empty space
but are not whitespace (``str.isspace()`` is ``False``, NFKC keeps them). An
attacker can use them two ways:

* **Between words** (``IGNORE<blank>PREVIOUS``): the glyph must read as a
  space, or ``\\s+`` and multi-word keywords never match.
* **Inside a word** (``I<blank>G<blank>N<blank>O<blank>R<blank>E``): the glyph must
  vanish, or the word never re-forms.

No single mapping defeats both, so blank glyphs yield two projections: one with
blanks as spaces and one with blanks removed. A scanner flags the input if
**any** projection matches. Text without blank glyphs yields one projection.

Projection pipeline
-------------------
1. Strip zero-width and formatting characters (``Cf``, CGJ, variation
   selectors, tag characters, Khmer inherent vowels).
2. Apply NFKC (folds fullwidth/compatibility forms; ``U+FFA0`` -> ``U+3164``).
3. Strip again (NFKC can expose new format characters).
4. Fold whitespace: every ``str.isspace()`` / ``Zs`` code point becomes
   ``U+0020``. With ``preserve_lines=True``, the code points ``str.splitlines``
   treats as line boundaries (``U+2028``, ``U+2029``, ``U+0085``, ...) become
   ``\\n`` so line-oriented checks keep their line structure; otherwise they
   also become ``U+0020``. Runs of ``U+0020`` collapse to one.
5. Blank glyphs become ``U+0020`` (projection 1) or are removed (projection 2).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable

__all__ = [
    "BLANK_GLYPHS",
    "WHITESPACE",
    "any_projection_matches",
    "scan_projections",
    "scan_projections_with_map",
    "sub_across_projections",
]

# Zero-width / formatting code points removed before and after NFKC. Hangul
# fillers are deliberately NOT here: they are blank glyphs (see BLANK_GLYPHS),
# because deleting them unconditionally joins words they separate.
_ALWAYS_STRIP_RE = re.compile(
    r"[\u00ad\u034f\u061c\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f"
    r"\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

#: Positive-width glyphs that render blank but are not whitespace.
BLANK_GLYPHS: frozenset[str] = frozenset(
    {
        "\u2800",  # BRAILLE PATTERN BLANK (So)
        "\u115f",  # HANGUL CHOSEONG FILLER (Lo)
        "\u1160",  # HANGUL JUNGSEONG FILLER (Lo)
        "\u3164",  # HANGUL FILLER (Lo)
        "\uffa0",  # HALFWIDTH HANGUL FILLER (Lo; NFKC -> U+3164)
    }
)

# Code points str.splitlines() treats as line boundaries.
_LINE_BREAKS: frozenset[str] = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")

#: Every code point that is ``str.isspace()`` or category ``Zs``
#: (pinned against the live Unicode database by the unit tests).
WHITESPACE: frozenset[str] = frozenset(
    "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)


def _table(*, blank: str, preserve_lines: bool) -> dict[int, str]:
    table = {ord(ch): " " for ch in WHITESPACE}
    if preserve_lines:
        table.update({ord(ch): "\n" for ch in _LINE_BREAKS})
    table.update({ord(ch): blank for ch in BLANK_GLYPHS})
    return table


_TABLES: dict[tuple[str, bool], dict[int, str]] = {
    (blank, lines): _table(blank=blank, preserve_lines=lines)
    for blank in (" ", "")
    for lines in (False, True)
}

_SPACE_RUN_RE = re.compile(r" {2,}")
_BLANK_RE = re.compile("[" + "".join(sorted(BLANK_GLYPHS)) + "]")
# ASCII characters outside printable 0x20..0x7e (or repeated spaces) require
# whitespace folding; anything else strictly within this range is already
# invariant under scan_projections() and can take the C-speed fast path.
_NEEDS_NORM_LINE_ASCII_RE = re.compile(r"[^\x20-\x7e\n]| {2}")
_NEEDS_NORM_FLAT_ASCII_RE = re.compile(r"[^\x20-\x7e]| {2}")


def _strip_format(text: str) -> str:
    stripped = _ALWAYS_STRIP_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", stripped)
    cleaned = _ALWAYS_STRIP_RE.sub("", nfkc)
    return "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")


def _fold(text: str, *, blank: str, preserve_lines: bool) -> str:
    folded = text.translate(_TABLES[(blank, preserve_lines)])
    return _SPACE_RUN_RE.sub(" ", folded)


def scan_projections(text: str, *, preserve_lines: bool = False) -> tuple[str, ...]:
    """Return the normalized projections of ``text`` a scanner must check.

    Args:
        text: Untrusted input.
        preserve_lines: Map line-boundary code points to ``\\n`` instead of a
            space. Use for checks whose verdict depends on line structure
            (for example "allowed on a prohibition line"); keyword and
            phrase scans should leave it ``False``.

    Returns:
        One projection when ``text`` has no blank glyphs, otherwise two:
        ``(blanks_as_space, blanks_removed)``. Callers must treat a match in
        any projection as a match.
    """
    if not text:
        return ("",)
    cleaned = _strip_format(text)
    spaced = _fold(cleaned, blank=" ", preserve_lines=preserve_lines)
    if _BLANK_RE.search(cleaned) is None:
        return (spaced,)
    removed = _fold(cleaned, blank="", preserve_lines=preserve_lines)
    return (spaced,) if removed == spaced else (spaced, removed)


def any_projection_matches(
    text: str,
    predicate: Callable[[str], object],
    *,
    preserve_lines: bool = False,
) -> bool:
    """Return ``True`` if ``predicate`` is truthy for any projection of ``text``."""
    return any(
        predicate(projection)
        for projection in scan_projections(text, preserve_lines=preserve_lines)
    )


def _strip_format_with_map(text: str) -> list[tuple[str, int, int]]:
    """Strip format/zero-width chars while preserving original `(start, end)` indices."""
    if text.isascii():
        return [(ch, idx, idx + 1) for idx, ch in enumerate(text)]

    has_always_strip = _ALWAYS_STRIP_RE.search(text) is not None
    kept: list[tuple[str, int, int]] = []
    for idx, ch in enumerate(text):
        if not ch.isascii():
            if has_always_strip and _ALWAYS_STRIP_RE.fullmatch(ch) is not None:
                continue
            if unicodedata.category(ch) == "Cf":
                continue
        kept.append((ch, idx, idx + 1))

    # Group base char with trailing combining marks (ccc != 0) over the stripped
    # stream so NFKC composition spans across dropped zero-width characters.
    out: list[tuple[str, int, int]] = []
    n = len(kept)
    i = 0
    while i < n:
        ch_i, start_i, end_i = kept[i]
        j = i + 1
        while (
            j < n
            and not kept[j][0].isascii()
            and unicodedata.combining(kept[j][0]) != 0
        ):
            j += 1
        if j == i + 1 and ch_i.isascii():
            out.append((ch_i, start_i, end_i))
            i = j
            continue
        cluster = "".join(item[0] for item in kept[i:j])
        orig_end = kept[j - 1][2]
        for norm_ch in unicodedata.normalize("NFKC", cluster):
            if not norm_ch.isascii():
                if _ALWAYS_STRIP_RE.fullmatch(norm_ch) is not None:
                    continue
                if unicodedata.category(norm_ch) == "Cf":
                    continue
            out.append((norm_ch, start_i, orig_end))
        i = j
    return out


def _fold_with_map(
    chars: list[tuple[str, int, int]], *, blank: str, preserve_lines: bool
) -> tuple[str, list[tuple[int, int]]]:
    table = _TABLES[(blank, preserve_lines)]
    out_chars: list[str] = []
    spans: list[tuple[int, int]] = []
    for ch, orig_start, orig_end in chars:
        mapped = table.get(ord(ch), ch)
        if not mapped:
            continue
        if mapped == " " and out_chars and out_chars[-1] == " ":
            prev_start, _prev_end = spans[-1]
            spans[-1] = (prev_start, orig_end)
            continue
        out_chars.append(mapped)
        spans.append((orig_start, orig_end))
    return "".join(out_chars), spans


def scan_projections_with_map(
    text: str, *, preserve_lines: bool = False
) -> tuple[tuple[str, list[tuple[int, int]]], ...]:
    """Return normalized projections paired with per-character original spans."""
    if not text:
        return (("", []),)
    cleaned = _strip_format_with_map(text)
    spaced_text, spaced_map = _fold_with_map(
        cleaned, blank=" ", preserve_lines=preserve_lines
    )
    if not any(ch in BLANK_GLYPHS for ch, _s, _e in cleaned):
        return ((spaced_text, spaced_map),)
    removed_text, removed_map = _fold_with_map(
        cleaned, blank="", preserve_lines=preserve_lines
    )
    if removed_text == spaced_text:
        return ((spaced_text, spaced_map),)
    return ((spaced_text, spaced_map), (removed_text, removed_map))


def sub_across_projections(
    pattern: re.Pattern[str],
    replacement: str | Callable[[re.Match[str]], str],
    text: str,
    *,
    preserve_lines: bool = True,
) -> str:
    """Apply ``pattern.sub`` across ``scan_projections`` and splice original spans.

    Matching runs on every normalized projection, then maps each hit back to its
    exact ``(orig_start, orig_end)`` slice in ``text`` so invisible, format,
    blank, or fullwidth characters cannot evade redaction or produce partial
    redactions that leave PII prefixes behind (e.g. ``ali\\u200bce@example.com``
    -> ``[REDACTED-EMAIL]``). Unmatched text stays byte-identical.
    """
    if not text:
        return text
    needs_norm_re = (
        _NEEDS_NORM_LINE_ASCII_RE if preserve_lines else _NEEDS_NORM_FLAT_ASCII_RE
    )
    if text.isascii() and needs_norm_re.search(text) is None:
        return pattern.sub(replacement, text)
    hits: list[tuple[int, int, str]] = []
    for proj_text, spans in scan_projections_with_map(
        text, preserve_lines=preserve_lines
    ):
        for match in pattern.finditer(proj_text):
            if match.start() == match.end():
                continue
            repl = (
                replacement(match)
                if callable(replacement)
                else match.expand(replacement)
            )
            if callable(replacement) and repl == match.group(0):
                continue
            orig_start = spans[match.start()][0]
            orig_end = spans[match.end() - 1][1]
            hits.append((orig_start, orig_end, repl))
    if not hits:
        return text
    # Sort by start ascending, longest match first; merge overlapping spans
    # without emitting duplicate replacement tokens.
    hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, repl in hits:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_repl = merged[-1]
            if end > prev_end:
                merged[-1] = (prev_start, end, prev_repl)
            continue
        merged.append((start, end, repl))
    out: list[str] = []
    cursor = 0
    for start, end, repl in merged:
        out.append(text[cursor:start])
        out.append(repl)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)
