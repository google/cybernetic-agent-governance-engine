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
Positive-width blank glyphs (``U+2800`` BRAILLE PATTERN BLANK, ``U+1D159``
MUSICAL SYMBOL NULL NOTEHEAD, and the Hangul fillers ``U+115F``, ``U+1160``,
``U+3164``, ``U+FFA0``) render as empty space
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
1. Strip non-whitespace control (``Cc``), unassigned default-ignorable
   (``U+FFF0-FFF8``, ``U+E0000-E0FFF``), zero-width, and formatting characters
   (``Cf``, CGJ, variation selectors, tag characters, Khmer inherent vowels).
2. Apply NFKC (folds fullwidth/compatibility forms; ``U+FFA0`` -> ``U+3164``).
3. Strip again (NFKC can expose new format characters).
4. Fold whitespace: every ``str.isspace()`` / ``Zs`` code point becomes
   ``U+0020``. With ``preserve_lines=True``, the code points ``str.splitlines``
   treats as line boundaries (``U+2028``, ``U+2029``, ``U+0085``, ...) become
   ``\\n`` so line-oriented checks keep their line structure; otherwise they
   also become ``U+0020``. Runs of ``U+0020`` collapse to one.
5. Blank glyphs become ``U+0020`` (projection 1) or are removed (projection 2).
6. Fold Unicode decimal digits (category ``Nd``) that NFKC leaves unchanged
   -- Arabic-Indic, Devanagari, Bengali, and most other Nd scripts -- to
   ASCII ``0``-``9``. NFKC already folds fullwidth and mathematical digits;
   without this step a card or PAN written in e.g. Arabic-Indic digits
   evades every ASCII-prefix pattern (issue #868 Phase 2).
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass

__all__ = [
    "BLANK_GLYPHS",
    "WHITESPACE",
    "ProjectionMap",
    "any_projection_matches",
    "scan_projections",
    "scan_projections_with_map",
    "sub_across_projections",
    "sub_sequence_across_projections",
    "sub_sequence_with_projections",
]

# Non-whitespace Cc controls, unassigned default-ignorables (U+FFF0-FFF8,
# U+E0000-E0FFF), and zero-width / formatting code points removed before and
# after NFKC. Hangul fillers are deliberately NOT here: they are blank glyphs
# (see BLANK_GLYPHS), because deleting them unconditionally joins words they
# separate.
_ALWAYS_STRIP_RE = re.compile(
    r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f"
    r"\u00ad\u034f\u061c\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f"
    r"\ufff0-\ufff8\ufeff\U000e0000-\U000e0fff]"
)

#: Positive-width glyphs that render blank but are not whitespace.
BLANK_GLYPHS: frozenset[str] = frozenset(
    {
        "\u2800",  # BRAILLE PATTERN BLANK (So)
        "\u115f",  # HANGUL CHOSEONG FILLER (Lo)
        "\u1160",  # HANGUL JUNGSEONG FILLER (Lo)
        "\u3164",  # HANGUL FILLER (Lo)
        "\uffa0",  # HALFWIDTH HANGUL FILLER (Lo; NFKC -> U+3164)
        "\U0001d159",  # MUSICAL SYMBOL NULL NOTEHEAD (So)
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


# Base code points of the ten-digit ``Nd`` runs that NFKC leaves unchanged
# (issue #868, Phase 2). Digits NFKC already folds (fullwidth, mathematical)
# need no entry. Pinned against the live Unicode database by
# ``test_decimal_digit_fold_table_matches_the_unicode_database``; a new
# Unicode version adding an Nd script fails that test until its base is
# added here. Kept as bases (not a 1.1M-code-point scan at import) because
# this module sits on the scan hot path.
_DECIMAL_DIGIT_BASES: tuple[int, ...] = (
    0x0660,
    0x06F0,
    0x07C0,
    0x0966,
    0x09E6,
    0x0A66,
    0x0AE6,
    0x0B66,
    0x0BE6,
    0x0C66,
    0x0CE6,
    0x0D66,
    0x0DE6,
    0x0E50,
    0x0ED0,
    0x0F20,
    0x1040,
    0x1090,
    0x17E0,
    0x1810,
    0x1946,
    0x19D0,
    0x1A80,
    0x1A90,
    0x1B50,
    0x1BB0,
    0x1C40,
    0x1C50,
    0xA620,
    0xA8D0,
    0xA900,
    0xA9D0,
    0xA9F0,
    0xAA50,
    0xABF0,
    0x104A0,
    0x10D30,
    0x11066,
    0x110F0,
    0x11136,
    0x111D0,
    0x112F0,
    0x11450,
    0x114D0,
    0x11650,
    0x116C0,
    0x11730,
    0x118E0,
    0x11950,
    0x11C50,
    0x11D50,
    0x11DA0,
    0x11F50,
    0x16A60,
    0x16AC0,
    0x16B50,
    0x1E140,
    0x1E2F0,
    0x1E4F0,
    0x1E950,
)

_DECIMAL_DIGIT_FOLD: dict[int, str] = {
    base + offset: str(offset) for base in _DECIMAL_DIGIT_BASES for offset in range(10)
}


def _table(*, blank: str, preserve_lines: bool) -> dict[int, str]:
    table = {ord(ch): " " for ch in WHITESPACE}
    if preserve_lines:
        table.update({ord(ch): "\n" for ch in _LINE_BREAKS})
    table.update({ord(ch): blank for ch in BLANK_GLYPHS})
    table.update(_DECIMAL_DIGIT_FOLD)
    return table


_TABLES: dict[tuple[str, bool], dict[int, str]] = {
    (blank, lines): _table(blank=blank, preserve_lines=lines)
    for blank in (" ", "")
    for lines in (False, True)
}

_SPACE_RUN_RE = re.compile(r" {2,}")
_BLANK_RE = re.compile("[" + "".join(sorted(BLANK_GLYPHS)) + "]")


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
    needs_norm_re = (
        _NEEDS_NORM_LINE_ASCII_RE if preserve_lines else _NEEDS_NORM_FLAT_ASCII_RE
    )
    if text.isascii() and needs_norm_re.search(text) is None:
        return (text,)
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


# ASCII characters outside printable 0x20..0x7e (or repeated spaces) require
# whitespace folding; anything else strictly within this range is already
# invariant under scan_projections() and can form a single identity run.
_NEEDS_NORM_LINE_ASCII_RE = re.compile(r"[^\x20-\x7e\n]| {2,}")
_NEEDS_NORM_FLAT_ASCII_RE = re.compile(r"[^\x20-\x7e]| {2,}")


@dataclass(frozen=True)
class ProjectionMap:
    """Normalized projection paired with a run-length map back to original indices.

    Each run ``r`` spans projected indices ``[proj_starts[r], next_start)``:

    * When ``is_identity[r]`` is ``True``, projected offset ``p`` maps to
      ``(orig_starts[r] + (p - proj_starts[r]), orig_starts[r] + (p - proj_starts[r]) + 1)``.
    * Otherwise, every projected offset in run ``r`` maps to the full cluster
      original span ``(orig_starts[r], orig_ends[r])``.

    Cost is proportional to the number of non-invariant characters rather than
    total input length, so a single zero-width character in a 4 MB body creates
    O(1) runs instead of 4M per-character tuples.
    """

    text: str
    proj_starts: tuple[int, ...]
    orig_starts: tuple[int, ...]
    orig_ends: tuple[int, ...]
    is_identity: tuple[bool, ...]

    def span_for_match(self, start: int, end: int) -> tuple[int, int]:
        """Map a non-empty projected match ``[start, end)`` to original indices."""
        r_start = bisect.bisect_right(self.proj_starts, start) - 1
        if self.is_identity[r_start]:
            orig_start = self.orig_starts[r_start] + (start - self.proj_starts[r_start])
        else:
            orig_start = self.orig_starts[r_start]

        last = end - 1
        r_end = (
            r_start
            if last == start
            else bisect.bisect_right(self.proj_starts, last) - 1
        )
        if self.is_identity[r_end]:
            orig_end = self.orig_starts[r_end] + (last - self.proj_starts[r_end]) + 1
        else:
            orig_end = self.orig_ends[r_end]
        return orig_start, orig_end


class _RunBuilder:
    """Mutable builder maintaining merged identity and collapsed-space runs."""

    __slots__ = (
        "ends_with_space",
        "is_identity",
        "orig_ends",
        "orig_starts",
        "parts",
        "proj_len",
        "proj_starts",
    )

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.proj_len: int = 0
        self.proj_starts: list[int] = []
        self.orig_starts: list[int] = []
        self.orig_ends: list[int] = []
        self.is_identity: list[bool] = []
        self.ends_with_space: bool = False

    def _pop_trailing_space_start(self) -> int:
        """Remove a single trailing ``' '`` from the last run and return its orig start."""
        if self.is_identity[-1]:
            orig_end = self.orig_ends[-1]
            new_orig_end = orig_end - 1
            prev_len = self.proj_len - self.proj_starts[-1]
            if prev_len == 1:
                self.parts.pop()
                self.proj_starts.pop()
                self.orig_starts.pop()
                self.orig_ends.pop()
                self.is_identity.pop()
                self.proj_len -= 1
                return new_orig_end
            self.parts[-1] = self.parts[-1][:-1]
            self.orig_ends[-1] = new_orig_end
            self.proj_len -= 1
            return new_orig_end
        # Non-identity run representing a collapsed space.
        self.parts.pop()
        self.proj_starts.pop()
        prev_orig_start = self.orig_starts.pop()
        self.orig_ends.pop()
        self.is_identity.pop()
        self.proj_len -= 1
        return prev_orig_start

    def _append_space_run(self, orig_start: int, orig_end: int) -> None:
        if self.ends_with_space:
            if not self.is_identity[-1] and self.parts[-1] == " ":
                self.orig_ends[-1] = orig_end
                return
            merged_start = self._pop_trailing_space_start()
            orig_start = merged_start
        self.parts.append(" ")
        self.proj_starts.append(self.proj_len)
        self.orig_starts.append(orig_start)
        self.orig_ends.append(orig_end)
        self.is_identity.append(False)
        self.proj_len += 1
        self.ends_with_space = True

    def add_identity(self, chunk: str, orig_start: int) -> None:
        if not chunk:
            return
        if self.ends_with_space and chunk[0] == " ":
            self._append_space_run(orig_start, orig_start + 1)
            chunk = chunk[1:]
            orig_start += 1
            if not chunk:
                return
        # Merge adjacent contiguous identity runs when possible? Keep simple unless
        # orig is contiguous, which also keeps run count strictly minimal.
        if (
            self.is_identity
            and self.is_identity[-1]
            and self.orig_ends[-1] == orig_start
        ):
            self.parts[-1] += chunk
            self.orig_ends[-1] = orig_start + len(chunk)
        else:
            self.parts.append(chunk)
            self.proj_starts.append(self.proj_len)
            self.orig_starts.append(orig_start)
            self.orig_ends.append(orig_start + len(chunk))
            self.is_identity.append(True)
        self.proj_len += len(chunk)
        self.ends_with_space = chunk[-1] == " "

    def add_mapped(self, mapped: str, orig_start: int, orig_end: int) -> None:
        if not mapped:
            return
        if mapped == " ":
            self._append_space_run(orig_start, orig_end)
            return
        self.parts.append(mapped)
        self.proj_starts.append(self.proj_len)
        self.orig_starts.append(orig_start)
        self.orig_ends.append(orig_end)
        self.is_identity.append(False)
        self.proj_len += len(mapped)
        self.ends_with_space = mapped[-1] == " "

    def build(self) -> ProjectionMap:
        return ProjectionMap(
            text="".join(self.parts),
            proj_starts=tuple(self.proj_starts),
            orig_starts=tuple(self.orig_starts),
            orig_ends=tuple(self.orig_ends),
            is_identity=tuple(self.is_identity),
        )


_ALWAYS_STRIP_BMP_CHARS: frozenset[str] = frozenset(
    chr(cp) for cp in range(0x10000) if _ALWAYS_STRIP_RE.fullmatch(chr(cp)) is not None
)


def _is_stripped_char(ch: str) -> bool:
    cp = ord(ch)
    if 0x20 <= cp <= 0x7E:
        return False
    if cp < 0x10000:
        return ch in _ALWAYS_STRIP_BMP_CHARS or unicodedata.category(ch) == "Cf"
    return (0xE0000 <= cp <= 0xE0FFF) or unicodedata.category(ch) == "Cf"


def _next_is_combining_after_stripped(text: str, idx: int) -> bool:
    """Return True if the first non-stripped char at/after ``idx`` is combining."""
    n = len(text)
    while idx < n:
        ch = text[idx]
        if _is_stripped_char(ch):
            idx += 1
            continue
        if ch.isascii():
            return False
        return unicodedata.combining(ch) != 0
    return False


def _build_projection_runs(
    text: str,
    *,
    blank: str,
    preserve_lines: bool,
) -> tuple[ProjectionMap, bool]:
    """Build one run-length ``ProjectionMap``; also report if any blank glyph appeared."""
    needs_norm_re = (
        _NEEDS_NORM_LINE_ASCII_RE if preserve_lines else _NEEDS_NORM_FLAT_ASCII_RE
    )
    table = _TABLES[(blank, preserve_lines)]
    builder = _RunBuilder()
    has_blank = False
    n = len(text)
    pos = 0

    while pos < n:
        m = needs_norm_re.search(text, pos)
        if m is None:
            builder.add_identity(text[pos:], pos)
            break

        fast_end = m.start()
        if fast_end > pos and _next_is_combining_after_stripped(text, fast_end):
            fast_end -= 1
        if fast_end > pos:
            builder.add_identity(text[pos:fast_end], pos)
            pos = fast_end

        ch = text[pos]
        if ch.isascii():
            # Only consume a matched ASCII space run ("  +") when the regex
            # actually matched at ``pos`` (not after peeling an ASCII base char
            # ahead of a combining mark).
            if ch == " " and m.start() == pos:
                space_end = m.end()
                if _next_is_combining_after_stripped(text, space_end):
                    space_end -= 1
                builder.add_mapped(" ", pos, space_end)
                pos = space_end
                continue
            if _is_stripped_char(ch):
                pos += 1
                continue
            if _next_is_combining_after_stripped(text, pos + 1):
                # Fall through into the cluster handler below so NFKC composes
                # the ASCII base char with its trailing combining mark(s).
                pass
            else:
                mapped = table.get(ord(ch), ch)
                builder.add_mapped(mapped, pos, pos + 1)
                pos += 1
                continue

        if _is_stripped_char(ch):
            pos += 1
            continue

        # Gather one base char plus all trailing combining marks across any
        # interleaved stripped/Cf characters so NFKC matches _strip_format().
        cluster_chars = [ch]
        orig_start = pos
        orig_end = pos + 1
        scan = pos + 1
        while scan < n:
            nxt = text[scan]
            if _is_stripped_char(nxt):
                scan += 1
                continue
            if nxt.isascii():
                break
            if unicodedata.combining(nxt) != 0:
                cluster_chars.append(nxt)
                orig_end = scan + 1
                scan += 1
                continue
            break

        # Fast-skip single-codepoint NFKC when already normal and not a blank.
        cluster = "".join(cluster_chars)
        norm = unicodedata.normalize("NFKC", cluster)
        for norm_ch in norm:
            if _is_stripped_char(norm_ch):
                continue
            if norm_ch in BLANK_GLYPHS:
                has_blank = True
            mapped = table.get(ord(norm_ch), norm_ch)
            if mapped:
                builder.add_mapped(mapped, orig_start, orig_end)
        # Advance past trailing stripped chars skipped inside the lookahead.
        pos = scan

    return builder.build(), has_blank


def scan_projections_with_map(
    text: str, *, preserve_lines: bool = False
) -> tuple[ProjectionMap, ...]:
    """Return normalized projections paired with run-length original-index maps."""
    if not text:
        return (ProjectionMap("", (), (), (), ()),)
    spaced, has_blank = _build_projection_runs(
        text, blank=" ", preserve_lines=preserve_lines
    )
    if not has_blank:
        return (spaced,)
    removed, _ = _build_projection_runs(text, blank="", preserve_lines=preserve_lines)
    if removed.text == spaced.text:
        return (spaced,)
    return (spaced, removed)


def _apply_pattern_on_projections(
    pattern: re.Pattern[str],
    replacement: str | Callable[[re.Match[str]], str],
    text: str,
    projections: tuple[ProjectionMap, ...],
) -> str:
    hits: list[tuple[int, int, str]] = []
    for proj in projections:
        for match in pattern.finditer(proj.text):
            if match.start() == match.end():
                continue
            repl = (
                replacement(match)
                if callable(replacement)
                else match.expand(replacement)
            )
            if callable(replacement) and repl == match.group(0):
                continue
            orig_start, orig_end = proj.span_for_match(match.start(), match.end())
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
    projections = scan_projections_with_map(text, preserve_lines=preserve_lines)
    return _apply_pattern_on_projections(pattern, replacement, text, projections)


def sub_sequence_with_projections(
    rules: Sequence[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]],
    text: str,
    *,
    preserve_lines: bool = True,
    cached_projections: tuple[ProjectionMap, ...] | None = None,
) -> tuple[str, tuple[ProjectionMap, ...] | None]:
    """Apply sequential ``(pattern, replacement)`` rules, sharing projections.

    Accepts and returns ``cached_projections`` so adjacent scanning stages can
    reuse normalized projections while ``text`` remains unmodified.
    """
    if not text or not rules:
        return text, cached_projections
    needs_norm_re = (
        _NEEDS_NORM_LINE_ASCII_RE if preserve_lines else _NEEDS_NORM_FLAT_ASCII_RE
    )
    result = text
    projections = cached_projections
    for pattern, replacement in rules:
        if result.isascii() and needs_norm_re.search(result) is None:
            result = pattern.sub(replacement, result)
            continue
        if projections is None:
            projections = scan_projections_with_map(
                result, preserve_lines=preserve_lines
            )
        updated = _apply_pattern_on_projections(
            pattern, replacement, result, projections
        )
        if updated != result:
            result = updated
            projections = None
    return result, projections


def sub_sequence_across_projections(
    rules: Sequence[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]],
    text: str,
    *,
    preserve_lines: bool = True,
) -> str:
    """Apply sequential ``(pattern, replacement)`` rules, caching projections.

    Normalizes ``text`` once and only recomputes projections when a rule
    actually modifies the string, so non-matching payloads pay O(1)
    normalization passes rather than one per pattern.
    """
    result, _ = sub_sequence_with_projections(
        rules, text, preserve_lines=preserve_lines
    )
    return result
