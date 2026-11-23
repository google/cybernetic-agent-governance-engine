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
