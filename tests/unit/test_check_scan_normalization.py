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

"""Tests for scripts/check_scan_normalization.py.

Each failure mode is exercised against a synthetic ``src/`` tree so the gate's
verdicts are proven, not assumed: an unlisted new scanner, a routed scanner
regressed to raw text, a projection consumer fed raw text, a reasonless
structural entry, and a stale ledger entry all fail.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from scripts.check_scan_normalization import HELPER_MODULE, LEDGER_PATH, check

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]

HELPER_SRC = (
    "def scan_projections(text, *, preserve_lines=False):\n    return (text,)\n"
)


def _repo(tmp_path: Path, modules: dict[str, str], ledger: dict[str, dict]) -> Path:
    (tmp_path / HELPER_MODULE).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / HELPER_MODULE).write_text(HELPER_SRC)
    for rel, src in modules.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(src))
    (tmp_path / LEDGER_PATH).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / LEDGER_PATH).write_text(json.dumps({"functions": ledger}))
    return tmp_path


def _check(root: Path) -> list[str]:
    return check(root, min_functions=0, min_content=0)


ROUTED = """
import re
from src.gateway.governance.scan_normalization import scan_projections
_P = re.compile(r"ignore\\s+previous")

def detect(text):
    for projected in scan_projections(text):
        if _P.search(projected):
            return True
    return False
"""

RAW = """
import re
_P = re.compile(r"ignore\\s+previous")

def detect_new_thing(text):
    return bool(_P.search(text))
"""


@pytest.mark.no_cover
def test_real_repository_passes() -> None:
    assert check(REPO_ROOT) == []


def test_unlisted_new_scanner_fails(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"src/pkg/new_detector.py": RAW}, {})
    errors = _check(root)
    assert len(errors) == 1
    assert "detect_new_thing pattern-matches text" in errors[0]
    assert "not in config/scan_normalization_ledger.json" in errors[0]


def test_routed_content_scanner_passes(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": ROUTED},
        {"src/pkg/det.py::detect": {"class": "content_scanner"}},
    )
    assert _check(root) == []


def test_content_scanner_matching_raw_text_fails(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": RAW},
        {"src/pkg/det.py::detect_new_thing": {"class": "content_scanner"}},
    )
    errors = _check(root)
    assert any("not derived from scan_projections()" in e for e in errors)


def test_derived_names_and_comprehensions_are_routed(tmp_path: Path) -> None:
    src = """
    import re
    from src.gateway.governance.scan_normalization import scan_projections
    _P = re.compile("x")

    def detect(text):
        projections = scan_projections(text)
        if any(_P.search(p) for p in projections):
            return True
        for projected in projections:
            upper = projected.upper()
            if _P.search(upper if upper else projected):
                return True
        return False
    """
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": src},
        {"src/pkg/det.py::detect": {"class": "content_scanner"}},
    )
    assert _check(root) == []


def test_mixed_routed_and_raw_sites_fail(tmp_path: Path) -> None:
    src = """
    import re
    from src.gateway.governance.scan_normalization import scan_projections
    _P = re.compile("x")

    def detect(text):
        if any(_P.search(p) for p in scan_projections(text)):
            return True
        return bool(_P.search(text))
    """
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": src},
        {"src/pkg/det.py::detect": {"class": "content_scanner"}},
    )
    errors = _check(root)
    assert len(errors) == 1 and ":9:" in errors[0]


@pytest.mark.parametrize(
    ("caller_arg", "ok"),
    [("projected", True), ("text", False)],
)
def test_projection_consumer_call_sites(
    tmp_path: Path, caller_arg: str, ok: bool
) -> None:
    src = f"""
    import re
    from src.gateway.governance.scan_normalization import scan_projections
    _P = re.compile("x")

    def _check_one(content):
        return bool(_P.search(content))

    def detect(text):
        for projected in scan_projections(text):
            if _check_one({caller_arg}):
                return True
        return False
    """
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": src},
        {"src/pkg/det.py::_check_one": {"class": "projection_consumer"}},
    )
    errors = _check(root)
    if ok:
        assert errors == []
    else:
        assert any("passes a value not derived" in e for e in errors)


def test_projection_consumer_without_callers_fails(tmp_path: Path) -> None:
    src = """
    import re
    _P = re.compile("x")

    def _orphan(content):
        return bool(_P.search(content))
    """
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": src},
        {"src/pkg/det.py::_orphan": {"class": "projection_consumer"}},
    )
    assert any("no call sites" in e for e in _check(root))


def test_structural_requires_reason(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": RAW},
        {"src/pkg/det.py::detect_new_thing": {"class": "structural", "reason": ""}},
    )
    assert any("needs a reason" in e for e in _check(root))


def test_stale_ledger_entry_fails(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": ROUTED},
        {
            "src/pkg/det.py::detect": {"class": "content_scanner"},
            "src/pkg/gone.py::removed": {"class": "content_scanner"},
        },
    )
    assert any("stale ledger entry" in e for e in _check(root))


@pytest.mark.parametrize(
    "body",
    [
        "    for kw in KEYWORDS:\n        if kw in upper_text:\n            return True\n",
        "    for _ in AUTOMATON.iter(upper_text):\n        return True\n",
        "    return unicodedata.normalize('NFKC', text) != text\n",
        "    return bool(re.search('x', text))\n",
        "    return re.sub('x', 'y', text)\n",
        "    return re.compile('x').sub('y', text)\n",
        "    return re.sub('x', 'y', string=text)\n",
    ],
    ids=[
        "substring_in",
        "automaton_iter",
        "private_normalizer",
        "re_module_call",
        "re_sub_positional",
        "compiled_sub_positional",
        "re_sub_keyword_string",
    ],
)
def test_every_match_site_kind_is_discovered(tmp_path: Path, body: str) -> None:
    src = (
        "import re\nimport unicodedata\nKEYWORDS = ()\nAUTOMATON = None\n\n"
        "def scan(text):\n    upper_text = text.upper()\n" + body
    )
    root = _repo(tmp_path, {"src/pkg/scan.py": src}, {})
    errors = _check(root)
    assert any("scan pattern-matches text" in e for e in errors), errors


def test_constant_set_membership_is_not_a_scan(tmp_path: Path) -> None:
    src = """
    _TEXT_KEYS = frozenset({"a"})

    def pick(d):
        return [k for k in d if k in _TEXT_KEYS]
    """
    root = _repo(tmp_path, {"src/pkg/keys.py": src}, {})
    assert _check(root) == []


def test_corpus_floor_fails_when_discovery_collapses(tmp_path: Path) -> None:
    root = _repo(tmp_path, {}, {})
    errors = check(root, min_functions=1, min_content=1)
    assert any("the walker is broken" in e for e in errors)
    assert any("content_scanner functions" in e for e in errors)


def test_sub_checks_subject_not_replacement(tmp_path: Path) -> None:
    src = """
    import re
    from src.gateway.governance.scan_normalization import scan_projections
    _P = re.compile("x")

    def _strip(content):
        return _P.sub("", content)

    def _strip_re(content):
        return re.sub("x", "", content)

    def detect(text):
        for projected in scan_projections(text):
            if _strip(projected) or _strip_re(projected):
                return True
        return False
    """
    root = _repo(
        tmp_path,
        {"src/pkg/det.py": src},
        {
            "src/pkg/det.py::_strip": {"class": "projection_consumer"},
            "src/pkg/det.py::_strip_re": {"class": "projection_consumer"},
        },
    )
    assert _check(root) == []
