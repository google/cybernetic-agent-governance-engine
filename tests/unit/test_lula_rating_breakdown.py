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

"""Tests for ``scripts/lula_rating_breakdown.py``.

The breakdown names the satisfied Lula specs the README rates Active. That set
must be exactly the one ``scripts/check_poam_lula_divergence.py`` accepts as
POA&M closure evidence, so the parity tests give both parsers the same README.
The breakdown runs under the system ``python3`` and cannot import that module,
which needs PyYAML; these tests are what keeps the two copies equal.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]
LULA_DIR = REPO_ROOT / "compliance" / "lula"


def _load(name: str, relpath: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relpath)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


breakdown_mod = _load(
    "_lula_rating_breakdown_under_test", "scripts/lula_rating_breakdown.py"
)
divergence = _load(
    "_poam_lula_divergence_for_rating_parity", "scripts/check_poam_lula_divergence.py"
)
stub_count = _load(
    "_lula_stub_count_for_rating_parity", "scripts/check_lula_stub_count.py"
)


def _closure_allowlist(repo_root: Path) -> set[str]:
    active, errors = divergence._load_active_lula_set(repo_root)
    assert errors == []
    return {Path(rel).name for rel in active}


def _committed_split() -> tuple[list[str], list[str]]:
    evaluated: list[str] = []
    skipped: list[str] = []
    for path in stub_count.discover_lula_manifests(REPO_ROOT):
        status = stub_count.extract_cage_status(path.read_text(encoding="utf-8"))
        (evaluated if status == "active" else skipped).append(path.name)
    return evaluated, skipped


def test_rated_active_is_the_closure_allowlist_for_the_committed_readme() -> None:
    readme = (LULA_DIR / "README.md").read_text(encoding="utf-8")
    assert breakdown_mod.rated_active(readme) == _closure_allowlist(REPO_ROOT)


def test_rated_active_is_the_closure_allowlist_for_awkward_rows(
    tmp_path: Path,
) -> None:
    readme = (
        "- ✅ **Active** — a legend line, not a rating\n"
        "| [`lula-validation-a.yaml`](lula-validation-a.yaml) | x | ✅ Active | y |\n"
        "| [`lula-validation-b.yaml`](lula-validation-b.yaml) | x | 🔶 Stub | y |\n"
        "Prose that names `lula-validation-c.yaml` and rates nothing.\n"
        "| [`lula-validation-d_e.yaml`](lula-validation-d_e.yaml) | ✅ Active |\n"
    )
    lula_dir = tmp_path / "compliance" / "lula"
    lula_dir.mkdir(parents=True)
    (lula_dir / "README.md").write_text(readme, encoding="utf-8")

    rated = breakdown_mod.rated_active(readme)
    assert rated == {"lula-validation-a.yaml", "lula-validation-d_e.yaml"}
    assert rated == _closure_allowlist(tmp_path)


def test_committed_tree_breakdown_accounts_for_every_manifest() -> None:
    evaluated, skipped = _committed_split()
    result = breakdown_mod.build_breakdown(LULA_DIR, evaluated, skipped)
    allowlist = _closure_allowlist(REPO_ROOT)
    manifests_by_name = {
        p.name: p for p in stub_count.discover_lula_manifests(REPO_ROOT)
    }

    # A manifest rated Active that the run skips would be closure evidence
    # nothing evaluates.
    assert allowlist <= set(evaluated)
    assert set(result["evaluated_rated_active"]) == allowlist
    assert set(result["evaluated_not_rated_active"]) == set(evaluated) - allowlist
    assert set(result["not_evaluated_not_applicable"]) == {
        name
        for name in skipped
        if stub_count.has_not_applicable_header(
            manifests_by_name[name].read_text(encoding="utf-8")
        )
    }
    assert result["counts"] == {
        "evaluated": len(evaluated),
        "evaluated_rated_active": len(result["evaluated_rated_active"]),
        "evaluated_not_rated_active": len(result["evaluated_not_rated_active"]),
        "not_evaluated_planned": len(result["not_evaluated_planned"]),
        "not_evaluated_not_applicable": len(result["not_evaluated_not_applicable"]),
    }
    assert sorted(
        result["not_evaluated_planned"] + result["not_evaluated_not_applicable"]
    ) == sorted(skipped)


def test_lula_readme_two_counts_section_matches_the_tree() -> None:
    """The README's 'Two Counts' section states the split in prose, which no
    other gate reads; hold its numbers to the tree."""
    evaluated, skipped = _committed_split()
    counts = breakdown_mod.build_breakdown(LULA_DIR, evaluated, skipped)["counts"]
    readme = (LULA_DIR / "README.md").read_text(encoding="utf-8")

    heading = re.search(
        r"^### Two Counts: (\d+) Evaluated, (\d+) Rated Active$", readme, re.M
    )
    assert heading, "compliance/lula/README.md lost its 'Two Counts' heading"
    assert (int(heading[1]), int(heading[2])) == (
        counts["evaluated"],
        counts["evaluated_rated_active"],
    )

    def row(label_pattern: str) -> int:
        match = re.search(rf"^\| {label_pattern} \| (\d+) \|", readme, re.M)
        assert match, f"no 'Two Counts' table row matching {label_pattern!r}"
        return int(match[1])

    assert row(r"Rated Active") == counts["evaluated_rated_active"]
    assert row(r"Stub, no `cage-status` header") == counts["evaluated_not_rated_active"]
    assert row(r"Stub, `planned` \([^)]*\)") == counts["not_evaluated_planned"]
    not_applicable = counts["not_evaluated_not_applicable"]
    assert row(r"Adopter-operated, `not-applicable`") == not_applicable


def test_rfc_0001_deployment_topology_counts_match_the_tree() -> None:
    """RFC 0001 Deployment-topology counts stay locked to the live manifest tree."""
    from src.compliance_bridge.types import LULA_AUDIT_MIN_MANIFESTS_BY_REGION

    evaluated, skipped = _committed_split()
    counts = breakdown_mod.build_breakdown(LULA_DIR, evaluated, skipped)["counts"]
    manifests = stub_count.discover_lula_manifests(REPO_ROOT)

    def _bucket_count(region_marker: str | None) -> tuple[int, int]:
        bucket = [
            p
            for p in manifests
            if (
                (region_marker is None and "cage_jurisdiction_" not in p.as_posix())
                or (region_marker is not None and region_marker in p.as_posix())
            )
        ]
        ev = [
            p
            for p in bucket
            if stub_count.extract_cage_status(p.read_text(encoding="utf-8")) == "active"
        ]
        return len(bucket), len(ev)

    univ_total, univ_ev = _bucket_count(None)
    us_total, us_ev = _bucket_count("cage_jurisdiction_us_fed")
    eu_total, eu_ev = _bucket_count("cage_jurisdiction_eu_ecb")
    apac_total, apac_ev = _bucket_count("cage_jurisdiction_apac_mas")
    total_all = len(manifests)
    assert univ_total + us_total + eu_total + apac_total == total_all

    rfc_text = (
        REPO_ROOT / "docs" / "rfcs" / "0001-modularizing-jurisdictional-content.md"
    ).read_text(encoding="utf-8")

    bg_match = re.search(
        r"alongside `(\d+)` universal manifests in `compliance/lula/`", rfc_text
    )
    assert bg_match and int(bg_match[1]) == univ_total

    m = re.search(
        r"giving \*\*`(\d+)` Lula manifests\*\* \(`(\d+)` universal in\s+"
        r"`compliance/lula/` \+ `(\d+)` `US_FED` \+ `(\d+)` `EU_ECB` \+ `(\d+)` `APAC_MAS`\):.*?"
        r"\*\*`(\d+)` are evaluated\*\* \(`(\d+)` README-rated `Active` \+ `(\d+)` evaluated `Stub` — "
        r"i\.e\., omitting the `(\d+)`\s+`# cage-status: planned \| not-applicable` specs, "
        r"split across the corpus as `(\d+)` universal \+ `(\d+)` `US_FED` \+ `(\d+)`\s+`EU_ECB` \+ `(\d+)` `APAC_MAS`",
        rfc_text,
        re.S,
    )
    assert m, "RFC 0001 deployment-topology manifest summary not found or malformed"
    assert [int(m[i]) for i in range(1, 14)] == [
        total_all,
        univ_total,
        us_total,
        eu_total,
        apac_total,
        counts["evaluated"],
        counts["evaluated_rated_active"],
        counts["evaluated_not_rated_active"],
        len(skipped),
        univ_ev,
        us_ev,
        eu_ev,
        apac_ev,
    ]
    assert LULA_AUDIT_MIN_MANIFESTS_BY_REGION == {
        "US_FED": univ_ev + us_ev,
        "EU_ECB": univ_ev + eu_ev,
        "APAC_MAS": univ_ev + apac_ev,
    }


def test_skipped_manifest_without_a_header_fails_closed(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("", encoding="utf-8")
    (tmp_path / "lula-validation-x.yaml").write_text("kind: x\n", encoding="utf-8")
    with pytest.raises(ValueError, match="lula-validation-x.yaml"):
        breakdown_mod.build_breakdown(tmp_path, [], ["lula-validation-x.yaml"])


def test_cli_writes_the_breakdown_and_refuses_without_a_readme(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "README.md").write_text(
        "| [`lula-validation-a.yaml`](lula-validation-a.yaml) | ✅ Active |\n",
        encoding="utf-8",
    )
    (tmp_path / "lula-validation-p.yaml").write_text(
        "# cage-status: planned\n", encoding="utf-8"
    )
    argv = [
        "--lula-dir",
        str(tmp_path),
        "--evaluated",
        "lula-validation-a.yaml",
        "lula-validation-b.yaml",
        "--not-evaluated",
        "lula-validation-p.yaml",
    ]
    assert breakdown_mod.main(argv) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["evaluated_rated_active"] == ["lula-validation-a.yaml"]
    assert out["evaluated_not_rated_active"] == ["lula-validation-b.yaml"]
    assert out["not_evaluated_planned"] == ["lula-validation-p.yaml"]

    (tmp_path / "README.md").unlink()
    assert breakdown_mod.main(argv) == 1
    assert "README.md" in capsys.readouterr().err


def test_apac_mas_regional_active_floor_ratchet() -> None:
    """POAM-2026-318 Phase 4A: lock APAC_MAS >= 2 Active manifests post live Job/lula-gate-w verification."""
    evaluated, skipped = _committed_split()
    readme = (LULA_DIR / "README.md").read_text(encoding="utf-8")
    active = breakdown_mod.rated_active(readme)
    apac_manifests = {
        p.name
        for p in stub_count.discover_lula_manifests(REPO_ROOT)
        if "cage_jurisdiction_apac_mas" in p.as_posix()
    }
    apac_active = apac_manifests & active & set(evaluated)
    assert len(apac_active) >= 2, (
        f"POAM-2026-318 requires at least 2 evaluated Active APAC_MAS Lula specs; got {sorted(apac_active)}"
    )
    assert {
        "lula-validation-mas-trm-runtime.yaml",
        "lula-validation-mas-n655-custody.yaml",
    } <= apac_active
    assert not (apac_manifests & active & set(skipped))


def test_rfc_0001_gvisor_unwired_disclosure_matches_infra() -> None:
    """RFC 0001 Part 2 + SC-39 SSP disclosure must move in lockstep when Terraform enables gVisor.

    Scope limit (proxy check): inspects non-comment lines across ``infra/`` only for
    ``sandbox_config`` or ``runtime_class_name``/``runtimeClassName: gvisor`` — it does
    not prove whether a cluster or external Helm chart enforces a gVisor RuntimeClass at
    runtime.
    """
    rfc_text = (
        REPO_ROOT / "docs" / "rfcs" / "0001-modularizing-jurisdictional-content.md"
    ).read_text(encoding="utf-8")
    assert (
        "GKE Sandbox (`gVisor` / `runsc`) is not yet wired in Terraform today"
        in rfc_text
    )
    assert (
        "`sandbox_config` and `runtimeClassName: gvisor` remain\n  unconfigured"
        in rfc_text
    )

    ssp_text = (
        REPO_ROOT
        / "packages"
        / "cage-jurisdiction-us-fed"
        / "src"
        / "cage_jurisdiction_us_fed"
        / "data"
        / "oscal"
        / "system-security-plan.yaml"
    ).read_text(encoding="utf-8")
    assert "GKE Sandbox (gVisor) is not enabled" in ssp_text

    infra_root = REPO_ROOT / "infra"
    configured_hits: list[str] = []
    for path in sorted(infra_root.rglob("*")):
        if not path.is_file() or path.suffix not in {".tf", ".yaml", ".yml", ".tpl"}:
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.split("#", 1)[0].split("//", 1)[0].strip()
            if not stripped:
                continue
            if re.match(r"^sandbox_config\b", stripped) or re.search(
                r"\b(?:runtime_class_name|runtimeClassName)\s*[:=]\s*[\"']?gvisor\b",
                stripped,
            ):
                configured_hits.append(
                    f"{path.relative_to(REPO_ROOT)}:{lineno}: {stripped}"
                )

    assert configured_hits == [], (
        "gVisor sandbox_config/runtimeClassName is now configured in infra/; update "
        "RFC 0001 Part 2 and US_FED SSP SC-39 before updating this parity guard: "
        + ", ".join(configured_hits)
    )
