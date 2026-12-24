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

"""Unit tests for the jurisdiction-relocation measurement harness.

Covers the pure helpers in ``scripts/lib/jurisdiction_relocation.py`` (artifact
map, planted defects, junit handling, comparison, classification, verdicts) and
the orchestrator's fail-closed preconditions in
``scripts/measure_jurisdiction_relocation.py``.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
import yaml

from scripts import measure_jurisdiction_relocation as harness
from scripts.lib import jurisdiction_relocation as jr

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _existing_path(artifact: jr.Artifact) -> Path:
    for rel in (artifact.legacy, artifact.relocated):
        if (REPO_ROOT / rel).is_file():
            return REPO_ROOT / rel
    pytest.fail(
        f"{artifact.key}: neither {artifact.legacy} nor {artifact.relocated} exists"
    )


def test_artifact_map_keeps_legacy_basenames_under_the_package_data_dir() -> None:
    assert len(jr.ARTIFACTS) == 8
    assert len({a.key for a in jr.ARTIFACTS}) == 8
    for artifact in jr.ARTIFACTS:
        assert artifact.relocated.startswith(jr.PACKAGE_DATA_DIR + "/")
        assert artifact.relocated.rsplit("/", 1)[-1] == artifact.basename
    assert set(jr.MUTATIONS_BY_KEY) == set(jr.ARTIFACTS_BY_KEY)


@pytest.mark.parametrize("mutation", jr.MUTATIONS, ids=lambda m: m.artifact_key)
def test_each_planted_defect_applies_once_and_keeps_the_file_parseable(
    mutation: jr.Mutation,
) -> None:
    """Verify every text-anchor Mutation still matches once (review anchors on YAML/JSON re-serialization)."""
    path = _existing_path(jr.ARTIFACTS_BY_KEY[mutation.artifact_key])
    original = path.read_text(encoding="utf-8")
    mutated = mutation.apply(original)
    assert mutated != original
    if path.suffix == ".json":
        json.loads(mutated)
    else:
        yaml.safe_load(mutated)


def test_planted_defect_fails_closed_when_the_anchor_is_absent_or_ambiguous() -> None:
    mutation = jr.MUTATIONS_BY_KEY["oscal_ssp"]
    with pytest.raises(jr.MutationNotApplicableError, match="found 0"):
        mutation.apply("control-id: ac-2\n")
    with pytest.raises(jr.MutationNotApplicableError, match="found 2"):
        mutation.apply("control-id: sa-11\ncontrol-id: sa-11\n")


def test_path_for_rejects_unknown_tree_kinds() -> None:
    artifact = jr.ARTIFACTS_BY_KEY["compliance_baseline"]
    assert jr.path_for(artifact, "untouched") == artifact.legacy
    assert jr.path_for(artifact, "relocated") == artifact.relocated
    with pytest.raises(ValueError, match="unknown tree kind"):
        jr.path_for(artifact, "elsewhere")


def test_mangle_nodeid_matches_pytest_junit_naming() -> None:
    assert jr.mangle_nodeid("tests/unit/test_x.py::TestA::test_b[p- 1]") == (
        "tests.unit.test_x.TestA",
        "test_b[p- 1]",
    )
    assert jr.mangle_nodeid("packages/cage-client/tests/test_c.py::test_d") == (
        "packages.cage-client.tests.test_c",
        "test_d",
    )


def test_case_outcome_ranks_error_over_failure_over_skip() -> None:
    result = jr.case_from_children(
        [
            ("skipped", "skip", ""),
            ("failure", "boom", "trace"),
            ("system-out", "", "noise"),
        ]
    )
    assert result.outcome == "failure"
    assert result.message == "boom\ntrace"
    assert jr.case_from_children([]).outcome == "passed"
    worse = jr.merge_case(jr.CaseResult("failure"), jr.CaseResult("error"))
    assert worse.outcome == "error"
    assert (
        jr.merge_case(jr.CaseResult("error"), jr.CaseResult("passed")).outcome
        == "error"
    )


def test_complete_results_replaces_rerun_files_and_flags_still_missing_tests() -> None:
    collected = ["tests/a.py::t1", "tests/a.py::t2", "tests/b.py::t3"]
    results = {
        "tests/a.py::t1": jr.CaseResult("failure"),
        "tests/b.py::t3": jr.CaseResult("passed"),
    }
    rerun = {"tests/a.py::t1": jr.CaseResult("passed")}
    completed = jr.complete_results(collected, results, rerun, ["tests/a.py"])
    assert completed["tests/a.py::t1"].outcome == "passed"
    assert completed["tests/a.py::t2"].outcome == jr.NOT_REPORTED
    assert completed["tests/a.py::t2"].message == jr.NOT_REPORTED_MESSAGE
    assert completed["tests/b.py::t3"].outcome == "passed"
    assert jr.unreported(collected, results) == ["tests/a.py::t2"]


def test_compare_judges_differing_tests_by_their_serial_outcomes() -> None:
    p, f, e, s = (jr.CaseResult(o) for o in ("passed", "failure", "error", "skipped"))
    untouched = {"t::slow": e, "t::moved": p, "t::flaky": p, "t::skip": p, "t::gone": p}
    relocated = {"t::slow": f, "t::moved": e, "t::flaky": f, "t::skip": s}
    assert jr.differing_tests(untouched, relocated) == [
        "t::flaky",
        "t::moved",
        "t::skip",
        "t::slow",
    ]
    cmp_ = jr.compare(
        list(untouched),
        list(relocated),
        untouched,
        relocated,
        serial_untouched={"t::slow": p, "t::flaky": p, "t::moved": p},
        serial_relocated={"t::slow": f, "t::flaky": p, "t::moved": e},
    )
    assert sorted(cmp_.new_failures) == ["t::moved", "t::slow"]
    assert cmp_.newly_skipped == ["t::skip"]
    assert cmp_.vanished == ["t::gone"]
    verdicts = {v.nodeid: v.verdict for v in cmp_.serial}
    assert verdicts["t::slow"] == "regression"
    assert verdicts["t::flaky"].startswith("flake")
    assert cmp_.files() == {"t": 2}


@pytest.mark.parametrize(
    ("nodeid", "text", "mechanism"),
    [
        ("tests/x.py::t", "ThresholdsConfigurationError: missing", jr.KERNEL),
        ("tests/x.py::t", "ControlRegistry: regional profile not found: x", jr.KERNEL),
        ("tests/x.py::t", "AssertionError: 'ISO 42001 A.9.2' != 'MAS'", jr.KERNEL),
        ("tests/x.py::t", "assert 30 == 33", jr.LULA),
        ("tests/x.py::t", "census claim drifted", jr.GATE_SELF_TEST),
        (
            "tests/unit/test_check_standard_citations.py::t",
            "assert 1 == 0",
            jr.GATE_SELF_TEST,
        ),
        ("tests/x.py::t", "FileNotFoundError: config/x.json", jr.TEST_LEGACY),
        ("tests/x.py::t", "src/gateway/x.py:10: in load\nKeyError: 'y'", jr.KERNEL),
        ("tests/x.py::t", "assert False", jr.UNCLASSIFIED),
    ],
)
def test_classify_failure_by_mechanism(nodeid: str, text: str, mechanism: str) -> None:
    assert jr.classify_failure(nodeid, text)[0] == mechanism


def test_kernel_failure_in_a_test_that_skips_on_a_missing_legacy_path_is_flagged() -> (
    None
):
    source = (
        "import pathlib\nimport pytest\n\n"
        "class TestArtifacts:\n"
        "    def test_loadable(self):\n"
        "        p = pathlib.Path('config/compliance/APAC_MAS_BASELINE.json')\n"
        "        if not p.exists():\n"
        "            pytest.skip('missing')\n\n"
        "    def test_other(self):\n"
        "        pytest.skip('unrelated')\n"
    )
    nodeid = "tests/infra/test_r.py::TestArtifacts::test_loadable"
    rows = jr.classify_all(
        {
            nodeid: jr.CaseResult("error", "ThresholdsConfigurationError"),
            "tests/infra/test_r.py::TestArtifacts::test_other": jr.CaseResult(
                "error", "ThresholdsConfigurationError"
            ),
        },
        {"tests/infra/test_r.py": source},
    )
    by_id = {r.nodeid: r for r in rows}
    assert by_id[nodeid].skips_on_legacy_path is True
    assert by_id[nodeid].bucket == jr.KERNEL_THEN_SKIP
    assert by_id[nodeid].file_names_moved_file is True
    assert by_id["tests/infra/test_r.py::TestArtifacts::test_other"].bucket == jr.KERNEL
    assert jr.function_source(source, ["TestArtifacts", "absent"]) is None
    assert jr.function_source("def broken(:\n", ["broken"]) is None


@pytest.mark.parametrize(
    ("outcomes", "category"),
    [
        (("passed", "failure", "passed", "error"), jr.DETECTED_BOTH),
        (("passed", "failure", "passed", "passed"), jr.LOST_PASSING),
        (("passed", "failure", "error", "error"), jr.LOST_FAILING),
        (("passed", "error", None, None), jr.LOST_UNCOLLECTED),
        (("passed", "passed", "passed", "failure"), jr.NEW_IN_RELOCATED),
        (("failure", "failure", "passed", "passed"), None),
        (("skipped", "failure", "skipped", "skipped"), jr.LOST_PASSING),
    ],
)
def test_detector_category_truth_table(
    outcomes: tuple[str | None, str | None, str | None, str | None],
    category: str | None,
) -> None:
    assert jr.detector_category(*outcomes) == category


def test_artifact_verdicts_report_unguarded_and_lost_detection() -> None:
    assert jr.artifact_verdict([]).startswith("unguarded")
    assert (
        jr.artifact_verdict([jr.LOST_PASSING, jr.LOST_FAILING])
        == "detection lost by the move"
    )
    assert (
        jr.artifact_verdict([jr.DETECTED_BOTH, jr.LOST_PASSING])
        == "still detected after the move"
    )
    assert "only after the move" in jr.artifact_verdict([jr.NEW_IN_RELOCATED])
    assert jr.rc_outcome(None) is None
    assert jr.rc_outcome(1, expected_rc=1) is jr.Outcome.PASSED
    assert jr.rc_outcome(0, expected_rc=1) is jr.Outcome.FAILURE
    assert {jr.rc_outcome(0), jr.rc_outcome(1)} <= set(jr.Outcome)
    assert set(jr.OUTCOME_RANK) == set(jr.Outcome)
    assert jr.BAD <= set(jr.Outcome)
    assert jr.detects(jr.rc_outcome(0), jr.rc_outcome(1))


def test_unknown_outcome_raises_at_boundary() -> None:
    for bad_outcome in ("failed", "FAIL", ""):
        with pytest.raises(ValueError, match="Unknown outcome"):
            jr.CaseResult(bad_outcome)
        with pytest.raises(ValueError, match="Unknown outcome"):
            jr.detects("passed", bad_outcome)
        with pytest.raises(ValueError, match="Unknown outcome"):
            jr.detects(bad_outcome, "failure")
        with pytest.raises(ValueError, match="Unknown outcome"):
            jr.detector_category("passed", "failure", "passed", bad_outcome)


def test_gate_verdict_separates_failures_from_silently_reduced_coverage() -> None:
    def run(
        rc: int, out: str = "ok", reads: tuple[str, ...] = ("a", "b")
    ) -> jr.GateRun:
        return jr.GateRun("g", rc, out, reads)

    assert jr.gate_verdict(run(0), run(1)) == "fails after the move"
    assert (
        jr.gate_verdict(run(0), run(0, reads=("a",))) == "passes with reduced coverage"
    )
    assert jr.gate_verdict(run(0), run(0, out="other")) == "passes, output changed"
    assert jr.gate_verdict(run(0), run(0)) == "unchanged"
    assert jr.gate_verdict(run(2), run(2)) == "already failing in the untouched tree"
    assert jr.gate_verdict(run(1), run(1), expected_rc=1) == "unchanged"


def test_moved_artifacts_read_maps_both_locations_to_artifact_keys() -> None:
    artifact = jr.ARTIFACTS_BY_KEY["lula_mas_feat"]
    assert jr.moved_artifacts_read(
        [artifact.legacy, artifact.relocated, "README.md"]
    ) == ("lula_mas_feat",)


def test_ci_gate_inventory_reports_uncovered_scripts() -> None:
    text = "run: uv run python scripts/check_doc_references.py\nrun: python scripts/check_new_gate.py\n"
    inventory = jr.ci_gate_inventory(text)
    assert inventory["covered"] == ["check_doc_references"]
    assert inventory["not_covered"] == ["check_new_gate"]
    assert "check_import_boundaries" in inventory["not_in_ci_yml"]


def test_normalize_output_strips_paths_timestamps_and_durations() -> None:
    raw = "/w/trees/relocated/x.py at 2026-12-06T10:11:12Z took 3.5s in /scratch/tmpab12/y"
    assert (
        jr.normalize_output(raw, "/w/trees/relocated", "/w", temp_root="/scratch/")
        == "<TREE>/x.py at <TS> took <DUR> in <TMP>/y"
    )
    default_temp = f"{tempfile.gettempdir()}/tmpzz9/y"
    assert jr.normalize_output(default_temp, "/nowhere", "/nowhere") == "<TMP>/y"


def test_names_moved_file_and_tables() -> None:
    assert jr.names_moved_file("glob('lula-validation-mas-*.yaml')")
    assert jr.names_moved_file("open('config/thresholds/APAC_MAS_BASELINE.json')")
    assert not jr.names_moved_file("config/compliance/*_BASELINE.json")
    assert (
        jr.md_table(["a", "b"], [["x|y", 1]]) == "| a | b |\n|---|---|\n| x\\|y | 1 |"
    )
    assert jr.tsv(["a"], [["x\ty"]]) == "a\nx y\n"
    assert jr.relpath_under("/etc/hosts", Path("/nonexistent-root")) is None


def test_load_junit_parses_cases_and_tolerates_missing_or_truncated_files(
    tmp_path: Path,
) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text(
        '<?xml version="1.0"?><testsuites><testsuite>'
        '<testcase classname="tests.test_a" name="test_ok"/>'
        '<testcase classname="tests.test_a" name="test_bad[x]">'
        '<failure message="boom">trace</failure></testcase>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    parsed = harness.load_junit(junit)
    assert parsed[("tests.test_a", "test_ok")].outcome == "passed"
    assert parsed[("tests.test_a", "test_bad[x]")].outcome == "failure"
    by_id = jr.results_by_nodeid(parsed, ["tests/test_a.py::test_bad[x]"])
    assert by_id["tests/test_a.py::test_bad[x]"].message == "boom\ntrace"
    assert by_id["tests.test_a::test_ok"].outcome == "passed"
    assert harness.load_junit(tmp_path / "absent.xml") == {}
    (tmp_path / "cut.xml").write_text(
        "<testsuites><testsuite><testcase", encoding="utf-8"
    )
    assert harness.load_junit(tmp_path / "cut.xml") == {}


def test_changed_tests_includes_tests_present_in_only_one_run() -> None:
    base = {"a": jr.CaseResult("passed"), "b": jr.CaseResult("failure")}
    other = {"a": jr.CaseResult("passed"), "c": jr.CaseResult("passed")}
    assert harness.changed_tests(base, other) == {"b", "c"}


def test_harness_fails_closed_when_a_required_tool_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_which = harness.shutil.which
    monkeypatch.setattr(
        harness.shutil,
        "which",
        lambda tool: None if tool in {"lula", "opa"} else real_which(tool),
    )
    rc = harness.main(["--workdir", str(tmp_path / "work"), "--source", str(REPO_ROOT)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "missing required tools on PATH" in err
    assert "lula" in err and "opa" in err
    recorded = json.loads(
        (tmp_path / "work" / "results" / "results.json").read_text(encoding="utf-8")
    )
    assert "missing required tools" in recorded["error"]
    assert not (tmp_path / "work" / "trees").exists()


def test_harness_refuses_a_workdir_inside_the_source_checkout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = harness.main(
        ["--workdir", str(REPO_ROOT / "relocation-work"), "--source", str(REPO_ROOT)]
    )
    assert rc == 2
    assert "outside the source checkout" in capsys.readouterr().err
    assert not (REPO_ROOT / "relocation-work").exists()


def test_exporter_runner_rejects_unknown_region_and_covers_all_regions() -> None:
    import subprocess
    import sys

    runner = REPO_ROOT / "scripts" / "lib" / "run_exporter_check.sh"
    assert runner.is_file()
    assert {g.region for g in jr.EXPORTER_GATES} == {"US_FED", "EU_ECB", "APAC_MAS"}
    proc = subprocess.run(
        ["bash", str(runner), sys.executable, "LOCAL"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 2
    assert "unsupported region" in proc.stderr
