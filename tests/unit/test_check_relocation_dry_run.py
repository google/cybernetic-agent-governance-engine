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

"""Unit tests for ``scripts/check_relocation_dry_run.py`` evaluation rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts import check_relocation_dry_run as dry_run
from scripts.lib import jurisdiction_relocation as jr

pytestmark = [pytest.mark.unit, pytest.mark.local]


def _case(outcome: str = "passed", msg: str = "") -> jr.CaseResult:
    return jr.CaseResult(outcome=outcome, message=msg)


def test_mutation_detectors_cover_all_planned_relocated_artifacts() -> None:
    assert set(dry_run.MUTATION_DETECTORS) == set(jr.MUTATIONS_BY_KEY)
    assert set(dry_run.EU_ECB_MUTATION_DETECTORS) == set(jr.EU_ECB_MUTATIONS_BY_KEY)
    assert set(dry_run.US_FED_MUTATION_DETECTORS) == set(jr.US_FED_MUTATIONS_BY_KEY)
    assert len(dry_run.US_FED_MUTATION_DETECTORS) == 23
    for detectors in (
        dry_run.MUTATION_DETECTORS,
        dry_run.EU_ECB_MUTATION_DETECTORS,
        dry_run.US_FED_MUTATION_DETECTORS,
    ):
        for key, (test_files, gate_names) in detectors.items():
            assert test_files or gate_names, f"{key} must name at least one candidate"
            for gate_name in gate_names:
                assert gate_name in dry_run.GATE_BY_NAME, f"unknown gate {gate_name!r}"


def test_parse_args_accepts_region_eu_ecb_and_us_fed() -> None:
    assert dry_run.parse_args([]).region == "APAC_MAS"
    assert dry_run.parse_args(["--region", "EU_ECB"]).region == "EU_ECB"
    assert dry_run.parse_args(["--region", "US_FED"]).region == "US_FED"
    integrity_args = dry_run.parse_args(["--leg", "integrity", "--region", "EU_ECB"])
    assert integrity_args.leg == "integrity"
    assert integrity_args.region == "EU_ECB"


def test_extract_scan_counts_parses_gate_totals() -> None:
    out = (
        "Auditing 190 documentation files...\n"
        "Scanned 33 manifest(s)\n"
        "Scanning 78 YAML file(s) (6193 mappings)\n"
    )
    counts = dry_run.extract_scan_counts(out)
    assert counts["docs_audited"] == ("190",)
    assert counts["manifests_scanned"] == ("33",)
    assert counts["yaml_keys_files"] == ("78", "6193")


def test_normalize_gate_output_maps_relocated_paths_and_registry_digest() -> None:
    tree = Path("/tmp/fake-relocated")
    workdir = Path("/tmp")
    raw = (
        f"{tree}/.venv/lib/python3.12/site-packages/cage_jurisdiction_apac_mas"
        "/data/compliance/APAC_MAS_BASELINE.json\n"
        f"{tree}/packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas"
        "/data/thresholds/APAC_MAS_BASELINE.json\n"
        "Temp: /tmp/matplotlib-ab12_xy\n"
        "manifest_sha256=deadbeef01234567\n"
    )
    norm = dry_run.normalize_gate_output_for_parity(
        "check_jurisdiction_registry", raw, tree, workdir
    )
    assert "<TREE>/config/compliance/APAC_MAS_BASELINE.json" in norm
    assert "<TREE>/config/thresholds/APAC_MAS_BASELINE.json" in norm
    assert "matplotlib-<TMP>" in norm
    assert "manifest_sha256=<SHA>" in norm

    eu_raw = (
        f"{tree}/.venv/lib/python3.12/site-packages/cage_jurisdiction_eu_ecb"
        "/data/thresholds/EU_ECB_BASELINE.json\n"
    )
    eu_norm = dry_run.normalize_gate_output_for_parity(
        "check_jurisdiction_registry", eu_raw, tree, workdir
    )
    assert "<TREE>/config/thresholds/EU_ECB_BASELINE.json" in eu_norm

    us_raw = (
        f"{tree}/.venv/lib/python3.12/site-packages/cage_jurisdiction_us_fed"
        "/data/oscal/system-security-plan.yaml\n"
    )
    us_norm = dry_run.normalize_gate_output_for_parity(
        "check_jurisdiction_registry", us_raw, tree, workdir
    )
    assert "<TREE>/compliance/oscal/system-security-plan.yaml" in us_norm


def test_evaluate_parity_allows_new_package_file_growth_but_rejects_drops() -> None:
    ids = ["tests/a.py::test_1"]
    res = {"tests/a.py::test_1": _case("passed")}
    u_vb = dry_run.GateResult(
        name="check_vendor_brands",
        rc=0,
        expected_rc=0,
        normalized_output="Gate G8 PASSED: No forbidden vendor brands in 1097 Python files or 1307 paths.",
        scan_counts={"vendor_brands_files": ("1097", "1307")},
    )
    r_vb_grown = dry_run.GateResult(
        name="check_vendor_brands",
        rc=0,
        expected_rc=0,
        normalized_output="Gate G8 PASSED: No forbidden vendor brands in 1098 Python files or 1325 paths.",
        scan_counts={"vendor_brands_files": ("1098", "1325")},
    )
    assert (
        dry_run.evaluate_parity_results(
            untouched_collected=ids,
            relocated_collected=ids,
            untouched_results=res,
            relocated_results=res,
            untouched_gates={"check_vendor_brands": u_vb},
            relocated_gates={"check_vendor_brands": r_vb_grown},
            probe_outputs=("same", "same"),
        ).all_errors()
        == []
    )
    r_vb_dropped = dry_run.GateResult(
        name="check_vendor_brands",
        rc=0,
        expected_rc=0,
        normalized_output="Gate G8 PASSED: No forbidden vendor brands in 1096 Python files or 1300 paths.",
        scan_counts={"vendor_brands_files": ("1096", "1300")},
    )
    errs = dry_run.evaluate_parity_results(
        untouched_collected=ids,
        relocated_collected=ids,
        untouched_results=res,
        relocated_results=res,
        untouched_gates={"check_vendor_brands": u_vb},
        relocated_gates={"check_vendor_brands": r_vb_dropped},
        probe_outputs=("same", "same"),
    ).all_errors()
    assert any("scanned count diverged" in e for e in errs)


def test_evaluate_parity_results_passes_on_clean_parity() -> None:
    ids = ["tests/a.py::test_1", "tests/b.py::test_2"]
    res = {i: _case("passed") for i in ids}
    gate = dry_run.GateResult(
        name="check_yaml_unique_keys",
        rc=0,
        expected_rc=0,
        normalized_output="Scanning 78 YAML file(s) (6193 mappings)",
        scan_counts={"yaml_keys_files": ("78", "6193")},
    )
    report = dry_run.evaluate_parity_results(
        untouched_collected=ids,
        relocated_collected=ids,
        untouched_results=res,
        relocated_results=res,
        untouched_gates={"check_yaml_unique_keys": gate},
        relocated_gates={"check_yaml_unique_keys": gate},
        byte_mismatches=(),
        probe_outputs=('{"APAC_MAS": {}}', '{"APAC_MAS": {}}'),
    )
    assert report.all_errors() == []


@pytest.mark.parametrize(
    ("kwargs", "expected_fragment"),
    [
        (
            {
                "relocated_collected": ["tests/a.py::test_1"],
            },
            "vanished collected node IDs",
        ),
        (
            {
                "relocated_results": {
                    "tests/a.py::test_1": _case("passed"),
                    "tests/b.py::test_2": _case("skipped", "missing file"),
                },
            },
            "introduced new skip(s)",
        ),
        (
            {
                "relocated_results": {
                    "tests/a.py::test_1": _case("passed"),
                    "tests/b.py::test_2": _case("failure", "boom"),
                },
            },
            "failing/errored test(s)",
        ),
        (
            {
                "untouched_results": {
                    "tests/a.py::test_1": _case("passed"),
                    "tests/b.py::test_2": _case("failure", "preexisting"),
                },
                "relocated_results": {
                    "tests/a.py::test_1": _case("passed"),
                    "tests/b.py::test_2": _case("failure", "preexisting"),
                },
            },
            "unexpected non-green test(s)",
        ),
        (
            {
                "relocated_gates": {
                    "check_yaml_unique_keys": dry_run.GateResult(
                        name="check_yaml_unique_keys",
                        rc=0,
                        expected_rc=0,
                        normalized_output="Scanning 70 YAML file(s) (5900 mappings)",
                        scan_counts={"yaml_keys_files": ("70", "5900")},
                    )
                },
            },
            "scanned count diverged",
        ),
        (
            {"byte_mismatches": ("Byte parity mismatch for ssp.yaml",)},
            "Byte parity mismatch",
        ),
        (
            {"probe_outputs": ('{"APAC_MAS": {"a": 1}}', '{"APAC_MAS": {"a": 2}}')},
            "Runtime citation probe diverged",
        ),
        (
            {"lost_detections": ("Mutation 'lula_mas_feat' test detector lost",)},
            "lost",
        ),
        (
            {"unguarded_mutations": ("Mutation 'oscal_profile' fired 0 detectors",)},
            "fired 0 detectors",
        ),
    ],
)
def test_evaluate_parity_results_fails_closed_on_every_drift_class(
    kwargs: dict, expected_fragment: str
) -> None:
    ids = ["tests/a.py::test_1", "tests/b.py::test_2"]
    base_res = {i: _case("passed") for i in ids}
    base_gate = dry_run.GateResult(
        name="check_yaml_unique_keys",
        rc=0,
        expected_rc=0,
        normalized_output="Scanning 78 YAML file(s) (6193 mappings)",
        scan_counts={"yaml_keys_files": ("78", "6193")},
    )
    defaults: dict = {
        "untouched_collected": ids,
        "relocated_collected": ids,
        "untouched_results": base_res,
        "relocated_results": base_res,
        "untouched_gates": {"check_yaml_unique_keys": base_gate},
        "relocated_gates": {"check_yaml_unique_keys": base_gate},
        "probe_outputs": ("same", "same"),
    }
    defaults.update(kwargs)
    errs = dry_run.evaluate_parity_results(**defaults).all_errors()
    assert any(expected_fragment in err for err in errs), errs


def test_evaluate_extension_results_enforces_fixture_only_passing_additions() -> None:
    base_ids = ["tests/a.py::test_ok[APAC_MAS]"]
    ext_ids = [*base_ids, "tests/a.py::test_ok[ZZ_SYNTH]"]
    base_res = {base_ids[0]: _case("passed")}
    ext_res = {n: _case("passed") for n in ext_ids}
    ok_gate = dry_run.GateResult("check_jurisdiction_registry", 0, 0, "ok")

    assert (
        dry_run.evaluate_extension_results(
            baseline_collected=base_ids,
            extension_collected=ext_ids,
            baseline_results=base_res,
            extension_results=ext_res,
            extension_gates={"check_jurisdiction_registry": ok_gate},
        ).all_errors()
        == []
    )

    # Non-fixture addition fails
    bad_ext_ids = [*ext_ids, "tests/a.py::test_unrelated"]
    bad_errs = dry_run.evaluate_extension_results(
        baseline_collected=base_ids,
        extension_collected=bad_ext_ids,
        baseline_results=base_res,
        extension_results={n: _case("passed") for n in bad_ext_ids},
        extension_gates={"check_jurisdiction_registry": ok_gate},
    ).all_errors()
    assert any("not naming fixture region" in e for e in bad_errs)

    # Skipped fixture addition fails
    skip_errs = dry_run.evaluate_extension_results(
        baseline_collected=base_ids,
        extension_collected=ext_ids,
        baseline_results=base_res,
        extension_results={
            base_ids[0]: _case("passed"),
            ext_ids[1]: _case("skipped", "masked"),
        },
        extension_gates={"check_jurisdiction_registry": ok_gate},
    ).all_errors()
    assert any("fixture test(s) skipped" in e for e in skip_errs)

    # Failing extension gate fails
    gate_errs = dry_run.evaluate_extension_results(
        baseline_collected=base_ids,
        extension_collected=ext_ids,
        baseline_results=base_res,
        extension_results=ext_res,
        extension_gates={
            "check_jurisdiction_registry": dry_run.GateResult(
                "check_jurisdiction_registry", 1, 0, "fail"
            )
        },
    ).all_errors()
    assert any("Extension gate" in e for e in gate_errs)


def test_is_apac_mas_relocated_detects_in_tree_package_and_mixed_states(
    tmp_path: Path,
) -> None:
    import json

    (tmp_path / "config").mkdir(parents=True)
    cat = tmp_path / "config" / "jurisdictions.json"
    cat.write_text(
        json.dumps({"jurisdictions": {"APAC_MAS": {"origin": "in_tree"}}}),
        encoding="utf-8",
    )
    assert dry_run.is_apac_mas_relocated(tmp_path) is False

    cat.write_text(
        json.dumps({"jurisdictions": {"APAC_MAS": {"origin": "package"}}}),
        encoding="utf-8",
    )
    for art in jr.ARTIFACTS:
        p = tmp_path / art.relocated
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}", encoding="utf-8")
    rt = (
        tmp_path
        / dry_run.APAC_PKG_DIR_REL
        / "src"
        / dry_run.APAC_IMPORT_PKG
        / dry_run.APAC_RUNTIME_RESOURCE
    )
    rt.parent.mkdir(parents=True, exist_ok=True)
    rt.write_text("{}", encoding="utf-8")

    assert dry_run.is_apac_mas_relocated(tmp_path) is True
    # Idempotent on an already relocated post-6b tree without touching files.
    dry_run.relocate_apac_mas_tree(tmp_path)

    # Plant mixed state: stale legacy file alongside origin='package' fails closed.
    shadow = tmp_path / jr.ARTIFACTS[0].legacy
    shadow.parent.mkdir(parents=True, exist_ok=True)
    shadow.write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Mixed APAC_MAS state"):
        dry_run.is_apac_mas_relocated(tmp_path)
    shadow.unlink()

    # Plant incomplete state: missing relocated payload fails closed.
    rt.unlink()
    with pytest.raises(RuntimeError, match="Incomplete APAC_MAS package relocation"):
        dry_run.is_apac_mas_relocated(tmp_path)


def test_is_eu_ecb_relocated_detects_in_tree_package_and_mixed_states(
    tmp_path: Path,
) -> None:
    import json

    (tmp_path / "config").mkdir(parents=True)
    cat = tmp_path / "config" / "jurisdictions.json"
    cat.write_text(
        json.dumps({"jurisdictions": {"EU_ECB": {"origin": "in_tree"}}}),
        encoding="utf-8",
    )
    assert dry_run.is_eu_ecb_relocated(tmp_path) is False

    cat.write_text(
        json.dumps({"jurisdictions": {"EU_ECB": {"origin": "package"}}}),
        encoding="utf-8",
    )
    for art in jr.EU_ECB_ARTIFACTS:
        p = tmp_path / art.relocated
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}", encoding="utf-8")
    rt = (
        tmp_path
        / dry_run.EU_PKG_DIR_REL
        / "src"
        / dry_run.EU_IMPORT_PKG
        / dry_run.EU_RUNTIME_RESOURCE
    )
    rt.parent.mkdir(parents=True, exist_ok=True)
    rt.write_text("{}", encoding="utf-8")
    for _src, dst in jr.EU_ECB_CODE_MOVES:
        p = tmp_path / dst
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# spi module\n", encoding="utf-8")

    assert dry_run.is_eu_ecb_relocated(tmp_path) is True
    dry_run.relocate_eu_ecb_tree(tmp_path)

    # Mixed state: legacy code module alongside origin='package' fails closed.
    shadow_code = tmp_path / jr.EU_ECB_CODE_MOVES[0][0]
    shadow_code.parent.mkdir(parents=True, exist_ok=True)
    shadow_code.write_text("# shadow\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Mixed EU_ECB state"):
        dry_run.is_eu_ecb_relocated(tmp_path)
    shadow_code.unlink()

    # Incomplete state: missing relocated SPI module fails closed.
    code_dst = tmp_path / jr.EU_ECB_CODE_MOVES[0][1]
    code_dst.unlink()
    with pytest.raises(RuntimeError, match="Incomplete EU_ECB package relocation"):
        dry_run.is_eu_ecb_relocated(tmp_path)


def test_evaluate_post_relocation_results_fails_closed_on_every_defect() -> None:
    ids = ["tests/a.py::test_1", "tests/b.py::test_2"]
    res = {i: _case("passed") for i in ids}
    ok_gate = dry_run.GateResult("check_jurisdiction_registry", 0, 0, "ok")

    assert (
        dry_run.evaluate_post_relocation_results(
            collected=ids,
            results=res,
            gates={"check_jurisdiction_registry": ok_gate},
        ).all_errors()
        == []
    )

    assert dry_run.evaluate_post_relocation_results(
        collected=ids,
        results={
            "tests/a.py::test_1": _case("passed"),
            "tests/b.py::test_2": _case("failure", "boom"),
        },
        gates={"check_jurisdiction_registry": ok_gate},
    ).all_errors()

    assert dry_run.evaluate_post_relocation_results(
        collected=ids,
        results={"tests/a.py::test_1": _case("passed")},
        gates={"check_jurisdiction_registry": ok_gate},
    ).all_errors()

    assert dry_run.evaluate_post_relocation_results(
        collected=ids,
        results=res,
        gates={
            "check_jurisdiction_registry": dry_run.GateResult(
                "check_jurisdiction_registry", 1, 0, "fail"
            )
        },
    ).all_errors()

    assert dry_run.evaluate_post_relocation_results(
        collected=ids,
        results=res,
        gates={"check_jurisdiction_registry": ok_gate},
        missing_artifacts=("missing artifact",),
        shadowed_legacy_files=("shadowed legacy file",),
        probe_error="probe failed",
        unguarded_mutations=("unguarded",),
    ).all_errors()


def test_evaluate_parity_eu_code_moves_allows_exact_delta_and_rejects_wrong_delta() -> (
    None
):
    ids = ["tests/a.py::test_1"]
    res = {"tests/a.py::test_1": _case("passed")}
    u_ib = dry_run.GateResult(
        name="check_import_boundaries",
        rc=0,
        expected_rc=0,
        normalized_output="Forward scan: 205 files in src/gateway/",
    )
    r_ib_exact = dry_run.GateResult(
        name="check_import_boundaries",
        rc=0,
        expected_rc=0,
        normalized_output="Forward scan: 203 files in src/gateway/",
    )
    r_ib_wrong = dry_run.GateResult(
        name="check_import_boundaries",
        rc=0,
        expected_rc=0,
        normalized_output="Forward scan: 202 files in src/gateway/",
    )
    assert (
        dry_run.evaluate_parity_results(
            untouched_collected=ids,
            relocated_collected=ids,
            untouched_results=res,
            relocated_results=res,
            untouched_gates={"check_import_boundaries": u_ib},
            relocated_gates={"check_import_boundaries": r_ib_exact},
            relocated_code_moves=2,
        ).all_errors()
        == []
    )
    # Without relocated_code_moves or with wrong delta (-3 instead of -2), fail closed.
    assert dry_run.evaluate_parity_results(
        untouched_collected=ids,
        relocated_collected=ids,
        untouched_results=res,
        relocated_results=res,
        untouched_gates={"check_import_boundaries": u_ib},
        relocated_gates={"check_import_boundaries": r_ib_exact},
        relocated_code_moves=0,
    ).all_errors()
    assert dry_run.evaluate_parity_results(
        untouched_collected=ids,
        relocated_collected=ids,
        untouched_results=res,
        relocated_results=res,
        untouched_gates={"check_import_boundaries": u_ib},
        relocated_gates={"check_import_boundaries": r_ib_wrong},
        relocated_code_moves=2,
    ).all_errors()


def test_verify_post_relocation_mutations_credits_gate_only_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A mutation caught solely by a CLI gate (with pytest green) must pass."""
    relocated = tmp_path / "relocated"
    target_rel = "pkg/data/ssp.yaml"
    (relocated / "pkg" / "data").mkdir(parents=True)
    (relocated / target_rel).write_text("control-id: sa-11\n", encoding="utf-8")
    (relocated / "config").mkdir()
    (relocated / "config" / "jurisdictions.json").write_text("{}", encoding="utf-8")

    fake_artifact = jr.Artifact("fake_ssp", "compliance/ssp.yaml", target_rel)
    fake_mutation = jr.Mutation(
        artifact_key="fake_ssp",
        title="Fake SSP mutation",
        pattern=r"control-id: sa-11\n",
        replacement="control-id: sa-999\n",
        intended_check="fake gate",
        rationale="verify gate-only post-relocation detection",
    )
    fake_gate = jr.GateSpec(
        name="fake_ssp_gate",
        args=("scripts/fake.py",),
        provenance="test",
    )
    fake_detectors = {"fake_ssp": (("tests/a.py::test_1",), ("fake_ssp_gate",))}
    monkeypatch.setitem(dry_run.GATE_BY_NAME, "fake_ssp_gate", fake_gate)
    monkeypatch.setattr(
        dry_run,
        "_region_relocation_ops",
        lambda _region: dry_run.RegionRelocationOps(
            is_relocated=lambda _t: True,
            relocate=lambda _t: None,
            refresh=lambda _t: None,
            shadowed=lambda _t: [],
            detectors_map=fake_detectors,
            mutations_by_key={"fake_ssp": fake_mutation},
            artifacts_by_key={"fake_ssp": fake_artifact},
            threshold_logical="pkg/data/thr.json",
        ),
    )
    monkeypatch.setattr(
        dry_run,
        "_run_serial_nodeids",
        lambda *args, **kwargs: {"tests/a.py::test_1": _case("passed")},
    )

    gate_mut_rc = 1

    def fake_run_gate(
        _tree: Path, _workdir: Path, _env: object, spec: jr.GateSpec
    ) -> dry_run.GateResult:
        return dry_run.GateResult(spec.name, gate_mut_rc, spec.expected_rc, "out")

    monkeypatch.setattr(dry_run, "_run_gate", fake_run_gate)

    r_gates = {"fake_ssp_gate": dry_run.GateResult("fake_ssp_gate", 0, 0, "ok")}

    # Gate-only failure (pytest stays passed) must count as detected.
    assert (
        dry_run._verify_post_relocation_mutations(
            relocated=relocated,
            workdir=tmp_path / "work",
            r_env={},
            r_collected=["tests/a.py::test_1"],
            r_base_all={"tests/a.py::test_1": _case("passed")},
            r_gates=r_gates,
            logs_dir=tmp_path / "logs",
            region="US_FED",
        )
        == []
    )

    # Nominated gate returning rc=0 must fail strictly even if pytest catches it.
    gate_mut_rc = 0
    monkeypatch.setattr(
        dry_run,
        "_run_serial_nodeids",
        lambda *args, **kwargs: {"tests/a.py::test_1": _case("failure")},
    )
    errors = dry_run._verify_post_relocation_mutations(
        relocated=relocated,
        workdir=tmp_path / "work",
        r_env={},
        r_collected=["tests/a.py::test_1"],
        r_base_all={"tests/a.py::test_1": _case("passed")},
        r_gates=r_gates,
        logs_dir=tmp_path / "logs",
        region="US_FED",
    )
    assert errors == [
        "Mutation 'fake_ssp' nominated gate 'fake_ssp_gate' failed to detect in relocated tree"
    ]

    # When both pytest and the empty/nominated gate set stay green, flag 0 detectors.
    monkeypatch.setattr(
        dry_run,
        "_run_serial_nodeids",
        lambda *args, **kwargs: {"tests/a.py::test_1": _case("passed")},
    )
    errors_both = dry_run._verify_post_relocation_mutations(
        relocated=relocated,
        workdir=tmp_path / "work",
        r_env={},
        r_collected=["tests/a.py::test_1"],
        r_base_all={"tests/a.py::test_1": _case("passed")},
        r_gates=r_gates,
        logs_dir=tmp_path / "logs",
        region="US_FED",
    )
    assert errors_both == [
        "Mutation 'fake_ssp' nominated gate 'fake_ssp_gate' failed to detect in relocated tree",
        "Mutation 'fake_ssp' fired 0 detectors in relocated tree",
    ]


def test_verify_post_relocation_mutations_precomputes_extra_gate_baseline_before_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Extra gates not in ``r_gates`` must run on the unmutated tree before mutation."""
    relocated = tmp_path / "relocated"
    payload = relocated / "pkg" / "data" / "profile.yaml"
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_text('version: "1.0"\n', encoding="utf-8")
    (relocated / "config").mkdir(parents=True, exist_ok=True)
    (relocated / "config" / "jurisdictions.json").write_text("{}", encoding="utf-8")

    fake_artifact = jr.Artifact(
        key="fake_profile",
        legacy="compliance/oscal/profile.yaml",
        relocated="pkg/data/profile.yaml",
    )
    fake_mutation = jr.Mutation(
        artifact_key="fake_profile",
        title="duplicate key",
        pattern=r'version: "1\.0"\n',
        replacement='version: "1.0"\nversion: "2.0"\n',
        intended_check="extra scoped gate",
        rationale="ensure baseline runs before disk mutation",
    )
    fake_gate = jr.GateSpec(
        name="fake_scoped_profile_gate",
        args=("scripts/fake_scoped.py",),
        provenance="test",
    )
    monkeypatch.setitem(dry_run.GATE_BY_NAME, "fake_scoped_profile_gate", fake_gate)
    monkeypatch.setattr(
        dry_run,
        "_region_relocation_ops",
        lambda _region: dry_run.RegionRelocationOps(
            is_relocated=lambda _t: True,
            relocate=lambda _t: None,
            refresh=lambda _t: None,
            shadowed=lambda _t: [],
            detectors_map={"fake_profile": ((), ("fake_scoped_profile_gate",))},
            mutations_by_key={"fake_profile": fake_mutation},
            artifacts_by_key={"fake_profile": fake_artifact},
            threshold_logical="pkg/data/thr.json",
        ),
    )
    monkeypatch.setattr(dry_run, "_run_serial_nodeids", lambda *args, **kwargs: {})

    observed_contents: list[str] = []

    def disk_reading_gate(
        tree: Path, _workdir: Path, _env: object, spec: jr.GateSpec
    ) -> dry_run.GateResult:
        text = (tree / "pkg" / "data" / "profile.yaml").read_text(encoding="utf-8")
        observed_contents.append(text)
        rc = 0 if 'version: "2.0"' not in text else 1
        return dry_run.GateResult(spec.name, rc, spec.expected_rc, "out")

    monkeypatch.setattr(dry_run, "_run_gate", disk_reading_gate)

    errors = dry_run._verify_post_relocation_mutations(
        relocated=relocated,
        workdir=tmp_path / "work",
        r_env={},
        r_collected=[],
        r_base_all={},
        r_gates={},
        logs_dir=tmp_path / "logs",
        region="APAC_MAS",
    )
    assert errors == []
    assert len(observed_contents) == 2
    assert 'version: "2.0"' not in observed_contents[0]
    assert 'version: "2.0"' in observed_contents[1]


def test_evaluate_extension_results_single_suite_mode() -> None:
    """Single-suite extension evaluation catches pre-existing failures without running ext_base."""
    base_ids = [
        "tests/a.py::test_pass",
        "tests/a.py::test_pre_skip",
    ]
    ext_ids = [*base_ids, "tests/a.py::test_pass[ZZ_SYNTH]"]
    ok_gate = dry_run.GateResult("check_jurisdiction_registry", 0, 0, "ok")

    # Passes when pre-existing pass/skip and ZZ_SYNTH passes (including serial recovery).
    assert (
        dry_run.evaluate_extension_results(
            baseline_collected=base_ids,
            extension_collected=ext_ids,
            extension_results={
                base_ids[0]: _case("passed"),
                base_ids[1]: _case("skipped", "offline"),
                ext_ids[2]: _case("failure", "xdist flake"),
            },
            serial_extension={ext_ids[2]: _case("passed")},
            extension_gates={"check_jurisdiction_registry": ok_gate},
            full_extension_suite=True,
        ).all_errors()
        == []
    )

    # Fails if a pre-existing test fails or goes unreported on full extension suite.
    pre_fail = dry_run.evaluate_extension_results(
        baseline_collected=base_ids,
        extension_collected=ext_ids,
        extension_results={
            base_ids[0]: _case("failure", "broken by ZZ_SYNTH"),
            ext_ids[2]: _case("passed"),
        },
        extension_gates={"check_jurisdiction_registry": ok_gate},
        full_extension_suite=True,
    ).all_errors()
    assert len(pre_fail) == 1
    assert "tests/a.py::test_pass" in pre_fail[0]
    assert "tests/a.py::test_pre_skip" in pre_fail[0]

    # Added ZZ_SYNTH skip fails even under --skip-suite (full_extension_suite=False).
    skip_added = dry_run.evaluate_extension_results(
        baseline_collected=base_ids,
        extension_collected=ext_ids,
        extension_results={ext_ids[2]: _case("skipped", "masked")},
        extension_gates={"check_jurisdiction_registry": ok_gate},
        full_extension_suite=False,
    ).all_errors()
    assert any("fixture test(s) skipped" in err for err in skip_added)


def test_run_integrity_leg_runs_only_nominated_gates_and_targets_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Integrity leg skips full-suite/42-gate sweeps and fails closed on invalid inputs."""
    # Rejects --untouched-rev
    bad_args = dry_run.parse_args(
        ["--leg", "integrity", "--region", "APAC_MAS", "--untouched-rev", "abc1234"]
    )
    errs = dry_run.run_integrity_leg(bad_args, tmp_path / "work_rev")
    assert errs and "--untouched-rev" in errs[0]

    fake_artifact = jr.Artifact(
        key="fake_art",
        legacy="config/thresholds/APAC_MAS_BASELINE.json",
        relocated="pkg/data/thr.json",
    )
    fake_mutation = jr.Mutation(
        artifact_key="fake_art",
        title="fake",
        pattern=r"clean",
        replacement="mutated",
        intended_check="fake",
        rationale="test integrity slim path",
    )
    fake_gate = jr.GateSpec("fake_nominated_gate", ("scripts/fake.py",), "test")
    monkeypatch.setitem(dry_run.GATE_BY_NAME, "fake_nominated_gate", fake_gate)

    is_pkg = False
    monkeypatch.setattr(
        dry_run,
        "_region_relocation_ops",
        lambda _region: dry_run.RegionRelocationOps(
            is_relocated=lambda _t: is_pkg,
            relocate=lambda _t: None,
            refresh=lambda _t: None,
            shadowed=lambda _t: [],
            detectors_map={
                "fake_art": (
                    ("tests/fake_mod.py::test_case",),
                    ("fake_nominated_gate",),
                )
            },
            mutations_by_key={"fake_art": fake_mutation},
            artifacts_by_key={"fake_art": fake_artifact},
            threshold_logical=fake_artifact.legacy,
        ),
    )

    def fake_clone(*, dest: Path, **_kwargs: object) -> None:
        (dest / "pkg" / "data").mkdir(parents=True, exist_ok=True)
        (dest / "pkg" / "data" / "thr.json").write_text("clean", encoding="utf-8")
        (dest / "config").mkdir(parents=True, exist_ok=True)
        (dest / "config" / "jurisdictions.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(dry_run, "clone_tree", fake_clone)
    monkeypatch.setattr(dry_run, "setup_venv", lambda *args, **kwargs: Path("py"))
    monkeypatch.setattr(dry_run, "_tree_env", lambda *args, **kwargs: {"FAKE": "1"})
    monkeypatch.setattr(
        dry_run, "_check_relocated_logical_artifacts", lambda *args, **kwargs: []
    )
    monkeypatch.setattr(dry_run, "_run_probe", lambda *args, **kwargs: "ok")

    # Rejects in_tree (not packaged) region
    args = dry_run.parse_args(["--leg", "integrity", "--region", "APAC_MAS"])
    not_pkg_errs = dry_run.run_integrity_leg(args, tmp_path / "work_intree")
    assert not_pkg_errs and "origin != 'package'" in not_pkg_errs[0]

    # Packaged region: ensure full suite never runs and only nominated gate + target execute.
    is_pkg = True

    def forbid_full_suite(
        *_args: object, **_kwargs: object
    ) -> dict[str, jr.CaseResult]:
        raise AssertionError("_run_pytest_with_recovery must not run in integrity leg")

    monkeypatch.setattr(dry_run, "_run_pytest_with_recovery", forbid_full_suite)

    gates_run: list[str] = []

    def fake_gate(
        tree: Path, _workdir: Path, _env: object, spec: jr.GateSpec
    ) -> dry_run.GateResult:
        gates_run.append(spec.name)
        text = (tree / "pkg" / "data" / "thr.json").read_text(encoding="utf-8")
        rc = 0 if "mutated" not in text else 1
        return dry_run.GateResult(spec.name, rc, spec.expected_rc, "out")

    monkeypatch.setattr(dry_run, "_run_gate", fake_gate)
    monkeypatch.setattr(
        dry_run,
        "_collect_nodeids",
        lambda *args, **kwargs: [
            "tests/fake_mod.py::test_case",
            "tests/other.py::test_unrelated",
        ],
    )

    serial_calls: list[list[str]] = []

    def fake_serial(
        tree: Path,
        _env: object,
        targets: list[str] | tuple[str, ...],
        **_kwargs: object,
    ) -> dict[str, jr.CaseResult]:
        serial_calls.append(list(targets))
        text = (tree / "pkg" / "data" / "thr.json").read_text(encoding="utf-8")
        outcome = "passed" if "mutated" not in text else "failure"
        return {"tests/fake_mod.py::test_case": _case(outcome)}

    monkeypatch.setattr(dry_run, "_run_serial_nodeids", fake_serial)

    ok_errs = dry_run.run_integrity_leg(args, tmp_path / "work_ok")
    assert ok_errs == []
    assert gates_run == ["fake_nominated_gate", "fake_nominated_gate"]
    assert serial_calls == [
        ["tests/fake_mod.py::test_case"],
        ["tests/fake_mod.py::test_case"],
    ]

    # Fails closed if nominated target matches 0 collected tests.
    monkeypatch.setattr(
        dry_run,
        "_collect_nodeids",
        lambda *args, **kwargs: ["tests/other.py::test_unrelated"],
    )
    missing_errs = dry_run.run_integrity_leg(args, tmp_path / "work_missing")
    assert missing_errs and "matched 0 collected tests" in missing_errs[0]


def test_verify_mutations_dual_tree_parity_and_baseline_ordering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dual-tree ``_verify_mutations`` precomputes uncached gates before planting and catches lost/unguarded defects."""
    untouched = tmp_path / "untouched"
    relocated = tmp_path / "relocated"
    u_payload = untouched / "legacy" / "thr.json"
    r_payload = relocated / "pkg" / "data" / "thr.json"
    u_payload.parent.mkdir(parents=True, exist_ok=True)
    r_payload.parent.mkdir(parents=True, exist_ok=True)
    u_payload.write_text("clean", encoding="utf-8")
    r_payload.write_text("clean", encoding="utf-8")
    (untouched / "config").mkdir(parents=True, exist_ok=True)
    (relocated / "config").mkdir(parents=True, exist_ok=True)
    (untouched / "config" / "jurisdictions.json").write_text("{}", encoding="utf-8")
    (relocated / "config" / "jurisdictions.json").write_text("{}", encoding="utf-8")

    fake_artifact = jr.Artifact(
        key="fake_dual",
        legacy="legacy/thr.json",
        relocated="pkg/data/thr.json",
    )
    fake_mutation = jr.Mutation(
        artifact_key="fake_dual",
        title="fake dual mutation",
        pattern=r"clean",
        replacement="mutated",
        intended_check="dual tree test",
        rationale="keep --untouched-rev _verify_mutations exercised in unit tests",
    )
    fake_gate = jr.GateSpec("fake_dual_gate", ("scripts/fake_dual.py",), "test")
    monkeypatch.setitem(dry_run.GATE_BY_NAME, "fake_dual_gate", fake_gate)
    monkeypatch.setattr(
        dry_run,
        "_region_relocation_ops",
        lambda _region: dry_run.RegionRelocationOps(
            is_relocated=lambda tree: tree == relocated,
            relocate=lambda _t: None,
            refresh=lambda _t: None,
            shadowed=lambda _t: [],
            detectors_map={
                "fake_dual": (
                    ("tests/a.py::test_dual",),
                    ("fake_dual_gate",),
                )
            },
            mutations_by_key={"fake_dual": fake_mutation},
            artifacts_by_key={"fake_dual": fake_artifact},
            threshold_logical=fake_artifact.legacy,
        ),
    )

    u_gate_mut_rc = 1
    r_gate_mut_rc = 1
    observed_gate_texts: list[tuple[str, str]] = []

    def fake_gate(
        tree: Path, _workdir: Path, _env: object, spec: jr.GateSpec
    ) -> dry_run.GateResult:
        text = (
            u_payload.read_text(encoding="utf-8")
            if tree == untouched
            else r_payload.read_text(encoding="utf-8")
        )
        observed_gate_texts.append((tree.name, text))
        if "mutated" not in text:
            return dry_run.GateResult(spec.name, 0, spec.expected_rc, "ok")
        rc = u_gate_mut_rc if tree == untouched else r_gate_mut_rc
        return dry_run.GateResult(spec.name, rc, spec.expected_rc, "out")

    r_test_mut_outcome = "failure"

    def fake_serial(
        tree: Path, *_args: object, **_kwargs: object
    ) -> dict[str, jr.CaseResult]:
        text = (
            u_payload.read_text(encoding="utf-8")
            if tree == untouched
            else r_payload.read_text(encoding="utf-8")
        )
        if "mutated" not in text:
            return {"tests/a.py::test_dual": _case("passed")}
        outcome = "failure" if tree == untouched else r_test_mut_outcome
        return {"tests/a.py::test_dual": _case(outcome)}

    monkeypatch.setattr(dry_run, "_run_gate", fake_gate)
    monkeypatch.setattr(dry_run, "_run_serial_nodeids", fake_serial)

    nodeids = ["tests/a.py::test_dual"]
    base_res = {"tests/a.py::test_dual": _case("passed")}

    # 1. Happy path: uncached gate baselines run before disk mutation; both trees detect cleanly.
    lost, unguarded = dry_run._verify_mutations(
        untouched=untouched,
        relocated=relocated,
        workdir=tmp_path / "work_ok",
        u_env={},
        r_env={},
        u_collected=nodeids,
        r_collected=nodeids,
        u_results=base_res,
        r_results=base_res,
        u_gates={},
        r_gates={},
        logs_dir=tmp_path / "logs",
        region="US_FED",
    )
    assert lost == []
    assert unguarded == []
    assert ("untouched", "clean") in observed_gate_texts
    assert ("relocated", "clean") in observed_gate_texts
    assert ("untouched", "mutated") in observed_gate_texts
    assert ("relocated", "mutated") in observed_gate_texts

    # 2. Lost gate detection in relocated tree surfaces in `lost`.
    r_gate_mut_rc = 0
    lost_gate, unguarded_gate = dry_run._verify_mutations(
        untouched=untouched,
        relocated=relocated,
        workdir=tmp_path / "work_lost",
        u_env={},
        r_env={},
        u_collected=nodeids,
        r_collected=nodeids,
        u_results=base_res,
        r_results=base_res,
        u_gates={},
        r_gates={},
        logs_dir=tmp_path / "logs",
        region="US_FED",
    )
    assert unguarded_gate == []
    assert lost_gate == [
        f"Mutation 'fake_dual' gate detector {jr.LOST_PASSING}: fake_dual_gate"
    ]

    # 3. Nominated gate failing in untouched tree flags `unguarded` even when pytest passes/detects.
    u_gate_mut_rc = 0
    r_gate_mut_rc = 0
    _, unguarded_u = dry_run._verify_mutations(
        untouched=untouched,
        relocated=relocated,
        workdir=tmp_path / "work_unguarded",
        u_env={},
        r_env={},
        u_collected=nodeids,
        r_collected=nodeids,
        u_results=base_res,
        r_results=base_res,
        u_gates={},
        r_gates={},
        logs_dir=tmp_path / "logs",
        region="US_FED",
    )
    assert unguarded_u == [
        "Mutation 'fake_dual' nominated gate 'fake_dual_gate' failed to detect in untouched tree"
    ]
