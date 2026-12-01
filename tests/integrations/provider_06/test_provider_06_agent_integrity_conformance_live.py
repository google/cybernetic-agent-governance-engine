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

"""Node.js / ``npm ci`` integration conformance tests for ``provider_06``.

Split out of ``test_provider_06_agent_integrity_conformance.py`` under
POAM-2026-263 because ``ensure_agent_integrity_cli()`` invokes ``npm ci
--ignore-scripts`` (networked install + build into ``third_party/agent-integrity``)
and Node 22+, violating the ``[unit, local]`` no-network/no-live-service
selection contract.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from tests.integrations.provider_06.support.provider_06_agent_integrity_cli import (
    ARTIFACT_PATH,
    copy_fixture_project,
    generate_conformance_artifact,
    load_protected_baseline,
    run_agent_integrity_verify,
)

pytestmark = [pytest.mark.integration]

requires_node = pytest.mark.skipif(
    shutil.which("node") is None,
    reason="Node.js 22+ is required to execute Agent Integrity CLI conformance",
)


def _request(project: Path, name: str) -> dict[str, object]:
    return json.loads((project / name).read_text(encoding="utf-8"))


def _finding_codes(result: object) -> list[str]:
    output = result.stdout  # type: ignore[attr-defined]
    findings = output.get("findings", [])
    return [finding["code"] for finding in findings if isinstance(finding, dict)]


@requires_node
def test_valid_fixture_returns_pass(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    result = run_agent_integrity_verify(
        fixture, _request(fixture.project_root, "request-pass.json")
    )
    assert (result.returncode, result.stdout["status"], _finding_codes(result)) == (
        0,
        "PASS",
        [],
    )


@requires_node
def test_ambiguous_support_returns_review(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    result = run_agent_integrity_verify(
        fixture, _request(fixture.project_root, "request-review.json")
    )
    assert (result.returncode, result.stdout["status"]) == (2, "REVIEW")
    assert _finding_codes(result) == ["claim.support_ambiguous"]


@requires_node
def test_blocked_fixture_returns_blocked(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    result = run_agent_integrity_verify(
        fixture, _request(fixture.project_root, "request-blocked.json")
    )
    assert (result.returncode, result.stdout["status"]) == (3, "BLOCKED")
    assert _finding_codes(result) == ["decision.rejected"]


@requires_node
def test_response_mutation_never_passes(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    request = _request(fixture.project_root, "request-pass.json")
    envelope = request["envelope"]
    assert isinstance(envelope, dict)
    response = envelope["response"]
    assert isinstance(response, dict)
    response["content"] = f"{response['content']} Mutated."
    result = run_agent_integrity_verify(fixture, request)
    assert result.returncode != 0
    assert result.stdout.get("status") != "PASS"


@requires_node
def test_source_mutation_never_passes(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    (fixture.project_root / "docs/source.md").write_text(
        "mutated source bytes\n", encoding="utf-8"
    )
    result = run_agent_integrity_verify(
        fixture, _request(fixture.project_root, "request-pass.json")
    )
    assert result.returncode != 0
    assert result.stdout.get("status") != "PASS"
    assert "source.digest_mismatch" in _finding_codes(result)


@requires_node
def test_missing_source_never_passes(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    (fixture.project_root / "docs/source.md").unlink()
    result = run_agent_integrity_verify(
        fixture, _request(fixture.project_root, "request-pass.json")
    )
    assert result.returncode != 0
    assert result.stdout.get("status") != "PASS"
    assert "source.collection_failed" in _finding_codes(result)


@requires_node
def test_invalid_trusted_config_never_passes(tmp_path: Path) -> None:
    fixture = copy_fixture_project(tmp_path)
    config = json.loads(fixture.trusted_config_path.read_text(encoding="utf-8"))
    config["allowedRoots"] = ["not-docs"]
    fixture.trusted_config_path.write_text(json.dumps(config), encoding="utf-8")
    result = run_agent_integrity_verify(
        fixture, _request(fixture.project_root, "request-pass.json")
    )
    assert result.returncode != 0
    assert result.stdout.get("status") != "PASS"


@requires_node
def test_result_artifact_matches_live_required_scenarios(tmp_path: Path) -> None:
    artifact_path = ARTIFACT_PATH
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    by_name = {scenario["name"]: scenario for scenario in artifact["scenarios"]}

    def observe(name: str, request_name: str, mutate: object | None = None) -> None:
        fixture = copy_fixture_project(tmp_path / name)
        request = _request(fixture.project_root, request_name)
        if callable(mutate):
            mutate(fixture, request)
        result = run_agent_integrity_verify(fixture, request)
        expected = by_name[name]["actual"]
        assert result.returncode == expected["exitCode"]
        assert result.stdout.get("status") == expected["status"]
        assert _finding_codes(result) == expected["findingCodes"]

    observe("valid_fixture", "request-pass.json")
    observe("ambiguous_support", "request-review.json")
    observe("blocked_decision", "request-blocked.json")

    def response_mutation(_fixture: object, request: dict[str, object]) -> None:
        envelope = request["envelope"]
        assert isinstance(envelope, dict)
        response = envelope["response"]
        assert isinstance(response, dict)
        response["content"] = f"{response['content']} Mutated."

    def source_mutation(fixture: object, _request_value: object) -> None:
        project_root = fixture.project_root  # type: ignore[attr-defined]
        (project_root / "docs/source.md").write_text(
            "mutated source bytes\n", encoding="utf-8"
        )

    def missing_source(fixture: object, _request_value: object) -> None:
        project_root = fixture.project_root  # type: ignore[attr-defined]
        (project_root / "docs/source.md").unlink()

    def invalid_config(fixture: object, _request_value: object) -> None:
        config_path = fixture.trusted_config_path  # type: ignore[attr-defined]
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["allowedRoots"] = ["not-docs"]
        config_path.write_text(json.dumps(config), encoding="utf-8")

    observe("response_mutation", "request-pass.json", response_mutation)
    observe("source_mutation", "request-pass.json", source_mutation)
    observe("missing_source", "request-pass.json", missing_source)
    observe("invalid_trusted_config", "request-pass.json", invalid_config)
    assert artifact["requiredScenariosPassed"] == 7
    assert artifact["requiredScenariosTotal"] == 7
    assert artifact["verdict"] == "PASS"


@requires_node
def test_generated_artifact_matches_committed_artifact(tmp_path: Path) -> None:
    generated = generate_conformance_artifact(tmp_path / "generated.json")
    committed_path = ARTIFACT_PATH
    committed = json.loads(committed_path.read_text(encoding="utf-8"))
    assert generated == committed


@requires_node
def test_artifact_provenance_is_complete_and_self_consistent(tmp_path: Path) -> None:
    artifact = generate_conformance_artifact(tmp_path / "generated.json")
    provenance = artifact["provenance"]
    assert provenance["generatorVersion"] == 2
    assert re.fullmatch(r"[0-9a-f]{40}", provenance["cageBase"])
    assert re.fullmatch(r"[0-9a-f]{40}", provenance["agentIntegrityTree"])
    for key in ("agentIntegrityPackageLockSha256", "agentIntegrityCliBuildSha256"):
        assert re.fullmatch(r"[0-9a-f]{64}", provenance[key])
    assert re.fullmatch(r"[0-9a-f]{64}", provenance["protectedBaselineSha256"])
    assert (
        provenance["cageEvidenceBinding"]
        == "pinned-manifest-plus-protected-file-sha256"
    )
    assert provenance["cageBase"] == load_protected_baseline().upstream_base_commit
    assert artifact["protectedFiles"] == load_protected_baseline().protected_files
