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

"""The pre-push hook that ``scripts/setup_git_hooks.sh`` installs.

Every test pushes from a scratch clone to a local bare repository, so git
itself runs the installed hook and hands it the refs being pushed on stdin.
The hook must judge those refs, never the checked-out branch: a tag push from
``main`` passes, and a push to ``main`` from any branch is refused.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.local]

INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "setup_git_hooks.sh"
PROTECTED_REFUSAL = "Direct push to 'main' is not allowed"


def _name_refusal(branch: str) -> str:
    return f"Branch name '{branch}' does not follow the project's naming convention"


@dataclass(frozen=True)
class Clone:
    """A scratch clone with the hooks installed and a bare ``origin``."""

    work: Path
    env: dict[str, str]

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=self.work,
            env=self.env,
            capture_output=True,
            text=True,
            check=check,
        )

    def push(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.git("push", "origin", *args, check=False)

    def remote_refs(self) -> set[str]:
        listing = self.git("ls-remote", "origin").stdout
        return {line.split("\t", 1)[1] for line in listing.splitlines()}


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


@pytest.fixture
def clone(tmp_path: Path) -> Clone:
    # Isolate git from the caller's configuration and repository: no global or
    # system config (signing, hooksPath), and no inherited GIT_DIR and the like.
    global_config = tmp_path / "gitconfig"
    global_config.write_text("")
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env.update(
        HOME=str(tmp_path),
        GIT_CONFIG_GLOBAL=str(global_config),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Hook Test",
        GIT_AUTHOR_EMAIL="hook-test@example.com",
        GIT_COMMITTER_NAME="Hook Test",
        GIT_COMMITTER_EMAIL="hook-test@example.com",
    )
    remote, work = tmp_path / "remote.git", tmp_path / "work"
    for args in (
        ["init", "--quiet", "--bare", "-b", "main", str(remote)],
        ["init", "--quiet", "-b", "main", str(work)],
    ):
        subprocess.run(["git", *args], env=env, check=True, capture_output=True)

    repo = Clone(work=work, env=env)
    repo.git("commit", "--quiet", "--allow-empty", "-m", "chore: initial commit")
    repo.git("tag", "-a", "v1.0.0", "-m", "release: v1.0.0")
    repo.git("remote", "add", "origin", str(remote))
    subprocess.run(
        ["bash", str(INSTALLER)],
        cwd=work,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert os.access(work / ".git" / "hooks" / "pre-commit", os.X_OK)
    assert os.access(work / ".git" / "hooks" / "commit-msg", os.X_OK)
    assert os.access(work / ".git" / "hooks" / "pre-push", os.X_OK)
    return repo


def test_tag_push_from_main_is_allowed(clone: Clone) -> None:
    assert clone.git("branch", "--show-current").stdout.strip() == "main"

    result = clone.push("v1.0.0")

    assert result.returncode == 0, _output(result)
    assert "refs/tags/v1.0.0" in clone.remote_refs()


def test_branch_push_from_main_checkout_is_allowed(clone: Clone) -> None:
    clone.git("branch", "feat/ref-checks")

    result = clone.push("feat/ref-checks")

    assert result.returncode == 0, _output(result)
    assert "refs/heads/feat/ref-checks" in clone.remote_refs()


def test_push_to_main_is_refused(clone: Clone) -> None:
    result = clone.push("main")

    assert result.returncode != 0
    assert PROTECTED_REFUSAL in _output(result)
    assert "refs/heads/main" not in clone.remote_refs()


def test_push_to_main_from_a_feature_branch_is_refused(clone: Clone) -> None:
    clone.git("switch", "--quiet", "-c", "feat/elsewhere")

    result = clone.push("HEAD:main")

    assert result.returncode != 0
    assert PROTECTED_REFUSAL in _output(result)
    assert "refs/heads/main" not in clone.remote_refs()


def test_one_refused_ref_refuses_the_whole_push(clone: Clone) -> None:
    result = clone.push("v1.0.0", "main")

    assert result.returncode != 0
    assert PROTECTED_REFUSAL in _output(result)
    assert clone.remote_refs() == set()


@pytest.mark.parametrize("branch", ["Bad_Name", "rc-v3.4.0", "feature/no-type-prefix"])
def test_remote_branch_name_outside_the_convention_is_refused(
    clone: Clone, branch: str
) -> None:
    clone.git("switch", "--quiet", "-c", "feat/valid-local-name")

    result = clone.push(f"HEAD:refs/heads/{branch}")

    assert result.returncode != 0
    assert _name_refusal(branch) in _output(result)
    assert f"refs/heads/{branch}" not in clone.remote_refs()


def test_name_check_reads_the_remote_name_not_the_local_one(clone: Clone) -> None:
    clone.git("switch", "--quiet", "-c", "Local_Only_Name")

    result = clone.push("HEAD:refs/heads/fix/valid-remote-name")

    assert result.returncode == 0, _output(result)
    assert "refs/heads/fix/valid-remote-name" in clone.remote_refs()


def test_deleting_a_branch_skips_the_name_check(clone: Clone) -> None:
    clone.git(
        "push", "--quiet", "--no-verify", "origin", "HEAD:refs/heads/legacy_branch"
    )

    result = clone.push("--delete", "legacy_branch")

    assert result.returncode == 0, _output(result)
    assert "refs/heads/legacy_branch" not in clone.remote_refs()


def test_deleting_main_from_a_feature_branch_is_refused(clone: Clone) -> None:
    clone.git("push", "--quiet", "--no-verify", "origin", "main")
    clone.git("switch", "--quiet", "-c", "chore/cleanup")

    result = clone.push("--delete", "main")

    assert result.returncode != 0
    assert PROTECTED_REFUSAL in _output(result)
    assert "refs/heads/main" in clone.remote_refs()


def test_chained_wrapper_hooks_are_preserved(clone: Clone) -> None:
    hooks_dir = clone.work / ".git" / "hooks"
    wrapper_body = (
        "#!/bin/sh\n"
        'orig="$(dirname "$0")/pre-commit.chained"\n'
        'if [ -x "$orig" ]; then exec "$orig" "$@"; fi\n'
        "exit 0\n"
    )
    wrapper_path = hooks_dir / "pre-commit"
    wrapper_path.write_text(wrapper_body, encoding="utf-8")
    wrapper_path.chmod(0o755)

    subprocess.run(
        ["bash", str(INSTALLER)],
        cwd=clone.work,
        env=clone.env,
        check=True,
        capture_output=True,
        text=True,
    )

    assert wrapper_path.read_text(encoding="utf-8") == wrapper_body
    chained = hooks_dir / "pre-commit.chained"
    assert chained.is_file()
    assert os.access(chained, os.X_OK)


def test_installer_succeeds_from_linked_worktree(clone: Clone, tmp_path: Path) -> None:
    wt_dir = tmp_path / "linked-wt"
    clone.git("worktree", "add", "-b", "feat/worktree-hooks", str(wt_dir))

    result = subprocess.run(
        ["bash", str(INSTALLER)],
        cwd=wt_dir,
        env=clone.env,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, _output(result)
    assert os.access(clone.work / ".git" / "hooks" / "pre-commit", os.X_OK)


def test_pre_commit_hook_rejects_unlicensed_source_file(clone: Clone) -> None:
    import sys

    venv_bin = clone.work / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(sys.executable)
    for tool in ("ruff", "mypy"):
        shim = venv_bin / tool
        shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        shim.chmod(0o755)

    scripts_dir = clone.work / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "check_import_boundaries.py").write_text(
        "raise SystemExit(0)\n", encoding="utf-8"
    )

    src_dir = clone.work / "src"
    src_dir.mkdir()
    unlicensed = src_dir / "sample.py"
    unlicensed.write_text("VALUE = 1\n", encoding="utf-8")

    clone.git("add", "scripts/check_import_boundaries.py", "src/sample.py")
    rejected = clone.git("commit", "-m", "feat: plant unlicensed file", check=False)
    assert rejected.returncode != 0
    assert "missing Apache 2.0 license header" in _output(rejected)

    unlicensed.write_text(
        "# Copyright 2026 Google LLC\n# Apache License, Version 2.0\nVALUE = 1\n",
        encoding="utf-8",
    )
    clone.git("add", "src/sample.py")
    accepted = clone.git("commit", "-m", "feat: add licensed file", check=False)
    assert accepted.returncode == 0, _output(accepted)


def test_poam_2026_200_precommit_audit_log_records_fail_and_pass_after_chained_exec(
    clone: Clone,
) -> None:
    import sys

    hooks_dir = clone.work / ".git" / "hooks"
    # Simulate an outer chained wrapper that writes a premature gates=9/9 pass
    # line BEFORE exec'ing pre-commit.chained (POAM-2026-200).
    wrapper_body = (
        "#!/bin/sh\n"
        "set -eu\n"
        'common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || git rev-parse --git-common-dir)"\n'
        'branch="$(git symbolic-ref --short HEAD 2>/dev/null || echo detached)"\n'
        'tree_sha="$(git write-tree 2>/dev/null || echo unknown)"\n'
        'printf \'2026-11-09T00:00:00Z\\tbranch=%s\\ttree=%s\\tgates=9/9\\tleak_guard=pass\\n\' "$branch" "$tree_sha" >> "$common_dir/cage-precommit-audit.log"\n'
        'orig="$(dirname "$0")/pre-commit.chained"\n'
        'if [ -x "$orig" ]; then exec "$orig" "$@"; fi\n'
        "exit 0\n"
    )
    wrapper_path = hooks_dir / "pre-commit"
    wrapper_path.write_text(wrapper_body, encoding="utf-8")
    wrapper_path.chmod(0o755)

    subprocess.run(
        ["bash", str(INSTALLER)],
        cwd=clone.work,
        env=clone.env,
        check=True,
        capture_output=True,
        text=True,
    )

    venv_bin = clone.work / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(sys.executable)
    for tool in ("ruff", "mypy"):
        shim = venv_bin / tool
        shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        shim.chmod(0o755)

    scripts_dir = clone.work / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "check_import_boundaries.py").write_text(
        "raise SystemExit(0)\n", encoding="utf-8"
    )
    src_dir = clone.work / "src"
    src_dir.mkdir()
    sample = src_dir / "sample.py"
    sample.write_text("VALUE = 1\n", encoding="utf-8")

    clone.git("add", "scripts/check_import_boundaries.py", "src/sample.py")
    rejected = clone.git("commit", "-m", "feat: fail license gate", check=False)
    assert rejected.returncode != 0

    audit_log = clone.work / ".git" / "cage-precommit-audit.log"
    lines = audit_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1, lines
    assert "gates=9/9" not in lines[0]
    assert "status=fail" in lines[0]
    assert "exit_code=1" in lines[0]
    assert "gates=4/8" in lines[0]
    assert "failed_gate=license_headers" in lines[0]
    assert "leak_guard=pass" in lines[0]

    sample.write_text(
        "# Copyright 2026 Google LLC\n# Apache License, Version 2.0\nVALUE = 1\n",
        encoding="utf-8",
    )
    clone.git("add", "src/sample.py")
    accepted = clone.git("commit", "-m", "feat: pass all gates", check=False)
    assert accepted.returncode == 0, _output(accepted)

    lines_after = audit_log.read_text(encoding="utf-8").splitlines()
    assert len(lines_after) == 2, lines_after
    assert "gates=9/9" not in lines_after[1]
    assert "status=pass" in lines_after[1]
    assert "exit_code=0" in lines_after[1]
    assert "gates=8/8" in lines_after[1]
    assert "failed_gate=" not in lines_after[1]
    assert "leak_guard=pass" in lines_after[1]


def test_precommit_bounded_pool_surfaces_failing_gate_and_exit_code(
    clone: Clone,
) -> None:
    import sys

    subprocess.run(
        ["bash", str(INSTALLER)],
        cwd=clone.work,
        env=clone.env,
        check=True,
        capture_output=True,
        text=True,
    )

    venv_bin = clone.work / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(sys.executable)
    for tool in ("ruff", "mypy"):
        shim = venv_bin / tool
        shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        shim.chmod(0o755)

    scripts_dir = clone.work / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "check_import_boundaries.py").write_text(
        "raise SystemExit(0)\n", encoding="utf-8"
    )
    failing_script = scripts_dir / "check_domain_literals.py"
    failing_script.write_text(
        'import sys\nsys.stderr.write("domain literal violation\\n")\nraise SystemExit(2)\n',
        encoding="utf-8",
    )

    src_dir = clone.work / "src"
    src_dir.mkdir()
    (src_dir / "sample.py").write_text(
        "# Copyright 2026 Google LLC\n# Apache License, Version 2.0\nVALUE = 1\n",
        encoding="utf-8",
    )

    clone.git(
        "add",
        "scripts/check_import_boundaries.py",
        "scripts/check_domain_literals.py",
        "src/sample.py",
    )
    clone.env["CAGE_PRECOMMIT_WORKERS"] = "2"
    rejected = clone.git(
        "commit",
        "-m",
        "feat: fail domain literals in pool",
        check=False,
    )
    assert rejected.returncode != 0
    combined = _output(rejected)
    assert "check_domain_literals.py" in combined
    assert "domain literal violation" in combined

    audit_log = clone.work / ".git" / "cage-precommit-audit.log"
    fail_lines = audit_log.read_text(encoding="utf-8").splitlines()
    assert len(fail_lines) == 1, fail_lines
    assert "status=fail" in fail_lines[0]
    assert "exit_code=2" in fail_lines[0]
    assert "failed_gate=check_domain_literals.py" in fail_lines[0]
    assert "gates=3/9" in fail_lines[0] or "gates=4/9" in fail_lines[0]

    failing_script.write_text("raise SystemExit(0)\n", encoding="utf-8")
    clone.git("add", "scripts/check_domain_literals.py")
    accepted = clone.git(
        "commit",
        "-m",
        "feat: pass pool after fix",
        check=False,
    )
    assert accepted.returncode == 0, _output(accepted)
    pass_lines = audit_log.read_text(encoding="utf-8").splitlines()
    assert len(pass_lines) == 2, pass_lines
    assert "status=pass" in pass_lines[1]
    assert "exit_code=0" in pass_lines[1]
    assert "gates=9/9" in pass_lines[1]
    assert "failed_gate=" not in pass_lines[1]


def test_dataplane_v2_reconcile_hook_chart_has_kube_system_namespace_guard() -> None:
    template_path = (
        Path(__file__).resolve().parents[1]
        / "infra"
        / "targets"
        / "gcp-gke"
        / "charts"
        / "dataplane-v2-logging"
        / "templates"
        / "reconcile-hook.yaml"
    )
    content = template_path.read_text(encoding="utf-8")
    assert '{{- if ne .Release.Namespace "kube-system" }}' in content
    assert "ValidatingAdmissionPolicy/cage-mesh-proxy-required" in content
    assert "activeDeadlineSeconds: 300" in content


def test_pre_commit_preflight_requires_opa_before_gates_and_surfaces_version_hint(
    clone: Clone, tmp_path: Path
) -> None:
    import sys

    venv_bin = clone.work / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(sys.executable)
    ruff_marker = tmp_path / "ruff_was_invoked"
    (venv_bin / "ruff").write_text(
        f"#!/bin/sh\ntouch {ruff_marker}\nexit 0\n", encoding="utf-8"
    )
    (venv_bin / "ruff").chmod(0o755)
    (venv_bin / "mypy").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (venv_bin / "mypy").chmod(0o755)

    scripts_dir = clone.work / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "check_import_boundaries.py").write_text(
        "raise SystemExit(0)\n", encoding="utf-8"
    )
    (scripts_dir / "check_lula_stub_count.py").write_text(
        "import shutil, sys\n"
        "if shutil.which('opa') is None:\n"
        "    sys.stderr.write('opa missing inside stub check\\n')\n"
        "    raise SystemExit(1)\n",
        encoding="utf-8",
    )

    src_dir = clone.work / "src"
    src_dir.mkdir()
    (src_dir / "sample.py").write_text(
        "# Copyright 2026 Google LLC\n# Apache License, Version 2.0\nVALUE = 1\n",
        encoding="utf-8",
    )
    clone.git(
        "add",
        "scripts/check_import_boundaries.py",
        "scripts/check_lula_stub_count.py",
        "src/sample.py",
    )

    # Strip any host-installed `opa` from PATH while preserving git/coreutils.
    path_parts_without_opa: list[str] = []
    for idx, raw_dir in enumerate(clone.env.get("PATH", "").split(os.pathsep)):
        if not raw_dir:
            continue
        dir_path = Path(raw_dir)
        if dir_path.is_dir() and (dir_path / "opa").exists():
            shadow = tmp_path / f"path_no_opa_{idx}"
            shadow.mkdir()
            for entry in dir_path.iterdir():
                if entry.name != "opa":
                    (shadow / entry.name).symlink_to(entry)
            path_parts_without_opa.append(str(shadow))
        else:
            path_parts_without_opa.append(raw_dir)

    no_opa_env = {**clone.env, "PATH": os.pathsep.join(path_parts_without_opa)}
    rejected = subprocess.run(
        ["git", "commit", "-m", "feat: commit without opa"],
        cwd=clone.work,
        env=no_opa_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert rejected.returncode != 0
    output = _output(rejected)
    assert "required tool 'opa' not found" in output
    assert "Install opa 0.70.0" in output
    assert not ruff_marker.exists(), (
        "resolve_tool opa preflight must fail before ruff/mypy/check_lula_stub_count.py run"
    )

    # Adding opa into .venv/bin passes resolve_tool AND exposes opa on PATH for pool scripts.
    (venv_bin / "opa").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (venv_bin / "opa").chmod(0o755)
    accepted = subprocess.run(
        ["git", "commit", "-m", "feat: commit with opa present"],
        cwd=clone.work,
        env=no_opa_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert accepted.returncode == 0, _output(accepted)
    assert ruff_marker.exists()
