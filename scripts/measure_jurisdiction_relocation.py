#!/usr/bin/env python3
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
measure_jurisdiction_relocation.py — blast radius of relocating APAC_MAS artifacts
===================================================================================

Measures what a naive relocation of the eight ``APAC_MAS`` jurisdiction
artifacts (thresholds and compliance baselines, MAS FEAT framework mapping,
OSCAL profile and SSP, three MAS Lula manifests) breaks, and which planted
defects stop being detected once they move. The artifacts are ``git mv``'d,
under their legacy basenames, into the package data directory
``jr.PACKAGE_DATA_DIR``; no code changes.

Steps (each tree is a ``git clone --shared`` of ``--rev`` with its own ``uv``
virtualenv, so every run executes that tree's own ``src/``; the source
checkout is only read):

1. Preflight: ``jq``, ``opa``, ``uv``, ``helm``, ``lula``, ``terraform`` must be on
   ``PATH`` (fails closed, listing what is missing).
2. Build the untouched and relocated trees and their virtualenvs
   (``uv sync --frozen --offline --all-groups --all-extras``).
3. Whole-suite ``--collect-only`` and whole-suite run with ``--junitxml`` per tree.
4. Re-run files whose tests a crashed xdist worker never reported; re-run,
   serially and alone, every test that fails in the untouched tree or whose
   outcome differs, to separate flakes from regressions.
5. Classify each new failure by mechanism and check whether its test file names
   a moved artifact.
6. Run every gate script ``.github/workflows/ci.yml`` invokes (plus the SSP
   exporter checks and the runtime citation probe) in both trees, tracing which
   moved artifacts each Python gate opens.
7. Plant one defect per artifact (``jr.MUTATIONS``) at its legacy path in the
   untouched tree and at its relocated path in the relocated tree, and diff the
   detectors against each tree's own unmutated results (see ``--help``).

Usage::

    export PATH="$HOME/.local/bin:$PATH"   # wherever the required tools live
    uv run python scripts/measure_jurisdiction_relocation.py --rev HEAD

Results land in ``<workdir>/results`` (``results.json``, ``summary.json``,
``summary.md``, ``*.tsv``); raw logs in ``<workdir>/logs``. ``--report-only``
re-derives the comparison from those logs and re-renders the reports.
docs/operations/JURISDICTION_RELOCATION_BASELINE.md records a full run.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.lib import jurisdiction_relocation as jr  # noqa: E402

REQUIRED_TOOLS: tuple[str, ...] = ("jq", "opa", "uv", "helm", "lula", "terraform")
TREE_KINDS: tuple[str, ...] = ("untouched", "relocated")
#: Caller variables that would point a tree's processes at another interpreter or code.
SCRUBBED_ENV: frozenset[str] = frozenset(
    {
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "VIRTUAL_ENV",
        "UV_PROJECT_ENVIRONMENT",
        "CONDA_PREFIX",
    }
)
#: Tests documented as environment-dependent (docs/operations/LOCAL_TEST_BASELINE.md).
KNOWN_FLAKES: tuple[str, ...] = (
    "tests/infrastructure/test_gke_load_test_script.py::"
    "test_hangup_restores_the_original_count",
)
_NODEID_RE = re.compile(r"^[\w./-]+\.py::")
_SUMMARY_RE = re.compile(r"^=*\s*(\d+ (?:failed|passed|errors?|skipped)\b.*?)\s*=*$")
_COLLECTED_RE = re.compile(r"(\d+) tests? collected")

_TRACE_HOOK = '''\
"""Audit-hook tracer loaded by the jurisdiction-relocation harness (gates only)."""
import atexit
import os
import sys

_OUT = os.environ.get("RELOCATION_TRACE_FILE")
_ROOT = os.environ.get("RELOCATION_TRACE_ROOT")
if _OUT and _ROOT:
    _NAMES = frozenset(n for n in os.environ.get("RELOCATION_TRACE_NAMES", "").split(os.pathsep) if n)
    _HITS = set()

    def _audit(event, args):
        if event != "open" or not args or isinstance(args[0], int):
            return
        try:
            path = os.fsdecode(args[0])
        except TypeError:
            return
        if os.path.basename(path) not in _NAMES:
            return
        full = os.path.realpath(os.path.join(os.getcwd(), path))
        if full.startswith(_ROOT + os.sep):
            _HITS.add(full[len(_ROOT) + 1:])

    def _flush():
        if _HITS:
            with open(f"{_OUT}.{os.getpid()}", "a", encoding="utf-8") as fh:
                fh.write("\\n".join(sorted(_HITS)) + "\\n")

    sys.addaudithook(_audit)
    atexit.register(_flush)
'''

_TRACE_STREAM_BUILDER = (
    "import json, pathlib, sys\n"
    "from tests.test_governance_trace_conformance import _event, _executed\n"
    "out = pathlib.Path(sys.argv[1])\n"
    "events = [_event(), {'type': 'OTHER'}, {'event': _executed()}]\n"
    "(out / 'trace_good.jsonl').write_text('\\n'.join(json.dumps(e) for e in events))\n"
    "(out / 'trace_bad.jsonl').write_text(json.dumps(_executed()))\n"
)

T = TypeVar("T")
Results = dict[str, jr.CaseResult]


class HarnessError(RuntimeError):
    """A precondition failed; the measurement would not be trustworthy."""


_RUNNING: set[subprocess.Popen[bytes]] = set()
_RUNNING_LOCK = threading.Lock()


def log(message: str) -> None:
    stamp = datetime.now(UTC).strftime("%H:%M:%S")
    print(f"[{stamp}] {message}", flush=True)


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def run(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    log_path: Path,
    timeout: float,
) -> int:
    """Run ``argv`` in its own process group, logging stdout+stderr to ``log_path``."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as fh:
        proc = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdout=fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        with _RUNNING_LOCK:
            _RUNNING.add(proc)
        try:
            return proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            fh.write(f"\n[harness] killed after a {timeout:.0f}s timeout\n".encode())
            return 124
        finally:
            with _RUNNING_LOCK:
                _RUNNING.discard(proc)


def kill_running() -> None:
    with _RUNNING_LOCK:
        procs = list(_RUNNING)
    for proc in procs:
        _kill_group(proc)


def capture(
    argv: Sequence[str], *, cwd: Path, env: Mapping[str, str] | None = None
) -> str:
    proc = subprocess.run(
        list(argv),
        cwd=cwd,
        env=None if env is None else dict(env),
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    if proc.returncode != 0:
        raise HarnessError(
            f"{' '.join(argv)} failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def parallel(fn: Callable[[str], T], kinds: Sequence[str] = TREE_KINDS) -> dict[str, T]:
    """Run ``fn(kind)`` for every tree concurrently."""
    with ThreadPoolExecutor(max_workers=len(kinds)) as ex:
        futures = {k: ex.submit(fn, k) for k in kinds}
        return {k: f.result() for k, f in futures.items()}


def load_junit(path: Path) -> dict[tuple[str, str], jr.CaseResult]:
    """Parse a pytest junit file (defusedxml); a missing or truncated file yields {}."""
    try:
        from defusedxml import ElementTree
    except ImportError as exc:
        raise HarnessError(
            "defusedxml is required: run this script with `uv run` from a synced checkout"
        ) from exc
    if not path.is_file():
        return {}
    try:
        root = ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError):
        return {}
    out: dict[tuple[str, str], jr.CaseResult] = {}
    for tc in root.iter("testcase"):
        key = (tc.get("classname", ""), tc.get("name", ""))
        result = jr.case_from_children(
            (child.tag, child.get("message") or "", child.text or "") for child in tc
        )
        out[key] = jr.merge_case(out.get(key), result)
    return out


def changed_tests(
    base: Mapping[str, jr.CaseResult], other: Mapping[str, jr.CaseResult]
) -> set[str]:
    """Node IDs whose outcome differs (including tests present in only one run)."""
    out = set()
    for nodeid in set(base) | set(other):
        b = base[nodeid].outcome if nodeid in base else None
        o = other[nodeid].outcome if nodeid in other else None
        if b != o:
            out.add(nodeid)
    return out


def truncate(text: str, limit: int = 1500) -> str:
    return text if len(text) <= limit else text[:limit] + " [...]"


class Harness:
    """Holds the trees, their interpreters and every intermediate result."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.source = Path(args.source).resolve()
        self.workdir = Path(args.workdir).resolve()
        self.trees = {k: self.workdir / "trees" / k for k in TREE_KINDS}
        self.logs = self.workdir / "logs"
        self.out = self.workdir / "results"
        self.hook_dir = self.workdir / "cache" / "trace-hook"
        self.collected: dict[str, list[str]] = {}
        self.collected_set: dict[str, set[str]] = {}
        self.mutating: set[str] = set()
        self.classified: list[jr.ClassifiedFailure] = []
        self.expected_status: dict[str, str] = {}
        self.base_results: dict[str, Results] = {}
        self.base_gates: dict[str, dict[str, jr.GateRun]] = {}
        self.probe: dict[str, dict[str, Any]] = {}
        self.results: dict[str, Any] = {"phases": {}, "warnings": []}

    # -- environment -----------------------------------------------------

    def python(self, kind: str) -> Path:
        return self.trees[kind] / ".venv" / "bin" / "python"

    def env(self, kind: str, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        """The caller's environment, minus interpreter overrides, as ``uv run`` sets it."""
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        venv = self.trees[kind] / ".venv"
        env["VIRTUAL_ENV"] = str(venv)
        env["PATH"] = f"{venv / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["MPLCONFIGDIR"] = str(self.workdir / "cache" / f"mpl-{kind}")
        if extra:
            env.update(extra)
        return env

    def warn(self, message: str) -> None:
        log(f"WARNING: {message}")
        self.results["warnings"].append(message)

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        log(f"== {name}")
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = round(time.monotonic() - start, 1)
            self.results["phases"][name] = elapsed
            log(f"== {name} done in {elapsed:.0f}s")
            self.write_json()

    def write_json(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / "results.json").write_text(
            json.dumps(self.results, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )

    # -- 1. preflight ------------------------------------------------------

    def preflight(self) -> None:
        missing = [
            t for t in (*REQUIRED_TOOLS, "git", "bash") if shutil.which(t) is None
        ]
        if missing:
            raise HarnessError(
                "missing required tools on PATH: "
                + ", ".join(missing)
                + ' (put them on PATH first, e.g. export PATH="$HOME/.local/bin:$PATH")'
            )
        version_cmds = {
            "git": ["git", "--version"],
            "uv": ["uv", "--version"],
            "jq": ["jq", "--version"],
            "opa": ["opa", "version"],
            "helm": ["helm", "version", "--short"],
            "lula": ["lula", "version"],
            "terraform": ["terraform", "version"],
        }
        versions = {}
        env = dict(os.environ, CHECKPOINT_DISABLE="1")
        for tool, argv in version_cmds.items():
            proc = subprocess.run(
                argv,
                cwd=self.workdir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            first = (proc.stdout.strip() or proc.stderr.strip()).splitlines()
            versions[tool] = (
                first[0].strip() if first else f"unknown (rc={proc.returncode})"
            )
        self.results["toolchain"] = versions
        self.results["host"] = {
            "machine": platform.machine(),
            "system": platform.system(),
            "cpu_count": os.cpu_count(),
            "cage_env_vars": sorted(k for k in os.environ if k.startswith("CAGE_")),
        }

    # -- 2. trees and virtualenvs -------------------------------------------

    def make_trees(self) -> None:
        sha = capture(
            ["git", "rev-parse", "--verify", f"{self.args.rev}^{{commit}}"],
            cwd=self.source,
        )
        subject = capture(["git", "log", "-1", "--format=%s", sha], cwd=self.source)
        self.results["revision"] = {
            "rev": self.args.rev,
            "sha": sha,
            "subject": subject,
        }
        for kind, tree in self.trees.items():
            if tree.exists():
                raise HarnessError(f"{tree} already exists; use a fresh --workdir")
            tree.parent.mkdir(parents=True, exist_ok=True)
            capture(
                [
                    "git",
                    "clone",
                    "--quiet",
                    "--shared",
                    "--no-checkout",
                    str(self.source),
                    str(tree),
                ],
                cwd=self.workdir,
            )
            capture(["git", "checkout", "--quiet", "--detach", sha], cwd=tree)
            log(f"{kind}: cloned {sha[:12]}")
        relocated = self.trees["relocated"]
        for artifact in jr.ARTIFACTS:
            if not (relocated / artifact.legacy).is_file():
                raise HarnessError(f"{artifact.legacy} does not exist at {sha[:12]}")
            (relocated / artifact.relocated).parent.mkdir(parents=True, exist_ok=True)
            capture(["git", "mv", artifact.legacy, artifact.relocated], cwd=relocated)
        for kind, tree in self.trees.items():
            self.expected_status[kind] = capture(
                ["git", "status", "--porcelain"], cwd=tree
            )
        renames = [
            ln
            for ln in self.expected_status["relocated"].splitlines()
            if ln.startswith("R")
        ]
        if len(renames) != len(jr.ARTIFACTS) or self.expected_status["untouched"]:
            raise HarnessError(
                "relocated tree must hold exactly the 8 renames; untouched must be clean"
            )
        self.results["artifacts"] = [asdict(a) for a in jr.ARTIFACTS]

    def make_venv(self, kind: str) -> str:
        tree = self.trees[kind]
        argv = ["uv", "sync", "--frozen", "--all-groups", "--all-extras", "--quiet"]
        if not self.args.online:
            argv.append("--offline")
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        rc = run(
            argv,
            cwd=tree,
            env=env,
            log_path=self.logs / f"uv_sync_{kind}.log",
            timeout=3600,
        )
        if rc != 0:
            raise HarnessError(
                f"uv sync failed in the {kind} tree (rc={rc}); see {self.logs}/uv_sync_{kind}.log"
                + (
                    ""
                    if self.args.online
                    else " (offline: is the uv cache populated? try --online)"
                )
            )
        origin = capture(
            [
                str(self.python(kind)),
                "-c",
                "import importlib.util as u; print(u.find_spec('gateway').origin)",
            ],
            cwd=self.workdir,
            env={k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV},
        )
        if jr.relpath_under(origin, tree / "src") is None:
            raise HarnessError(
                f"{kind} venv resolves 'gateway' to {origin}, not {tree}/src"
            )
        return capture([str(self.python(kind)), "--version"], cwd=tree)

    # -- 3. collection and whole-suite runs ----------------------------------

    def suite_args(self) -> list[str]:
        """Whole-suite pytest arguments (pytest.ini testpaths unless --test-paths)."""
        return ["-q", "-n", str(self.args.workers), *self.args.test_paths]

    def pytest(self, kind: str, args: Sequence[str]) -> list[str]:
        return [str(self.python(kind)), "-m", "pytest", "-p", "no:cacheprovider", *args]

    def collect(self, kind: str) -> dict[str, Any]:
        log_path = self.logs / f"collect_{kind}.log"
        rc = run(
            self.pytest(
                kind, ["--collect-only", "-q", "-n", "0", *self.args.test_paths]
            ),
            cwd=self.trees[kind],
            env=self.env(kind),
            log_path=log_path,
            timeout=1800,
        )
        text = log_path.read_text(encoding="utf-8", errors="replace")
        ids = sorted(
            {ln.rstrip("\n") for ln in text.splitlines() if _NODEID_RE.match(ln)}
        )
        self.collected[kind] = ids
        self.collected_set[kind] = set(ids)
        reported = _COLLECTED_RE.search(text)
        errors = [ln for ln in text.splitlines() if ln.startswith("ERROR ")]
        return {
            "rc": rc,
            "ids": len(ids),
            "reported": int(reported.group(1)) if reported else None,
            "files": len({n.split("::", 1)[0] for n in ids}),
            "collection_errors": errors,
        }

    def run_pytest(
        self,
        kind: str,
        tag: str,
        args: Sequence[str],
        timeout: float,
        collected: Sequence[str] | None = None,
    ) -> tuple[Results, dict[str, Any]]:
        junit = self.logs / f"junit_{tag}.xml"
        log_path = self.logs / f"pytest_{tag}.log"
        start = time.monotonic()
        rc = run(
            self.pytest(kind, [*args, "-rfE", f"--junitxml={junit}"]),
            cwd=self.trees[kind],
            env=self.env(kind),
            log_path=log_path,
            timeout=timeout,
        )
        elapsed = round(time.monotonic() - start, 1)
        text = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        summary = next(
            (m.group(1) for ln in reversed(text) if (m := _SUMMARY_RE.match(ln))), ""
        )
        results = jr.results_by_nodeid(
            load_junit(junit), collected or self.collected[kind]
        )
        self.check_status(kind, f"after pytest {tag}")
        return results, {"rc": rc, "elapsed_s": elapsed, "summary": summary}

    def check_status(self, kind: str, when: str) -> None:
        if kind in self.mutating:
            return
        status = capture(["git", "status", "--porcelain"], cwd=self.trees[kind])
        if status != self.expected_status[kind]:
            self.warn(f"{kind} tree changed {when}: {status!r}")

    def run_ids(
        self, kind: str, tag: str, ids: Sequence[str], *, serial: bool
    ) -> Results:
        """Run selected node IDs (only those collected in ``kind``); re-run unreported ones once."""
        wanted = [n for n in ids if n in self.collected_set[kind]]
        if not wanted:
            return {}
        workers = "0" if serial else str(self.args.restricted_workers)
        args = ["-q", "-n", workers, f"--timeout={self.args.rerun_timeout}", *wanted]
        results, _meta = self.run_pytest(
            kind, tag, args, timeout=self.args.suite_timeout, collected=wanted
        )
        missing = jr.unreported(wanted, results)
        if missing and not serial:
            again, _meta = self.run_pytest(
                kind,
                f"{tag}_unreported",
                ["-q", "-n", "0", f"--timeout={self.args.rerun_timeout}", *missing],
                timeout=self.args.suite_timeout,
                collected=missing,
            )
            results.update(again)
        keep = set(wanted)
        return {n: r for n, r in results.items() if n in keep}

    def complete_lost(self, results: dict[str, Results], tag: str) -> dict[str, Any]:
        """Re-run, in every tree, the files a crashed xdist worker left unreported."""
        files = sorted(
            {
                n.split("::", 1)[0]
                for kind in results
                for n in jr.unreported(self.collected[kind], results[kind])
            }
        )
        if not files:
            return {"files": [], "unreported": 0}
        lost = sum(len(jr.unreported(self.collected[k], results[k])) for k in results)
        self.warn(
            f"{tag}: {lost} collected tests unreported in {len(files)} files; re-running those files"
        )

        file_set = set(files)

        def rerun(kind: str) -> Results:
            ids = [n for n in self.collected[kind] if n.split("::", 1)[0] in file_set]
            out, _meta = self.run_pytest(
                kind,
                f"{tag}_{kind}_lost",
                [
                    "-q",
                    "-n",
                    str(self.args.restricted_workers),
                    f"--timeout={self.args.rerun_timeout}",
                    *files,
                ],
                timeout=self.args.suite_timeout,
                collected=ids,
            )
            return out

        reruns = parallel(rerun, tuple(results))
        for kind in results:
            results[kind] = jr.complete_results(
                self.collected[kind], results[kind], reruns[kind], files
            )
        return {"files": files, "unreported": lost}

    # -- 6. gates ------------------------------------------------------------

    def write_trace_hook(self) -> None:
        self.hook_dir.mkdir(parents=True, exist_ok=True)
        (self.hook_dir / "sitecustomize.py").write_text(_TRACE_HOOK, encoding="utf-8")

    def gate_env(
        self, kind: str, trace_file: Path, extra: Sequence[tuple[str, str]]
    ) -> dict[str, str]:
        names = os.pathsep.join(sorted({a.basename for a in jr.ARTIFACTS}))
        env = self.env(
            kind,
            {
                "PYTHONPATH": str(self.hook_dir),
                "RELOCATION_TRACE_FILE": str(trace_file),
                "RELOCATION_TRACE_ROOT": os.path.realpath(self.trees[kind]),
                "RELOCATION_TRACE_NAMES": names,
            },
        )
        env.update(dict(extra))
        return env

    def run_gate(self, kind: str, tag: str, spec: jr.GateSpec) -> jr.GateRun:
        tree = self.trees[kind]
        trace_file = self.logs / f"trace_{tag}" / spec.name
        trace_file.parent.mkdir(parents=True, exist_ok=True)
        if spec.region is not None:
            runner = Path(__file__).resolve().parent / "lib" / "run_exporter_check.sh"
            argv = [
                "bash",
                str(runner),
                str(self.python(kind)),
                spec.region,
                *spec.args,
            ]
        else:
            argv = [
                str(self.python(kind)),
                *(("-m",) if spec.module else ()),
                *spec.args,
            ]
        log_path = self.logs / f"gates_{tag}" / f"{spec.name}.log"
        rc = run(
            argv,
            cwd=tree,
            env=self.gate_env(kind, trace_file, spec.env),
            log_path=log_path,
            timeout=900,
        )
        paths: set[str] = set()
        for part in trace_file.parent.glob(f"{spec.name}.*"):
            paths.update(
                ln for ln in part.read_text(encoding="utf-8").splitlines() if ln
            )
        raw = log_path.read_text(encoding="utf-8", errors="replace")
        raw = raw.replace(os.path.realpath(tree), str(tree))
        output = jr.normalize_output(raw, str(tree), str(self.workdir))
        return jr.GateRun(
            spec.name, rc, output, jr.moved_artifacts_read(paths), spec.expected_rc
        )

    def gate_specs(self, kind: str, tag: str) -> list[jr.GateSpec]:
        """ci.yml gates, exporter checks and the trace-conformance gate on synthetic streams."""
        specs = [*jr.CI_GATES, *jr.EXPORTER_GATES]
        stream_dir = self.logs / f"streams_{tag}"
        stream_dir.mkdir(parents=True, exist_ok=True)
        rc = run(
            [str(self.python(kind)), "-c", _TRACE_STREAM_BUILDER, str(stream_dir)],
            cwd=self.trees[kind],
            env=self.env(kind),
            log_path=stream_dir / "build.log",
            timeout=300,
        )
        if rc == 0:
            for name, expected in (("good", 0), ("bad", 1)):
                specs.append(
                    jr.GateSpec(
                        f"{jr.TRACE_CONFORMANCE_SCRIPT}_{name}_stream",
                        (
                            f"scripts/{jr.TRACE_CONFORMANCE_SCRIPT}.py",
                            str(stream_dir / f"trace_{name}.jsonl"),
                        ),
                        ".github/workflows/ci.yml (synthetic stream; CI uses the compose job's live stream)",
                        expected_rc=expected,
                    )
                )
        else:
            self.warn(
                f"{kind}: could not build synthetic trace streams (rc={rc}); skipping {jr.TRACE_CONFORMANCE_SCRIPT}"
            )
        return specs

    def inline_lula_count(self, kind: str) -> jr.GateRun:
        """ci.yml's inline step: Lula manifests on disk vs unique names in the README."""
        lula = self.trees[kind] / "compliance" / "lula"
        on_disk = sorted(lula.glob("lula-validation-*.yaml"))
        readme = lula / "README.md"
        names = set(
            re.findall(
                r"lula-validation-[a-z0-9_-]*\.yaml", readme.read_text(encoding="utf-8")
            )
        )
        listed = [p.relative_to(self.trees[kind]).as_posix() for p in on_disk]
        rc = 0 if len(on_disk) == len(names) else 1
        return jr.GateRun(
            "ci_inline_lula_readme_count",
            rc,
            f"manifests on disk={len(on_disk)} unique README references={len(names)}",
            jr.moved_artifacts_read(listed),
        )

    def run_probe(self, kind: str, tag: str) -> tuple[jr.GateRun, dict[str, Any]]:
        spec = jr.GateSpec(
            "runtime_citation_probe", ("-c", jr.CITATION_PROBE), "harness"
        )
        gate = self.run_gate(kind, tag, spec)
        parsed: dict[str, Any] = {}
        for line in reversed(gate.output.splitlines()):
            if line.startswith("{"):
                parsed = json.loads(line)
                break
        return gate, parsed

    def run_gates(
        self, kind: str, tag: str, only: set[str] | None = None
    ) -> dict[str, jr.GateRun]:
        specs = [
            s for s in self.gate_specs(kind, tag) if only is None or s.name in only
        ]
        with ThreadPoolExecutor(max_workers=self.args.gate_jobs) as ex:
            runs = list(ex.map(lambda s: self.run_gate(kind, tag, s), specs))
        out = {r.name: r for r in runs}
        if only is None or "ci_inline_lula_readme_count" in only:
            out["ci_inline_lula_readme_count"] = self.inline_lula_count(kind)
        probe, _parsed = self.run_probe(kind, tag)
        out[probe.name] = probe
        self.check_status(kind, f"after gates {tag}")
        return out

    # -- 7. planted defects ----------------------------------------------------

    @contextmanager
    def mutated(self, kind: str, keys: Sequence[str]) -> Iterator[None]:
        tree = self.trees[kind]
        originals: dict[Path, bytes] = {}
        self.mutating.add(kind)
        try:
            for key in keys:
                path = tree / jr.path_for(jr.ARTIFACTS_BY_KEY[key], kind)
                raw = path.read_bytes()
                originals[path] = raw
                path.write_bytes(
                    jr.MUTATIONS_BY_KEY[key].apply(raw.decode("utf-8")).encode("utf-8")
                )
            yield
        finally:
            for path, raw in originals.items():
                path.write_bytes(raw)
            self.mutating.discard(kind)
            status = capture(["git", "status", "--porcelain"], cwd=tree)
            if status != self.expected_status[kind]:
                raise HarnessError(
                    f"{kind} tree did not restore cleanly after mutating {keys}: {status!r}"
                )

    def check_mutations_apply(self) -> None:
        for kind, tree in self.trees.items():
            for mutation in jr.MUTATIONS:
                path = tree / jr.path_for(
                    jr.ARTIFACTS_BY_KEY[mutation.artifact_key], kind
                )
                mutation.apply(path.read_text(encoding="utf-8"))

    def mutation_phase(self) -> None:
        self.check_mutations_apply()
        keys = [m.artifact_key for m in jr.MUTATIONS]
        combined: dict[str, Results] = {}
        combined_gates: dict[str, dict[str, jr.GateRun]] = {}
        meta: dict[str, Any] = {}

        with self.phase("mutations: all defects combined, whole suite + gates"):
            for kind in TREE_KINDS:
                with self.mutated(kind, keys):
                    combined[kind], meta[kind] = self.run_pytest(
                        kind,
                        f"{kind}_mutated_all",
                        self.suite_args(),
                        self.args.suite_timeout,
                    )
                    meta[f"{kind}_lost"] = self.complete_lost(
                        {kind: combined[kind]}, f"{kind}_mutated_all"
                    )
                    combined_gates[kind] = self.run_gates(kind, f"{kind}_mutated_all")
            candidates = changed_tests(
                self.base_results["untouched"], combined["untouched"]
            ) | changed_tests(self.base_results["relocated"], combined["relocated"])
            candidate_gates = {
                name
                for kind in TREE_KINDS
                for name, run_ in combined_gates[kind].items()
                if name in self.base_gates[kind]
                and (
                    run_.rc != self.base_gates[kind][name].rc
                    or run_.output != self.base_gates[kind][name].output
                    or run_.moved_reads != self.base_gates[kind][name].moved_reads
                )
            }
            candidate_gates.discard("runtime_citation_probe")
            self.results["mutations_combined"] = {
                "runs": meta,
                "candidate_tests": sorted(candidates),
                "candidate_gates": sorted(candidate_gates),
                "summaries": {
                    k: jr.summarize(v, self.collected[k]) for k, v in combined.items()
                },
            }
            log(f"candidates: {len(candidates)} tests, {len(candidate_gates)} gates")

        with self.phase("mutations: unmutated reference over the candidates"):
            reference = parallel(
                lambda k: self.run_ids(
                    k, f"{k}_reference", sorted(candidates), serial=False
                )
            )

        per_artifact: list[dict[str, Any]] = []
        self.results["mutations"] = per_artifact  # saved after every artifact
        for key in keys:
            with self.phase(f"mutations: {key} alone"):
                per_artifact.append(
                    self.attribute(key, sorted(candidates), candidate_gates, reference)
                )

        if self.args.validate_artifact != "none":
            with self.phase(
                f"mutations: masking check ({self.args.validate_artifact}, whole suite)"
            ):
                try:
                    self.results["masking_check"] = self.masking_check(
                        self.args.validate_artifact, set(candidates), per_artifact
                    )
                except HarnessError:
                    raise
                except Exception as exc:  # the main results stand; record the gap
                    self.results["masking_check"] = {
                        "artifact": self.args.validate_artifact,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    self.warn(f"masking check did not complete: {exc!r}")

    def attribute(
        self,
        key: str,
        candidates: Sequence[str],
        candidate_gates: set[str],
        reference: Mapping[str, Results],
    ) -> dict[str, Any]:
        """One defect alone: candidate tests (confirmed serially) and candidate gates."""
        mutation = jr.MUTATIONS_BY_KEY[key]
        mut_runs: dict[str, Results] = {}
        mut_gates: dict[str, dict[str, jr.GateRun]] = {}
        confirm_mut: dict[str, Results] = {}

        def mutated_runs(kind: str) -> None:
            with self.mutated(kind, [key]):
                mut_runs[kind] = self.run_ids(
                    kind, f"{kind}_{key}", candidates, serial=False
                )
                hits = [
                    n
                    for n, r in mut_runs[kind].items()
                    if r.bad and n in reference[kind] and not reference[kind][n].bad
                ]
                confirm_mut[kind] = self.run_ids(
                    kind, f"{kind}_{key}_confirm", hits, serial=True
                )
                mut_gates[kind] = self.run_gates(
                    kind, f"{kind}_{key}", only=candidate_gates
                )

        parallel(mutated_runs)
        confirm_ref = parallel(
            lambda k: self.run_ids(
                k, f"{k}_{key}_confirm_reference", sorted(confirm_mut[k]), serial=True
            )
        )

        def outcome(kind: str, nodeid: str, mutated: bool) -> str | None:
            if nodeid not in self.collected_set[kind]:
                return None
            confirmed = confirm_mut[kind] if mutated else confirm_ref[kind]
            if nodeid in confirm_mut[kind] and nodeid in confirmed:
                return confirmed[nodeid].outcome
            source = mut_runs[kind] if mutated else reference[kind]
            return source[nodeid].outcome if nodeid in source else None

        tests: list[dict[str, Any]] = []
        for nodeid in candidates:
            u_b, u_m = (
                outcome("untouched", nodeid, False),
                outcome("untouched", nodeid, True),
            )
            r_b, r_m = (
                outcome("relocated", nodeid, False),
                outcome("relocated", nodeid, True),
            )
            category = jr.detector_category(u_b, u_m, r_b, r_m)
            if category:
                tests.append(
                    {
                        "nodeid": nodeid,
                        "untouched": [u_b, u_m],
                        "relocated": [r_b, r_m],
                        "category": category,
                    }
                )
        gates: list[dict[str, Any]] = []
        for name in sorted(candidate_gates):
            u_base, r_base = (
                self.base_gates["untouched"].get(name),
                self.base_gates["relocated"].get(name),
            )
            u_mut, r_mut = (
                mut_gates["untouched"].get(name),
                mut_gates["relocated"].get(name),
            )
            expected = u_base.expected_rc if u_base else 0
            category = jr.detector_category(
                jr.rc_outcome(u_base.rc if u_base else None, expected),
                jr.rc_outcome(u_mut.rc if u_mut else None, expected),
                jr.rc_outcome(r_base.rc if r_base else None, expected),
                jr.rc_outcome(r_mut.rc if r_mut else None, expected),
            )
            if category:
                gates.append(
                    {
                        "gate": name,
                        "untouched_rc": [
                            u_base.rc if u_base else None,
                            u_mut.rc if u_mut else None,
                        ],
                        "relocated_rc": [
                            r_base.rc if r_base else None,
                            r_mut.rc if r_mut else None,
                        ],
                        "category": category,
                    }
                )
        probe = {
            kind: mut_gates[kind]["runtime_citation_probe"].output
            != self.base_gates[kind]["runtime_citation_probe"].output
            for kind in TREE_KINDS
        }
        categories = [t["category"] for t in tests] + [g["category"] for g in gates]
        return {
            "artifact": key,
            "legacy": jr.ARTIFACTS_BY_KEY[key].legacy,
            "relocated": jr.ARTIFACTS_BY_KEY[key].relocated,
            "mutation": mutation.title,
            "intended_check": mutation.intended_check,
            "rationale": mutation.rationale,
            "tests": tests,
            "gates": gates,
            "probe_output_changed": probe,
            "flaky_unconfirmed": {
                kind: sorted(
                    n
                    for n in confirm_mut[kind]
                    if not jr.detects(
                        confirm_ref[kind][n].outcome
                        if n in confirm_ref[kind]
                        else None,
                        confirm_mut[kind][n].outcome,
                    )
                )
                for kind in TREE_KINDS
            },
            "verdict": jr.artifact_verdict(categories),
        }

    def masking_check(
        self, key: str, candidates: set[str], per_artifact: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any]:
        """Whole-suite run with one defect alone: does any detector escape the candidate set?"""
        if key not in jr.MUTATIONS_BY_KEY:
            raise HarnessError(
                f"--validate-artifact {key!r} is not one of {sorted(jr.MUTATIONS_BY_KEY)}"
            )
        with self.mutated("untouched", [key]):
            full, meta = self.run_pytest(
                "untouched",
                f"untouched_{key}_whole_suite",
                self.suite_args(),
                self.args.suite_timeout,
            )
        base = self.base_results["untouched"]
        detectors = {
            n for n, r in full.items() if r.bad and n in base and not base[n].bad
        }
        escapes = sorted(detectors - candidates)
        attributed = next(a for a in per_artifact if a["artifact"] == key)
        attributed_untouched = {
            t["nodeid"]
            for t in attributed["tests"]
            if t["category"] != jr.NEW_IN_RELOCATED
        }
        # Re-run alone, with and without the defect, every whole-suite detector the
        # attribution did not report: escapes reveal masking, the rest are flakes
        # (for example an xdist worker killed by the 120 s per-test timeout).
        unattributed = sorted(detectors - attributed_untouched)
        confirmed: list[str] = []
        if unattributed:
            with self.mutated("untouched", [key]):
                mut = self.run_ids(
                    "untouched",
                    f"untouched_{key}_unattributed",
                    unattributed,
                    serial=True,
                )
            ref = self.run_ids(
                "untouched",
                f"untouched_{key}_unattributed_reference",
                unattributed,
                serial=True,
            )
            confirmed = [
                n
                for n in unattributed
                if jr.detects(
                    ref[n].outcome if n in ref else None,
                    mut[n].outcome if n in mut else None,
                )
            ]
        return {
            "artifact": key,
            "run": meta,
            "whole_suite_detectors": sorted(detectors),
            "escapes_from_candidates": escapes,
            "confirmed_escapes": [n for n in confirmed if n in set(escapes)],
            "attributed_untouched_detectors": sorted(attributed_untouched),
            "whole_suite_minus_attributed": unattributed,
            "unattributed_confirmed": confirmed,
            "attributed_minus_whole_suite": sorted(attributed_untouched - detectors),
        }

    # -- orchestration -----------------------------------------------------

    def run_all(self) -> None:
        started = time.monotonic()
        self.results["started_utc"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.results["args"] = {
            k: v for k, v in vars(self.args).items() if k != "workdir"
        }
        with self.phase("preflight"):
            self.preflight()
        with self.phase("trees"):
            self.make_trees()
        with self.phase("virtualenvs"):
            self.results["python"] = parallel(self.make_venv)
            self.write_trace_hook()
        with self.phase("collect"):
            self.results["collect"] = parallel(self.collect)
        suites: dict[str, Any] = {}
        with self.phase("whole suite"):
            for kind in TREE_KINDS:
                self.base_results[kind], suites[kind] = self.run_pytest(
                    kind,
                    f"{kind}_suite",
                    self.suite_args(),
                    self.args.suite_timeout,
                )
                log(
                    f"{kind}: {suites[kind]['summary']} ({suites[kind]['elapsed_s']:.0f}s)"
                )
            suites["lost"] = self.complete_lost(self.base_results, "suite")
            self.results["suite"] = suites
        with self.phase("serial re-run of differing tests"):
            differing = jr.differing_tests(
                self.base_results["untouched"], self.base_results["relocated"]
            )
            if len(differing) > self.args.serial_max:
                self.warn(
                    f"{len(differing)} differing tests exceed --serial-max; re-running the first {self.args.serial_max}"
                )
                differing = differing[: self.args.serial_max]
            serial = parallel(
                lambda k: self.run_ids(k, f"{k}_serial", differing, serial=True)
            )
        with self.phase("compare and classify"):
            self.compare_and_classify(serial)
        with self.phase("gates"):
            self.check_gate_inventory()
            self.base_gates = parallel(lambda k: self.run_gates(k, f"{k}_base"))
            self.record_gates()
        if not self.args.skip_mutations:
            self.mutation_phase()
        self.results["total_elapsed_s"] = round(time.monotonic() - started, 1)
        self.write_json()
        self.write_reports()
        log(
            f"done in {self.results['total_elapsed_s'] / 60:.1f} min; results in {self.out}"
        )

    def reload_from_logs(self) -> dict[str, Results]:
        """Rebuild collected IDs, base and serial results from a finished run's logs."""
        lost = set(self.results.get("suite", {}).get("lost", {}).get("files", []))
        serial: dict[str, Results] = {}
        for kind in TREE_KINDS:
            text = (self.logs / f"collect_{kind}.log").read_text(
                encoding="utf-8", errors="replace"
            )
            ids = sorted({ln for ln in text.splitlines() if _NODEID_RE.match(ln)})
            self.collected[kind], self.collected_set[kind] = ids, set(ids)
            results = jr.results_by_nodeid(
                load_junit(self.logs / f"junit_{kind}_suite.xml"), ids
            )
            if lost:
                rerun_ids = [n for n in ids if n.split("::", 1)[0] in lost]
                rerun = jr.results_by_nodeid(
                    load_junit(self.logs / f"junit_suite_{kind}_lost.xml"), rerun_ids
                )
                results = jr.complete_results(ids, results, rerun, sorted(lost))
            self.base_results[kind] = results
            serial_junit = self.logs / f"junit_{kind}_serial.xml"
            serial[kind] = (
                jr.results_by_nodeid(load_junit(serial_junit), ids)
                if serial_junit.is_file()
                else {}
            )
        return serial

    def compare_and_classify(self, serial: Mapping[str, Results]) -> None:
        cmp_ = jr.compare(
            self.collected["untouched"],
            self.collected["relocated"],
            self.base_results["untouched"],
            self.base_results["relocated"],
            serial.get("untouched"),
            serial.get("relocated"),
        )
        sources = {}
        for nodeid in cmp_.new_failures:
            file = nodeid.split("::", 1)[0]
            path = self.trees["untouched"] / file
            if file not in sources and path.is_file():
                sources[file] = path.read_text(encoding="utf-8", errors="replace")
        rows = jr.classify_all(cmp_.new_failures, sources)
        self.classified = rows
        files = cmp_.files()
        named = {f for f in files if jr.names_moved_file(sources.get(f, ""))}
        buckets: dict[str, int] = {}
        for row in rows:
            buckets[row.bucket] = buckets.get(row.bucket, 0) + 1
        self.results["comparison"] = {
            "collected": {
                "untouched": cmp_.untouched_collected,
                "relocated": cmp_.relocated_collected,
            },
            "outcomes": {
                k: jr.summarize(v, self.collected[k])
                for k, v in self.base_results.items()
            },
            "effective_outcomes": cmp_.effective,
            "vanished": cmp_.vanished,
            "appeared": cmp_.appeared,
            "new_failures": len(cmp_.new_failures),
            "new_failure_outcomes": {
                "failed": sum(
                    r.outcome == "failure" for r in cmp_.new_failures.values()
                ),
                "errors": sum(r.outcome == "error" for r in cmp_.new_failures.values()),
            },
            "files_with_new_failures": len(files),
            "files_naming_a_moved_file": len(named),
            "per_file": [
                {
                    "file": f,
                    "new_failures": n,
                    "names_moved_file": f in named,
                    "mechanisms": sorted(
                        {r.bucket for r in rows if r.nodeid.split("::", 1)[0] == f}
                    ),
                }
                for f, n in sorted(files.items(), key=lambda kv: (-kv[1], kv[0]))
            ],
            "buckets": dict(sorted(buckets.items(), key=lambda kv: -kv[1])),
            "details": dict(
                sorted(
                    {
                        d: sum(r.detail == d for r in rows)
                        for d in {r.detail for r in rows}
                    }.items(),
                    key=lambda kv: -kv[1],
                )
            ),
            "fixed": cmp_.fixed,
            "newly_skipped": cmp_.newly_skipped,
            "serial": [asdict(s) | {"verdict": s.verdict} for s in cmp_.serial],
            "known_flakes": list(KNOWN_FLAKES),
            "failures": [
                asdict(r)
                | {
                    "bucket": r.bucket,
                    "message": truncate(cmp_.new_failures[r.nodeid].message),
                }
                for r in rows
            ],
        }
        log(
            f"new failures: {len(cmp_.new_failures)} in {len(files)} files; {len(named)} files name a moved file"
        )

    def check_gate_inventory(self) -> None:
        inventory = jr.ci_gate_inventory(
            (self.trees["untouched"] / ".github" / "workflows" / "ci.yml").read_text(
                encoding="utf-8"
            )
        )
        self.results["gate_inventory"] = inventory
        if inventory["not_covered"] and not self.args.allow_gate_drift:
            raise HarnessError(
                f"ci.yml invokes gate scripts this harness does not run: {inventory['not_covered']}"
            )
        if inventory["not_in_ci_yml"]:
            self.warn(f"gates no longer named in ci.yml: {inventory['not_in_ci_yml']}")

    def record_gates(self) -> None:
        inventory = self.results["gate_inventory"]
        rows = []
        for name, u in sorted(self.base_gates["untouched"].items()):
            r = self.base_gates["relocated"].get(name)
            if r is None:
                continue
            rows.append(
                {
                    "gate": name,
                    "rc_untouched": u.rc,
                    "rc_relocated": r.rc,
                    "expected_rc": u.expected_rc,
                    "moved_read_untouched": list(u.moved_reads),
                    "moved_read_relocated": list(r.moved_reads),
                    "output_changed": u.output != r.output,
                    "verdict": jr.gate_verdict(u, r, u.expected_rc),
                }
            )
        for kind in TREE_KINDS:
            text = self.base_gates[kind]["runtime_citation_probe"].output
            line = next(
                (ln for ln in reversed(text.splitlines()) if ln.startswith("{")), "{}"
            )
            self.probe[kind] = json.loads(line)
        self.results["gates"] = {"inventory": inventory, "rows": rows}
        self.results["citation_probe"] = {
            kind: {
                "rc": self.base_gates[kind]["runtime_citation_probe"].rc,
                "values": self.probe[kind],
            }
            for kind in TREE_KINDS
        }

    # -- reports -------------------------------------------------------------

    def write_reports(self) -> None:
        comparison = self.results.get("comparison", {})
        failures = comparison.get("failures", [])
        (self.out / "failures.tsv").write_text(
            jr.tsv(
                [
                    "nodeid",
                    "outcome",
                    "bucket",
                    "mechanism",
                    "detail",
                    "innermost_frame",
                    "file_names_moved_file",
                    "skips_on_legacy_path",
                ],
                (
                    [
                        f["nodeid"],
                        f["outcome"],
                        f["bucket"],
                        f["mechanism"],
                        f["detail"],
                        f["innermost_frame"],
                        f["file_names_moved_file"],
                        f["skips_on_legacy_path"],
                    ]
                    for f in failures
                ),
            ),
            encoding="utf-8",
        )
        gate_rows = self.results.get("gates", {}).get("rows", [])
        (self.out / "gates.tsv").write_text(
            jr.tsv(
                [
                    "gate",
                    "rc_untouched",
                    "rc_relocated",
                    "expected_rc",
                    "moved_read_untouched",
                    "moved_read_relocated",
                    "output_changed",
                    "verdict",
                ],
                (
                    [
                        g["gate"],
                        g["rc_untouched"],
                        g["rc_relocated"],
                        g["expected_rc"],
                        ",".join(g["moved_read_untouched"]),
                        ",".join(g["moved_read_relocated"]),
                        g["output_changed"],
                        g["verdict"],
                    ]
                    for g in gate_rows
                ),
            ),
            encoding="utf-8",
        )
        mutation_rows = []
        for art in self.results.get("mutations", []):
            for t in art["tests"]:
                mutation_rows.append(
                    [
                        art["artifact"],
                        "test",
                        t["nodeid"],
                        t["category"],
                        "/".join(str(x) for x in t["untouched"]),
                        "/".join(str(x) for x in t["relocated"]),
                    ]
                )
            for g in art["gates"]:
                mutation_rows.append(
                    [
                        art["artifact"],
                        "gate",
                        g["gate"],
                        g["category"],
                        "/".join(str(x) for x in g["untouched_rc"]),
                        "/".join(str(x) for x in g["relocated_rc"]),
                    ]
                )
            for kind, changed in art["probe_output_changed"].items():
                if changed:
                    mutation_rows.append(
                        [
                            art["artifact"],
                            "probe",
                            f"runtime_citation_probe ({kind})",
                            "output changed",
                            "",
                            "",
                        ]
                    )
        (self.out / "mutations.tsv").write_text(
            jr.tsv(
                [
                    "artifact",
                    "kind",
                    "detector",
                    "category",
                    "untouched base/mutated",
                    "relocated base/mutated",
                ],
                mutation_rows,
            ),
            encoding="utf-8",
        )
        (self.out / "summary.md").write_text(self.render_summary(), encoding="utf-8")
        (self.out / "summary.json").write_text(
            json.dumps(self.compact_summary(), indent=1, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def compact_summary(self) -> dict[str, Any]:
        """Path-free subset of results.json, small enough to commit next to a baseline doc."""
        r = self.results
        cmp_ = r.get("comparison", {})
        serial_notes = [
            s
            for s in cmp_.get("serial", [])
            if s["verdict"] != "regression"
            or s["untouched_parallel"] != s["untouched_serial"]
            or s["relocated_parallel"] != s["relocated_serial"]
        ]
        compact: dict[str, Any] = {
            "revision": r.get("revision"),
            "started_utc": r.get("started_utc"),
            "total_elapsed_s": r.get("total_elapsed_s"),
            "toolchain": {k: _semver(v) for k, v in r.get("toolchain", {}).items()},
            "python": r.get("python"),
            "host": {
                k: r.get("host", {}).get(k) for k in ("machine", "system", "cpu_count")
            },
            "args": {
                k: r.get("args", {}).get(k)
                for k in (
                    "rev",
                    "workers",
                    "restricted_workers",
                    "gate_jobs",
                    "rerun_timeout",
                    "suite_timeout",
                    "online",
                    "validate_artifact",
                    "test_paths",
                )
            },
            "artifacts": r.get("artifacts"),
            "collect": {
                k: {f: v.get(f) for f in ("ids", "files", "rc")}
                for k, v in r.get("collect", {}).items()
            },
            "suite": r.get("suite"),
            "comparison": {
                k: cmp_.get(k)
                for k in (
                    "collected",
                    "outcomes",
                    "effective_outcomes",
                    "vanished",
                    "appeared",
                    "new_failures",
                    "new_failure_outcomes",
                    "files_with_new_failures",
                    "files_naming_a_moved_file",
                    "buckets",
                    "details",
                    "per_file",
                    "fixed",
                    "newly_skipped",
                    "known_flakes",
                )
            }
            | {
                "serial_reruns": len(cmp_.get("serial", [])),
                "serial_notes": serial_notes,
            },
            "gates": r.get("gates", {}).get("rows"),
            "gate_inventory": {
                k: len(v) if isinstance(v, list) else v
                for k, v in r.get("gate_inventory", {}).items()
            },
            "citation_probe": r.get("citation_probe"),
            "mutations": r.get("mutations"),
            "mutations_combined": {
                k: (len(v) if k == "candidate_tests" else v)
                for k, v in r.get("mutations_combined", {}).items()
                if k != "runs"
            },
            "masking_check": r.get("masking_check"),
            "phases": r.get("phases"),
            "warnings": r.get("warnings"),
        }
        text = json.dumps(compact).replace(str(self.workdir), "<workdir>")
        return dict(json.loads(text))

    def render_summary(self) -> str:
        r = self.results
        cmp_ = r.get("comparison", {})
        lines = [
            "# Jurisdiction relocation blast radius",
            "",
            f"- Revision: `{r['revision']['sha']}` ({r['revision']['subject']})",
            f"- Started (UTC): {r['started_utc']}; total {r.get('total_elapsed_s', 0) / 60:.1f} min",
            f"- Workers: {r['args']['workers']}; host CPUs: {r['host']['cpu_count']}",
            "",
            "## Toolchain",
            "",
            jr.md_table(["Tool", "Version"], sorted(r["toolchain"].items())),
            "",
            "## Collection and whole suite",
            "",
            jr.md_table(
                [
                    "Tree",
                    "Collected",
                    "Files",
                    "Passed",
                    "Failed",
                    "Errors",
                    "Skipped",
                    "Summary",
                    "Elapsed (s)",
                ],
                [
                    [
                        k,
                        r["collect"][k]["ids"],
                        r["collect"][k]["files"],
                        cmp_["outcomes"][k]["passed"],
                        cmp_["outcomes"][k]["failed"],
                        cmp_["outcomes"][k]["errors"],
                        cmp_["outcomes"][k]["skipped"],
                        r["suite"][k]["summary"],
                        r["suite"][k]["elapsed_s"],
                    ]
                    for k in TREE_KINDS
                ],
            ),
            "",
            "Parallel outcomes over collected tests, after re-running unreported files; "
            "effective outcomes judge every differing test by its serial re-run:",
            "",
            jr.md_table(
                [
                    "Tree",
                    "Effective passed",
                    "Failed",
                    "Errors",
                    "Skipped",
                    "Non-test junit rows",
                ],
                [
                    [
                        k,
                        cmp_.get("effective_outcomes", {})
                        .get(k, {})
                        .get("passed", "-"),
                        cmp_.get("effective_outcomes", {})
                        .get(k, {})
                        .get("failed", "-"),
                        cmp_.get("effective_outcomes", {})
                        .get(k, {})
                        .get("errors", "-"),
                        cmp_.get("effective_outcomes", {})
                        .get(k, {})
                        .get("skipped", "-"),
                        cmp_["outcomes"][k].get("junit_rows_not_collected", "-"),
                    ]
                    for k in TREE_KINDS
                ],
            ),
            "",
            f"Vanished after the move: {len(cmp_['vanished'])}; appeared: {len(cmp_['appeared'])}.",
            "",
            "## New failures",
            "",
            f"**{cmp_['new_failures']} new failures** ({cmp_['new_failure_outcomes']['failed']} failed, "
            f"{cmp_['new_failure_outcomes']['errors']} errors) in **{cmp_['files_with_new_failures']} files**; "
            f"**{cmp_['files_naming_a_moved_file']}** of those files name a moved file.",
            "",
            jr.md_table(["Bucket", "Tests"], cmp_["buckets"].items()),
            "",
            jr.md_table(["Detail", "Tests"], cmp_["details"].items()),
            "",
            jr.md_table(
                ["File", "New failures", "Mechanisms", "Names a moved file"],
                [
                    [
                        f"`{p['file']}`",
                        p["new_failures"],
                        ", ".join(p["mechanisms"]),
                        "yes" if p["names_moved_file"] else "no",
                    ]
                    for p in cmp_["per_file"]
                ],
            ),
            "",
            "### Serial re-runs",
            "",
            jr.md_table(
                [
                    "Test",
                    "Untouched parallel/serial",
                    "Relocated parallel/serial",
                    "Verdict",
                ],
                [
                    [
                        f"`{s['nodeid']}`",
                        f"{s['untouched_parallel']}/{s['untouched_serial']}",
                        f"{s['relocated_parallel']}/{s['relocated_serial']}",
                        s["verdict"],
                    ]
                    for s in cmp_["serial"]
                    if s["untouched_parallel"] != s["untouched_serial"]
                    or s["relocated_parallel"] != s["relocated_serial"]
                    or s["verdict"] != "regression"
                ],
            ),
            "",
            "## Gates",
            "",
            jr.md_table(
                [
                    "Gate",
                    "rc untouched",
                    "rc relocated",
                    "Moved read (untouched -> relocated)",
                    "Verdict",
                ],
                [
                    [
                        g["gate"],
                        g["rc_untouched"],
                        g["rc_relocated"],
                        f"{len(g['moved_read_untouched'])} -> {len(g['moved_read_relocated'])}",
                        g["verdict"],
                    ]
                    for g in r["gates"]["rows"]
                    if g["verdict"] != "unchanged"
                ],
            ),
            "",
            "## Runtime citation probe",
            "",
            "```json",
            json.dumps(r["citation_probe"], indent=2, sort_keys=True),
            "```",
        ]
        if "mutations" in r:
            lines += ["", "## Planted defects", ""]
            rows = []
            for art in r["mutations"]:

                def names(cat: str, art: Mapping[str, Any] = art) -> str:
                    hits = [t["nodeid"] for t in art["tests"] if t["category"] == cat]
                    hits += [g["gate"] for g in art["gates"] if g["category"] == cat]
                    return "<br>".join(f"`{h}`" for h in hits) or "-"

                rows.append(
                    [
                        art["artifact"],
                        art["mutation"],
                        sum(t["category"] != jr.NEW_IN_RELOCATED for t in art["tests"])
                        + sum(
                            g["category"] != jr.NEW_IN_RELOCATED for g in art["gates"]
                        ),
                        sum(
                            t["category"] in (jr.DETECTED_BOTH, jr.NEW_IN_RELOCATED)
                            for t in art["tests"]
                        )
                        + sum(
                            g["category"] in (jr.DETECTED_BOTH, jr.NEW_IN_RELOCATED)
                            for g in art["gates"]
                        ),
                        names(jr.LOST_PASSING),
                        names(jr.LOST_UNCOLLECTED),
                        names(jr.LOST_FAILING),
                        art["verdict"],
                    ]
                )
            lines.append(
                jr.md_table(
                    [
                        "Artifact",
                        "Defect",
                        "Detectors (untouched)",
                        "Detectors (relocated)",
                        "Lost while still passing",
                        "Lost: no longer collected",
                        "Lost: already failing",
                        "Verdict",
                    ],
                    rows,
                )
            )
            if "masking_check" in r:
                mc = r["masking_check"]
                if "error" in mc:
                    lines += [
                        "",
                        f"Masking check ({mc['artifact']}) did not complete: {mc['error']}",
                    ]
                else:
                    rechecked = (
                        f"{len(mc['unattributed_confirmed'])} reproduce alone"
                        if "unattributed_confirmed" in mc
                        else "not re-run alone by this record"
                    )
                    lines += [
                        "",
                        f"Masking check ({mc['artifact']}): "
                        f"{len(mc['whole_suite_detectors'])} whole-suite detectors, "
                        f"{len(mc['escapes_from_candidates'])} outside the candidate set, "
                        f"{len(mc['confirmed_escapes'])} escapes confirmed serially; "
                        f"{len(mc['whole_suite_minus_attributed'])} not attributed ({rechecked}).",
                    ]
        if r["warnings"]:
            lines += ["", "## Warnings", "", *(f"- {w}" for w in r["warnings"])]
        lines += [
            "",
            "## Phase timings (s)",
            "",
            jr.md_table(["Phase", "Seconds"], r["phases"].items()),
            "",
        ]
        return "\n".join(lines)


def _semver(text: str) -> str:
    """Version number only (``Terraform v1.15.8`` -> ``1.15.8``)."""
    match = re.search(r"\d+\.\d+(?:\.\d+)?", text)
    return match.group(0) if match else text


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Measure what relocating the APAC_MAS jurisdiction artifacts breaks.",
        epilog=(
            "Planted defects: all eight are first applied together per tree (whole suite + all "
            "gates); every test or gate whose result changes in either tree becomes a candidate. "
            "Each defect is then applied alone and only the candidates are re-run (detections "
            "confirmed serially). --validate-artifact re-runs the whole suite with one defect "
            "alone to check that the combined run masked no detector."
        ),
    )
    parser.add_argument(
        "--rev", default="HEAD", help="revision to measure (default: HEAD)"
    )
    parser.add_argument(
        "--workdir",
        default=None,
        help="empty work directory (default: a fresh temp dir)",
    )
    parser.add_argument(
        "--source",
        default=str(_REPO_ROOT),
        help="git checkout to clone from (read only)",
    )
    parser.add_argument(
        "--workers", type=int, default=22, help="xdist workers for whole-suite runs"
    )
    parser.add_argument(
        "--restricted-workers", type=int, default=12, help="xdist workers for re-runs"
    )
    parser.add_argument(
        "--gate-jobs", type=int, default=6, help="gates run concurrently per tree"
    )
    parser.add_argument(
        "--suite-timeout",
        type=float,
        default=2400.0,
        help="seconds per pytest invocation",
    )
    parser.add_argument(
        "--rerun-timeout", type=int, default=900, help="per-test timeout in re-runs"
    )
    parser.add_argument(
        "--serial-max",
        type=int,
        default=800,
        help="cap on serially re-run differing tests",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="let uv use the network (default: --offline)",
    )
    parser.add_argument(
        "--skip-mutations", action="store_true", help="stop after the gates"
    )
    parser.add_argument(
        "--validate-artifact",
        default="compliance_baseline",
        choices=[*sorted(jr.MUTATIONS_BY_KEY), "none"],
        help="defect to re-run against the whole suite as a masking check ('none' to skip)",
    )
    parser.add_argument(
        "--test-paths",
        nargs="*",
        default=[],
        help="restrict collection and suite runs to these paths (smoke runs only)",
    )
    parser.add_argument(
        "--allow-gate-drift",
        action="store_true",
        help="continue if ci.yml names gates this harness does not run",
    )
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="re-render the reports from <workdir>/results/results.json and exit",
    )
    args = parser.parse_args(argv)
    if args.workdir is None:
        args.workdir = tempfile.mkdtemp(prefix="cage-relocation-")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    workdir = Path(args.workdir).resolve()
    source = Path(args.source).resolve()
    if workdir == source or source in workdir.parents:
        print(
            f"--workdir must be outside the source checkout ({source})", file=sys.stderr
        )
        return 2
    if args.report_only:
        harness = Harness(args)
        saved = harness.out / "results.json"
        if not saved.is_file():
            print(f"--report-only: {saved} does not exist", file=sys.stderr)
            return 2
        harness.results = json.loads(saved.read_text(encoding="utf-8"))
        if "comparison" in harness.results:
            harness.compare_and_classify(harness.reload_from_logs())
            harness.write_json()
        harness.write_reports()
        log(f"reports re-rendered in {harness.out}")
        return 0
    workdir.mkdir(parents=True, exist_ok=True)
    if (workdir / "trees").exists():
        print(
            f"--workdir {workdir} already holds trees; use a fresh directory",
            file=sys.stderr,
        )
        return 2
    log(f"workdir: {workdir}")
    harness = Harness(args)
    try:
        harness.run_all()
    except HarnessError as exc:
        harness.results["error"] = str(exc)
        harness.write_json()
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        kill_running()
        print("interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
