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
# Regression coverage binding: POAM-2026-011, POAM-2026-025, POAM-2026-035, POAM-2026-306

"""Unit tests for scripts/check_control_reachability.py and derive_controls_manifest.py."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

import scripts.check_control_reachability as gate
import scripts.derive_controls_manifest as deriv

pytestmark = [pytest.mark.unit, pytest.mark.local]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write(root: Path, rel: str, content: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def test_unit_test_only_caller_is_unreachable() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/guard.py", "def enforce_x():\n    return True\n")
        _write(
            root,
            "src/pkg/__init__.py",
            "from pkg.guard import enforce_x\n__all__ = ['enforce_x']\n",
        )
        _write(
            root,
            "tests/test_guard.py",
            "from pkg.guard import enforce_x\ndef test_ok():\n    assert enforce_x()\n",
        )
        rep = gate.run_gate(root, symbols=["enforce_x"])
        assert rep["failing_count"] == 1
        assert rep["results"][0]["status"] == "UNREACHABLE"


def test_dead_island_detected() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/helper.py", "def helper_fn():\n    return 1\n")
        _write(
            root,
            "src/pkg/worker.py",
            "from pkg.helper import helper_fn\ndef dead_worker():\n    return helper_fn()\n",
        )
        rep = gate.run_gate(root, symbols=["dead_worker", "helper_fn"])
        statuses = {r["symbol"]: r["status"] for r in rep["results"]}
        assert statuses["dead_worker"] == "UNREACHABLE"
        assert statuses["helper_fn"] == "DEAD_ISLAND"


def test_live_module_caller_and_framework_entrypoint_pass() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/guard.py", "def active_guard():\n    return True\n")
        _write(
            root,
            "src/pkg/server.py",
            "from pkg.guard import active_guard\n"
            "@app.post('/run')\n"
            "def handler():\n"
            "    return active_guard()\n",
        )
        rep = gate.run_gate(root, symbols=["active_guard"])
        assert rep["failing_count"] == 0
        assert rep["results"][0]["status"] == "REACHABLE"


def test_self_recursion_does_not_count_as_caller() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/rec.py",
            "def loop_only(n):\n    return 0 if n <= 0 else loop_only(n - 1)\n",
        )
        rep = gate.run_gate(root, symbols=["loop_only"])
        assert rep["failing_count"] == 1
        assert rep["results"][0]["status"] == "UNREACHABLE"


def test_poam_closed_scanner_catches_uncalled_and_skips_deleted_prose() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/ctrl.py",
            "def dead_control():\n    return True\ndef live_control():\n    return True\n",
        )
        _write(
            root,
            "src/pkg/main.py",
            "from pkg.ctrl import live_control\n"
            "if __name__ == '__main__':\n"
            "    live_control()\n",
        )
        _write(
            root,
            "docs/POAM.md",
            "## Closed Findings\n\n"
            "| ID | Control | Description | Closed |\n"
            "|----|---------|-------------|--------|\n"
            "| POAM-2026-900 | AC-1 | Enforced via `dead_control()` | 2026-12-01 |\n"
            "| POAM-2026-901 | AC-2 | Enforced via `live_control()` | 2026-12-01 |\n"
            "| POAM-2026-902 | AC-3 | Deleted `dead_control()` replaced by `live_control()` | 2026-12-01 |\n"
            "\n## Deliberate No-Change Decisions\n",
        )
        rep = gate.run_gate(root, scan_poam=True)
        by_src = {(r["source"], r["symbol"]): r["status"] for r in rep["results"]}
        assert by_src[("poam:POAM-2026-900", "dead_control")] == "UNREACHABLE"
        assert by_src[("poam:POAM-2026-901", "live_control")] == "REACHABLE"
        assert ("poam:POAM-2026-902", "dead_control") not in by_src


def test_default_arg_in_dead_function_is_dead_island() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/lookup.py", "def helper_lookup():\n    return None\n")
        _write(
            root,
            "src/pkg/reconciler.py",
            "from pkg.lookup import helper_lookup\n"
            "def dead_reconciler(lookup_fn=helper_lookup):\n"
            "    return lookup_fn()\n",
        )
        rep = gate.run_gate(root, symbols=["dead_reconciler", "helper_lookup"])
        statuses = {r["symbol"]: r["status"] for r in rep["results"]}
        assert statuses["dead_reconciler"] == "UNREACHABLE"
        assert statuses["helper_lookup"] == "DEAD_ISLAND"


def test_poam_detail_section_and_dunder_skip() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/ctrl.py",
            "class Foo:\n    def __init__(self):\n        pass\ndef detail_only_dead():\n    return 1\n",
        )
        _write(
            root,
            "docs/POAM.md",
            "## Closed Findings\n\n"
            "| ID | Control | Description | Closed |\n"
            "|----|---------|-------------|--------|\n"
            "| POAM-2026-910 | SC-4 | Remediated via `Foo.__init__()` (detail section) | 2026-12-01 |\n"
            "\n## Detail\n\n"
            "### POAM-2026-910 — Test\n"
            "Verified by unit test calling `detail_only_dead()` directly.\n",
        )
        rep = gate.run_gate(root, scan_poam=True)
        by_src = {(r["source"], r["symbol"]): r["status"] for r in rep["results"]}
        assert by_src[("poam:POAM-2026-910", "detail_only_dead")] == "UNREACHABLE"
        assert ("poam:POAM-2026-910", "__init__") not in by_src


def test_import_alias_counts_as_caller() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/factory.py", "def init_rails():\n    return True\n")
        _write(
            root,
            "src/pkg/app.py",
            "from pkg.factory import init_rails as _init\n"
            "if __name__ == '__main__':\n"
            "    _init()\n",
        )
        rep = gate.run_gate(root, symbols=["init_rails"])
        assert rep["failing_count"] == 0
        assert rep["results"][0]["status"] == "REACHABLE"


def test_allowlist_and_monotonic_ratchet() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/ctrl.py",
            "def dead_a():\n    return 1\ndef noise_api():\n    return 2\n",
        )
        allow = root / "allowlist.json"
        allow.write_text(
            json.dumps({"entries": [{"symbol": "noise_api", "reason": "public SDK"}]}),
            encoding="utf-8",
        )
        base = root / "baseline.json"

        rc = gate.main(
            [
                "--repo-root",
                str(root),
                "--symbol",
                "dead_a",
                "--symbol",
                "noise_api",
                "--allowlist",
                str(allow),
                "--baseline",
                str(base),
                "--update-baseline",
                "--reason",
                "seed",
            ]
        )
        assert rc == 0
        assert json.loads(base.read_text(encoding="utf-8"))["count"] == 1

        rc = gate.main(
            [
                "--repo-root",
                str(root),
                "--symbol",
                "dead_a",
                "--symbol",
                "noise_api",
                "--allowlist",
                str(allow),
                "--baseline",
                str(base),
            ]
        )
        assert rc == 0

        _write(
            root,
            "src/pkg/ctrl.py",
            "def dead_a():\n    return 1\ndef dead_b():\n    return 3\ndef noise_api():\n    return 2\n",
        )
        rc = gate.main(
            [
                "--repo-root",
                str(root),
                "--symbol",
                "dead_a",
                "--symbol",
                "dead_b",
                "--symbol",
                "noise_api",
                "--allowlist",
                str(allow),
                "--baseline",
                str(base),
            ]
        )
        assert rc == 1
        rc = gate.main(
            [
                "--repo-root",
                str(root),
                "--symbol",
                "dead_a",
                "--symbol",
                "dead_b",
                "--symbol",
                "noise_api",
                "--allowlist",
                str(allow),
                "--baseline",
                str(base),
                "--update-baseline",
            ]
        )
        assert rc == 2

        _write(
            root,
            "src/pkg/main.py",
            "from pkg.ctrl import dead_a\nif __name__ == '__main__':\n    dead_a()\n",
        )
        rc = gate.main(
            [
                "--repo-root",
                str(root),
                "--symbol",
                "dead_a",
                "--symbol",
                "noise_api",
                "--allowlist",
                str(allow),
                "--baseline",
                str(base),
            ]
        )
        assert rc == 1
        rc = gate.main(
            [
                "--repo-root",
                str(root),
                "--symbol",
                "dead_a",
                "--symbol",
                "noise_api",
                "--allowlist",
                str(allow),
                "--baseline",
                str(base),
                "--update-baseline",
            ]
        )
        assert rc == 0
        assert json.loads(base.read_text(encoding="utf-8"))["count"] == 0


def test_class_method_qualification_and_protocol_skip() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/enforcer.py",
            "from typing import Protocol\n"
            "class Broker(Protocol):\n"
            "    def send_order(self): ...\n"
            "class Enforcer:\n"
            "    def validate_instrument(self, x):\n"
            "        return bool(x)\n",
        )
        rep = gate.run_gate(
            root, symbols=["Enforcer.validate_instrument", "Broker.send_order"]
        )
        statuses = {r["symbol"]: r["status"] for r in rep["results"]}
        assert statuses["Enforcer.validate_instrument"] == "UNREACHABLE"
        assert statuses["Broker.send_order"] == "SKIPPED_ABSTRACT"


def test_closing_or_reclosing_baselined_poam_row_fails_without_shrink() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/ctrl.py",
            "def dead_open():\n    return 1\ndef dead_closed():\n    return 2\ndef dead_cite():\n    return 3\n",
        )
        base = root / "baseline.json"
        base.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "detector_sha256": gate._detector_sha256(),
                    "count": 3,
                    "entries": [
                        {
                            "id": "dead_open|UNREACHABLE",
                            "poam": ["POAM-2026-011"],
                            "category": "reopened_dead_code_closure",
                            "known_closed_dates": {},
                            "note": "open",
                        },
                        {
                            "id": "dead_closed|UNREACHABLE",
                            "poam": ["POAM-2026-025"],
                            "category": "dead_code_closure",
                            "known_closed_dates": {"POAM-2026-025": "2026-12-17"},
                            "note": "previously closed",
                        },
                        {
                            "id": "dead_cite|UNREACHABLE",
                            "poam": ["POAM-2026-233"],
                            "category": "citation_update_only",
                            "known_closed_dates": {"POAM-2026-233": "2026-11-24"},
                            "note": "live under other path",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Moving POAM-2026-011 to Closed Findings and re-closing POAM-2026-025
        # without wiring and shrinking fails closed; citation_update_only is exempt.
        _write(
            root,
            "docs/POAM.md",
            "## Closed Findings\n\n"
            "| ID | Control | Description | Closed |\n"
            "|----|---------|-------------|--------|\n"
            "| POAM-2026-011 | SC-8 | Closed on unit test | 2026-12-26 |\n"
            "| POAM-2026-025 | AI600 | Re-closed | 2026-12-26 |\n"
            "| POAM-2026-233 | AC-3 | Citation updated | 2026-12-26 |\n",
        )
        rep = gate.run_gate(root, symbols=["dead_open", "dead_closed", "dead_cite"])
        rep = gate._apply_ratchet(
            rep,
            allowlist={},
            baseline_path=base,
            update_baseline=False,
            recompute_reason=None,
            repo_root=root,
        )
        assert rep["ratchet_ok"] is False
        viols = rep["ratchet"]["poam_closure_violations"]
        assert any("POAM-2026-011 moved to Closed Findings" in v for v in viols)
        assert any("POAM-2026-025 re-closed" in v for v in viols)
        assert not any("POAM-2026-233" in v for v in viols)


def test_untriaged_baseline_entries_exceeding_cap_fail_closed() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/ctrl.py", "def dead_x():\n    return 1\n")
        base = root / "baseline.json"
        base.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "detector_sha256": gate._detector_sha256(),
                    "count": 1,
                    "max_untriaged": 0,
                    "entries": [
                        {
                            "id": "dead_x|UNREACHABLE",
                            "poam": ["POAM-2026-999"],
                            "category": "untriaged",
                            "known_closed_dates": {},
                            "note": "not yet classified",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rep = gate.run_gate(root, symbols=["dead_x"])
        rep = gate._apply_ratchet(
            rep,
            allowlist={},
            baseline_path=base,
            update_baseline=False,
            recompute_reason=None,
            repo_root=root,
        )
        assert rep["ratchet_ok"] is False
        assert rep["ratchet"]["untriaged_count"] == 1
        assert rep["ratchet"]["untriaged_violations"]


def test_per_category_caps_fail_on_growth_or_stale_cap() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, "src/pkg/ctrl.py", "def dead_a():\n    return 1\n")
        base = root / "baseline.json"
        base.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "detector_sha256": gate._detector_sha256(),
                    "count": 1,
                    "max_untriaged": 0,
                    "category_caps": {
                        "dead_code_closure": 1,
                        "ast_dynamic_dispatch": 1,
                    },
                    "entries": [
                        {
                            "id": "dead_a|UNREACHABLE",
                            "poam": ["POAM-2026-025"],
                            "category": "dead_code_closure",
                            "known_closed_dates": {},
                            "note": "real debt",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rep = gate.run_gate(root, symbols=["dead_a"])
        rep = gate._apply_ratchet(
            rep,
            allowlist={},
            baseline_path=base,
            update_baseline=False,
            recompute_reason=None,
            repo_root=root,
        )
        assert rep["ratchet_ok"] is False
        assert rep["ratchet"]["real_debt_count"] == 1
        assert any(
            "ast_dynamic_dispatch" in v and "stale cap 1" in v
            for v in rep["ratchet"]["category_violations"]
        )


def test_derive_manifest_includes_poam_closed_detail_fn_tokens() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/reconciler.py",
            "def reconcile_orphan():\n    return True\n",
        )
        _write(
            root,
            "docs/POAM.md",
            "## Closed Findings\n\n"
            "| ID | Control | Description | Closed |\n"
            "|----|---------|-------------|--------|\n"
            "| POAM-2026-999 | SC-4 | Fixed via reconciler module (detail section) | 2026-12-01 |\n"
            "\n## Detail\n\n"
            "### POAM-2026-999: Orphan reconciler\n"
            "Criterion 1 keeps `reconcile_orphan()` visible.\n",
        )
        with_poam = deriv.derive_manifest(root, include_poam_closed=True)
        without_poam = deriv.derive_manifest(root, include_poam_closed=False)
        syms_with = {c["symbol"] for c in with_poam["controls"]}
        syms_without = {c["symbol"] for c in without_poam["controls"]}
        assert "reconcile_orphan" in syms_with
        assert "reconcile_orphan" not in syms_without


@pytest.mark.no_cover
def test_repository_passes_enforced_caller_reachability_ratchet(
    tmp_path: Path,
) -> None:
    """Whole-repo reachability ratchet (coverage tracing paused to avoid 120s xdist timeout)."""
    manifest_path = tmp_path / "derived_controls_manifest.json"
    manifest = deriv.derive_manifest(REPO_ROOT)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    rc = gate.main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "--manifest",
            str(manifest_path),
            "--allowlist",
            str(REPO_ROOT / "tests" / ".control-reachability-allowlist.json"),
            "--baseline",
            str(REPO_ROOT / "tests" / ".control-reachability-baseline.json"),
            "--only-failures",
        ]
    )
    assert rc == 0


def test_background_task_fails_closed_when_missing_from_second_entrypoint() -> None:
    """Reachable from one FastAPI entrypoint must fail if another activating entrypoint omits start_all()."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/bg.py",
            "TASKS = []\n"
            "def register_background_task(name, fn):\n"
            "    TASKS.append((name, fn))\n"
            "def start_all():\n"
            "    return [f() for _, f in TASKS]\n",
        )
        _write(
            root,
            "src/pkg/reconciler.py",
            "def reconcile_unknown_actuations():\n"
            "    return True\n"
            "class ReconcilerWorker:\n"
            "    def run_once(self):\n"
            "        return reconcile_unknown_actuations()\n"
            "    def run_forever(self):\n"
            "        return self.run_once()\n"
            "def make_worker():\n"
            "    worker = ReconcilerWorker()\n"
            "    return worker.run_forever\n",
        )
        _write(
            root,
            "src/pkg/plugin.py",
            "from pkg.reconciler import make_worker\n"
            "def PluginContribution(**kw):\n"
            "    return kw\n"
            "class FinancePlugin:\n"
            "    def contribute(self):\n"
            "        bg = {'reconciler': make_worker()}\n"
            "        return PluginContribution(background_tasks=bg)\n"
            "def activate_domain():\n"
            "    from pkg.bg import register_background_task\n"
            "    c = FinancePlugin().contribute()\n"
            "    for k, v in c['background_tasks'].items():\n"
            "        register_background_task(k, v)\n",
        )
        _write(
            root,
            "src/pkg/hybrid_app.py",
            "from pkg.plugin import activate_domain\n"
            "from pkg.bg import start_all\n"
            "def FastAPI(**kw):\n"
            "    return kw\n"
            "async def hybrid_lifespan(app):\n"
            "    activate_domain()\n"
            "    start_all()\n"
            "    yield\n"
            "root_app = FastAPI(lifespan=hybrid_lifespan)\n",
        )
        _write(
            root,
            "src/pkg/mcp_app.py",
            "from pkg.plugin import activate_domain\n"
            "def FastAPI(**kw):\n"
            "    return kw\n"
            "async def mcp_lifespan(app):\n"
            "    activate_domain()\n"
            "    yield\n"
            "app = FastAPI(lifespan=mcp_lifespan)\n",
        )
        # Unrelated server entrypoint calling Custodian.run_forever() and NOT activating
        # the plugin domain should neither mask ReconcilerWorker nor be flagged missing.
        _write(
            root,
            "src/pkg/other_app.py",
            "class EvidenceCustodian:\n"
            "    @classmethod\n"
            "    def from_env(cls):\n"
            "        return cls()\n"
            "    def run_forever(self):\n"
            "        return None\n"
            "def FastAPI(**kw):\n"
            "    return kw\n"
            "async def other_lifespan(app):\n"
            "    custodian = EvidenceCustodian.from_env()\n"
            "    custodian.run_forever()\n"
            "    yield\n"
            "other = FastAPI(lifespan=other_lifespan)\n",
        )

        rep = gate.run_gate(root, symbols=["reconcile_unknown_actuations"])
        assert rep["failing_count"] == 1
        res = rep["results"][0]
        assert res["status"] == "PARTIAL_ENTRYPOINT"
        assert res["covered_entrypoints"] == ["src/pkg/hybrid_app.py::hybrid_lifespan"]
        assert res["missing_entrypoints"] == ["src/pkg/mcp_app.py::mcp_lifespan"]

        # Once mcp_app.py also calls start_all(), both activating entrypoints pass.
        _write(
            root,
            "src/pkg/mcp_app.py",
            "from pkg.plugin import activate_domain\n"
            "from pkg.bg import start_all\n"
            "def FastAPI(**kw):\n"
            "    return kw\n"
            "async def mcp_lifespan(app):\n"
            "    activate_domain()\n"
            "    start_all()\n"
            "    yield\n"
            "app = FastAPI(lifespan=mcp_lifespan)\n",
        )
        rep2 = gate.run_gate(root, symbols=["reconcile_unknown_actuations"])
        assert rep2["failing_count"] == 0
        res2 = rep2["results"][0]
        assert res2["status"] == "REACHABLE"
        assert res2["missing_entrypoints"] == []
        assert res2["covered_entrypoints"] == [
            "src/pkg/hybrid_app.py::hybrid_lifespan",
            "src/pkg/mcp_app.py::mcp_lifespan",
        ]


def test_background_task_with_zero_start_all_callers_fails_closed() -> None:
    """Registering a worker via register_background_task without start_all() is unstarted."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/bg.py",
            "TASKS = []\n"
            "def register_background_task(name, fn):\n"
            "    TASKS.append((name, fn))\n"
            "def start_all():\n"
            "    return [f() for _, f in TASKS]\n",
        )
        _write(
            root,
            "src/pkg/app.py",
            "from pkg.bg import register_background_task\n"
            "def FastAPI(**kw):\n"
            "    return kw\n"
            "def my_bg_guard():\n"
            "    return True\n"
            "async def lifespan(app):\n"
            "    register_background_task('g', my_bg_guard)\n"
            "    yield\n"
            "app = FastAPI(lifespan=lifespan)\n",
        )
        rep = gate.run_gate(root, symbols=["my_bg_guard"])
        assert rep["failing_count"] == 1
        assert rep["results"][0]["status"] == "DEAD_ISLAND"
        assert rep["results"][0]["missing_entrypoints"] == ["src/pkg/app.py::lifespan"]


def test_dangling_module_level_global_and_unimported_calls_are_unreachable() -> None:
    """Module globals without live readers and unimported top-level calls must not pass."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/controls.py",
            "def dangling_global_fn():\n    return 1\n"
            "def live_table_fn():\n    return 2\n"
            "def orphan_mod_fn():\n    return 3\n"
            "def cli_only_fn():\n    return 4\n",
        )
        _write(
            root,
            "src/pkg/tables.py",
            "from pkg.controls import dangling_global_fn, live_table_fn\n"
            "_DANGLING = dangling_global_fn\n"
            "_ACTIVE = {'deny': live_table_fn}\n"
            "@app.post('/eval')\n"
            "def handle():\n"
            "    return _ACTIVE['deny']()\n",
        )
        _write(
            root,
            "src/pkg/orphan.py",
            "from pkg.controls import orphan_mod_fn\norphan_mod_fn()\n",
        )
        _write(
            root,
            "src/pkg/cli.py",
            "from pkg.controls import cli_only_fn\n"
            "if __name__ == '__main__':\n"
            "    cli_only_fn()\n",
        )
        rep = gate.run_gate(
            root,
            symbols=[
                "dangling_global_fn",
                "live_table_fn",
                "orphan_mod_fn",
                "cli_only_fn",
            ],
        )
        by_sym = {r["symbol"]: r["status"] for r in rep["results"]}
        assert by_sym["dangling_global_fn"] == "DEAD_ISLAND"
        assert by_sym["live_table_fn"] == "REACHABLE"
        assert by_sym["orphan_mod_fn"] == "DEAD_ISLAND"
        assert by_sym["cli_only_fn"] == "REACHABLE"


def test_deep_dead_chain_and_isolated_cycle_stay_unreachable() -> None:
    """Dead chains deeper than 12 hops and isolated cycles must not become live."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        dead_lines = ["def deep_dead_guard():\n    return True\n"]
        prev = "deep_dead_guard"
        for i in range(16):
            fn = f"dead_step_{i}"
            dead_lines.append(f"def {fn}():\n    return {prev}()\n")
            prev = fn
        _write(root, "src/pkg/deep_dead.py", "".join(dead_lines))

        live_lines = ["def deep_live_guard():\n    return True\n"]
        prev_live = "deep_live_guard"
        for i in range(16):
            fn = f"live_step_{i}"
            live_lines.append(f"def {fn}():\n    return {prev_live}()\n")
            prev_live = fn
        live_lines.append(
            f"@app.post('/deep')\ndef entry():\n    return {prev_live}()\n"
        )
        _write(root, "src/pkg/deep_live.py", "".join(live_lines))

        _write(
            root,
            "src/pkg/cycles.py",
            "def cycle_guard():\n    return True\n"
            "def cyc_a():\n    return cyc_b()\n"
            "def cyc_b():\n    cycle_guard()\n    return cyc_a()\n",
        )
        rep = gate.run_gate(
            root, symbols=["deep_dead_guard", "deep_live_guard", "cycle_guard"]
        )
        by_sym = {r["symbol"]: r["status"] for r in rep["results"]}
        assert by_sym["deep_dead_guard"] == "DEAD_ISLAND"
        assert by_sym["deep_live_guard"] == "REACHABLE"
        assert by_sym["cycle_guard"] == "DEAD_ISLAND"


def test_class_dunders_and_lifecycle_hooks_require_live_class() -> None:
    """__init__, @property, and @model_validator on dead classes must fail closed."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/controls.py",
            "def dead_init_ctrl():\n    return 1\n"
            "def dead_prop_ctrl():\n    return 2\n"
            "def dead_val_ctrl():\n    return 3\n"
            "def live_init_ctrl():\n    return 4\n"
            "def live_nested_val_ctrl():\n    return 5\n",
        )
        _write(
            root,
            "src/pkg/models.py",
            "from pkg.controls import (\n"
            "    dead_init_ctrl, dead_prop_ctrl, dead_val_ctrl,\n"
            "    live_init_ctrl, live_nested_val_ctrl,\n"
            ")\n"
            "class DeadWidget:\n"
            "    def __init__(self):\n"
            "        dead_init_ctrl()\n"
            "    @property\n"
            "    def p(self):\n"
            "        return dead_prop_ctrl()\n"
            "    @model_validator(mode='after')\n"
            "    def v(self):\n"
            "        dead_val_ctrl()\n"
            "        return self\n"
            "class NestedLiveSpec:\n"
            "    @model_validator(mode='after')\n"
            "    def v_nested(self):\n"
            "        live_nested_val_ctrl()\n"
            "        return self\n"
            "class LiveWidget:\n"
            "    spec: NestedLiveSpec\n"
            "    def __init__(self):\n"
            "        live_init_ctrl()\n"
            "@app.post('/w')\n"
            "def endpoint():\n"
            "    return LiveWidget()\n",
        )
        rep = gate.run_gate(
            root,
            symbols=[
                "dead_init_ctrl",
                "dead_prop_ctrl",
                "dead_val_ctrl",
                "DeadWidget.v",
                "live_init_ctrl",
                "live_nested_val_ctrl",
            ],
        )
        by_sym = {r["symbol"]: r["status"] for r in rep["results"]}
        assert by_sym["dead_init_ctrl"] == "DEAD_ISLAND"
        assert by_sym["dead_prop_ctrl"] == "DEAD_ISLAND"
        assert by_sym["dead_val_ctrl"] == "DEAD_ISLAND"
        assert by_sym["DeadWidget.v"] == "UNREACHABLE"
        assert by_sym["live_init_ctrl"] == "REACHABLE"
        assert by_sym["live_nested_val_ctrl"] == "REACHABLE"


def test_rta_polymorphic_dispatch_and_private_cross_file_isolation() -> None:
    """Polymorphic stage.run() requires a live class; unimported _private calls never collide."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(
            root,
            "src/pkg/controls.py",
            "def live_stage_ctrl():\n    return True\n"
            "def dead_stage_ctrl():\n    return True\n",
        )
        _write(
            root,
            "src/pkg/live_stage.py",
            "from pkg.controls import live_stage_ctrl\n"
            "class LiveStage:\n"
            "    def run(self):\n"
            "        return live_stage_ctrl()\n",
        )
        _write(
            root,
            "src/pkg/dead_stage.py",
            "from pkg.controls import dead_stage_ctrl\n"
            "class DeadStage:\n"
            "    def run(self):\n"
            "        return dead_stage_ctrl()\n",
        )
        _write(
            root,
            "src/pkg/pipeline.py",
            "def run_pipeline(stages):\n    return [s.run() for s in stages]\n",
        )
        _write(
            root,
            "src/pkg/server.py",
            "from pkg.live_stage import LiveStage\n"
            "from pkg.pipeline import run_pipeline\n"
            "@app.post('/run')\n"
            "def go():\n"
            "    return run_pipeline([LiveStage()])\n",
        )
        _write(
            root,
            "src/pkg/mod_a.py",
            "def _shared_helper():\n    return 1\n"
            "@app.get('/a')\n"
            "def ep():\n    return _shared_helper()\n",
        )
        _write(
            root,
            "src/pkg/mod_b.py",
            "def _shared_helper():\n    return 2\n",
        )
        rep = gate.run_gate(
            root,
            symbols=[
                "live_stage_ctrl",
                "dead_stage_ctrl",
                "src/pkg/mod_a.py::_shared_helper",
                "src/pkg/mod_b.py::_shared_helper",
            ],
        )
        by_sym = {r["symbol"]: r["status"] for r in rep["results"]}
        assert by_sym["live_stage_ctrl"] == "REACHABLE"
        assert by_sym["dead_stage_ctrl"] == "DEAD_ISLAND"
        assert by_sym["src/pkg/mod_a.py::_shared_helper"] == "REACHABLE"
        assert by_sym["src/pkg/mod_b.py::_shared_helper"] == "UNREACHABLE"
