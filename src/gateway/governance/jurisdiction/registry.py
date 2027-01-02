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

"""The one table mapping a deployment region to its jurisdiction contribution."""

from __future__ import annotations

import ast
import importlib
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from cage_jurisdiction_spi.consequence_magnitude import ConsequenceMagnitudes
from cage_jurisdiction_spi.contribution import (
    JurisdictionContribution,
    JurisdictionFactory,
)
from cage_jurisdiction_spi.normative import register_runtime_initializer

from src.gateway.governance.jurisdiction.catalog import (
    JurisdictionCatalogError,
    JurisdictionEntry,
    load_catalog,
    verify_package_entry,
)

#: Closed map of built-in ``origin == "in_tree"`` obligation_factory modules.
_IN_TREE_OBLIGATION_MODULES: Mapping[str, str] = MappingProxyType(
    {
        "eu_ai_act": "src.gateway.governance.jurisdiction.eu_ai_act",
    }
)
_SUPPORTED_OBLIGATION_FACTORIES: frozenset[str] = frozenset(
    {"none", *_IN_TREE_OBLIGATION_MODULES.keys()}
)
_RUNTIME_HOOKS_INITIALIZED = False


def _register_spi_runtime_hooks() -> None:
    """Ensure kernel SPI hooks (constants, normative provider, JCS) are registered."""
    global _RUNTIME_HOOKS_INITIALIZED
    if _RUNTIME_HOOKS_INITIALIZED:
        return
    # Lazy imports avoid circular module init between constants, catalog, and registry.
    from src.gateway.governance import constants as _constants  # noqa: F401
    from src.gateway.governance import normative_provider as _normative  # noqa: F401
    from src.gateway.governance.seams import normative as _seams_normative  # noqa: F401

    _RUNTIME_HOOKS_INITIALIZED = True


register_runtime_initializer(_register_spi_runtime_hooks)


def _no_obligations(region: str) -> JurisdictionFactory:
    def build(
        *, consequence_magnitudes: ConsequenceMagnitudes | None
    ) -> JurisdictionContribution:
        # No tier here checks a consequence; the policy has nothing to reach.
        return JurisdictionContribution(region=region)

    return build


_UNSAFE_STDLIB_FOR_SPI: frozenset[str] = frozenset(
    {
        "builtins",
        "ctypes",
        "ftplib",
        "http",
        "importlib",
        "marshal",
        "multiprocessing",
        "pickle",
        "runpy",
        "shelve",
        "smtplib",
        "socket",
        "subprocess",
        "urllib",
    }
)
_ALLOWED_SPI_IMPORT_ROOTS: frozenset[str] = (
    frozenset(sys.stdlib_module_names) - _UNSAFE_STDLIB_FOR_SPI
) | frozenset({"cage_jurisdiction_spi", "opentelemetry"})
_FORBIDDEN_SPI_CALL_NAMES: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__"}
)
#: Names that hand back the builtins in ``_FORBIDDEN_SPI_CALL_NAMES`` with no
#: import statement for :func:`_check_spi_import_target` to see. A module body
#: gets ``__builtins__`` as a dict, so ``__builtins__["exec"](src)`` reaches the
#: same callable as a bare ``exec(src)``.
_FORBIDDEN_SPI_GLOBAL_NAMES: frozenset[str] = frozenset({"__builtins__"})
#: Process-execution attributes on modules the import allowlist admits for their
#: pure parts (``os.environ``, ``asyncio.wait_for``). ``os.system`` and the
#: ``spawn``/``exec`` family start a child process exactly as ``subprocess``
#: does, which ``_UNSAFE_STDLIB_FOR_SPI`` refuses outright.
_FORBIDDEN_SPI_ATTRIBUTE_SINKS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "asyncio": frozenset({"create_subprocess_exec", "create_subprocess_shell"}),
        "os": frozenset(
            {
                "execl",
                "execle",
                "execlp",
                "execlpe",
                "execv",
                "execve",
                "execvp",
                "execvpe",
                "fork",
                "forkpty",
                "popen",
                "posix_spawn",
                "posix_spawnp",
                "spawnl",
                "spawnle",
                "spawnlp",
                "spawnlpe",
                "spawnv",
                "spawnve",
                "spawnvp",
                "spawnvpe",
                "system",
            }
        ),
    }
)


def _check_spi_import_target(module_name: str, *, import_pkg: str, path: Path) -> None:
    root = module_name.split(".", 1)[0]
    if root == import_pkg or root in _ALLOWED_SPI_IMPORT_ROOTS:
        return
    raise JurisdictionCatalogError(
        f"SPI package {import_pkg!r} failed AST purity check in {path.name}: "
        f"unallowlisted import {module_name!r}"
    )


def _verify_package_ast(pkg_root: Path, *, import_pkg: str) -> None:
    """AST-verify every module in an SPI jurisdiction package before importing it."""
    py_files = sorted(pkg_root.rglob("*.py"))
    if not py_files:
        raise JurisdictionCatalogError(
            f"SPI package {import_pkg!r} contains no Python modules under {pkg_root}"
        )
    for py_path in py_files:
        if py_path.is_symlink():
            raise JurisdictionCatalogError(
                f"Symlinked SPI Python module forbidden: {py_path}"
            )
        try:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        except (OSError, SyntaxError) as exc:
            raise JurisdictionCatalogError(
                f"SPI package {import_pkg!r} failed AST parse on {py_path.name}: {exc}"
            ) from exc
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _check_spi_import_target(
                        alias.name, import_pkg=import_pkg, path=py_path
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    _check_spi_import_target(
                        node.module, import_pkg=import_pkg, path=py_path
                    )
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in _FORBIDDEN_SPI_CALL_NAMES:
                    raise JurisdictionCatalogError(
                        f"SPI package {import_pkg!r} failed AST purity check in "
                        f"{py_path.name}: dynamic execution call {func.id}() forbidden"
                    )
            elif isinstance(node, ast.Name):
                if node.id in _FORBIDDEN_SPI_GLOBAL_NAMES:
                    raise JurisdictionCatalogError(
                        f"SPI package {import_pkg!r} failed AST purity check in "
                        f"{py_path.name}: dynamic execution handle {node.id} forbidden"
                    )
            elif isinstance(node, ast.Attribute):
                base = node.value
                if isinstance(base, ast.Name) and node.attr in (
                    _FORBIDDEN_SPI_ATTRIBUTE_SINKS.get(base.id, frozenset())
                ):
                    raise JurisdictionCatalogError(
                        f"SPI package {import_pkg!r} failed AST purity check in "
                        f"{py_path.name}: process execution call "
                        f"{base.id}.{node.attr}() forbidden"
                    )


def _obligation_module_name(entry: JurisdictionEntry) -> str:
    """Resolve the verified Python module path for an obligation-bearing entry."""
    if entry.obligation_factory == "none":
        raise ValueError(
            f"region {entry.region!r} has obligation_factory 'none' and no obligation module"
        )
    if entry.obligation_factory not in _SUPPORTED_OBLIGATION_FACTORIES:
        raise ValueError(
            f"unknown obligation_factory {entry.obligation_factory!r} for region {entry.region!r}"
        )
    if entry.origin == "in_tree":
        return _IN_TREE_OBLIGATION_MODULES[entry.obligation_factory]
    if entry.kind != "spi" or entry.distribution is None:
        raise ValueError(
            f"package jurisdiction {entry.region!r} with obligation_factory "
            f"{entry.obligation_factory!r} requires kind='spi' and a distribution"
        )
    # Fail closed on digest/non-editable/containment/AST verification BEFORE any import.
    pkg_root = verify_package_entry(
        entry,
        expected_governing_version=entry.target_governing_version,
        require_non_editable=True,
    )
    import_pkg = entry.distribution.replace("-", "_")
    _verify_package_ast(pkg_root, import_pkg=import_pkg)
    return import_pkg


def load_obligation_module(
    region: str,
    *,
    catalog_entry: JurisdictionEntry | None = None,
) -> Any:
    """Load the verified jurisdiction obligation module for ``region``."""
    entry = (
        catalog_entry
        if catalog_entry is not None
        else load_catalog().entry_for(region.strip().upper())
    )
    module_name = _obligation_module_name(entry)
    _register_spi_runtime_hooks()
    # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
    return importlib.import_module(module_name)


def load_obligation_submodule(
    region: str,
    submodule: str,
    *,
    catalog_entry: JurisdictionEntry | None = None,
) -> Any:
    """Load a verified submodule (e.g. ``fria_tier``) inside ``region``'s obligation pack."""
    if (
        not submodule
        or "." in submodule
        or "/" in submodule
        or submodule.startswith("_")
    ):
        raise ValueError(f"invalid obligation submodule name: {submodule!r}")
    entry = (
        catalog_entry
        if catalog_entry is not None
        else load_catalog().entry_for(region.strip().upper())
    )
    base_module = _obligation_module_name(entry)
    _register_spi_runtime_hooks()
    # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
    return importlib.import_module(f"{base_module}.{submodule}")


def _catalog_obligation_factory(entry: JurisdictionEntry) -> JurisdictionFactory:
    if entry.obligation_factory == "none":
        if entry.origin == "package" and entry.kind == "spi":
            # Verify SPI package integrity even if no obligation factory is declared.
            verify_package_entry(
                entry,
                expected_governing_version=entry.target_governing_version,
                require_non_editable=True,
            )
        return _no_obligations(entry.region)

    def build(
        *, consequence_magnitudes: ConsequenceMagnitudes | None
    ) -> JurisdictionContribution:
        mod = load_obligation_module(entry.region, catalog_entry=entry)
        factory = getattr(mod, "contribution", None)
        if not callable(factory):
            raise RuntimeError(
                f"jurisdiction {entry.region!r} obligation module lacks callable 'contribution'"
            )
        built = factory(consequence_magnitudes=consequence_magnitudes)
        if not isinstance(built, JurisdictionContribution):
            raise TypeError(
                f"jurisdiction {entry.region!r} contribution() returned {type(built).__name__}, "
                "expected cage_jurisdiction_spi.JurisdictionContribution"
            )
        return built

    return build


def _build_jurisdictions_map() -> dict[str, JurisdictionFactory]:
    catalog = load_catalog()
    built: dict[str, JurisdictionFactory] = {}
    for region, entry in catalog.jurisdictions.items():
        built[region] = _catalog_obligation_factory(entry)
    return built


#: Region → factory mapping derived from ``config/jurisdictions.json``.
JURISDICTIONS: Mapping[str, JurisdictionFactory] = MappingProxyType(
    _build_jurisdictions_map()
)


def active_region() -> str:
    """The region whose compliance profile ``ControlRegistry`` has loaded.

    Same reader as every other region-dependent control: the region is the one
    ``resolve_deployment_region()`` returned when the profile loaded, and an
    unknown ``CAGE_DEPLOYMENT_REGION`` is refused there, so none is in force here.
    """
    from src.gateway.governance.constants import ControlRegistry

    return ControlRegistry().active_region


def resolve_jurisdiction(
    region: str | None = None,
    *,
    consequence_magnitudes: ConsequenceMagnitudes | None = None,
) -> JurisdictionContribution:
    """Build the contribution for ``region`` (default: :func:`active_region`).

    ``consequence_magnitudes`` is the domain's declared policy, threaded to
    every tier and provider the region builds that checks a consequence
    (``assemble_governor()`` passes the one it assembled). Without it those
    tiers refuse every action.

    Raises:
        ValueError: ``region`` has no entry in the jurisdiction catalog — a
            region the kernel cannot attribute obligations to is refused
            rather than silently treated as obligation-free.
    """
    resolved = (region if region is not None else active_region()).strip().upper()
    catalog = load_catalog()
    catalog_entry = catalog.jurisdictions.get(resolved)
    if catalog_entry is None:
        raise ValueError(
            f"no jurisdiction entry for region {resolved!r}; known: {sorted(catalog.jurisdictions)}"
        )
    factory = _catalog_obligation_factory(catalog_entry)
    result = factory(consequence_magnitudes=consequence_magnitudes)
    return replace(
        result,
        warrant_policy=(
            result.warrant_policy
            if result.warrant_policy is not None
            else catalog_entry.warrant_policy
        ),
        target_governing_version=(
            result.target_governing_version
            if result.target_governing_version is not None
            else catalog_entry.target_governing_version
        ),
    )
