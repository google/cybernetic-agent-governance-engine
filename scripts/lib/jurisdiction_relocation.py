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

"""Pure helpers for ``scripts/measure_jurisdiction_relocation.py``.

Everything here is deterministic and side-effect free (no subprocesses, no
writes): the relocated-artifact map, the planted defects, junit parsing,
outcome comparison, per-failure mechanism classification, gate verdicts and
mutation verdicts. The orchestrator owns process execution and file I/O.

Terminology used throughout:

* **untouched** tree: a clean checkout of the measured revision.
* **relocated** tree: the same revision with the eight ``APAC_MAS``
  jurisdiction artifacts ``git mv``'d, under their legacy basenames, into the
  data directory of a ``cage-jurisdiction-apac-mas`` package. No code change.
* An outcome is *bad* when pytest reports ``failure`` or ``error``.
"""

from __future__ import annotations

import ast
import re
import tempfile
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

# ---------------------------------------------------------------------------
# Relocated artifacts
# ---------------------------------------------------------------------------

#: Package data directory the artifacts move into (legacy basenames kept).
PACKAGE_DATA_DIR = (
    "packages/cage-jurisdiction-apac-mas/src/cage_jurisdiction_apac_mas/data"
)


@dataclass(frozen=True)
class Artifact:
    """One relocated jurisdiction artifact."""

    key: str
    legacy: str
    relocated: str

    @property
    def basename(self) -> str:
        return self.legacy.rsplit("/", 1)[-1]


ARTIFACTS: tuple[Artifact, ...] = (
    Artifact(
        "thresholds_baseline",
        "config/thresholds/APAC_MAS_BASELINE.json",
        f"{PACKAGE_DATA_DIR}/thresholds/APAC_MAS_BASELINE.json",
    ),
    Artifact(
        "compliance_baseline",
        "config/compliance/APAC_MAS_BASELINE.json",
        f"{PACKAGE_DATA_DIR}/compliance/APAC_MAS_BASELINE.json",
    ),
    Artifact(
        "framework_mapping",
        "config/oscal/framework_mappings/MAS_FEAT.json",
        f"{PACKAGE_DATA_DIR}/framework_mappings/MAS_FEAT.json",
    ),
    Artifact(
        "oscal_profile",
        "compliance/oscal/mas-feat-profile.yaml",
        f"{PACKAGE_DATA_DIR}/oscal/mas-feat-profile.yaml",
    ),
    Artifact(
        "oscal_ssp",
        "compliance/oscal/system-security-plan-apac-mas.yaml",
        f"{PACKAGE_DATA_DIR}/oscal/system-security-plan-apac-mas.yaml",
    ),
    Artifact(
        "lula_mas_feat",
        "compliance/lula/lula-validation-mas-feat.yaml",
        f"{PACKAGE_DATA_DIR}/lula/lula-validation-mas-feat.yaml",
    ),
    Artifact(
        "lula_mas_notice655",
        "compliance/lula/lula-validation-mas-notice655.yaml",
        f"{PACKAGE_DATA_DIR}/lula/lula-validation-mas-notice655.yaml",
    ),
    Artifact(
        "lula_mas_trm_s6",
        "compliance/lula/lula-validation-mas-trm-s6.yaml",
        f"{PACKAGE_DATA_DIR}/lula/lula-validation-mas-trm-s6.yaml",
    ),
)

ARTIFACTS_BY_KEY: dict[str, Artifact] = {a.key: a for a in ARTIFACTS}

#: Textual "names a moved file" tokens: every legacy basename plus the
#: ``lula-validation-mas-`` prefix shared by the three moved Lula manifests
#: (which also matches ``lula-validation-mas-*.yaml`` globs).
MOVED_NAME_TOKENS: tuple[str, ...] = (
    *sorted({a.basename for a in ARTIFACTS if not a.basename.startswith("lula-")}),
    "lula-validation-mas-",
)


def names_moved_file(text: str) -> bool:
    """True when ``text`` names a moved artifact by basename or MAS Lula prefix."""
    return any(token in text for token in MOVED_NAME_TOKENS)


def path_for(artifact: Artifact, tree_kind: str) -> str:
    """Repo-relative path of ``artifact`` in a tree of kind untouched/relocated."""
    if tree_kind == "untouched":
        return artifact.legacy
    if tree_kind == "relocated":
        return artifact.relocated
    raise ValueError(f"unknown tree kind {tree_kind!r}")


# ---------------------------------------------------------------------------
# Planted defects (one per artifact)
#
# NOTE (serialization fragility — e.g. lula_gdpr_art22, *_oscal_profile):
# Mutation.pattern matches serialized YAML/JSON text literally. Whenever an
# artifact's formatting, quoting, indentation, or YAML/JSON dumper changes,
# review these anchors (and test_jurisdiction_relocation_harness.py) rather
# than assuming semantic invariance.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Mutation:
    """A planted defect: replace exactly one regex match in one artifact.

    Regex anchors match serialized file text literally and must be reviewed
    whenever an artifact's serialization or formatting changes.
    """

    artifact_key: str
    title: str
    pattern: str
    replacement: str
    intended_check: str
    rationale: str

    def apply(self, text: str) -> str:
        """Return ``text`` with the defect planted; fail closed unless exactly one match."""
        regex = re.compile(self.pattern, re.MULTILINE | re.DOTALL)
        matches = regex.findall(text)
        if len(matches) != 1:
            raise MutationNotApplicableError(
                f"{self.artifact_key}: expected exactly 1 match for the anchor, "
                f"found {len(matches)}"
            )
        mutated = regex.sub(lambda _m: self.replacement, text, count=1)
        if mutated == text:
            raise MutationNotApplicableError(
                f"{self.artifact_key}: mutation is a no-op"
            )
        return mutated


class MutationNotApplicableError(RuntimeError):
    """The anchor text of a planted defect is absent or ambiguous at this revision."""


_ORPHAN_CONTROL = (
    '  "CTRL_BOGUS_999": {\n'
    '    "internal_id": "THR-BOGUS-999",\n'
    '    "primary_framework": "MAS TRM Guidelines \u00a76.3 - Artificial Intelligence '
    'and Machine Learning",\n'
    '    "co_frameworks": [],\n'
    '    "legacy_citation": "ISO 42001 \u00a7A.6.2 (framework-agnostic baseline)",\n'
    '    "scope": "agentic",\n'
    '    "description": "Third-party model inventory attestation for vendor-supplied '
    'AI components."\n'
    "  },\n"
    '  "_hitl": {'
)

MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        artifact_key="thresholds_baseline",
        title=(
            "Misspelt regional override key: `domains.finance.stpa."
            "max_sell_portfolio_fraction` -> `max_sell_portfolo_fraction`"
        ),
        pattern=r'"max_sell_portfolio_fraction": 0\.09,',
        replacement='"max_sell_portfolo_fraction": 0.09,',
        intended_check=(
            'finance threshold schema (`extra="forbid"`, src/cage_finance/thresholds.py) '
            "at governor assembly"
        ),
        rationale=(
            "A misspelt key in a deep-merged regional overlay would silently inherit "
            "the global FIN-1 sell limit instead of the MAS 9% limit; the finance "
            "schema forbids unknown keys precisely so that a misspelt regional "
            "override fails."
        ),
    ),
    Mutation(
        artifact_key="compliance_baseline",
        title="Orphan control key `CTRL_BOGUS_999` (no `GovernanceControl` member)",
        pattern=r'^  "_hitl": \{',
        replacement=_ORPHAN_CONTROL,
        intended_check=(
            "control-registry/enum parity tests (every regional `CTRL_*` key must "
            "have a `GovernanceControl` member)"
        ),
        rationale=(
            "A regional profile entry that no code can reference: the classic drift "
            "between a jurisdiction's control profile and the kernel's control enum."
        ),
    ),
    Mutation(
        artifact_key="framework_mapping",
        title=(
            "UCA-13 routed to an undefined principle (`Accountability A3` -> "
            "`Accountability A4`)"
        ),
        pattern=r'"UCA-13": \[\n      "Ethics E3",\n      "Accountability A3"\n',
        replacement='"UCA-13": [\n      "Ethics E3",\n      "Accountability A4"\n',
        intended_check=(
            "FrameworkRouter mapping tests (every referenced principle has a "
            "control description)"
        ),
        rationale=(
            "A typo in a UCA-to-principle route makes the SSP narrative cite a "
            "principle the mapping does not define."
        ),
    ),
    Mutation(
        artifact_key="oscal_profile",
        title="Duplicate YAML mapping key (`metadata.version` declared twice)",
        pattern=r'^    version: "?0\.1\.0-stub"?\n',
        replacement='    version: "0.1.0-stub"\n    version: "0.2.0-stub"\n',
        intended_check="scripts/check_yaml_unique_keys.py (duplicate-key rejection)",
        rationale=(
            "PyYAML's SafeLoader silently keeps the last duplicate key; the YAML "
            "unique-key gate exists to reject exactly this in compliance artifacts."
        ),
    ),
    Mutation(
        artifact_key="oscal_ssp",
        title="Control-id typo in the APAC_MAS SSP (`sa-11` -> `sa-999`)",
        pattern=r"control-id: sa-11\n",
        replacement="control-id: sa-999\n",
        intended_check=(
            "SSP drift checks (exporter `--check`, OSCAL claim census, committed-SSP "
            "tests, standards-citation gate)"
        ),
        rationale=(
            "The same edit ci.yml plants in the US_FED SSP as its red-before-green "
            "canary, applied to the APAC_MAS SSP: a hand-edited SSP citing a control "
            "that does not exist."
        ),
    ),
    Mutation(
        artifact_key="lula_mas_feat",
        title="Lula domain type Gate W cannot evaluate (`type: api` -> `type: file`)",
        pattern=r"^        domain:\n          type: api\n",
        replacement="        domain:\n          type: file\n",
        intended_check=(
            "Lula manifest tests (every manifest targets a `kubernetes` or `api` "
            "domain; Lula v0.16.0 schema)"
        ),
        rationale=(
            "A manifest whose domain cannot read a live deployment never produces "
            "evidence in Gate W; the Lula tests pin the domain types and the schema."
        ),
    ),
    Mutation(
        artifact_key="lula_mas_notice655",
        title="Rego `validate` rule replaced by a bare `validate := true` stub",
        pattern=r"^              validate if \{\n.*?^              \}\n",
        replacement="              validate := true\n",
        intended_check=(
            "Lula Rego invariants (no bare `validate := true`, exactly one "
            "`validate if {...}`) and scripts/check_lula_stub_count.py (stub ratchet)"
        ),
        rationale=(
            "Short-circuiting a validation to always pass is the stub pattern the "
            "Lula invariant test and the downward-only stub ratchet exist to refuse."
        ),
    ),
    Mutation(
        artifact_key="lula_mas_trm_s6",
        title="Non-empty-evidence guard `count(input.mas_trm_s6_status) > 0` removed",
        pattern=r"^                count\(input\.mas_trm_s6_status\) > 0\n",
        replacement="",
        intended_check=(
            "Lula Rego invariant test (every declared request asserts "
            "`count(input.<request>) > 0`)"
        ),
        rationale=(
            "Dropping the explicit guard removes the refusal of an empty evidence "
            "payload; the Lula invariant test requires the guard for every declared "
            "request."
        ),
    ),
)

MUTATIONS_BY_KEY: dict[str, Mutation] = {m.artifact_key: m for m in MUTATIONS}

# ---------------------------------------------------------------------------
# EU_ECB relocated artifacts & planted defects (Phase 1 PR 8a/8b)
# ---------------------------------------------------------------------------

EU_ECB_PACKAGE_DATA_DIR = (
    "packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/data"
)
EU_ECB_CODE_MOVES: tuple[tuple[str, str], ...] = (
    (
        "src/gateway/governance/jurisdiction/eu_ai_act/__init__.py",
        "packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/__init__.py",
    ),
    (
        "src/gateway/governance/jurisdiction/eu_ai_act/fria_tier.py",
        "packages/cage-jurisdiction-eu-ecb/src/cage_jurisdiction_eu_ecb/fria_tier.py",
    ),
)

EU_ECB_ARTIFACTS: tuple[Artifact, ...] = (
    Artifact(
        "eu_thresholds_baseline",
        "config/thresholds/EU_ECB_BASELINE.json",
        f"{EU_ECB_PACKAGE_DATA_DIR}/thresholds/EU_ECB_BASELINE.json",
    ),
    Artifact(
        "eu_compliance_baseline",
        "config/compliance/EU_ECB_BASELINE.json",
        f"{EU_ECB_PACKAGE_DATA_DIR}/compliance/EU_ECB_BASELINE.json",
    ),
    Artifact(
        "eu_framework_mapping",
        "config/oscal/framework_mappings/EU_AI_ACT.json",
        f"{EU_ECB_PACKAGE_DATA_DIR}/framework_mappings/EU_AI_ACT.json",
    ),
    Artifact(
        "eu_oscal_profile",
        "compliance/oscal/eu-ai-act-profile.yaml",
        f"{EU_ECB_PACKAGE_DATA_DIR}/oscal/eu-ai-act-profile.yaml",
    ),
    Artifact(
        "eu_oscal_ssp",
        "compliance/oscal/system-security-plan-eu-ecb.yaml",
        f"{EU_ECB_PACKAGE_DATA_DIR}/oscal/system-security-plan-eu-ecb.yaml",
    ),
    Artifact(
        "lula_eu_fria",
        "compliance/lula/lula-validation-eu-fria.yaml",
        f"{EU_ECB_PACKAGE_DATA_DIR}/lula/lula-validation-eu-fria.yaml",
    ),
    Artifact(
        "lula_eu_ai_act_art9",
        "compliance/lula/lula-validation-eu-ai-act-art9.yaml",
        f"{EU_ECB_PACKAGE_DATA_DIR}/lula/lula-validation-eu-ai-act-art9.yaml",
    ),
    Artifact(
        "lula_gdpr_art22",
        "compliance/lula/lula-validation-gdpr-art22.yaml",
        f"{EU_ECB_PACKAGE_DATA_DIR}/lula/lula-validation-gdpr-art22.yaml",
    ),
    Artifact(
        "lula_dora_art10",
        "compliance/lula/lula-validation-dora-art10.yaml",
        f"{EU_ECB_PACKAGE_DATA_DIR}/lula/lula-validation-dora-art10.yaml",
    ),
)

EU_ECB_ARTIFACTS_BY_KEY: dict[str, Artifact] = {a.key: a for a in EU_ECB_ARTIFACTS}

EU_ECB_MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        artifact_key="eu_thresholds_baseline",
        title="Misspelt EU drawdown limit key (`limit` -> `limt`)",
        pattern=r'"drawdown": \{\n\s*"limit": 0\.04,',
        replacement='"drawdown": {\n      "limt": 0.04,',
        intended_check="finance threshold schema extra='forbid'",
        rationale="Misspelt regional drawdown key must fail closed rather than inherit US default.",
    ),
    Mutation(
        artifact_key="eu_compliance_baseline",
        title="Orphan EU control key `CTRL_BOGUS_999`",
        pattern=r'^  "_hitl": \{',
        replacement=_ORPHAN_CONTROL,
        intended_check="control-registry/enum parity tests",
        rationale="Orphaned EU regional control key must fail registry parity.",
    ),
    Mutation(
        artifact_key="eu_framework_mapping",
        title="Corrupted UCA-1 article mapping in EU_AI_ACT.json",
        pattern=r'"UCA-1": \[\n\s+"Art\. 9\(5\)",\n\s+"Art\. 14"\n',
        replacement='"UCA-1": [\n      "Art. 9(5)",\n      "Art. 999"\n',
        intended_check="FrameworkRouter and exporter checks",
        rationale="Corrupted UCA mapping in EU_AI_ACT.json must remain visible to exporter tests.",
    ),
    Mutation(
        artifact_key="eu_oscal_profile",
        title="Duplicate YAML version key in eu-ai-act-profile.yaml",
        pattern=r'^    version: "?0\.1\.0-stub"?\n',
        replacement='    version: "0.1.0-stub"\n    version: "0.2.0-stub"\n',
        intended_check="scripts/check_yaml_unique_keys.py",
        rationale="Duplicate mapping key in EU profile must be rejected after relocation.",
    ),
    Mutation(
        artifact_key="eu_oscal_ssp",
        title="Control-id typo in EU_ECB SSP (`sa-11` -> `sa-999`)",
        pattern=r"control-id: sa-11\n",
        replacement="control-id: sa-999\n",
        intended_check="OSCAL SSP exporter and census checks",
        rationale="Invalid control-id in relocated EU_ECB SSP must remain caught.",
    ),
    # Multi-domain manifests (`lula_eu_fria`, `lula_gdpr_art22`) anchor to a single
    # `validate if {` block (`cage-gateway-deployment`) because `EU_ECB_MUTATIONS_BY_KEY`
    # maps 1-to-1 per artifact; behavioural non-vacuity across all Rego blocks (including
    # their `/v1/compliance/region-posture` API rules) is enforced independently by
    # `scripts/check_lula_stub_count.py::verify_rego_non_vacuity()`.
    Mutation(
        artifact_key="lula_eu_fria",
        title="Bare `validate := true` stub in lula-validation-eu-fria.yaml",
        pattern=r'^              validate if \{\n                count\(input\["cage-gateway-deployment"\]\) > 0\n.*?^              \}\n',
        replacement="              validate := true\n",
        intended_check="Lula Rego invariant tests",
        rationale="Replacing EU FRIA Rego rule with trivial stub must fail closed.",
    ),
    Mutation(
        artifact_key="lula_eu_ai_act_art9",
        title="Unsupported domain type (`type: api` -> `type: file`) in EU Art. 9 manifest",
        pattern=r"^        domain:\n          type: api\n",
        replacement="        domain:\n          type: file\n",
        intended_check="EU posture and Lula schema tests",
        rationale="Invalid domain type in EU Art. 9 manifest must fail closed.",
    ),
    Mutation(
        artifact_key="lula_gdpr_art22",
        title="Bare `validate := true` stub in lula-validation-gdpr-art22.yaml",
        pattern=r'^              validate if \{\n                count\(input\["cage-gateway-deployment"\]\) > 0\n.*?^              \}\n',
        replacement="              validate := true\n",
        intended_check="Lula Rego invariant and stub ratchet checks",
        rationale="Replacing GDPR Art. 22 Rego rule with trivial stub must fail closed.",
    ),
    Mutation(
        artifact_key="lula_dora_art10",
        title="Missing empty-input guard in lula-validation-dora-art10.yaml",
        pattern=r"^                count\(input\.dora_art10_status\) > 0\n",
        replacement="",
        intended_check="Lula Rego empty-input guard tests",
        rationale="Dropping empty-evidence guard in DORA Art. 10 manifest must fail closed.",
    ),
)

EU_ECB_MUTATIONS_BY_KEY: dict[str, Mutation] = {
    m.artifact_key: m for m in EU_ECB_MUTATIONS
}

# ---------------------------------------------------------------------------
# US_FED relocated artifacts & planted defects (Phase 1 PR 9a/9b)
# ---------------------------------------------------------------------------

US_FED_PACKAGE_DATA_DIR = (
    "packages/cage-jurisdiction-us-fed/src/cage_jurisdiction_us_fed/data"
)

_US_FED_LULA_NAMES: tuple[str, ...] = (
    # Active (6)
    "ia3",
    "cilium-dpv2",
    "sc8",
    "si2",
    "au12",
    "metrics",
    # SP 800-53 Stubs / Planned (7)
    "sc4",
    "ac2",
    "ac3",
    "cm6",
    "ia5",
    "ir6",
    "ra5",
    # AI 600-1 Stubs kept intact together (5)
    "ai600-confabulation",
    "ai600-data-privacy",
    "ai600-prompt-injection",
    "ai600-human-ai-config",
    "ai600-cbrn",
)


def _us_lula_key(slug: str) -> str:
    return f"lula_{slug.replace('-', '_')}"


US_FED_ARTIFACTS: tuple[Artifact, ...] = (
    Artifact(
        "us_thresholds_baseline",
        "config/thresholds/US_FED_BASELINE.json",
        f"{US_FED_PACKAGE_DATA_DIR}/thresholds/US_FED_BASELINE.json",
    ),
    Artifact(
        "us_compliance_baseline",
        "config/compliance/US_FED_BASELINE.json",
        f"{US_FED_PACKAGE_DATA_DIR}/compliance/US_FED_BASELINE.json",
    ),
    Artifact(
        "us_framework_mapping",
        "config/oscal/framework_mappings/NIST_SP800_53.json",
        f"{US_FED_PACKAGE_DATA_DIR}/framework_mappings/NIST_SP800_53.json",
    ),
    Artifact(
        "us_oscal_profile",
        "compliance/oscal/sp800053-profile.yaml",
        f"{US_FED_PACKAGE_DATA_DIR}/oscal/sp800053-profile.yaml",
    ),
    Artifact(
        "us_oscal_ssp",
        "compliance/oscal/system-security-plan.yaml",
        f"{US_FED_PACKAGE_DATA_DIR}/oscal/system-security-plan.yaml",
    ),
    *(
        Artifact(
            _us_lula_key(slug),
            f"compliance/lula/lula-validation-{slug}.yaml",
            f"{US_FED_PACKAGE_DATA_DIR}/lula/lula-validation-{slug}.yaml",
        )
        for slug in _US_FED_LULA_NAMES
    ),
)

US_FED_ARTIFACTS_BY_KEY: dict[str, Artifact] = {a.key: a for a in US_FED_ARTIFACTS}


def _us_lula_mutation(slug: str) -> Mutation:
    return Mutation(
        artifact_key=_us_lula_key(slug),
        title=f"Bare `validate := true` stub in lula-validation-{slug}.yaml",
        pattern=r"^              validate if \{\n.*?^              \}\n",
        replacement="              validate := true\n",
        intended_check="Lula v0.16.0 schema and Rego invariant tests",
        rationale=(
            f"Replacing US_FED manifest lula-validation-{slug}.yaml Rego rule "
            "with a trivial stub must fail closed after relocation."
        ),
    )


US_FED_MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        artifact_key="us_thresholds_baseline",
        title="Misspelt US_FED confidence floor key (`min_trade_confidence` -> `min_trade_confidenc`)",
        pattern=r'"min_trade_confidence": \{',
        replacement='"min_trade_confidenc": {',
        intended_check="finance threshold schema extra='forbid'",
        rationale="Misspelt US_FED confidence floor key must fail closed rather than silently inheriting global default.",
    ),
    Mutation(
        artifact_key="us_compliance_baseline",
        title="Orphan US_FED control key `CTRL_BOGUS_999`",
        pattern=r'^  "_hitl": \{',
        replacement=_ORPHAN_CONTROL,
        intended_check="control-registry/enum parity tests",
        rationale="Orphaned US_FED compliance control key must fail registry parity.",
    ),
    Mutation(
        artifact_key="us_framework_mapping",
        title="Corrupted UCA-1 control mapping in NIST_SP800_53.json",
        pattern=r'"UCA-1": \[\n\s+"ac-3",\n\s+"sc-4"\n',
        replacement='"UCA-1": [\n      "ac-3",\n      "zz-999"\n',
        intended_check="FrameworkRouter and exporter checks",
        rationale="Corrupted UCA-1 mapping in NIST_SP800_53.json must remain caught by exporter tests.",
    ),
    Mutation(
        artifact_key="us_oscal_profile",
        title="Duplicate YAML version key in sp800053-profile.yaml",
        pattern=r'^    version: "?1\.0\.0-draft"?\n',
        replacement='    version: "1.0.0-draft"\n    version: "2.0.0-draft"\n',
        intended_check="scripts/check_yaml_unique_keys.py",
        rationale="Duplicate mapping key in US_FED SP 800-53 profile must remain rejected after relocation.",
    ),
    Mutation(
        artifact_key="us_oscal_ssp",
        title="Control-id typo in US_FED SSP (`sa-11` -> `sa-999`)",
        pattern=r"control-id: sa-11\n",
        replacement="control-id: sa-999\n",
        intended_check="OSCAL SSP exporter, STPA freshness, and census checks",
        rationale="Invalid control-id in relocated US_FED SSP must remain caught across exporter and freshness gates.",
    ),
    *(_us_lula_mutation(slug) for slug in _US_FED_LULA_NAMES),
)

US_FED_MUTATIONS_BY_KEY: dict[str, Mutation] = {
    m.artifact_key: m for m in US_FED_MUTATIONS
}

# ---------------------------------------------------------------------------
# pytest junit results
# ---------------------------------------------------------------------------


class Outcome(StrEnum):
    """Canonical outcome vocabulary shared by junit tests and gate exit codes."""

    PASSED = "passed"
    SKIPPED = "skipped"
    FAILURE = "failure"
    ERROR = "error"


OUTCOME_RANK: dict[str, int] = {
    Outcome.PASSED: 0,
    Outcome.SKIPPED: 1,
    Outcome.FAILURE: 2,
    Outcome.ERROR: 3,
}
BAD: frozenset[str] = frozenset({Outcome.FAILURE, Outcome.ERROR})
#: Outcome recorded for a collected test that a run never reported.
NOT_REPORTED: Outcome = Outcome.ERROR
NOT_REPORTED_MESSAGE = "not reported by the run (worker crash or collection error)"


def parse_outcome(outcome: str) -> Outcome:
    """Parse ``outcome`` into ``Outcome``, raising ``ValueError`` on unknown values."""
    try:
        return Outcome(outcome)
    except ValueError as exc:
        valid = tuple(o.value for o in Outcome)
        raise ValueError(
            f"Unknown outcome {outcome!r}; expected one of {valid}"
        ) from exc


def validate_outcome(outcome: str | None) -> Outcome | None:
    """Convert ``outcome`` (or ``None``) to ``Outcome``, raising on unknown values."""
    return None if outcome is None else parse_outcome(outcome)


@dataclass(frozen=True)
class CaseResult:
    """Outcome of one test plus the full failure/skip text."""

    outcome: str
    message: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "outcome", parse_outcome(self.outcome))

    @property
    def bad(self) -> bool:
        return self.outcome in BAD


def mangle_nodeid(nodeid: str) -> tuple[str, str]:
    """pytest's junit ``(classname, name)`` for a node ID (mirrors mangle_test_address)."""
    path, bracket, params = nodeid.partition("[")
    names = path.split("::")
    names[0] = re.sub(r"\.py$", "", names[0].replace("/", "."))
    names[-1] += bracket + params
    return ".".join(names[:-1]), names[-1]


def merge_case(existing: CaseResult | None, new: CaseResult) -> CaseResult:
    """Keep the worse of two results for the same test (duplicate junit rows)."""
    if existing is None or OUTCOME_RANK[new.outcome] >= OUTCOME_RANK[existing.outcome]:
        return new
    return existing


def case_from_children(children: Iterable[tuple[str, str, str]]) -> CaseResult:
    """Build a result from ``(tag, message_attr, text)`` triples of a junit testcase."""
    outcome, text = Outcome.PASSED, ""
    for tag, message, body in children:
        if tag in OUTCOME_RANK and OUTCOME_RANK[tag] > OUTCOME_RANK[outcome]:
            outcome = Outcome(tag)
            text = f"{message}\n{body}"
    return CaseResult(outcome, text)


def results_by_nodeid(
    junit: Mapping[tuple[str, str], CaseResult],
    collected: Iterable[str],
) -> dict[str, CaseResult]:
    """Re-key junit results by node ID; uncollected rows keep ``classname::name``."""
    id_of = {mangle_nodeid(n): n for n in collected}
    out: dict[str, CaseResult] = {}
    for key, result in junit.items():
        nodeid = id_of.get(key, f"{key[0]}::{key[1]}")
        out[nodeid] = merge_case(out.get(nodeid), result)
    return out


def unreported(
    collected: Iterable[str], results: Mapping[str, CaseResult]
) -> list[str]:
    """Collected node IDs that a run never reported."""
    return sorted(n for n in collected if n not in results)


def complete_results(
    collected: Sequence[str],
    results: Mapping[str, CaseResult],
    rerun: Mapping[str, CaseResult],
    rerun_files: Iterable[str],
) -> dict[str, CaseResult]:
    """Replace results of re-run files; still-missing tests become NOT_REPORTED errors."""
    files = set(rerun_files)
    out = {n: r for n, r in results.items() if n.split("::", 1)[0] not in files}
    out.update(rerun)
    for nodeid in collected:
        if nodeid not in out:
            out[nodeid] = CaseResult(NOT_REPORTED, NOT_REPORTED_MESSAGE)
    return out


def summarize(
    results: Mapping[str, CaseResult], collected: Iterable[str] | None = None
) -> dict[str, int]:
    """Outcome counts over collected tests; other junit rows are counted apart.

    A crashed xdist session adds rows that are not tests (``pytest::internal
    error`` and an empty ``::`` row); they must not inflate the test totals.
    """
    wanted = None if collected is None else set(collected)
    tests = {n: r for n, r in results.items() if wanted is None or n in wanted}
    counts = Counter(r.outcome for r in tests.values())
    return {
        "passed": counts[Outcome.PASSED],
        "failed": counts[Outcome.FAILURE],
        "errors": counts[Outcome.ERROR],
        "skipped": counts[Outcome.SKIPPED],
        "total": len(tests),
        "junit_rows_not_collected": len(results) - len(tests),
    }


# ---------------------------------------------------------------------------
# Untouched vs relocated comparison
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SerialVerdict:
    """Parallel and serial outcomes of one differing test in both trees."""

    nodeid: str
    untouched_parallel: str
    untouched_serial: str
    relocated_parallel: str
    relocated_serial: str

    @property
    def verdict(self) -> str:
        u_bad = self.untouched_serial in BAD
        r_bad = self.relocated_serial in BAD
        if not u_bad and r_bad:
            return "regression"
        if u_bad and r_bad:
            return "fails in both trees"
        if u_bad and not r_bad:
            return "fixed by the move"
        return "flake (agrees when re-run serially)"


@dataclass
class Comparison:
    """Differential of the relocated tree against the untouched tree."""

    untouched_collected: int
    relocated_collected: int
    vanished: list[str]
    appeared: list[str]
    new_failures: dict[str, CaseResult]
    fixed: list[str]
    newly_skipped: list[str]
    serial: list[SerialVerdict] = field(default_factory=list)
    effective: dict[str, dict[str, int]] = field(default_factory=dict)

    def files(self) -> Counter[str]:
        return Counter(n.split("::", 1)[0] for n in self.new_failures)


def differing_tests(
    untouched: Mapping[str, CaseResult],
    relocated: Mapping[str, CaseResult],
) -> list[str]:
    """Tests to re-run serially: bad in untouched, or outcome differs between trees."""
    out = set()
    for nodeid, u in untouched.items():
        r = relocated.get(nodeid)
        if u.bad or (r is not None and r.outcome != u.outcome):
            out.add(nodeid)
    return sorted(out)


def compare(
    untouched_collected: Sequence[str],
    relocated_collected: Sequence[str],
    untouched: Mapping[str, CaseResult],
    relocated: Mapping[str, CaseResult],
    serial_untouched: Mapping[str, CaseResult] | None = None,
    serial_relocated: Mapping[str, CaseResult] | None = None,
) -> Comparison:
    """Judge every test by its serial outcome when it was re-run serially in both trees."""
    u_eff = dict(untouched)
    r_eff = dict(relocated)
    serial: list[SerialVerdict] = []
    s_u = serial_untouched or {}
    s_r = serial_relocated or {}
    for nodeid in sorted(set(s_u) & set(s_r)):
        serial.append(
            SerialVerdict(
                nodeid,
                untouched[nodeid].outcome if nodeid in untouched else "absent",
                s_u[nodeid].outcome,
                relocated[nodeid].outcome if nodeid in relocated else "absent",
                s_r[nodeid].outcome,
            )
        )
        u_eff[nodeid] = s_u[nodeid]
        r_eff[nodeid] = s_r[nodeid]
    new_failures = {
        n: r for n, r in r_eff.items() if r.bad and n in u_eff and not u_eff[n].bad
    }
    fixed = sorted(
        n for n, u in u_eff.items() if u.bad and n in r_eff and not r_eff[n].bad
    )
    newly_skipped = sorted(
        n
        for n, r in r_eff.items()
        if r.outcome == Outcome.SKIPPED
        and n in u_eff
        and u_eff[n].outcome == Outcome.PASSED
    )
    u_ids, r_ids = set(untouched_collected), set(relocated_collected)
    return Comparison(
        untouched_collected=len(u_ids),
        relocated_collected=len(r_ids),
        vanished=sorted(u_ids - r_ids),
        appeared=sorted(r_ids - u_ids),
        new_failures=dict(sorted(new_failures.items())),
        fixed=fixed,
        newly_skipped=newly_skipped,
        serial=serial,
        effective={
            "untouched": summarize(u_eff, untouched_collected),
            "relocated": summarize(r_eff, relocated_collected),
        },
    )


# ---------------------------------------------------------------------------
# Per-failure mechanism classification
# ---------------------------------------------------------------------------

KERNEL = "kernel-loader"
TEST_LEGACY = "test-legacy-path"
LULA = "lula-discovery"
GATE_SELF_TEST = "gate-self-test"
#: Kernel-loader failure in a test that ``pytest.skip``s when a legacy path is missing.
KERNEL_THEN_SKIP = "kernel-loader-then-skip"
UNCLASSIFIED = "unclassified"

#: (mechanism, detail, regex, match_nodeid). First match wins. Regexes match the
#: full junit failure text (and the node ID where flagged); the specific
#: signatures come first, then the generic fallbacks.
MECHANISM_RULES: tuple[tuple[str, str, str, bool], ...] = (
    (
        KERNEL,
        "regional overlay cannot read the thresholds baseline (ThresholdsConfigurationError)",
        r"ThresholdsConfigurationError",
        False,
    ),
    (
        KERNEL,
        "ControlRegistry cannot find the compliance baseline",
        r"ControlRegistry: regional profile not found",
        False,
    ),
    (
        KERNEL,
        "FrameworkRouter / SSP exporter cannot find the framework mapping",
        r"FrameworkRouter: mapping file not found",
        False,
    ),
    (
        KERNEL,
        "runtime citation silently falls back to ISO 42001 A.9.2",
        r"ISO 42001 A\.9\.2",
        False,
    ),
    (
        GATE_SELF_TEST,
        "OSCAL claim census gate on the live repo",
        r"census|verify-rendered",
        False,
    ),
    (
        GATE_SELF_TEST,
        "POA&M/Lula divergence gate on the live repo",
        r"POA&M rows audited",
        False,
    ),
    (
        GATE_SELF_TEST,
        "APAC workflow Lula-structure step on the live repo",
        r"Validate MAS FEAT Lula manifest structure",
        False,
    ),
    (
        GATE_SELF_TEST,
        "policy-drift gate on the live repo",
        r"drift_main|test_production_domains_pass_policy_drift|\['--domain'",
        False,
    ),
    (
        GATE_SELF_TEST,
        "standards-citation ratchet gate on the live repo",
        r"gate\.main|test_check_standard_citations",
        True,
    ),
    (
        LULA,
        "Lula manifest discovery/count (globs compliance/lula only)",
        r"30 == 33|Scanned 33 manifest|5 == 2|4 >= 7|lula-validation-mas-"
        r"|Manifest count mismatch",
        False,
    ),
    (
        TEST_LEGACY,
        "test opens or lists a moved file by its legacy path",
        r"FileNotFoundError|not found|Missing regional SSP|must contain APAC_MAS_BASELINE",
        False,
    ),
)

_FRAME_RE = re.compile(
    r"^((?:src|tests|scripts|packages)/[^\s:]+\.py):\d+", re.MULTILINE
)


def innermost_frame(text: str) -> str:
    frames = _FRAME_RE.findall(text)
    return frames[-1] if frames else ""


def classify_failure(nodeid: str, text: str) -> tuple[str, str]:
    """Return ``(mechanism, detail)`` for one new failure."""
    for mechanism, detail, regex, with_nodeid in MECHANISM_RULES:
        haystack = f"{nodeid}\n{text}" if with_nodeid else text
        if re.search(regex, haystack):
            return mechanism, detail
    frame = innermost_frame(text)
    if frame.startswith("src/"):
        return KERNEL, f"other runtime reader failure (innermost frame {frame})"
    if frame.startswith("scripts/"):
        return GATE_SELF_TEST, f"other gate failure (innermost frame {frame})"
    return UNCLASSIFIED, "no rule matched"


def split_nodeid(nodeid: str) -> tuple[str, list[str]]:
    """``(file, [Class, ..., function])`` without parametrization."""
    path, _, _params = nodeid.partition("[")
    parts = path.split("::")
    return parts[0], parts[1:]


def function_source(source: str, qualname: Sequence[str]) -> str | None:
    """Source of a (possibly class-nested) test function, or None if absent."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    body: list[ast.stmt] = tree.body
    node: ast.AST | None = None
    for name in qualname:
        node = next(
            (
                n
                for n in body
                if isinstance(n, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
                and n.name == name
            ),
            None,
        )
        if node is None:
            return None
        body = node.body if isinstance(node, ast.ClassDef) else []
    if node is None:
        return None
    return ast.get_source_segment(source, node)


def skips_on_missing_legacy_path(function_source: str | None) -> bool:
    """True when a test ``pytest.skip``s and names a moved artifact's legacy path."""
    if not function_source or "pytest.skip(" not in function_source:
        return False
    return any(a.legacy in function_source for a in ARTIFACTS)


@dataclass(frozen=True)
class ClassifiedFailure:
    nodeid: str
    outcome: str
    mechanism: str
    detail: str
    innermost_frame: str
    file_names_moved_file: bool
    skips_on_legacy_path: bool

    @property
    def bucket(self) -> str:
        """Headline bucket: kernel loaders split by whether the test later skips."""
        if self.mechanism == KERNEL and self.skips_on_legacy_path:
            return KERNEL_THEN_SKIP
        return self.mechanism


def classify_all(
    new_failures: Mapping[str, CaseResult],
    test_sources: Mapping[str, str],
) -> list[ClassifiedFailure]:
    """Classify every new failure; ``test_sources`` maps test file -> untouched text."""
    rows: list[ClassifiedFailure] = []
    for nodeid, result in sorted(new_failures.items()):
        mechanism, detail = classify_failure(nodeid, result.message)
        file, qualname = split_nodeid(nodeid)
        source = test_sources.get(file, "")
        rows.append(
            ClassifiedFailure(
                nodeid=nodeid,
                outcome=result.outcome,
                mechanism=mechanism,
                detail=detail,
                innermost_frame=innermost_frame(result.message),
                file_names_moved_file=names_moved_file(source),
                skips_on_legacy_path=(
                    mechanism == KERNEL
                    and skips_on_missing_legacy_path(function_source(source, qualname))
                ),
            )
        )
    return rows


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateSpec:
    """One gate invocation, run from the tree root with the tree's interpreter."""

    name: str
    args: tuple[str, ...]
    provenance: str
    env: tuple[tuple[str, str], ...] = ()
    module: bool = False
    region: str | None = None
    expected_rc: int = 0


def _ci(name: str, *args: str) -> GateSpec:
    return GateSpec(name, (f"scripts/{name}.py", *args), ".github/workflows/ci.yml")


#: Every Python gate script .github/workflows/ci.yml invokes, with ci.yml's
#: arguments. ``check_trace_conformance.py`` (37th) consumes the compose job's live
#: evidence stream, so the orchestrator runs it on synthetic good/bad streams.
CI_GATES: tuple[GateSpec, ...] = (
    _ci("check_import_boundaries", "--verbose"),
    _ci("check_posture_guard_integrity", "--verbose"),
    _ci("check_model_free_install"),
    _ci("check_conformance_sync"),
    _ci("check_client_sdk_sync", "--verbose"),
    _ci("check_jurisdiction_registry", "--verbose"),
    _ci("check_domain_literals", "--verbose"),
    _ci("check_violation_quarantine_ledger", "--verbose"),
    _ci("check_telemetry_literals", "--verbose"),
    _ci("check_vendor_brands", "--verbose"),
    _ci("check_project_id_hygiene", "--verbose"),
    _ci("check_agents_size", "--verbose"),
    _ci("check_doc_references"),
    _ci("check_standard_citations"),
    _ci("check_partner_headers"),
    _ci("check_yaml_unique_keys", "--verbose"),
    _ci("check_write_only_state", "--verbose"),
    _ci("check_scan_normalization", "--verbose"),
    _ci("check_daemon_lifespans", "--verbose"),
    _ci("check_lula_stub_count"),
    _ci("check_producer_consumer_keys", "--verbose"),
    _ci("check_mechanism_references", "--verbose"),
    _ci(
        "check_oscal_claim_census",
        "--verify-rendered",
        "docs/compliance/OSCAL_EVIDENCE_CLAIM_REGISTER.md",
    ),
    _ci("check_poam_lula_divergence"),
    _ci("check_k8s_terraform_parity"),
    _ci("check_lula_rbac_parity"),
    _ci("check_advisory_traces", "--verbose"),
    _ci("check_poam_sha_citations"),
    _ci("check_fail_closed_coverage", "--verbose"),
    _ci("check_command_payload_hygiene"),
    _ci("check_policy_drift"),
    _ci("check_ftra_registry_staleness", "--strict"),
    _ci("check_apac_mas_posture"),
    _ci("check_eu_ecb_posture"),
    _ci("generate_agent_state_schema", "--check"),
    _ci("check_stpa_freshness", "--verbose"),
    _ci("check_ai600_lula_manifests"),
)

TRACE_CONFORMANCE_SCRIPT = "check_trace_conformance"
RELOCATION_DRY_RUN_SCRIPT = "check_relocation_dry_run"

#: The SSP exporter checks AGENTS.md requires before POAM closure, and the APAC
#: workflow's literal ``--ssp`` drift step.
EXPORTER_GATES: tuple[GateSpec, ...] = (
    *(
        GateSpec(
            f"exporter_check_{region}",
            (),
            "AGENTS.md OSCAL SSP export guardrail",
            region=region,
        )
        for region in ("US_FED", "EU_ECB", "APAC_MAS")
    ),
    GateSpec(
        "exporter_check_apac_ssp_step",
        ("--ssp", "compliance/oscal/system-security-plan-apac-mas.yaml"),
        ".github/workflows/apac-mas-compliance.yml",
        region="APAC_MAS",
    ),
)

#: Python one-liner printing what the import-time HITL loader resolves per region.
CITATION_PROBE = (
    "import json\n"
    "from src.gateway.governance import constants as c\n"
    "from src.gateway.governance.prompt_injection_detector import get_injection_citation\n"
    "print(json.dumps({r: {\n"
    "    'pii_retention_authority': c.PII_RETENTION_AUTHORITY.get(r, "
    "c.PII_RETENTION_AUTHORITY_DEFAULT),\n"
    "    'injection_citation': get_injection_citation(r),\n"
    "    'hitl_sla_hours_entry': c.HITL_SLA_HOURS.get(r),\n"
    "} for r in ('US_FED', 'EU_ECB', 'APAC_MAS')}, sort_keys=True))\n"
)

_CI_SCRIPT_RE = re.compile(r"scripts/([A-Za-z0-9_]+)\.py")


def ci_gate_inventory(ci_yml_text: str) -> dict[str, list[str]]:
    """Python scripts ci.yml names vs the gates this harness runs."""
    in_ci = sorted(set(_CI_SCRIPT_RE.findall(ci_yml_text)))
    covered = {g.name for g in CI_GATES} | {
        TRACE_CONFORMANCE_SCRIPT,
        RELOCATION_DRY_RUN_SCRIPT,
    }
    return {
        "in_ci_yml": in_ci,
        "covered": sorted(set(in_ci) & covered),
        "not_covered": sorted(set(in_ci) - covered),
        "not_in_ci_yml": sorted((covered - {RELOCATION_DRY_RUN_SCRIPT}) - set(in_ci)),
    }


_NORMALIZERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
        ),
        "<TS>",
    ),
    (re.compile(r'"(timestamp|generated_at|exported_at)": "[^"]*"'), r'"\1": "<TS>"'),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:s|ms|seconds)\b"), "<DUR>"),
)


def normalize_output(
    text: str, tree_root: str, workdir: str, temp_root: str | None = None
) -> str:
    """Strip tree paths, timestamps, durations and temp dirs before diffing outputs.

    ``temp_root`` defaults to the platform temp directory (``tempfile.gettempdir()``);
    per-run temp entries below it (``<temp_root>/tmpab12``) become ``<TMP>``.
    """
    text = text.replace(tree_root, "<TREE>").replace(workdir, "<WORKDIR>")
    for regex, repl in _NORMALIZERS:
        text = regex.sub(repl, text)
    root = (temp_root or tempfile.gettempdir()).rstrip("/")
    return re.sub(re.escape(root) + r"/[A-Za-z0-9_.-]+", "<TMP>", text)


@dataclass(frozen=True)
class GateRun:
    """One gate execution: exit code, normalized output, moved artifacts it read."""

    name: str
    rc: int
    output: str
    moved_reads: tuple[str, ...]
    expected_rc: int = 0


def gate_verdict(untouched: GateRun, relocated: GateRun, expected_rc: int = 0) -> str:
    """Classify one gate's behaviour across the move."""
    if untouched.rc != expected_rc:
        return "already failing in the untouched tree"
    if relocated.rc != expected_rc:
        return "fails after the move"
    if len(relocated.moved_reads) < len(untouched.moved_reads):
        return "passes with reduced coverage"
    if relocated.output != untouched.output:
        return "passes, output changed"
    return "unchanged"


def moved_artifacts_read(paths: Iterable[str]) -> tuple[str, ...]:
    """Artifact keys among repo-relative paths read (legacy or relocated location)."""
    wanted = {a.legacy: a.key for a in ARTIFACTS} | {
        a.relocated: a.key for a in ARTIFACTS
    }
    return tuple(sorted({wanted[p] for p in paths if p in wanted}))


# ---------------------------------------------------------------------------
# Mutation verdicts
# ---------------------------------------------------------------------------

DETECTED_BOTH = "detected in both trees"
LOST_PASSING = "lost: still passes in the relocated tree"
LOST_FAILING = "lost: already failing in the relocated tree"
LOST_UNCOLLECTED = "lost: no longer collected in the relocated tree"
NEW_IN_RELOCATED = "detected only in the relocated tree"


def detects(base: str | None, mutated: str | None) -> bool:
    """A detector fires when a non-bad outcome turns bad under the mutation."""
    base_v = validate_outcome(base)
    mutated_v = validate_outcome(mutated)
    return (
        base_v is not None
        and mutated_v is not None
        and base_v not in BAD
        and mutated_v in BAD
    )


def detector_category(
    untouched_base: str | None,
    untouched_mut: str | None,
    relocated_base: str | None,
    relocated_mut: str | None,
) -> str | None:
    """Category of one detector for one mutation, or None when it detects nowhere.

    Outcomes are ``Outcome`` values (or ``None`` when not collected / not run
    in that tree); unknown non-``None`` values raise ``ValueError``.
    """
    in_untouched = detects(untouched_base, untouched_mut)
    in_relocated = detects(relocated_base, relocated_mut)
    rel_base_v = validate_outcome(relocated_base)
    if in_untouched and in_relocated:
        return DETECTED_BOTH
    if in_relocated:
        return NEW_IN_RELOCATED
    if not in_untouched:
        return None
    if rel_base_v is None:
        return LOST_UNCOLLECTED
    if rel_base_v in BAD:
        return LOST_FAILING
    return LOST_PASSING


def rc_outcome(rc: int | None, expected_rc: int = 0) -> Outcome | None:
    """Map a gate exit code onto the canonical ``Outcome`` domain."""
    if rc is None:
        return None
    return Outcome.PASSED if rc == expected_rc else Outcome.FAILURE


def artifact_verdict(categories: Iterable[str]) -> str:
    """Per-artifact headline from its detectors' categories."""
    cats = set(categories)
    if not cats:
        return "unguarded (nothing detects it in the untouched tree)"
    in_untouched = cats - {NEW_IN_RELOCATED}
    if not in_untouched:
        return "unguarded in the untouched tree; detected only after the move"
    if DETECTED_BOTH in cats:
        return "still detected after the move"
    return "detection lost by the move"


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------


def md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def md_table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join("---" for _ in header) + "|",
    ]
    lines.extend(
        "| " + " | ".join(md_escape(str(c)) for c in row) + " |" for row in rows
    )
    return "\n".join(lines)


def tsv(header: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    def cell(value: object) -> str:
        return str(value).replace("\t", " ").replace("\n", " ")

    out = ["\t".join(header)]
    out.extend("\t".join(cell(c) for c in row) for row in rows)
    return "\n".join(out) + "\n"


def relpath_under(path: str, root: Path) -> str | None:
    """``path`` relative to ``root`` (both resolved), or None when outside it."""
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
