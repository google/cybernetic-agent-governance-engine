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

"""check_command_payload_hygiene.py — Reproducible Command/Payload Contract Mirror (POAM-2026-214 / POAM-2026-258)

Pure-stdlib property mirror for the external pre-execution command guard's
path-vs-payload separation, group-aware ``gh`` write classification and flag
parsing, upload-intended ``ask`` vs. public ``deny`` routing, 0-commit
``git push`` fail-closed invariant, and chained ``git commit && git push``
deny scoped per repository root.

Shared Option-Set & Shape Contract (Lockstep with External Guard)
-----------------------------------------------------------------------
* **Always-file long flags:** ``--body-file``, ``--input``, ``--notes-file``,
  and ``--from-file`` (space-separated and ``=`` forms).
* **Subcommand-gated ``@file`` vs. plain-path flags (``-F``, ``--field``):**
  * ``group in {"api", "workflow"}``: ``-F`` and ``--field`` resolve ``@<path>`` /
    ``<key>=@<path>`` (space-separated, ``=``-joined, and attached ``-F@<path>`` /
    ``-F<key>=@<path>``). Values without ``@`` stay in scanned inline text.
  * Other ``gh`` subcommands (``release``, ``agent-task``, ``pr``, ``issue``):
    ``-F`` treats its value as a plain filename (matching ``--notes-file``,
    ``--from-file``, and ``--body-file``); ``--field`` is ignored outside
    ``api``/``workflow``.
* **Group-gated file flags:**
  * ``group == "pr"``: ``-T`` / ``--template`` reads a template file. In
    ``gh api``, ``-t`` / ``--template`` is a Go output format string and stays
    scanned inline.
  * ``group in {"secret", "variable"}``: ``-f`` / ``--env-file`` reads a
    dotenv file and routes findings to ``ask_findings`` (upload-intended,
    matching the external ``ask_sc`` second ``Scanner`` rather than ``deny``).
    In ``api`` / ``workflow`` / ``pr`` etc., ``-f`` / ``--raw-field`` is a
    static string or non-file flag and stays scanned inline.
* **Group-aware write classification (``GH_GROUP_WRITE_VERBS``):**
  Classifies ``gh workflow run`` as a write while leaving ``gh run view`` /
  ``gh workflow view`` read-only, plus ``api`` method/payload write detection.
"""

from __future__ import annotations

import re
import shlex
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.check_project_id_hygiene import PROHIBITED_IDENTIFIERS  # noqa: E402

_SHELL_SEPARATORS = frozenset({";", "&&", "||", "|"})

#: File-payload options and group-scoped shapes mirrored in lockstep with the
#: external guard after Patches 1, 2, 3a, group-aware write detection, and 3b.
SUPPORTED_FILE_PAYLOAD_OPTIONS: tuple[str, ...] = (
    "--body-file",
    "--input",
    "--notes-file",
    "--from-file",
    "--template (pr)",
    "--env-file (secret/variable)",
    "-F",
    "--field @",
    "-f (secret/variable)",
    "-T (pr)",
)

GH_AT_VALUE_GROUPS: frozenset[str] = frozenset({"api", "workflow"})
GH_ENV_FILE_GROUPS: frozenset[str] = frozenset({"secret", "variable"})
GH_GROUP_WRITE_VERBS: dict[str, frozenset[str]] = {
    "workflow": frozenset({"run"}),
    "release": frozenset({"create", "edit", "upload"}),
    "agent-task": frozenset({"create"}),
    "secret": frozenset({"set", "delete"}),
    "variable": frozenset({"set", "delete"}),
    "pr": frozenset({"create", "comment", "edit", "merge", "review", "revert"}),
    "issue": frozenset(
        {"create", "comment", "edit", "close", "reopen", "transfer", "develop"}
    ),
    "gist": frozenset({"create", "edit"}),
}

_PLAIN_PATH_FLAGS = frozenset({"--body-file", "--input", "--notes-file", "--from-file"})
_PR_TEMPLATE_FLAGS = frozenset({"--template", "-T"})
_ENV_FILE_FLAGS = frozenset({"--env-file", "-f"})
_API_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_GUARDED_SINK_BASENAMES = frozenset(
    {
        "git",
        "gh",
        "kubectl",
        "gcloud",
        "terraform",
        "helm",
        "deploy_all.sh",
        "deploy_bg.sh",
        "staging_lifecycle.sh",
    }
)
_QUOTED_HEREDOC_START_RE = re.compile(r"<<-?\s*(?:'([^'\n]+)'|\"([^\"\n]+)\")")
_VAR_ASSIGN_RE = re.compile(
    r"(?:^|[;&|()\s])(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)="
)
_VAR_CONCAT_RE = re.compile(
    r"(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*[^}]*\})"
    r"[\"']{0,2}"
    r"(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*[^}]*\})"
)
_CMD_SUB_RE = re.compile(r"\$\(|`")
_ENCODING_WRAPPER_RE = re.compile(
    r"\bbase64\s+(?:-[^\n]*d|--decode)\b|\bxxd\b|\bopenssl\s+enc\s+[^\n]*-d\b|"
    r"\bpython(?:\d+(?:\.\d+)*)?\b[^\n]*-c\b[^\n]*\bb64decode\b"
)
_EVAL_RE = re.compile(r"(?:^|[;&|(\s])eval(?:\s|$)")
_PRINTF_RE = re.compile(r"(?:^|[;&|(\s])printf(?:\s|$)")
_CRUDE_SINK_RE = re.compile(
    r"\b(git|gh|kubectl|gcloud|terraform|helm|deploy_all\.sh|deploy_bg\.sh|"
    r"staging_lifecycle\.sh)\b"
)
_PAYLOAD_VAR_FLAGS = frozenset(
    {
        "-m",
        "--message",
        "-b",
        "--body",
        "-t",
        "--title",
        "-n",
        "--notes",
        "-F",
        "--field",
        "-f",
        "--raw-field",
    }
)
_VAR_REF_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[^}]*)\}"
)


_SHELL_INTERPRETER_HEREDOC_RE = re.compile(
    r"\b(?:bash|sh|zsh|dash|ksh|eval|python(?:\d+(?:\.\d+)*)?)\b"
)
DYNAMIC_ASSEMBLY_DETECTOR_SPEC: dict[str, Any] = {
    "guarded_sink_basenames": sorted(_GUARDED_SINK_BASENAMES),
    "payload_var_flags": sorted(_PAYLOAD_VAR_FLAGS),
    "quoted_heredoc_start": _QUOTED_HEREDOC_START_RE.pattern,
    "shell_interpreter_heredoc": _SHELL_INTERPRETER_HEREDOC_RE.pattern,
    "var_assign": _VAR_ASSIGN_RE.pattern,
    "var_concat": _VAR_CONCAT_RE.pattern,
    "cmd_sub": _CMD_SUB_RE.pattern,
    "encoding_wrapper": _ENCODING_WRAPPER_RE.pattern,
    "eval": _EVAL_RE.pattern,
    "printf": _PRINTF_RE.pattern,
    "crude_sink": _CRUDE_SINK_RE.pattern,
    "var_ref": _VAR_REF_RE.pattern,
}


@dataclass(frozen=True)
class CommandAuditOutcome:
    """Structured command/payload audit outcome separating deny vs. ask verdicts."""

    deny_violations: tuple[str, ...]
    ask_findings: tuple[str, ...] = ()
    gh_is_write: bool | None = None


def _split_shell_segments(cmdline: str) -> list[list[str]]:
    lexer = shlex.shlex(cmdline, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    segments: list[list[str]] = []
    current: list[str] = []
    for token in lexer:
        if token in _SHELL_SEPARATORS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def _extract_at_path(value: str) -> tuple[str, str] | None:
    if value.startswith("@"):
        return ("@", value[1:])
    if "=@" in value:
        key, _, path = value.partition("=@")
        return (f"{key}=@", path)
    return None


def _extract_gh_group_verb(tokens: Sequence[str]) -> tuple[str | None, str | None]:
    group: str | None = None
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            break
        if tok in {"-R", "--repo", "--hostname"}:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        if group is None:
            group = tok
            if group == "api":
                return ("api", None)
        else:
            return (group, tok)
        idx += 1
    return (group, None)


def _is_gh_write_invocation(
    tokens: Sequence[str], group: str | None, verb: str | None
) -> bool:
    if group == "api":
        method = "GET"
        has_payload_flag = False
        idx = tokens.index("api", 1) + 1 if "api" in tokens[1:] else 2
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-X", "--method"} and idx + 1 < len(tokens):
                method = tokens[idx + 1].upper()
                idx += 2
                continue
            if tok.startswith(("--method=", "-X")) and len(tok) > 2:
                method = tok.split("=", 1)[1].upper() if "=" in tok else tok[2:].upper()
            if tok in {
                "-f",
                "-F",
                "--field",
                "--raw-field",
                "--input",
            } or tok.startswith(("-f", "-F", "--field=", "--raw-field=", "--input=")):
                has_payload_flag = True
            idx += 1
        return method in _API_WRITE_METHODS or has_payload_flag
    if group is None or verb is None:
        return False
    return verb in GH_GROUP_WRITE_VERBS.get(group, ())


def _strip_quoted_heredocs(cmdline: str) -> str:
    """Redact bodies of inert quoted data heredocs for dynamic-assembly detection.

    Scope boundary (POAM-2026-257):
    - Denylist / prohibited-token scanning ALWAYS inspects the unredacted raw
      command line (quoted heredoc bodies never bypass secret/leak scanning).
    - Redaction applies ONLY inside ``detect_dynamic_assembly_findings()`` for
      non-shell data sinks (e.g. ``git commit -F - <<'EOF'``,
      ``gh pr create --body-file - <<'EOF'``) where POSIX shells do not expand
      ``$`` or ``$(...)`` inside quoted heredocs.
    - Quoted heredocs opened on shell/interpreter lines (``bash <<'EOF'``,
      ``sh <<'EOF'``, ``python3 <<'EOF'``, ``eval <<'EOF'``) are NOT redacted
      so encoded/assembled payloads fed to an interpreter remain detected.
    """
    lines = cmdline.splitlines(keepends=True)
    out: list[str] = []
    delim: str | None = None
    strip_tabs = False
    for line in lines:
        if delim is not None:
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate.rstrip("\r\n") == delim:
                delim = None
                out.append(line)
            else:
                out.append("\n" if line.endswith("\n") else "")
            continue
        out.append(line)
        m = _QUOTED_HEREDOC_START_RE.search(line)
        if m and not _SHELL_INTERPRETER_HEREDOC_RE.search(line[: m.start()]):
            delim = m.group(1) or m.group(2)
            strip_tabs = "<<-" in line[m.start() : m.end()]
    return "".join(out)


def _segment_has_guarded_sink(tokens: Sequence[str]) -> bool:
    if not tokens:
        return False
    idx = 0
    while idx < len(tokens) and (
        re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx])
        or Path(tokens[idx]).name
        in {
            "sudo",
            "env",
            "command",
            "exec",
            "time",
            "nohup",
            "nice",
            "builtin",
            "caffeinate",
        }
    ):
        idx += 1
    if idx >= len(tokens):
        return False
    head = Path(tokens[idx]).name
    if head in _GUARDED_SINK_BASENAMES:
        return True
    if _VAR_REF_RE.search(tokens[idx]) or _CMD_SUB_RE.search(tokens[idx]):
        return True
    if head in {"bash", "sh", "zsh", "dash", "ksh"} and any(
        _CRUDE_SINK_RE.search(t) for t in tokens[idx + 1 :]
    ):
        return True
    return False


def detect_dynamic_assembly_findings(cmdline: str) -> list[str]:
    """Detect POAM-2026-257 dynamic argument assembly targeting guarded sinks.

    Surfaces ``printf`` assembly, ``eval``, encoding wrappers (``base64 -d`` /
    ``xxd`` / inline ``b64decode``), command substitution, and split-literal
    variable concatenation targeting ``git`` / ``gh`` / deployment sinks while
    redacting inert quoted non-shell data heredoc bodies (``<<'EOF'``) and
    leaving standalone ``printf`` logging unflagged. Intended for ``force_ask``
    / observe-only staging (``ask_findings``).

    Scope boundary: quoted data heredocs opened by ``git`` / ``gh`` are treated
    as unexpanded text by ``detect_dynamic_assembly_findings()`` (still scanned
    in full by literal denylist checks in :func:`_inspect_segment`), whereas
    quoted heredocs fed directly into shells/interpreters (``bash <<'EOF'``,
    ``sh <<'EOF'``) remain unredacted.
    """
    scan_text = _strip_quoted_heredocs(cmdline)
    findings: list[str] = []

    if _SHELL_INTERPRETER_HEREDOC_RE.search(scan_text) and _ENCODING_WRAPPER_RE.search(
        scan_text
    ):
        findings.append(
            "POAM-2026-257 dynamic assembly (force_ask): encoding wrapper inside shell/interpreter invocation"
        )

    try:
        segments = _split_shell_segments(scan_text)
    except ValueError:
        segments = []

    sink_segments = [seg for seg in segments if _segment_has_guarded_sink(seg)]
    has_sink = bool(sink_segments) or bool(_CRUDE_SINK_RE.search(scan_text))
    if not has_sink:
        # Also catch shell-only dynamic execution such as `base64 -d | sh` or `eval "$cmd"`.
        if _ENCODING_WRAPPER_RE.search(scan_text) and re.search(
            r"\|\s*(?:sh|bash|zsh|dash|ksh|eval|xargs)\b", scan_text
        ):
            findings.append(
                "POAM-2026-257 dynamic assembly (force_ask): encoding wrapper piped to shell/eval"
            )
        return findings

    assigned_vars = set(_VAR_ASSIGN_RE.findall(scan_text))
    if _EVAL_RE.search(scan_text):
        findings.append(
            "POAM-2026-257 dynamic assembly (force_ask): eval used with guarded sink"
        )
    if _PRINTF_RE.search(scan_text):
        findings.append(
            "POAM-2026-257 dynamic assembly (force_ask): printf formatting used with guarded sink"
        )
    if _ENCODING_WRAPPER_RE.search(scan_text):
        findings.append(
            "POAM-2026-257 dynamic assembly (force_ask): encoding wrapper used with guarded sink"
        )

    for seg in sink_segments:
        seg_text = " ".join(seg)
        if _CMD_SUB_RE.search(seg_text):
            findings.append(
                "POAM-2026-257 dynamic assembly (force_ask): command substitution in guarded sink"
            )
            break
        if _VAR_CONCAT_RE.search(seg_text):
            findings.append(
                "POAM-2026-257 dynamic assembly (force_ask): split-literal variable concatenation in guarded sink"
            )
            break
        if assigned_vars and any(
            v in assigned_vars
            for tok in seg
            for m in _VAR_REF_RE.finditer(tok)
            for v in (m.group(1) or m.group(2),)
            if v
        ):
            findings.append(
                "POAM-2026-257 dynamic assembly (force_ask): assigned variable expanded in guarded sink"
            )
            break
        for i, tok in enumerate(seg):
            flag = tok.split("=", 1)[0]
            if flag in _PAYLOAD_VAR_FLAGS:
                val = (
                    tok.split("=", 1)[1]
                    if "=" in tok
                    else (seg[i + 1] if i + 1 < len(seg) else "")
                )
                if _VAR_REF_RE.search(val):
                    findings.append(
                        "POAM-2026-257 dynamic assembly (force_ask): unexpanded variable in guarded payload flag"
                    )
                    break

    return findings


def _git_repo_key(directory: Path) -> Path:
    resolved = directory.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return candidate
    return resolved


def _parse_git_segment(tokens: Sequence[str], cwd: Path) -> tuple[str | None, Path]:
    if not tokens or Path(tokens[0]).name != "git":
        return (None, cwd)
    git_dir = cwd
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-C" and idx + 1 < len(tokens):
            git_dir = git_dir / Path(tokens[idx + 1]).expanduser()
            idx += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            git_dir = git_dir / Path(tok[2:]).expanduser()
            idx += 1
            continue
        if tok in {"-c", "--git-dir", "--work-tree", "--namespace"} and idx + 1 < len(
            tokens
        ):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return (tok, git_dir)
    return (None, git_dir)


def _consume_gh_file_option(
    tokens: Sequence[str],
    idx: int,
    group: str | None,
) -> tuple[str, str | None, bool, int] | None:
    """Parse a gh file-reference option at ``tokens[idx]``.

    Returns ``(scrubbed_stub, raw_path_or_none, is_upload_intended, next_idx)``
    or ``None`` if ``tokens[idx]`` stays inline in command text.
    """
    tok = tokens[idx]
    has_next = idx + 1 < len(tokens)
    next_val = tokens[idx + 1] if has_next else ""

    if tok in _PLAIN_PATH_FLAGS and has_next:
        if next_val == "-":
            return (f"{tok} -", None, False, idx + 2)
        return (tok, next_val, False, idx + 2)
    if any(tok.startswith(f"{flag}=") for flag in _PLAIN_PATH_FLAGS):
        prefix, _, path_val = tok.partition("=")
        if path_val == "-":
            return (tok, None, False, idx + 1)
        return (f"{prefix}=", path_val, False, idx + 1)

    if group == "pr":
        if tok in _PR_TEMPLATE_FLAGS and has_next:
            return (tok, None if next_val == "-" else next_val, False, idx + 2)
        if tok.startswith(("--template=", "-T=")):
            prefix, _, path_val = tok.partition("=")
            return (
                tok if path_val == "-" else f"{prefix}=",
                None if path_val == "-" else path_val,
                False,
                idx + 1,
            )

    if group in GH_ENV_FILE_GROUPS:
        if tok in _ENV_FILE_FLAGS and has_next:
            return (tok, None if next_val == "-" else next_val, True, idx + 2)
        if tok.startswith(("--env-file=", "-f=")):
            prefix, _, path_val = tok.partition("=")
            return (
                tok if path_val == "-" else f"{prefix}=",
                None if path_val == "-" else path_val,
                True,
                idx + 1,
            )

    is_at_group = group in GH_AT_VALUE_GROUPS
    if (tok == "-F" or (tok == "--field" and is_at_group)) and has_next:
        if is_at_group:
            extracted = _extract_at_path(next_val)
            if extracted is not None and extracted[1] != "-":
                return (f"{tok} {extracted[0]}", extracted[1], False, idx + 2)
            return (f"{tok} {next_val}", None, False, idx + 2)
        return (tok, None if next_val == "-" else next_val, False, idx + 2)

    if tok.startswith("-F=") or (tok.startswith("--field=") and is_at_group):
        prefix, _, rhs = tok.partition("=")
        if is_at_group:
            extracted = _extract_at_path(rhs)
            if extracted is not None and extracted[1] != "-":
                return (f"{prefix}={extracted[0]}", extracted[1], False, idx + 1)
            return (tok, None, False, idx + 1)
        return (f"{prefix}=", None if rhs == "-" else rhs, False, idx + 1)

    if tok.startswith("-F") and len(tok) > 2:
        attached = tok[2:]
        if is_at_group:
            extracted = _extract_at_path(attached)
            if extracted is not None and extracted[1] != "-":
                return (f"-F{extracted[0]}", extracted[1], False, idx + 1)
            return (tok, None, False, idx + 1)
        return ("-F", None if attached == "-" else attached, False, idx + 1)

    return None


def _inspect_segment(
    tokens: Sequence[str],
    *,
    cwd: Path,
    prohibited_identifiers: Sequence[str],
    unpushed_commit_count: int | None,
    pending_commits: set[Path] | None = None,
) -> tuple[list[str], list[str], bool | None]:
    """Scan tokens after excising subcommand-aware file paths, returning (deny, ask, gh_is_write)."""
    deny_violations: list[str] = []
    ask_findings: list[str] = []
    git_sub, git_dir = _parse_git_segment(tokens, cwd)
    if git_sub == "commit" and pending_commits is not None:
        pending_commits.add(_git_repo_key(git_dir))
    elif git_sub == "push":
        if pending_commits is not None and _git_repo_key(git_dir) in pending_commits:
            deny_violations.append(
                "git push guard refused chained git commit && git push (split commit and push)"
            )
        elif unpushed_commit_count == 0:
            deny_violations.append(
                "git push guard refused vacuous 0-commit scan (split commit and push)"
            )

    scrubbed_tokens: list[str] = []
    referenced_files: list[tuple[str, bool]] = []
    is_gh = bool(tokens) and Path(tokens[0]).name == "gh"
    group, verb = _extract_gh_group_verb(tokens) if is_gh else (None, None)
    gh_is_write = _is_gh_write_invocation(tokens, group, verb) if is_gh else None

    idx = 0
    while idx < len(tokens):
        if is_gh:
            consumed = _consume_gh_file_option(tokens, idx, group)
            if consumed is not None:
                stub, raw_path, is_ask_only, next_idx = consumed
                scrubbed_tokens.append(stub)
                if raw_path:
                    referenced_files.append((raw_path, is_ask_only))
                idx = next_idx
                continue
        scrubbed_tokens.append(tokens[idx])
        idx += 1

    scrubbed_text = " ".join(scrubbed_tokens)
    for ident in prohibited_identifiers:
        if ident in scrubbed_text:
            deny_violations.append(
                f"command arguments/data contain prohibited identifier {ident!r}"
            )

    for raw_path, is_ask_only in referenced_files:
        resolved = Path(raw_path)
        if not resolved.is_absolute():
            resolved = cwd / resolved
        try:
            payload = resolved.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            deny_violations.append(
                f"referenced payload file {raw_path!r} unreadable (fail closed): {exc}"
            )
            continue
        for ident in prohibited_identifiers:
            if ident in payload:
                if is_ask_only:
                    ask_findings.append(
                        f"upload-intended file {raw_path!r} contains prohibited identifier {ident!r}"
                    )
                else:
                    deny_violations.append(
                        f"referenced payload {raw_path!r} contains prohibited identifier {ident!r}"
                    )
    return deny_violations, ask_findings, gh_is_write


def audit_command_payloads_outcome(
    cmdline: str,
    *,
    cwd: Path | None = None,
    prohibited_identifiers: Sequence[str] = PROHIBITED_IDENTIFIERS,
    unpushed_commit_count: int | None = None,
) -> CommandAuditOutcome:
    """Audit a shell command line returning separate deny violations and upload-intended asks."""
    current_dir = cwd if cwd is not None else Path(".")
    deny_violations: list[str] = []
    ask_findings: list[str] = []
    seen_gh_write: bool | None = None
    pending_commits: set[Path] = set()
    ask_findings.extend(detect_dynamic_assembly_findings(cmdline))
    try:
        segments = _split_shell_segments(cmdline)
    except ValueError as exc:
        deny_violations.append(f"unparseable shell command line (fail closed): {exc}")
        for ident in prohibited_identifiers:
            if ident in cmdline:
                deny_violations.append(
                    f"raw command line contains prohibited identifier {ident!r}"
                )
        return CommandAuditOutcome(
            deny_violations=tuple(deny_violations),
            ask_findings=(),
            gh_is_write=None,
        )

    for segment in segments:
        if segment and Path(segment[0]).name in {"cd", "pushd"}:
            target = segment[1] if len(segment) > 1 else str(Path.home())
            current_dir = current_dir / Path(target).expanduser()
            continue
        seg_deny, seg_ask, seg_gh_write = _inspect_segment(
            segment,
            cwd=current_dir,
            prohibited_identifiers=prohibited_identifiers,
            unpushed_commit_count=unpushed_commit_count,
            pending_commits=pending_commits,
        )
        deny_violations.extend(seg_deny)
        ask_findings.extend(seg_ask)
        if seg_gh_write is not None:
            seen_gh_write = bool(seen_gh_write) or seg_gh_write
    return CommandAuditOutcome(
        deny_violations=tuple(deny_violations),
        ask_findings=tuple(ask_findings),
        gh_is_write=seen_gh_write,
    )


def audit_command_payloads(
    cmdline: str,
    *,
    cwd: Path | None = None,
    prohibited_identifiers: Sequence[str] = PROHIBITED_IDENTIFIERS,
    unpushed_commit_count: int | None = None,
) -> list[str]:
    """Audit a shell command line and return fail-closed deny violations.

    Mirrors the external pre-execution command guard contract across ``POAM-2026-214``
    and ``POAM-2026-258``: clean payloads at paths matching a denylist token pass,
    leaks inside referenced public payloads/inline flags/heredocs and 0-commit
    ``git push`` calls fail closed in ``deny_violations``, and matches inside
    upload-intended ``--env-file`` / ``secret|variable -f`` files route to
    :attr:`CommandAuditOutcome.ask_findings` rather than ``deny_violations``.
    """
    return list(
        audit_command_payloads_outcome(
            cmdline,
            cwd=cwd,
            prohibited_identifiers=prohibited_identifiers,
            unpushed_commit_count=unpushed_commit_count,
        ).deny_violations
    )


def main() -> int:
    """Verify standalone command/payload contract invariants without PYTHONPATH."""
    import tempfile

    if not PROHIBITED_IDENTIFIERS:
        sys.stderr.write("ERROR: PROHIBITED_IDENTIFIERS must be non-empty.\n")
        return 1
    if len(SUPPORTED_FILE_PAYLOAD_OPTIONS) < 10:
        sys.stderr.write("ERROR: SUPPORTED_FILE_PAYLOAD_OPTIONS incomplete.\n")
        return 1

    sentinel = "synthetic-cage-guard-sentinel"
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        clean_file = tmp_path / "clean.txt"
        clean_file.write_text("clean payload\n", encoding="utf-8")
        leak_file = tmp_path / "leak.txt"
        leak_file.write_text(f"token={sentinel}\n", encoding="utf-8")
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={sentinel}\n", encoding="utf-8")

        clean_denies = audit_command_payloads(
            f"gh pr create --body-file {clean_file}",
            cwd=tmp_path,
            prohibited_identifiers=(sentinel,),
        )
        if clean_denies:
            sys.stderr.write(f"ERROR: clean payload triggered denies: {clean_denies}\n")
            return 1

        leak_denies = audit_command_payloads(
            f"gh pr create --body-file {leak_file}",
            cwd=tmp_path,
            prohibited_identifiers=(sentinel,),
        )
        if not leak_denies:
            sys.stderr.write("ERROR: leaked payload failed to deny.\n")
            return 1

        env_outcome = audit_command_payloads_outcome(
            f"gh secret set -f {env_file}",
            cwd=tmp_path,
            prohibited_identifiers=(sentinel,),
        )
        if env_outcome.deny_violations or not env_outcome.ask_findings:
            sys.stderr.write(f"ERROR: secret -f routed improperly: {env_outcome}\n")
            return 1

        push_denies = audit_command_payloads(
            "git push origin main",
            cwd=tmp_path,
            prohibited_identifiers=(sentinel,),
            unpushed_commit_count=0,
        )
        if not push_denies:
            sys.stderr.write("ERROR: 0-commit git push failed to fail closed.\n")
            return 1

        dyn_outcome = audit_command_payloads_outcome(
            'A="CANARY"; B="-SYNTH"; git commit -m "$A$B"',
            cwd=tmp_path,
            prohibited_identifiers=(sentinel,),
        )
        if dyn_outcome.deny_violations or not dyn_outcome.ask_findings:
            sys.stderr.write(
                f"ERROR: dynamic assembly routing invalid: {dyn_outcome}\n"
            )
            return 1

    print(
        f"OK: command/payload hygiene contract verified "
        f"({len(SUPPORTED_FILE_PAYLOAD_OPTIONS)} options, "
        f"{len(PROHIBITED_IDENTIFIERS)} prohibited identifier(s))."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
