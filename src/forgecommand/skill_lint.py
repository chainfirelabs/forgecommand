"""The skill lint: a deterministic, local check of a skill package against the agent tool that would use it, with its verdict cached (FC-20.5a, D-055, ECO-D-006).

A skill is instructions, never code the controller runs.  Before a step is given one, the controller checks the package against the agent tool that will run the step, and keeps the verdict, so
the check is not repeated on every load.  The rules (``RULES``) are small and each finding is a bounded sentence in plain words:

* **Format** - ``SKILL.md`` is present and UTF-8 text.  An optional front-matter block must be the first lines, between two ``---`` lines, holding ``key: value`` lines only.  It is read by a small
  strict reader (``parse_front_matter``, no YAML).  The known keys are ``name``, ``description``, ``os`` and ``arch``; another key is a warning, a malformed block is a failure.
* **Executables** - every program the entry declares must be one the sandbox command policy allows (``CommandPolicy.executable_allowed``).
* **Tools** - every tool the entry declares must be one the agent tool offers (the named per-adapter constants the launch arguments are built from, ``ADAPTER_TOOLS``).
* **Platform** - a declared ``os`` or ``arch`` must match the machine the step runs on (for a step that runs on this machine, this machine).  Checked only when the front matter declares one.
* **Secrets** - no file may hold a secret (the same scan every document and package goes through, run again on every file).

Changing any rule changes ``LINTER_VERSION``, which makes every cached verdict stale.

* **A verdict is evidence, not authority.**  It is kept in ``skill_lint_verdicts`` (an immutable table, migration 060), keyed by (the skill, the kind of agent tool, that tool's identity, the version
  of the checks).  Lint never changes a skill's status, a setting, a launch argument or a policy; ``validated`` stays reserved.
* **What is checked** is what the agent tool receives: the output of the skill's format adapter for that kind of agent tool (``skill_adapters``), together with the programs and tools the entry
  declares (``subject_digest``), since the declarations are part of what the rules judge.  The subject names the adapter (id, version) and the digest of its output, so a new adapter version, or a
  package an adapter prepares differently, is checked again.  Version 2 of the checks introduced this subject; verdicts kept by version 1 are never reused (one re-check per skill, lazily at its next dispatch).
* **The agent tool's identity** (``adapter_identity``) is a digest of the installed program (the build it reports and the digest of its file), so a new version of the program is a new identity
  and the skill is checked again.  An identity that cannot be read is ``None``: the caller treats the skill as not checked and does not place it.
* **Lint is local.**  No network, no key; the skill is never run.  (Reading the program's identity runs the program's own version report once, as dispatch already does.)

This module reads the skill store and the program file and writes only verdict rows.  No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import platform
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from . import documents as documents_module
from . import skill_adapters as adapters_module
from . import skill_store as store_module
from .database import utc_now
from .errors import ConductorError
from .runtime import acp as acp_runtime
from .runtime import omp as pane_runtime

LINTER_VERSION = 2          # (2: FC-23.2, the checks judge the files an agent tool receives from its format adapter, and the subject names that adapter; every version-1 verdict is stale and a skill is checked again at its next dispatch)
VERDICT_PASS, VERDICT_FAIL = "PASS", "FAIL"
RULE_FORMAT, RULE_EXECUTABLES, RULE_TOOLS, RULE_PLATFORM, RULE_SECRETS = "format", "executables", "tools", "platform", "secrets"
RULES = (RULE_FORMAT, RULE_EXECUTABLES, RULE_TOOLS, RULE_PLATFORM, RULE_SECRETS)
FAILURE, WARNING, NOTE = "failure", "warning", "note"
ADAPTER_TOOLS: Mapping[str, tuple[str, ...]] = {acp_runtime.RUNTIME_ADAPTER_ID: acp_runtime.ACP_AGENT_TOOLS, pane_runtime.RUNTIME_ADAPTER_ID: pane_runtime.OMP_AGENT_TOOLS}
KNOWN_KEYS = ("name", "description", "os", "arch")
MAX_FRONT_MATTER_LINES = 32
MAX_FRONT_MATTER_BYTES = 4096
MAX_KEY_CHARS = 40
MAX_VALUE_CHARS = 300
MAX_MESSAGE_CHARS = 300
MAX_FINDINGS = 40
MAX_FINDINGS_BYTES = 16384
SHOWN_PER_RULE = 8
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
_KEY_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]{0,%d}):[ \t]+(\S.*)$" % (MAX_KEY_CHARS - 1))
_PLATFORM_WORD = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
_LATE_BLOCK = re.compile(r"^---[ \t]*\n(?:[A-Za-z][A-Za-z0-9_-]*:[ \t]+\S[^\n]*\n)+---[ \t]*$", re.M)
_ARCHITECTURES = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}
DIGEST = re.compile(r"^[0-9a-f]{64}$")


# ====================================================================================================== findings
def _finding(rule: str, severity: str, message: str, path: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"rule": rule, "severity": severity, "message": " ".join(message.split())[:MAX_MESSAGE_CHARS]}
    if path is not None:
        out["file"] = path[:120]
    return out


def _shown(value: Any, limit: int = 60) -> str:
    """A short, quoted copy of a value for a finding, or a plain stand-in when it could be a secret."""
    return store_module._echo(value, limit)


@dataclass(frozen=True)
class LintResult:
    """The answer of one lint: ``PASS`` or ``FAIL`` and the findings (warnings and notes never fail a skill)."""

    verdict: str
    findings: tuple[dict[str, Any], ...]

    @property
    def passed(self) -> bool:
        return self.verdict == VERDICT_PASS


def bounded_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings kept to ``MAX_FINDINGS`` and ``MAX_FINDINGS_BYTES``, failures first; what does not fit is replaced by one note that says how many were left out."""
    order = {FAILURE: 0, WARNING: 1, NOTE: 2}
    ranked = sorted(findings, key=lambda item: order.get(item["severity"], 3))
    kept = ranked[:MAX_FINDINGS]
    while kept and len(json.dumps([*kept, _finding("format", NOTE, "x" * MAX_MESSAGE_CHARS)], sort_keys=True)) > MAX_FINDINGS_BYTES:
        kept.pop()
    if len(kept) < len(ranked):
        kept.append(_finding(RULE_FORMAT, NOTE, f"{len(ranked) - len(kept)} more findings are not shown here."))
    return kept


# ====================================================================================================== the front-matter reader
class FrontMatterError(ValueError):
    """A front-matter block that cannot be read; ``str()`` says why in plain words (never repeating a line)."""


def parse_front_matter(text: str) -> tuple[dict[str, str], list[str]]:
    """``(values, warnings)`` of the front matter at the top of ``text``.  No block gives no values.  Raises ``FrontMatterError`` for a block that is not closed, is too long, repeats a key or
    holds a line that is not ``key: value``.  The block must be the very first lines; one found further down is only a warning (it is not read)."""
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    if not lines or lines[0] != "---":
        return {}, (["A block that looks like front matter was found, but it is not at the top of the file, so it was not read. Front matter must be the first lines."]
                    if _LATE_BLOCK.search(text) else [])
    end = next((index for index in range(1, min(len(lines), MAX_FRONT_MATTER_LINES + 2)) if lines[index] == "---"), None)
    if end is None:
        raise FrontMatterError(f"The front matter is not closed with a --- line within its first {MAX_FRONT_MATTER_LINES} lines.")
    body = lines[1:end]
    if sum(len(line.encode("utf-8")) + 1 for line in body) > MAX_FRONT_MATTER_BYTES:
        raise FrontMatterError(f"The front matter is larger than {MAX_FRONT_MATTER_BYTES} bytes.")
    values: dict[str, str] = {}
    warnings: list[str] = []
    for number, line in enumerate(body, 2):
        matched = _KEY_LINE.fullmatch(line)
        if matched is None:
            raise FrontMatterError(f"Line {number} of the front matter is not written as `key: value`.")
        key, value = matched.group(1), matched.group(2).rstrip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not value or len(value) > MAX_VALUE_CHARS or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise FrontMatterError(f"The value on line {number} of the front matter is empty, longer than {MAX_VALUE_CHARS} characters or holds a control character.")
        if key in values:
            raise FrontMatterError(f"The key on line {number} of the front matter is given twice.")
        values[key] = value
    for key in values:
        if key not in KNOWN_KEYS:
            warnings.append(f"The front matter has a key, {_shown(key, MAX_KEY_CHARS)}, that the controller does not use. It was ignored.")
    return values, warnings


# ====================================================================================================== the host
def host_facts() -> dict[str, str]:
    """The operating system and architecture of this machine, in the words machine facts use (``linux``; ``x86_64`` or ``aarch64``)."""
    machine = platform.machine().lower()
    return {"os": platform.system().lower() or "linux", "arch": _ARCHITECTURES.get(machine, machine or "x86_64")}


def _normal_arch(value: str) -> str:
    return _ARCHITECTURES.get(value.lower(), value.lower())


# ====================================================================================================== the rules
def _format_rule(files: Mapping[str, bytes], out: list[dict[str, Any]]) -> dict[str, str]:
    """Rule 1.  Returns the front-matter values (empty when there are none or they cannot be read)."""
    raw = files.get(store_module.REQUIRED_FILE)
    if raw is None:
        out.append(_finding(RULE_FORMAT, FAILURE, f"The package has no {store_module.REQUIRED_FILE} at its root. It is the file that holds the skill's instructions."))
        return {}
    try:
        if b"\x00" in raw:
            raise UnicodeDecodeError("utf-8", b"", 0, 1, "binary")
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        out.append(_finding(RULE_FORMAT, FAILURE, f"{store_module.REQUIRED_FILE} is not UTF-8 text. Skills hold their instructions as plain text.", store_module.REQUIRED_FILE))
        return {}
    try:
        values, warnings = parse_front_matter(text)
    except FrontMatterError as exc:
        out.append(_finding(RULE_FORMAT, FAILURE, str(exc), store_module.REQUIRED_FILE))
        return {}
    out.extend(_finding(RULE_FORMAT, WARNING, warning, store_module.REQUIRED_FILE) for warning in warnings)
    for key in ("os", "arch"):
        if key in values and not _PLATFORM_WORD.fullmatch(values[key]):
            out.append(_finding(RULE_FORMAT, FAILURE, f"The `{key}` in the front matter must be one lowercase word, for example `linux` or `x86_64`.", store_module.REQUIRED_FILE))
            values.pop(key)
    for key, limit in (("name", store_module.MAX_NAME_CHARS), ("description", MAX_VALUE_CHARS)):
        if key in values and len(values[key]) > limit:
            out.append(_finding(RULE_FORMAT, FAILURE, f"The `{key}` in the front matter is longer than {limit} characters.", store_module.REQUIRED_FILE))
    return values


def _executables_rule(declared: list[str], out: list[dict[str, Any]]) -> None:
    refused = [name for name in declared if acp_runtime.CommandPolicy.executable_allowed(name) is None]
    for name in refused[:SHOWN_PER_RULE]:
        out.append(_finding(RULE_EXECUTABLES, FAILURE, f"The skill declares the program {_shown(name)}, which the sandbox command policy does not allow a worker to run."))
    if len(refused) > SHOWN_PER_RULE:
        out.append(_finding(RULE_EXECUTABLES, FAILURE, f"{len(refused) - SHOWN_PER_RULE} more declared programs are not allowed either."))


def _tools_rule(declared: list[str], kind: str, out: list[dict[str, Any]]) -> None:
    offered = ADAPTER_TOOLS.get(_canonical_kind(kind))
    if offered is None:
        if declared:
            out.append(_finding(RULE_TOOLS, FAILURE, "The controller does not know which tools this kind of agent tool offers, so the tools the skill declares cannot be checked."))
        return
    refused = [name for name in declared if name not in offered]
    for name in refused[:SHOWN_PER_RULE]:
        out.append(_finding(RULE_TOOLS, FAILURE, f"The skill declares the tool {_shown(name)}, which this agent tool does not offer. It offers: {', '.join(offered)}."))
    if len(refused) > SHOWN_PER_RULE:
        out.append(_finding(RULE_TOOLS, FAILURE, f"{len(refused) - SHOWN_PER_RULE} more declared tools are not offered either."))


def _platform_rule(values: Mapping[str, str], host: Mapping[str, str], out: list[dict[str, Any]]) -> None:
    declared = [(key, values[key]) for key in ("os", "arch") if key in values]
    if not declared:
        return
    ran_on = f"{host.get('os', 'unknown')}, {host.get('arch', 'unknown')}"
    out.append(_finding(RULE_PLATFORM, NOTE, f"The skill names a platform, so it was checked against the machine the step runs on ({ran_on})."))
    for key, value in declared:
        actual = str(host.get(key) or "")
        same = _normal_arch(value) == _normal_arch(actual) if key == "arch" else value.lower() == actual.lower()
        if not actual or not same:
            out.append(_finding(RULE_PLATFORM, FAILURE, f"The skill says it is for {'the operating system' if key == 'os' else 'the architecture'} `{value}`, but the step runs on `{actual or 'unknown'}`."))


def _secrets_rule(files: Mapping[str, bytes], out: list[dict[str, Any]]) -> None:
    for path in sorted(files):
        status, _summary, found = documents_module.scan(bytes(files[path]), "text/plain")
        if status != "findings":
            continue
        kinds = sorted({str(item["rule"]) for item in found})[:4]
        lines = sorted({int(item["line"]) for item in found})[:5]
        out.append(_finding(RULE_SECRETS, FAILURE, f"This file looks like it holds a secret (line {', '.join(map(str, lines))}; {', '.join(kinds)}). Take it out and keep it in a stored key.",
                            "(name not repeated here)" if store_module.looks_secret(path) else path))


def lint_package(files: Mapping[str, bytes], *, declared_tools: list[str], declared_executables: list[str], adapter_kind: str, host: Mapping[str, str] | None = None) -> LintResult:
    """Check a package against one kind of agent tool.  Pure: the same inputs always give the same answer, and nothing is read, written or started.

    ``host`` is the machine the step runs on (``{"os", "arch"}``, as machine facts give them); it defaults to this machine."""
    findings: list[dict[str, Any]] = []
    values = _format_rule(files, findings)
    _executables_rule(list(declared_executables), findings)
    _tools_rule(list(declared_tools), adapter_kind, findings)
    _platform_rule(values, host if host is not None else host_facts(), findings)
    _secrets_rule(files, findings)
    kept = bounded_findings(findings)
    return LintResult(VERDICT_FAIL if any(item["severity"] == FAILURE for item in findings) else VERDICT_PASS, tuple(kept))


# ====================================================================================================== what is checked, and against what
def subject_digest(adapter_id: str, adapter_version: int, output_digest: str, declared_tools: Any, declared_executables: Any) -> str:
    """The digest that names what a verdict is about: what the agent tool receives (the format adapter's id and version and the digest of its output files), with the tools and programs
    declared for the skill (the rules judge both, and the declarations are not part of the package).  One canonical structure: the SHA-256 of
    ``{"adapter": {"id", "version", "output_digest"}, "declared_executables": [sorted], "declared_tools": [sorted]}`` as compact JSON with sorted keys."""
    body = {"adapter": {"id": str(adapter_id), "version": int(adapter_version), "output_digest": str(output_digest)},
            "declared_tools": sorted(str(item) for item in declared_tools), "declared_executables": sorted(str(item) for item in declared_executables)}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def prepared_subject(prepared: adapters_module.Prepared, declared_tools: Any, declared_executables: Any) -> str:
    return subject_digest(prepared.adapter.id, prepared.adapter.version, prepared.output_digest, declared_tools, declared_executables)


def entry_subject(entry: Mapping[str, Any], kind: str, store: store_module.SkillStore) -> str:
    """``subject_digest`` of a registry entry for one kind of agent tool: the stored package is read and its adapter applied.  Raises ``SkillStoreRefused`` (package missing or damaged),
    ``NoAdapter`` or ``AdapterRefused``."""
    prepared = adapters_module.prepare(store.read_package(str(entry.get("digest") or "")), kind)
    return prepared_subject(prepared, entry.get("declared_tools") or [], entry.get("declared_executables") or [])


def _canonical_kind(kind: Any) -> str:
    """The kind a stored value means: the pane runtime's former id reads as its neutral id (ECO-D-252); any other kind is unchanged."""
    return str(pane_runtime.canonical_adapter_id(str(kind)))


def declared_kinds(entry: Mapping[str, Any]) -> list[str]:
    """The kinds in a skill's ``adapter_kinds`` as this controller names them (a stored former id reads as the neutral one), sorted and without repeats; empty means any kind."""
    return sorted({_canonical_kind(item) for item in entry.get("adapter_kinds") or []})


def declares_kind(entry: Mapping[str, Any], kind: str) -> bool:
    """Whether a skill may be given to a step of ``kind``: it declares no kinds (any kind), or one of them is ``kind`` under either spelling."""
    declared = declared_kinds(entry)
    return not declared or _canonical_kind(kind) in declared


def unmatched_kinds(entry: Mapping[str, Any]) -> list[str]:
    """The kinds in a skill's ``adapter_kinds`` that match no kind of agent runtime this controller knows (the skill is never placed for them)."""
    return [item for item in declared_kinds(entry) if item not in ADAPTER_TOOLS]


def unmatched_note(entry: Mapping[str, Any]) -> str | None:
    """The plain note for ``unmatched_kinds`` (registration is never refused for it, D-056), or ``None`` when every declared kind matches."""
    labels = unmatched_kinds(entry)
    if not labels:
        return None
    return f"These agent tool kinds match no agent runtime this controller runs: {', '.join(store_module._echo(item, 48) for item in labels[:8])}. The skill will not be placed for them."


def reachable_kinds(entry: Mapping[str, Any]) -> list[str]:
    """The kinds of agent tool a skill can reach: the kinds it is declared for, or both runtime kinds when it declares none (any kind)."""
    return declared_kinds(entry) or sorted(ADAPTER_TOOLS)


def step_adapter_kind(settings: Any) -> str:
    """The kind of agent tool a step on this machine runs with, from the configured transport."""
    try:
        acp = settings.omp_execution_transport == "acp"
    except AttributeError:
        acp = False
    return acp_runtime.RUNTIME_ADAPTER_ID if acp else pane_runtime.RUNTIME_ADAPTER_ID


_FILE_DIGESTS: dict[tuple[str, int, int, int], str] = {}


def _file_digest(path: Path) -> str | None:
    """The SHA-256 of a program file (read once, then remembered while the file is unchanged), or ``None`` when it is not a plain file of a sensible size."""
    try:
        info = path.stat()
        if not path.is_file() or info.st_size < 1 or info.st_size > MAX_EXECUTABLE_BYTES:
            return None
        key = (str(path.resolve()), info.st_mtime_ns, info.st_size, info.st_ino)
        if key in _FILE_DIGESTS:
            return _FILE_DIGESTS[key]
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                hasher.update(chunk)
    except OSError:
        return None
    if len(_FILE_DIGESTS) > 32:
        _FILE_DIGESTS.clear()
    _FILE_DIGESTS[key] = hasher.hexdigest()
    return _FILE_DIGESTS[key]


def adapter_identity(settings: Any, kind: str, *, version_inspector: Callable[[Path], str] | None = None) -> str | None:
    """A stable identity for the agent tool that will run a step of this kind, or ``None`` when it cannot be established (the skill is then not placed: fail closed).

    The identity is the SHA-256 of the kind, the build the installed program reports and the digest of its file: the same two facts an adapter profile records as ``build`` and
    ``executable_digest``, but observed from the program that will really run, so a new version of the program is a new identity.  ``version_inspector`` is the version report dispatch uses."""
    kind = _canonical_kind(kind)
    if kind not in ADAPTER_TOOLS:
        return None
    try:
        executable = Path(str(settings.omp_executable))
        build = (version_inspector or acp_runtime.installed_omp_version)(executable)
        file_digest = _file_digest(executable)
    except (ConductorError, OSError, ValueError, AttributeError, TypeError):
        return None
    if not isinstance(build, str) or not build.strip() or file_digest is None:
        return None
    return _identity_hash(kind, build.strip(), file_digest)


def _identity_hash(kind: str, build: str, executable_digest: str) -> str:
    return hashlib.sha256(json.dumps({"adapter_kind": kind, "build": build, "executable_digest": executable_digest}, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


_PROGRAM_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def canonical_kind(kind: Any) -> str:
    """The kind a stored value or a named agent tool's adapter id means (the pane runtime's former id reads as its neutral id)."""
    return _canonical_kind(kind)


def identity_of_named_tool(kind: Any, version: Any, sha256: Any) -> str | None:
    """RC-S1: the identity of an agent tool another machine runs, built from the three facts its qualification record names (kind, version, program digest), or ``None`` when one
    is missing or unreadable (the skill is then not placed: fail closed).

    It is the hash ``adapter_identity`` builds for the same program on this machine: a record's ``version`` is what ``installed_omp_version`` printed for the stored copy, which is the
    ``build`` that function reads, and its ``sha256`` is the digest of the program file's bytes."""
    kind = _canonical_kind(kind)
    if kind not in ADAPTER_TOOLS or not isinstance(version, str) or not version.strip() or not isinstance(sha256, str) or not _PROGRAM_DIGEST.fullmatch(sha256):
        return None
    return _identity_hash(kind, version.strip(), sha256)


def configured_adapters(settings: Any, *, version_inspector: Callable[[Path], str] | None = None) -> list[tuple[str, str]]:
    """``[(kind, identity)]`` for every kind of agent tool this controller is configured to run steps with, whose identity is known (none when it cannot be read)."""
    kind = step_adapter_kind(settings)
    identity = adapter_identity(settings, kind, version_inspector=version_inspector)
    return [(kind, identity)] if identity else []


def reachable_adapters(settings: Any, entry: Mapping[str, Any], *, version_inspector: Callable[[Path], str] | None = None) -> list[tuple[str, str]]:
    """``[(kind, identity)]`` for every kind of agent tool the skill can reach (``reachable_kinds``) whose identity is known.  The identity is that of the installed program for the kind."""
    out = []
    for kind in reachable_kinds(entry):
        identity = adapter_identity(settings, kind, version_inspector=version_inspector)
        if identity:
            out.append((kind, identity))
    return out


# ====================================================================================================== the verdicts
def _row(row: Any) -> dict[str, Any]:
    findings = json.loads(row["findings_json"])
    return {"skill_digest": row["skill_digest"], "adapter_kind": row["adapter_kind"], "adapter_identity": row["adapter_identity"], "linter_version": int(row["linter_version"]),
            "verdict": row["verdict"], "findings": findings, "created_at": row["created_at"], "created_by": row["created_by"], "stale": int(row["linter_version"]) != LINTER_VERSION}


class SkillVerdicts:
    """The cached verdicts: find one, record one, list the latest for a skill.  Rows are never changed; a changed package, program or set of checks is a new row."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def find(self, subject: str, kind: str, identity: str, *, version: int | None = None) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM skill_lint_verdicts WHERE skill_digest=? AND adapter_kind=? AND adapter_identity=? AND linter_version=?",
                             (subject, kind, identity, LINTER_VERSION if version is None else version))
        return _row(rows[0]) if rows else None

    def record(self, subject: str, kind: str, identity: str, result: LintResult, *, actor: str) -> dict[str, Any]:
        """Keep a verdict (a verdict for the same key that is already kept stays as it is) and return the kept one."""
        findings = json.dumps(list(result.findings), sort_keys=True, separators=(",", ":"))
        with self.db.transaction() as connection:
            connection.execute("INSERT OR IGNORE INTO skill_lint_verdicts(skill_digest,adapter_kind,adapter_identity,linter_version,verdict,findings_json,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)",
                               (subject, kind, identity, LINTER_VERSION, result.verdict, findings, utc_now(), actor[:128] or "controller"))
        kept = self.find(subject, kind, identity)
        if kept is None:                                  # (cannot happen: the row was just kept)
            raise ConductorError("The skill check could not be recorded.")
        return kept

    def latest(self, subject: str) -> list[dict[str, Any]]:
        """The latest verdict for each (kind of agent tool, identity) for what was checked, newest first; ``stale`` marks one made by an older version of the checks."""
        rows = self.db.query("SELECT * FROM skill_lint_verdicts WHERE skill_digest=? AND sequence_id IN (SELECT MAX(sequence_id) FROM skill_lint_verdicts WHERE skill_digest=? "
                             "GROUP BY adapter_kind,adapter_identity) ORDER BY sequence_id DESC", (subject, subject))
        return [_row(row) for row in rows]

    def lint_prepared(self, subject: str, files: Mapping[str, bytes], entry: Mapping[str, Any], kind: str, identity: str, *, actor: str, host: Mapping[str, str] | None = None) -> tuple[dict[str, Any], bool]:
        """``(the kept verdict, whether it was worked out now)`` for the output files an adapter made (``subject`` names them).  A kept verdict is returned as it is."""
        kept = self.find(subject, kind, identity)
        if kept is not None:
            return kept, False
        result = lint_package(files, declared_tools=list(entry.get("declared_tools") or []), declared_executables=list(entry.get("declared_executables") or []), adapter_kind=kind, host=host)
        return self.record(subject, kind, identity, result, actor=actor), True

    def lint(self, store: store_module.SkillStore, entry: Mapping[str, Any], kind: str, identity: str, *, actor: str, host: Mapping[str, str] | None = None) -> tuple[dict[str, Any], bool]:
        """``(the kept verdict, whether it was worked out now)``.  The package is read and its adapter for ``kind`` applied; a verdict already kept for what that gives is returned as it is.

        Raises ``SkillStoreRefused`` when the package is missing or damaged, ``NoAdapter`` when no adapter prepares skills for ``kind`` and ``AdapterRefused`` when the adapter refuses."""
        prepared = adapters_module.prepare(store.read_package(str(entry["digest"])), kind)
        return self.lint_prepared(prepared_subject(prepared, entry.get("declared_tools") or [], entry.get("declared_executables") or []), prepared.files, entry, kind, identity, actor=actor, host=host)

    def latest_for_entry(self, store: store_module.SkillStore | None, entry: Mapping[str, Any]) -> list[dict[str, Any]]:
        """The latest verdicts for a skill, for each kind of agent tool it can reach (reading only).  A kind with no adapter, or that an adapter refuses, has none.  Raises
        ``SkillStoreRefused`` when the package cannot be read."""
        if store is None:
            raise store_module.SkillStoreRefused("The skill store is not available, so the earlier checks cannot be matched to the package.")
        files = store.read_package(str(entry.get("digest") or ""))
        out: list[dict[str, Any]] = []
        for kind in reachable_kinds(entry):
            try:
                subject = prepared_subject(adapters_module.prepare(files, kind), entry.get("declared_tools") or [], entry.get("declared_executables") or [])
            except (adapters_module.NoAdapter, adapters_module.AdapterRefused):
                continue
            out += [row for row in self.latest(subject) if pane_runtime.adapter_ids_equal(row["adapter_kind"], kind)]
        return out


def failure_words(verdict: Mapping[str, Any], limit: int = 240) -> str:
    """The failures of a verdict as one bounded sentence, for a message that says why a step was not started."""
    messages = [str(item.get("message") or "") for item in verdict.get("findings") or [] if item.get("severity") == FAILURE]
    return " ".join(messages)[:limit]
