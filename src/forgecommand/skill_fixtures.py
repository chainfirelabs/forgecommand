"""Behavioural fixture checks for skills (FC-23.3, D-072, ECO-D-006).

A skill package may carry **fixtures**: small throwaway repositories with an objective and an expected outcome.  An administrator can run a fixture against the configured agent tool at the
controller's own command line (``forgecommand skill fixture-run``).  The check works like this:

* the skill is placed exactly as normal dispatch places it (the same freeze, format adapter, lint check and placement), in a throwaway controller root whose settings and skill store are its own;
* the agent does the work under the normal sandbox and controller pipeline (``qualification_run``: the same worlds, the same driving loop, the same judgement);
* the outcome is judged **only by the controller's own verification** of the work plus the fixture's declared assertions.  What the agent says, and how its process ended, are never evidence;
* the normalized outcome is recorded as immutable **evidence** (``skill_fixture_runs``, migration 066), keyed by the skill subject (what the agent tool received from the skill), the format adapter
  and the identity of the agent tool.

Two records for different kinds of agent tool with the same outcome digest are **equivalence evidence** (``equivalence``).  Evidence never grants anything: it changes no skill status, no setting, no
lint verdict, no approved script command and no permission.  A person who approves a derived variant of a skill (FC-24) may read it.

* **The fixture format** lives inside the package as text, so every package rule applies to it unchanged: ``fixtures/<name>/fixture.json`` and the seed files under ``fixtures/<name>/seed/``.  ``parse``
  is pure and refuses, in plain words, anything it does not know.  Nothing in a fixture is run by the controller except through the controller's own checks: the required check of the throwaway
  repository and the fixture's named test.
* **A run is a live use of the agent runtime and its model endpoint.**  It is never started by dispatch, an intent, a page or a timer.  ``execute`` needs a person at the controller's own command line who
  holds the rights of ``qualification run`` (``require_administrator``), refuses before building any world when anything it needs cannot be established, and never activates, qualifies or changes
  anything of the live controller except the evidence row it appends.
* **Failures are of two kinds.**  ``FAIL`` means the controller judged the work and it does not satisfy the fixture.  ``ERROR`` means the check could not be judged (the skill was not placed, the agent did
  not finish in time, the controller stopped the work, the world could not be built).  Only a ``PASS`` is ever compared for equivalence.

No model, provider or product name appears here.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from . import qualification_run as qrun
from . import qualification_suite as suite
from . import skill_adapters as adapters_module
from . import skill_assignments as assignments_module
from . import skill_lint
from . import skill_store as store_module
from . import skill_variants as variants_module
from .config import Settings
from .runtime import omp as pane_runtime
from .database import Database, ReadOnlyDatabase, utc_now
from .errors import ConductorError, ConfigurationError
from .repositories import RepositoryRegistry
from .scope import is_safe_path, scope_matches_any, validate_scope_pattern
from .settings_store import SKILL_ASSIGNMENTS, SKILLS_REGISTRY, VARIANTS, SettingsStore

SUITE_ID = "forgecommand-skill-fixture"
SUITE_VERSION = 1
FIXTURE_SCHEMA = 1
EVIDENCE_SCHEMA = "forgecommand-skill-fixture-evidence/1"
RUN_DIRECTORY = "skill-fixtures"                     # (under the runtime directory; the same name as runner_cleanup.SKILL_FIXTURE_DIRECTORY)
EVIDENCE_PREFIX = f"local:{RUN_DIRECTORY}/"
FIXTURE_ROOT = "fixtures"
FIXTURE_FILE = "fixture.json"
SEED_FOLDER = "seed"
MAX_FIXTURES = 8
MAX_OBJECTIVE_CHARS = 2000
MAX_ACCEPTANCE = 10
MAX_ACCEPTANCE_CHARS = 300
MAX_SCOPES = 20
MAX_CHANGED = 50
MAX_ASSERTIONS = 20
MAX_ASSERTION_TEXT = 1000
MAX_BEHAVIOUR = 4
MAX_BROKEN_SOURCE = 20_000
MAX_OUTCOME_BYTES = 16 * 1024
MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS = 60, 3600
RESERVED_SEED_ROOTS = (".git", ".forgecommand")
FIXTURE_KEYS = ("schema", "objective", "acceptance", "read_scope", "write_scope", "changed", "assertions")
OPTIONAL_KEYS = ("behaviour",)
ASSERTION_KINDS = ("has_line", "contains", "absent", "last_line", "defines_test")
ASSERTION_KEYS = ("kind", "path", "text")
BEHAVIOUR_KEYS = ("test_path", "test_name", "module_path", "function", "broken_source")
NAME = store_module.ENTRY_ID                         # (the identifier syntax of a skill id: lowercase letters, digits and hyphens)
_PYTHON_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"
RESULTS = (PASS, FAIL, ERROR)
ROLE = "skill-fixture"                               # (the throwaway case's role: its repository is qualification/skill-fixture)
PLACED_WORDS = "the skill was not placed"
EQUIVALENT, DIFFERENT, SAME_NOT_PASSING, NOT_ENOUGH = "EQUIVALENT", "DIFFERENT", "SAME_NOT_PASSING", "NOT_ENOUGH_EVIDENCE"
OUTCOME_FIELDS = ("result", "changed_files", "assertions", "behaviour", "terminal_state", "error_code")


class FixtureInvalid(ConductorError):
    """One fixture cannot be used.  ``str()`` says which and why, in plain words."""


# ============================================================================================================ the format
@dataclass(frozen=True)
class Fixture:
    """One parsed fixture: its name, its digest, the checked document, the seed files and the case the qualification runner drives."""

    name: str
    digest: str
    document: Mapping[str, Any]
    seed: Mapping[str, str]
    case: suite.RoleCase

    @property
    def expects_change(self) -> bool:
        return self.case.expects_change


@dataclass(frozen=True)
class Parsed:
    """``fixtures`` that can be run and ``problems`` (plain sentences, each naming its fixture) for the ones that cannot."""

    fixtures: tuple[Fixture, ...]
    problems: tuple[str, ...]

    def get(self, name: str) -> Fixture | None:
        return next((item for item in self.fixtures if item.name == name), None)


def _shown(value: Any, limit: int = 40) -> str:
    return store_module._echo(value, limit)


def _bad(name: str, why: str) -> FixtureInvalid:
    return FixtureInvalid(f"Fixture {_shown(name, 48)}: {why}")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"the key {_shown(key)} is given twice")
        out[key] = value
    return out


def _text(name: str, value: Any, where: str, *, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _bad(name, f"{where} must be text that is not empty.")
    if len(value) > limit:
        raise _bad(name, f"{where} is {len(value)} characters; at most {limit} are allowed. Shorten it.")
    return value


def _list(name: str, value: Any, where: str, *, most: int, least: int = 0) -> list[Any]:
    if not isinstance(value, list):
        raise _bad(name, f"{where} must be a list.")
    if len(value) > most:
        raise _bad(name, f"{where} lists {len(value)} items; at most {most} are allowed.")
    if len(value) < least:
        raise _bad(name, f"{where} must list at least {least}.")
    return value


def _path(name: str, value: Any, where: str) -> str:
    if not isinstance(value, str) or not is_safe_path(value):
        raise _bad(name, f"{where} {_shown(value, 60)} is not a plain relative path such as NOTES.md or tests/test_example.py (no leading slash, no `..`, no empty parts).")
    return value


def _scopes(name: str, value: Any, where: str) -> tuple[str, ...]:
    out = []
    for item in _list(name, value, where, most=MAX_SCOPES, least=1):
        try:
            out.append(validate_scope_pattern(item))
        except ConfigurationError:
            raise _bad(name, f"{where} has a pattern, {_shown(item, 60)}, that is not a clean repository-relative pattern such as `tests/**` or `NOTES.md` (no leading slash, no `..`, no backslash).") from None
    return tuple(out)


def _assertions(name: str, value: Any) -> tuple[suite.Assertion, ...]:
    out = []
    for position, item in enumerate(_list(name, value, "`assertions`", most=MAX_ASSERTIONS), 1):
        if not isinstance(item, dict) or set(item) != set(ASSERTION_KEYS):
            raise _bad(name, f"assertion {position} must have exactly the keys {', '.join(ASSERTION_KEYS)}.")
        kind = item["kind"]
        if kind not in ASSERTION_KINDS:
            raise _bad(name, f"assertion {position} has the kind {_shown(kind)}, which is not known. The kinds are {', '.join(ASSERTION_KINDS)}.")
        path = _path(name, item["path"], f"the path of assertion {position},")
        text = _text(name, item["text"], f"the text of assertion {position}", limit=MAX_ASSERTION_TEXT)
        if kind == "defines_test" and not _PYTHON_NAME.fullmatch(text):
            raise _bad(name, f"assertion {position} is a defines_test, so its text must be the name of a test method such as test_example.")
        out.append(suite.Assertion(kind, path, text))
    return tuple(out)


def _behaviour(name: str, value: Any) -> tuple[suite.NamedTestCheck, ...]:
    out = []
    for position, item in enumerate(_list(name, value, "`behaviour`", most=MAX_BEHAVIOUR), 1):
        if not isinstance(item, dict):
            raise _bad(name, f"behavior check {position} must be an object.")
        if set(item) != set(BEHAVIOUR_KEYS):
            extra = sorted(set(item) - set(BEHAVIOUR_KEYS))
            if extra:
                raise _bad(name, f"behavior check {position} has {_shown(extra[0])}, which is not allowed. A fixture may use only the named-test form with the keys {', '.join(BEHAVIOUR_KEYS)}; a command is not allowed.")
            raise _bad(name, f"behavior check {position} must have exactly the keys {', '.join(BEHAVIOUR_KEYS)}.")
        for field_name in ("test_name", "function"):
            if not isinstance(item[field_name], str) or not _PYTHON_NAME.fullmatch(item[field_name]):
                raise _bad(name, f"the {field_name} of behavior check {position} must be a plain name such as test_example.")
        source = _text(name, item["broken_source"], f"the broken_source of behavior check {position}", limit=MAX_BROKEN_SOURCE)
        out.append(suite.NamedTestCheck(_path(name, item["test_path"], f"the test_path of behavior check {position},"), item["test_name"],
                                        _path(name, item["module_path"], f"the module_path of behavior check {position},"), item["function"], source))
    return tuple(out)


def fixture_digest(document: Mapping[str, Any], seed: Mapping[str, bytes]) -> str:
    """The canonical digest of a fixture: its ``fixture.json`` as parsed (so spacing and key order never change it) with the digest of each seed file by path."""
    body = {"fixture": document, "seed": {path: hashlib.sha256(bytes(seed[path])).hexdigest() for path in sorted(seed)}}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _build(name: str, raw: bytes | None, seed_bytes: Mapping[str, bytes]) -> Fixture:
    if raw is None:
        raise _bad(name, f"has no {FIXTURE_FILE}. Add fixtures/{name}/{FIXTURE_FILE}, or remove the folder.")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:
        raise _bad(name, f"{FIXTURE_FILE} is not valid JSON ({_shown(str(exc), 80)}).") from None
    if not isinstance(document, dict):
        raise _bad(name, f"{FIXTURE_FILE} must be a JSON object.")
    unknown = sorted(set(document) - set(FIXTURE_KEYS) - set(OPTIONAL_KEYS))
    if unknown:
        raise _bad(name, f"{FIXTURE_FILE} has the key {_shown(unknown[0])}, which is not known. The keys are {', '.join(FIXTURE_KEYS)} and, optionally, {', '.join(OPTIONAL_KEYS)}.")
    missing = [key for key in FIXTURE_KEYS if key not in document]
    if missing:
        raise _bad(name, f"{FIXTURE_FILE} is missing {', '.join(missing)}.")
    if isinstance(document["schema"], bool) or document["schema"] != FIXTURE_SCHEMA:
        raise _bad(name, f"`schema` must be {FIXTURE_SCHEMA}; this release does not know another version.")
    objective = _text(name, document["objective"], "`objective`", limit=MAX_OBJECTIVE_CHARS).strip()
    acceptance = tuple(_text(name, item, "an acceptance line", limit=MAX_ACCEPTANCE_CHARS).strip() for item in _list(name, document["acceptance"], "`acceptance`", most=MAX_ACCEPTANCE, least=1))
    read_scope, write_scope = _scopes(name, document["read_scope"], "`read_scope`"), _scopes(name, document["write_scope"], "`write_scope`")
    changed = tuple(_path(name, item, "a `changed` path,") for item in _list(name, document["changed"], "`changed`", most=MAX_CHANGED))
    if len(set(changed)) != len(changed):
        raise _bad(name, "`changed` lists a file twice.")
    outside = next((item for item in changed if not scope_matches_any(item, write_scope)), None)
    if outside is not None:
        raise _bad(name, f"`changed` lists {_shown(outside, 60)}, which is outside `write_scope`. The agent may not change a file the write scope does not cover, so the fixture could never pass. Widen `write_scope` or correct `changed`.")
    assertions = _assertions(name, document["assertions"])
    behaviour = _behaviour(name, document.get("behaviour", []))
    if not changed and (assertions or behaviour):
        raise _bad(name, "`changed` is empty, which means the agent is expected to change nothing, so assertions and a behavior check could never be judged. Remove them, or list the files the agent should change.")
    if not seed_bytes:
        raise _bad(name, f"has no seed files. Put the files of the throwaway repository under fixtures/{name}/{SEED_FOLDER}/.")
    seed: dict[str, str] = {}
    for path in sorted(seed_bytes):
        _path(name, path, "a seed file path,")
        if path.split("/", 1)[0] in RESERVED_SEED_ROOTS:
            raise _bad(name, f"the seed file {_shown(path, 60)} is in a folder the controller keeps for itself ({', '.join(RESERVED_SEED_ROOTS)}). Move it.")
        try:
            seed[path] = seed_bytes[path].decode("utf-8")
        except UnicodeDecodeError:
            raise _bad(name, f"the seed file {_shown(path, 60)} is not UTF-8 text. A package holds text only; replace it with a text file.") from None
    if not any(path.startswith("tests/") for path in seed):
        raise _bad(name, f"the seed has no file under tests/. The controller's required check of the throwaway repository is `{suite.CHECK}`, which needs a tests folder.")
    for item in (*(assertion.path for assertion in assertions), *(check.test_path for check in behaviour)):
        if item not in seed and item not in changed:
            raise _bad(name, f"{_shown(item, 60)} is named in an assertion or behavior check, but it is neither a seed file nor listed under `changed`, so it can never exist.")
    case = suite.RoleCase(ROLE, "implementation", "implementation", f"Skill fixture {name}", objective, suite._node_text(objective), acceptance, dict(seed), read_scope, write_scope, changed,
                          assertions, "behavioral fixture check of a skill", behaviour)
    return Fixture(name, fixture_digest(document, seed_bytes), document, seed, case)


def parse(files: Mapping[str, bytes]) -> Parsed:
    """The fixtures of a package's files, pure.  A fixture that cannot be used is reported in ``problems`` (it is never half-accepted); more than ``MAX_FIXTURES`` fixtures refuses all of them."""
    documents: dict[str, bytes] = {}
    seeds: dict[str, dict[str, bytes]] = {}
    names: set[str] = set()
    problems: list[str] = []
    for path in sorted(files):
        parts = path.split("/")
        if parts[0] != FIXTURE_ROOT:
            continue
        if len(parts) < 3:
            problems.append(f"The file {_shown(path, 60)} sits directly in {FIXTURE_ROOT}/. A fixture is a folder: {FIXTURE_ROOT}/<name>/{FIXTURE_FILE} with its seed files under {FIXTURE_ROOT}/<name>/{SEED_FOLDER}/.")
            continue
        name = parts[1]
        names.add(name)
        if parts[2:] == [FIXTURE_FILE]:
            documents[name] = bytes(files[path])
        elif parts[2] == SEED_FOLDER and len(parts) >= 4:
            seeds.setdefault(name, {})["/".join(parts[3:])] = bytes(files[path])
        else:
            problems.append(f"Fixture {_shown(name, 48)}: the file {_shown(path, 60)} is not part of the format. A fixture holds {FIXTURE_FILE} and files under {SEED_FOLDER}/ only.")
    if len(names) > MAX_FIXTURES:
        return Parsed((), (*problems, f"This package holds {len(names)} fixtures; at most {MAX_FIXTURES} are allowed, so none of them can be run. Remove the ones you do not need."))
    ready: list[Fixture] = []
    for name in sorted(names):
        if not NAME.fullmatch(name):
            problems.append(f"Fixture {_shown(name, 48)}: the name is not allowed. Use 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit.")
            continue
        try:
            ready.append(_build(name, documents.get(name), seeds.get(name, {})))
        except FixtureInvalid as exc:
            problems.append(str(exc))
    return Parsed(tuple(ready), tuple(problems))


# ============================================================================================================ the outcome
def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def normalize_outcome(result: str, case: suite.RoleCase, details: Mapping[str, Any], *, error_code: str | None = None) -> dict[str, Any]:
    """The outcome that is recorded and compared: ``result``, the controller-verified ``changed_files`` (sorted), which assertions passed (the fixture's own kind and path, with ``passed`` true,
    false, or null when the judgement never got that far), the ``behaviour`` check result (NONE, PASS, FAIL or NOT_RUN), the ``terminal_state`` the controller's task ended in and an ``error_code``
    (a short fixed word, null unless the check could not be judged).  Never what the agent said and never the contents of a file."""
    results = details.get("assertion_results")
    passed: list[bool | None] = [bool(item) for item in results] if isinstance(results, list) and len(results) == len(case.assertions) else [None] * len(case.assertions)
    behaviour = details.get("behaviour_result")
    if behaviour not in ("NONE", "PASS", "FAIL", "NOT_RUN"):
        behaviour = "NONE" if not case.behaviour else "NOT_RUN"
    changed = details.get("verified_changed_files")
    return {"result": result, "changed_files": sorted(str(item) for item in changed) if isinstance(changed, list) else [],
            "assertions": [{"kind": assertion.kind, "path": assertion.path, "passed": value} for assertion, value in zip(case.assertions, passed)],
            "behaviour": behaviour, "terminal_state": str(details.get("terminal_state") or "UNKNOWN")[:48], "error_code": error_code}


def outcome_digest(outcome: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(outcome)).hexdigest()


# ============================================================================================================ the ledger
@dataclass(frozen=True)
class RunRecord:
    """What one run appends to the ledger (everything but the sequence number and the time)."""

    run_id: str
    skill_id: str
    package_digest: str
    subject_digest: str
    adapter_kind: str
    adapter_id: str
    adapter_version: int
    adapter_identity: str
    fixture_name: str
    fixture_digest: str
    result: str
    outcome: Mapping[str, Any]
    evidence_ref: str
    evidence_sha256: str
    reason: str = ""


def _row(row: Any) -> dict[str, Any]:
    out = {key: row[key] for key in row.keys()}
    out["outcome"] = json.loads(out.pop("outcome_json"))
    out["adapter_kind"] = pane_runtime.canonical_adapter_id(out["adapter_kind"])   # (ECO-D-252: an older run may name the pane runtime's former id; the stored row is unchanged)
    return out


class FixtureRuns:
    """The append-only evidence of fixture checks: record a run, read the newest runs.  Rows are never changed."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def record(self, item: RunRecord, *, actor: str) -> dict[str, Any]:
        """Append one row (and one audit row, in the same transaction) and return it as kept."""
        outcome = canonical_json(item.outcome)
        if len(outcome) > MAX_OUTCOME_BYTES:
            raise ConductorError("The outcome of the fixture check is larger than the ledger keeps; nothing was recorded.")
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO skill_fixture_runs(run_id,skill_id,package_digest,subject_digest,adapter_kind,adapter_id,adapter_version,adapter_identity,fixture_name,fixture_digest,suite_version,result,"
                "outcome_digest,outcome_json,evidence_ref,evidence_sha256,created_at,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (item.run_id, item.skill_id, item.package_digest, item.subject_digest, item.adapter_kind, item.adapter_id, item.adapter_version, item.adapter_identity, item.fixture_name,
                 item.fixture_digest, SUITE_VERSION, item.result, hashlib.sha256(outcome).hexdigest(), outcome.decode("utf-8"), item.evidence_ref, item.evidence_sha256, utc_now(), actor[:128] or "controller"))
            self.db.audit(connection, actor=actor[:128] or "controller", event_type="SKILL_FIXTURE_RUN", reason=(item.reason or "skill fixture check")[:300], controller_version=__version__,
                          policy_version="skill-fixtures-1",
                          details={"run_id": item.run_id, "skill": item.skill_id, "fixture": item.fixture_name, "adapter_kind": item.adapter_kind, "result": item.result})
        kept = self.db.query("SELECT * FROM skill_fixture_runs WHERE run_id=?", (item.run_id,))
        if not kept:
            raise ConductorError("The fixture check could not be recorded.")
        return _row(kept[0])

    def history(self, skill_id: str, fixture_name: str, adapter_kind: str) -> list[dict[str, Any]]:
        """Every run of a fixture for one kind of agent tool, newest first."""
        spellings = pane_runtime.adapter_id_spellings(adapter_kind)
        return [_row(row) for row in self.db.query(f"SELECT * FROM skill_fixture_runs WHERE skill_id=? AND fixture_name=? AND adapter_kind IN ({','.join('?' for _ in spellings)}) ORDER BY sequence_id DESC",
                                                   (skill_id, fixture_name, *spellings))]

    def newest(self, skill_id: str, fixture_name: str, *, passing_only: bool = False) -> list[dict[str, Any]]:
        """The newest row of each kind of agent tool for a fixture of a skill (the newest passing row when ``passing_only``), newest first."""
        extra = " AND result='PASS'" if passing_only else ""
        rows = self.db.query(
            f"SELECT * FROM skill_fixture_runs WHERE skill_id=? AND fixture_name=?{extra} AND sequence_id IN (SELECT MAX(sequence_id) FROM skill_fixture_runs WHERE skill_id=? AND fixture_name=?{extra} "
            "GROUP BY adapter_kind) ORDER BY sequence_id DESC", (skill_id, fixture_name, skill_id, fixture_name))
        out: dict[str, dict[str, Any]] = {}
        for row in map(_row, rows):                      # (newest first, so a kind stored under both spellings keeps its newest row)
            out.setdefault(str(row["adapter_kind"]), row)
        return list(out.values())


# ============================================================================================================ evidence files
def run_directory_root(settings: Any) -> Path:
    return Path(settings.runtime_dir) / RUN_DIRECTORY


def verify_evidence(settings: Any, row: Mapping[str, Any]) -> tuple[bool, str]:
    """``(True, "")`` when the evidence file a row names exists inside the fixture run directory and hashes to the digest the row keeps, else ``(False, plain words)``.  Reading only."""
    ref = str(row.get("evidence_ref") or "")
    if not ref.startswith(EVIDENCE_PREFIX):
        return False, "the evidence reference does not name a file of the fixture run directory"
    lexical = run_directory_root(settings)
    relative = ref[len(EVIDENCE_PREFIX):]
    if ".." in Path(relative).parts or Path(relative).is_absolute():
        return False, "the evidence reference leaves the fixture run directory"
    candidate = lexical / relative
    walk = [lexical, *(lexical.joinpath(*Path(relative).parts[:index]) for index in range(1, len(Path(relative).parts) + 1))]
    if any(step.is_symlink() for step in walk):
        return False, "the evidence is reached through a symbolic link, which is never followed"
    base = Path(os.path.realpath(lexical))
    if not os.path.realpath(candidate).startswith(str(base) + os.sep):
        return False, "the evidence reference leaves the fixture run directory"
    try:
        data = candidate.read_bytes() if candidate.is_file() else None
    except OSError:
        data = None
    if data is None:
        return False, "the evidence file is missing"
    if hashlib.sha256(data).hexdigest() != row.get("evidence_sha256"):
        return False, "the evidence file does not match the digest that was recorded; it was changed after the run"
    return True, ""


# ============================================================================================================ equivalence
def compare_outcomes(left: Mapping[str, Any], right: Mapping[str, Any]) -> list[str]:
    """The names of the outcome fields in which two outcomes differ (empty when they are the same)."""
    return [name for name in sorted({*left, *right}) if left.get(name) != right.get(name)]


def equivalence(db: Any, skill_id: str, fixture_name: str, subjects: Mapping[str, str], *, fixture: str | None = None) -> dict[str, Any]:
    """Whether the newest runs of a fixture for different kinds of agent tool have the same outcome.  A pure read; never stored, and nothing is marked equivalent by it.

    ``subjects`` maps each kind of agent tool the skill can reach to the subject digest that kind receives now (``skill_lint.entry_subject``); a run counts only when it is for that current subject
    (and, when ``fixture`` is given, for that fixture digest).  For each kind the **newest run, whatever its result**, is compared (an older pass never stands in for a newer failure).  With fewer
    than two kinds the answer is ``NOT_ENOUGH_EVIDENCE``.  Equal outcome digests are ``EQUIVALENT`` when every compared run passed and ``SAME_NOT_PASSING`` when they did not; different digests
    (a pass against a failure included) are ``DIFFERENT`` with the outcome fields that differ."""
    ledger = FixtureRuns(db)
    found = [row for row in ledger.newest(skill_id, fixture_name) if subjects.get(row["adapter_kind"]) == row["subject_digest"] and (fixture is None or row["fixture_digest"] == fixture)]
    # (the newest row of a kind may be for an older package; then that kind's newest row for the current subject is wanted, so ask again for it)
    for kind in sorted(subjects):
        if not any(row["adapter_kind"] == kind for row in found):
            rows = [row for row in ledger.history(skill_id, fixture_name, kind) if row["subject_digest"] == subjects[kind] and (fixture is None or row["fixture_digest"] == fixture)]
            if rows:
                found.append(rows[0])
    kinds = sorted(row["adapter_kind"] for row in found)
    if len(found) < 2:
        return {"verdict": NOT_ENOUGH, "kinds": kinds, "differences": [],
                "words": "Not enough evidence: a run is needed for at least two kinds of agent tool, for the skill as it is now."}
    digests = {row["outcome_digest"] for row in found}
    if len(digests) == 1:
        passing = all(row["result"] == PASS for row in found)
        return {"verdict": EQUIVALENT if passing else SAME_NOT_PASSING, "kinds": kinds, "differences": [], "outcome_digest": next(iter(digests)),
                "words": (f"Equivalent: the newest runs for {', '.join(kinds)} all passed with the same outcome ({next(iter(digests))[:12]}). This is evidence for a person to read; it changes nothing." if passing else
                          f"Same, but not passing: the newest runs for {', '.join(kinds)} have the same outcome ({next(iter(digests))[:12]}) and it is not a pass. This is evidence for a person to read; it changes nothing.")}
    first = found[0]
    differing = sorted({name for other in found[1:] for name in compare_outcomes(first["outcome"], other["outcome"])})
    return {"verdict": DIFFERENT, "kinds": kinds, "differences": differing,
            "words": f"Different: the newest runs for {', '.join(kinds)} do not have the same outcome (they differ in {', '.join(differing) or 'their recorded outcome'}). This is evidence for a person to read; it changes nothing."}


def active_variants(entry: Mapping[str, Any], variants: Any) -> dict[str, dict[str, Any]]:
    """``{kind of agent tool: the active derived variant (FC-24) a step of that kind is given}`` for this skill as it is registered now; kinds without one are left out."""
    out: dict[str, dict[str, Any]] = {}
    for kind in skill_lint.reachable_kinds(entry):
        try:
            adapter = adapters_module.for_kind(kind)
        except adapters_module.NoAdapter:
            continue
        found = variants_module.active_for(variants, skill_id=str(entry.get("id")), digest=str(entry.get("digest") or ""), adapter_kind=kind, adapter=(adapter.id, adapter.version))
        if found is not None:
            out[kind] = found
    return out


def current_subjects(entry: Mapping[str, Any], store: store_module.SkillStore, variants: Any = None) -> dict[str, str]:
    """``{kind of agent tool: the subject digest the kind receives now}`` for every kind the skill can reach whose adapter prepares it (the derived variant's, for a kind that has an active one).  Raises
    ``SkillStoreRefused`` for a damaged package."""
    files = store.read_package(str(entry.get("digest") or ""))
    chosen = active_variants(entry, variants or [])
    out: dict[str, str] = {}
    for kind in skill_lint.reachable_kinds(entry):
        with contextlib.suppress(adapters_module.NoAdapter, adapters_module.AdapterRefused, store_module.SkillStoreRefused):
            prepared = (adapters_module.prepare_variant(files, store.read_package(str(chosen[kind]["variant_digest"])), kind) if kind in chosen else adapters_module.prepare(files, kind))
            out[kind] = skill_lint.prepared_subject(prepared, entry.get("declared_tools") or [], entry.get("declared_executables") or [])
    return out


# ============================================================================================================ the read view
def view(db: Any, settings: Any, entry: Mapping[str, Any], store: store_module.SkillStore) -> dict[str, Any]:
    """What ``skill fixtures`` shows for one skill (reading only): each fixture, the newest result for each kind of agent tool (the result, when, by whom, a short outcome digest, whether the evidence
    file still verifies and whether the run is for the skill as it is now) and the equivalence line; and the problems of fixtures that cannot be used."""
    try:
        files = store.read_package(str(entry.get("digest") or ""))
    except store_module.SkillStoreRefused as exc:
        return {"ok": False, "problem": str(exc)[:300], "fixtures": [], "problems": []}
    parsed = parse(files)
    try:
        variants = SettingsStore(db).current().variants
    except ConductorError:
        variants = []
    try:
        subjects = current_subjects(entry, store, variants)
    except store_module.SkillStoreRefused:
        subjects = {}
    chosen = active_variants(entry, variants)
    ledger = FixtureRuns(db)
    shown = []
    for item in parsed.fixtures:
        latest = []
        for row in ledger.newest(str(entry["id"]), item.name):
            verifies, why = verify_evidence(settings, row)
            latest.append({"adapter_kind": row["adapter_kind"], "result": row["result"], "created_at": row["created_at"], "created_by": row["created_by"], "outcome_digest": row["outcome_digest"][:12],
                           "evidence_verifies": verifies, **({} if verifies else {"evidence_problem": why}), "current": subjects.get(row["adapter_kind"]) == row["subject_digest"] and row["fixture_digest"] == item.digest})
        shown.append({"name": item.name, "digest": item.digest, "objective": item.case.goal[:200], "expects": list(item.case.changed) or "no change", "assertions": len(item.case.assertions),
                      "behaviour_checks": len(item.case.behaviour), "latest": latest, "equivalence": equivalence(db, str(entry["id"]), item.name, subjects, fixture=item.digest)})
    variant_view = ({"variants": {kind: {"id": str(found["id"]), "variant_digest": str(found["variant_digest"])[:12]} for kind, found in sorted(chosen.items())},
                     "variant_note": ("For the kinds of agent tool listed in `variants`, a step is given the adopted derived variant, so a fixture check of this skill tests the variant, and a result is "
                                      "current only when it was made for it.")} if chosen else {})
    return {"ok": True, "suite": {"id": SUITE_ID, "version": SUITE_VERSION}, "fixtures": shown, "problems": list(parsed.problems), **variant_view,
            "note": "A fixture check uses the agent runtime and model endpoint, so it is run only by an administrator at the controller's command line: forgecommand skill fixture-run. Results are evidence; they change no status, setting or permission."}


def summary(db: Any, settings: Any, entry: Mapping[str, Any], store: store_module.SkillStore) -> dict[str, Any]:
    """The short form for ``skill inspect``: how many fixtures, how many problems and the newest results by name and kind."""
    full = view(db, settings, entry, store)
    if not full["ok"]:
        return {"ok": False, "problem": full["problem"]}
    return {"ok": True, "fixtures": len(full["fixtures"]), "problems": len(full["problems"]),
            "latest": [{"fixture": item["name"], "adapter_kind": row["adapter_kind"], "result": row["result"], "current": row["current"]} for item in full["fixtures"] for row in item["latest"]],
            "equivalence": {item["name"]: item["equivalence"]["verdict"] for item in full["fixtures"]}, "more": f"forgecommand skill fixtures {entry['id']}"}


# ============================================================================================================ running a fixture
@dataclass
class RunRequest:
    root: Path
    skill_id: str
    endpoint_id: str
    reason: str
    principal: Any
    fixture: str | None = None
    timeout: float | None = None


@dataclass
class FixturePreflight:
    """Everything a run needs, established before any world is built."""

    settings: Settings
    qualification: qrun.Preflight
    entry: Mapping[str, Any]
    files: Mapping[str, bytes]
    fixtures: tuple[Fixture, ...]
    kind: str
    identity: str
    prepared: adapters_module.Prepared
    subject: str
    variant: Mapping[str, Any] | None = None                 # (FC-24: the active derived variant the check tests, if any)
    variant_files: Mapping[str, bytes] | None = None


def require_administrator(principal: Any) -> None:
    """A planner decision (D-072), not a copy of ``qualification run``'s rule (that command checks no principal): a person at this machine's own command line who owns the controller's state and holds
    the fleet requalification scope.  Anything else is refused before anything is read."""
    from .intents import LOCAL_PRINCIPAL_PREFIX
    ok = (principal is not None and getattr(principal, "is_human", False) and getattr(principal, "auth_method", None) == "local"
          and str(getattr(principal, "principal_id", "")).startswith(LOCAL_PRINCIPAL_PREFIX) and "fleet:requalify" in getattr(principal, "scopes", ()))
    if not ok:
        raise qrun.refusal("FIXTURE_NOT_ADMINISTRATOR", "Only an administrator at the controller's own command line may run a skill fixture check.",
                           "A run uses the agent runtime and the model endpoint, which is a live use of this deployment, so no token, page, intent or automation may start one.",
                           "run it yourself as the user that owns the controller's state, at the controller's command line.")


def preflight(request: RunRequest, seams: qrun.Seams, *, version_inspector: Callable[[Path], str] | None = None) -> FixturePreflight:
    """Everything that can be refused before a single world is built; read-only on the live root and starts nothing.  Raises ``QualificationRefusal`` in plain words."""
    from .database import CURRENT_SCHEMA_VERSION
    require_administrator(request.principal)
    if not store_module.ENTRY_ID.fullmatch(request.skill_id or ""):
        raise qrun.refusal("SKILL_UNKNOWN", f"The skill id {_shown(request.skill_id, 60)} is not allowed.", "A skill id is 1 to 48 lowercase letters, digits or hyphens.", "see the skills with `forgecommand skill list`.")
    if request.timeout is not None and not MIN_TIMEOUT_SECONDS <= float(request.timeout) <= MAX_TIMEOUT_SECONDS:
        raise qrun.refusal("FIXTURE_TIMEOUT_INVALID", f"--timeout {request.timeout} is outside {MIN_TIMEOUT_SECONDS} to {MAX_TIMEOUT_SECONDS} seconds.", "It bounds how long the agent may work.",
                           f"choose a value from {MIN_TIMEOUT_SECONDS} to {MAX_TIMEOUT_SECONDS} (the default is {int(suite.WORKER_CASE_TIMEOUT_SECONDS)}).")
    if not (request.reason or "").strip():
        raise qrun.refusal("FIXTURE_REASON_REQUIRED", "No reason was given.", "A run is a live use of the agent runtime and is kept in the audit record with its reason.", "pass --reason with a few words.")
    try:
        settings = Settings.from_root(request.root)
    except ConfigurationError as exc:
        raise qrun.refusal("CONFIGURATION_UNREADABLE", "The controller configuration could not be read.", f"{exc}.", "check --root and config/controller.json.") from exc
    try:
        endpoint = settings.endpoint(request.endpoint_id)
    except ConfigurationError as exc:
        known = ", ".join(sorted(item.endpoint_id for item in settings.inference_endpoints))
        raise qrun.refusal("ENDPOINT_NOT_CONFIGURED", f"Endpoint {_shown(request.endpoint_id, 60)} is not configured.", f"Configured endpoints: {known}.", "pass --endpoint with one of those ids.") from exc
    qrun._require_full_identity(endpoint)
    database = Path(settings.database)
    if not database.is_file():
        raise qrun.refusal("DATABASE_MISSING", f"No controller database exists at {database}.", "The skill is read from its registry and a run never creates a database.", "check --root.")
    try:
        db = ReadOnlyDatabase(database)
    except ConductorError as exc:
        raise qrun.refusal("DATABASE_UNREADABLE", "The controller database could not be read read-only.", f"{exc}.", "use the release that matches the database, or run the backed-up upgrade first.") from exc
    try:
        with contextlib.closing(sqlite3.connect(f"{Path(os.path.realpath(database)).as_uri()}?mode=ro", uri=True)) as shape:
            Database._verify_skill_fixture_runs_shape(shape)
    except (ConfigurationError, sqlite3.Error) as exc:
        raise qrun.refusal("DATABASE_NOT_UPGRADED", f"The controller database does not have the skill fixture ledger this release keeps results in ({str(exc)[:160]}).",
                           "A run would use the agent runtime and then be unable to record its result.", "run the backed-up upgrade first (`forgecommand upgrade plan`), then run again.") from exc
    try:
        record = SettingsStore(db).current()
        claims = [str(row[0]) for row in db.query("SELECT capability_id FROM capability_claims WHERE state='ACTIVE' AND capability_id LIKE ? ESCAPE '\\'",
                                                  ("%:" + re.sub(r"([\\%_])", r"\\\1", endpoint.endpoint_id),))]
    except ConductorError as exc:
        raise qrun.refusal("DATABASE_UNREADABLE", "The controller database could not be read read-only.", f"{exc}.", "use the release that matches the database, or run the backed-up upgrade first.") from exc
    if not record.readable:
        raise qrun.refusal("SETTINGS_UNREADABLE", f"The stored settings cannot be read safely ({record.problem}).", "The skill registry is part of them, so no skill can be looked up.", "check them with `forgecommand settings show`.")
    entry = store_module.by_id(record.skills).get(request.skill_id)
    if entry is None:
        raise qrun.refusal("SKILL_UNKNOWN", f"There is no skill called {_shown(request.skill_id, 60)}.", "Only a registered skill can be checked.", "see the skills with `forgecommand skill list`.")
    if entry.get("status") == "disabled":
        raise qrun.refusal("SKILL_DISABLED", f"The skill {request.skill_id!r} is disabled.", "Disabling a skill is a deliberate stop, and dispatch never places a disabled skill, so a check of it would test what dispatch would not do.",
                           f"enable it first (`forgecommand skill enable {request.skill_id} --plan`); a registered or validated skill may be checked before it is enabled.")
    store = store_module.SkillStore(settings.runtime_dir)
    try:
        files = store.read_package(str(entry["digest"]))
    except store_module.SkillStoreRefused as exc:
        raise qrun.refusal("SKILL_PACKAGE_DAMAGED", f"The stored package of the skill {request.skill_id!r} is missing or damaged ({str(exc)[:200]}).", "A check of a package that is not the one registered would prove nothing.",
                           "restore the package, or register it again with `forgecommand skill edit --package`.") from exc
    kind = skill_lint.step_adapter_kind(settings)
    declared = skill_lint.declared_kinds(entry)
    if not skill_lint.declares_kind(entry, kind):
        raise qrun.refusal("SKILL_INCOMPATIBLE", f"The skill {request.skill_id!r} is declared for other agent tools ({', '.join(sorted(declared))[:120]}), not the one this controller runs steps with ({kind}).",
                           "Dispatch would never place it, so a check of it would prove nothing.", "check it on a controller that uses one of those agent tools, or change what the skill declares with `forgecommand skill edit --adapter-kind`.")
    try:
        prepared = adapters_module.prepare(files, kind)
    except adapters_module.NoAdapter as exc:
        raise qrun.refusal("SKILL_NO_ADAPTER", f"No format adapter can prepare the skill {request.skill_id!r} for the agent tool this controller runs steps with ({kind}).", "Dispatch would never place it.", "see `forgecommand skill inspect`.") from exc
    except adapters_module.AdapterRefused as exc:
        raise qrun.refusal("SKILL_NO_ADAPTER", exc.reason[:300], "Dispatch would never place it.", "see `forgecommand skill inspect`.") from exc
    variant = variants_module.active_for(record.variants, skill_id=str(entry["id"]), digest=str(entry["digest"]), adapter_kind=kind, adapter=(prepared.adapter.id, prepared.adapter.version))
    variant_files = None
    if variant is not None:
        # FC-24: a step of this kind is given the adopted derived variant, so that is what the check tests.
        try:
            variant_files = store.read_package(str(variant["variant_digest"]))
            prepared = adapters_module.prepare_variant(files, variant_files, kind)
        except store_module.SkillStoreRefused as exc:
            raise qrun.refusal("SKILL_PACKAGE_DAMAGED", f"The stored package of the derived variant {variant['id']} of the skill {request.skill_id!r} is missing or damaged ({str(exc)[:200]}).",
                               "A check of a package that is not the one a step would be given would prove nothing.", f"restore the package, or revoke the variant (`forgecommand skill revoke-variant {request.skill_id} {variant['id']}`).") from exc
        except adapters_module.AdapterRefused as exc:
            raise qrun.refusal("SKILL_NO_ADAPTER", exc.reason[:300], "Dispatch would never place the variant.", f"revoke the variant (`forgecommand skill revoke-variant {request.skill_id} {variant['id']}`).") from exc
    identity = skill_lint.adapter_identity(settings, kind, version_inspector=version_inspector)
    if identity is None:
        raise qrun.refusal("AGENT_IDENTITY_UNKNOWN", "The controller could not tell which build of the agent program will run the work.", "A result must name the exact agent tool it was observed with, and dispatch would not place the skill either.",
                           "check that the agent program is installed (`forgecommand doctor`), then run again.")
    parsed = parse(files)
    if request.fixture is not None:
        chosen = parsed.get(request.fixture)
        if chosen is None:
            theirs = [item for item in parsed.problems if item.startswith(f"Fixture {_shown(request.fixture, 48)}:")]
            if theirs:
                raise qrun.refusal("FIXTURE_INVALID", theirs[0], "A fixture that cannot be read cannot be run.", "correct it in the package and register the package again.")
            known = ", ".join(item.name for item in parsed.fixtures) or "none"
            raise qrun.refusal("FIXTURE_UNKNOWN", f"The skill {request.skill_id!r} has no usable fixture called {_shown(request.fixture, 48)}.", f"Its usable fixtures: {known}.", f"see them with `forgecommand skill fixtures {request.skill_id}`.")
        fixtures = (chosen,)
    else:
        if parsed.problems:
            raise qrun.refusal("FIXTURE_INVALID", parsed.problems[0], "A run of all fixtures starts only when every fixture can be read, so none was started.",
                               f"correct the package, or run one fixture with --fixture NAME (see them with `forgecommand skill fixtures {request.skill_id}`).")
        if not parsed.fixtures:
            raise qrun.refusal("FIXTURE_NONE", f"The skill {request.skill_id!r} carries no fixtures.", "A fixture is a folder fixtures/<name>/ inside the package.", "see the format in docs/guides/skills.md.")
        fixtures = parsed.fixtures
    if claims:
        raise qrun.refusal("ENDPOINT_IN_USE", f"Endpoint {endpoint.endpoint_id!r} has {len(claims)} active worker claim(s) in this root.", "A fixture check loads the same model server, which would compete with real work.",
                           "wait for the active work to finish (see `forgecommand workers list`), then run again.")
    try:
        registry = RepositoryRegistry(settings.registry)
        first = registry.repositories[sorted(registry.repositories)[0]]
    except (ConfigurationError, IndexError, KeyError) as exc:
        raise qrun.refusal("NO_POLICY_PROFILE", "The repository registry has no repository to take a policy profile from.", "The throwaway repository is governed by the same policy profile as real work.", "register a repository, then run again.") from exc
    from .qualification_gate import dispatch_capability_id
    capability_id = dispatch_capability_id(settings, endpoint.endpoint_id)
    agent_tool, agent_tool_path = _qualified_agent_tool(settings, db, endpoint.endpoint_id, capability_id, first.policy_profile)
    pre = qrun.Preflight(settings, endpoint, None, {}, [ROLE], first.policy_profile, first.credential_profile, capability_id,  # type: ignore[arg-type]
                         first.provider, first.owner_or_namespace, agent_tool=agent_tool, agent_tool_path=agent_tool_path)
    return FixturePreflight(settings, pre, entry, files, fixtures, kind, identity, prepared, skill_lint.prepared_subject(prepared, entry.get("declared_tools") or [], entry.get("declared_executables") or []),
                         variant, variant_files)


def _qualified_agent_tool(settings: Settings, db: Any, endpoint_id: str, capability_id: str, policy_profile: str) -> tuple[dict[str, str] | None, str | None]:
    """FC-45d (D8a): the agent program a fixture run launches, worked out as real work would work it out: the live root's current qualification verdict for this capability, endpoint and role names a
    tool, and the run launches ForgeCommand's own stored copy of exactly that tool, never the program path in the configuration.  Returns ``(triple, stored path)``; ``(None, None)`` for a runtime that
    has no agent tool of this kind (the run then behaves as before).  Refuses in plain words, before any world is built, when the verdict names no tool or the stored copy is missing, incomplete or changed."""
    from .dispatch import DispatchMixin, qualification_verdict
    from .policy_store import live_policies_body
    from .profiles import effective_policy_for
    from .qualification_gate import DEFAULT_ROLE, runtime_adapter_of
    from .runtime.acp import RUNTIME_ADAPTER_ID
    from .runtime.agent_tool_store import AgentToolStore, AgentToolStoreError
    if runtime_adapter_of(capability_id) != RUNTIME_ADAPTER_ID:
        return None, None
    try:
        with db.transaction(immediate=False) as connection:       # (one read snapshot, as dispatch takes)
            min_kind = effective_policy_for(live_policies_body(settings, connection), policy_profile).qualification_requirement()[1]
            verdict = qualification_verdict(connection, settings, capability_id=capability_id, endpoint_id=endpoint_id, role=DEFAULT_ROLE, min_kind=min_kind)
        triple = DispatchMixin._verdict_agent_tool(verdict)       # (the one rule dispatch applies to a verdict)
    except AgentToolStoreError as exc:
        raise qrun.refusal(exc.code, f"No qualified agent tool is recorded for endpoint {endpoint_id!r} ({verdict.reason_code}).",
                           "A skill check must run the same stored, qualified copy of the agent tool that real work runs, never the program named in the configuration, so nothing was run.",
                           "qualify the agent tool for this endpoint (`forgecommand qualification run`), then run again.") from exc
    except (ConductorError, sqlite3.Error) as exc:
        raise qrun.refusal("AGENT_TOOL_UNQUALIFIED", f"The qualification of endpoint {endpoint_id!r} could not be read ({str(exc)[:160]}).",
                           "Which agent tool real work runs cannot be established, so nothing was run.", "check `forgecommand fleet status`, then run again.") from exc
    try:
        stored = AgentToolStore(settings.root).lookup(triple["sha256"])
    except AgentToolStoreError as exc:
        raise qrun.refusal(exc.code, f"ForgeCommand's stored copy of the qualified agent tool {triple['sha256'][:12]} is not usable ({exc.code}: {str(exc)[:200]}).",
                           "Only an intact stored copy is ever run, and nothing was run.",
                           "see `forgecommand agent-tool status`, and qualify the agent tool again (`forgecommand qualification run`) if the copy is gone or changed.") from exc
    return triple, str(stored.program)


def new_run_id(now: datetime) -> str:
    return f"skfx-{now.astimezone(UTC):%Y%m%dt%H%M%Sz}-{uuid.uuid4().hex[:6]}"


def _expected_adapter(pre: FixturePreflight) -> dict[str, Any]:
    expected = {"id": pre.prepared.adapter.id, "version": pre.prepared.adapter.version, "kind": pre.kind, "output_digest": pre.prepared.output_digest}
    if pre.variant is not None:
        expected["variant"] = {"id": str(pre.variant["id"]), "digest": str(pre.variant["variant_digest"])}
    return expected


def _inject(pre: FixturePreflight, version_inspector: Callable[[Path], str] | None) -> Callable[[Any, Settings, str], None]:
    """The hook that places the skill in the THROWAWAY root: the package goes into the throwaway skill store and the throwaway settings get the skill entry and an assignment to the throwaway project.
    The live settings, assignments and skill store are never opened for writing."""
    def prepare(controller: Any, settings: Settings, repository_id: str) -> None:
        if version_inspector is not None:
            controller._acp_version_inspector = version_inspector
        store = store_module.SkillStore(settings.runtime_dir)
        digest = store.add_package(pre.files)
        if digest != pre.entry["digest"]:
            raise ConductorError("The package could not be copied into the throwaway store unchanged.")
        entry = {**pre.entry, "status": "enabled", "scope": "deployment"}
        subject = assignments_module.subject_of("skill", str(pre.entry["id"]))
        editor = SettingsStore(controller.db, skills=store)
        changes: dict[str, Any] = {SKILLS_REGISTRY: [entry], SKILL_ASSIGNMENTS: [{"subject": subject, "target": f"project:{repository_id}", "effect": "allow"}]}
        if pre.variant is not None and pre.variant_files is not None:
            if store.add_package(pre.variant_files) != pre.variant["variant_digest"]:
                raise ConductorError("The variant package could not be copied into the throwaway store unchanged.")
            changes[VARIANTS] = [dict(pre.variant)]          # (the variant is adopted in the throwaway root only, so the step is given it exactly as a real step would be)
        editor.change(changes,
                      based_on=editor.current().version, actor="skill-fixture", reason="the skill under check, in the throwaway root", may_remove_lock=False)
    return prepare


def _placement(pre: FixturePreflight) -> Callable[[Any, str, dict[str, Any]], None]:
    """The hook that reads the throwaway database and records whether the skill was frozen into the attempt's packet with the expected adapter record, and whether the step got as far as a working copy."""
    def inspect(controller: Any, task_id: str, details: dict[str, Any]) -> None:
        placed: dict[str, Any] = {"placed": False, "expected_adapter": _expected_adapter(pre)}
        details["skill_placement"] = placed
        rows = controller.db.query("SELECT a.attempt_id,a.task_packet_json,w.worktree_path FROM attempts a LEFT JOIN worktrees w ON w.attempt_id=a.attempt_id WHERE a.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,))
        if not rows:
            placed["why"] = "no attempt was started"
            return
        try:
            packet = json.loads(rows[0]["task_packet_json"] or "{}")
        except ValueError:
            placed["why"] = "the packet cannot be read"
            return
        skills = (packet.get("capabilities") or {}).get("skills") if isinstance(packet.get("capabilities"), dict) else None
        frozen = next((item for item in skills or [] if isinstance(item, dict) and item.get("id") == pre.entry["id"]), None)
        if frozen is None:
            placed["why"] = "the attempt's packet does not list the skill"
            return
        placed["frozen_adapter"] = frozen.get("adapter")
        if frozen.get("adapter") != placed["expected_adapter"] or frozen.get("digest") != pre.entry["digest"]:
            placed["why"] = "the packet lists the skill with a different package or adapter record than expected"
            return
        if rows[0]["worktree_path"] is None:
            placed["why"] = "the step never got a working copy"
            return
        placed["placed"] = True
    return inspect


def _classify(passed: bool, reason: str, details: Mapping[str, Any]) -> tuple[str, str | None, str]:
    """``(result, error code, reason)`` from what the controller concluded.  A skill that was not placed is always an ERROR (checked first).  A FAIL needs a **judgement** by the controller: its own
    verification did not accept the work, verification sent the step back for rework, or a declared assertion or behaviour check failed on a verified candidate (``judged``, set by the judge in the
    qualification runner).  Everything the controller did not judge (no attempt record, no integration simulation, a candidate it cannot find, a timeout, a fault) is an ERROR."""
    placement = details.get("skill_placement") or {}
    if not placement.get("placed"):
        why = placement.get("why") or "no record of it could be read"
        text = f"{PLACED_WORDS} ({why}), so the check could not be judged"
        if reason:
            text += f"; the run's own reason: {reason}"     # (FC-45d D8b: the real reason, a fault or a dispatch refusal, is never replaced by the consequence)
        return ERROR, "SKILL_NOT_PLACED", text
    if passed:
        return PASS, None, ""
    if details.get("judged") or details.get("terminal_state") == "REWORK":
        return FAIL, None, reason
    if reason.startswith("timed out"):
        return ERROR, "TIMEOUT", reason
    return ERROR, "NOT_JUDGED", reason


@dataclass
class Outcome:
    run_id: str
    fixture: str
    result: str
    reason: str
    outcome: dict[str, Any]
    outcome_digest: str
    evidence_path: Path
    row: dict[str, Any] | None = None


def _run_one(pre: FixturePreflight, fixture: Fixture, request: RunRequest, seams: qrun.Seams, db: Any, version_inspector: Callable[[Path], str] | None,
             inject: Callable[[FixturePreflight, Callable[[Path], str] | None], Callable[[Any, Settings, str], None]]) -> Outcome:
    settings = pre.settings
    run_id = new_run_id(seams.clock())
    run_dir = qrun._mkdir_private(run_directory_root(settings) / run_id)
    base = qrun._mkdir_private(run_dir / "work" / "case")
    details: dict[str, Any] = {"summary": fixture.case.summary}
    hooks = qrun.CaseHooks(prepare_controller=inject(pre, version_inspector), inspect=_placement(pre), observe=True)
    started, began = seams.clock(), seams.monotonic()
    passed, reason = False, ""
    try:
        passed, reason = qrun._drive_case(pre.qualification, fixture.case, seams, base, details, hooks)
    except Exception as exc:  # noqa: BLE001 - any fault ends this check as an ERROR and keeps what was gathered
        passed, reason = False, qrun._bounded(f"the check could not run to completion ({type(exc).__name__}: {exc})", 500)
        details.setdefault("fault", True)
    finally:
        from .runner_dirs import namespace_directories
        cleanup = seams.runner_sweep(settings, namespace_directories(base / "root"), 0)
        if cleanup.get("removed_count") or cleanup.get("kept_count") or cleanup.get("problems"):
            details["runner_cleanup"] = cleanup
        if not cleanup.get("kept_count") and not cleanup.get("problems"):
            shutil.rmtree(run_dir / "work", ignore_errors=True)          # (the evidence stays; the throwaway world is only a means)
        else:
            details["work_kept"] = "a runner may still exist, so the throwaway world was left in place; remove this run's work folder by hand once `forgecommand runners` shows no runner for it"
    result, code, reason = _classify(passed, reason, details)
    outcome = normalize_outcome(result, fixture.case, details, error_code=code)
    digest = outcome_digest(outcome)
    details["elapsed_seconds"] = max(0, int(seams.monotonic() - began))
    evidence = {"schema": EVIDENCE_SCHEMA, "run_id": run_id, "suite": {"id": SUITE_ID, "version": SUITE_VERSION}, "release": __version__, "endpoint_id": pre.qualification.endpoint.endpoint_id,
                "window": {"started_at": qrun._iso(started), "finished_at": qrun._iso(seams.clock())}, "reason": request.reason[:300], "run_by": getattr(request.principal, "principal_id", ""),
                "skill": {"id": str(pre.entry["id"]), "package_digest": str(pre.entry["digest"]), "subject_digest": pre.subject,
                          "adapter": {**_expected_adapter(pre), "identity": pre.identity}},
                "fixture": {"name": fixture.name, "digest": fixture.digest, "document": dict(fixture.document), "seed_paths": sorted(fixture.seed)},
                **({"agent_tool": dict(pre.qualification.agent_tool)} if pre.qualification.agent_tool is not None else {}),     # (FC-45d: the stored, qualified agent tool the run launched)
                "result": result, "result_reason": qrun._bounded(reason, 500), "outcome": outcome, "outcome_digest": digest, "case": details}
    data = qrun._canonical(evidence)
    evidence_path = run_dir / "evidence.json"
    qrun._write_private(evidence_path, data)
    record = RunRecord(run_id, str(pre.entry["id"]), str(pre.entry["digest"]), pre.subject, pre.kind, pre.prepared.adapter.id, pre.prepared.adapter.version, pre.identity, fixture.name, fixture.digest,
                       result, outcome, f"{EVIDENCE_PREFIX}{run_id}/evidence.json", hashlib.sha256(data).hexdigest(), request.reason)
    kept = FixtureRuns(db).record(record, actor=ledger_actor(request.principal))
    return Outcome(run_id, fixture.name, result, reason, outcome, digest, evidence_path, kept)


def ledger_actor(principal: Any) -> str:
    from .intents import ledger_actor as to_actor
    return to_actor(str(getattr(principal, "principal_id", "")) or "controller")


def execute(request: RunRequest, seams: qrun.Seams | None = None, *, version_inspector: Callable[[Path], str] | None = None,
            inject: Callable[..., Any] = _inject) -> tuple[int, dict[str, Any]]:
    """Run the fixture(s) of a skill against one endpoint and record the outcomes; returns ``(exit status, JSON summary)``.  Raises ``QualificationRefusal`` before any world is built.

    ``seams`` are the qualification runner's own (tests replace the controller factory and the worker); ``version_inspector`` replaces the agent program's version report (tests only);
    ``inject`` places the skill in the throwaway root (tests replace it to prove a skill that was not placed is an ERROR)."""
    seams = seams or qrun.Seams()
    if request.timeout is not None:
        seams = replace(seams, worker_timeout=float(request.timeout))
    pre = preflight(request, seams, version_inspector=version_inspector)
    with qrun.endpoint_run_lock(pre.settings, pre.qualification.endpoint.endpoint_id, now=seams.clock):
        db = Database(pre.settings.database)
        from .runner_cleanup import STARTUP_GRACE_SECONDS
        start_cleanup = seams.runner_sweep(pre.settings, None, STARTUP_GRACE_SECONDS)          # (leftovers of earlier killed or abandoned runs, by the sweep a qualification run uses too)
        outcomes: list[Outcome] = []
        for fixture in pre.fixtures:
            qrun.check_cancel(seams)
            qrun._progress(seams, "case_started", label=f"fixture {fixture.name}", starting=f"Running fixture {fixture.name} of skill {pre.entry['id']} against endpoint {pre.qualification.endpoint.endpoint_id}")
            outcomes.append(_run_one(pre, fixture, request, seams, db, version_inspector, inject))
    results = [{"run_id": item.run_id, "fixture": item.fixture, "result": item.result, "reason": item.reason, "outcome_digest": item.outcome_digest, "evidence": str(item.evidence_path)} for item in outcomes]
    status = 0 if all(item.result == PASS for item in outcomes) else 1
    return status, {"skill": str(pre.entry["id"]), "endpoint_id": pre.qualification.endpoint.endpoint_id, "adapter": {**_expected_adapter(pre), "identity": pre.identity}, "subject_digest": pre.subject,
                    **({"agent_tool": dict(pre.qualification.agent_tool)} if pre.qualification.agent_tool is not None else {}),
                    "result": PASS if status == 0 else (ERROR if any(item.result == ERROR for item in outcomes) else FAIL), "runs": results, "runner_cleanup": start_cleanup,
                    "next": ["The results are evidence only: they change no status, setting or permission. See them with `forgecommand skill fixtures " + str(pre.entry["id"]) + "`."]}
