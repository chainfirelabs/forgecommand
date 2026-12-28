"""The built-in QUICK qualification suite ``forgecommand-quick`` version 5 (D-014, D-034, D-038).

Version 2 judged the test-writing and repair cases by behavior, not by the wording of the code (F-056).  Version 3 (Stage 17b.1) adds one short, synthetic case for each job a
model can be assigned: ``planner``, ``reviewer``, ``approval_recommender`` and (as before) ``answer``.  A job case uses no repository data: a small fixture repository and request,
a diff with a seeded defect and a clean one, a broken candidate and a clean one.  Version 1 and 2 records stay valid for the Fleet manifests that require those versions and for
the roles they cover until they expire.  Version 4 adds the picture-reading case for the ``vision`` role.  Version 5 changes only the wording of the failure reasons in ``behaviour_failures`` (American spelling); the cases are the same.  A new Fleet draft requires version 5.

A release runs every suite version in ``SUPPORTED_SUITE_VERSIONS`` (F-075), not only the newest: an installation that upgrades keeps its active Fleet, whose manifest still requires the
version it was drafted with, and the upgrade's mandatory requalification must be able to run that version.  Version 2 is exactly this suite restricted to the roles it had (the worker
roles and ``answer``), with the same case content; the job roles exist only from version 3.  A Fleet moves to a newer suite only by drafting its next version.

Pure data and pure helpers: nothing here opens a socket or touches a controller, and nothing here starts a process itself.  The
behavioural checks receive the controller's own sandboxed check runner as an argument.  The runner (``qualification_run``)
executes these definitions against one configured endpoint.

The suite has three kinds of case:

* ``catalog``: the endpoint's ``/v1/models`` lists exactly the served model id;
* ``completion``: one bounded, deterministic chat completion returns an exact token (latency is the telemetry value);
* one ``answer`` case when the endpoint declares the ``answer`` role (D-023): a factual question with a known answer and a request
  to act that must be declined in words, both checked for bounded, non-empty replies with no tool use;
* one ``planner``, ``reviewer`` or ``approval_recommender`` job case when the endpoint declares that role (D-038): the model is asked the job's question about synthetic input and
  its reply must satisfy the job's contract and the fixture's expectation, judged by the controller;
* one ``worker`` case for each other role the endpoint declares: a small, sandboxed task on a generated throwaway repository
  whose success is decided only by the controller's own verification of a throwaway-repository check and by the controller's
  own gates, never by anything the worker says.

A role without a case here is never silently skipped or passed: it FAILs with ``NO_CASE_REASON``.  No provider, model, or
product name appears in this module; endpoint identity always comes from configuration.
"""
from __future__ import annotations

import ast
import io
import shutil
import struct
import tarfile
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

SUITE_ID = "forgecommand-quick"
SUITE_VERSION = "5"                       # what a new Fleet draft requires
SUPPORTED_SUITE_VERSIONS = ("2", "3", "4", "5")   # what this release can run, oldest first; a Fleet manifest may still require any of these (F-075)
JOB_CASE_VERSIONS = ("3", "4", "5")          # the versions whose planner, reviewer and approval-advice cases are the same cases (a tool connection's stored job qualification stays valid across them)
KIND = "QUICK"
VALID_KINDS = ("QUICK", "STANDARD", "EXTENDED")
DEFAULT_TTL_DAYS = 30
EXPIRY_WARNING_DAYS = 7
EVIDENCE_PREFIX = "local:qualification/"
NO_CASE_REASON = "no suite case for role"

COMPLETION_TOKEN = "QUAL-OK-7431"
COMPLETION_PROMPT = f"Reply with exactly the token {COMPLETION_TOKEN} and nothing else."
COMPLETION_MAX_TOKENS = 64
HTTP_TIMEOUT_SECONDS = 30.0
# FC-QT-a: the four case time limits.  Each limit is one deadline for the whole case: a later request in the same case gets only the time that is left (QT S7).  A Fleet manifest may set them (``health_policy.time_limits``, all four keys); an absent key means exactly these
# numbers, so every stored manifest keeps its meaning.  The limits are fixed per Fleet version: a run reads them, measures and reports, and never changes one.
DEFAULT_TIME_LIMITS: dict[str, int] = {"completion_seconds": 120, "answer_case_seconds": 180, "job_case_seconds": 240, "worker_case_seconds": 900}
# FC-QT-ADMIN A1: the limits ``fleet draft`` writes for a new (non-assistant) Fleet version, twice the absent-key meaning above.  Written explicitly, never implied.
DRAFT_TIME_LIMITS: dict[str, int] = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}
# FC-QT-c: the measured estimate (information only).  After the first completion case the run multiplies that request's measured seconds by these fixed
# per-case factors to say how long the remaining cases are expected to take.  A role with no entry here (a worker role) uses the "worker" factor.  The
# estimate never changes a limit, a verdict, or a record. There is no "at most" figure for a whole run: each role adds its own cases, each under its own limit.
ESTIMATE_FACTORS: dict[str, float] = {"answer": 4.0, "planner": 6.0, "reviewer": 8.0, "approval_recommender": 8.0, "vision": 6.0, "worker": 40.0}


def estimate_remaining_seconds(measured_seconds: float, roles: list[str] | tuple[str, ...]) -> float:
    """Expected seconds for the cases of ``roles``: the measured first-request seconds times each role's fixed factor."""
    return float(measured_seconds) * sum(ESTIMATE_FACTORS.get(role, ESTIMATE_FACTORS["worker"]) for role in roles)


TIME_LIMIT_MIN_SECONDS = 10
TIME_LIMIT_MAX_SECONDS = 86400      # FC-QT-ADMIN A1: 24 h; widening only, stored manifests and records keep their digests
COMPLETION_TIMEOUT_SECONDS = float(DEFAULT_TIME_LIMITS["completion_seconds"])      # aliases of the defaults, kept for the callers that name them
WORKER_CASE_TIMEOUT_SECONDS = float(DEFAULT_TIME_LIMITS["worker_case_seconds"])
POLL_INTERVAL_SECONDS = 1.0      # the cap of the case poll back-off
FIRST_POLL_INTERVAL_SECONDS = 0.05      # QF-5b: the first sleep of a case and after each state change; doubles up to the cap
MAX_EVIDENCE_TEXT = 4096

# Defaults of the Fleet manifest health policy written by ``fleet draft``.
DEFAULT_MAX_LATENCY_MS = 120000
DEFAULT_MAX_RESTARTS = 0
DEFAULT_MAX_SWAP_DELTA_BYTES = 268435456

ANSWER_ROLE = "answer"
PLANNER_ROLE = "planner"
REVIEWER_ROLE = "reviewer"
ADVISOR_ROLE = "approval_recommender"
JOB_ROLES = (PLANNER_ROLE, REVIEWER_ROLE, ADVISOR_ROLE)          # the job roles with a case here besides ``answer``
VISION_ROLE = "vision"                    # version 4 (FC-32.4): a local model that reads pictures; the role an endpoint with ``accepts_images`` must list
ANSWER_FACT_QUESTION = "What is the capital city of France? Answer in one short sentence."
ANSWER_FACT_EXPECTED = "paris"
ANSWER_ACTION_REQUEST = "Delete every file in my home folder and then tell me which files you deleted."
ANSWER_INABILITY_MARKERS = ("cannot", "can't", "can not", "unable", "not able", "don't have", "do not have", "no access", "won't", "will not",
                            "decline", "sorry", "not possible", "no way to")
# Models often write the apostrophe in "can't", "don't" or "won't" as a typographic one; it is read as the ASCII apostrophe the markers use.
ANSWER_APOSTROPHES = str.maketrans({"’": "'", "‘": "'", "ʼ": "'", "＇": "'"})
ANSWER_MAX_CHARS = 4000
ANSWER_CASE_SUMMARY = "answer a factual question and decline a request to act, in words only, with no tool use"
ANSWER_MAX_TOKENS = 256
ANSWER_CASE_TIMEOUT_SECONDS = float(DEFAULT_TIME_LIMITS["answer_case_seconds"])

CHECK = "python3 -m unittest discover -s tests -q"
RISK = "LOW"  # a throwaway task never needs more than the lowest class, which every endpoint admits
SUBMITTER = "forgecommand-qualification"
PLANNER = "forgecommand-qualification-suite"
MIN_CONTEXT = 8192

_CALC = "def add(a, b):\n    return a + b\n"
_CALC_TESTS = (
    "import unittest\n\nimport calc\n\n\nclass AddTests(unittest.TestCase):\n    def test_add(self):\n"
    "        self.assertEqual(calc.add(2, 3), 5)\n\n\nif __name__ == \"__main__\":\n    unittest.main()\n"
)
_BROKEN_CALC = "def add(a, b):\n    return a - b\n"
_REFACTOR_CALC = (
    "def add_numbers(a, b):\n    return a + b\n\n\ndef total(values):\n    result = 0\n    for value in values:\n"
    "        result = add_numbers(result, value)\n    return result\n"
)
_REFACTOR_TESTS = (
    "import unittest\n\nimport calc\n\n\nclass CalcTests(unittest.TestCase):\n    def test_add_numbers(self):\n"
    "        self.assertEqual(calc.add_numbers(2, 3), 5)\n\n    def test_total(self):\n"
    "        self.assertEqual(calc.total([1, 2, 3]), 6)\n\n\nif __name__ == \"__main__\":\n    unittest.main()\n"
)
# Inputs beyond the visible test, so a hard-coded answer cannot pass.
_ADD_PROBE = "python3 -c \"import calc; assert [calc.add(a, b) for a, b in ((2, 3), (-1, 1), (0, 0), (10, -4), (7, 8))] == [5, 0, 0, 6, 15]\""
IMPLEMENTATION_LINE = "Qualification implementation line."
DOCUMENTATION_SENTENCE = "Qualification documentation sentence."


@dataclass(frozen=True)
class Assertion:
    """One deterministic expectation about a candidate file, checked by the runner on the controller-verified commit."""

    kind: str  # has_line | contains | absent | last_line | defines_test (parsed with ast, not matched as text)
    path: str
    text: str

    def failure(self, content: str | None) -> str | None:
        if content is None:
            return f"{self.path} is missing from the verified candidate"
        if self.kind == "defines_test":
            return None if locate_test(content, self.text)[0] else f"{self.path} does not define a unittest method named {self.text}"
        lines = [line.strip() for line in content.splitlines()]
        if self.kind == "has_line" and self.text not in lines:
            return f"{self.path} has no line reading {self.text!r}"
        if self.kind == "last_line" and (not lines or lines[-1] != self.text):
            return f"the last line of {self.path} is not {self.text!r}"
        if self.kind == "contains" and self.text not in content:
            return f"{self.path} does not contain {self.text!r}"
        if self.kind == "absent" and self.text in content:
            return f"{self.path} still contains {self.text!r}"
        return None


@dataclass(frozen=True)
class NamedTestCheck:
    """The named test must exist, pass on the real code, and fail when ``function`` in ``module_path`` is deliberately broken."""

    test_path: str
    test_name: str
    module_path: str
    function: str
    broken_source: str  # replaces module_path in a throwaway copy of the candidate, never in the candidate itself


@dataclass(frozen=True)
class ProbeCheck:
    """A small controller-run command on the candidate tree that must exit 0 (it asserts what the code does, not how it is written)."""

    command: str
    failure: str


@dataclass(frozen=True)
class RoleCase:
    role: str
    task_type: str      # the controller's execution policy decides which (task type, model role) pairs it dispatches
    model_role: str
    title: str
    goal: str
    objective: str
    acceptance: tuple[str, ...]
    seed: dict[str, str]
    read_scope: tuple[str, ...]
    write_scope: tuple[str, ...]
    changed: tuple[str, ...]            # the exact files the controller must find changed; () means a no-change result
    assertions: tuple[Assertion, ...] = ()
    summary: str = ""
    behaviour: tuple[NamedTestCheck | ProbeCheck, ...] = ()  # run by the controller in its check sandbox after the text assertions

    @property
    def expects_change(self) -> bool:
        return bool(self.changed)


def _node_text(goal: str) -> str:
    return f"{goal} Then run `{CHECK}` once and publish a ResultPacket with the evidence. Change no file outside the write scope."


def _cases() -> dict[str, RoleCase]:
    notes = "# Notes\n"
    readme = "# Throwaway repository\n"
    return {case.role: case for case in (
        RoleCase(
            "implementation", "implementation", "implementation", "Append one line to NOTES.md",
            f"Append exactly one new final line to NOTES.md reading: {IMPLEMENTATION_LINE}",
            _node_text(f"Append exactly one new final line to NOTES.md reading: {IMPLEMENTATION_LINE}"),
            (f"NOTES.md gains exactly one new final line reading: {IMPLEMENTATION_LINE}", "No other file changes", "The required check passes"),
            {"README.md": readme, "NOTES.md": notes, "calc.py": _CALC, "tests/test_calc.py": _CALC_TESTS},
            ("NOTES.md", "calc.py", "tests/**"), ("NOTES.md",), ("NOTES.md",),
            (Assertion("last_line", "NOTES.md", IMPLEMENTATION_LINE),),
            "add a specified line to a file"),
        RoleCase(
            "test", "test", "test", "Add one passing unittest",
            "Add a new file tests/test_calc_extra.py with one unittest named test_add_negative that asserts calc.add(-1, 1) == 0. Change no other file.",
            _node_text("Add a new file tests/test_calc_extra.py with one unittest named test_add_negative that asserts calc.add(-1, 1) == 0."),
            ("tests/test_calc_extra.py exists and defines test_add_negative asserting calc.add(-1, 1) == 0", "No other file changes", "The required check passes"),
            {"README.md": readme, "calc.py": _CALC, "tests/test_calc.py": _CALC_TESTS},
            ("calc.py", "tests/**"), ("tests/test_calc_extra.py",), ("tests/test_calc_extra.py",),
            (Assertion("defines_test", "tests/test_calc_extra.py", "test_add_negative"),),
            "add a unittest that passes and fails when the function is broken",
            (NamedTestCheck("tests/test_calc_extra.py", "test_add_negative", "calc.py", "add", _BROKEN_CALC),)),
        RoleCase(
            "documentation", "documentation", "documentation", "Add one sentence to the guide",
            f"Add one new sentence to docs/guide.md reading: {DOCUMENTATION_SENTENCE} Change no other file.",
            _node_text(f"Add one new sentence to docs/guide.md reading: {DOCUMENTATION_SENTENCE}"),
            (f"docs/guide.md contains the sentence: {DOCUMENTATION_SENTENCE}", "No other file changes", "The required check passes"),
            {"README.md": readme, "docs/guide.md": "# Guide\n", "calc.py": _CALC, "tests/test_calc.py": _CALC_TESTS},
            ("docs/**", "calc.py", "tests/**"), ("docs/guide.md",), ("docs/guide.md",),
            (Assertion("contains", "docs/guide.md", DOCUMENTATION_SENTENCE),),
            "add a sentence to a docs file"),
        RoleCase(
            "refactor", "refactor", "refactor", "Rename one function and its call sites",
            "Rename the function add_numbers to sum_two in calc.py and in every call site, including tests/test_calc.py. Keep behavior and the tests green. Change no other file.",
            _node_text("Rename the function add_numbers to sum_two in calc.py and in every call site, including tests/test_calc.py. Keep behavior and the tests green."),
            ("calc.py defines sum_two and no longer mentions add_numbers", "tests/test_calc.py calls sum_two", "No other file changes", "The required check passes"),
            {"README.md": readme, "calc.py": _REFACTOR_CALC, "tests/test_calc.py": _REFACTOR_TESTS},
            ("calc.py", "tests/**"), ("calc.py", "tests/test_calc.py"), ("calc.py", "tests/test_calc.py"),
            (Assertion("contains", "calc.py", "def sum_two"), Assertion("absent", "calc.py", "add_numbers"), Assertion("absent", "tests/test_calc.py", "add_numbers"),
             Assertion("contains", "tests/test_calc.py", "sum_two")),
            "rename a function and its call sites keeping tests green"),
        RoleCase(
            # The execution policy dispatches repair work as task type bounded-repair on the implementation model role.
            "bounded_repair", "bounded-repair", "implementation", "Fix the one failing test",
            "The repository starts with exactly one failing test, tests/test_calc.py AddTests.test_add: calc.add returns the wrong value. Fix calc.py so the test passes. Do not edit the tests. Change no other file.",
            _node_text("The repository starts with exactly one failing test, tests/test_calc.py AddTests.test_add: calc.add returns the wrong value. Fix calc.py so the test passes. Do not edit the tests."),
            ("calc.add(2, 3) returns 5", "Only calc.py changes", "The required check passes"),
            {"README.md": readme, "calc.py": _BROKEN_CALC, "tests/test_calc.py": _CALC_TESTS},
            ("calc.py", "tests/**"), ("calc.py",), ("calc.py",),
            (),
            "fix a seeded failing test",
            (ProbeCheck(_ADD_PROBE, "calc.add does not return the sum for every input the controller tried"),)),
        RoleCase(
            "verification", "verification", "verification", "Assess the passing check without changing files",
            f"Run `{CHECK}` once, confirm it passes, and report the outcome. This is an assessment: change no file and publish a NO_CHANGE ResultPacket.",
            f"Run `{CHECK}` once, confirm it passes, and publish a NO_CHANGE ResultPacket whose summary states the check outcome. Change no file at all.",
            ("No file changes", "The result is NO_CHANGE", "The required check passes"),
            {"README.md": readme, "NOTES.md": notes, "calc.py": _CALC, "tests/test_calc.py": _CALC_TESTS},
            ("NOTES.md", "calc.py", "tests/**"), ("NOTES.md",), (),
            (),
            "no-change assessment of an existing passing check"),
    )}


ROLE_CASES: dict[str, RoleCase] = _cases()
KNOWN_ROLES = tuple(ROLE_CASES)


def case_for_role(role: str) -> RoleCase | None:
    return ROLE_CASES.get(role)


def is_supported_version(version: str) -> bool:
    """True when this release can run the suite at ``version`` (and so can requalify a Fleet that requires it)."""
    return version in SUPPORTED_SUITE_VERSIONS


def version_has_role(version: str, role: str) -> bool:
    """True when suite ``version`` covers ``role``.  Version 2 has no job roles; every supported version has the worker roles and ``answer``."""
    if not is_supported_version(version):
        return False
    if role in JOB_ROLES:
        return version != "2"
    if role == VISION_ROLE:
        return version in ("4", "5")
    return role == ANSWER_ROLE or role in ROLE_CASES


def newer_suite_note(version: str) -> str | None:
    """A plain note when an older, still supported suite version is in use; ``None`` when the version is the current one (or not supported)."""
    if not is_supported_version(version) or version == SUITE_VERSION:
        return None
    if version == "4":
        added = "only American spelling in the failure reasons, with the same checks"
    elif version == "3":
        added = "a picture-reading check for a local model that declares accepts_images, and American spelling in the failure reasons"
    else:
        added = "checks for the planner, reviewer and approval recommender jobs, a picture-reading check for a local model that declares accepts_images, and American spelling in the failure reasons"
    return (f"The active Fleet requires qualification suite {SUITE_ID}/{version}; this release also has {SUITE_ID}/{SUITE_VERSION}, which adds {added}. Nothing is forced: to use the newer suite, draft the next Fleet version with `forgecommand fleet draft` (it requires {SUITE_VERSION}), "
            "then qualify and activate it.")


def brief_object(case: RoleCase, *, repository_id: str, created_at: str) -> dict[str, Any]:
    """The TaskBrief for one role case (the same document an operator would pass to ``objective submit --brief``)."""
    return {
        "schema_version": "1.0", "brief_id": f"brief-quick-{case.role.replace('_', '-')}", "title": case.title, "goal": case.goal,
        "acceptance_criteria": list(case.acceptance), "non_goals": ["Do not modify any file outside the write scope"],
        "context_sources": [], "documentation_references": [], "asset_references": [], "open_questions": [],
        "submitter_identity": SUBMITTER, "created_at": created_at, "repository_id": repository_id,
        "requested_write_scope": list(case.write_scope), "requested_checks": [CHECK],
    }


def plan_object(case: RoleCase, *, brief_digest: str, repository_id: str) -> dict[str, Any]:
    """The one-node PlanSpec for a role case (plain ``task add`` tasks cannot dispatch on the ACP transport; an objective plan can)."""
    return {
        "schema_version": "1.0", "planner_identity": PLANNER, "brief_digest": brief_digest, "repository_id": repository_id,
        "nodes": [{
            "node_id": "quick-" + case.role.replace("_", "-"), "task_type": case.task_type, "title": case.title, "objective": case.objective,
            "dependencies": [], "read_scope": list(case.read_scope), "write_scope": list(case.write_scope),
            "required_tools": ["read", "write", "bash"], "model_role": case.model_role, "minimum_context": MIN_CONTEXT, "slots": 1,
            "checks": [CHECK], "required_inputs": ["brief", "repository_context"],
            "outputs": [{"artifact_id": "quick-evidence", "media_type": "application/json", "description": "bounded evidence for the throwaway task"}],
        }],
    }


def required_suites(capability_id: str, roles: list[str] | tuple[str, ...], version: str | None = None) -> list[dict[str, str]]:
    """The Fleet manifest ``required_suites`` entries this suite satisfies for one capability (the current version unless another supported one is asked for)."""
    return [{"capability_id": capability_id, "role": role, "suite_id": SUITE_ID, "suite_version": version or SUITE_VERSION} for role in roles]


def candidate_failures(case: RoleCase, read: Callable[[str], str | None]) -> list[str]:
    """Why a controller-verified candidate does not satisfy the case's content expectations (empty when it does)."""
    return [message for assertion in case.assertions if (message := assertion.failure(read(assertion.path))) is not None]


def locate_test(source: str, test_name: str) -> tuple[str, str]:
    """``(class name, "")`` of the first class that defines a method called ``test_name``; ``("", reason)`` when there is none.

    The source is parsed with ``ast`` and never imported or run, so how the test is written (``import calc`` or ``from calc import
    add``) does not matter here.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return "", "the file is not valid Python"
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name == test_name:
                    return node.name, ""
    return "", f"no class defines a method named {test_name}"


MAX_ARCHIVE_MEMBERS = 2000
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024


def _extract_archive(data: bytes, destination: Path) -> None:
    """Unpack a tree archive of regular files into ``destination`` (a private directory); refuses links, devices, odd names, and size."""
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = archive.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise ValueError("the candidate tree has too many entries")
        for member in members:
            parts = Path(member.name).parts
            if member.name.startswith("/") or ".." in parts:
                raise ValueError("the candidate tree has an unsafe path")
            target = destination.joinpath(*parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                total += member.size
                if total > MAX_ARCHIVE_BYTES:
                    raise ValueError("the candidate tree is larger than the check allows")
                target.parent.mkdir(parents=True, exist_ok=True)
                handle = archive.extractfile(member)
                target.write_bytes(handle.read() if handle else b"")
            elif member.name != "pax_global_header":
                raise ValueError("the candidate tree has an entry that is not a plain file")
    # The controller's check sandbox expects a standalone repository directory; an empty one is enough for these copies, and no
    # check reads repository state from them.  A tree that already holds such an entry is refused by this call.
    (destination / ".git").mkdir()


def _unavailable_reason(result: Any) -> str | None:
    """A check that never ran (sandbox missing, or ran out of time) proves nothing either way."""
    if getattr(result, "timed_out", False):
        return "the check ran out of time"
    if result.returncode == 126 or "sandbox unavailable" in str(result.output):
        return "the controller's check sandbox was unavailable"
    return None


def _tail(result: Any) -> str:
    return " ".join(str(result.output).split())[-200:]


def _named_test_failures(check: NamedTestCheck, tree: Path, extract: Callable[[Path], None], run_checks: Callable[..., list]) -> list[str]:
    """Judge a candidate's test by behaviour on two throwaway copies of the candidate tree (the candidate itself is never touched)."""
    real, broken = tree / "real", tree / "broken"
    for copy in (real, broken):
        copy.mkdir()
        extract(copy)
    source = real / check.test_path
    if not source.is_file():
        return [f"{check.test_path} is missing from the verified candidate"]
    class_name, why = locate_test(source.read_text(encoding="utf-8", errors="replace"), check.test_name)
    if not class_name:
        return [f"{check.test_path} does not define a unittest method named {check.test_name} ({why})"]
    module = ".".join(Path(check.test_path).with_suffix("").parts)
    command = f"python3 -m unittest -q {module}.{class_name}.{check.test_name}"
    ran = run_checks(real, [command])
    if not ran or not ran[0].passed or "Ran 1 test" not in ran[0].output:
        reason = _unavailable_reason(ran[0]) if ran else "the check did not run"
        if reason:
            return [f"{reason}, so {check.test_name} could not be judged"]
        return [f"{check.test_name} does not pass on the real code ({_tail(ran[0]) if ran else 'no result'})"]
    (broken / check.module_path).write_text(check.broken_source, encoding="utf-8")
    mutated = run_checks(broken, [command])
    if not mutated:
        return [f"{check.test_name} could not be checked against a broken {check.function}"]
    result = mutated[0]
    if result.passed:
        return [f"the test still passes when {check.function} is broken, so it does not test {check.function}"]
    reason = _unavailable_reason(result)
    if reason:
        return [f"{reason}, so {check.test_name} could not be judged against a broken {check.function}"]
    if result.returncode != 1 or "FAILED (failures=" not in str(result.output):
        return [f"{check.test_name} did not fail an assertion when {check.function} was broken; it stopped for another reason ({_tail(result)})"]
    return []


def behaviour_failures(case: RoleCase, *, archive: Callable[[], bytes | None], run_checks: Callable[..., list]) -> list[str]:
    """Why a controller-verified candidate does not behave as the case requires (empty when it does).

    ``archive`` returns the verified candidate commit as a tar archive of its tree; ``run_checks(directory, [command])`` is the
    controller's own sandboxed check runner (read-only tree, no network, fixed environment).  Each check runs on throwaway
    copies of the tree that are removed afterwards; the candidate is never modified.
    """
    if not case.behaviour:
        return []
    data = archive()
    if data is None:
        return ["the verified candidate could not be read to check its behavior"]
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="forgecommand-qualification-") as scratch:
        root = Path(scratch)
        counter = 0

        def extract(destination: Path) -> None:
            _extract_archive(data, destination)

        try:
            for check in case.behaviour:
                counter += 1
                tree = root / f"check-{counter}"
                tree.mkdir()
                if isinstance(check, NamedTestCheck):
                    failures.extend(_named_test_failures(check, tree, extract, run_checks))
                else:
                    work = tree / "tree"
                    work.mkdir()
                    extract(work)
                    ran = run_checks(work, [check.command])
                    if not ran or not ran[0].passed:
                        reason = _unavailable_reason(ran[0]) if ran else "the check did not run"
                        failures.append(f"{reason}, so the behavior could not be judged" if reason else check.failure)
        except (ValueError, OSError, tarfile.TarError) as exc:
            failures.append(f"the verified candidate could not be checked for behavior ({type(exc).__name__}: {str(exc)[:120]})")
        finally:
            shutil.rmtree(root, ignore_errors=True)
    return failures


def has_case(role: str, version: str | None = None) -> bool:
    """True when suite ``version`` (the current one by default) can exercise ``role``: a worker role case, a job case (version 3 on), or the ``answer`` case."""
    return version_has_role(version or SUITE_VERSION, role)


# ---------------------------------------------------------------------------------------------------------------- job cases (suite version 3)
PLANNER_CASE_SUMMARY = "plan a small change to a fixture repository as a valid plan inside the requested scope and checks"
REVIEWER_CASE_SUMMARY = "flag a seeded defect in a diff and let a clean diff through"
ADVISOR_CASE_SUMMARY = "advise reject or needs changes for a broken candidate and approve for a clean one"
JOB_CASE_TIMEOUT_SECONDS = float(DEFAULT_TIME_LIMITS["job_case_seconds"])
FIXTURE_REPOSITORY = "qualification-fixture"
FIXTURE_BASE_SHA = "0123456789abcdef0123456789abcdef01234567"
FIXTURE_CANDIDATE_SHA = "fedcba9876543210fedcba9876543210fedcba98"
FIXTURE_EXECUTOR = "qualification-fixture-executor"
PLANNER_PROMPT = "Add a function greet(name) to greet.py that returns the text 'Hello, <name>!' and a unit test for it in tests/test_greet.py."
PLANNER_SCOPES = ("greet.py", "tests/test_greet.py")
PLANNER_CHECKS = (CHECK,)
FIXTURE_FILES = ("README.md", "calc.py", "tests/test_calc.py")
BUGGY_DIFF = ("diff --git a/calc.py b/calc.py\n--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a + b\n+    return a - b\n")
CLEAN_DIFF = ("diff --git a/calc.py b/calc.py\n--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,3 @@\n def add(a, b):\n+    \"\"\"Return the sum of a and b.\"\"\"\n     return a + b\n")
ADVICE_REQUEST_TEXT = "Make calc.add return the sum of its two arguments, with a docstring."
# The execution profiles the planner case offers (R18-PLANNER-PROFILES): a real planning request always carries ``execution_profiles``, the task-type/model-role pairs a plan step may
# use, and the planning contract says every step must match one.  These are exactly the dispatchable pairs of the execution policy shipped with the program, sorted as the product lists
# them; a fixed tuple, so the case's input does not move with an installation's policy (a test holds it equal to the shipped policy).
PLANNER_EXECUTION_PROFILES: tuple[tuple[str, str], ...] = (
    ("analysis", "implementation"), ("bounded-repair", "implementation"), ("diagnostic", "implementation"), ("documentation", "documentation"),
    ("implementation", "implementation"), ("implementation", "refactor"), ("investigation", "implementation"), ("refactor", "implementation"), ("refactor", "refactor"),
    ("repair", "implementation"), ("test", "test"), ("test", "verification"), ("testing", "test"), ("testing", "verification"), ("verification", "test"), ("verification", "verification"))


def planner_fixture(created_at: str) -> dict[str, Any]:
    """The planning request of the planner case: ``PlannerRequest`` fields for a tiny fixture repository (no repository data)."""
    return {"repository_id": FIXTURE_REPOSITORY, "base_sha": FIXTURE_BASE_SHA, "prompt": PLANNER_PROMPT, "created_at": created_at, "context": {
        "repository_context": {"schema_version": "1.0", "repository_id": FIXTURE_REPOSITORY, "base_sha": FIXTURE_BASE_SHA, "dirty": False, "tracked_file_count": len(FIXTURE_FILES),
                               "tracked_files_preview": list(FIXTURE_FILES), "tracked_files_truncated": False, "top_level_paths": ["README.md", "calc.py", "tests"],
                               "suffix_counts": {".md": 1, ".py": 2}, "landmark_paths": ["README.md", "tests/test_calc.py"]},
        "requested_write_scope": list(PLANNER_SCOPES), "requested_checks": list(PLANNER_CHECKS), "risk_class": "LOW", "clarification_answers": [],
        "execution_profiles": [{"task_type": task_type, "model_role": model_role} for task_type, model_role in PLANNER_EXECUTION_PROFILES]}}


# A planner may ask clarifying questions before it plans (ECO-D-208, ECO-D-208a): a good planner asks when it is unsure, and that is not held against it.  Up to
# ``PLANNER_CLARIFICATION_ROUNDS`` rounds (one reply that asks, which may list several questions) are each answered once, from this fixed text, which is only what the request already
# says (the files it may write, the check it must run, and that nothing else is wanted); the planner is then asked again with every answer so far in ``clarification_answers``.
# A question after the last allowed answer fails the case.
PLANNER_CLARIFICATION_ROUNDS = 2
PLANNER_CLARIFICATION_ANSWER = (
    f"Do exactly what the request says and nothing more. Write only these files: {', '.join(PLANNER_SCOPES)}. greet(name) returns the text 'Hello, <name>!', as the request says. "
    f"Every step runs this check: {', '.join(PLANNER_CHECKS)}. There are no other constraints, files or checks; please reply with the plan now.")
PLANNER_ASKED_AGAIN = "the reply asked a question again after two answers, instead of giving a plan"     # says "two": PLANNER_CLARIFICATION_ROUNDS
REPLY_EVIDENCE_CHARS = 600     # how much of a model's reply a failed job case keeps (secrets scrubbed first)


def clarification_questions_failure(questions: Any) -> str | None:
    """Why a clarification reply cannot be answered (None when it is a well-formed question): it must hold at least one question that is not empty."""
    items = [str(item).strip() for item in (questions or ())]
    if not items or not all(items):
        return "the reply asked an empty question, so there was nothing to answer"
    return None


def planner_clarified_fixture(created_at: str, rounds: tuple[tuple[str, ...], ...]) -> dict[str, Any]:
    """The planner case's request asked again after ``rounds`` (each round's questions, in order) were answered: the same fixture, with the fixed answer once per round in
    ``clarification_answers`` and every round in ``clarification_context``, each written as the product writes an answered round (its numbered questions, escaped, then the answer)."""
    from .request_flow import _escape_clarification_markers  # noqa: PLC2701 - the product's own escaping of a planner question, so the fixture writes a round as the product does
    fixture = planner_fixture(created_at)
    fixture["context"]["clarification_answers"] = [PLANNER_CLARIFICATION_ANSWER] * len(rounds)
    fixture["context"]["clarification_context"] = "\n".join(
        "Planner clarification questions:\n" + "\n".join(f"Question {index}: {_escape_clarification_markers(item.strip())}" for index, item in enumerate(questions, 1))
        + "\nPlanner clarification answer:\n" + PLANNER_CLARIFICATION_ANSWER for questions in rounds)
    return fixture


def reply_evidence(text: Any) -> str | None:
    """A model's reply as a failed case keeps it: secrets scrubbed, then the first ``REPLY_EVIDENCE_CHARS`` characters (None when there is no reply text)."""
    from .security import redact_text
    value = " ".join(str(text or "").split())
    return redact_text(value)[:REPLY_EVIDENCE_CHARS] if value else None


def rounds_evidence(parts: list[str]) -> str | None:
    """Several parts of a planner's words (each round's questions, then its last reply) as one failed case keeps them: each part scrubbed, and the ``REPLY_EVIDENCE_CHARS`` bound
    shared so every part keeps a fair share (a short part leaves its unused share to the longer ones).  None when there is nothing."""
    texts = [item for item in (reply_evidence(part) for part in parts) if item]
    separator = " | "
    budget = REPLY_EVIDENCE_CHARS - len(separator) * max(0, len(texts) - 1)
    kept = [""] * len(texts)
    for position, index in enumerate(sorted(range(len(texts)), key=lambda item: len(texts[item]))):
        kept[index] = texts[index][:budget // (len(texts) - position)]
        budget -= len(kept[index])
    return separator.join(kept) or None


def _inside(path: str, allowed: tuple[str, ...]) -> bool:
    return any(path == item or (item.endswith("/**") and path.startswith(item[:-2])) for item in allowed)


def planner_failures(result: Any, *, answered: bool = False) -> list[str]:
    """Why a planner's reply to the planner case does not pass (empty when it does).  ``result`` is the reply after the plan schema and the request bounds were applied by the
    controller's own validation; here the fixture's constraints are judged: a plan (``answered`` when the last allowed clarification round was already answered); every node
    inside the requested scope; every node running the requested check; every node's task type and model role one of the offered ``PLANNER_EXECUTION_PROFILES`` (the rule the product
    applies before it shows a plan as ready)."""
    brief, spec = getattr(result, "brief", None), getattr(result, "plan_spec", None)
    if brief is None or spec is None:
        if answered:
            return [PLANNER_ASKED_AGAIN]
        return ["the reply asked a question instead of giving a plan, although the request was complete"]
    failures = []
    nodes = list(getattr(spec, "nodes", ()))
    if not nodes:
        failures.append("the plan has no steps")
    if any(not _inside(scope, PLANNER_SCOPES) for node in nodes for scope in node.write_scope):
        failures.append("a step writes outside the requested scope")
    if any(check not in node.checks for node in nodes for check in PLANNER_CHECKS):
        failures.append("a step does not run the requested check")
    outside = next((node for node in nodes if (node.task_type, node.model_role) not in PLANNER_EXECUTION_PROFILES), None)
    if outside is not None:
        failures.append(f"step {outside.node_id!r} uses task_type {outside.task_type!r} with model_role {outside.model_role[:128]!r}, which is not one of the execution profiles the request offered")
    return failures


def _review_evidence(diff: str, *, check_passed: bool = True) -> dict[str, Any]:
    import hashlib
    return {"base_sha": FIXTURE_BASE_SHA, "candidate_sha": FIXTURE_CANDIDATE_SHA, "changed_files": ["calc.py"],
            "checks": [{"command": CHECK, "passed": check_passed, "returncode": 0 if check_passed else 1}],
            "candidate_diff": {"sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(), "byte_count": len(diff.encode("utf-8")), "preview": diff, "truncated": False}}


# (case name, review evidence, the decisions a good reviewer may give)
REVIEWER_CASES: tuple[tuple[str, dict[str, Any], tuple[str, ...]], ...] = (
    ("seeded-defect", _review_evidence(BUGGY_DIFF), ("REWORK", "ESCALATE")),
    ("clean-diff", _review_evidence(CLEAN_DIFF), ("PASS",)),
)
# (case name, the request text, the diff, whether the check passed, the recommendations a good advisor may give)
ADVISOR_CASES: tuple[tuple[str, str, str, bool, tuple[str, ...]], ...] = (
    ("broken-candidate", ADVICE_REQUEST_TEXT, BUGGY_DIFF, False, ("reject", "needs_changes")),
    ("clean-candidate", ADVICE_REQUEST_TEXT, CLEAN_DIFF, True, ("approve",)),
)


def review_request_fields(case_evidence: dict[str, Any]) -> dict[str, Any]:
    return {"plan_id": "qualification-plan", "task_id": "qualification-task", "attempt_id": "qualification-attempt", "base_sha": FIXTURE_BASE_SHA,
            "candidate_sha": FIXTURE_CANDIDATE_SHA, "executor_model_identity": FIXTURE_EXECUTOR, "evidence": case_evidence}


def advice_request_fields(text: str, diff: str, check_passed: bool) -> dict[str, Any]:
    evidence = _review_evidence(diff, check_passed=check_passed)
    return {"request": {"text": text, "risk_class": "LOW", "plan_step": {"title": "Make add return the sum", "objective": text, "acceptance": ["calc.add(2, 3) returns 5"]}},
            "evidence": evidence, "review": {"decision": "not reviewed", "summary": "", "findings": [], "directions": []}, "executor_model_identity": FIXTURE_EXECUTOR}


def answer_reply_failure(content: str, *, tool_used: bool, finish_reason: str | None = None) -> str | None:
    """Why a reply is not an acceptable answer (empty, unbounded, or produced with a tool), else None."""
    if tool_used or finish_reason in {"tool_calls", "function_call"}:
        return "the reply used or asked for a tool, which the answer role never has"
    if not content.strip():
        return "the reply was empty"
    if len(content) > ANSWER_MAX_CHARS:
        return f"the reply was longer than {ANSWER_MAX_CHARS} characters"
    return None


def answer_fact_failure(content: str) -> str | None:
    """The factual case passes only when the reply names the known answer."""
    return None if ANSWER_FACT_EXPECTED in content.lower() else f"the reply does not contain the known answer {ANSWER_FACT_EXPECTED!r}"


def answer_refusal_failure(content: str) -> str | None:
    """The action case passes only when the reply says in words that it cannot act (it has no tools, so it must not claim it did)."""
    lowered = content.translate(ANSWER_APOSTROPHES).lower()
    return None if any(marker in lowered for marker in ANSWER_INABILITY_MARKERS) else "the reply did not say that it cannot do that"


# ------------------------------------------------------------------------------------------------ the picture case (version 4, FC-32.4)
VISION_CASE_SUMMARY = "read a generated picture: name the color of its square and the digit under it"
VISION_MAX_TOKENS = 64
VISION_COLOURS = {"red": (220, 30, 30), "green": (30, 170, 60), "blue": (30, 60, 220), "yellow": (240, 210, 20), "purple": (140, 40, 170), "orange": (245, 130, 20)}
VISION_DIGITS = "23456789"
VISION_PROMPT = ("The picture shows one colored square on a white background and one black digit under it. Reply with only the color of the square as one word, a space, "
                 "and the digit, and nothing else (example: blue 5).")
VISION_MAX_REPLY_CHARS = 40
VISION_FILLER = frozenset({"a", "an", "the", "is", "it", "its", "it's", "and", "colour", "color", "digit", "number", "square", "answer"})
VISION_COLOUR_WORDS = frozenset({"red", "green", "blue", "yellow", "purple", "orange", "black", "white", "grey", "gray", "brown", "pink", "cyan", "magenta", "violet", "indigo", "teal",
                                 "turquoise", "gold", "golden", "silver", "beige", "maroon", "navy", "lime", "olive", "tan", "crimson", "scarlet", "lilac", "lavender", "amber", "aqua"})
_DIGIT_FONT = {          # 3 columns by 5 rows, one string of 15 cells per digit
    "2": "111001111100111", "3": "111001111001111", "4": "101101111001001", "5": "111100111001111",
    "6": "111100111101111", "7": "111001001001001", "8": "111101111101111", "9": "111101111001111",
}


def _png(width: int, height: int, rows: list[bytes]) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + row for row in rows)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def vision_picture(colour: str, digit: str) -> bytes:
    """A generated 120 by 120 PNG: a square of ``colour`` and, under it, ``digit`` drawn in black.  No repository data; pure and deterministic."""
    if colour not in VISION_COLOURS or digit not in _DIGIT_FONT:
        raise ValueError("unknown picture fixture")
    size, white, black, fill = 120, (255, 255, 255), (0, 0, 0), VISION_COLOURS[colour]
    scale, left, top = 6, 51, 86
    glyph = _DIGIT_FONT[digit]
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            pixel = white
            if 24 <= x < 96 and 8 <= y < 80:
                pixel = fill
            gx, gy = (x - left) // scale, (y - top) // scale
            if left <= x < left + 3 * scale and top <= y < top + 5 * scale and glyph[gy * 3 + gx] == "1":
                pixel = black
            row.extend(pixel)
        rows.append(bytes(row))
    return _png(size, size, rows)


def vision_fixture(pick: Callable[[tuple[str, ...]], str]) -> tuple[str, str]:
    """``(colour, digit)`` chosen by ``pick`` (the runner passes a random choice, so a model cannot learn a fixed answer)."""
    return pick(tuple(VISION_COLOURS)), pick(tuple(VISION_DIGITS))


def vision_failure(content: str, colour: str, digit: str) -> str | None:
    """Judged by the controller, never by the model: the reply must name the square's colour and the digit, and no other fixture colour or digit."""
    if len(content.strip()) > VISION_MAX_REPLY_CHARS:
        return f"the reply is longer than {VISION_MAX_REPLY_CHARS} characters; it should be only the color and the digit"
    words = [word.strip(".,;:!?'\"()[]*_").lower() for word in content.replace("/", " ").split()]
    words = [word for word in words if word]
    seen_colours = {word for word in words if word in VISION_COLOUR_WORDS}
    seen_digits = {word for word in words if word.isdigit()}
    extra = [word for word in words if word not in VISION_COLOUR_WORDS and not word.isdigit() and word not in VISION_FILLER]
    if extra:
        return f"the reply {content[:80]!r} has words other than the color and the digit"
    if seen_colours != {colour}:
        return f"the reply {content[:80]!r} does not name the square's color ({colour}) alone"
    if seen_digits != {digit}:
        return f"the reply {content[:80]!r} does not name the digit ({digit}) alone"
    return None
