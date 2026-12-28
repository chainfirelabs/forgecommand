"""A request follows one path from question to result (Stage 16b, D-023).

A person types a sentence on the dashboard.  The controller keeps a *request* for it and shows where it stands:

* sorted: a qualified model says whether it is a question or work (a person can switch it before anything runs);
* a question is answered directly by the ``answer`` role (no tools, no files, no tasks);
* work is planned exactly as in Stage 16 (``WorkPlans``), shown, and only started when the same person confirms it; the request
  then follows the plan's tasks through checking and review to a summary built from controller records.

Authority and safety:

* A request is evidence of what a person asked, not authority.  The stored file (private, 0600) records the text, the sort,
  the answer and links; the *state of the work* is always read from the database on every view, so a request can never claim
  more than the controller's own task records show.  Worker claims and model words are labelled as claims.
* Nothing here creates a task, touches a repository, or dispatches anything.  Only ``WorkPlans.confirm`` (a human decision bound
  to the plan digest) starts work, and a question has no plan at all.
* Cancelling or switching a request stops the model call in flight (a connection is closed, or the planner's own lifecycle
  cancellation runs), discards any unconfirmed plan, and ignores a late result.  After a plan is confirmed the existing task
  cancellation is the only way to stop its tasks.
* No schema change: requests are private files beside the work plans; tasks and audit rows are the existing records.
"""
from __future__ import annotations

import contextlib
import contextvars
import fcntl
import json
import logging
import os
import re
import shlex
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from . import __version__
from . import attempt_binding
from . import change_sets
from . import dependency_state
from . import folder_import
from . import writable_folders as wf
from . import operator_commands
from . import operator_state as ops
from . import queue_reason
from . import accounts as acc
from . import request_authority
from . import steering
from . import stopped_work
from . import task_holds
from . import task_names
from . import work_plans as plans
from .answer_model import AnswerModel, CallHandle, ModelCancelled, ModelUnavailable
from .structured_agents import StructuredAgentError
from .cloud_access import CloudAccess, WORDS_UNGRANTED
from .runtime_questions import RuntimeQuestions
from .dispatch import no_capability_first_sentence
from .documents import Documents
from .errors import ConductorError
from .security import looks_secret
from .settings_store import SettingsStore
from .remote_dispatch import InterruptPending
from .groups import Groups
from .work_plans import _iso, _parse, _private_directory, _text, _write

LOG = logging.getLogger("forgecommand")

SCHEMA = "forgecommand.request/1"
REQUEST_DIRECTORY = "requests"
_REQUEST_ID = re.compile(r"^rq-[0-9a-f]{16}$")
MAX_RECORD_BYTES = 1_048_576
PREVIEW_CHARS = 2_000   # a long request is listed with this much of its text; "Show all" reads the request itself
MODEL_TEXT_CHARS = 12_000   # what the sorting and answering model is given of a long request
MAX_LISTED = 30
MAX_CONCURRENT_MODEL_CALLS = 2
ORPHAN_SECONDS = 30
KEEP_FINISHED_SECONDS = 90 * 86_400
DIFF_PAGE_LINES = 400
MAX_SUMMARY_CACHE = 64

# Request states.  The stored ones are SORTING, NEEDS_CHOICE, NEEDS_ANALYSIS_CHOICE, ANSWERING, ANSWERED, PLANNING, CONFIRMED, CANCELLED and FAILED; the rest are
# derived on every view from the plan file and the controller's task records.
SORTING, NEEDS_CHOICE, ANSWERING, ANSWERED = "SORTING", "NEEDS_CHOICE", "ANSWERING", "ANSWERED"
NEEDS_ANALYSIS = "NEEDS_ANALYSIS_CHOICE"      # FC-32.3: planning waits for the person's answer about attachments the controller cannot read itself (the cloud_analysis decision)
PLANNING, PLAN_READY, CONFIRMED = "PLANNING", "PLAN_READY", "CONFIRMED"
WORKING, CHECKING, READY_FOR_REVIEW = "WORKING", "CHECKING", "READY_FOR_REVIEW"
APPROVED, REJECTED, PUBLISHED = "APPROVED", "REJECTED", "PUBLISHED"
CANCELLED, FAILED, EXPIRED = "CANCELLED", "FAILED", "EXPIRED"
QUESTION, WORK, UNDECIDED = "QUESTION", "WORK", "UNDECIDED"
AUTO = "AUTO"
_BEFORE_CONFIRM = frozenset({SORTING, NEEDS_CHOICE, NEEDS_ANALYSIS, ANSWERING, ANSWERED, PLANNING, PLAN_READY, FAILED, EXPIRED})
_TERMINAL = frozenset({ANSWERED, APPROVED, PUBLISHED, CANCELLED, FAILED, EXPIRED})
_FINISHED_BEFORE_CONFIRM = frozenset({ANSWERED, CANCELLED, FAILED, EXPIRED})
MAX_CLEAR_BATCH = 200
# UX-13: an answer sent from one project's page for a request of another project (or of none)
OTHER_PROJECT_WORDS = ("This request belongs to another project, so it cannot be answered from this project's page. Nothing was changed. "
                       "Answer it from its own project's page, or from Your requests on the Work start page.")
FOLDER_DIGEST = re.compile(r"[0-9a-f]{64}")
CHECK_FIRST_WORDS = ("Cloud planning and review can be chosen for a folder only after you have run the folder check and read the list of files that would leave your machine: "
                     "run the check, then choose cloud with the digest it reports.")
ASK_ADMINISTRATOR = "Ask an administrator to allow cloud access for this project. You cannot grant it yourself (that needs an administrator, the workstation, or the approve level on the project)."

PLAN_EXPIRED_WORDS = "The plan expired before it was confirmed. A plan waits 30 minutes for a person to confirm it. Plan it again to get a fresh one."
STATE_WORDS = {
    SORTING: "Deciding whether this is a question or work", NEEDS_CHOICE: "Needs your choice", NEEDS_ANALYSIS: "Waiting for your choice about the attachments", ANSWERING: "Answering", ANSWERED: "Answered",
    PLANNING: "Planning", PLAN_READY: "Plan ready: confirm or discard it", CONFIRMED: "Plan confirmed", WORKING: "Working", CHECKING: "Checking",
    READY_FOR_REVIEW: "Ready for your review", APPROVED: "Done: approved", REJECTED: "Rejected: needs rework", PUBLISHED: "Done: published",
    CANCELLED: "Canceled", FAILED: "Could not finish", EXPIRED: "Expired",
}
KIND_WORDS = {QUESTION: "Answering as a question", WORK: "Planning as work", UNDECIDED: "Not sorted yet"}
TASK_WORDS = {
    "QUEUED": "Queued: waiting for its turn", "READY": "Ready: waiting for a worker", "LEASED": "Reserved for a worker", "RUNNING": "Being worked on",
    "RESULT_PENDING": "Collecting the worker's result", "VERIFYING_CODE": "Being checked by the controller", "CODE_VALID": "Checks passed",
    "DOC_IMPACT_CHECK": "Checking whether documentation is needed", "DOCUMENTING": "Preparing documentation", "VERIFYING_DOCS": "Checking documentation",
    "READY_FOR_INTEGRATION": "Passed checks; waiting to be integrated locally", "AUTOMATED_REVIEW": "Independent review underway",
    "INTEGRATING": "Being integrated locally", "ACCEPTED": "Done: accepted", "HUMAN_APPROVAL_REQUIRED": "Ready for your review",
    "PUBLICATION_REVIEW_REQUIRED": "Ready for your review (publication)", "READY_FOR_MANUAL_PUBLICATION": "Done: approved, ready for you to publish",
    "FAILED": "Failed a controller check", "STALLED": "Stopped making progress", "BLOCKED": "Blocked", "BLOCKED_REMOTE_CONNECTIVITY": "Blocked: machine unreachable",
    "POLICY_BLOCKED": "Blocked by policy", "REWORK": "Needs another attempt", "CANCEL_REQUESTED": "Cancel requested", "CANCELED": "Canceled",
    "REMOTE_DIVERGENCE": "Remote state differs", "RECONCILE_PENDING": "Reconnecting to the machine",
}
_QUEUED = {"QUEUED", "READY", "LEASED", "RUNNING", "RESULT_PENDING", "RECONCILE_PENDING", "REWORK", "CANCEL_REQUESTED", "STALLED", "BLOCKED",
           "BLOCKED_REMOTE_CONNECTIVITY", "POLICY_BLOCKED", "REMOTE_DIVERGENCE"}
_CHECKING = {"VERIFYING_CODE", "CODE_VALID", "DOC_IMPACT_CHECK", "DOCUMENTING", "VERIFYING_DOCS", "READY_FOR_INTEGRATION", "AUTOMATED_REVIEW", "INTEGRATING"}
_REVIEW = {"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"}
_DONE = {"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"}
_ENDED = {"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION", "FAILED", "CANCELED"}
def declarable_run(controller: Any, connection: Any, task_id: str, attempt: int, state: str) -> str | None:
    """P9-01 B: the id of this step's agent run when an administrator may declare it ended (its supervisor is provably gone on this boot), else None.

    Read-only; a task that is not being executed, or a run that cannot be read, offers nothing."""
    if state not in {"LEASED", "RUNNING", "RESULT_PENDING", "CANCEL_REQUESTED"} or attempt < 1:
        return None
    from .runtime.acp import RUNTIME_ADAPTER_ID     # imported here, as doctor.py does, to keep request_flow's import graph unchanged
    try:
        found = connection.execute(
            "SELECT r.runner_id FROM runtime_runs r JOIN attempts a ON a.attempt_id=r.attempt_id WHERE r.task_id=? AND a.attempt_number=? AND r.runtime_kind=?",
            (task_id, attempt, RUNTIME_ADAPTER_ID)).fetchone()
        if found is None:
            return None
        return str(found[0]) if controller.declared_end_assessment(str(found[0]), connection=connection)["eligible"] else None
    except Exception:  # noqa: BLE001 - an offer that cannot be judged is not made
        return None


_RUNNING = {"LEASED", "RUNNING"}   # a worker is executing the step right now
_STEERABLE = frozenset({"PLANNING", "PLAN_READY", "CONFIRMED", "WORKING", "CHECKING", "READY_FOR_REVIEW", "REJECTED"})
_CLARIFICATION_STATES = frozenset({FAILED, EXPIRED})
_SWITCH_CODES = frozenset({"EMERGENCY_STOP", "NEW_WORK_PAUSED", "WORKERS_DRAINING", "REPOSITORY_PAUSED", "WORK_PROJECT_PAUSED"})
# The request headline when nothing is running yet, by the reason the controller recorded for the first step that cannot start (F-072).
_NOT_STARTING_WORDS = {
    "EMERGENCY_STOP": "Waiting to start: the emergency stop is on", "NEW_WORK_PAUSED": "Waiting to start: new work is paused",
    "WORKERS_DRAINING": "Waiting to start: workers are draining", "REPOSITORY_PAUSED": "Waiting to start: this project is paused",
    "WAITING_FOR_WORKER_SLOT": "Waiting for a free worker", "WAITING_FOR_CAPACITY": "Waiting for a free worker",
    "WAITING_FOR_MODEL_SERVER": "Waiting for the model server", "HELD": "Waiting: held by a person", "WORK_PROJECT_PAUSED": "Waiting to start: paused with its work project", "NEXT_SCHEDULING_PASS": "Starting: the next step begins on the controller's next pass",
}
DECISION_TIMEOUT_SECONDS = 180   # a direction whose decision was lost (a restart) is settled after this long
STEER_TIMEOUT_SECONDS = 120      # the planner has this long to answer a steering question; after that the direction applies at the next step
_CANCELLABLE = {"QUEUED", "READY", "LEASED", "RUNNING", "RESULT_PENDING", "VERIFYING_CODE", "CODE_VALID", "DOC_IMPACT_CHECK", "DOCUMENTING", "VERIFYING_DOCS",
                "READY_FOR_INTEGRATION", "AUTOMATED_REVIEW", "INTEGRATING", "HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED", "BLOCKED",
                "BLOCKED_REMOTE_CONNECTIVITY", "STALLED", "FAILED", "REWORK", "POLICY_BLOCKED", "REMOTE_DIVERGENCE", "RECONCILE_PENDING"}
_REMOTE = re.compile(r"^(?:https://([A-Za-z0-9.-]+)/|git@([A-Za-z0-9.-]+):)([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)/?$")


def built_on_words(built: list[dict[str, str]]) -> str | None:
    """The approval card's note for a step that was started from earlier steps' approved (or reviewed) change (D-042): what the review shows, and what else its branch holds."""
    if not built:
        return None
    names = ", ".join(f"{item.get('title') or item.get('task_id')}" for item in built[:4]) + (f" and {len(built) - 4} more" if len(built) > 4 else "")
    if all(item.get("kind") == "project" for item in built):   # FC-SHADOW-FOLLOWUP 11q-2a: the project's own approved work that is not published yet
        return (f"This step builds on approved work this project already holds but has not published ({names}), so its branch also holds that work. The review below shows only this step's own change, "
                "which is everything it added on top of it.")
    return (f"This step builds on the change of earlier steps ({names}), so its branch also holds their work. The review below shows only this step's own change, "
            "which is everything it added on top of theirs.")


def _step_opening(step: Mapping[str, Any]) -> str:
    """The opening words of a result line about one step of a request's view (ECO-D-224): its reader already has the step's title there."""
    return task_names.in_sentence(step["task_id"], task_names.shown(step["title"], None) if step.get("title") else None, start=True)


def requests_root(settings: Any) -> Path:
    return Path(settings.runtime_dir) / REQUEST_DIRECTORY


def waiting_choices(settings: Any) -> list[dict[str, Any]]:
    """Read-only: the requests that wait for a person to choose "question or work" (HO-WEB-09), newest first, so Status and ``attention`` can count them.  A request file that cannot be
    read is skipped here (the Agent Map counts those); nothing is repaired or removed."""
    directory = requests_root(settings)
    try:
        names = sorted(name for name in os.listdir(directory) if name.endswith(".json") and _REQUEST_ID.fullmatch(name[:-5]))
    except OSError:
        return []
    found = []
    for name in names:
        try:
            record = RequestFlow.read_record(directory / name)
        except ConductorError:
            continue
        if record.get("state") == NEEDS_CHOICE and not record.get("cleared_at"):
            found.append({"request_id": record["request_id"], "text": str(record.get("text") or ""), "principal_id": record.get("principal_id"), "repository_id": record.get("repository_id"),
                          "reason": record.get("reason"), "created_at": record.get("created_at")})
    return sorted(found, key=lambda item: (str(item["created_at"]), item["request_id"]), reverse=True)


def _age(stamp: Any, now: datetime) -> int | None:
    try:
        return max(0, int((now - _parse(stamp)).total_seconds()))
    except (TypeError, ValueError):
        return None


def remote_branch_link(remote_url: str, ref: str) -> str | None:
    """A browser link to a published branch, only for an https or scp-style remote and a plain branch name; otherwise None.

    The host and path come from the registry entry the operator wrote, and the link is only ever shown, never fetched by the controller."""
    match = _REMOTE.fullmatch(remote_url or "")
    branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
    if match is None or not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", branch) or ".." in branch or "//" in branch:
        return None
    path = match.group(3)
    path = path[:-len(".git")] if path.endswith(".git") else path
    return f"https://{match.group(1) or match.group(2)}/{path}/tree/{branch}"


_CLARIFICATION_MARKER = re.compile(r"(?i)^([ \t]*)(planner clarification (?:questions|answer):)")


# FC-33.4 (R7): set by ``decision.answer`` around the direction it sends again: the id of an earlier direction of that same decision that was recorded but never decided (a failure that is not a
# ``ConductorError`` leaves it so).  ``direct`` uses it instead of adding a second one, only when it is the same person's, the same words, and nothing is deciding it now.
RESUME_DIRECTION: contextvars.ContextVar[str | None] = contextvars.ContextVar("forgecommand_resume_direction", default=None)

# Issue 224: set by ``decision.answer`` while it sends the words of an "other" answer to a plan question as a direction.  A request that holds a corrected plan then has that plan replaced by a new one
# made with the words (the person answered the plan question itself), instead of the direction being left to the next step.  An ordinary direction never sets it.
PLAN_ANSWER: contextvars.ContextVar[bool] = contextvars.ContextVar("forgecommand_plan_answer", default=False)

# FC-33.4 (D2): the reason recorded on a direction whose clarification answer could not be submitted; the same words let the next try of the same answer find it again.
CLARIFICATION_UNSUBMITTED = "The clarification could not be submitted; answer it again after checking the request."

# FC-33.4a (D-106): an unexpected internal error while planning was being started.  The request is stopped (FAILED), not left in PLANNING with nothing planning it.
START_LOCK_SECONDS = 5      # how long a start waits for the request's cross-process start lock before it says another part of the controller is starting it
PLANNING_STRAND_SECONDS = ORPHAN_SECONDS      # a request in PLANNING with no plan and no live start is stranded after the same bound the sweep uses for a sorting or answering step no thread owns
NOT_STARTED_REASON = ("Planning could not be started because of an unexpected problem inside the controller, so nothing reached the planner and nothing was sent again. "
                      "Send the request again as a new request.")
DIRECTION_NOT_USED_REASON = ("The planner did not receive this direction: planning could not be started because of an unexpected problem inside the controller. "
                             "It was not applied. Send the words again as a new request.")


class PlanningNotStarted(ConductorError):
    """Starting the planner failed in an unexpected way.  The request has already been stopped (never left in PLANNING); the text is plain words with no internal error text."""


def _escape_clarification_markers(question: str) -> str:
    """A planner question with any line that begins like the marker of the clarification round escaped, so it cannot pass for the answer's own line.  A line is whatever
    ``str.splitlines`` calls one (\\n, \\r, \\x0b, \\x0c, \\x1c to \\x1e, \\x85, \\u2028 and \\u2029), because a reader of the text may break there too."""
    return "".join(_CLARIFICATION_MARKER.sub(lambda found: found.group(1) + "\\" + found.group(2), line) for line in question.splitlines(keepends=True))


PLANNER_FIX_WORDS = ("This request was not planned because no planner is connected. Connect one on the Admin page (Connect an assistant) or assign one, then select Ask again.")


class RequestFlow:
    """Create, sort, answer, plan, switch, cancel and follow requests.  The stored files are the only state shared across restarts."""

    def __init__(self, *, controller_provider: Callable[[], Any], work_plans: Callable[[], Any], run_service_provider: Callable[[], Any],
                 model: AnswerModel, precondition: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
                 clock: Callable[[], datetime] | None = None, start_thread: Callable[[Callable[[], None]], None] | None = None,
                 authority_provider: Callable[[], request_authority.Authority] | None = None, execution: Callable[[], Any] | None = None,
                 local_image_reading: Callable[..., bool] | None = None) -> None:
        self._authority_provider = authority_provider
        self._local_image_reading = local_image_reading or (lambda *_pictures: False)      # FC-32.3/32.4: does a usable, qualified local route read images (the job lists decide, not the allowlist alone)?  Unknown is no.
        self._execution = execution or contextlib.nullcontext   # the controller's execution lock (held by the caller of an intent; taken here by a background decision)
        self._documents_cache: Documents | None = None
        self._directions_cache: steering.Directions | None = None
        self._stopped_cache: stopped_work.StoppedWork | None = None
        self._deciding: set[str] = set()
        self._in_flight: dict[str, int] = {}      # FC-33.4a: requests whose planning is being started right now by a thread of this process (a live start is never recovered)
        self._left_alone: set[str] = set()      # FC-33.4a: requests the sweep could not judge (logged once)
        self._direction_scope: dict[str, tuple[str, str]] = {}      # FC-22.3: direction id -> (the one task, the attempt) a direction aimed at an attempt may interrupt (while its decision is pending)
        self._controller_provider = controller_provider
        self._plans_provider = work_plans
        self._run_service_provider = run_service_provider
        self._model = model
        self._precondition = precondition
        self._clock = clock or (lambda: datetime.now(UTC))
        self._start = start_thread or self._spawn
        self._lock = threading.RLock()
        self._calls: dict[str, CallHandle] = {}
        self._summary_cache: dict[tuple[str, str, str], dict[str, Any]] = {}

    # ---- plumbing
    @staticmethod
    def _spawn(work: Callable[[], None]) -> None:
        threading.Thread(target=work, name="forgecommand-request", daemon=True).start()

    def _plans(self) -> Any:
        return self._plans_provider()

    @property
    def documents(self) -> Documents:
        """The request documents (Stage 17c): one instance, so the upload rate limit is shared by every caller."""
        if self._documents_cache is None:
            controller = self._controller_provider()
            self._documents_cache = Documents(controller.db, lambda: self._controller_provider().settings, clock=self._clock)
        return self._documents_cache

    @property
    def directions(self) -> steering.Directions:
        if self._directions_cache is None:
            self._directions_cache = steering.Directions(self._controller_provider().db, clock=self._clock)
        return self._directions_cache

    def _directory(self, *, create: bool = False) -> Path:
        directory = requests_root(self._controller_provider().settings)
        _private_directory(directory, create=create)
        return directory

    def _path(self, request_id: str) -> Path:
        if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
            raise ConductorError("A request id looks like rq-0123456789abcdef. Check the id shown on the request.")
        return self._directory() / f"{request_id}.json"

    def _load(self, request_id: str) -> dict[str, Any]:
        path = self._path(request_id)
        if not path.exists():
            raise ConductorError(f"Request {request_id} is not known (it may be older than the controller keeps requests). Ask again.")
        return self._read(path)

    @classmethod
    def read_record(cls, path: Path) -> dict[str, Any]:
        """The checked read of one request file, for read-only listings outside this class."""
        return cls._read(path)

    def known_record(self, request_id: str) -> dict[str, Any]:
        """One request's record by id (raises ConductorError when it is not known), for readers outside this class."""
        return self._load(request_id)

    @staticmethod
    def _read(path: Path) -> dict[str, Any]:
        import stat
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
        except OSError as exc:
            raise ConductorError(f"The request {path.stem} could not be read ({exc.strerror or type(exc).__name__}), so it was not used.") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > MAX_RECORD_BYTES:
                raise ConductorError(f"The request {path.stem} is not a private file owned by you, so it was not used. Ask again.")
            raw = os.read(descriptor, MAX_RECORD_BYTES + 1)
        finally:
            os.close(descriptor)
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ConductorError(f"The request {path.stem} is not readable, so it was not used. Ask again.") from exc
        if not isinstance(record, dict) or record.get("schema") != SCHEMA or record.get("request_id") != path.stem or not _REQUEST_ID.fullmatch(str(record.get("request_id"))):
            raise ConductorError(f"The request {path.stem} is not one this controller wrote, so it was not used.")
        return record

    def _save(self, record: dict[str, Any]) -> None:
        _write(self._path(record["request_id"]), record, replace=True)

    def _audit(self, event: str, request_id: str, reason: str, *, acting: str | None = None, asker: str | None = None, **details: Any) -> None:
        """One bounded audit row for a step the intents pipeline did not already record (model results, switches, cancellations); never fails the step.

        When a person acted (``acting``), the row's actor is that principal and its details also name the original asker if it was someone else (D-032)."""
        try:
            controller = self._controller_provider()
            with controller.db.transaction() as connection:
                controller.db.audit(connection, actor=acting or "controller", event_type=event, reason=reason[:300], controller_version=__version__,
                                    policy_version=controller.policy.version,
                                    details={"request_id": request_id, **request_authority.names(asker, acting), **details})
        except Exception:  # noqa: BLE001 - visibility only
            LOG.warning("request %s: audit row %s could not be written", request_id, event)

    def _set(self, record: dict[str, Any], state: str, **fields: Any) -> None:
        history = list(record.get("history") or [])[-19:]
        history.append({"at": _iso(self._clock()), "state": state})
        record.update({"state": state, "state_at": _iso(self._clock()), "history": history, **fields})
        self._save(record)

    def authority(self) -> request_authority.Authority:
        """The one ownership and level rule (``request_authority``), over the controller's database and the requests on file."""
        if self._authority_provider is not None:
            return self._authority_provider()
        return request_authority.Authority(self._controller_provider().db, first_askers=self.first_askers)

    def _owned(self, record: Mapping[str, Any], principal_id: str, is_local: bool, human: bool, level: str = "edit") -> None:
        """The one ownership rule for every request action: ``request_authority.require`` with the level the action needs (all request actions need edit)."""
        request_authority.require(str(record["principal_id"]), principal_id, is_local=is_local, is_human=human, project=plans.project_of(record), level=level,
                                  authority=self.authority())

    def first_askers(self) -> dict[str, str]:
        """{project: the device whose request CREATED it} from the requests on file (the project's owner is that device's account)."""
        best: dict[str, tuple[tuple[str, str], str]] = {}
        for record in self._all():
            project = record.get("repository_id")
            if not project or record.get("access_refused") or record.get("kind") != WORK or not record.get("new_project"):
                continue   # only the request that CREATED a project makes its asker the owner: edit access, a question or a refused request never does (B-X1); owners of existing projects are named by an administrator
            key = (str(record["created_at"]), str(record["request_id"]))
            if project not in best or key < best[project][0]:
                best[project] = (key, str(record["principal_id"]))
        return {project: found[1] for project, found in best.items()}

    def task_resolver(self) -> Callable[[str], tuple[str | None, str | None]]:
        """A function ``task id -> (project, asker)`` built from one pass over the requests on file (cheap to call for many tasks).

        ``project`` is the task's repository (``None`` for an unknown task); ``asker`` is the device that asked for the work the task belongs to, or
        ``None`` for a task no request made (for example one added from the command line).  Plans a corrected plan replaced still count."""
        plan_asker: dict[str, str] = {}
        db = self._controller_provider().db
        try:   # the plans of a set of work across a group (every version of every member) belong to the request that made the set
            by_set = {}
            for row in db.query("SELECT s.request_id,m.objective_plan_id FROM work_set_members m JOIN work_sets s ON s.set_id=m.set_id"):
                by_set.setdefault(str(row["request_id"]), []).append(str(row["objective_plan_id"]))
        except Exception:  # noqa: BLE001 - without them a set's tasks have no known asker (fail closed)
            by_set = {}
        for record in self._all():
            replaced = record.get("replaced") if isinstance(record.get("replaced"), dict) else {}
            previous = record.get("previous") if isinstance(record.get("previous"), dict) else {}
            for plan in (record.get("objective_plan_id"), replaced.get("objective_plan_id"), previous.get("objective_plan_id"), *by_set.get(str(record["request_id"]), ())):
                if plan:
                    plan_asker.setdefault(str(plan), str(record["principal_id"]))
        cache: dict[str, tuple[str | None, str | None]] = {}

        def resolve(task_id: str) -> tuple[str | None, str | None]:
            if task_id not in cache:
                rows = db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))
                project = str(rows[0]["repository_id"]) if rows else None
                asker = None
                for row in db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,)) if rows else []:
                    asker = plan_asker.get(str(row["plan_id"]))
                    if asker is not None:
                        break
                cache[task_id] = (project, asker)
            return cache[task_id]
        return resolve

    def task_access(self, task_id: str) -> tuple[str | None, str | None]:
        """(the task's project, the device that asked for the work it belongs to or ``None``)."""
        return self.task_resolver()(task_id)

    # ---- submitting
    def submit(self, principal_id: str, text: str, repository_id: str | None, risk: str, *, kind: str | None = None, allow_cloud: bool = False,
               is_local: bool = False, human: bool = False, document_ids: list[str] | None = None, send_anyway: list[str] | None = None,
               group_id: str | None = None, group_snapshot: Mapping[str, Any] | None = None, job: Mapping[str, Any] | None = None,
               work_project_id: str | None = None, instruction_id: str | None = None, held_documents: bool = False, folder: str | None = None, folder_digest: str | None = None) -> dict[str, Any]:
        """Create a request.  ``kind`` None or WORK plans it as work at once (the Stage 16 behaviour API callers rely on); AUTO has a
        model sort it first; QUESTION answers it.  Nothing is created or dispatched by any of them.

        ``allow_cloud`` (F-065) is the person's choice to let the project this work belongs to use cloud planning and review.  It is refused plainly when cloud
        connections are off or locked or when this person may not grant it; for an existing repository the person named it is recorded in the cloud-access ledger
        (audited) before planning, and for a new project it is kept with the request and recorded when the project is registered.

        ``document_ids`` (Stage 17c) are the person's own uploads to attach.  They are checked first, so a request that cannot have its documents is refused before anything is
        created; ``send_anyway`` names the uploads with secret-scan findings the person chose to send.  ``held_documents`` (FC-32.3) is for the uploads a queued instruction held while it
        waited: they are not subject to the 24-hour rule.

        ``folder`` (FC-37.13c1) is the absolute path of the person's own folder.  It is work on that folder only (a typed folder is a request for work, so AUTO means WORK), asked for by a person, never with a
        repository, a group, a job or a question; the plan is made against a scratch import and confirming does the real one.  It may choose cloud (``allow_cloud``) only with ``folder_digest`` (FC-37.13c2b),
        the digest the check of the folder reported: planning and confirming refuse a folder whose list of files differs."""
        kind = kind or WORK
        if kind not in {AUTO, QUESTION, WORK}:
            raise ConductorError("params.kind must be AUTO (let the model decide), QUESTION or WORK.")
        if folder is None and folder_digest is not None:
            raise ConductorError("A digest of checked files belongs to a folder, and no folder was sent. Nothing was sent. Send the folder with it, or leave the digest out.")
        if folder is not None:
            self._refuse_folder_request(kind, repository_id, group_id, allow_cloud, job, human, folder_digest)
            kind = WORK
            if allow_cloud:
                self._refuse_folder_cloud()
        if job is not None:
            # FC-21.2 (D-060): a job's request is asked for by an automation principal, inside the plan template that a person confirmed.  The template (judged below, and again whenever the
            # work is about to be planned or confirmed) takes the place of the asker's own project access; it never skips it.  A binding that is not exactly what the job ledger builds is refused.
            job = self._checked_job(job, principal_id, repository_id, group_id, kind=kind, human=human, is_local=is_local, allow_cloud=allow_cloud, send_anyway=send_anyway)
        group: dict[str, Any] | None = None
        if group_id:
            # Work across a group (Stage 17b.3b, D-041): work only, not with a repository or a new project, and not a question.
            if repository_id:
                raise ConductorError("Name either a repository or a group for this work, not both. Nothing was sent.")
            if kind != WORK:
                raise ConductorError("Work across a group is planned as work. A question is answered in one project, and the controller does not sort a request across a group: "
                                     "ask the question in the project it is about. Nothing was sent.")
            if allow_cloud and group_snapshot is None:
                raise ConductorError("Review the group's members before choosing cloud planning and review. Nothing was sent.")
            group = self._group_snapshot(principal_id, is_local, human, group_id, job=job)
            if group_snapshot is not None:
                expected = {"group_id": str(group_snapshot.get("group_id")), "created_event": int(group_snapshot.get("created_event")), "members": sorted({str(item) for item in group_snapshot.get("members", [])})}
                actual = {"group_id": str(group["group_id"]), "created_event": int(group["created_event"]), "members": sorted(group["members"])}
                if expected != actual:
                    raise ConductorError("The group's members changed after you reviewed the cloud choice. Review the group and submit again. Nothing was sent.")
        if job is not None:
            self._require_job(job)   # the template, not the asker's project access, admits a job's request; checked before anything is created
        elif repository_id and kind == WORK:
            self._require_ask(principal_id, is_local, human, repository_id)   # D-042 (F-091): asking for work in an existing project needs edit there; checked before anything is created
        if document_ids:
            if kind == QUESTION:
                raise ConductorError("A question is answered in words from what you type, so files cannot be attached to it. Nothing was sent. Plan it as work to attach files.")
            if not human and job is None:
                raise ConductorError("Only a person can attach documents to a request. Nothing was sent.")
            self.documents.check_attachable(principal_id, document_ids, send_anyway or (), held=held_documents)
        choice = None
        if allow_cloud:
            if kind == QUESTION:
                raise ConductorError("A question is only answered in words, so it plans and reviews nothing and there is nothing to allow. Nothing was sent.")
            choice = self._check_cloud_choice(principal_id, is_local, human, folder_import.folder_repository_id(folder) if folder is not None else repository_id,
                                               members=(group["members"] if group else None))
        self.sweep()
        request_id = "rq-" + uuid.uuid4().hex[:16]
        now = self._clock()
        record: dict[str, Any] = {"schema": SCHEMA, "request_id": request_id, "principal_id": principal_id, "text": text, "risk": risk, "repository_id": repository_id,
                                  **({"group": group} if group is not None else {}), "created_at": _iso(now), "state": SORTING, "state_at": _iso(now), "kind": UNDECIDED, "kind_source": None, "sort_reason": None,
                                  "epoch": 0, "plan_id": None, "objective_plan_id": None, "new_project": None, "answer": None, "reason": None, "history": []}
        if choice is not None:
            record["allow_cloud"] = choice
        record["asker_flags"] = {"local": bool(is_local), "human": bool(human)}   # D-042: the sort and plan steps run later, on a thread, and judge the asker's access again
        if work_project_id:
            record["work_project_id"] = work_project_id   # FC-30: a hint for the linker; the row in work_project_requests is what says which work project the request belongs to
        if instruction_id:
            record["instruction_id"] = instruction_id   # FC-30: lets the instruction runner find the request again if the process stops before it records the start
        if job is not None:
            record["job_id"] = str(job["job_id"])   # evidence of which job this request is for; the job ledger, not this file, is what says so
        if repository_id:
            record["repository_chosen"] = True
        if folder is not None:
            record["folder_path"] = folder      # kept through every re-plan, so a re-plan reads the folder again (FC-37.13c1)
            if folder_digest is not None:
                record["folder_digest"] = folder_digest      # the list the person checked, kept with their cloud choice and judged again at every plan and at confirming (FC-37.13c2b)
        attached = False
        if document_ids:
            self.documents.attach(principal_id, request_id, document_ids, send_anyway=send_anyway or (), held=held_documents)   # all or none; the planner reads them from the request
            attached = True
        try:
            return self._submit_attached(record, kind, principal_id, repository_id, job=job)
        except BaseException:
            if attached:   # whatever stops the request from being created (capacity, a full store, a refused plan) leaves none of its documents attached to nothing
                with contextlib.suppress(Exception):
                    self.documents.remove_for_request(request_id, "the request could not be started, so its files were not kept")
            raise

    @staticmethod
    def _refuse_folder_request(kind: str, repository_id: str | None, group_id: str | None, allow_cloud: bool, job: Mapping[str, Any] | None, human: bool, folder_digest: str | None = None) -> None:
        """What a request that names a folder may not also be (FC-37.13c1), in plain words; nothing has been created yet."""
        if repository_id or group_id:
            raise ConductorError("A folder is the project for this work, so it cannot also be given a repository or a group. Nothing was sent. Send it with the folder alone.")
        if kind == QUESTION:
            raise ConductorError("A folder is for work on its files, and a question is only answered in words from what you type. Nothing was sent. Plan it as work, or leave the folder out.")
        if job is not None or not human:
            raise ConductorError("Only a person can ask for work on a folder, and never a job or an automated sign-in, because it is one person's own folder. Nothing was sent.")
        if allow_cloud and folder_digest is None:
            raise ConductorError(CHECK_FIRST_WORDS + " Nothing was sent.")
        if folder_digest is not None and not allow_cloud:
            raise ConductorError("The digest of a checked folder goes only with choosing cloud planning and review, so it was not accepted on its own. Nothing was sent. Send the folder alone to keep it local, or send the digest with the cloud choice.")
        if folder_digest is not None and not (isinstance(folder_digest, str) and FOLDER_DIGEST.fullmatch(folder_digest)):
            raise ConductorError("The digest of the checked folder must be the 64 lowercase letters and digits that the folder check reported. Nothing was sent. Run the check again and send its digest unchanged.")

    def _refuse_folder_cloud(self) -> None:
        """Cloud for a folder needs the sandboxed worker transport: the other transport has no sandbox, so a link in the folder could be followed by an agent's tools (FC-37.13c2b).  Raises the plain refusal."""
        if self._controller_provider().settings.omp_execution_transport != "acp":
            raise ConductorError("Cloud planning and review cannot be chosen for a folder on this installation, because its agents run without the sandbox that keeps them away from files outside the project, "
                                 "and a link in the folder could lead them out. Nothing was sent. Keep the folder local, or ask an administrator to move this installation to the sandboxed worker.")

    def _judge_folder(self, folder: str, who: tuple[str, bool, bool]) -> request_authority.Viewer:
        """Rule 2 of the writable folders for ``who`` now (an administrator is not exempt; only the folder's own person or the workstation passes); returns the viewer that was judged."""
        viewer = self.authority().viewer(who[0], is_local=who[1], is_human=who[2])
        controller = self._controller_provider()
        wf.check(folder, controller.settings.writable_folders, viewer)
        return viewer

    def _choosable_repositories(self) -> list[str]:
        """The registered repositories a request may be placed in without naming them: never a folder's own (reached only through its typed path, FC-37.13c1)."""
        return sorted(name for name in self._controller_provider().registry.repositories if not folder_import.is_folder_repository(name))

    def _submit_attached(self, record: dict[str, Any], kind: str, principal_id: str, repository_id: str | None, *, job: Mapping[str, Any] | None = None) -> dict[str, Any]:
        request_id = record["request_id"]
        if kind == WORK and record.get("group"):
            result = self._begin_group_work(record, principal_id, source="api", synchronous=True, job=job)
            return {**result, "request_id": request_id, "kind": WORK, "state": NEEDS_ANALYSIS if result.get("held") else PLANNING}
        if kind == WORK:
            result = self._begin_work(record, principal_id, repository_id, None, source="api", synchronous=True, person_chose=bool(repository_id), job=job)
            return {**result, "request_id": request_id, "kind": WORK, "state": NEEDS_ANALYSIS if result.get("held") else PLANNING}
        with self._lock:
            self._check_model_capacity()
            self._directory(create=True)
            if kind == QUESTION:
                record.update(kind=QUESTION, kind_source="operator", state=ANSWERING)
            _write(self._path(request_id), record, replace=False)
        if kind == QUESTION:
            self._start(lambda: self._answer(request_id, 0))
            return {"request_id": request_id, "kind": QUESTION, "state": ANSWERING, "message": "The model is answering. Nothing is created or changed by a question."}
        self._start(lambda: self._sort(request_id, 0))
        return {"request_id": request_id, "kind": UNDECIDED, "state": SORTING,
                "message": "The controller is deciding whether this is a question or work. Nothing starts until you confirm a plan."}

    def _require_ask(self, principal_id: str, is_local: bool, human: bool, repository_id: str | None) -> None:
        """D-042 (F-091): asking for work in an existing project needs at least edit access to it.  Raises the plain refusal; a new project is not judged here."""
        viewer = self.authority().viewer(principal_id, is_local=is_local, is_human=human)
        if not viewer.may_ask(repository_id):
            raise ConductorError(request_authority.ask_refusal(viewer, repository_id))

    def _group_snapshot(self, principal_id: str, is_local: bool, human: bool, group_id: str, *, job: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The group as it is now (D-041): refused plainly when it has no member or more than eight, or when the asker lacks edit access on any member.  A job's group is judged by its
        plan template instead (``_require_job``, called by ``submit``), which also covers every member."""
        snapshot = Groups(self._controller_provider().db).snapshot(group_id)
        if job is None:
            self._require_ask_group(principal_id, is_local, human, snapshot["members"])
        return snapshot

    # ---- jobs (FC-21.2, D-060)
    _JOB_KEYS = frozenset({"job_id", "principal_id", "template_id", "template_version", "target", "risk"})

    def _checked_job(self, job: Mapping[str, Any], principal_id: str, repository_id: str | None, group_id: str | None, *, kind: str, human: bool, is_local: bool,
                     allow_cloud: bool, send_anyway: list[str] | None) -> dict[str, Any]:
        """The job binding as a plain dict, or a refusal.  It must be exactly the keys the job ledger builds, for this automation principal, the template's one target as the request's
        repository or group, and nothing a person alone may choose (a question, cloud access, a send-anyway)."""
        from .plan_templates import TEMPLATE_ID
        target = job.get("target") if isinstance(job, Mapping) else None
        ok = (isinstance(job, Mapping) and set(job) == self._JOB_KEYS and isinstance(target, Mapping) and len(target) == 1 and isinstance(job["template_version"], int)
              and not isinstance(job["template_version"], bool) and isinstance(job["template_id"], str) and TEMPLATE_ID.fullmatch(job["template_id"]) is not None
              and job["principal_id"] == principal_id and job["risk"] in plans.RISKS and re.fullmatch(r"job-[0-9a-f]{16}", str(job["job_id"])) is not None)
        if not ok or human or is_local or kind != WORK or allow_cloud or send_anyway:
            raise ConductorError("This job request has no readable plan template behind it, so it was refused. Nothing was sent. Submit the job again with a template that is in force.")
        key, value = next(iter(target.items()))
        if (key, value) != (("group_id", group_id) if group_id else ("repository_id", repository_id)) or key not in {"repository_id", "group_id"}:
            raise ConductorError("The job's target is not the one its plan template covers, so it was refused. Nothing was sent. Submit the job again.")
        return {**{name: job[name] for name in self._JOB_KEYS}, "target": {key: str(value)}}

    def _require_job(self, job: Mapping[str, Any]) -> None:
        """The plan template of a job is judged now, in one write transaction: revoked, expired, superseded, the wrong principal, target or risk, a confirmer who lost approve, a changed group
        or no active ``job:submit`` token all refuse in plain words.  Any error fails closed."""
        from .plan_templates import PlanTemplates
        controller = self._controller_provider()
        try:
            with controller.db.transaction() as connection:
                refusals = PlanTemplates(controller.db, clock=self._clock).judge(connection, str(job["template_id"]), principal_id=str(job["principal_id"]), target=dict(job["target"]),
                                                                              risk=str(job["risk"]), version=int(job["template_version"]))
        except ConductorError:
            raise
        except Exception as exc:  # noqa: BLE001 - an unreadable template is a refusal, never a pass
            raise ConductorError("The plan template could not be read, so the job was refused. Nothing was sent. Try again; if it keeps failing, check the controller with: forgecommand doctor") from exc
        if refusals:
            raise ConductorError(" ".join(refusals))

    def _require_ask_group(self, principal_id: str, is_local: bool, human: bool, members: list[str]) -> None:
        """D-041, D-042: asking for work across a group needs at least edit access on EVERY member; a group grants nobody anything."""
        viewer = self.authority().viewer(principal_id, is_local=is_local, is_human=human)
        if not viewer.may_ask_all(members):
            raise ConductorError(request_authority.ask_group_refusal(viewer, members))

    @staticmethod
    def _flags(record: Mapping[str, Any]) -> tuple[bool, bool]:
        stored = record.get("asker_flags") if isinstance(record.get("asker_flags"), dict) else {}
        return bool(stored.get("local")), bool(stored.get("human"))

    def _check_model_capacity(self) -> None:
        if len(self._calls) >= MAX_CONCURRENT_MODEL_CALLS:
            raise ConductorError("The controller is already answering other requests. Wait for one to finish (a minute or so), or cancel one, then ask again.")

    # ---- the cloud choice (F-065, D-027 addendum)
    @staticmethod
    def _cloud_refusal(db: Any) -> str | None:
        """The plain reason cloud planning cannot be chosen now (connections off, locked or unreadable), or ``None`` when they are on.  Read fresh."""
        state = CloudAccess(db).settings.current().state
        if state == "on":
            return None
        why = {"locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read, so they are treated as off",
               "off": "cloud connections are off"}.get(state, "cloud connections are off")
        return (f"Cloud planning and review cannot be chosen because {why}. Nothing was sent. An administrator can turn cloud connections on in the Admin page "
                "(or at the workstation: forgecommand settings set cloud.connections on); until then projects stay local.")

    def _check_cloud_choice(self, principal_id: str, is_local: bool, human: bool, repository_id: str | None,
                            members: list[str] | None = None) -> dict[str, Any]:
        """Refuse plainly unless cloud connections are on and this person may let the project use them; returns the choice to keep with the request."""
        refusal = self._cloud_refusal(self._controller_provider().db)
        if refusal:
            raise ConductorError(refusal)
        viewer = self.authority().viewer(principal_id, is_local=is_local, is_human=human)
        targets = list(members or ([repository_id] if repository_id else []))
        permitted = (all(viewer.may_grant_cloud(target, new_project=False, asker=principal_id) for target in targets)
                     if targets else viewer.may_grant_cloud(None, new_project=True, asker=principal_id))
        if not permitted:
            raise ConductorError("You may not let this project use cloud connections: that needs an administrator, the workstation, or the approve level on the repository "
                                 "(for a group, it is required on every member; for a new project, whoever asks for it). Nothing was sent. Ask an administrator, or submit again with the project kept local.")
        return {"by": principal_id, "local": bool(is_local), "human": bool(human), "at": _iso(self._clock()), **({"group_members": targets} if members else {})}

    def _apply_group_cloud_choice(self, record: dict[str, Any]) -> None:
        """Record one request-scoped choice for every member of group Work.

        A request that already has its receipt keeps it as it is: planning again (a clarification, a direction) never re-validates the live group, because the receipt names the
        reviewed snapshot and the cloud decision itself keeps cloud off when the group has changed since (REQUEST_GROUP_CHANGED).  A choice that cannot be recorded leaves the work
        local with a note on the card, as for a single repository, instead of failing the work (A-2)."""
        record.pop("cloud_note", None)
        choice = record.get("allow_cloud") or {}
        explicit = isinstance(choice, dict) and bool(choice.get("by"))
        actor = str(choice.get("by") or record["principal_id"])
        is_local = bool(choice.get("local")) if explicit else self._flags(record)[0]
        human = bool(choice.get("human")) if explicit else self._flags(record)[1]
        try:
            db = self._controller_provider().db
            access = CloudAccess(db)
            if db.query("SELECT 1 FROM request_cloud_events WHERE request_id=? LIMIT 1", (str(record["request_id"]),)):
                if access.decision(str(record["group"]["members"][0]), request_id=str(record["request_id"])).code == "REQUEST_GROUP_CHANGED":
                    record["cloud_note"] = _text("The repository group changed after cloud planning was chosen for this request, so cloud stays off for it and the work is planned locally. "
                                                 "Review the group's current members and ask again if you still want cloud planning.", 400)
                return
            access.set_group_choice(str(record["request_id"]), record["group"], allow=explicit, actor=actor, is_local=is_local, human=human)
        except Exception as exc:  # noqa: BLE001 - the work stays local-only; say so
            record["cloud_note"] = _text(f"Cloud access was kept local because the request-scoped choice could not be recorded ({exc}).", 400)

    @staticmethod
    def _person_named(record: Mapping[str, Any]) -> bool:
        """Did a person name the target of this request, a repository (at submission or on the card) or a new project (A-1)?  The flags persist across re-planning."""
        return bool(record.get("repository_chosen")) or bool(record.get("project_named_by_person"))

    def _apply_cloud_choice(self, record: dict[str, Any], repository_id: str | None, new_project: str | None, person_chose: bool, *, folder: bool = False) -> str | None:
        """Record the request-scoped cloud decision after the final repository is known.

        Even a local/no-consent request gets a durable ``LOCAL`` choice, so later
        planner calls cannot inherit a repository-wide grant.  Explicit cloud
        permission is rechecked against the current actor and settings here, and
        becomes ``ALLOW`` only for a project a person chose (``person_chose``, or a
        new project); see the A-1 note below.
        """
        choice = record.get("allow_cloud")
        record.pop("cloud_note", None)
        db = self._controller_provider().db
        explicit = isinstance(choice, dict) and bool(choice.get("by"))
        by = str(choice["by"]) if explicit else str(record["principal_id"])
        is_local = bool(choice.get("local")) if explicit else self._flags(record)[0]
        human = bool(choice.get("human")) if explicit else self._flags(record)[1]
        renew = bool(choice.get("renew")) if explicit else False
        if renew:
            # Legacy records may contain the old delayed-renewal marker. Consume
            # it without renewing: explicit actions now write their receipt
            # synchronously, so this marker must never override a later revoke.
            record["allow_cloud"] = {key: value for key, value in choice.items() if key != "renew"}
            self._save(record)
            renew = False
        resolved = str(repository_id) if repository_id else (f"local/{new_project}" if new_project else None)
        if not resolved:
            return None
        # A-1 (FC-29): consent is a person's choice of the final project, an existing repository or a new project.  A repository or project name the sorting model picked, or the only
        # registered repository the controller picked, was chosen by nobody, and the submit-time check judged a project-less ask, so it never rides on the person's tick: the request is
        # recorded LOCAL and the explicit "allow" offer stays on its card.
        allow = explicit and person_chose
        if folder and allow and self._controller_provider().settings.omp_execution_transport != "acp":
            allow = False      # (FC-37.13c2b: checked at submission and when allowing, and judged again here: this installation's agents have no sandbox, so a link in the folder could lead them out)
            record["cloud_note"] = _text("Cloud access was kept local for this folder: this installation's agents run without the sandbox that keeps them away from files outside the project.", 400)
        try:
            access = CloudAccess(db)
            if allow and not renew and access.decision(resolved, request_id=str(record["request_id"])).code == "REQUEST_REVOKED":
                raise ConductorError("Cloud access for this Work request was revoked; choose cloud access again explicitly before replanning.")
            access.set_request_choice(record["request_id"], resolved, allow=allow, actor=by,
                                      is_local=is_local, human=human, new_project=new_project is not None,
                                      renew=renew, folder=folder)
        except Exception as exc:  # noqa: BLE001 - the project stays local-only; say so
            record["cloud_note"] = _text(f"Cloud access was kept local because the request-scoped choice could not be recorded ({exc}).", 400)
            return None
        return by if allow and new_project is not None else None

    def _project_name_free(self, name: str) -> bool:
        """Would a new project of this name be accepted now (the same check the plan makes)?  An unreadable answer is no."""
        from . import new_projects
        try:
            new_projects.check_available(self._controller_provider(), name)
            return True
        except Exception:  # noqa: BLE001 - the plan refuses it in plain words
            return False

    def _undo_cloud_choice(self, record: Mapping[str, Any]) -> None:
        """Best effort: stop a request's standing cloud permission after its plan was refused (the ledger is append-only, so this adds a ``REVOKED`` row)."""
        choice = record.get("allow_cloud")
        if not isinstance(choice, dict) or not choice.get("by"):
            return
        with contextlib.suppress(Exception):
            access = CloudAccess(self._controller_provider().db)
            if self._latest_cloud_event(str(record["request_id"])).get("choice") == "ALLOW":
                access.revoke_request(str(record["request_id"]), actor=str(choice["by"]), is_local=bool(choice.get("local")), human=bool(choice.get("human")))

    def _begin_work(self, record: dict[str, Any], principal_id: str, repository_id: str | None, new_project: str | None, *, source: str,
                    synchronous: bool = False, person_chose: bool = False, feedback: list[str] | None = None,
                    clarification_context: str | None = None,
                    actor: tuple[str, bool, bool] | None = None, job: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Hand a request to the planner.  Errors are raised for a synchronous (API) caller, recorded on the request otherwise.

        ``actor`` is who is asking for the work now, as ``(principal, is_local, human)``; without it the request's own asker.  Work in an existing project needs edit access
        there (D-042), whoever or whatever picked the project: the person, the model's sorting, or the only registered repository."""
        judged = repository_id
        folder = record.get("folder_path")
        folder_viewer: request_authority.Viewer | None = None
        if folder:
            repository_id, new_project, person_chose = folder_import.folder_repository_id(folder), None, bool(record.get("folder_digest"))       # (FC-37.13c1: the folder's own repository, reached only through the typed path; FC-37.13c2b: a person chose it for cloud only with the digest of a check)
            judged = repository_id
        elif new_project is None and not judged:
            registered = self._choosable_repositories()
            judged = registered[0] if len(registered) == 1 else None   # planning puts the work in the only registered repository, so that is the project being asked about
        if new_project is None and judged:
            who = actor or (str(record["principal_id"]), *self._flags(record))
            try:
                if folder:
                    folder_viewer = self._judge_folder(str(folder), who)       # rule 2, judged now for whoever asks now; a folder's repository has no asking level of its own to judge
                elif job is not None:
                    self._require_job(job)   # a job's request is admitted by its plan template, judged again now (FC-21.2); a person's own re-planning passes no job and is judged as a person
                else:
                    self._require_ask(who[0], who[1], who[2], judged)
            except ConductorError as exc:
                if synchronous:
                    raise
                self._set(record, FAILED, kind=WORK, kind_source=source, reason=_text(exc, 500), plan_id=None, access_refused=True)
                return {"state": FAILED, "reason": str(exc)}
        # ``judged`` is the resolved target used for authority, including the
        # sole registered repository selected automatically.  Cloud receipts
        # must bind to that same target.
        person_chose = person_chose and (repository_id is not None or new_project is not None)   # (A-1: a repository the controller resolved itself was not chosen by the person)
        repository_id = repository_id or judged
        cloud_by, recorded = None, False
        if job is not None:
            record.pop("cloud_note", None)   # (A-4: an automation job is admitted by its template and records no cloud choice, like the group branch; with no receipt its calls stay local)
        elif new_project is not None and not self._project_name_free(new_project):
            record.pop("cloud_note", None)   # (F6: a name the plan will refuse gets no receipt; submit says why)
        else:
            cloud_by = self._apply_cloud_choice(record, repository_id, new_project, person_chose, folder=bool(folder))
            recorded = True
        if job is None:
            held = self._hold_for_analysis(record, resolved=str(repository_id) if repository_id else (f"local/{new_project}" if new_project else None), members=None, source=source, synchronous=synchronous,
                                           fields={"kind": WORK, "repository_id": repository_id, "new_project": new_project, "repository_chosen": bool(person_chose and new_project is None and not folder),
                                                   "project_named_by_person": bool(person_chose and new_project is not None)})
            if held is not None:
                return held
        try:
            result = self._plans().submit(principal_id, record["text"], None if folder else repository_id, record["risk"], new_project=new_project, request_id=record["request_id"],
                                          **({"folder": str(folder), "folder_viewer": folder_viewer} if folder else {}),
                                          **({"folder_digest": str(record["folder_digest"])} if folder and record.get("folder_digest") else {}),
                                          **({"allow_cloud_by": cloud_by} if cloud_by else {}), **({"feedback": feedback} if feedback else {}),
                                          **({"clarification_context": clarification_context} if clarification_context else {}))
        except ConductorError as exc:
            if recorded:
                self._undo_cloud_choice(record)   # (F6: a refused plan leaves no standing permission behind)
            if synchronous:
                raise
            self._set(record, FAILED, kind=WORK, kind_source=source, reason=_text(exc, 500), plan_id=None)
            return {"state": FAILED, "reason": str(exc)}
        fields = {"kind": WORK, "kind_source": source, "plan_id": result["plan_id"], "repository_id": result["repository_id"], "reason": None,
                  "new_project": new_project, "repository_chosen": bool(person_chose and new_project is None), "cloud_note": record.get("cloud_note"),
                  "project_named_by_person": bool(person_chose and new_project is not None)}
        with self._lock:
            if synchronous:
                self._directory(create=True)
                record.update(fields)
                record.update({"state": PLANNING, "state_at": _iso(self._clock())})
                _write(self._path(record["request_id"]), record, replace=False)
            else:
                self._commit_planning(record, fields, str(result["plan_id"]))
        return result

    # ---- attachments the controller cannot read itself (FC-32.3, C9a)
    def _hold_for_analysis(self, record: dict[str, Any], *, resolved: str | None, members: list[str] | None, source: str, synchronous: bool, fields: dict[str, Any]) -> dict[str, Any] | None:
        """Called just before planning starts.  When the request has attachments that need reading beyond local text parsing (pictures, or documents whose text could not be read here), cloud
        reading is not already allowed for it, no local route reads images and the person has not answered yet, the request WAITS (state ``NEEDS_ANALYSIS_CHOICE``, nothing is planned or sent anywhere)
        and the decision mirror asks the person (the ``cloud_analysis`` decision).  Returns the result to give back, or ``None`` to go on planning.

        The question is asked once for a request (``analysis_choice`` is kept on its file).  A failure to find out is a hold, never a plan: unknown means the attachments are not sent anywhere."""
        if record.get("analysis_choice") or not resolved:
            return None
        try:
            needs = self.documents.needs_reading(str(record["request_id"])) if record.get("request_id") else {"pictures": 0, "unread": 0}
        except Exception:  # noqa: BLE001 - attachments that cannot be listed cannot be judged: nothing is sent, the person is asked
            needs = {"pictures": 0, "unread": 1}
        if not needs["pictures"] and not needs["unread"]:
            return None
        try:
            if CloudAccess(self._controller_provider().db).decision(resolved, request_id=str(record["request_id"])).allowed:
                return None      # (the person already allowed cloud use for this request: the existing consent covers reading its attachments)
            try:
                eligible = self.documents.eligible_pictures(str(record["request_id"])) if record.get("request_id") else 0
            except Exception:  # noqa: BLE001 - not knowing the count means the request's pictures as listed
                eligible = int(needs["pictures"])
            if self._local_image_reading(max(eligible, 0)):      # (FC-32.4: only when every eligible picture fits the local reader's limit)
                return None
        except Exception:  # noqa: BLE001
            pass
        hold = {"pictures": int(needs["pictures"]), "unread": int(needs["unread"]), "at": _iso(self._clock())}
        words = _text("This request has attachments the controller cannot read itself, so planning waits for your choice: allow cloud reading for this request, or continue with the parsed text only. Nothing was sent anywhere.", 400)
        with self._lock:
            if synchronous:
                self._directory(create=True)
                record.update(fields)
                record.update({"kind_source": source, "analysis_hold": hold, "reason": words, "plan_id": None, "state": NEEDS_ANALYSIS, "state_at": _iso(self._clock()),
                               "history": [*list(record.get("history") or [])[-19:], {"at": _iso(self._clock()), "state": NEEDS_ANALYSIS}]})
                _write(self._path(record["request_id"]), record, replace=False)
            else:
                self._set(record, NEEDS_ANALYSIS, kind_source=source, analysis_hold=hold, reason=words, plan_id=None, **fields)
        self._audit("REQUEST_ANALYSIS_HELD", str(record["request_id"]), "planning waits for the person's choice about attachments the controller cannot read itself",
                    pictures=hold["pictures"], unread=hold["unread"])
        return {"held": True, "state": NEEDS_ANALYSIS, "message": words}

    def _analysis_authority(self, record: Mapping[str, Any], principal_id: str, is_local: bool, human: bool) -> request_authority.Viewer:
        """Who may answer the attachment question: exactly who may run ``allow_cloud`` for the request (the edit level on it and the right to grant cloud use for its project or group).  Raises the plain refusal."""
        self._owned(record, principal_id, is_local, human)
        viewer = self.authority().viewer(principal_id, is_local=is_local, is_human=human)
        if record.get("folder_path"):      # FC-37.13c1: a folder's repository never takes cloud use, so there is nothing to grant here; FC-37.13c2c: rule 2 is judged now, before the record moves (and again when the folder is planned)
            return self._judge_folder(str(record["folder_path"]), (principal_id, is_local, human))
        project = record.get("new_project")
        repository = None if project else record.get("repository_id")
        targets = list(record.get("group", {}).get("members") or [])
        may = (all(viewer.may_grant_cloud(member, new_project=False, asker=str(record["principal_id"])) for member in targets) if targets
               else viewer.may_grant_cloud(repository, new_project=bool(project), asker=str(record["principal_id"])))
        if not may:
            raise ConductorError(ASK_ADMINISTRATOR)
        return viewer

    def judge_held_folder(self, request_id: str, principal_id: str, is_local: bool, human: bool) -> None:
        """For a request on a folder, rule 2 for this person now (``WritableFolderError`` when refused).  Changes nothing."""
        folder = self._load(request_id).get("folder_path")
        if folder:
            self._judge_folder(str(folder), (principal_id, bool(is_local), bool(human)))

    def continue_without_analysis(self, principal_id: str, is_local: bool, request_id: str, *, human: bool = False) -> dict[str, Any]:
        """The other answer to the attachment question: plan the request with the parsed text only.  Pictures, and documents that could not be read here, are not analyzed and are not sent to any
        cloud route; the files stay attached, and workers still get them as read-only reference files.  The thread says so."""
        with self._lock:
            record = self._sync(self._load(request_id))
            if record.get("state") != NEEDS_ANALYSIS or not isinstance(record.get("analysis_hold"), dict):
                raise ConductorError("This request is not waiting for a choice about its attachments (it already moved on), so nothing was changed.")
            self._analysis_authority(record, principal_id, is_local, human)
            targets = list(record.get("group", {}).get("members") or [])
            project = record.get("new_project")
            repository = None if project else record.get("repository_id")
            epoch = int(record.get("epoch") or 0) + 1
            record.update(epoch=epoch, discarded_plan_id=None, undiscarded_plan_id=None, plan_id=None, answer=None, reason=None, questions=None, kind=WORK, analysis_choice="text_only")
            record.pop("analysis_hold", None)
            with self._starting(record):
                self._set(record, PLANNING)
                if targets:
                    self._begin_group_work(record, principal_id, source="operator", actor=(principal_id, bool(is_local), bool(human)))
                else:
                    self._place_work(record, principal_id, repository, project, source="operator", person_chose=self._person_named(record), actor=(principal_id, bool(is_local), bool(human)))
            after = self._load(request_id)
        self._audit("REQUEST_ANALYSIS_SKIPPED", request_id, "the person chose to plan the request with the parsed text only; attachments the controller cannot read were not analyzed",
                    acting=principal_id, asker=str(record["principal_id"]))
        return {"request_id": request_id, "kind": WORK, "state": after["state"]}

    def _begin_group_work(self, record: dict[str, Any], principal_id: str, *, source: str, synchronous: bool = False, feedback: list[str] | None = None,
                          clarification_context: str | None = None,
                          actor: tuple[str, bool, bool] | None = None, job: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Hand work across a group to the planner (Stage 17b.3b).  The asker needs edit access on every member, judged again now; the group is the snapshot taken when the work was asked for."""
        who = actor or (str(record["principal_id"]), *self._flags(record))
        try:
            if job is not None:
                self._require_job(job)   # (FC-21.2: the job's template covers every member of the group)
            else:
                self._require_ask_group(who[0], who[1], who[2], list(record["group"]["members"]))
            # Automation jobs are admitted by their confirmed template, not by
            # a human Work cloud choice.  They must not attempt to mint a
            # group receipt with the automation principal (which has no edit
            # authority on every member); the request consequently remains
            # local-scoped unless a person explicitly chooses cloud access.
            if job is None:
                self._apply_group_cloud_choice(record)
            else:
                record.pop("cloud_note", None)   # (A-4: no choice, no note)
            if job is None:
                held = self._hold_for_analysis(record, resolved=str(record["group"]["members"][0]), members=list(record["group"]["members"]), source=source, synchronous=synchronous,
                                               fields={"kind": WORK, "repository_chosen": True})
                if held is not None:
                    return held
            result = self._plans().submit_group(principal_id, record["text"], record["group"], record["risk"], request_id=record["request_id"], **({"feedback": feedback} if feedback else {}),
                                                **({"clarification_context": clarification_context} if clarification_context else {}))
        except ConductorError as exc:
            if synchronous:
                raise
            self._set(record, FAILED, kind=WORK, kind_source=source, reason=_text(exc, 500), plan_id=None)
            return {"state": FAILED, "reason": str(exc)}
        fields = {"kind": WORK, "kind_source": source, "plan_id": result["plan_id"], "reason": None, "new_project": None, "repository_chosen": True, "cloud_note": record.get("cloud_note")}
        with self._lock:
            if synchronous:
                self._directory(create=True)
                record.update(fields)
                record.update({"state": PLANNING, "state_at": _iso(self._clock())})
                _write(self._path(record["request_id"]), record, replace=False)
            else:
                self._commit_planning(record, fields, str(result["plan_id"]))
        return result

    # ---- the model's steps (each runs on its own thread)
    def _current(self, request_id: str, epoch: int, expected: str) -> dict[str, Any] | None:
        """The record if it is still the one this step was started for (not cancelled or switched meanwhile), else None."""
        try:
            record = self._load(request_id)
        except ConductorError:
            return None
        return record if record.get("epoch") == epoch and record.get("state") == expected else None

    # ---- a start of planning that fails in an unexpected way (FC-33.4a, D-106)
    def _flock_path(self, request_id: str) -> Path:
        self._path(request_id)      # (the id is checked)
        return self._directory() / f"{request_id}.lock"

    def _take_flock(self, request_id: str, *, wait_seconds: float) -> int | None:
        """Take the request's cross-process start lock (an exclusive ``flock`` on a file beside its record, close-on-exec so a planner process never inherits it) and return the open descriptor, or ``None``
        when another process holds it for the whole of ``wait_seconds``.  A crash of the holder releases it.  Raises ``OSError`` when the lock file cannot be used."""
        descriptor = os.open(self._flock_path(request_id), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        deadline = time.monotonic() + max(wait_seconds, 0.0)
        try:
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return descriptor
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        os.close(descriptor)
                        return None
                    time.sleep(0.02)
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(descriptor)
            raise

    @contextlib.contextmanager
    def _starting(self, record: dict[str, Any]):
        """Around everything that records a request as PLANNING and hands it to the planner (the request lock is held).

        * **Cross-process.**  The request's start lock (``<request id>.lock`` beside its record) is held for the whole of it, so a sweep or a read in another process (the command line, the service's own flow)
          can see the half-made state and still never recover it: it takes the same lock without waiting and leaves the request alone when it cannot.  A crash releases it.  When it cannot be taken
          in ``START_LOCK_SECONDS``, or the file cannot be used, nothing is recorded and a plain ``ConductorError`` says so.
        * **In this process.**  The request counts as being started, so a read or sweep here never recovers it either.
        * **An unexpected error** (not a ``ConductorError``) stops the request instead of leaving it in PLANNING with nothing planning it: it is recorded as FAILED, any plan the failed start made is
          discarded, the directions waiting on it say they were not used, the thread is told, and ``PlanningNotStarted`` (plain words, no internal text) is raised.  If the request has a plan by then, or
          has moved on, nothing is stopped and the error goes on as it was.  A ``ConductorError`` is handled by the caller as before; a ``BaseException`` (a stop) releases the lock and leaves the
          record for the sweep."""
        request_id = str(record["request_id"])
        held = None
        if request_id not in self._in_flight:
            try:
                held = self._take_flock(request_id, wait_seconds=START_LOCK_SECONDS)
            except OSError:
                LOG.warning("request %s: its start lock file could not be used", request_id)
                raise ConductorError("The controller could not take the lock that keeps two parts of it from starting this request at once, so nothing was started. Check that the "
                                     "controller's request folder can be written, then try again.") from None
            if held is None:
                raise ConductorError("This request is being started by another part of the controller right now, so nothing was changed. Wait a moment and look at the request again.")
        self._in_flight[request_id] = self._in_flight.get(request_id, 0) + 1
        try:
            yield
        except ConductorError:
            raise
        except Exception as exc:  # noqa: BLE001 - the unexpected is what this is for; BaseException (a stop) is not touched
            if not self._fail_unstarted(request_id, cause=type(exc).__name__, recovered=False, into=record):
                raise
            raise PlanningNotStarted(NOT_STARTED_REASON) from None
        finally:
            left = self._in_flight.get(request_id, 1) - 1
            if left > 0:
                self._in_flight[request_id] = left
            else:
                self._in_flight.pop(request_id, None)
            if held is not None:
                with contextlib.suppress(OSError):
                    os.close(held)      # (closing the descriptor releases the lock)

    def _fail_unstarted(self, request_id: str, *, cause: str, recovered: bool, into: dict[str, Any] | None = None, older_than: int | None = None) -> bool:
        """Stop a request that is in PLANNING with no plan (nothing reached the planner), once; ``True`` when it did.  The caller holds the request's start lock (or is the start itself).  The stored record
        is read again under the request lock and nothing is done unless it is still exactly that (and, for a recovery, older than ``older_than``): a request that has a plan, was cancelled or moved
        on is never touched.  The work plans this start made are discarded first (the planner call cancelled), and the sentence says plainly when one could not be.  Only the exception's type is
        logged (never its text, which may hold request words)."""
        with self._lock:
            try:
                fresh = self._load(request_id)
            except ConductorError:
                return False
            if fresh.get("state") != PLANNING or fresh.get("plan_id") or fresh.get("objective_plan_id"):
                return False
            if older_than is not None:
                age = _age(fresh.get("state_at"), self._clock())
                if age is None or age <= older_than:
                    return False
            plans_left, earlier_gone = self._discard_unstarted_plans(fresh)
            self._set(fresh, FAILED, reason=NOT_STARTED_REASON, plan_id=None, questions=None,
                      planning_not_started={"at": _iso(self._clock()), "epoch": int(fresh.get("epoch") or 0), "plan_id": fresh.get("discarded_plan_id") or fresh.get("undiscarded_plan_id"),
                                    "plans_left": plans_left})
            if into is not None:
                into.clear()
                into.update(fresh)
            self._settle_unstarted_directions(request_id)
        LOG.warning("request %s: planning could not be started (%s)%s", request_id, cause[:80], "; it was found stranded and stopped" if recovered else "")
        self._audit("REQUEST_PLANNING_NOT_STARTED", request_id, "planning could not be started because of an unexpected error; the request was stopped and nothing reached the planner",
                    asker=str(fresh.get("principal_id") or ""), recovered=recovered, cause=cause[:80], discarded=bool(fresh.get("discarded_plan_id")) or earlier_gone, plans_left=plans_left)
        return True

    @staticmethod
    def _plan_stop_facts(record: Mapping[str, Any], stopped: Mapping[str, Any]) -> dict[str, Any]:
        """What ``_stop`` really did to the request's earlier plan, for the record a failed start leaves: ``discarded_plan_id`` when it was discarded, ``undiscarded_plan_id`` when it was meant to be
        and the discard failed (``_stop`` swallows that), neither when there was no plan.  The thread's sentence is chosen from these."""
        plan_id = record.get("plan_id")
        if not plan_id or "plan_discarded" not in stopped:
            return {"discarded_plan_id": None, "undiscarded_plan_id": None}
        return {"discarded_plan_id": plan_id, "undiscarded_plan_id": None} if stopped["plan_discarded"] else {"discarded_plan_id": None, "undiscarded_plan_id": plan_id}

    def _plan_left_kind(self, plan_id: str) -> str:
        """What a plan that could not be discarded still is, in the words the thread needs: ``ready`` (waiting to be confirmed), ``planning`` (still being made), ``confirmed`` (its steps may have started and
        the service refuses to discard it) or ``unknown`` (it could not be read).  A plan that turns out to be gone counts as none: the empty string."""
        try:
            status = self._plans().get(plan_id).get("status")
        except Exception:  # noqa: BLE001
            return "unknown"
        if status in {plans.DISCARDED, plans.EXPIRED, plans.FAILED}:
            return ""
        return {plans.READY: "ready", plans.CONFIRMING: "ready", plans.PLANNING: "planning", plans.CONFIRMED: "confirmed"}.get(status, "unknown")

    def _discard_unstarted_plans(self, record: Mapping[str, Any]) -> tuple[list[str], bool]:
        """Discard the work plans of this request that were made since it was recorded as PLANNING, and try again the earlier plan a stop could not discard (the planner call cancelled first, through the
        functions a cancel uses).  Returns ``(left, earlier_gone)``: the kinds of plan that are still there (see ``_plan_left_kind``, sorted, no repeats; ``unknown`` also when the plans could not be
        listed) and whether the earlier plan is now discarded.  A confirmed plan is never touched and counts as left."""
        request_id = str(record["request_id"])
        left: set[str] = set()
        earlier_gone = False
        try:
            since = _parse(record.get("state_at"))
            is_local, human = self._flags(record)
            earlier = record.get("undiscarded_plan_id")
            if earlier:
                try:
                    self._plans().discard(str(self._plans().get(str(earlier))["principal_id"]), is_local, str(earlier), human=human)
                    earlier_gone = True
                except Exception:  # noqa: BLE001 - told in the sentence, by what the plan still is
                    LOG.warning("request %s: plan %s could not be discarded", request_id, earlier)
                    kind = self._plan_left_kind(str(earlier))
                    earlier_gone = not kind
                    if kind:
                        left.add(kind)
            for plan in self._plans().list():
                if plan.get("request_id") != request_id or plan.get("status") in {plans.DISCARDED, plans.EXPIRED, plans.FAILED}:
                    continue
                try:
                    if _parse(plan.get("created_at")) < since:
                        continue
                except (ValueError, TypeError):
                    left.add("unknown")
                    continue
                if plan.get("status") == plans.CONFIRMED:
                    left.add("confirmed")
                    continue
                plan_id = str(plan["plan_id"])
                try:
                    self._run_service_provider().cancel_planner(plan_id)
                except Exception:  # noqa: BLE001 - the plan is discarded below either way, and a late planner result is ignored
                    LOG.warning("request %s: the planner call for plan %s could not be canceled", request_id, plan_id)
                try:
                    self._plans().discard(str(plan["principal_id"]), is_local, plan_id, human=human)
                except Exception:  # noqa: BLE001 - told in the sentence
                    LOG.warning("request %s: plan %s could not be discarded", request_id, plan_id)
                    kind = self._plan_left_kind(plan_id)
                    if kind:
                        left.add(kind)
        except Exception:  # noqa: BLE001 - plans that cannot be listed cannot be called gone
            LOG.warning("request %s: its work plans could not be checked", request_id)
            left.add("unknown")
        return sorted(left), earlier_gone

    def _settle_unstarted_directions(self, request_id: str) -> None:
        """The directions of this request that nobody is deciding say they were not used (not the restart sentence, which would be untrue)."""
        try:
            for row in self.directions.for_request(request_id):
                if row["decision"] is None and row["direction_id"] not in self._deciding:
                    self.directions.decide(str(row["direction_id"]), "next_step", "controller", DIRECTION_NOT_USED_REASON)
        except Exception:  # noqa: BLE001 - the stale-direction sweep still settles them
            LOG.warning("request %s: its directions could not be settled", request_id)

    def _recover_stranded(self, record: dict[str, Any], now: datetime) -> None:
        """FC-33.4a: a request left in PLANNING with no plan by an unexpected error whose process then ended.  Recovered only when it is certain nothing plans it: no plan, no start or call of this
        process, older than ``PLANNING_STRAND_SECONDS``, and the request's cross-process start lock free (taken without waiting; a crashed holder has released it).  Anything not certain (an age that
        cannot be read, a lock that cannot be used) is left alone and logged once; a held lock is a live start and is left alone silently."""
        request_id = str(record["request_id"])
        if request_id in self._in_flight or request_id in self._calls:
            return
        age = _age(record.get("state_at"), now)
        if age is None:
            self._leave_alone(request_id, "its age is unknown")
            return
        if age <= PLANNING_STRAND_SECONDS:
            return
        try:
            held = self._take_flock(request_id, wait_seconds=0)
        except OSError:
            self._leave_alone(request_id, "its start lock could not be used")
            return
        if held is None:
            return      # (another process is starting it right now)
        try:
            self._fail_unstarted(request_id, cause="stranded", recovered=True, into=record, older_than=PLANNING_STRAND_SECONDS)
        finally:
            with contextlib.suppress(OSError):
                os.close(held)

    def _leave_alone(self, request_id: str, why: str) -> None:
        if request_id not in self._left_alone:
            self._left_alone.add(request_id)
            LOG.warning("request %s: it is in planning with no plan and %s, so it was left alone", request_id, why)

    def _commit_planning(self, record: dict[str, Any], fields: Mapping[str, Any], plan_id: str) -> None:
        """Record PLANNING with the plan the planner was just given (the request lock is held).  The stored record is read again first: if a recovery stopped this very start meanwhile, nothing is
        overwritten, the plan just made is discarded, and the caller is told (a recovery cannot happen while this process holds the start lock, so this is a second guard)."""
        try:
            stored = self._load(str(record["request_id"]))
        except ConductorError:
            stored = {}
        mark = stored.get("planning_not_started")
        if stored.get("state") == FAILED and isinstance(mark, dict) and mark.get("epoch") == int(record.get("epoch") or 0):
            is_local, human = self._flags(record)
            with contextlib.suppress(Exception):
                self._run_service_provider().cancel_planner(plan_id)
            with contextlib.suppress(Exception):
                self._plans().discard(str(self._plans().get(plan_id)["principal_id"]), is_local, plan_id, human=human)
            record.clear()
            record.update(stored)
            raise PlanningNotStarted(NOT_STARTED_REASON)
        self._set(record, PLANNING, **fields)

    def _register(self, request_id: str) -> CallHandle:
        handle = CallHandle()
        with self._lock:
            self._calls[request_id] = handle
        return handle

    def _unregister(self, request_id: str, handle: CallHandle) -> None:
        with self._lock:
            if self._calls.get(request_id) is handle:
                del self._calls[request_id]

    @staticmethod
    def _model_text(text: str) -> str:
        """What the sorting and answering model is given of a request: all of it, or for a very long one the first part and a plain note saying so."""
        if len(text) <= MODEL_TEXT_CHARS:
            return text
        return text[:MODEL_TEXT_CHARS] + f"\n\n[This request is {len(text)} characters long; you are shown only the first {MODEL_TEXT_CHARS}.]"

    def _asker_viewer(self, record: Mapping[str, Any]) -> Any:
        flags = record.get("asker_flags") or {}
        return self.authority().viewer(str(record["principal_id"]), is_local=bool(flags.get("local")), is_human=bool(flags.get("human", True)))

    def _cloud_scope(self, record: Mapping[str, Any]) -> str | None:
        """S-X2: the repository whose cloud decision a question or a sort may ride on.  A repository the asker cannot even read is named by nobody's grant for this purpose: the question is
        judged as one about no project (cloud_gate(None): local models unless a general decision allows more), never as one that borrows another project's cloud grant."""
        repository = record.get("repository_id")
        if not repository:
            return None
        try:
            return str(repository) if self._asker_viewer(record).can_read(str(repository), None) else None
        except Exception:  # noqa: BLE001 - an access rule that cannot be read fails closed
            return None

    def _record_choice_for_sorting(self, record: dict[str, Any]) -> None:
        """HO-WEB-16: a person who ticked cloud for a repository they named has chosen it for this request, sorting included.  The same request-scoped choice that planning records
        is recorded now, so a cloud-only installation can sort the request instead of stopping at "Needs your choice".  Nothing is granted to the repository, a choice that cannot be
        recorded leaves the request local (as at planning), and planning later finds the choice already recorded and reuses it."""
        choice = record.get("allow_cloud")
        repository = record.get("repository_id")
        if not repository or not isinstance(choice, dict) or not choice.get("by") or not self._person_named(record) or record.get("folder_path") or record.get("group"):
            return
        try:
            self._apply_cloud_choice(record, str(repository), None, True)
        except Exception:  # noqa: BLE001 - sorting stays local-only; planning says why when it tries again
            LOG.debug("request %s: the cloud choice could not be recorded before sorting", record.get("request_id"), exc_info=True)

    def _sort(self, request_id: str, epoch: int) -> None:
        handle = self._register(request_id)
        try:
            controller = self._controller_provider()
            record = self._current(request_id, epoch, SORTING)
            if record is None:
                return
            try:
                viewer = self._asker_viewer(record)
                repositories = sorted(name for name in controller.registry.repositories if not folder_import.is_folder_repository(name) and viewer.can_read(name, None))   # (FC-37.13c1: never a folder's own; S-X2: the model is told only of projects the asker may read)
            except Exception:  # noqa: BLE001
                repositories = []
            self._record_choice_for_sorting(record)
            try:
                decision = self._model.sort(self._model_text(record["text"]), repositories, projects_allowed=True, handle=handle,
                                            repository_id=self._cloud_scope(record), request_id=str(record["request_id"]))
            except ModelCancelled:
                return
            except (ModelUnavailable, ConductorError) as exc:
                with self._lock:
                    record = self._current(request_id, epoch, SORTING)
                    if record is not None:
                        self._set(record, NEEDS_CHOICE, kind=UNDECIDED, kind_source=None,
                                  reason=(str(exc) if isinstance(exc, ModelUnavailable) else
                                          "The model's answer about what kind of request this is could not be used. Choose below whether to answer it as a question or plan it as work."))
                self._audit("REQUEST_SORT_UNAVAILABLE", request_id, "the request could not be sorted by a model; the person was asked to choose")
                return
            with self._lock:
                record = self._current(request_id, epoch, SORTING)
                if record is None:
                    return
                record.update(kind=decision.kind, kind_source="model", sort_reason=decision.reason)
                self._audit("REQUEST_SORTED", request_id, f"sorted as {decision.kind.lower()}", kind=decision.kind)
                if decision.kind == QUESTION:
                    self._set(record, ANSWERING)
                else:
                    chosen = record.get("repository_id")   # the person's own choice of repository always wins over the model's suggestion of a new project (F-071)
                    self._place_work(record, record["principal_id"], chosen or decision.repository, None if chosen else decision.new_project, source="model",
                                     person_chose=self._person_named(record))
                    return
            self._answer(request_id, epoch, registered=handle)
        except Exception:  # noqa: BLE001 - nothing may escape a worker thread unrecorded
            LOG.exception("request %s: sorting failed unexpectedly", request_id)
            self._fail(request_id, epoch, SORTING, "The controller could not sort this request. Nothing was started. Ask again, or choose how to handle it.")
        finally:
            self._unregister(request_id, handle)

    def _place_work(self, record: dict[str, Any], principal_id: str, repository_id: str | None, new_project: str | None, *, source: str,
                    person_chose: bool = False, feedback: list[str] | None = None, clarification_context: str | None = None,
                    actor: tuple[str, bool, bool] | None = None) -> None:
        """Choose the repository (or new project) for work and start planning; ask the person when it is ambiguous."""
        if record.get("folder_path"):      # (FC-37.13c1: a folder request is planned in its folder every time, so a re-plan reads the folder again and asks no one to choose)
            self._begin_work(record, principal_id, None, None, source=source, person_chose=False, feedback=feedback, clarification_context=clarification_context, actor=actor)
            return
        registered = self._choosable_repositories()
        explicit_project = new_project
        if repository_id is None and explicit_project is None:
            if len(registered) == 1:
                repository_id = registered[0]
            else:
                self._set(record, NEEDS_CHOICE, kind=WORK, kind_source=source,
                          reason="Choose which repository this work belongs in, or name a new project, then plan it." if registered else
                          "No repository is registered yet. Name a new project to create, then plan it.")
                return
        self._begin_work(record, principal_id, repository_id, explicit_project, source=source, person_chose=person_chose, feedback=feedback,
                         clarification_context=clarification_context, actor=actor)

    def _answer(self, request_id: str, epoch: int, *, registered: CallHandle | None = None) -> None:
        handle = registered or self._register(request_id)
        try:
            record = self._current(request_id, epoch, ANSWERING)
            if record is None:
                return
            try:
                completion = self._model.answer(self._model_text(record["text"]), handle, repository_id=self._cloud_scope(record))
            except ModelCancelled:
                return
            except (ModelUnavailable, ConductorError) as exc:
                self._fail(request_id, epoch, ANSWERING, str(exc))
                self._audit("REQUEST_ANSWER_FAILED", request_id, "the question could not be answered", code=getattr(exc, "code", "ERROR"))
                return
            with self._lock:
                record = self._current(request_id, epoch, ANSWERING)
                if record is None:
                    return  # cancelled or switched while the model was answering: the late reply is discarded
                self._set(record, ANSWERED, answer={"text": completion.content, "answered_at": _iso(self._clock()), "endpoint_id": completion.endpoint_id,
                                                     "model": _text(completion.served_model_id, 120), "truncated": completion.truncated}, reason=None)
            self._audit("REQUEST_ANSWERED", request_id, "a question was answered; no task, file or repository was touched", endpoint_id=completion.endpoint_id)
        except Exception:  # noqa: BLE001
            LOG.exception("request %s: answering failed unexpectedly", request_id)
            self._fail(request_id, epoch, ANSWERING, "The controller could not answer this question. Nothing was changed. Ask again.")
        finally:
            if registered is None:
                self._unregister(request_id, handle)

    def _fail(self, request_id: str, epoch: int, expected: str, reason: str) -> None:
        with self._lock:
            record = self._current(request_id, epoch, expected)
            if record is not None:
                self._set(record, FAILED, reason=_text(reason, 600))

    # ---- stopping, switching, cancelling
    def _stop(self, record: Mapping[str, Any], principal_id: str, is_local: bool, human: bool) -> dict[str, Any]:
        """Stop whatever the request has in flight: the model call, the planner, an unconfirmed plan.  Returns what was stopped, in words."""
        stopped: dict[str, Any] = {}
        handle = self._calls.get(record["request_id"])
        if handle is not None:
            handle.cancel()
            stopped["model_call"] = True
        plan_id = record.get("plan_id")
        if plan_id:
            try:
                stopped["planner"] = self._run_service_provider().cancel_planner(plan_id)
            except Exception:  # noqa: BLE001 - the plan is discarded below either way, and a late planner result is ignored
                stopped["planner"] = {"stopped": False}
            try:
                self._plans().discard(principal_id, is_local, plan_id, human=human)
                stopped["plan_discarded"] = True
            except ConductorError as exc:
                if "already confirmed" in str(exc):
                    raise ConductorError("This request's plan was already confirmed and started, so it cannot be canceled here. Cancel its tasks instead.") from exc
                stopped["plan_discarded"] = False
        return stopped

    def _actor_name(self, principal_id: str, is_local: bool, human: bool) -> dict[str, str]:
        """``{"name": account name}`` when the acting principal has an account (so the Status log can name the person), else nothing."""
        try:
            account = self.authority().viewer(principal_id, is_local=is_local, is_human=human).account
            return {"name": str(account["name"])[:40]} if account and account.get("name") else {}
        except Exception:  # noqa: BLE001 - a name is a courtesy, never a reason to fail a cancel
            return {}

    def cancel(self, principal_id: str, is_local: bool, request_id: str, reason: str | None = None, *, human: bool = False) -> dict[str, Any]:
        with self._lock:
            record = self._load(request_id)
            self._owned(record, principal_id, is_local, human)
            view = self._phase(record)
            if record["state"] == CANCELLED:
                return {"request_id": request_id, "state": CANCELLED, "already_cancelled": True}
            if view not in _BEFORE_CONFIRM and view != CANCELLED:
                raise ConductorError("This request's plan was already confirmed and its work started, so it cannot be canceled as a whole. Cancel its tasks instead; their buttons are on the request.")
            stopped = self._stop(record, principal_id, is_local, human)
            if isinstance(record.get("previous"), dict):
                self._restore_previous(record, "You discarded the replacement plan. The earlier tasks are unchanged.")
                return {"request_id": request_id, "state": CONFIRMED, "already_cancelled": False, "stopped": stopped,
                        "message": "The replacement plan was discarded. The earlier tasks are unchanged; cancel them with their own buttons if you no longer want them."}
            record["epoch"] = int(record.get("epoch") or 0) + 1
            self._set(record, CANCELLED, reason=("Canceled by you before anything was started." + (f" Your note: {_text(reason, 300)}" if reason else "")), cancelled_at=_iso(self._clock()))
        given = " ".join(str(reason).split())[:300] if reason else ""
        self._audit("REQUEST_CANCELLED", request_id, given or "the request was canceled before any work was started", acting=principal_id, asker=str(record["principal_id"]), stopped=bool(stopped),
                    by="person" if human else "automation", reason_given=bool(given), **self._actor_name(principal_id, is_local, human))      # FC-31.2: who canceled and why, for the Status log
        return {"request_id": request_id, "state": CANCELLED, "already_cancelled": False, "stopped": stopped,
                "message": "Canceled. Nothing was created, changed or started."}

    def _work_project_of(self, record: Mapping[str, Any]) -> str | None:
        """The work project a request belongs to: its ``work_project_requests`` row, else the hint its file carries (a submit whose row is not written yet), else ``None``."""
        try:
            rows = self._controller_provider().db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (str(record["request_id"]),))
        except Exception:  # noqa: BLE001 - a store that cannot be read leaves only the file's hint
            rows = []
        if rows:
            return str(rows[0][0])
        hint = record.get("work_project_id")
        return str(hint) if hint else None

    def switch_kind(self, principal_id: str, is_local: bool, request_id: str, kind: str, repository_id: str | None = None, new_project: str | None = None,
                    *, human: bool = False, work_project_id: str | None = None) -> dict[str, Any]:
        """``work_project_id`` (UX-13): the project whose page the answer came from.  When given, the answer is refused, with nothing changed, unless the request belongs to that project."""
        if kind not in {QUESTION, WORK}:
            raise ConductorError("params.kind must be QUESTION or WORK.")
        with self._lock:
            record = self._load(request_id)
            self._owned(record, principal_id, is_local, human)
            if work_project_id is not None and self._work_project_of(record) != work_project_id:
                raise ConductorError(OTHER_PROJECT_WORDS)
            if record.get("group"):
                raise ConductorError("This request is for work across a group's repositories, which is planned as work only. It cannot be switched to a question or to another project: "
                                     "cancel it and ask again.")
            if record.get("folder_path"):
                raise ConductorError("This request is for a folder you typed, so it cannot be switched to a question or to another project. Cancel it and ask again with what you want.")
            phase = self._phase(record)
            if phase not in _BEFORE_CONFIRM and record["state"] != CANCELLED:
                raise ConductorError("This request's work was already confirmed and started, so it can no longer be switched. Cancel its tasks instead.")
            if kind == WORK and new_project is None and (repository_id or record.get("repository_id")):
                self._require_ask(principal_id, is_local, human, repository_id or record.get("repository_id"))   # D-042: judged before the request names the project, which could make the asker its first asker
            if kind == QUESTION:
                self._stop(record, principal_id, is_local, human)
                epoch = int(record.get("epoch") or 0) + 1
                record.update(epoch=epoch, discarded_plan_id=None, plan_id=None, answer=None, new_project=None, reason=None, kind=kind, kind_source="operator", sort_reason=None, project_named_by_person=False)
                if repository_id is not None:
                    record["repository_id"] = repository_id
                self._check_model_capacity()
                self._set(record, ANSWERING)
                self._start(lambda: self._answer(request_id, epoch))
                result = {"request_id": request_id, "kind": QUESTION, "state": ANSWERING}
            else:
                with self._starting(record):      # (the lock first: a start that is refused changes nothing, and the reviewed plan is only stopped once it is certain to be replaced)
                    stopped = self._stop(record, principal_id, is_local, human)
                    epoch = int(record.get("epoch") or 0) + 1
                    record.update(epoch=epoch, **self._plan_stop_facts(record, stopped), plan_id=None, answer=None, new_project=None, reason=None, kind=kind, kind_source="operator", sort_reason=None,
                                  project_named_by_person=False)
                    if repository_id is not None:
                        record["repository_id"] = repository_id
                    self._set(record, PLANNING)
                    self._place_work(record, principal_id, repository_id if new_project is not None else repository_id or record.get("repository_id"), new_project, source="operator",
                                     person_chose=repository_id is not None or new_project is not None or self._person_named(record), actor=(principal_id, bool(is_local), bool(human)))
                result = {"request_id": request_id, "kind": WORK, "state": self._load(request_id)["state"]}
        self._audit("REQUEST_SWITCHED", request_id, f"the person chose to handle this request as {kind.lower()}", acting=principal_id, asker=str(record["principal_id"]), kind=kind)
        return result

    # ---- "Allow cloud access and plan again" (F-065)
    _CLOUD_FIXABLE = frozenset({FAILED, EXPIRED, PLAN_READY, NEEDS_ANALYSIS})

    def allow_cloud(self, principal_id: str, is_local: bool, request_id: str, *, human: bool = False, folder_digest: str | None = None) -> dict[str, Any]:
        """Let the project of a request that could not be planned for lack of cloud access use cloud planning and review, then plan the same request again.

        This is the switch-to-work re-plan path (``switch_kind``) with the person's recorded choice: the unconfirmed plan is discarded, an existing repository is granted
        through the cloud-access ledger (audited), a new project keeps the choice until it is registered.  Refused plainly unless cloud connections are on and this person
        may grant; a grant is never made without this explicit action.

        A folder's request (FC-37.13c2b) takes ``folder_digest``, the digest the check of the folder reported, and needs it: the plan is made again against exactly that list of files, and the import refuses if the
        list differs.  Any other request refuses the digest."""
        with self._lock:
            record = self._sync(self._load(request_id))
            self._owned(record, principal_id, is_local, human)
            folder = record.get("folder_path")
            if folder is None and folder_digest is not None:
                raise ConductorError("A digest of checked files goes only with a request for work on a folder, and this request is not one. Nothing was changed.")
            if folder is not None:
                if folder_digest is None:
                    raise ConductorError(CHECK_FIRST_WORDS + " Nothing was changed.")
                if not (isinstance(folder_digest, str) and FOLDER_DIGEST.fullmatch(folder_digest)):
                    raise ConductorError("The digest of the checked folder must be the 64 lowercase letters and digits that the folder check reported. Nothing was changed. Run the check again and send its digest unchanged.")
                self._refuse_folder_cloud()
            view = self._view(record)
            if record.get("kind") != WORK or view["state"] not in self._CLOUD_FIXABLE:
                raise ConductorError("This request is not waiting on cloud access (it is not work that could not be planned, or it already started), so nothing was changed.")
            db = self._controller_provider().db
            refusal = self._cloud_refusal(db)
            if refusal:
                raise ConductorError(refusal)
            project = record.get("new_project")
            repository = None if project else record.get("repository_id")
            if folder is not None:
                repository = folder_import.folder_repository_id(str(folder))      # (reached only through its typed path; rule 2 is judged for the one allowing, below and again when the plan is made)
                self._judge_folder(str(folder), (principal_id, bool(is_local), bool(human)))
            viewer = self.authority().viewer(principal_id, is_local=is_local, is_human=human)
            targets = list(record.get("group", {}).get("members") or [])
            may = all(viewer.may_grant_cloud(member, new_project=False, asker=str(record["principal_id"])) for member in targets) if targets else viewer.may_grant_cloud(repository, new_project=bool(project), asker=str(record["principal_id"]))
            if not may:
                raise ConductorError(ASK_ADMINISTRATOR)
            with self._starting(record):      # (the lock first: a start that is refused records no cloud choice and stops no plan)
                if targets:
                    CloudAccess(db).set_group_choice(request_id, record["group"], allow=True, actor=principal_id,
                                                     is_local=is_local, human=human, renew=True)
                # Write the request-scoped receipt as part of the explicit action,
                # before any asynchronous planning work is started.  A delayed
                # planner therefore observes a later revoke instead of consuming a
                # durable renewal token and silently restoring access.
                if not targets:
                    resolved = str(repository) if repository else f"local/{project}"
                    CloudAccess(db).set_request_choice(request_id, resolved, allow=True, actor=principal_id,
                                                       is_local=is_local, human=human, new_project=bool(project), renew=True, folder=folder is not None)
                stopped = self._stop(record, principal_id, is_local, human)
                epoch = int(record.get("epoch") or 0) + 1
                record.update(epoch=epoch, **self._plan_stop_facts(record, stopped), plan_id=None, answer=None, reason=None, questions=None, kind=WORK, kind_source="operator", sort_reason=None,
                              allow_cloud={"by": principal_id, "local": bool(is_local), "human": bool(human), "at": _iso(self._clock())})
                if folder is not None:
                    record["folder_digest"] = folder_digest      # the plan below is made against exactly this list; the next plan and confirming judge it again
                if record.pop("analysis_hold", None) is not None:      # (FC-32.3: the person's allowing cloud use for this request answers the attachment question, once)
                    record["analysis_choice"] = "cloud"
                self._set(record, PLANNING)
                if targets:
                    self._begin_group_work(record, principal_id, source="operator", actor=(principal_id, bool(is_local), bool(human)))
                else:
                    self._place_work(record, principal_id, repository, project, source="operator", person_chose=True, actor=(principal_id, bool(is_local), bool(human)))
            after = self._load(request_id)
            result = {"request_id": request_id, "kind": WORK, "state": after["state"], "cloud_note": after.get("cloud_note")}
        self._audit("REQUEST_CLOUD_ALLOWED", request_id, "the person allowed cloud planning and review for the request's project and had it planned again",
                    acting=principal_id, asker=str(record["principal_id"]), new_project=bool(project))
        return result

    def plan_again(self, principal_id: str, is_local: bool, request_id: str, *, human: bool = False) -> dict[str, Any]:
        """AK5 "Ask again": plan the same request again after it failed only because no planner was connected or usable.

        Same text, documents, project, group and folder; a new epoch so the earlier plan's late result is ignored.  It changes no cloud choice and grants nothing: it needs the edit
        level, like allowing cloud.  A folder request is planned again locally against the folder as it is now (it holds no cloud choice, so no digest is needed); a digest the
        request already holds from an earlier choice is kept as it was and judged again when the plan is made.  Refused plainly for anything else."""
        with self._lock:
            record = self._sync(self._load(request_id))
            self._owned(record, principal_id, is_local, human)
            view = self._view(record)
            if record.get("kind") != WORK or not ((view["state"] == FAILED and record.get("no_planner")) or view["state"] == EXPIRED):
                raise ConductorError("This request did not fail for lack of a planner or expire before it was confirmed (or it is not work that was stopped before it started), so nothing was changed.")
            folder = record.get("folder_path")
            if folder is not None:
                self._judge_folder(str(folder), (principal_id, bool(is_local), bool(human)))
            project = record.get("new_project")
            repository = None if project else record.get("repository_id")
            if folder is not None:
                repository = folder_import.folder_repository_id(str(folder))
            targets = list(record.get("group", {}).get("members") or [])
            with self._starting(record):
                stopped = self._stop(record, principal_id, is_local, human)
                epoch = int(record.get("epoch") or 0) + 1
                record.update(epoch=epoch, **self._plan_stop_facts(record, stopped), plan_id=None, answer=None, reason=None, questions=None, no_planner=False, sort_reason=None)
                self._set(record, PLANNING)
                if targets:
                    self._begin_group_work(record, principal_id, source="operator", actor=(principal_id, bool(is_local), bool(human)))
                else:
                    self._place_work(record, principal_id, repository, project, source="operator", person_chose=bool(record.get("folder_digest")) if folder is not None else self._person_named(record),
                                     actor=(principal_id, bool(is_local), bool(human)))
            after = self._load(request_id)
            result = {"request_id": request_id, "kind": WORK, "state": after["state"]}
        self._audit("REQUEST_PLANNED_AGAIN", request_id, "the person asked for the request to be planned again after no planner was available",
                    acting=principal_id, asker=str(record["principal_id"]))
        return result

    def plan_again_facts(self, request_id: str) -> dict[str, Any]:
        """Facts that make an old click stale: the request's epoch, state and whether it still failed for lack of a planner."""
        try:
            record = self._sync(self._load(request_id))
            view = self._view(record)
            return {"request_id": request_id, "epoch": int(record.get("epoch") or 0), "state": view["state"], "no_planner": bool(record.get("no_planner"))}
        except ConductorError:
            return {"request_id": request_id, "epoch": None, "state": None, "no_planner": False}

    def allow_cloud_facts(self, request_id: str) -> dict[str, Any]:
        """Facts for the recovery action, including the live scoped permission ledger.

        The recovery button is a destructive permission transition: its envelope must
        become stale when either the request choice or any repository revoke changes.
        Keep the event ids in the facts rather than relying on the displayed card's
        state, which can remain ``FAILED``/``PLAN_READY`` across a permission change.
        """
        try:
            record = self._sync(self._load(request_id))
            view = self._view(record)
            project = record.get("new_project")
            db = self._controller_provider().db
            granted = None if project else (record.get("repository_id") in CloudAccess(db).granted_ids())
            members = list(record.get("group", {}).get("members") or [])
            # Bind the precondition to the latest request-scoped receipt and to the
            # newest repository ledger event for every reviewed group member.  A
            # later request revoke or repository revoke therefore rejects an old
            # confirmation before it can append a fresh ALLOW receipt.
            request_rows = db.query("SELECT event_id,repository_id,choice,repository_event,group_json FROM request_cloud_events WHERE request_id=? ORDER BY event_id DESC LIMIT 1", (request_id,))
            latest_request = None
            if request_rows:
                row = request_rows[0]
                latest_request = {"event_id": int(row["event_id"]), "repository_id": str(row["repository_id"]),
                                  "choice": str(row["choice"]), "repository_event": int(row["repository_event"] or 0)}
                if row["group_json"] is not None:
                    stored = json.loads(row["group_json"])
                    latest_request["group"] = {key: stored[key] for key in ("group_id", "created_event", "members")}
            scope_members = sorted({str(item) for item in members})
            if latest_request and latest_request.get("group"):
                scope_members = sorted(set(scope_members) | set(latest_request["group"]["members"]))
            # A single-repository request has no group members, but its named
            # (or prospective) target still has a repository-cloud ledger whose
            # later revoke must stale the recovery envelope.
            single_target = project and f"local/{project}" or record.get("repository_id")
            if single_target:
                scope_members = sorted(set(scope_members) | {str(single_target)})
            repository_events = {member: int(db.query("SELECT COALESCE(MAX(event_id),0) AS event_id FROM repository_cloud_events WHERE repository_id=?", (member,))[0]["event_id"]) for member in scope_members}
            current_group = None
            group_id = record.get("group", {}).get("group_id") if record.get("group") else None
            if group_id:
                try:
                    current_group = Groups(db).snapshot(str(group_id))
                except Exception:  # noqa: BLE001 - stale/unreadable group is represented in facts
                    current_group = None
            return {"request_id": request_id, "state": view["state"], "project": project or record.get("repository_id"), "new_project": bool(project),
                    **({"group_members": members} if members else {}),
                    "scoped_cloud": {"request": latest_request, "repository_events": repository_events,
                                     **({"reviewed_group": record.get("group"), "current_group": current_group} if group_id else {})},
                    "granted": granted, "cloud_state": CloudAccess(db).settings.current().state, "plan_digest": (view.get("plan") or {}).get("plan_digest")}
        except ConductorError:
            return {"request_id": request_id, "state": None, "project": None, "new_project": None, "granted": None, "cloud_state": None, "plan_digest": None}

    def _latest_cloud_event(self, request_id: str) -> dict[str, Any]:
        """The newest cloud receipt of one request (``{}`` when it has none or it cannot be read)."""
        try:
            rows = self._controller_provider().db.query("SELECT event_id,choice FROM request_cloud_events WHERE request_id=? ORDER BY event_id DESC LIMIT 1", (request_id,))
        except Exception:  # noqa: BLE001 - an unreadable ledger offers nothing
            return {}
        return {"event_id": int(rows[0]["event_id"]), "choice": str(rows[0]["choice"])} if rows else {}

    def revoke_cloud_facts(self, request_id: str) -> dict[str, Any]:
        """What a "Stop cloud use for this request" decision is bound to: the request's newest cloud receipt, so a later allow, revoke or new choice makes an old click stale."""
        return {"request_id": request_id, "receipt": self._latest_cloud_event(request_id)}

    def revoke_cloud(self, principal_id: str, is_local: bool, request_id: str, *, human: bool = False) -> dict[str, Any]:
        """Stop every later cloud call of one request (A-5).  Calls already made and their evidence stay; nothing renews the permission except a person's explicit
        "Allow cloud access and plan again".  Needs the edit level on the request's project (and, for a group, on every member; the ledger judges that again)."""
        with self._lock:
            record = self._load(request_id)
            self._owned(record, principal_id, is_local, human)
            newest = self._latest_cloud_event(request_id).get("choice")
            if newest == "REVOKED":      # (F5: stopping what is already stopped is a success that changes nothing, so a retry or a second click is harmless)
                return {"request_id": request_id, "cloud_revoked": True, "already_stopped": True, "message": "Cloud use was already stopped for this request, so nothing was changed."}
            if newest != "ALLOW":
                raise ConductorError("Cloud use is not allowed for this request (it was kept local), so there is nothing to stop and nothing was changed.")
            try:
                CloudAccess(self._controller_provider().db).revoke_request(request_id, actor=principal_id, is_local=is_local, human=human)
            except ConductorError as exc:
                raise ConductorError(f"{exc} Nothing was changed. Ask an administrator, or someone with edit access to the project.") from exc
        return {"request_id": request_id, "cloud_revoked": True, "message": "Cloud use is stopped for this request. Calls already made stay on record; later planning and review use the local route, or a person."}

    # ---- clearing finished requests (D-032): hidden from the list, never deleted
    def clear(self, principal_id: str, is_local: bool, request_id: str, *, human: bool = False) -> dict[str, Any]:
        """Hide one finished request from "Your requests".  The request file, its answer and every audit row stay; Restore brings it back."""
        with self._lock:
            record = self._load(request_id)
            self._owned(record, principal_id, is_local, human)
            if record.get("cleared_at"):
                return {"request_id": request_id, "cleared": True, "already_cleared": True, "message": "This request was already cleared. Use Show cleared to see it."}
            record = self._sync(record)
            view = self._view(record)
            if not view["finished"]:
                raise ConductorError("This request is still in progress, so it was not cleared. Cancel it first (its Cancel button, or cancel its tasks), then clear it.")
            record.update(cleared_at=_iso(self._clock()), cleared_by=principal_id)
            self._save(record)
        self._audit("REQUEST_CLEARED", request_id, "a finished request was cleared from the list; nothing was deleted", acting=principal_id, asker=str(record["principal_id"]), state=view["state"])
        return {"request_id": request_id, "cleared": True, "already_cleared": False,
                "message": "Cleared. It is hidden from Your requests, and nothing was deleted. Use Show cleared to bring it back."}

    def clear_finished(self, principal_id: str, is_local: bool, *, human: bool = False) -> dict[str, Any]:
        """Clear every finished request this caller may act on, newest first, up to ``MAX_CLEAR_BATCH``.  Requests in progress are left alone."""
        cleared: list[str] = []
        with self._lock:
            for item in self._finished_records(principal_id, is_local, human):
                record, state = item
                record.update(cleared_at=_iso(self._clock()), cleared_by=principal_id)
                self._save(record)
                cleared.append(record["request_id"])
                self._audit("REQUEST_CLEARED", record["request_id"], "a finished request was cleared from the list; nothing was deleted", acting=principal_id,
                            asker=str(record["principal_id"]), state=state, batch=True)
        return {"cleared": cleared, "count": len(cleared),
                "message": (f"Cleared {len(cleared)} finished request(s). They are hidden from Your requests, and nothing was deleted. Use Show cleared to bring them back."
                            if cleared else "There were no finished requests to clear.")}

    def restore(self, principal_id: str, is_local: bool, request_id: str, *, human: bool = False) -> dict[str, Any]:
        """Bring a cleared request back into "Your requests"."""
        with self._lock:
            record = self._load(request_id)
            self._owned(record, principal_id, is_local, human)
            if not record.get("cleared_at"):
                return {"request_id": request_id, "cleared": False, "already_restored": True, "message": "This request is not cleared, so nothing changed."}
            record.update(cleared_at=None, cleared_by=None, restored_at=_iso(self._clock()), restored_by=principal_id)
            self._save(record)
        self._audit("REQUEST_RESTORED", request_id, "a cleared request was brought back into the list", acting=principal_id, asker=str(record["principal_id"]))
        return {"request_id": request_id, "cleared": False, "already_restored": False, "message": "Restored. It is back in Your requests."}

    def _finished_records(self, principal_id: str | None, is_local: bool, human: bool) -> list[tuple[dict[str, Any], str]]:
        """Finished, not-yet-cleared requests (with their state), newest first, bounded.  With a ``principal_id`` only those it may act on."""
        found: list[tuple[dict[str, Any], str]] = []
        viewer = None if principal_id is None else self.authority().viewer(principal_id, is_local=is_local, is_human=human)
        for record in self._all():
            if record.get("cleared_at"):
                continue
            if viewer is not None and not viewer.can(plans.project_of(record), str(record["principal_id"]), "edit"):
                continue
            try:
                synced = self._sync(record)
                view = self._view(synced)
            except ConductorError:
                continue
            if view["finished"]:
                found.append((synced, view["state"]))
                if len(found) >= MAX_CLEAR_BATCH:
                    break
        return found

    def clear_facts(self, request_id: str) -> dict[str, Any]:
        """The state a Clear is bound to: the request's state, whether it is finished, and whether it is already cleared."""
        try:
            view = self._view(self._sync(self._load(request_id)))
        except ConductorError:
            return {"request_id": request_id, "state": None, "finished": None, "cleared": None}
        return {"request_id": request_id, "state": view["state"], "finished": view["finished"], "cleared": view["cleared"]}

    def restore_facts(self, request_id: str) -> dict[str, Any]:
        try:
            return {"request_id": request_id, "cleared": bool(self._load(request_id).get("cleared_at"))}
        except ConductorError:
            return {"request_id": request_id, "cleared": None}

    def clear_finished_facts(self, principal_id: str | None = None, is_local: bool = True, human: bool = True) -> dict[str, Any]:
        """The set "Clear all finished" is bound to: exactly which requests it would clear for this caller.  If one changes, the decision is refused as stale.

        A caller sees only the requests it may edit, so the digest (and what it shows) never names someone else's request."""
        ids = sorted(record["request_id"] for record, _state in self._finished_records(principal_id, is_local, human))
        return {"scope": "all finished requests", "count": len(ids), "request_ids": ids}

    # ---- steering: "Add direction" on work that is not finished (Stage 17c, D-036)
    def _effective_tasks(self, record: Mapping[str, Any], view: Mapping[str, Any]) -> list[dict[str, Any]]:
        """The tasks that really exist for steering: the confirmed plan's, or, while a corrected plan is being made or waits to be confirmed, the earlier plan's (they are still running)."""
        if view.get("tasks"):
            return list(view["tasks"])
        previous = record.get("previous")
        if isinstance(previous, dict) and previous.get("objective_plan_id"):
            return self._tasks({"objective_plan_id": previous["objective_plan_id"], "set_id": record.get("set_id")}, self._clock())
        return []

    def direct(self, principal_id: str, is_local: bool, request_id: str, note: str, *, interrupt: bool = False, document_ids: list[str] | None = None,
               send_anyway: list[str] | None = None, human: bool = False, attempt_id: str | None = None, approved_task: str | None = None) -> dict[str, Any]:
        """Record a person's direction (and any new documents) and decide what to do with it.

        With ``interrupt`` the person chose to stop the running step: that is carried out now.  Otherwise the planner decides (on its own thread, so the call returns at once)
        between the next step, an interruption and a corrected plan; with no planner available the direction applies at the next step.  An interruption stops the running attempt
        (its working copy and partial result are kept) and starts a new attempt of the same task with the direction, like "Retry with directions"; only a corrected plan needs the
        person to confirm it.  Nothing here approves anything or widens what a task may change.

        ``attempt_id`` (FC-22.3, D-064) names the execution instance the person aimed the direction at (Steer on the Agent Map).  It must be the current attempt of a task of this request,
        judged inside the transaction before anything is recorded; a task that has moved on refuses the whole direction (``AttemptMoved``) and nothing is recorded.  The direction itself
        still applies to the request, as ever (every step that starts from now on is given it); only the interruption, whether the person asked for it or the planner decides it, is limited
        to the task of that attempt.  Without ``attempt_id`` nothing differs.

        ``approved_task`` (FC-33.2) says the direction travels with a person's approval of that step ("Approve with direction"): the thread message of the direction is written in the same transaction as
        the direction itself and reads "Approved with direction: ...", so the thread shows one message for the one act (the projector's own message for the direction is the same message, skipped)."""
        text = steering.clean_note(note)
        with self._lock:
            record = self._sync(self._load(request_id))
            self._owned(record, principal_id, is_local, human)
            view = self._view(record)
            if record.get("kind") != WORK:
                raise ConductorError("Directions are for work that has been planned. This request is not work, so nothing was recorded. Plan it as work first, or ask again.")
            clarification = (isinstance(record.get("questions"), list) and bool(record.get("questions"))
                             and (record.get("state") in _CLARIFICATION_STATES or record.get("state") == CONFIRMED))
            if (view["finished"] and not clarification) or (view["state"] not in _STEERABLE and not clarification) or record.get("cleared_at"):
                raise ConductorError("This request has finished (or has not been planned yet), so there is no running work to steer. Nothing was recorded. "
                                     "Describe what you want as a new request.")
            aimed_task: str | None = None
            if attempt_id is not None:
                with self._controller_provider().db.transaction(immediate=False) as connection:
                    aimed_task = attempt_binding.task_of_attempt(connection, attempt_id)
                    if aimed_task is None:
                        raise attempt_binding.AttemptMoved(attempt_binding.moved_words(attempt_id, None))
                    if aimed_task not in {str(task["task_id"]) for task in self._effective_tasks(record, view)}:
                        raise ConductorError("That step does not belong to this request, so the direction was not recorded. Open the request that owns the step and steer it from there.")
                    attempt_binding.check(connection, aimed_task, attempt_id)
            # FC-33.4 (D2): the same words, from the same person, for a clarification whose earlier answer was recorded but could not be submitted are that same answer again: it is submitted now, and
            # no second direction is added (the ledger keeps the first one, with the reason it recorded then).
            resumed = None
            if not document_ids and not interrupt and attempt_id is None and approved_task is None:
                resumed = self._undecided_own_direction(request_id, principal_id, text, RESUME_DIRECTION.get())
                if resumed is None and clarification:
                    resumed = self._unsubmitted_clarification_answer(request_id, principal_id, text)
            if resumed is None and len(self.directions.for_request(request_id)) >= steering.MAX_DIRECTIONS_PER_REQUEST:   # judged before anything is attached, so a refused direction leaves no file behind
                raise ConductorError(f"This request already has {steering.MAX_DIRECTIONS_PER_REQUEST} directions, which is the limit. Nothing was recorded. Describe the remaining work as a new request.")
            ids = [] if resumed is not None else list(document_ids or [])
            if ids:
                self.documents.check_attachable(principal_id, ids, send_anyway or ())
            direction_id = str(resumed["direction_id"]) if resumed is not None else self.directions.new_id()
            if ids:
                self.documents.attach(principal_id, request_id, ids, send_anyway=send_anyway or (), direction_id=direction_id)
            try:
                row = resumed if resumed is not None else self.directions.add(request_id, principal_id, text, bool(interrupt), direction_id=direction_id,
                                                                              within=None if approved_task is None else self._approval_message(request_id, direction_id, approved_task, principal_id, text))
            except BaseException:
                if ids:
                    with contextlib.suppress(Exception):
                        self.documents.remove_for_request(request_id, "the direction could not be recorded, so its files were not kept")
                raise
            self._link_plan(record)
            if aimed_task is not None:
                self._direction_scope[direction_id] = (aimed_task, str(attempt_id))
            replacement = isinstance(record.get("previous"), dict)   # a corrected plan is already being made or waits to be confirmed: it is never discarded silently
            if clarification:
                outcome = self._answer_clarification(record, row, principal_id, is_local, human, view=view)
            elif view["state"] in {PLANNING, PLAN_READY} and not replacement:
                outcome = self._apply_direction(record, row, "replan", "controller", "The plan is not confirmed yet, so nothing is running; the direction is given to a new plan.",
                                                principal_id, is_local, human, view=view)
            elif PLAN_ANSWER.get() and replacement and view["state"] in {PLANNING, PLAN_READY} and not interrupt:
                outcome = self._apply_direction(record, row, "replan", "controller", "The person answered the corrected plan with their own words, so a new corrected plan is made with them.",
                                                principal_id, is_local, human, view=view)
            elif interrupt:
                outcome = self._apply_direction(record, row, "interrupt", "person", steering.PERSON_INTERRUPT_REASON, principal_id, is_local, human, view=view)
            elif not replacement and record.get("state") == CONFIRMED and self._only_stopped(self._effective_tasks(record, view)):
                # Nothing is running because a step has stopped: the direction acts on that step now, so the controller decides (no planner is asked) and it is never parked (D-039).
                outcome = self._apply_direction(record, row, "next_step", "controller", "nothing is running because a step has stopped", principal_id, is_local, human, view=view)
            else:
                self._deciding.add(direction_id)
                self._start(lambda: self._decide_direction(request_id, direction_id, principal_id, is_local, human))
                outcome = {"decision": None, "decided_by": None, "reason": None,
                           "message": "The direction is recorded. The planner is deciding whether it waits for the next step, needs the running step stopped and started again, or needs a "
                                      "corrected plan. Every step that starts from now on is given it either way."}
        return {"request_id": request_id, "direction_id": direction_id, "sequence": int(row["sequence"]), **outcome}

    def _undecided_own_direction(self, request_id: str, principal_id: str, text: str, direction_id: str | None) -> dict[str, Any] | None:
        """FC-33.4 (R7): the direction ``direction_id`` of an earlier try of the same answer, when it is safe to carry it out now instead of adding a second one: it belongs to this request, was sent by this
        person with exactly these words, has no decision yet, and nothing is deciding it right now."""
        if not direction_id or direction_id in self._deciding:
            return None
        try:
            row = self.directions.get(direction_id)
        except ConductorError:
            return None
        if row["request_id"] == request_id and row["principal_id"] == principal_id and row["note"] == text and row["decision"] is None:
            return row
        return None

    def _unsubmitted_clarification_answer(self, request_id: str, principal_id: str, text: str) -> dict[str, Any] | None:
        """FC-33.4 (D2): the newest direction of this request that is exactly this person's ``text`` and ended as "recorded, but the clarification could not be submitted" (``CLARIFICATION_UNSUBMITTED``),
        or ``None``.  Only that failure marker qualifies: a direction that was applied, or decided any other way, is never reused."""
        for row in reversed(self.directions.for_request(request_id)):
            if (row["principal_id"] == principal_id and row["note"] == text and row["decision"] == "next_step" and row["decided_by"] == "controller"
                    and row["reason"] == " ".join(CLARIFICATION_UNSUBMITTED.split())):
                return row
        return None

    def _approval_message(self, request_id: str, direction_id: str, task_id: str, principal_id: str, text: str) -> Callable[[Any], None]:
        """The writer of the thread message "Approved with direction: ..." (FC-33.2), run inside the transaction that records the direction.  Its source is the direction's own, so the projector's later
        pass finds the message there and writes nothing more; a request not placed in a work project yet writes nothing here and the projector's plain message for the direction stands."""
        from . import project_messages as pm

        def write(connection: Any) -> None:
            row = connection.execute("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,)).fetchone()
            if row is None:
                return
            pm.append(connection, str(row[0]), "operator", f"person:{pm.member_of(self._controller_provider().db, principal_id, connection)}",
                      pm.WORDING["approved_with_direction"].format(direction=pm.redact_text(text)), f"direction:{direction_id}",
                      refs={"request": request_id, "direction": direction_id, "task": task_id})
        return write

    def request_of_task(self, task_id: str) -> str | None:
        """The Work request whose confirmed plan holds this task (``None`` for a task no request made, such as one added from the command line)."""
        db = self._controller_provider().db
        rows = db.query("SELECT l.request_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id WHERE pn.task_id=? ORDER BY l.linked_at DESC LIMIT 1", (task_id,))
        if rows:
            return str(rows[0][0])
        rows = db.query("SELECT p.request_id FROM plan_nodes pn JOIN work_project_plans p ON p.plan_id=pn.plan_id WHERE pn.task_id=? LIMIT 1", (task_id,))
        return str(rows[0][0]) if rows else None

    def approval_direction_route(self, request_id: str, approving: set[str]) -> dict[str, Any]:
        """Where the words of an "Approve with direction" go (FC-33.2): ``steer`` (a direction to the request, which has steps left that will run), or ``queue`` (the request has nothing left, so the words
        become the work project's next instruction).  ``approving`` holds the steps being approved now; they are not "left".  Read only; the answer is judged again when the direction is sent."""
        record = self._sync(self._load(request_id))
        view = self._view(record)
        tasks = self._effective_tasks(record, view)
        left = [task for task in tasks if str(task["task_id"]) not in approving and str(task["state"]) not in _ENDED]
        steerable = (record.get("kind") == WORK and view["state"] in _STEERABLE and not view["finished"] and not record.get("cleared_at"))
        rows = self._controller_provider().db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))
        return {"request_id": request_id, "work_project_id": str(rows[0][0]) if rows else None, "route": "steer" if left and steerable else "queue", "steps_left": len(left)}

    def work_left(self, connection: Any, request_id: str, approving: set[str]) -> bool:
        """Whether the request has a step, other than those being approved, that has not ended - read inside the caller's transaction (FC-33.2), so a decision and the destination of its words agree."""
        rows = connection.execute("SELECT t.task_id,t.state FROM tasks t JOIN plan_nodes pn ON pn.task_id=t.task_id JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id WHERE l.request_id=?",
                                  (request_id,)).fetchall()
        return any(str(row[0]) not in approving and str(row[1]) not in _ENDED for row in rows)

    def _answer_clarification(self, record: dict[str, Any], row: Mapping[str, Any], principal_id: str, is_local: bool, human: bool,
                              *, view: Mapping[str, Any]) -> dict[str, Any]:
        """Turn a bounded direction into the answer to a persisted planner clarification.

        The direction ledger is the durable, audited input.  A fresh plan is made from the
        original request and the answer, while the old failed or replacement plan remains
        evidence and earlier unfinished tasks stay intact until a replacement is confirmed.
        """
        questions = [str(item) for item in (record.get("questions") or []) if str(item).strip()][:8]
        answer = str(row["note"]).strip()
        prior_lines = steering.feedback_lines(self.directions.for_request(str(record["request_id"])), new=row)
        # The planner's questions are its own words (untrusted).  A line of a question that begins with one of the two markers below is escaped, so a question cannot forge the
        # line that opens the real answer; everything else in a question is kept as it was (FC-29 C-2).
        answered = [f"Question {index}: {_escape_clarification_markers(question)}" for index, question in enumerate(questions, 1)]
        # Keep the complete round in its own structured planner field.  Feedback
        # is intentionally bounded and may be truncated by WorkPlans; answers
        # must remain lossless so long responses and all eight questions survive.
        clarification_context = "Planner clarification questions:\n" + "\n".join(answered) + "\nPlanner clarification answer:\n" + answer
        lines = list(prior_lines)
        replacement_answer = record.get("state") == CONFIRMED and bool(record.get("clarification_task_id"))
        try:
            # A clarification plan has already ended.  Leave that plan's immutable
            # question/evidence record intact while the request gets a new plan id.
            if replacement_answer:
                tasks = self._effective_tasks(record, view)
                anchor = str(record["clarification_task_id"])
                if not any(str(task["task_id"]) == anchor and str(task.get("state")) not in _ENDED for task in tasks):
                    raise ConductorError("The earlier work has finished, so this clarification cannot be applied. Ask again if the work still needs changing.")
                self.replan(str(record["request_id"]), principal_id, is_local, anchor, lines, actor="clarification", automatic=False, human=human,
                            clarification_context=clarification_context)
            else:
                record.update(epoch=int(record.get("epoch") or 0) + 1, discarded_plan_id=None, undiscarded_plan_id=None, plan_id=None, answer=None, reason=None, questions=None)
                with self._starting(record):
                    self._set(record, PLANNING)
                    if record.get("group"):
                        self._begin_group_work(record, str(record["principal_id"]), source="operator", feedback=lines, clarification_context=clarification_context,
                                               actor=(principal_id, bool(is_local), bool(human)))
                    else:
                        project = record.get("new_project")
                        self._place_work(record, str(record["principal_id"]), None if project else record.get("repository_id"), project,
                                         source="operator", person_chose=self._person_named(record),
                                         feedback=lines, clarification_context=clarification_context, actor=(principal_id, bool(is_local), bool(human)))
        except PlanningNotStarted:
            raise      # (FC-33.4a: the request was stopped and the direction says it was not used; there is no clarification left to resubmit)
        except ConductorError:
            # The direction was durably recorded before planning started.  Do not leave
            # it looking as though a planner is still deciding when the synchronous
            # replan could not even be submitted.
            with contextlib.suppress(Exception):
                self.directions.decide(str(row["direction_id"]), "next_step", "controller", CLARIFICATION_UNSUBMITTED)
            raise
        self.directions.decide(str(row["direction_id"]), "replan", "person", "The planner clarification was answered and the request was submitted for planning.")
        self._audit("REQUEST_CLARIFICATION_ANSWERED", str(record["request_id"]),
                    "a person answered the planner's clarification and the request was planned again",
                    acting=principal_id, asker=str(record["principal_id"]), direction_id=str(row["direction_id"]))
        return {"decision": "replan", "decided_by": "person", "reason": "The planner clarification was answered; a new plan is being prepared.",
                "message": "Your answer is recorded. The planner is preparing a new plan; nothing starts until you confirm it."}

    def direction_facts(self, request_id: str, attempt_id: str | None = None) -> dict[str, Any]:
        """The state "Add direction" is bound to: the request's state and how many directions it already has (never their text).

        FC-22.3 (D-064): it also binds the running steps of the request with their current attempt ids (a digest read while one attempt ran is refused once another starts), and the
        ``attempt_id`` the person aimed at, when there is one."""
        try:
            record = self._sync(self._load(request_id))
            view = self._view(record)
            running: dict[str, str | None] = {}
            with self._controller_provider().db.transaction(immediate=False) as connection:
                for task in self._effective_tasks(record, view):
                    if task["state"] in _RUNNING:
                        running[str(task["task_id"])] = attempt_binding.current_attempt_id(connection, str(task["task_id"]))
            facts = {"request_id": request_id, "state": view["state"], "kind": record.get("kind"), "directions": len(view["directions"]),
                     "plan_digest": (view.get("plan") or {}).get("plan_digest"), "running_attempts": running,
                     "questions": list(record.get("questions") or []) if record.get("state") in (*_CLARIFICATION_STATES, CONFIRMED) else []}
            if attempt_id is not None:
                facts["attempt_id"] = attempt_id
            return facts
        except ConductorError:
            return {"request_id": request_id, "state": None, "kind": None, "directions": None, "plan_digest": None}

    def agent_questions(self, request_id: str, principal_id: str, is_local: bool, human: bool, *, connection: Any | None = None,
                       authorize: bool = True) -> list[dict[str, Any]]:
        """Pending live-agent questions for a request, after fresh edit authorization and task binding."""
        with self._lock:
            record = self._sync(self._load(request_id))
            if authorize:
                self._owned(record, principal_id, is_local, human)
            view = self._view(record)
            task_ids = [str(task["task_id"]) for task in self._effective_tasks(record, view)]
        store = RuntimeQuestions(self._controller_provider().db)
        return store.pending_snapshot(connection, task_ids) if connection is not None else store.pending(task_ids)

    def answer_agent_question(self, request_id: str, principal_id: str, is_local: bool, human: bool,
                              question_id: str, answer: str, task_id: str) -> dict[str, Any]:
        """Answer one live-agent question only while it belongs to this request's current tasks.  The answer is relayed to the agent and its provider, so one that looks like a secret is refused (FC-29 B-2)."""
        if looks_secret(answer):
            raise ConductorError("Your answer looks like it contains a password, key or token, so it was not sent to the agent and nothing was stored. Take the secret out and describe it in words instead, then send the answer again.")
        with self._lock:
            record = self._sync(self._load(request_id))
            self._owned(record, principal_id, is_local, human)
            view = self._view(record)
            task_ids = {str(task["task_id"]) for task in self._effective_tasks(record, view)}
            if task_id not in task_ids:
                raise ConductorError("That agent step does not belong to this Work request.")
        return RuntimeQuestions(self._controller_provider().db).reply(question_id, answer, actor=principal_id, task_id=task_id)

    # ---- the planner's decision (D-036): the planner route, with the cloud boundary planning has, a hard time limit, and the local answer model as the last resort
    @staticmethod
    def _within(seconds: float, call: Callable[[], Any]) -> Any:
        box: dict[str, Any] = {}

        def run() -> None:
            try:
                box["value"] = call()
            except BaseException as exc:  # noqa: BLE001 - handed to the caller
                box["error"] = exc
        thread = threading.Thread(target=run, name="forgecommand-steer", daemon=True)
        thread.start()
        thread.join(seconds)
        if thread.is_alive():
            raise TimeoutError("the planner did not answer in time")
        if "error" in box:
            raise box["error"]
        return box["value"]

    def _ask_planner(self, record: Mapping[str, Any], row: Mapping[str, Any], tasks: list[dict[str, Any]], handle: CallHandle) -> tuple[str, str, str, str | None]:
        """(apply, decided_by, reason, route).  The planner route is asked first (cloud only if the project's cloud decision allows it, read fresh before the call; the question is
        redacted whenever the cloud route could carry it).  If no planner could be asked, the local answer-role model is.  Anything that cannot be used is the next step."""
        payload = {"request_excerpt": str(record["text"])[:2_000], "direction": str(row["note"])[:4_000],
                   "steps": [{"title": str(task["title"])[:80], "state": str(task["state"])} for task in tasks[:12]],
                   "earlier_directions": max(int(row["sequence"]) - 1, 0)}
        runner = self._run_service_provider()
        ask = getattr(runner, "steer", None)
        planner_failure: BaseException | None = None
        if callable(ask):
            try:
                reply, route = ask(payload, repository_id=record.get("repository_id"), request_id=str(record["request_id"]), timeout_seconds=int(STEER_TIMEOUT_SECONDS * 0.8),
                                   **({"repositories": list(record["group"]["members"])} if record.get("group") else {}))
            except StructuredAgentError as exc:
                planner_failure = exc   # no planner could be asked or none answered: the local answer-role model is the last resort (its reason says why the planner failed)
            else:
                apply, why, usable = steering.parse_decision(reply)
                return (apply, "planner", why, route) if usable else ("next_step", "controller", steering.UNUSABLE_REASON, route)
        try:
            apply, why, usable, _endpoint = self._model.steer(str(record["text"]), str(row["note"]), [{"title": task["title"], "state": task["state"]} for task in tasks], handle,
                                                               repository_id=record.get("repository_id"), request_id=str(record["request_id"]))
        except (ModelUnavailable, ModelCancelled, ConductorError, AttributeError):
            return "next_step", "controller", steering.no_planner_reason(planner_failure), None
        return (apply, "planner", why, "local answer model") if usable else ("next_step", "controller", steering.UNUSABLE_REASON, "local answer model")

    def _decide_direction(self, request_id: str, direction_id: str, principal_id: str, is_local: bool, human: bool) -> None:
        """On its own thread: ask the planner, then carry the answer out under the controller's execution lock.  Any failure applies the direction at the next step."""
        decision, decided_by, reason, route = "next_step", "controller", steering.NO_PLANNER_REASON, None
        handle = CallHandle()
        try:
            record = self._load(request_id)
            row = self.directions.get(direction_id)
            try:
                tasks = self._effective_tasks(record, self._view(record))
                decision, decided_by, reason, route = self._within(STEER_TIMEOUT_SECONDS, lambda: self._ask_planner(record, row, tasks, handle))
            except TimeoutError:
                handle.cancel()
                decision, decided_by, reason, route = "next_step", "controller", steering.TIMEOUT_REASON, None
            except Exception:  # noqa: BLE001 - a planner that fails in any way never interrupts anything
                LOG.warning("request %s: the planner could not decide direction %s", request_id, direction_id)
                decision, decided_by, reason, route = "next_step", "controller", steering.NO_PLANNER_REASON, None
            with self._execution():
                with self._lock:
                    record = self._sync(self._load(request_id))
                    row = self.directions.get(direction_id)
                    if row["decision"] is None:
                        self._apply_direction(record, row, decision, decided_by, reason, principal_id, is_local, human, view=self._view(record), route=route)
        except PlanningNotStarted:
            with contextlib.suppress(Exception):      # (FC-33.4a: the request was stopped; the direction was not used, which is not "applies at the next step")
                self.directions.decide(direction_id, "next_step", "controller", DIRECTION_NOT_USED_REASON)
        except Exception:  # noqa: BLE001 - nothing may escape a worker thread unrecorded: the direction still applies at the next step
            LOG.exception("request %s: deciding direction %s failed unexpectedly", request_id, direction_id)
            with contextlib.suppress(Exception):
                self.directions.decide(direction_id, "next_step", "controller", steering.NO_PLANNER_REASON)
        finally:
            self._deciding.discard(direction_id)
            self._direction_scope.pop(direction_id, None)

    def _apply_direction(self, record: dict[str, Any], row: Mapping[str, Any], decision: str, decided_by: str, reason: str, principal_id: str, is_local: bool, human: bool,
                         *, view: dict[str, Any], route: str | None = None) -> dict[str, Any]:
        """Carry a direction's decision out (the request lock is held) and record it.

        ``interrupt`` stops each running attempt exactly as a cancellation stops it (the working copy and partial result are kept) but leaves the task retryable, and starts a new
        attempt of the same task: the plan is unchanged and the person asked for the direction, so nothing needs confirming.  ``replan`` prepares a corrected plan through the existing
        re-plan path, which waits for the person.  Access is checked again here, because a planner's answer can arrive after a person's access changed."""
        request_id = str(record["request_id"])
        controller = self._controller_provider()
        stopped: list[str] = []
        restarted: list[str] = []
        tasks = self._effective_tasks(record, view)
        replacement = isinstance(record.get("previous"), dict)
        message: str | None = None
        if decision in {"interrupt", "replan"}:
            try:
                self._owned(record, principal_id, is_local, human)
            except ConductorError:
                decision, decided_by, reason = "next_step", "controller", "Your access to this request changed before the direction could be carried out, so nothing was stopped; it applies at the next step."
        if view["state"] in {PLANNING, PLAN_READY} and not replacement:
            if decision != "next_step":
                decision = "replan"
                if not self._replan_before_confirm(record, steering.feedback_lines(self.directions.for_request(request_id), new=row), principal_id, is_local, human):
                    decision, decided_by, reason = "next_step", "controller", "A new plan could not be started for this direction, so it applies when the plan is made. Describe the work again if it does not."
        elif replacement and view["state"] in {PLANNING, PLAN_READY} and decision == "replan" and PLAN_ANSWER.get():
            failed = self._replan_replacement(record, row, principal_id, is_local, human)
            if failed is None:
                reason = "The corrected plan was replaced by a new one prepared with your words. Nothing starts until you confirm it."
            else:
                decision, decided_by = "next_step", "controller"
                reason = (f"A new corrected plan could not be prepared ({failed}). The plan you were asked about is still waiting: confirm it, discard it or plan again.")
        else:
            scope = self._direction_scope.get(str(row["direction_id"]))      # FC-22.3: a direction aimed at one attempt interrupts that step only, and only while that attempt is the current one
            running = [task for task in tasks if task["state"] in _RUNNING and (scope is None or str(task["task_id"]) == scope[0])]
            halted = [] if replacement or record.get("state") != CONFIRMED or decision == "replan" else self._only_stopped(tasks)
            if decision == "replan" and (replacement or record.get("state") != CONFIRMED):
                decision, decided_by, reason = "next_step", "controller", "A corrected plan is already being made for this request, so the direction applies at the next step, including the steps of that plan."
            if halted:
                # Nothing is running because a step has stopped (a person's interruption with nothing to interrupt, the planner's answer arriving after the running step stopped, or no
                # planner needed at all): the direction acts on the stopped step, never silently parked (D-039).
                decision, reason, restarted, message = self._direct_stopped(record, row, halted, principal_id, is_local, human)
                decided_by = "controller"
            elif decision == "interrupt" and not running:
                decision, decided_by, reason = "next_step", "controller", "No step was running any more, so the direction applies at the next step."
            if halted:
                pass
            elif decision == "interrupt":
                from .intents import ledger_actor      # (intents imports this module; the person whose direction restarts the step is recorded in ledger form, as in _direct_stopped)
                notes: list[str] = []
                waiting: list[str] = []
                for task in running:
                    try:
                        if scope is None:
                            controller.interrupt_task(task["task_id"])
                        else:
                            controller.cancel_task(task["task_id"], interrupt=True, attempt_id=scope[1])
                    except InterruptPending as exc:
                        waiting.append(task["task_id"])      # (the stop is on its way; the restart with this direction is recorded and happens when the machine confirms it)
                        notes.append(_text(exc, 200))
                        continue
                    except ConductorError as exc:
                        notes.append(_text(exc, 160))
                        continue
                    stopped.append(task["task_id"])
                    try:
                        controller.review_task(task["task_id"], "retry", "Started again after a direction from a person", actor=ledger_actor(principal_id))
                        restarted.append(task["task_id"])
                    except ConductorError as exc:
                        notes.append(f"it was stopped but could not be started again ({_text(exc, 160)}); use Retry with directions on the task")
                if not stopped and waiting:
                    reason = f"{reason}. {notes[0]}"
                elif not stopped:
                    decision, decided_by = "next_step", "controller"
                    reason = "The running step could not be stopped safely" + (f" ({notes[0]})" if notes else "") + ", so the direction applies at the next step. Use the task's own Cancel if you still want it stopped."
                elif notes:
                    reason = f"{reason}. {notes[0]}"
            elif decision == "replan":
                anchor = next((task["task_id"] for task in tasks if task["state"] not in _ENDED), None)
                if scope is not None and any(str(task["task_id"]) == scope[0] and task["state"] not in _ENDED for task in tasks):
                    anchor = scope[0]      # FC-22.5: a direction aimed at one step (Steer on the Agent Map) asks for the corrected plan of THAT step, so only that node waits for confirmation, never a sibling
                try:
                    if anchor is None:
                        raise ConductorError("there is no unfinished step to correct")
                    self.replan(request_id, principal_id, is_local, anchor, steering.feedback_lines(self.directions.for_request(request_id), new=row), actor="direction",
                                automatic=False, human=human)
                except ConductorError as exc:
                    decision, decided_by, reason = "next_step", "controller", f"A corrected plan could not be prepared ({_text(exc, 200)}). The direction applies at the next step."
        self._direction_scope.pop(str(row["direction_id"]), None)
        done = self.directions.decide(str(row["direction_id"]), decision, decided_by, reason, route=route, interrupted=len(stopped), restarted=len(restarted))
        return {"decision": done["decision"], "decided_by": done["decided_by"], "reason": done["reason"], "route": done["route"], "interrupted": stopped, "restarted": restarted,
                "message": message or steering.DECISION_WORDS[str(done["decision"])]}

    def _stopped_service(self) -> stopped_work.StoppedWork:
        """The one place a stopped step is retried or re-planned with directions (the same service the Retry-with-directions intent uses); this flow holds the plans it prepares."""
        if self._stopped_cache is None:
            self._stopped_cache = stopped_work.StoppedWork(controller_provider=self._controller_provider, requests_provider=lambda: self, holds_plans=True)
        return self._stopped_cache

    def _only_stopped(self, tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The stopped steps when the work is halted: no step is running and every unfinished step is stopped, or is still queued behind a stopped one and so cannot start.
        An empty list when anything runs, is being checked, or can still start by itself (those keep the usual handling)."""
        live = [task for task in tasks if task["state"] not in _ENDED and task["state"] not in _REVIEW and not task.get("approved")]   # a step waiting for the person's review is settled, not moving
        stopped = [task for task in live if task.get("stopped")]
        if not stopped or any(task["state"] in _RUNNING for task in live):
            return []
        others = [task for task in live if not task.get("stopped")]
        if not others:
            return stopped
        if any(task["state"] not in {"QUEUED", "READY"} for task in others):
            return []
        try:
            rows = self._controller_provider().db.query(
                f"SELECT node_id,dependencies_json FROM plan_nodes WHERE task_id IN ({','.join('?' for _ in others)})", tuple(task["task_id"] for task in others))
            needs = {str(row["node_id"]): {str(item) for item in json.loads(row["dependencies_json"])} for row in rows}
        except (ConductorError, ValueError, TypeError):
            return []
        stuck = {str(task["node_id"]) for task in stopped}
        pending = {str(task["node_id"]) for task in others}
        while pending:
            behind = {node for node in pending if needs.get(node, set()) & stuck}
            if not behind:
                return []
            stuck |= behind
            pending -= behind
        return stopped

    def _direct_stopped(self, record: Mapping[str, Any], row: Mapping[str, Any], stopped: list[dict[str, Any]], principal_id: str, is_local: bool,
                        human: bool) -> tuple[str, str, list[str], str | None]:
        """Act on a direction when nothing runs because steps have stopped.  ``(decision, reason, restarted, message)``.

        A step with attempts left is queued again with the direction (``interrupt``: the person asked, so nothing is confirmed, as for an interruption).  A step that used all its
        attempts gets a corrected plan prepared from the direction (``replan``), which waits for the person to confirm it.  Both go through ``StoppedWork.retry_with_directions``,
        so the attempt limit, the cause checks and the audit record are exactly those of the Retry-with-directions choice.  Otherwise the direction applies at the next step
        and the reason names the stopped step and says what to do."""
        try:
            self._owned(record, principal_id, is_local, human)
        except ConductorError:
            return ("next_step", "Your access to this request changed before the direction could be carried out, so no stopped step was started again; it applies at the next step.", [], None)
        from .intents import ledger_actor
        service, actor = self._stopped_service(), ledger_actor(principal_id)
        note = str(row["note"]).replace("\r", "").strip()
        text = note if len(note) <= stopped_work.MAX_DIRECTIONS else note[:stopped_work.MAX_DIRECTIONS - 3].rstrip() + "..."

        def named(task: Mapping[str, Any], *, start: bool = False) -> str:
            return task_names.in_sentence(task["task_id"], _text(task["title"], 60), start=start)
        usable = [task for task in stopped if task["stopped"]["retry"]["directions"]]
        notes: list[str] = []
        for task in usable:
            if task["stopped"]["retry"]["mode"] != "REPLAN":
                continue
            try:
                service.retry_with_directions(principal_id, is_local, str(task["task_id"]), text, actor=actor, human=human,
                                              more_feedback=steering.feedback_lines(self.directions.for_request(str(record["request_id"])), new=row))
            except ConductorError as exc:
                notes.append(f"{named(task)}: {_text(exc, 200)}")
                continue
            used = int(task["attempts_allowed"] or 0)
            why = (f"{named(task, start=True)} used all {used} of its attempts, so a corrected plan is being prepared with this direction. Nothing starts until you confirm it."
                   if int(task["attempt"] or 0) >= used else
                   f"{named(task, start=True)} had stopped and cannot be tried again as it is, so a corrected plan is being prepared with this direction. Nothing starts until you confirm it.")
            return ("replan", why, [], None)
        restarted: list[str] = []
        for task in usable:
            if task["stopped"]["retry"]["mode"] != "SAME_PLAN":
                continue
            try:
                service.retry_with_directions(principal_id, is_local, str(task["task_id"]), text, actor=actor, human=human)
                restarted.append(str(task["task_id"]))
            except ConductorError as exc:
                notes.append(f"{named(task)}: {_text(exc, 200)}")
        if restarted:
            names = [named(task, start=True) for task in stopped if str(task["task_id"]) in restarted]
            return ("interrupt", (f"{names[0]} had stopped; it was started again with this direction." if len(names) == 1
                                  else f"{len(names)} steps had stopped; they were started again with this direction.") + (f" Not started again: {notes[0]}" if notes else ""), restarted, None)
        first = stopped[0]
        blocked = notes[0] if notes else (first["stopped"]["retry"]["blocked_words"]
                                           or "The controller's records do not say why it stopped, so it will not guess whether to start it again.")
        word = named(first, start=True) + (f" and {len(stopped) - 1} more" if len(stopped) > 1 else "")
        opening = f"{word} has stopped and nothing is running, so the direction could not be used on its own: "
        advice = " The direction is kept and is given to the step if it is tried again. Open the step to choose what happens next."
        why = opening + _text(blocked, steering.MAX_REASON_CHARS - len(opening) - len(advice) - len("[truncated]")) + advice      # (named steps are long: the advice is never what gets cut)
        return ("next_step", why, [], why)

    def _replan_before_confirm(self, record: dict[str, Any], lines: list[str], principal_id: str, is_local: bool, human: bool) -> bool:
        """The plan is not confirmed and no corrected plan exists yet: discard it and plan the same request again with the direction (and the documents now attached) as feedback."""
        try:
            with self._starting(record):      # (the lock first: a busy lock must not leave the reviewed plan discarded for nothing)
                stopped = self._stop(record, principal_id, is_local, human)
                record.update(epoch=int(record.get("epoch") or 0) + 1, **self._plan_stop_facts(record, stopped), plan_id=None, answer=None, reason=None, questions=None)
                self._set(record, PLANNING)
                if record.get("group"):
                    self._begin_group_work(record, str(record["principal_id"]), source="operator", feedback=lines, actor=(principal_id, bool(is_local), bool(human)))
                    return self._load(str(record["request_id"]))["state"] in {PLANNING, PLAN_READY}
                project = record.get("new_project")   # a new project's planned repository id is stored with it; plan it again as the new project only (F-071)
                self._place_work(record, str(record["principal_id"]), None if project else record.get("repository_id"), project, source="operator",
                                 person_chose=self._person_named(record), feedback=lines, actor=(principal_id, bool(is_local), bool(human)))
            return self._load(str(record["request_id"]))["state"] in {PLANNING, PLAN_READY}
        except PlanningNotStarted:
            raise      # (FC-33.4a: told as it is; a refusal below is a plain "could not start", this one stopped the request)
        except ConductorError:
            return False

    def _replan_replacement(self, record: dict[str, Any], row: Mapping[str, Any], principal_id: str, is_local: bool, human: bool) -> str | None:
        """Issue 224: a corrected plan waits to be confirmed and the person answered its question with their own words.  Make a new corrected plan with the words (the request lock is held).

        The new plan is submitted first; only when that worked is the old corrected plan stopped and discarded, so a failure leaves the plan the person was asked about waiting.
        Returns ``None`` when the new plan is in place, else the reason, in plain words, that it could not be made."""
        previous = record.get("previous")
        task_id = previous.get("task_id") if isinstance(previous, dict) else None
        if record.get("set_id") or not task_id:
            return "this request's corrected plan cannot be replaced from here"
        request_id = str(record["request_id"])
        old_plan = record.get("plan_id")
        try:
            with self._starting(record):
                if record.get("repository_id"):
                    self._require_ask(principal_id, is_local, human, str(record["repository_id"]))   # D-042: a corrected plan is new work to be asked for
                submitted = self._plans().submit(str(record["principal_id"]), record["text"], record.get("repository_id"), record["risk"], request_id=request_id,
                                                 feedback=steering.feedback_lines(self.directions.for_request(request_id), new=row),
                                                 replaces={"task_id": task_id, "held": self._is_held(str(task_id))})
                if old_plan:
                    with contextlib.suppress(Exception):
                        self._run_service_provider().cancel_planner(old_plan)
                    with contextlib.suppress(Exception):
                        self._plans().discard(principal_id, is_local, old_plan, human=human)
                record["epoch"] = int(record.get("epoch") or 0) + 1
                self._set(record, PLANNING, plan_id=submitted["plan_id"], objective_plan_id=None, previous=previous, outcome=None, reason=None, questions=None,
                          replan_note=None, new_project=None)
        except ConductorError as exc:
            return _text(exc, 200)
        self._audit("REQUEST_REPLANNED", request_id, "a corrected plan was replaced by a new one made with the person's words", task_id=task_id, automatic=False,
                    acting=principal_id, asker=str(record["principal_id"]), actor_label="decision", plan_id=submitted["plan_id"], replaced_plan_id=old_plan)
        return None

    # ---- links from the plan's own decisions
    def note_confirmed(self, plan_id: str, outcome: Mapping[str, Any], acting: str | None = None, *, person: bool = False) -> None:
        """A plan was confirmed: keep the link to its objective plan so the request can follow the tasks.

        A replacement plan (Stage 16g) also ends the earlier plan's unfinished tasks, which could not run: they are cancelled through the
        existing task cancellation, so their worktrees and any partial result are kept.  ``person`` is true only when a person confirmed through ``work.confirm``; only then can the
        confirmation lift a plan template's high-risk hold on the task the plan continues (ECO-D-257)."""
        record = self._by_plan(plan_id)
        if record is None:
            return
        with self._lock:
            record = self._load(record["request_id"])
            previous = record.get("previous") if isinstance(record.get("previous"), dict) else None
            fields: dict[str, Any] = {"objective_plan_id": outcome.get("objective_plan_id"), "confirmed_at": _iso(self._clock()), "outcome": dict(outcome)}
            if outcome.get("set_id"):
                fields["set_id"] = outcome["set_id"]   # work across a group: the set holds the plans in force
            if previous is not None:
                fields.update(previous=None, replaced=previous, replan_note=None)
            self._set(record, CONFIRMED, **fields)
            self._link_plan(record)
        self._audit("REQUEST_CONFIRMED", record["request_id"], "the plan for the request was confirmed", acting=acting, asker=str(record["principal_id"]),
                    objective_plan_id=outcome.get("objective_plan_id"))
        for more in list(outcome.get("objective_plan_ids") or [])[1:]:   # a set of work across a group has a plan for each member; each finds its request here
            self._audit("REQUEST_CONFIRMED", record["request_id"], "the plan for a repository of the request's group was confirmed", acting=acting, asker=str(record["principal_id"]),
                        objective_plan_id=more, set_id=outcome.get("set_id"))
        if previous is not None:
            self._release_continued(previous, plan_id, acting, person=person)      # FC-22.4 (D-067): the corrected plan continues this task, so its hold goes first; then what remains of it is stopped
            cancelled = self._cancel_replaced(previous, acting, person=person)
            self._audit("REQUEST_REPLAN_CONFIRMED", record["request_id"], "the replacement plan was confirmed and the earlier unfinished tasks were canceled",
                        replaced_plan_id=previous.get("objective_plan_id"), cancelled=cancelled)

    def _link_plan(self, record: Mapping[str, Any]) -> None:
        """Remember which request a confirmed plan belongs to, so its tasks find the request's documents and directions.  Never fails the confirmation."""
        try:
            for plan_id in self._plan_ids(record):
                self.documents.link_plan(str(record["request_id"]), plan_id)
        except Exception:  # noqa: BLE001 - without the link a task simply gets no documents or directions; the confirmed plan stands
            LOG.warning("request %s: its confirmed plan could not be linked to it", record.get("request_id"))

    def _release_continued(self, previous: Mapping[str, Any], plan_id: str, acting: str | None, *, person: bool = False) -> bool:
        """Confirming a corrected plan lifts the hold on the task it continues (FC-22.4, D-067).  The confirmation was a person's ``work.confirm`` (human only, bound to the plan digest,
        and the plan said so), so the release needs no second decision.  It is recorded as the confirming principal, under the confirming intent, with ``released_by: plan_confirmation``.
        A plan template's high-risk hold is lifted too, but only when ``person`` is true and ``release_for_plan`` agrees the actor is a person (ECO-D-257).
        Nothing is appended when the task is not held.  Never fails the confirmation: a failure leaves the hold, which its own Release button lifts."""
        task_id = str(previous.get("task_id") or "")
        if not task_id:
            return False
        try:
            return bool(task_holds.release_for_plan(self._controller_provider(), task_id, plan_id=plan_id, actor=str(acting or "controller"),
                                                  person=person and bool(acting)).get("released"))      # (no acting principal: the system acted, never a person)
        except Exception:  # noqa: BLE001
            LOG.warning("task %s: the hold could not be lifted when its corrected plan was confirmed; its own Release button remains", task_id)
            return False

    def _cancel_replaced(self, previous: Mapping[str, Any], acting: str | None, *, person: bool) -> list[str]:
        """Cancel the earlier plan's tasks that have not finished.  Each uses the existing cancellation (work is preserved); a failure leaves that task for its own button.

        The cancel rows name ``acting``, the principal that confirmed the replacement, in ledger form: a person when ``person`` is true, otherwise a job's automation
        principal.  Without ``acting`` they record the default actor."""
        from .intents import ledger_actor
        who: dict[str, Any] = {} if not acting else {"actor": ledger_actor(acting), "actor_kind": "person" if person else "automation"}
        controller = self._controller_provider()
        cancelled: list[str] = []
        try:
            rows = controller.db.query("SELECT t.task_id,t.state FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id WHERE pn.plan_id=?", (previous.get("objective_plan_id"),))
        except Exception:  # noqa: BLE001 - the replacement is confirmed either way; the old tasks keep their own Cancel buttons
            return cancelled
        for row in rows:
            if str(row["state"]) in _CANCELLABLE:
                try:
                    controller.cancel_task(str(row["task_id"]), **who)
                    cancelled.append(str(row["task_id"]))
                except ConductorError:
                    LOG.warning("task %s of a replaced plan could not be canceled; its own Cancel button remains", row["task_id"])
        return cancelled

    def note_discarded(self, plan_id: str, acting: str | None = None) -> None:
        record = self._by_plan(plan_id)
        if record is None or record.get("state") == CANCELLED:
            return
        with self._lock:
            record = self._load(record["request_id"])
            if isinstance(record.get("previous"), dict):
                self._restore_previous(record, "You discarded the replacement plan. The earlier tasks are unchanged.")
                return
            record["epoch"] = int(record.get("epoch") or 0) + 1
            self._set(record, CANCELLED, reason="The plan was discarded before anything was started.", cancelled_at=_iso(self._clock()))
        self._audit("REQUEST_CANCELLED", record["request_id"], "the plan was discarded, so the request was canceled before any work was started",
                    acting=acting, asker=str(record["principal_id"]), stopped=False)

    def _restore_previous(self, record: dict[str, Any], note: str, *, questions: list[str] | None = None) -> None:
        """A replacement plan did not happen: follow the earlier tasks, retaining planner questions when actionable."""
        previous = record["previous"]
        record["epoch"] = int(record.get("epoch") or 0) + 1
        self._set(record, CONFIRMED, plan_id=previous.get("plan_id"), objective_plan_id=previous.get("objective_plan_id"), previous=None,
                  replan_note=_text(note, 400), reason=None, questions=questions,
                  clarification_task_id=previous.get("task_id") if questions else None)

    # ---- re-planning a confirmed plan that cannot run (Stage 16g)
    def replan(self, request_id: str, principal_id: str, is_local: bool, task_id: str, feedback: list[str], *, actor: str, automatic: bool,
               human: bool = False, clarification_context: str | None = None) -> dict[str, Any]:
        """Ask the planner for a corrected plan for a confirmed request whose plan cannot run, using the original text plus the failure as feedback.

        The request goes back to waiting for a person to confirm a plan (``PLANNING`` then ``PLAN_READY``); the earlier plan's tasks stay as they are
        until the new plan is confirmed, then the unfinished ones are cancelled.  Nothing is started here."""
        controller = self._controller_provider()
        with self._lock:
            record = self._load(request_id)
            self._owned(record, principal_id, is_local, human)
            old_plan = record.get("objective_plan_id")
            if record.get("kind") != WORK or not old_plan or record.get("state") != CONFIRMED:
                raise ConductorError("This request is not waiting on a confirmed plan, so it cannot be re-planned. Open the request on the dashboard and check where it stands.")
            if record.get("set_id"):
                return self._replan_member(record, principal_id, is_local, task_id, feedback, actor=actor, automatic=automatic, human=human,
                                           clarification_context=clarification_context)
            if not controller.db.query("SELECT 1 FROM plan_nodes WHERE plan_id=? AND task_id=?", (old_plan, task_id)):
                raise ConductorError(f"{task_names.in_sentence(task_id, self._own_step_name(record, task_id), start=True)} is not part of this request's plan, so it was not re-planned.")
            if record.get("repository_id"):
                self._require_ask(principal_id, is_local, human, str(record["repository_id"]))   # D-042: a corrected plan is new work to be asked for
            submitted = self._plans().submit(str(record["principal_id"]), record["text"], record.get("repository_id"), record["risk"], request_id=request_id, feedback=feedback,
                                             **({"clarification_context": clarification_context} if clarification_context else {}),
                                             replaces={"task_id": task_id, "held": self._is_held(task_id)})
            previous = {"plan_id": record.get("plan_id"), "objective_plan_id": old_plan, "task_id": task_id, "automatic": automatic, "at": _iso(self._clock())}
            record["epoch"] = int(record.get("epoch") or 0) + 1
            self._set(record, PLANNING, plan_id=submitted["plan_id"], objective_plan_id=None, previous=previous, outcome=None, reason=None, questions=None,
                      replan_note=None, new_project=None)
        self._audit("REQUEST_REPLANNED", request_id, "a corrected plan was requested because the confirmed plan could not run", task_id=task_id, automatic=automatic,
                    acting=principal_id, asker=str(record["principal_id"]), actor_label=actor[:80], plan_id=submitted["plan_id"], replaced_plan_id=old_plan)
        return {"request_id": request_id, "plan_id": submitted["plan_id"], "replaces": old_plan, "automatic": automatic}

    def _replan_member(self, record: dict[str, Any], principal_id: str, is_local: bool, task_id: str, feedback: list[str], *, actor: str, automatic: bool, human: bool,
                       clarification_context: str | None = None) -> dict[str, Any]:
        """Plan ONE member of a set of work again (D-039, Stage 17b.3b), under the group's cloud rule.  The lock is held.

        Only the repository the stopped step belongs to is planned again; the other members' steps carry on untouched.  The new plan waits for a person with approve access on every
        member, and confirming it adds a new version of that member to the set (so the set's digest changes and an earlier decision no longer applies)."""
        controller = self._controller_provider()
        with controller.db.transaction(immediate=False) as connection:
            member = dependency_state.set_member(connection, task_id)
        request_id = str(record["request_id"])
        if member is None or member["set_id"] != record.get("set_id") or not member["current"]:
            raise ConductorError(f"{task_names.in_sentence(task_id, self._own_step_name(record, task_id), start=True)} is not part of the work in force for this request, so it was not re-planned.")
        self._require_ask_group(principal_id, is_local, human, list(record["group"]["members"]))   # D-042: a corrected plan is new work to be asked for
        submitted = self._plans().submit_member_replan(str(record["principal_id"]), record["text"], record["group"], member["repository_id"], record["risk"], request_id=request_id,
                                                      set_id=str(record["set_id"]), feedback=feedback,
                                                      **({"clarification_context": clarification_context} if clarification_context else {}),
                                                      replaces={"task_id": task_id, "held": self._is_held(task_id)})
        previous = {"plan_id": record.get("plan_id"), "objective_plan_id": member["objective_plan_id"], "task_id": task_id, "automatic": automatic, "at": _iso(self._clock()),
                    "member": member["repository_id"]}
        record["epoch"] = int(record.get("epoch") or 0) + 1
        self._set(record, PLANNING, plan_id=submitted["plan_id"], objective_plan_id=None, previous=previous, outcome=None, reason=None, questions=None, replan_note=None)
        self._audit("REQUEST_REPLANNED", request_id, "a corrected plan was requested for one repository of the set because its step could not run", task_id=task_id, automatic=automatic,
                    acting=principal_id, asker=str(record["principal_id"]), actor_label=actor[:80], plan_id=submitted["plan_id"], replaced_plan_id=member["objective_plan_id"],
                    repository=member["repository_id"], set_id=record["set_id"])
        return {"request_id": request_id, "plan_id": submitted["plan_id"], "replaces": member["objective_plan_id"], "automatic": automatic, "member": member["repository_id"]}

    def _own_step_name(self, record: Mapping[str, Any], task_id: str) -> str | None:
        """``stopped_work.request_step_name`` for this request: the name of a step of its own, else ``None``."""
        projects = list(record["group"]["members"]) if record.get("group") else [record.get("repository_id")]
        with self._controller_provider().db.transaction(immediate=False) as connection:
            return stopped_work.request_step_name(connection, task_id, projects=projects, set_id=record.get("set_id"), request_id=record["request_id"])

    def _is_held(self, task_id: str) -> bool:
        """Is the task held by a person now?  Only to word the plan the person will confirm; an unreadable answer is "not held" there, and confirming still lifts a hold that is in place then."""
        try:
            with self._controller_provider().db.transaction(immediate=False) as connection:
                return task_holds.is_held(connection, task_id)
        except Exception:  # noqa: BLE001
            return False

    def _by_plan(self, plan_id: str) -> dict[str, Any] | None:
        for record in self._all():
            if record.get("plan_id") == plan_id:
                return record
        return None

    # ---- reading
    def recent_projects(self, since: str) -> set[str]:
        """The repositories named by a request that is not cleared and was asked or changed at or after ``since`` (an ISO time): the Work page lists only projects with
        recent work in its cloud control.  Read-only."""
        found: set[str] = set()
        for record in self._all():
            repository = record.get("repository_id")
            if repository and not record.get("cleared_at") and max(str(record.get("state_at") or ""), str(record.get("created_at") or "")) >= since:
                found.add(str(repository))
        return found

    def _all(self) -> list[dict[str, Any]]:
        return self._read_all()[0]

    def _read_all(self) -> tuple[list[dict[str, Any]], int]:
        """Every readable request, newest first, and how many request files could not be read (``_all`` drops them; the Agent Map counts them)."""
        directory = self._directory()
        if not directory.exists():
            return [], 0
        records, unreadable = [], 0
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".json") or not _REQUEST_ID.fullmatch(name[:-5]):
                continue
            try:
                records.append(self._read(directory / name))
            except ConductorError:
                unreadable += 1
        return sorted(records, key=lambda item: (item["created_at"], item["request_id"]), reverse=True), unreadable

    def pending_replans(self, now: datetime) -> dict[str, Any]:
        """The corrected plans that wait for a person, for the Agent Map (FC-22.4, D-067).  Read-only.

        A request that was re-planned carries a ``previous`` link to the task it continues (for a set of work, the task of the member that was planned again).  Its replacement plan's status is
        read through ``WorkPlans`` with the same ``now``: PLANNING, READY (a plan that is CONFIRMING counts as READY) or EXPIRED (a ready plan past its 30 minutes).  Any other status means the
        correction is not waiting for anyone.  ``items`` holds ``{task_id, plan_id, request_id, status, expires_at}`` newest request first; ``unreadable`` counts the request files and the plan
        files that could not be read: they give no item, never a guess.  Nothing is repaired, removed or synchronised here."""
        try:
            records, unreadable = self._read_all()
        except ConductorError:
            return {"items": [], "unreadable": 1}
        items: list[dict[str, Any]] = []
        for record in records:
            previous = record.get("previous")
            if not isinstance(previous, dict) or not previous.get("task_id") or not record.get("plan_id"):
                continue
            found = self._plans().replan_status(str(record["plan_id"]), now)
            if found is None:
                unreadable += 1
                continue
            status = {plans.PLANNING: "PLANNING", plans.READY: "READY", plans.CONFIRMING: "READY", plans.EXPIRED: "EXPIRED"}.get(found["status"])
            if status is not None:
                items.append({"task_id": str(previous["task_id"]), "plan_id": str(record["plan_id"]), "request_id": str(record["request_id"]), "status": status, "expires_at": found.get("expires_at")})
        return {"items": items, "unreadable": unreadable}

    def facts(self, request_id: str) -> dict[str, Any]:
        """The state a switch or cancel is bound to (never the text): the request's phase, kind and plan digest."""
        try:
            record = self._load(request_id)
            plan = self._plan_summary(record)
        except ConductorError:
            return {"request_id": request_id, "state": None, "kind": None, "plan_digest": None}
        return {"request_id": request_id, "state": self._phase(record, plan), "kind": record.get("kind"), "plan_digest": (plan or {}).get("plan_digest")}

    def _plan_summary(self, record: Mapping[str, Any]) -> dict[str, Any] | None:
        if not record.get("plan_id"):
            return None
        try:
            return self._plans().get(record["plan_id"])
        except ConductorError:
            return None

    def _phase(self, record: dict[str, Any], plan: dict[str, Any] | None = None) -> str:
        """The request's state with the plan's status applied (a stored PLANNING request whose plan is ready is PLAN_READY, and so on)."""
        state = record["state"]
        if state == CONFIRMED or record.get("objective_plan_id"):
            return CONFIRMED
        if state in {SORTING, ANSWERING}:
            return state
        if state == PLANNING:
            plan = plan if plan is not None else self._plan_summary(record)
            if plan is None:
                return EXPIRED
            status = plan["status"]
            return {plans.PLANNING: PLANNING, plans.READY: PLAN_READY, plans.CONFIRMING: PLAN_READY, plans.EXPIRED: EXPIRED, plans.DISCARDED: CANCELLED,
                    plans.CONFIRMED: CONFIRMED}.get(status, FAILED)
        return state

    def _readable(self, record: Mapping[str, Any], viewer: request_authority.Viewer | None) -> bool:
        return viewer is None or viewer.can_read(plans.project_of(record), str(record.get("principal_id")))

    def can_open(self, request_id: str, viewer: request_authority.Viewer | None = None) -> bool:
        """May this reader open the request's review page?  False for an unknown request and for one the reader may not read (the same answer for both, as ``get`` gives)."""
        try:
            return self._readable(self._load(request_id), viewer)
        except ConductorError:
            return False

    def _load_readable(self, request_id: str, viewer: request_authority.Viewer | None) -> dict[str, Any]:
        """The request, or the same "not known" a missing one gives when the reader may not read it (so its existence is not revealed)."""
        record = self._load(request_id)
        if not self._readable(record, viewer):
            raise ConductorError(f"Request {request_id} is not known (it may be older than the controller keeps requests). Ask again.")
        return record

    def get(self, request_id: str, viewer: request_authority.Viewer | None = None) -> dict[str, Any]:
        return self._view(self._sync(self._load_readable(request_id, viewer)), viewer, full_text=True)

    def list(self, *, cleared: bool = False, viewer: request_authority.Viewer | None = None) -> list[dict[str, Any]]:
        """The requests the reader may read, newest first: the not-cleared ones, or with ``cleared`` only the cleared ones (D-032).  Bounded.

        With no ``viewer`` (the workstation's own use) that is every request from every device; with one, only what that reader may read (D-033)."""
        shown = [record for record in self._all() if bool(record.get("cleared_at")) == cleared and self._readable(record, viewer)][:MAX_LISTED]
        with self._one_connection():
            return [self._view(self._sync(record), viewer, full_text=False) for record in shown]

    @contextlib.contextmanager
    def _one_connection(self) -> Iterator[None]:
        """Share one database connection between the reads of every view a list builds (FC-31.8a2: opening and verifying a connection per read was about
        95% of a 30-view list).  Writes keep their own transactions.  If the shared connection cannot be opened, each read opens its own, as before."""
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(self._controller_provider().db.read_session())
            except ConductorError:
                pass
            yield

    # Stored states that can never derive READY_FOR_REVIEW once synced, unless the request already follows an objective plan (FC-31.8a).
    _NEVER_READY = frozenset({SORTING, NEEDS_CHOICE, NEEDS_ANALYSIS, ANSWERING, ANSWERED, CANCELLED, FAILED})

    def list_waiting_review(self, *, viewer: request_authority.Viewer | None = None) -> tuple[list[dict[str, Any]], bool]:
        """The not-cleared requests the reader may read whose derived state is READY_FOR_REVIEW, newest first, and whether more than ``MAX_LISTED`` matched.

        Readable and not-cleared filtering come before the bound.  Every such record is synced first, so a stored PLANNING request whose plan was confirmed is
        seen as confirmed.  A full view (the one source of the derived state) is built only where the stored state can still derive READY_FOR_REVIEW."""
        eligible = [self._sync(record) for record in self._all() if not record.get("cleared_at") and self._readable(record, viewer)]
        found: list[dict[str, Any]] = []
        with self._one_connection():
            for record in eligible:
                if record["state"] in self._NEVER_READY and not record.get("objective_plan_id"):
                    continue
                view = self._view(record, viewer, full_text=False)
                if view["state"] == READY_FOR_REVIEW:
                    found.append(view)
                    if len(found) > MAX_LISTED:
                        break
        return found[:MAX_LISTED], len(found) > MAX_LISTED

    def _sync(self, record: dict[str, Any]) -> dict[str, Any]:
        """Persist transitions the plan file or a restart caused, so they outlive the plan file (the only writes a read makes)."""
        now = self._clock()
        try:
            with self._lock:
                state = record["state"]
                if state in {SORTING, ANSWERING} and record["request_id"] not in self._calls and (_age(record.get("state_at"), now) or 0) > ORPHAN_SECONDS:
                    self._set(record, FAILED, reason="The controller restarted while this was being worked on, so it stopped. Nothing was changed. Ask again.")
                elif state == PLANNING and not record.get("objective_plan_id") and not record.get("plan_id"):
                    self._recover_stranded(record, now)      # (FC-33.4a: no plan to read; only a certain, old, unowned start is stopped)
                elif state == PLANNING and not record.get("objective_plan_id"):
                    plan = self._plan_summary(record)
                    if plan is not None and plan["status"] == plans.CONFIRMED and (plan.get("outcome") or {}).get("objective_plan_id"):
                        self._set(record, CONFIRMED, objective_plan_id=plan["outcome"]["objective_plan_id"], outcome=dict(plan["outcome"]),
                                  **({"set_id": plan["outcome"]["set_id"]} if plan["outcome"].get("set_id") else {}))
                        self._link_plan(record)
                    elif plan is not None and plan["status"] in {plans.FAILED, plans.BLOCKED, plans.NEEDS_CLARIFICATION, plans.DISCARDED, plans.EXPIRED} \
                            and isinstance(record.get("previous"), dict):
                        # A replacement plan did not happen: go back to the earlier plan's tasks and say why in words.
                        why = plan.get("reason") or "The new plan could not be made."
                        pending_questions = [str(item) for item in (plan.get("questions") or []) if str(item).strip()][:8]
                        self._restore_previous(record, f"A corrected plan was tried but it was not usable: {_text(why, 300)} The earlier tasks are unchanged; answer the planner's questions to try again.",
                                               questions=pending_questions or None)
                    elif plan is not None and plan["status"] in {plans.FAILED, plans.BLOCKED, plans.NEEDS_CLARIFICATION, plans.DISCARDED, plans.EXPIRED}:
                        phase = self._phase(record, plan)
                        self._set(record, CANCELLED if phase == CANCELLED else EXPIRED if phase == EXPIRED else FAILED,
                                  reason=PLAN_EXPIRED_WORDS if phase == EXPIRED else plan.get("reason") or "The plan could not be made.", questions=plan.get("questions"),
                                  no_planner=bool(plan.get("cause") == "NO_PLANNER" and phase == FAILED))
        except ConductorError:
            pass
        return record

    def _plan_ids(self, record: Mapping[str, Any]) -> list[str]:
        """The objective plans a request follows: its one plan, or, for work across a group, the plan in force for each member (a member planned again has a newer version)."""
        set_id = record.get("set_id")
        if set_id:
            try:
                with self._controller_provider().db.transaction(immediate=False) as connection:
                    found = change_sets.plan_ids(connection, str(set_id))
                if found:
                    return found
            except ConductorError:
                pass
        plan_id = record.get("objective_plan_id")
        return [str(plan_id)] if plan_id else []

    def _tasks(self, record: Mapping[str, Any], now: datetime) -> list[dict[str, Any]]:
        from . import attention
        plan_ids = self._plan_ids(record)
        if not plan_ids:
            return []
        controller = self._controller_provider()
        tasks = []
        shared: dict[str, Any] = {}   # the controller-wide facts a queued task's reason needs, read once per view
        with controller.db.transaction(immediate=False) as connection:
            marks = ",".join("?" for _ in plan_ids)
            rows = connection.execute(
                "SELECT t.task_id,t.state,t.objective,t.display_name,t.created_at,t.updated_at,t.current_attempt,t.attempt_limit,t.repository_id,pn.node_id,pn.dependencies_json,"
                f"pn.capability_requirement_json FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id WHERE pn.plan_id IN ({marks}) ORDER BY t.repository_id,pn.position,pn.node_id LIMIT 64",
                tuple(plan_ids)).fetchall()
            for index, row in enumerate(rows):
                state = str(row["state"])
                try:
                    role = str(json.loads(row["capability_requirement_json"]).get("model_role") or "")
                except (TypeError, ValueError, AttributeError):
                    role = ""
                # In SHADOW mode an approval is recorded and the task stays where the person decided; that decision is final for the request.
                approved = state in _REVIEW and attention._approval_recorded(connection, str(row["task_id"]))
                if state in {"QUEUED", "READY"} and not shared:
                    shared.update(queue_reason.context(connection, controller.settings, now))
                step_attempt = None
                if state in _RUNNING and int(row["current_attempt"] or 0):   # Stage 18a: the page shows a running step's live activity, which belongs to its attempt
                    found = connection.execute("SELECT attempt_id FROM attempts WHERE task_id=? AND attempt_number=?", (row["task_id"], row["current_attempt"])).fetchone()
                    step_attempt = None if found is None else str(found[0])
                from . import assessment_runs
                from .operator_state import _ConnectionReader
                reader = _ConnectionReader(connection)
                assessed = assessment_runs.task_steps(reader, str(row["task_id"]), assessment_runs.gate_on(reader.query, str(row["repository_id"])))
                tasks.append({"task_id": str(row["task_id"]), "node_id": str(row["node_id"]), "attempt_id": step_attempt, "repository_id": str(row["repository_id"]), "title": _text(task_names.fallback_name(row["display_name"], row["objective"]), 160), "state": state, "approved": approved,
                              "state_label": ("Done: approved" if folder_import.binding_of(controller.db, str(row["repository_id"])) is not None else "Done: approved, ready for you to publish") if approved else TASK_WORDS.get(state, state.replace("_", " ").title()), "role": role, "attempt": int(row["current_attempt"] or 0),
                              "attempts_allowed": int(row["attempt_limit"] or 0), "age_seconds": _age(row["updated_at"], now), "can_cancel": state in _CANCELLABLE,
                              "declare_ended_runner": declarable_run(controller, connection, str(row["task_id"]), int(row["current_attempt"] or 0), state),
                              "step": index + 1, "step_count": len(rows), "running": state in _RUNNING,
                              "waiting": self._waiting(connection, str(row["task_id"]), state, role, shared or None, now),
                              "liveness": queue_reason.liveness(connection, str(row["task_id"]), state=state, role=role, attempt=int(row["current_attempt"] or 0),
                                                                attempts_allowed=int(row["attempt_limit"] or 0), now=now),
                              # FC-27.2 (D-077): the task's security-assessment steps and where each stands (counts and words only), present only for a task that has any
                              **({"assessments": [{key: step[key] for key in ("position", "connection", "profile", "target", "state", "words", "counts")} for step in assessed]} if assessed else {})})
            for task in tasks:
                if task["state"] in stopped_work.STOPPED_STATES and (task["state"] != "REWORK" or self._rework_waits_for_a_person(connection, task["task_id"])):
                    summary = stopped_work.describe(connection, task["task_id"])
                    if summary is not None:
                        task["stopped"] = self.stopped_view(summary)
                        if task["state"] == "REWORK":
                            task["state_label"] = "Waiting for you: needs a decision"      # (REWORK with nothing queued: not "needs another attempt", which says one is coming)
        return tasks

    def _tasks_for_viewer(self, tasks: Any, viewer: request_authority.Viewer | None) -> Any:   # (the lists of task dicts that `_tasks` returns; `list[...]` cannot be written in this class, which has a `list` method)
        """FC-31.6c1 (D-119): the tasks with each ``waiting`` worded for a reader who may not read a step the task waits for (``queue_reason.for_reader``): no title, id or state of that step
        and no ``forever`` that its state would set.  The test is the one ``intents.reading`` uses: the step's project and asker, and an unknown step counts as hidden.  No ``viewer`` or one who
        sees all: the same list."""
        if viewer is None or viewer.sees_all or not any(task.get("waiting") and task["waiting"].get("blockers") for task in tasks):
            return tasks
        resolve = self.task_resolver()

        def task_ok(task_id: str) -> bool:
            project, asker = resolve(task_id)
            return project is not None and viewer.can_read(project, asker)
        shown: Any = []
        for task in tasks:
            waiting = task.get("waiting")
            if waiting and waiting.get("blockers"):
                reworded = queue_reason.for_reader(waiting, task_ok)
                if reworded is not waiting:
                    task = {**task, "waiting": {key: value for key, value in reworded.items() if value is not None and value != []}}
            shown.append(task)
        return shown

    @staticmethod
    def _rework_waits_for_a_person(connection: Any, task_id: str) -> bool:
        row = connection.execute("SELECT status FROM retry_decisions WHERE task_id=? ORDER BY created_at DESC,rowid DESC,decision_id DESC LIMIT 1", (task_id,)).fetchone()
        return (row is not None and str(row[0]) == "WAITING_APPROVAL") or stopped_work.stranded_rework(connection, task_id) is not None

    @staticmethod
    def stopped_view(summary: Mapping[str, Any]) -> dict[str, Any]:
        """What a stopped task shows on the request card and the review page: the plain summary, the actions that can help, and the collapsed details."""
        return {"cause": summary["cause"], "cause_label": summary["cause_label"], "what": summary["what"], "why": summary["why"], "tried": list(summary["tried"]),
                "help": list(summary["help"]), "retry": dict(summary["retry"]), "actions": stopped_work.choice_specs(summary),
                "attempt_rows": [dict(row) for row in summary.get("attempt_rows") or []],
                "failed_runtime": summary["failed_runtime"], "details": dict(summary["details"])}

    @staticmethod
    def _waiting(connection: Any, task_id: str, state: str, role: str, shared: Mapping[str, Any] | None, now: datetime) -> dict[str, Any] | None:
        """Why a task is not moving, in words, and what the person can do about it (Cancel is always a button where it applies).

        A queued or ready task gets the shared, precise reason (``queue_reason``): the same words ``task show`` and Status use (F-072)."""
        if state in {"QUEUED", "READY"}:
            reason = queue_reason.queued_reason(connection, task_id, state=state, role=role or None, ctx=shared, now=now)
            return {key: value for key, value in reason.items() if value is not None and value != []}
        if state == "READY_FOR_INTEGRATION":
            # FC-27.2 (D-077): where the policy profile's assessment gate is on, a change waits for its security assessments to finish before it is integrated (and a step that ended without a result waits for a person)
            from . import assessment_runs
            from .operator_state import _ConnectionReader
            owner = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            held = None if owner is None else assessment_runs.hold_reason_on(_ConnectionReader(connection), task_id, str(owner[0]))
            if held is not None:
                words = {"PENDING": "Waiting for its security assessment to finish before it is integrated, as the policy for this project asks.",
                         "ERROR": "A security assessment ended without a result, so the change is held back. Look at the Attention list: you can try the step again or set it aside.",
                         "BLOCKING": "A security assessment found issues at or above the level this project blocks, so the change is going back for rework."}.get(held[0], held[1])
                return {"code": "ASSESSMENT_" + held[0], "forever": False, "words": words}
        rule = ops._TASK_RULES.get(state)
        if state in {"STALLED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "POLICY_BLOCKED", "REMOTE_DIVERGENCE", "FAILED", "RECONCILE_PENDING"} and rule is not None:
            return {"code": state, "forever": state in {"POLICY_BLOCKED", "FAILED", "REMOTE_DIVERGENCE"}, "words": rule[1]}
        return None

    def _derive(self, record: Mapping[str, Any], tasks: list[dict[str, Any]]) -> str:
        """The state of confirmed work from the controller's own task records."""
        if not tasks:
            return CONFIRMED
        states = ["ACCEPTED" if task.get("approved") else task["state"] for task in tasks]
        live = [state for state in states if state != "CANCELED"]
        if not live:
            return CANCELLED
        if all(state == "FAILED" for state in live):
            return FAILED
        if record.get("set_id"):   # work across a group: the request is ready for review only when the set can be decided, and is "sent back" while a rejected set is redone
            decided = self._set_state(record)
            if decided == change_sets.REJECTED:
                return REJECTED
            if any(state in _REVIEW for state in live) and decided == change_sets.COLLECTING:
                live = [state for state in live if state not in _REVIEW] or live
        if any(state in _REVIEW for state in live):
            return READY_FOR_REVIEW
        if all(state in _DONE for state in live):
            return PUBLISHED if self._published(record, tasks) else APPROVED
        if any(state == "REWORK" and self._sent_back_by_a_person(task["task_id"]) for state, task in zip(states, tasks)):
            return REJECTED
        if any(state in _CHECKING for state in live):
            return CHECKING
        return WORKING

    @staticmethod
    def _headline(state: str, tasks: list[dict[str, Any]]) -> dict[str, Any]:
        """What the request is doing right now, from the controller's own task records (never the planner): ``{label, steps_done, detail, attention}``.

        ``label`` replaces the bare "Working" (None for any state with nothing more to say), ``steps_done`` is "1 of 3 steps done", and ``detail`` is the
        plain reason nothing is running when that is so (paused, draining, no free worker, ...).  ``attention`` (read-only, FC-31.6e3b) is True only when the label
        says a step cannot continue or that a switch (emergency stop, pause, drain) keeps the work from starting; a calm tone under such a label would understate it."""
        live = [task for task in tasks if task["state"] != "CANCELED"]
        done = sum(1 for task in live if task.get("approved") or task["state"] in _DONE)
        steps_done = f"{done} of {len(live)} {'step' if len(live) == 1 else 'steps'} done" if live else None
        out: dict[str, Any] = {"label": None, "steps_done": steps_done, "detail": None, "detail_time": None, "attention": False}
        if state not in {WORKING, CHECKING}:
            return out
        short = lambda task: _text(task["title"], 60)   # noqa: E731
        if state == CHECKING:
            checking = [task for task in live if task["state"] in _CHECKING]
            if len(checking) == 1:
                out["label"] = f"Checking step {checking[0]['step']} of {checking[0]['step_count']}: {short(checking[0])}"
            elif checking:
                out["label"] = f"Checking: {len(checking)} steps are being checked"
            return out
        running = [task for task in live if task["state"] in _RUNNING or task["state"] == "RESULT_PENDING"]
        unfinished = [task for task in live if not (task.get("approved") or task["state"] in _DONE)]
        waits = [task["waiting"] for task in unfinished if task["state"] in {"QUEUED", "READY"} and task.get("waiting")]
        switch_wait = next((wait for wait in waits if wait.get("code") in _SWITCH_CODES), None)
        if len(running) == 1:
            out["label"] = f"Working on step {running[0]['step']} of {running[0]['step_count']}: {short(running[0])}"
        elif running:
            out["label"] = f"Working: {len(running)} steps running"
        else:
            picked = switch_wait or next((wait for wait in waits if wait.get("code") in _NOT_STARTING_WORDS or wait.get("forever")), None)
            if picked is not None and picked.get("code") in _NOT_STARTING_WORDS:
                out["label"] = _NOT_STARTING_WORDS[picked["code"]]
                out["attention"] = picked["code"] in _SWITCH_CODES
            elif any(task.get("stopped") for task in unfinished) or picked is not None:
                out["label"] = "Needs attention: a step cannot continue"
                out["attention"] = True
            else:
                out["label"] = "Working: waiting for the next step to start"
            out["detail"] = None if picked is None else picked.get("words")
            if picked is not None and picked.get("guide") == ops.NO_SERVER_GUIDE_LINK and out["detail"]:
                out["detail"] = no_capability_first_sentence(str(out["detail"]))      # ECO-D-274: the step below carries the commands and the guide link
            out["detail_time"] = None if picked is None else picked.get("sentence_time")   # (FC-31.6g3) from the same reason as the words
            return out
        out["detail"] = None if switch_wait is None else switch_wait.get("words")
        out["detail_time"] = None if switch_wait is None else switch_wait.get("sentence_time")
        return out

    def _sent_back_by_a_person(self, task_id: str) -> bool:
        """True when the change that put a task into rework was a person's rejection (the controller's own rework is recorded under its own actor)."""
        rows = self._controller_provider().db.query(
            "SELECT actor FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' ORDER BY audit_id DESC LIMIT 1", (task_id,))
        return bool(rows) and str(rows[0][0]) != "controller"

    def _published(self, record: Mapping[str, Any], tasks: list[dict[str, Any]]) -> bool:
        if not tasks:
            return False
        controller = self._controller_provider()
        with controller.db.transaction(immediate=False) as connection:
            for task in tasks:
                if (task["state"] in _DONE or task.get("approved")) and not self._publication(connection, task["task_id"], verified_only=True):
                    return False
        return True

    @staticmethod
    def _publication(connection: Any, task_id: str, *, verified_only: bool = False) -> dict[str, Any] | None:
        """The newest recorded publication for a task: remote, ref, and whether the controller verified it."""
        from . import attention
        row = connection.execute("SELECT intent_id,publication_id,expected_remote,expected_ref,integration_sha FROM environment_publication_intents WHERE task_id=? "
                                 "ORDER BY sequence_id DESC LIMIT 1", (task_id,)).fetchone()
        if row is None:
            return None
        state, _chain = attention._publication_head(connection, str(row["publication_id"]))
        if verified_only and state != "VERIFIED":
            return None
        return {"intent_id": str(row["intent_id"]), "state": state, "remote": str(row["expected_remote"]), "ref": str(row["expected_ref"]), "commit": str(row["integration_sha"])}

    # ---- the view a client sees
    def _view(self, record: dict[str, Any], viewer: request_authority.Viewer | None = None, *, full_text: bool = True) -> dict[str, Any]:
        now = self._clock()
        plan = self._plan_summary(record)
        phase = self._phase(record, plan)
        tasks = self._tasks_for_viewer(self._tasks(record, now), viewer) if phase == CONFIRMED else []   # (before anything reads `waiting`: the headline and the next steps read `forever`)
        state = self._derive(record, tasks) if phase == CONFIRMED else phase
        kind = record.get("kind") or UNDECIDED
        before = state in _BEFORE_CONFIRM
        view: dict[str, Any] = {
            "request_id": record["request_id"], "text": record["text"] if full_text or len(record["text"]) <= PREVIEW_CHARS else record["text"][:PREVIEW_CHARS],
            "text_chars": len(record["text"]), "text_truncated": not full_text and len(record["text"]) > PREVIEW_CHARS,
            "created_at": record["created_at"], "age_seconds": _age(record["created_at"], now),
            "asked_by": record.get("principal_id"), "cleared": bool(record.get("cleared_at")), "cleared_at": record.get("cleared_at"), "cleared_by": record.get("cleared_by"),
            "state": state, "state_label": STATE_WORDS.get(state, state.title()), "state_since": record.get("state_at"), "kind": kind, "kind_label": KIND_WORDS.get(kind, kind),
            "kind_source": record.get("kind_source"), "sort_reason": record.get("sort_reason"), "risk": record.get("risk"), "repository_id": record.get("repository_id"),
            "new_project": record.get("new_project"), "reason": record.get("reason"), "questions": record.get("questions"), "answer": record.get("answer"),
            "plan_id": record.get("plan_id"), "plan": plan if state == PLAN_READY or state == PLANNING else None,
            "can_cancel": before and state not in _FINISHED_BEFORE_CONFIRM, "can_switch": before and state not in {CANCELLED}, "switch_to": WORK if kind == QUESTION else QUESTION,
            "tasks": tasks, "review": None, "result": None, "next_steps": [], "server_time": _iso(now),
            "needs_choice": {"repositories": self._choosable_repositories()} if state == NEEDS_CHOICE else None,
            "agent_questions": [], "agent_answers_undelivered": [],
            "work_project_id": self._work_project_of(record),      # UX-13: which project's page shows this request's choice card
        }
        if viewer is not None and tasks and viewer.level(plans.project_of(record), str(record.get("principal_id") or "")) >= request_authority.EDIT:
            try:
                store = RuntimeQuestions(self._controller_provider().db)
                view["agent_questions"] = store.pending([str(task["task_id"]) for task in tasks])
                view["agent_answers_undelivered"] = [{**item, "words": "Your answer was saved but not delivered: the agent had stopped waiting before it arrived. Add a direction if it still matters."}
                                                     for item in store.undelivered([str(task["task_id"]) for task in tasks])]
            except Exception:  # noqa: BLE001 - a live question feed never prevents the request view
                view["agent_questions"], view["agent_answers_undelivered"] = [], []
        if record.get("group"):
            view["group"] = {"group_id": record["group"]["group_id"], "members": list(record["group"]["members"])}
            if record.get("set_id") and tasks:
                view["set"] = self._set_summary(record, viewer)
        headline = self._headline(state, tasks)
        view["steps_done"], view["state_detail"] = headline["steps_done"], headline["detail"]
        if headline["detail_time"] and headline["detail"]:
            view["state_detail_time"] = headline["detail_time"]   # (FC-31.6g3, D-129) the UTC time inside state_detail, for the page to show in the viewer's zone; absent when the words hold none
        view["state_attention"] = bool(headline["attention"])   # FC-31.6e3b: read-only; true only when the headline says a step cannot continue or a switch holds the work
        if headline["label"]:
            view["state_label"] = headline["label"]   # words only: the stored request state and the derived `state` value are unchanged
        previous = record.get("previous") if before and isinstance(record.get("previous"), dict) else None
        if previous is not None:
            lifts = bool(previous.get("task_id")) and self._is_held(str(previous.get("task_id")))
            held = f"{task_names.in_sentence(previous['task_id'], self._own_step_name(record, str(previous['task_id'])), start=True)} is held by a person; confirming this plan also lifts that hold. " if lifts else ""
            view["replacing"] = {"task_id": previous.get("task_id"), "automatic": bool(previous.get("automatic")), "lifts_hold": lifts,
                                 "words": (held + "An earlier plan for this request could not run. " + ("The controller prepared this corrected plan by itself; " if previous.get("automatic")
                                                                                                else "This plan was prepared from your directions; ") +
                                           "confirming it cancels the earlier tasks that had not finished (their work is kept). Nothing starts until you confirm.")}
        if record.get("replan_note") and not before:
            view["replan_note"] = record["replan_note"]
        if tasks and state in {READY_FOR_REVIEW, APPROVED, PUBLISHED, REJECTED}:
            view["review"] = {"available": True, "url": f"/review/{record['request_id']}"}
            view["result"] = self._result(record, tasks)
        view["finished"] = self._is_finished(phase, state, tasks)
        view["can_clear"] = view["finished"] and not view["cleared"]
        self._documents_and_directions(view, record, viewer, state, kind, full_text=full_text)
        self._name_the_asker(view, record, viewer)
        self._mark_local_only(view, record, kind)
        self._planner_fix(view, record, viewer)
        view["can_plan_again"] = bool(view["state"] == EXPIRED and view.get("kind") == WORK and (viewer is None or viewer.level(record.get("repository_id"), str(record.get("principal_id") or "")) >= request_authority.EDIT))
        self._cloud_fix(view, record, viewer)
        view["next_steps"] = self._next_steps(state, tasks, view, viewer)
        return view

    def change_sets(self) -> change_sets.ChangeSets:
        """The service that reads and decides sets of work across a group's repositories (one decision for the set)."""
        return change_sets.ChangeSets(controller_provider=self._controller_provider, requests_provider=lambda: self)

    def _set_state(self, record: Mapping[str, Any]) -> str | None:
        try:
            controller = self._controller_provider()
            with controller.db.transaction(immediate=False) as connection:
                return str(change_sets.derive(connection, str(record["set_id"]), controller=controller)["state"])
        except ConductorError:
            return None

    def _set_summary(self, record: Mapping[str, Any], viewer: request_authority.Viewer | None) -> dict[str, Any] | None:
        """The set's state in plain words, its digest and what this reader may decide; the decisions themselves are made on the review page or the command line."""
        try:
            shown = self.change_sets().show(str(record["set_id"]), viewer=viewer)
        except ConductorError:
            return None
        return {key: shown[key] for key in ("set_id", "group_id", "state", "state_label", "words", "round", "set_digest", "can", "blocked", "waiting")}

    def _documents_and_directions(self, view: dict[str, Any], record: Mapping[str, Any], viewer: request_authority.Viewer | None, state: str, kind: str, *,
                                  full_text: bool = True) -> None:
        """Stage 17c: the request's documents and every direction with its decision, and whether this reader may add a direction now.  Read from the database each time."""
        db = self._controller_provider().db
        request_id = str(record["request_id"])
        try:
            view["documents"] = self.documents.for_request(request_id)
            rows = self.directions.for_request(request_id)
        except Exception:  # noqa: BLE001 - a view never fails because of its extras
            view["documents"], rows = [], []
        by_direction: dict[str, list[dict[str, Any]]] = {}
        for item in view["documents"]:
            if item["direction_id"]:
                by_direction.setdefault(item["direction_id"], []).append(item)
        view["directions"] = [self._direction_view(db, row, by_direction.get(str(row["direction_id"]), []), full=full_text) for row in rows]
        asker = str(record.get("principal_id") or "")
        edit = viewer is None or viewer.level(plans.project_of(record), asker) >= request_authority.EDIT
        clarification = (isinstance(record.get("questions"), list) and bool(record.get("questions"))
                         and (record.get("state") in _CLARIFICATION_STATES or record.get("state") == CONFIRMED))
        view["can_direct"] = bool(edit and kind == WORK and ((not view["finished"] and state in _STEERABLE) or clarification) and not record.get("cleared_at"))
        view["can_interrupt"] = bool(view["can_direct"] and any(task["state"] in _RUNNING for task in self._effective_tasks(record, view)))

    @staticmethod
    def _direction_view(db: Any, row: Mapping[str, Any], documents: list[dict[str, Any]], *, full: bool = True) -> dict[str, Any]:
        principal = str(row["principal_id"])
        owner = acc.account_of_principal(db, principal) if not principal.startswith("local:") else None
        decided = row["decision"] is not None
        note = str(row["note"])
        shown = note if full or len(note) <= PREVIEW_CHARS else note[:PREVIEW_CHARS]   # a list carries a preview; the request itself carries the whole direction
        return {"direction_id": row["direction_id"], "sequence": int(row["sequence"]), "note": shown, "note_chars": len(note), "note_truncated": len(shown) < len(note),
                "created_at": row["created_at"],
                "by_name": None if owner is None else owner["name"], "from": acc.device_label_in(db, principal), "interrupt_requested": bool(row["interrupt_requested"]),
                "decided": decided, "decision": row["decision"], "decision_words": steering.DECISION_WORDS.get(str(row["decision"])) if decided else "Waiting for the planner to decide what to do with this direction.",
                "decided_by": row["decided_by"], "route": row["route"],
                "decided_by_words": ((steering.DECIDED_BY_WORDS.get(str(row["decided_by"])) or "") + (f" ({row['route']})" if row["route"] else "")) if decided else None,
                "reason": row["reason"], "decided_at": row["decided_at"], "documents": documents}

    def _mark_local_only(self, view: dict[str, Any], record: Mapping[str, Any], kind: str) -> None:
        """Stage 17a.3: work whose repository may not use cloud connections is marked "local only" (a new project is local by definition).  Read fresh from the stored state."""
        view["local_only"] = False
        view["cloud_note"] = record.get("cloud_note")
        view["cloud_missing"] = False
        view["cloud_revocable"] = kind == WORK and self._latest_cloud_event(str(record.get("request_id"))).get("choice") == "ALLOW"   # (A-5: offered while this request's own permission stands)
        if record.get("group") and kind == WORK:
            try:
                access = CloudAccess(self._controller_provider().db)
                blocked = next(((member, decision) for member in record["group"]["members"]
                                if not (decision := access.decision(member, request_id=str(record.get("request_id")))).allowed), None)
            except Exception:
                return self._set_local_only(view, "the cloud settings could not be read")
            if blocked is not None:
                self._set_local_only(view, f"{blocked[0]}: {blocked[1].words.removeprefix('cloud not used: ')}")
                view["cloud_missing"] = blocked[1].code in {"NOT_GRANTED", "REQUEST_NOT_CHOSEN", "REQUEST_LOCAL", "REQUEST_REVOKED"}
            return
        if kind != WORK or not (record.get("repository_id") or record.get("new_project")):
            return
        try:
            repository = record.get("repository_id") or (f"local/{record['new_project']}" if record.get("new_project") else None)
            decision = CloudAccess(self._controller_provider().db).decision(repository, request_id=str(record.get("request_id")))
        except Exception:  # noqa: BLE001 - unreadable state means no cloud, so it is local only
            return self._set_local_only(view, "the cloud settings could not be read")
        if not decision.allowed:
            self._set_local_only(view, decision.words.removeprefix("cloud not used: "))
            view["cloud_missing"] = decision.code in {"NOT_GRANTED", "REQUEST_NOT_CHOSEN", "REQUEST_LOCAL", "REQUEST_REVOKED"}

    def _planner_fix(self, view: dict[str, Any], record: Mapping[str, Any], viewer: request_authority.Viewer | None) -> None:
        """AK5: work that failed because no planner is connected or usable says so and how to fix it, for a reader with edit access (the server checks again when the action is sent)."""
        view["planner_fix"] = None
        if view["state"] != FAILED or view.get("kind") != WORK or not record.get("no_planner"):
            return
        members = list(record.get("group", {}).get("members") or [])
        asker = str(record.get("principal_id") or "")
        if viewer is not None:
            level = viewer.may_ask_all(members) if members else viewer.level(record.get("repository_id"), asker) >= request_authority.EDIT
            if not level:
                return
        view["planner_fix"] = {"words": PLANNER_FIX_WORDS, "admin_link": "/admin#card-models"}

    def _cloud_fix(self, view: dict[str, Any], record: Mapping[str, Any], viewer: request_authority.Viewer | None) -> None:
        """What a card offers when work could not be planned (or was planned locally) only because its project has no cloud access (F-065): the action for a person who may
        grant it, the words to ask an administrator for anyone else, nothing for a person without edit access.  The server checks it again when the action is sent."""
        view["cloud_fix"] = None
        if view.get("planner_fix") or not view.get("cloud_missing") or view["state"] not in self._CLOUD_FIXABLE:
            return
        asker = str(record.get("principal_id") or "")
        if record.get("folder_path"):
            # FC-37.13c2b: a folder's cloud choice carries the digest of a check the person ran, so the card says to run the check first and names the folder for the page that runs it; only its own person or the workstation may choose.
            folder_id = folder_import.folder_repository_id(str(record["folder_path"]))
            may = viewer is None or viewer.may_grant_cloud(folder_id, asker=asker)
            view["cloud_fix"] = {"offer": "allow" if may else "ask", "new_project": False, "project": folder_id, **({"folder_check": True, "folder": str(record["folder_path"])} if may else {}),
                                 "words": (CHECK_FIRST_WORDS if may else "Only the person whose folder this is, or the workstation, can choose cloud planning and review for it.")}
            return
        project = record.get("new_project")
        members = list(record.get("group", {}).get("members") or [])
        if not members and not self._person_named(record):
            return   # issue 203: the controller picked the project, nobody chose it, so no cloud fix is offered; naming a project that has cloud access is the way to use cloud
        edit = viewer is None or (viewer.may_ask_all(members) if members else viewer.level(record.get("repository_id"), asker) >= request_authority.EDIT)
        if not edit:
            return
        may = (viewer is None or all(viewer.may_grant_cloud(member, new_project=False, asker=asker) for member in members)
               if members else viewer is None or viewer.may_grant_cloud(None if project else record.get("repository_id"), new_project=bool(project), asker=asker))
        view["cloud_fix"] = {"offer": "allow" if may else "ask", "new_project": bool(project), "project": project or record.get("repository_id"),
                             **({"group": {"group_id": record["group"]["group_id"], "members": list(members)}} if members else {}),
                             "words": ("Allow cloud access and plan again: lets this project use cloud planning and review, then plans this request again." if may else ASK_ADMINISTRATOR)}

    @staticmethod
    def _set_local_only(view: dict[str, Any], why: str) -> None:
        view["local_only"] = True
        view["local_only_words"] = f"planning and review use the local route, or a person ({why})"

    def _name_the_asker(self, view: dict[str, Any], record: Mapping[str, Any], viewer: request_authority.Viewer | None) -> None:
        """Who asked in a person's words ("Alex from the phone") and how much of it this reader may do.  Only the reader's own level is shown, never a list of who else has access."""
        asker = str(record.get("principal_id") or "")
        db = self._controller_provider().db
        owner = acc.account_of_principal(db, asker) if asker and not asker.startswith("local:") else None
        view["asked_by_name"] = None if owner is None else owner["name"]
        view["asked_from"] = acc.device_label_in(db, asker)
        if viewer is not None:
            view["access"] = viewer.access(plans.project_of(record), asker)

    @staticmethod
    def _is_finished(phase: str, state: str, tasks: list[dict[str, Any]]) -> bool:
        """A request is finished when nothing is left to run or decide: answered, cancelled, failed or expired before any work started, or confirmed
        with every task in a terminal state (an approval recorded in SHADOW mode counts as accepted).  A request in progress is never finished."""
        if phase != CONFIRMED:
            return state in _FINISHED_BEFORE_CONFIRM
        return bool(tasks) and all(("ACCEPTED" if task.get("approved") else task["state"]) in _ENDED for task in tasks)

    def _next_steps(self, state: str, tasks: list[dict[str, Any]], view: Mapping[str, Any] | None = None, viewer: request_authority.Viewer | None = None) -> list[str]:
        """What to do next, in words.  Only actions this card offers to this reader are named (Clear and Cancel need the edit level)."""
        view = view or {}
        asker = str(view.get("asked_by") or "")
        edit = viewer is None or viewer.level(plans.project_of(view), asker) >= request_authority.EDIT
        fix = view.get("cloud_fix")
        steps = {
            READY_FOR_REVIEW: (["Open the review page, read what changed in every repository, then approve or reject the whole set: it is decided together."] if view.get("group")
                               else ["Open the review page, read what changed, then approve or reject it."]),
            APPROVED: ["Approved. ForgeCommand never pushes or publishes: the approved change stays on its branch until you publish it yourself. The commands are under the step, From a terminal."],
            PUBLISHED: ["Published and verified. Nothing more is needed."],
            REJECTED: ["You rejected the change. It goes back for another attempt within its limits; open the review page to retry or look at what was produced."],
            FAILED: (["Open the task's reason below. You can retry it, cancel it, or read the details and describe the work again."] if tasks else
                     ["Read the reason above. You can describe the work again in the box at the top."]),
            ANSWERED: ["If you wanted this done rather than explained, use the switch to plan it as work."] if edit and view.get("can_switch") else [],
            PLAN_READY: ["Read the plan, then confirm it to start the work or discard it. Nothing starts until you confirm."],
        }
        out = list(steps.get(state, []))
        if view.get("planner_fix") and state == FAILED:
            out.insert(0, view["planner_fix"]["words"])
        elif fix:
            out.insert(0 if state == FAILED else len(out), fix["words"])
        if state == EXPIRED and edit and view.get("kind") == WORK:
            out.insert(0, "Select Plan again to get a fresh plan. Nothing starts until you confirm it.")
        if view.get("can_clear") and edit and state in {FAILED, CANCELLED, EXPIRED, ANSWERED}:
            out.append("Select Clear to remove this request from Your requests. Nothing is deleted, and Show cleared brings it back.")
        elif view.get("can_cancel") and edit:
            out.append("Select Cancel to stop it. Nothing has been started, so nothing is deleted.")
        stopped = [task for task in tasks if task.get("stopped")]
        if stopped:
            out.append("A task stopped and needs you: read what happened below it, then retry with directions or cancel it. Nothing already produced is deleted.")
        elif any(task.get("waiting") and task["waiting"].get("forever") for task in tasks):
            out.append("A task cannot start on its own (see its reason); cancel it or fix its cause.")
        return out

    def _summary_for(self, task: Mapping[str, Any]) -> dict[str, Any] | None:
        """The controller-derived summary of one task's verified candidate (cached per task state; Git runs only on a change)."""
        from . import attention
        controller = self._controller_provider()
        key = (task["task_id"], task["state"], str(task.get("attempt")))
        cached = self._summary_cache.get(key)
        if cached is not None:
            return cached
        try:
            with controller.db.transaction(immediate=False) as connection:
                summary = attention.approval_summary(connection, controller.settings, task["task_id"], registry=controller.registry, git=controller.git)
        except ConductorError:
            return None
        if len(self._summary_cache) >= MAX_SUMMARY_CACHE:
            self._summary_cache.clear()
        self._summary_cache[key] = summary
        return summary

    def _result(self, record: Mapping[str, Any], tasks: list[dict[str, Any]]) -> dict[str, Any]:
        """What was done, from controller records only (files, lines, checks and the reviewer's verdict); worker words are labelled claims."""
        files = added = removed = checks_passed = checks_total = 0
        lines_known = True
        verdicts: list[str] = []
        claims: list[dict[str, str]] = []
        for task in tasks:
            summary = self._summary_for(task)
            if summary is None or not summary.get("verified"):
                continue
            files += int(summary["files_total"])
            if summary["lines_available"]:
                added += int(summary["lines_added"] or 0)
                removed += int(summary["lines_removed"] or 0)
            else:
                lines_known = False
            checks_total += int(summary["checks_total"])
            checks_passed += sum(1 for check in summary["checks"] if check["passed"])
            review = summary.get("review")
            words = {"PASS": "passed", "REWORK": "asked for rework", "ESCALATE": "could not decide and left it to you"}
            verdicts.append(f"{_step_opening(task)}: independent review " + (words.get(review["decision"], str(review["decision"]).lower()) if review else "not recorded"))
            if summary.get("worker_claim"):
                claims.append({"task_id": task["task_id"], "label": "The worker's own summary (the worker's claim, not verified)", "text": summary["worker_claim"]})
        return {"files_changed": files, "lines_added": added if lines_known else None, "lines_removed": removed if lines_known else None,
                "checks_passed": checks_passed, "checks_total": checks_total, "reviewer": verdicts, "claims": claims,
                "headline": (f"{files} file(s) changed" + (f" (+{added} -{removed} lines)" if lines_known else "") +
                             f"; the controller's checks: {checks_passed} of {checks_total} passed.")}

    # ---- the review page
    def review(self, request_id: str, *, service: Any = None, viewer: request_authority.Viewer | None = None, principal: Any = None) -> dict[str, Any]:
        """Everything the review page shows, from controller records, plus the decisions the person can make (with their precondition digests).

        With a ``viewer``, the page is the same "not known" for a request the reader may not read, and each decision is offered only when the reader's
        level on the project allows it: reject needs review level, approve needs approve level, retry needs edit level (the server enforces it again)."""
        from . import attention
        record = self._sync(self._load_readable(request_id, viewer))
        view = self._view(record, viewer)
        if not (record.get("objective_plan_id") or record.get("set_id")) or not view["tasks"]:
            raise ConductorError("This request has no work to review yet. The review page appears once its plan is confirmed and a task has a result.")
        controller = self._controller_provider()
        items = []
        for task in view["tasks"]:
            summary = self._summary_for(task)
            entry: dict[str, Any] = {"task_id": task["task_id"], "repository_id": task.get("repository_id"), "title": task["title"], "state": task["state"], "state_label": task["state_label"],
                                     "approved": bool(task.get("approved")), "can_cancel": task["can_cancel"],
                                     "declare_ended_runner": task.get("declare_ended_runner"),
                                     "waiting": task["waiting"], "liveness": task.get("liveness"), "summary": None, "choices": [], "publication": None, "stopped": None}
            if summary is not None:
                shown = {key: summary[key] for key in ("goal", "repository_id", "branch", "risk", "attempt", "attempts_allowed", "base_sha", "candidate_sha", "verified", "files",
                                                       "files_total", "files_truncated", "lines_available", "lines_added", "lines_removed", "checks", "checks_total", "review",
                                                       "worker_claim", "rollout_mode", "notes", "execution")}
                shown.update({key: summary[key] for key in ("declared_risk", "effective_risk", "risk_raised_by", "risk_words", "worker_claim_full", "worker_claim_length") if key in summary})   # the risk the controller works with, and why it is not the one chosen
                shown["diff_available"] = summary.get("diff") is not None
                entry["summary"] = shown
                if task["state"] in _REVIEW and not record.get("set_id"):   # (a step of a set is decided with the whole set, below)
                    with controller.db.transaction(immediate=False) as connection:
                        recorded = attention._approval_recorded(connection, task["task_id"])
                    if not recorded:
                        item = attention._approval_item(summary)
                        choices = tuple(choice for choice in item.choices if choice.key in {"a", "w", "r"})  # Approve, Approve with direction and Reject; Cancel is the task's own button
                        entry["choices"] = [choice for choice in self._with_digests(self._allowed_choices(choices, viewer, record), service)
                                            if self._direction_offered(choice, service, principal)]
            stopped = task.get("stopped")
            if stopped:
                entry["stopped"] = stopped
                specs = [spec for spec in stopped["actions"] if spec["intent"] != "task.cancel"]  # Cancel is the task's own button
                entry["choices"] = [choice for choice in self._with_digests(self._allowed_choices(attention.choices_from_specs(specs), viewer, record), service)]
            with controller.db.transaction(immediate=False) as connection:
                entry["publication"] = self._publication_facts(connection, controller, task, summary)
                built = dependency_state.built_on(connection, task["task_id"])
            self._verify_lock_facts(controller, entry["publication"], viewer)
            entry["publication"], entry["folder"] = self._folder_page(controller, service, task, summary, viewer, record, entry["publication"])
            if summary is not None and not entry["folder"]:
                entry["where"] = self._where(controller, summary, viewer)
            entry["built_on"] = built
            entry["prepare_publication"] = self._prepare_publication(controller, task)
            entry["built_on_words"] = built_on_words(built)
            items.append(entry)
        shown = {key: view[key] for key in ("request_id", "text", "created_at", "age_seconds", "state", "state_label", "state_attention", "risk", "repository_id", "new_project", "server_time")}
        shown.update({key: view[key] for key in ("asked_by_name", "asked_from", "access", "group") if key in view})
        from .policy import RISK_ORDER
        raised = [str(entry["summary"]["effective_risk"]) for entry in items if entry.get("summary") and entry["summary"].get("effective_risk") in RISK_ORDER]
        shown["effective_risk"] = max(raised, key=lambda name: RISK_ORDER[name]) if raised else view["risk"]
        if viewer is not None and not viewer.can(plans.project_of(record), str(record.get("principal_id")), "edit"):
            for entry in items:
                entry["can_cancel"] = False
        page: dict[str, Any] = {"schema_version": "1.0", "request": shown,
                                "result": view["result"], "tasks": items, "next_steps": self._folder_steps(view["next_steps"], items) + self._publication_steps(items)}
        if record.get("set_id"):
            page["set"] = self._set_page(record, items, service, viewer, principal)
            page["members"] = [{"repository_id": member["repository_id"], "task_ids": [entry["task_id"] for entry in items if entry.get("repository_id") == member["repository_id"]]}
                               for member in page["set"]["members"]]
        return page

    @staticmethod
    def _where(controller: Any, summary: Mapping[str, Any], viewer: request_authority.Viewer | None) -> dict[str, Any]:
        """Where the step's files are on the controller's machine.  An answer for a remote reader never carries those paths."""
        if viewer is not None and not viewer.is_local:
            return {"hidden": True}
        repository = controller.registry.repositories.get(str(summary.get("repository_id")))
        return {"folder": None if repository is None else str(repository.local_checkout), "copy": summary.get("candidate_worktree"), "branch": summary.get("branch")}

    @staticmethod
    def _folder_page(controller: Any, service: Any, task: Mapping[str, Any], summary: Mapping[str, Any] | None, viewer: request_authority.Viewer | None, record: Mapping[str, Any],
                     publication: dict[str, Any] | None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """FC-37.13f1: the folder block of a step whose repository has a bound folder (else ``None`` and the step's page is as it was), and its publication facts: a folder's step has no publication record,
        so the "push" commands for the private copy are not shown."""
        from . import folder_review
        review = viewer is not None and viewer.can(plans.project_of(record), str(record.get("principal_id")), "review")
        root = Path(controller.settings.runtime_dir) / "folder-copies"
        facts = folder_review.step_facts(controller, service, task, summary, viewer, bool(review), root)
        if facts is not None and publication is not None and "state" not in publication:
            publication = None
        return publication, facts

    @staticmethod
    def _folder_steps(steps: list[str], items: list[dict[str, Any]]) -> list[str]:
        """What to do next, corrected for a folder's step: approving writes nothing and the commands are not shown, so "publish the change yourself" is not said for it."""
        from . import folder_review
        if not any(item.get("folder") for item in items):
            return list(steps)
        said = [step for step in steps if not step.startswith("Approved. ForgeCommand never pushes or publishes")]
        if len(said) != len(steps):
            said.insert(0, "Approved. Approving wrote nothing to the folder. ForgeCommand never pushes or publishes.")
        return said + [line for line in (folder_review.next_step(item) for item in items) if line]

    @staticmethod
    def _direction_offered(choice: Mapping[str, Any], service: Any, principal: Any) -> bool:
        """FC-33.2: "Approve with direction" is offered only to a person who may also steer the request (or queue in its project): the service judges it with the same rule as the intent."""
        if not choice.get("with_direction") or service is None or principal is None:
            return True
        return service._approval_direction_refusal(principal, str(choice.get("intent")), str(choice.get("target"))) is None

    def _set_page(self, record: Mapping[str, Any], items: list[dict[str, Any]], service: Any, viewer: request_authority.Viewer | None, principal: Any = None) -> dict[str, Any]:
        """The review page's set: the state in plain words and the one pair of decisions for every repository's change together, each bound to the digest the person is looking at."""
        shown = self.change_sets().show(str(record["set_id"]), viewer=viewer)
        set_id, digest = shown["set_id"], shown["set_digest"]
        choices = []
        for key, label, intent, effect, directions in (
                ("A", "Approve the whole set", "changeset.approve",
                 "Approves every repository's change together. In SHADOW mode this records your approval of every step and merges nothing; you take each branch yourself.", False),
                ("R", "Reject the whole set", "changeset.reject",
                 "Sends every step that changed files back for another attempt with your directions. Steps that finished with no change stay.", True)):
            if not shown["can"]["approve" if intent.endswith("approve") else "reject"]:
                continue
            command = (f"forgecommand changeset approve {set_id}" if not directions else f"forgecommand changeset reject {set_id} --directions \"What the next attempt should do differently\"")
            digest_of_choice = None
            if service is not None:
                try:
                    digest_of_choice = service.precondition(intent, set_id, {"set_digest": digest})["precondition_digest"]
                except ConductorError:
                    digest_of_choice = None   # fail closed: a choice without a digest cannot be submitted
            choices.append({"key": key, "label": label, "effect": effect, "intent": intent, "action": None, "target": set_id, "params": {"set_digest": digest}, "command": command,
                            "human_only": not directions, "needs_reason": False, "default_reason": "", "confirm": None, "precondition_digest": digest_of_choice,
                            **({"needs_directions": True} if directions else {})})
        approve = next((choice for choice in choices if choice["key"] == "A"), None)
        if approve is not None:      # FC-33.2: the approval and, in the same action, the person's words as a direction to the rest of the request's work
            directed = {**approve, "key": "W", "label": "Approve the whole set with direction", "needs_directions": True, "with_direction": True,
                        "effect": approve["effect"] + " Your words then go, in the same action, to the rest of this request's work as a direction (or are queued as the project's next instruction when nothing is left to run); "
                                                       "if they cannot be sent, the approval still stands and you are told why.",
                        "command": f"forgecommand changeset approve {set_id} --directions \"What the rest of the work should do\""}
            if self._direction_offered(directed, service, principal):
                choices.insert(choices.index(approve) + 1, directed)
        return {**shown, "choices": choices}

    @staticmethod
    def _allowed_choices(choices: Any, viewer: request_authority.Viewer | None, record: Mapping[str, Any]) -> list[Any]:
        """The decisions this reader may make on the request's work: each choice's intent has a level (``request_authority.INTENT_ACCESS``)."""
        if viewer is None:
            return list(choices)
        out = []
        for choice in choices:
            kind, need = request_authority.INTENT_ACCESS.get(str(choice.intent), ("project", "approve"))
            if kind != "project" or (need is not None and viewer.can(plans.project_of(record), str(record.get("principal_id")), need)):
                out.append(choice)
        return out

    @staticmethod
    def _with_digests(choices: Any, service: Any) -> list[dict[str, Any]]:
        out = []
        for choice in choices:
            item = choice.to_object()
            item.pop("command", None)
            digest = None
            if service is not None and choice.intent and choice.target:
                try:
                    digest = service.precondition(choice.intent, choice.target, dict(choice.params))["precondition_digest"]
                except ConductorError:
                    digest = None  # fail closed: a choice without a digest cannot be submitted
            item["precondition_digest"] = digest
            out.append(item)
        return out

    @staticmethod
    def _publication_facts(connection: Any, controller: Any, task: Mapping[str, Any], summary: Mapping[str, Any] | None) -> dict[str, Any] | None:
        """Where a finished task's change can be published and what the controller recorded about it; the commands are the person's to run."""
        if (task["state"] not in _DONE and not task.get("approved")) or summary is None:
            return None
        repository = controller.registry.repositories.get(str(summary["repository_id"]))
        facts: dict[str, Any] = {"published": False, "remote_branch": None, "remote_link": None, "commands": []}
        recorded = RequestFlow._publication(connection, task["task_id"])
        if recorded is not None:
            facts.update(published=recorded["state"] == "VERIFIED", state=recorded["state"], remote=recorded["remote"], remote_branch=recorded["ref"],
                         commit=recorded["commit"][:12], intent_id=recorded["intent_id"])
            if recorded["state"] == "VERIFIED" and repository is not None:
                facts["remote_link"] = remote_branch_link(repository.remote_url, recorded["ref"])
            if recorded["state"] != "VERIFIED":
                facts["commands"] = [f"forgecommand publication publish {recorded['intent_id']}"]
                facts.update(RequestFlow._publication_page_facts(controller, recorded["intent_id"], recorded["state"]))
            return facts
        if repository is not None and summary.get("branch") and summary.get("candidate_sha"):
            git = operator_commands.git_in_checkout(repository.local_checkout)      # quoted path, or plain ``git`` in an API answer (no host path)
            branch, remote = shlex.quote(str(summary["branch"])), shlex.quote(str(repository.authoritative_remote))
            facts["commands"] = [f"{git} log --oneline {shlex.quote(summary['base_sha'][:12] + '..' + str(summary['branch']))}"]
            if repository.remote_url.startswith("LOCAL_ONLY"):
                facts["local_only"] = True
                facts["commands"].append(f"This repository has no remote yet. Add one yourself, then push: {git} remote add {remote} <url> && {git} push {remote} {branch}")
            else:
                facts["commands"].append(f"{git} push {remote} {branch}")
        return facts

    @staticmethod
    def _verify_lock_facts(controller: Any, publication: dict[str, Any] | None, viewer: request_authority.Viewer | None) -> None:
        """PX-1g-3 (L-a): while a recorded publication can still be verified, say whether the controller will contact the remote for this person.  Under the air-gapped lock, or with
        unreadable settings, only the workstation verifies, so the page shows its command instead of "Verify now"."""
        if not publication or not publication.get("intent_id") or publication.get("published") or (viewer is not None and viewer.is_local):
            return
        if SettingsStore(controller.db).current().locked:
            publication["verify_locked"] = True
            publication["verify_command"] = f"forgecommand publication publish {publication['intent_id']}"

    @staticmethod
    def _prepare_publication(controller: Any, task: Mapping[str, Any]) -> dict[str, Any] | None:
        """PX-1g-2: whether the page may offer "Prepare for publishing" (a plan the person checks, then a step-up).  Only a task that waits for approval, belongs to exactly one environment
        execution node and has no publication recorded yet; the controller judges the plan itself when it is read.  The default branch is only named so the page can say it is refused."""
        if task["state"] != "HUMAN_APPROVAL_REQUIRED":
            return None
        db = controller.db
        if db.query("SELECT 1 FROM environment_publication_intents WHERE task_id=?", (task["task_id"],)):
            return None
        nodes = db.query("SELECT repository_id FROM environment_execution_nodes WHERE task_id=? AND node_kind='repository'", (task["task_id"],))
        if len(nodes) != 1:
            return None
        repository = controller.registry.repositories.get(str(nodes[0]["repository_id"]))
        if repository is None:
            return None
        return {"default_branch": str(repository.default_branch), "remote": str(repository.authoritative_remote)}

    @staticmethod
    def _publication_page_facts(controller: Any, intent_id: str, state: str) -> dict[str, Any]:
        """What the page needs to take a publication through attest and verify the way the command line does: the length of the receipt chain (for the verify key)
        and, only while nothing is recorded yet, the commands to run.  A command bundle that has expired or was invalidated is said plainly, never raised."""
        out: dict[str, Any] = {}
        try:
            out["chain_length"] = len(controller.environment_publication_status(intent_id).get("chain_ids") or [1])
        except ConductorError:
            out["chain_length"] = 1
        if state != "PENDING":
            return out
        try:
            out["posix"] = str(controller.environment_publication_commands(intent_id)["posix"]).splitlines()
        except ConductorError:
            out["posix"] = []
            out["commands_unavailable"] = ("The commands for this publication have expired or no longer match the repository, so none are shown. "
                                           f"Nothing was recorded. Ask for the change to be prepared for publishing again, or run `forgecommand publication status {intent_id}` to see why.")
        return out

    @staticmethod
    def _publication_steps(items: list[dict[str, Any]]) -> list[str]:
        steps = []
        for item in items:
            publication = item.get("publication")
            if publication and publication.get("published"):
                steps.append(f"{_step_opening(item)}: published to {publication.get('remote')} {publication.get('remote_branch')}.")
            elif publication and publication.get("local_only"):
                steps.append(f"{_step_opening(item)}: the project has no remote repository, so there is nothing to publish yet. The approved change stays on its branch"
                             + (f" ({(item.get('summary') or {}).get('branch')})" if (item.get("summary") or {}).get("branch") else "") + " in the project's folder.")
            elif publication and publication.get("commands"):
                branch = (item.get("summary") or {}).get("branch")
                steps.append(f"{_step_opening(item)}: the change is on branch {branch}. ForgeCommand never pushes; to publish it, run the commands under the step, From a terminal."
                             if branch else f"{_step_opening(item)}: ForgeCommand never pushes; to publish the change, run the commands under the step, From a terminal.")
        return steps

    def diff(self, request_id: str, task_id: str, *, offset: int, limit: int, service: Any, viewer: request_authority.Viewer | None = None) -> dict[str, Any]:
        record = self._load_readable(request_id, viewer)
        plan_ids = self._plan_ids(record)
        marks = ",".join("?" for _ in plan_ids)
        rows = [] if not plan_ids else self._controller_provider().db.query(f"SELECT 1 FROM plan_nodes WHERE plan_id IN ({marks}) AND task_id=?", (*plan_ids, task_id))
        if not rows:
            name = self._own_step_name(record, task_id)      # (a step of an earlier plan; any other task keeps the id the reader gave)
            raise ConductorError(f"{task_names.in_sentence(task_id, name, start=True) if name else f'Task {task_id!r}'} is not part of request {request_id}, so no diff was shown.")
        return service.review_diff(task_id, max_lines=min(max(limit, 1), DIFF_PAGE_LINES), offset=max(offset, 0))

    # ---- housekeeping
    def sweep(self) -> None:
        """Remove finished requests after 90 days and fail steps a restart orphaned.  Never touches database state or running work."""
        now = self._clock()
        try:
            directory = self._directory()
            if not directory.exists():
                return
            for record in self._all():
                finished = record["state"] in {CANCELLED, FAILED, EXPIRED, ANSWERED}
                if finished and now >= _parse(record.get("state_at") or record["created_at"]) + timedelta(seconds=KEEP_FINISHED_SECONDS):
                    (directory / f"{record['request_id']}.json").unlink(missing_ok=True)
                    (directory / f"{record['request_id']}.lock").unlink(missing_ok=True)      # (FC-33.4a: its start lock goes with it)
                    self._forget_documents(str(record["request_id"]))
                else:
                    self._sync(record)
        except (ConductorError, OSError):
            LOG.warning("requests could not be swept")
        self._settle_stale_directions(now)
        try:
            self.documents.sweep()
        except Exception:  # noqa: BLE001 - housekeeping only
            LOG.warning("documents could not be swept")

    def _forget_documents(self, request_id: str) -> None:
        """A finished request was removed after its keep time: its documents go with it (a request that is still kept never loses one)."""
        try:
            self.documents.remove_for_request(request_id, "the request was removed after its keep time")
        except Exception:  # noqa: BLE001
            LOG.warning("request %s: its documents could not be removed", request_id)

    def _settle_stale_directions(self, now: datetime) -> None:
        """A direction whose decision was lost (the controller restarted while the planner was deciding) applies at the next step, and says so."""
        try:
            for row in self.directions.undecided():
                if row["direction_id"] not in self._deciding and (_age(row["created_at"], now) or 0) > DECISION_TIMEOUT_SECONDS:
                    self.directions.decide(str(row["direction_id"]), "next_step", "controller", "The controller restarted before a decision was made, so the direction applies at the next step.")
        except Exception:  # noqa: BLE001 - housekeeping only
            LOG.warning("undecided directions could not be settled")
