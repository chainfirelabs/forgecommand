"""Jobs that an automation principal submits through a confirmed plan template (FC-21.2, D-060).

A **job** is bounded work that an automation principal asked for with ``job.submit``.  The controller records it durably (``external_jobs``, migration 063; the code name differs because "jobs" already
means integration, documentation and model-routing jobs), plans it with the ordinary request flow, and confirms the plan without a person **only** when the plan template that a person confirmed in
FC-21.1 and the plan both pass, judged again at the moment of confirmation.  Otherwise the plan waits READY for a person, and the job says so.  This module owns:

* ``submit`` (the intent ``job.submit``): the template is judged first, in one write transaction, before anything is created; a refusal creates no request and no job row.  The intent envelope's
  idempotency key is what makes a resubmission return the same job (the intent pipeline stores it), so there is no second key; ``correlation_id`` is only the caller's own reference;
* ``cancel`` (``job.cancel``): before the plan is confirmed the request is cancelled; after, every task that has not ended is cancelled with the controller's own task cancellation, which preserves
  partial work and results;
* ``advance`` / ``on_plan_ready`` / ``sweep``: the automatic confirmation (``WorkPlans.confirm_for_job``), triggered when a plan becomes ready and by a bounded sweep for a restart in between;
  idempotent and never raising into the controller;
* the reads: ``job_view`` and ``result_packet``.  Status and result come only from durable controller records (the request, the plan, the ``tasks`` and ``attempts`` rows and their verification
  records), never from what an agent said.  Anything not named, unreadable, or in doubt is ``UNKNOWN``, which is never success.

**Authority.**  The template takes the place of the asker's own project access for a job's request and never skips it (``RequestFlow._require_job``); an automatic confirmation is not a person's
decision and is recorded as the template's (``JOB_CONFIRMED_BY_TEMPLATE``).  A person with approve can still confirm or discard the plan; that is the person's own audited decision.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping
from urllib.parse import quote

from . import __version__, task_holds
from .errors import ConductorError
from .job_callbacks import CallbackRefused, CallbackUrlInvalid, JobCallbacks
from .job_files import MAX_FETCH_BYTES, Entry, JobFiles, safe_commit, safe_path
from .plan_templates import TEMPLATE_ID, PlanTemplates
from .request_authority import READ, GroupProject
from .request_flow import (APPROVED, CANCELLED, CHECKING, CONFIRMED, EXPIRED, FAILED, NEEDS_CHOICE, PLAN_READY, PLANNING, PUBLISHED, READY_FOR_REVIEW, REJECTED, SORTING, TASK_WORDS,
                           WORKING, _BEFORE_CONFIRM, _CANCELLABLE, _DONE, _ENDED, _REVIEW)
from .security import looks_secret
from .work_plans import RISKS

LOG = logging.getLogger("forgecommand")

POLICY = "external-jobs-1"
JOB_ROUTE_PREFIX = "external-jobs"      # the one place the read routes' prefix is named: GET /api/v1/{prefix}/{job_id} and GET /api/v1/{prefix}/{job_id}/result (GET /api/v1/jobs is the operator's own, admin-only list)
JOB_ID = re.compile(r"^job-[0-9a-f]{16}$")
JOB_ROUTE = re.compile(rf"^{re.escape(JOB_ROUTE_PREFIX)}/(job-[0-9a-f]{{16}})(/result|/files)?$")      # FC-21.4: /files is the fetch route of a file the job produced
FILES_SUFFIX, RESULT_SUFFIX = "/files", "/result"
FILE_PARAMETERS = ("commit", "path")       # the two options of the fetch route, besides contract_version
MAX_PRODUCERS = 200
ROLES = ("implementation", "documentation", "review", "planning")
CORRELATION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
MAX_OBJECTIVE = 4_000
MAX_REASON = 500
MAX_SUMMARY = 2_000
MAX_FILES = 500
MAX_EVENT_BYTES = 8_192
HELD_RECHECK_SECONDS = 60          # a held plan is not judged again sooner than this
SWEEP_WINDOW = timedelta(hours=2)  # a plan lives 30 minutes; only jobs this young can still be waiting for confirmation
SWEEP_LIMIT = 25
ORPHAN_AGE = timedelta(minutes=2)      # a request that names a job but has no job row this long after it was made was left by a crash between the two writes
ORPHAN_SCAN_SECONDS = 60               # the request files are read at most this often by the sweep
SCHEMA_VERSION, CONTRACT_VERSION = "1.0", "1"
SUPPORTED_CONTRACT_VERSIONS = ("1",)                  # FC-21.3 (D-061): the contract versions this controller speaks; a request names one with params.contract_version (intents) or ?contract_version= (reads)
CONTRACT_ROUTE_PATH = f"{JOB_ROUTE_PREFIX}/contract"  # GET /api/v1/external-jobs/contract: the versions the controller supports (no job data; the path cannot match a job id)
CONTRACT_PARAMETER = "contract_version"
FEATURES = ("completion-callback",)      # the optional features this controller advertises on the contract read (addendum 1); a controller where callbacks are impossible still lists it, and the registration refusal says why
UNSUPPORTED_CONTRACT_VERSION = "unsupported_contract_version"   # the error code of a read that names a version the controller does not speak

QUEUED, RUNNING, SUCCEEDED, NEEDS_HUMAN, BLOCKED, UNKNOWN = "QUEUED", "RUNNING", "SUCCEEDED", "NEEDS_HUMAN", "BLOCKED", "UNKNOWN"
JOB_FAILED, JOB_CANCELLED = "FAILED", "CANCELLED"
STATUSES = (QUEUED, PLANNING, NEEDS_HUMAN, RUNNING, SUCCEEDED, JOB_FAILED, JOB_CANCELLED, BLOCKED, UNKNOWN)
FINAL = frozenset({SUCCEEDED, JOB_FAILED, JOB_CANCELLED})
CONFIRMED_BY_TEMPLATE, HELD_FOR_PERSON, CANCEL_REQUESTED = "CONFIRMED_BY_TEMPLATE", "HELD_FOR_PERSON", "CANCEL_REQUESTED"
_BLOCKED_TASKS = frozenset({"BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "POLICY_BLOCKED", "STALLED"})
_DOUBT_TASKS = frozenset({"RECONCILE_PENDING", "REMOTE_DIVERGENCE"})
_NOT_STARTED = frozenset({"QUEUED", "READY"})
_BEFORE_VERIFICATION = frozenset({"QUEUED", "READY", "LEASED", "RUNNING", "RESULT_PENDING", "REWORK", "CANCEL_REQUESTED", "CANCELED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "POLICY_BLOCKED", "STALLED"})
TEMPLATE_HIGH_RISK_WORDS = "This is a high-risk job and its plan was confirmed by a plan template, so no task starts until an administrator releases it."
# A high-risk job whose tasks are not held (a person confirmed its plan, or an administrator released it) waits for nobody: it reads RUNNING, and this says when its tasks start.
HIGH_RISK_WORDS = ("This is a high-risk job. A person confirmed its plan, or an administrator released it, so the controller starts its tasks on its next scheduling pass.")


class JobRefused(ConductorError):
    """A plain refusal about a job; nothing was created or changed."""


class FileNotListed(JobRefused):
    """The (commit, path) pair is not one of this job's file artifacts.  Answers 404 and never says whether the path exists."""


class FileTooLarge(JobRefused):
    """The file is listed but larger than the fetch route serves.  Answers 413."""


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _parse_iso(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def _identity(value: Any) -> str | None:
    """A recorded identity as text, or ``None`` when nothing was recorded (empty, or the placeholder ``unknown``).  Never a guess."""
    text = _words(value, 200)
    return None if not text or text.lower() in {"unknown", "none", "null"} else text


def _role(value: Any) -> str:
    """The role a plan node recorded, in the contract's words: documentation and review stay, everything else a worker does (implementation, tests, refactoring) is ``implementation``."""
    return str(value) if value in {"documentation", "review"} else "implementation"


def _words(value: Any, limit: int = 300) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def contract_version_refusal(value: Any) -> str | None:
    """The plain refusal for a ``contract_version`` this controller does not speak, or ``None`` when it is one it does.  Only a text value can be a version: ``""``, a number and ``null`` are refused."""
    if isinstance(value, str) and value in SUPPORTED_CONTRACT_VERSIONS:
        return None
    shown = _words(value, 40) if isinstance(value, str) else _words(json.dumps(value, default=str), 40)
    return (f"The job contract version {shown!r} is not supported, so nothing was done. This controller supports: {', '.join(SUPPORTED_CONTRACT_VERSIONS)}. "
            f"Send {CONTRACT_PARAMETER} as one of those (as text), or leave it out to get the default, then try again.")


def contract_document() -> dict[str, Any]:
    """The answer of ``GET /api/v1/external-jobs/contract``: which contract versions are supported and which is current.  It holds no job data."""
    return {"schema_version": SCHEMA_VERSION, "supported_contract_versions": list(SUPPORTED_CONTRACT_VERSIONS), "current": CONTRACT_VERSION, "features": list(FEATURES)}


# ====================================================================================================== status (pure)
def derive_status(view: Mapping[str, Any] | None, events: list[Mapping[str, Any]], risk: str, template_hold: bool = False) -> tuple[str, str | None, list[str]]:
    """``(status, reason, needs)`` of a job from the request's derived view and the job's events.  Pure.

    ``template_hold`` (ECO-D-242) is true while any task of the job carries the hold a plan template's confirmation of a high-risk plan puts on it (the caller reads it from the hold ledger).

    ``view`` is the request view the controller derives from its own records on every read (``None`` when it could not be read); ``events`` are the job's ledger events, oldest first.  The
    mapping follows the frozen contract; anything it does not name, and any state that is in doubt, is ``UNKNOWN`` with a reason, and ``SUCCEEDED`` needs every task row done."""
    if view is None:
        return UNKNOWN, "The controller could not read this job's request, so what it is doing is not known. Nothing is reported as done. Try again; if it keeps failing, check the controller with: forgecommand doctor", []
    kinds = [str(event["kind"]) for event in events]
    cancel_requested = CANCEL_REQUESTED in kinds
    held = [event for event in events if event["kind"] == HELD_FOR_PERSON]
    confirmed_by_template = CONFIRMED_BY_TEMPLATE in kinds
    state = str(view.get("state"))
    tasks = [task for task in (view.get("tasks") or []) if isinstance(task, Mapping)]
    reason = _words(view.get("reason"), 400) or None
    if state == SORTING:
        return QUEUED, "The job is waiting to be planned.", []
    if state == PLANNING:
        return PLANNING, "The controller is preparing a plan for the job.", []
    if state == PLAN_READY:
        if held and not confirmed_by_template:
            needs = [str(item) for item in (json.loads(str(held[-1]["details_json"])).get("refusals") or [])][:8] if held[-1].get("details_json") else []
            return NEEDS_HUMAN, "The plan did not pass the plan template, so it waits for a person with approve on the project to confirm or discard it.", needs
        return PLANNING, "The plan is ready and is being checked against the plan template.", []
    if state == CANCELLED:
        return JOB_CANCELLED, reason or "The job was canceled before anything was started.", []
    if state == FAILED and tasks and any(str(task.get("state")) == "FAILED" for task in tasks):
        failed = sum(1 for task in tasks if str(task.get("state")) == "FAILED")
        return JOB_FAILED, f"{failed} of {len(tasks)} task(s) failed the controller's checks.", []
    if state in {FAILED, EXPIRED}:
        return JOB_FAILED, reason or ("The plan expired before it was confirmed, so nothing was started." if state == EXPIRED else "The job could not be finished."), []
    if state not in {CONFIRMED, WORKING, CHECKING, READY_FOR_REVIEW, APPROVED, PUBLISHED, REJECTED}:
        return UNKNOWN, f"The job's request is in a state this controller does not map ({_words(state, 40)}), so it is not reported as anything else. Check the request on the dashboard.", []
    # the plan was confirmed: the tasks decide, read from the tasks table
    if not tasks:
        return UNKNOWN, "The plan was confirmed but no task of it can be read, so what the job is doing is not known. Nothing is reported as done.", []
    states = [str(task.get("state")) for task in tasks]
    doubt = [item for item in states if item in _DOUBT_TASKS or item not in TASK_WORDS]
    if doubt:
        return UNKNOWN, ("A task is in a state that is not settled (" + ", ".join(sorted({_words(item, 40) for item in doubt})) + "), so the job is not reported as anything else. "
                         "The controller keeps trying to reconcile it; check again shortly."), []
    ended = all(item in _ENDED for item in states)
    if ended:
        if any(item == "FAILED" for item in states):
            return JOB_FAILED, f"{sum(1 for item in states if item == 'FAILED')} of {len(states)} task(s) failed the controller's checks.", []
        if any(item == "CANCELED" for item in states):
            return JOB_CANCELLED, f"{sum(1 for item in states if item == 'CANCELED')} of {len(states)} task(s) were canceled; the work of the others is kept.", []
        if all(item in _DONE for item in states) and state in {CONFIRMED, WORKING, CHECKING, APPROVED, PUBLISHED}:
            return SUCCEEDED, f"All {len(states)} task(s) were accepted by the controller.", []
    if cancel_requested:
        return JOB_CANCELLED, "A cancel was requested; tasks that had not ended are stopping and their work is kept.", []
    if template_hold:
        return NEEDS_HUMAN, TEMPLATE_HIGH_RISK_WORDS, []
    if state in {APPROVED, PUBLISHED}:
        if any(item in _REVIEW for item in states):
            return NEEDS_HUMAN, ("A person approved the change, but ForgeCommand is not merging or publishing it (SHADOW mode, or publication is a manual step), so the job does not report success."), []
        return UNKNOWN, "The request says the work was approved, but not every task is done in the controller's own records, so the job is not reported as succeeded.", []
    if any(item in _REVIEW for item in states) or state in {READY_FOR_REVIEW, REJECTED}:
        return NEEDS_HUMAN, "A change needs a person's review before anything is merged or published. The controller never approves changed work for a job.", []
    if risk in {"HIGH", "CRITICAL"} and all(item in _NOT_STARTED for item in states):      # (ECO-D-242: only the template hold above waits for a person; this does not)
        return RUNNING, HIGH_RISK_WORDS, []
    blocked = [task for task in tasks if str(task.get("state")) in _BLOCKED_TASKS]
    if blocked:
        return BLOCKED, "; ".join(dict.fromkeys(str(TASK_WORDS.get(str(task["state"]), task["state"])) for task in blocked))[:400], []
    if state == NEEDS_CHOICE:
        return UNKNOWN, "The request is waiting for a choice that only a person can make.", []
    return RUNNING, None, []


# ====================================================================================================== the ledger
class ExternalJobs:
    """Record, advance, cancel and read jobs.  The database is the only state; nothing is cached."""

    def __init__(self, database: Any, *, requests_provider: Callable[[], Any], work_plans_provider: Callable[[], Any], controller_provider: Callable[[], Any],
                 execution: Callable[[], Any] | None = None, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._requests = requests_provider
        self._plans = work_plans_provider
        self._controller = controller_provider
        self._execution = execution or contextlib.nullcontext
        self._clock = clock or (lambda: datetime.now(UTC))
        self.templates = PlanTemplates(database, clock=self._clock)
        self._files_cache: JobFiles | None = None
        self._last_orphan_scan: datetime | None = None
        self._judged_held: dict[str, datetime] = {}      # when a held plan was last judged (memory only: after a restart it is judged once more)
        self.callbacks = JobCallbacks(database, clock=self._clock)      # the optional completion callback (FC-28); polling stays the authority

    def _now(self) -> datetime:
        return self._clock().astimezone(UTC)

    # ---- the rows
    def job_row(self, job_id: str, connection: Any | None = None) -> dict[str, Any] | None:
        if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
            return None
        rows = self.db.query("SELECT * FROM external_jobs WHERE job_id=?", (job_id,), connection=connection)
        return dict(rows[0]) if rows else None

    def job_for_request(self, request_id: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM external_jobs WHERE request_id=?", (request_id,))
        return dict(rows[0]) if rows else None

    def events(self, job_id: str, connection: Any | None = None) -> list[dict[str, Any]]:
        return [dict(row) for row in self.db.query("SELECT event_id,job_id,kind,details_json,actor,created_at FROM external_job_events WHERE job_id=? ORDER BY event_id", (job_id,), connection=connection)]

    def _add_event(self, connection: Any, job_id: str, kind: str, details: Mapping[str, Any], actor: str) -> None:
        text = json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        if len(text.encode("utf-8")) > MAX_EVENT_BYTES:
            text = json.dumps({"truncated": True, "kind": kind}, sort_keys=True)
        connection.execute("INSERT INTO external_job_events(job_id,kind,details_json,actor,created_at) VALUES(?,?,?,?,?)", (job_id, kind, text, actor[:128], _iso(self._now())))

    @staticmethod
    def binding(job: Mapping[str, Any]) -> dict[str, Any]:
        """The job as ``RequestFlow`` and ``WorkPlans.confirm_for_job`` read it, built only from the ledger row."""
        key = "repository_id" if job["target_kind"] == "repository" else "group_id"
        return {"job_id": job["job_id"], "principal_id": job["principal_id"], "template_id": job["template_id"], "template_version": int(job["template_version"]),
                "target": {key: job["target_id"]}, "risk": job["risk"], "request_id": job["request_id"]}

    # ---- submitting
    def submit(self, principal_id: str, params: Mapping[str, Any], *, intent_id: str | None) -> dict[str, Any]:
        """Start a job.  Judged first and creates nothing when refused.  Returns the job id, the request id, the status and a message."""
        template_id = str(params["template_id"])
        objective = str(params["objective"]).strip()
        risk = str(params["risk"])
        correlation = params.get("correlation_id")
        document_ids = list(params.get("document_ids") or [])
        if not TEMPLATE_ID.fullmatch(template_id) or risk not in RISKS or not 1 <= len(objective) <= MAX_OBJECTIVE or looks_secret(objective):
            raise JobRefused("The job was not accepted: it needs a plan template id, a risk level and an objective of 1 to 4,000 characters that holds no secret. Nothing was started.")
        with self.db.transaction() as connection:      # BEGIN IMMEDIATE: one snapshot for the whole judgement, before anything is created
            row = self.templates.latest(template_id, connection)
            target = {} if row is None else ({"repository_id": str(row["target_id"])} if row["target_kind"] == "repository" else {"group_id": str(row["target_id"])})
            refusals = self.templates.judge(connection, template_id, principal_id=principal_id, target=target, risk=risk)
        if refusals or row is None:
            raise JobRefused(" ".join(refusals) or "There is no plan template with that id. Nothing was started.")
        if document_ids:
            self._check_documents(principal_id, document_ids)
        callback_url = params.get("callback_url")
        callback: dict[str, Any] | None = None
        if callback_url is not None:      # (judged before anything is created, in the same way as the template: a refusal creates no request and no job row, and its words never repeat the URL)
            try:
                callback = self.callbacks.check_url(principal_id, callback_url)
            except CallbackUrlInvalid as exc:
                raise ConductorError(str(exc)) from None
            except CallbackRefused as exc:
                raise JobRefused(str(exc)) from None
        job_id = "job-" + secrets.token_hex(8)
        binding = {"job_id": job_id, "principal_id": principal_id, "template_id": template_id, "template_version": int(row["version"]), "target": target, "risk": risk}
        requests = self._requests()
        from .projects import WorkProjects, new_id as new_work_project_id
        from .project_messages import member_of
        work_project_id = new_work_project_id()      # FC-30: a job's request starts a work project of its own, owned by the automation principal
        result = requests.submit(principal_id, objective, target.get("repository_id"), risk, kind="WORK", document_ids=document_ids or None, group_id=target.get("group_id"), job=binding,
                                 work_project_id=work_project_id)
        request_id = str(result["request_id"])
        try:      # (bookkeeping: if it fails, the linker maps the request from the file's own field)
            WorkProjects(self.db, self._now).register_submitted(request_id, work_project_id, objective, member_of(self.db, principal_id), principal_id)
        except Exception:  # noqa: BLE001
            LOG.warning("job %s: its request could not be linked to a work project now; the linker will do it", job_id)
        try:
            with self.db.transaction() as connection:
                connection.execute(
                    "INSERT INTO external_jobs(job_id,principal_id,template_id,template_version,target_kind,target_id,risk,objective,correlation_id,document_ids_json,request_id,intent_id,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (job_id, principal_id, template_id, int(row["version"]), str(row["target_kind"]), str(row["target_id"]), risk, objective, correlation, json.dumps(document_ids),
                     request_id, intent_id or "none", _iso(self._now())))
                self.db.audit(connection, actor=principal_id, event_type="JOB_SUBMITTED", reason=f"job {job_id} submitted under plan template {template_id}", controller_version=__version__,
                              policy_version=POLICY, details={"job_id": job_id, "request_id": request_id, "template_id": template_id, "template_version": int(row["version"]),
                                                              "target_kind": str(row["target_kind"]), "target_id": str(row["target_id"]), "risk": risk, "documents": len(document_ids),
                                                              "correlation_id": correlation,
                                                              **({"callback": {"host": callback["host"], "transport": callback["transport"], "url_sha256": callback["digest"]}} if callback else {})})
                if callback is not None:
                    self.callbacks.record(connection, job_id, principal_id, str(callback_url), callback)
        except Exception as exc:  # noqa: BLE001 - a request with no job behind it must not be left planning
            with contextlib.suppress(Exception):
                requests.cancel(principal_id, False, request_id, "the job could not be recorded", human=False)
            LOG.warning("job %s could not be recorded", job_id)
            raise ConductorError("The job could not be recorded, so it was canceled before anything was started. Try again; if it keeps failing, check the controller with: forgecommand doctor") from exc
        self.advance_safe(job_id)      # (a plan that was ready before the job existed, as in a fast planner, is confirmed now)
        view = self.job_view(job_id)
        return {"job_id": job_id, "request_id": request_id, "status": view["job"]["status"], "message": "The job was accepted. ForgeCommand is planning it; follow it with the job's status. "
                "The plan is confirmed without a person only if it stays inside the plan template; otherwise it waits for one."}

    def _check_documents(self, principal_id: str, document_ids: list[str]) -> None:
        """The documents a job may carry, judged before anything is created: the submitting principal's own, unattached uploads, with no secret-scan finding (there is no person to choose "send anyway",
        so a finding is a refusal)."""
        documents = self._requests().documents
        for document_id in document_ids:
            rows = self.db.query("SELECT name,uploader,request_id,removed_at,scan_status,scan_summary FROM request_documents WHERE document_id=?", (document_id,))
            if rows and rows[0]["uploader"] == principal_id and rows[0]["request_id"] is None and not rows[0]["removed_at"] and rows[0]["scan_status"] == "findings":
                raise JobRefused(f"The file {_words(rows[0]['name'], 80)!r} may contain secrets ({_words(rows[0]['scan_summary'], 200)}), and a job cannot send a file with findings because no person is there to "
                                 "approve it. Nothing was started. Remove the secrets from the file, upload it again, and submit the job again.")
        documents.check_attachable(principal_id, document_ids, ())

    # ---- automatic confirmation
    def on_plan_ready(self, plan_id: str) -> None:
        """Called after a plan is saved READY: if the plan is a job's, judge it against the template.  Never raises."""
        try:
            record = self._plans()._load(plan_id)
            request_id = record.get("request_id")
            job = self.job_for_request(str(request_id)) if request_id else None
        except Exception:  # noqa: BLE001 - not a job's plan, or unreadable: nothing to do here
            return
        if job is not None:
            self.advance_safe(str(job["job_id"]))

    def advance_safe(self, job_id: str) -> str | None:
        try:
            return self.advance(job_id)
        except Exception:  # noqa: BLE001 - nothing may escape into the planner thread or the controller loop
            LOG.warning("job %s: the automatic confirmation failed unexpectedly", job_id)
            return None

    def advance(self, job_id: str) -> str | None:
        """Judge the job's ready plan against its template and confirm it only if both pass.  Returns ``CONFIRMED``, ``HELD`` or ``None`` (nothing to do).  Idempotent."""
        job = self.job_row(job_id)
        if job is None:
            return None
        with self._execution():      # (the lock a revocation or a cancel also takes: they cannot interleave with the judgement)
            events = self.events(job_id)
            kinds = {event["kind"] for event in events}
            if kinds & {CONFIRMED_BY_TEMPLATE, CANCEL_REQUESTED}:
                return None
            requests, plans = self._requests(), self._plans()
            record = requests._load(str(job["request_id"]))
            plan_id = record.get("plan_id")
            if not plan_id or record.get("objective_plan_id") or record.get("state") != PLANNING:
                return None
            held = [event for event in events if event["kind"] == HELD_FOR_PERSON]
            last = self._judged_held.get(job_id)
            if held and last is not None and self._now() - last < timedelta(seconds=HELD_RECHECK_SECONDS):
                return None
            if isinstance(record.get("previous"), dict):      # a corrected plan that replaces earlier work is a person's decision
                return self._hold(job, held, ["This plan replaces earlier work for the job, which a template never confirms. Nothing was started. A person can look at the plan and decide."])
            result = plans.confirm_for_job(str(plan_id), self.binding(job), self.templates)
            outcome = result.get("outcome")
            if outcome == "HELD":
                return self._hold(job, held, list(result.get("refusals") or []))
            if outcome == "CONFIRMED":
                try:
                    requests.note_confirmed(str(plan_id), result, str(job["principal_id"]))
                except Exception:  # noqa: BLE001 - the plan is confirmed and recorded; linking the request is bookkeeping (the request view repairs it from the plan)
                    LOG.warning("job %s: its request could not be linked to the confirmed plan", job_id)
                with self.db.transaction() as connection:
                    self._add_event(connection, job_id, CONFIRMED_BY_TEMPLATE, {"template_id": result["template_id"], "template_version": result["template_version"],
                                                                                 "spec_sha256": result["spec_sha256"], "plan_id": str(plan_id), "plan_digest": result["plan_digest"],
                                                                                 "objective_plan_id": result.get("objective_plan_id")}, "controller")
                    self.db.audit(connection, actor="controller", event_type="JOB_CONFIRMED_BY_TEMPLATE", reason=f"the plan of job {job_id} was confirmed by plan template {result['template_id']}",
                                  controller_version=__version__, policy_version=POLICY,
                                  details={"job_id": job_id, "principal_id": job["principal_id"], "template_id": result["template_id"], "template_version": result["template_version"],
                                           "spec_sha256": result["spec_sha256"], "plan_id": str(plan_id), "plan_digest": result["plan_digest"]})
                return "CONFIRMED"
            return None      # (already confirmed by a person, or not ready: the person's own decision stands and is audited as theirs)

    def _hold(self, job: Mapping[str, Any], held: list[Mapping[str, Any]], refusals: list[str]) -> str:
        sentences = [_words(item, 600) for item in refusals][:8]
        if len(self._judged_held) > 1024:
            self._judged_held.clear()
        self._judged_held[str(job["job_id"])] = self._now()
        previous = json.loads(str(held[-1]["details_json"])).get("refusals") if held else None
        if previous != sentences:      # (only a change is a new fact: a held plan judged every minute does not fill the ledger)
            with self.db.transaction() as connection:
                self._add_event(connection, str(job["job_id"]), HELD_FOR_PERSON, {"refusals": sentences}, "controller")
                self.db.audit(connection, actor="controller", event_type="JOB_HELD_FOR_PERSON", reason=f"the plan of job {job['job_id']} did not pass its plan template, so it waits for a person",
                              controller_version=__version__, policy_version=POLICY, details={"job_id": job["job_id"], "template_id": job["template_id"], "refusals": sentences})
        return "HELD"

    def sweep(self) -> int:
        """Judge the ready plans of recent jobs that were not confirmed (a restart between planning and confirmation).  Bounded, idempotent, never raises.  Returns how many were confirmed."""
        confirmed = 0
        self.sweep_orphans()
        try:
            cutoff = _iso(self._now() - SWEEP_WINDOW)
            rows = self.db.query(
                "SELECT job_id FROM external_jobs j WHERE created_at>=? AND NOT EXISTS(SELECT 1 FROM external_job_events e WHERE e.job_id=j.job_id AND e.kind IN ('CONFIRMED_BY_TEMPLATE','CANCEL_REQUESTED')) "
                "ORDER BY created_at DESC LIMIT ?", (cutoff, SWEEP_LIMIT))
        except Exception:  # noqa: BLE001
            LOG.warning("jobs waiting for confirmation could not be listed")
            return 0
        for row in rows:
            if self.advance_safe(str(row["job_id"])) == "CONFIRMED":
                confirmed += 1
        return confirmed

    def sweep_orphans(self) -> int:
        """Cancel requests that name a job (``job_id`` on the request) with no ``external_jobs`` row, older than two minutes: a crash between creating the request and recording the job left them.
        Only a request that is still before its plan is confirmed is cancelled, with a plain reason and an audit row; a plan a person already confirmed is left alone.  Bounded, never raises."""
        now = self._now()
        if self._last_orphan_scan is not None and now - self._last_orphan_scan < timedelta(seconds=ORPHAN_SCAN_SECONDS):
            return 0
        self._last_orphan_scan = now
        cancelled = 0
        try:
            requests = self._requests()
            for record in requests._all():
                job_id = record.get("job_id")
                created = _parse_iso(record.get("created_at"))
                if not job_id or created is None or now - created < ORPHAN_AGE or self.job_row(str(job_id)) is not None:
                    continue
                try:
                    if requests._phase(record) not in _BEFORE_CONFIRM:
                        continue
                    requests.cancel(str(record["principal_id"]), False, str(record["request_id"]),
                                    "The job was never recorded (the controller stopped while accepting it), so nothing was started. Submit the job again.", human=False)
                    with self.db.transaction() as connection:
                        self.db.audit(connection, actor="controller", event_type="JOB_ORPHAN_CANCELLED", reason=f"request {record['request_id']} named job {job_id}, which was never recorded, so it was canceled",
                                      controller_version=__version__, policy_version=POLICY, details={"job_id": str(job_id), "request_id": str(record["request_id"]), "principal_id": str(record["principal_id"])})
                    cancelled += 1
                except Exception:  # noqa: BLE001 - one request that cannot be cancelled must not stop the others
                    LOG.warning("request %s: an orphaned job request could not be canceled", record.get("request_id"))
                if cancelled >= SWEEP_LIMIT:
                    break
        except Exception:  # noqa: BLE001
            LOG.warning("requests that name an unrecorded job could not be checked")
        return cancelled

    # ---- cancelling
    def cancel(self, principal_id: str, job_id: str, reason: str | None) -> dict[str, Any]:
        """Cancel a job its own principal submitted.  Before the plan is confirmed the request is cancelled; after, every task that has not ended is cancelled and its work is kept."""
        job = self.job_row(job_id)
        if job is None or job["principal_id"] != principal_id:
            raise JobRefused(f"Job {_words(job_id, 40)} is not known to you. Check the job id.")
        requests, controller = self._requests(), self._controller()
        with self._execution():
            if any(event["kind"] == CANCEL_REQUESTED for event in self.events(job_id)):
                return {"job_id": job_id, "already_cancelled": True, "message": "This job was already canceled, so nothing changed. Its status and what was kept are in the job's result."}
            record = requests._load(str(job["request_id"]))
            phase = requests._phase(record)
            cancelled: list[str] = []
            failed: list[str] = []
            if phase in _BEFORE_CONFIRM or phase == CANCELLED:
                outcome = requests.cancel(principal_id, False, str(job["request_id"]), reason, human=False)
                stage = "before_confirm"
                if outcome.get("already_cancelled"):
                    return {"job_id": job_id, "already_cancelled": True, "message": "This job's request was already canceled, so nothing changed."}
            else:
                from .intents import ledger_actor      # (intents imports this module; the job's automation principal goes on the cancel rows in ledger form)
                stage = "after_confirm"
                for item in requests._tasks(record, self._now()):
                    if str(item["state"]) in _CANCELLABLE and str(item["state"]) not in _ENDED:
                        try:
                            controller.cancel_task(str(item["task_id"]), actor=ledger_actor(principal_id), reason=reason or None, actor_kind="automation")
                            cancelled.append(str(item["task_id"]))
                        except ConductorError:
                            failed.append(str(item["task_id"]))
            with self.db.transaction() as connection:
                self._add_event(connection, job_id, CANCEL_REQUESTED, {"stage": stage, "reason": _words(reason, MAX_REASON) or None, "cancelled_tasks": cancelled[:64], "not_cancelled_tasks": failed[:64]},
                                principal_id)
                self.db.audit(connection, actor=principal_id, event_type="JOB_CANCELLED", reason=f"job {job_id} was canceled by its automation principal", controller_version=__version__,
                              policy_version=POLICY, details={"job_id": job_id, "stage": stage, "cancelled_tasks": cancelled[:64], "not_cancelled_tasks": failed[:64]})
        message = ("Canceled before anything was started. Nothing was created or changed." if stage == "before_confirm"
                   else f"Cancel requested for {len(cancelled)} task(s); work already done is kept and listed in the job's result." + (f" {len(failed)} task(s) could not be stopped yet; a person can cancel them." if failed else ""))
        return {"job_id": job_id, "already_cancelled": False, "stage": stage, "cancelled_tasks": cancelled, "not_cancelled_tasks": failed, "message": message}

    # ---- reading
    def can_read(self, job: Mapping[str, Any], principal_id: str, is_human: bool, viewer: Any) -> bool:
        """The job's own principal; or a person who is an administrator (or the workstation), or who may read every repository the job's target covers.  An automation principal sees only its own
        jobs.  Anyone else is told the job is not known."""
        if principal_id == job["principal_id"]:
            return True
        if not is_human or viewer is None or viewer.blocked:
            return False
        if viewer.admin or viewer.sees_all:
            return True
        members = self.members_of(job)
        return bool(members) and viewer.level(GroupProject(tuple(members)), None) >= READ

    def members_of(self, job: Mapping[str, Any]) -> list[str]:
        """The repositories the job's work is for: the one repository, or the group as it was when the job was asked for."""
        if job["target_kind"] == "repository":
            return [str(job["target_id"])]
        try:
            record = self._requests()._load(str(job["request_id"]))
            return [str(item) for item in (record.get("group") or {}).get("members") or []]
        except ConductorError:
            return self.templates.members_of("group", str(job["target_id"]))

    def _request_view(self, job: Mapping[str, Any]) -> dict[str, Any] | None:
        try:
            return self._requests().get(str(job["request_id"]))
        except Exception:  # noqa: BLE001 - an unreadable request is UNKNOWN, never success
            return None

    def job_view(self, job_id: str) -> dict[str, Any]:
        """The job as a client reads it, derived now from the controller's records."""
        return {key: value for key, value in self._job_parts(job_id)[0].items()}

    def _template_held(self, task_ids: list[str]) -> bool:
        """True while any of these tasks carries the hold of a template-confirmed high-risk plan (ECO-D-242).  A hold that cannot be read is not reported as none: the answer is then True, the safe side."""
        if not task_ids:
            return False
        try:
            with self.db.read_session() as connection:
                return any(task_holds.is_template_high_risk(hold) for hold in task_holds.held_among(connection, task_ids).values())
        except Exception:  # noqa: BLE001 - an unreadable hold ledger keeps the job waiting for a person
            return True

    def _job_parts(self, job_id: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """``(the job as a client reads it, the request view it was derived from)``."""
        job = self.job_row(job_id)
        if job is None:
            raise JobRefused(f"Job {_words(job_id, 40)} is not known to you. Check the job id.")
        events = self.events(job_id)
        view = self._request_view(job)
        status, reason, needs = derive_status(view, events, str(job["risk"]), self._template_held([str(task.get("task_id")) for task in (view or {}).get("tasks") or []]))
        tasks = [{"task_id": str(task["task_id"]), "state": str(task["state"]), "words": str(TASK_WORDS.get(str(task["state"]), task["state"]))} for task in (view or {}).get("tasks") or []][:64]
        stamps = [str(job["created_at"]), *(str(event["created_at"]) for event in events)] + ([str(view["state_since"])] if view and view.get("state_since") else [])
        started = self._first_start([task["task_id"] for task in tasks])
        stopping = any(task["state"] == "CANCEL_REQUESTED" for task in tasks)
        completed = max(stamps) if status in FINAL and not stopping else None      # (FC-21.4, B3: set when the job is final, from the controller's own records)
        return {"schema_version": SCHEMA_VERSION, "contract_version": CONTRACT_VERSION, "job": {
            "job_id": job["job_id"], "correlation_id": job["correlation_id"], "template_id": job["template_id"], "template_version": int(job["template_version"]),
            "target": {"kind": job["target_kind"], "id": job["target_id"]}, "risk": job["risk"], "status": status, "reason": reason, "needs": needs,
            "request_id": job["request_id"], "plan_id": (view or {}).get("plan_id"), "tasks": tasks, "created_at": job["created_at"], "updated_at": max(stamps),
            "document_ids": json.loads(str(job["document_ids_json"])), "started_at": started, "completed_at": completed, "callback": self.callbacks.read_view(str(job["job_id"]))}}, view

    def callback_status(self, job_id: str) -> tuple[str, bool] | None:
        """``(status, final)`` of a job as the result read would say it, derived now (what the callback sweep recomputes); ``None`` when it cannot be read.  Changes nothing."""
        try:
            job = self._job_parts(job_id)[0]["job"]
        except Exception:  # noqa: BLE001 - an unreadable job is skipped by the sweep, never reported as anything
            return None
        stopping = any(task["state"] == "CANCEL_REQUESTED" for task in job["tasks"])
        return str(job["status"]), bool(job["status"] in FINAL and not stopping)

    def sweep_callbacks(self) -> int:
        """Queue the callback events the jobs' derived statuses call for (bounded, throttled, never raises); returns how many were queued."""
        return self.callbacks.sweep(self.callback_status)

    def _first_start(self, task_ids: list[str]) -> str | None:
        """When the first attempt of the job's tasks started (the attempt record's own time), or ``None`` when no attempt has started."""
        if not task_ids:
            return None
        try:
            marks = ",".join("?" for _ in task_ids)
            rows = self.db.query(f"SELECT MIN(started_at) AS first FROM attempts WHERE started_at IS NOT NULL AND task_id IN ({marks})", tuple(task_ids))
            return str(rows[0]["first"]) if rows and rows[0]["first"] else None
        except Exception:  # noqa: BLE001 - an unreadable record is "not recorded", never a guess
            return None

    def result_packet(self, job_id: str) -> dict[str, Any]:
        """The job's result, from the controller's records: status, what changed, the controller's checks, decisions, risks, artifacts, and (after a cancel) what was kept."""
        shown, _view = self._job_parts(job_id)
        job = shown["job"]
        status = job["status"]
        events = self.events(job_id)
        task_ids = [task["task_id"] for task in job["tasks"]]
        files: list[dict[str, Any]] = []
        checks: list[dict[str, Any]] = []
        artifacts: list[dict[str, Any]] = []
        risks: list[str] = []
        truncated = False
        commits: dict[str, list[str]] = {}
        attempts: dict[str, list[str]] = {}
        try:
            for task in job["tasks"]:
                found = self.db.query("SELECT attempt_id,attempt_number,result_commit_sha,verification_json FROM attempts WHERE task_id=? ORDER BY attempt_number", (task["task_id"],))
                attempts[task["task_id"]] = [str(item["attempt_id"]) for item in found]
                for item in found:
                    if item["result_commit_sha"]:
                        commits.setdefault(task["task_id"], []).append(str(item["result_commit_sha"]))
                latest = found[-1] if found else None
                try:
                    verification = json.loads(str(latest["verification_json"])) if latest is not None and latest["verification_json"] else {}
                except ValueError:
                    verification = {}
                verified = isinstance(verification, dict) and verification.get("status") == "VERIFIED" and isinstance(verification.get("candidate_sha"), str)
                if verified:
                    for path in verification.get("changed_files") or []:
                        if isinstance(path, str):
                            if len(files) >= MAX_FILES:
                                truncated = True
                            else:
                                files.append({"path": _words(path, 300), "change": "CHANGED"})
                    for check in verification.get("checks") or []:
                        if isinstance(check, Mapping):
                            checks.append({"name": _words(check.get("command"), 300) or "check", "outcome": "PASSED" if check.get("passed") else "FAILED"})
                    commits.setdefault(task["task_id"], [])
                    if verification["candidate_sha"] not in commits[task["task_id"]]:
                        commits[task["task_id"]].append(verification["candidate_sha"])
                else:
                    checks.append({"name": f"The controller's checks for task {task['task_id']}", "outcome": "NOT_RUN" if task["state"] in _BEFORE_VERIFICATION else "UNKNOWN"})
        except Exception:  # noqa: BLE001 - unreadable records are said to be unknown, never filled in
            checks.append({"name": "The controller's checks", "outcome": "UNKNOWN"})
            risks.append("Some of the controller's records for this job could not be read, so its files and checks may be incomplete.")
        for sha in dict.fromkeys(sha for shas in commits.values() for sha in shas):
            artifacts.append({"kind": "commit", "ref": sha, "sha256": None})
        for document in job["document_ids"]:
            digest = None
            with contextlib.suppress(Exception):
                found = self.db.query("SELECT digest FROM request_documents WHERE document_id=?", (document,))
                digest = str(found[0]["digest"]) if found else None
            artifacts.append({"kind": "document", "ref": str(document), "sha256": digest})
        artifacts.extend(self._file_artifacts(job["job_id"], files, task_ids))      # FC-21.4 (B1): the files, read from Git, with their change kinds set on ``files``
        try:
            plan = self._plans().get(str(job["plan_id"])) if job["plan_id"] else None
            risks.extend(_words(item, 400) for item in ((plan or {}).get("view") or {}).get("notes") or [])
        except ConductorError:
            pass
        risks.extend(f"Task {task['task_id']}: {task['words']}" for task in job["tasks"] if task["state"] in {"POLICY_BLOCKED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "STALLED", "FAILED"})
        decisions = self._decisions(events, task_ids)
        cancelled = any(event["kind"] == CANCEL_REQUESTED for event in events) or status == JOB_CANCELLED
        stopping = any(task["state"] == "CANCEL_REQUESTED" for task in job["tasks"])
        summary = _words((job["reason"] or {"SUCCEEDED": "The job finished.", "NEEDS_HUMAN": "A person needs to look at the job.", "RUNNING": "The job is being worked on."}.get(status, "")) +
                         (" " + " ".join(job["needs"]) if job["needs"] else "") + f" {len(files)} file(s) changed{' (the list is cut short)' if truncated else ''}; the controller's checks: {sum(1 for c in checks if c['outcome'] == 'PASSED')} of {len(checks)} passed.", MAX_SUMMARY)
        preserved = {"tasks": task_ids, "attempts": [item for found in attempts.values() for item in found], "commits": list(dict.fromkeys(sha for shas in commits.values() for sha in shas))} if cancelled else None
        return {"schema_version": SCHEMA_VERSION, "contract_version": CONTRACT_VERSION, "job_id": job["job_id"], "correlation_id": job["correlation_id"], "status": status,
                "final": status in FINAL and not stopping, "summary": summary, "files_changed": files, "files_truncated": truncated, "checks": checks[:200], "decisions": decisions[:50],
                "risks": risks[:50], "artifacts": artifacts[:600], "preserved": preserved, "started_at": job["started_at"], "completed_at": job["completed_at"],
                "producers": self._producers(job, task_ids)[:MAX_PRODUCERS]}

    # ---- the files a job produced (FC-21.4, B1)
    def _job_files(self) -> JobFiles:
        if self._files_cache is None:
            self._files_cache = JobFiles(self._controller().git)
        return self._files_cache

    def _candidates(self, task_ids: list[str]) -> list[dict[str, Any]]:
        """For each task whose latest attempt the controller verified: its repository, the base and candidate commits and the paths it changed, all from the controller's own records.  A task that
        was not verified has no candidate, so it has no files."""
        out: list[dict[str, Any]] = []
        for task_id in task_ids:
            try:
                found = self.db.query("SELECT base_sha,verification_json FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,))
                tasks = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))
                verification = json.loads(str(found[0]["verification_json"])) if found and found[0]["verification_json"] else {}
            except Exception:  # noqa: BLE001 - unreadable records are not filled in
                continue
            if not (tasks and isinstance(verification, dict) and verification.get("status") == "VERIFIED" and safe_commit(verification.get("candidate_sha"))):
                continue
            paths = [path for path in verification.get("changed_files") or [] if isinstance(path, str)][:MAX_FILES]
            out.append({"task_id": task_id, "repository_id": str(tasks[0]["repository_id"]), "base": str(found[0]["base_sha"]), "candidate": str(verification["candidate_sha"]), "paths": paths})
        return out

    def _repository(self, repository_id: str) -> Any:
        return self._controller().registry.get(repository_id).local_checkout

    def _file_artifacts(self, job_id: str, files: list[dict[str, Any]], task_ids: list[str]) -> list[dict[str, Any]]:
        """One ``file`` artifact for every changed path that exists in its task's candidate commit, with the size and SHA-256 of the exact bytes the fetch route returns, read from Git objects only.
        It also sets ``change`` (ADDED, MODIFIED, DELETED, RENAMED) on the matching ``files_changed`` entries when Git can compute it.  Anything Git cannot read is left out and its change stays
        CHANGED: a size or a digest is never guessed."""
        artifacts: list[dict[str, Any]] = []
        try:
            candidates = self._candidates(task_ids)
        except Exception:  # noqa: BLE001
            return artifacts
        for candidate in candidates:
            try:
                repo = self._repository(candidate["repository_id"])
                reader = self._job_files()
                try:
                    changes = JobFiles.name_status(self._controller().git, repo, candidate["base"], candidate["candidate"])
                except Exception:  # noqa: BLE001 - the kind of change is optional; CHANGED stays valid
                    changes = {}
                for item in files:
                    kind = changes.get(item["path"])
                    if kind is not None and item["change"] == "CHANGED":
                        item["change"] = kind
                wanted = [path for path in candidate["paths"] if changes.get(path) != "DELETED"]
                entries = reader.entries(repo, candidate["candidate"], wanted)
            except Exception:  # noqa: BLE001 - an unreadable repository or commit lists no file
                LOG.warning("job %s: the files of task %s could not be read from Git", job_id, candidate["task_id"])
                continue
            for path in wanted:
                entry = entries.get(path)
                if entry is None:
                    continue
                artifact: dict[str, Any] = {"kind": "file", "ref": _words(path, 1024), "sha256": entry.sha256, "commit": entry.commit, "task_id": candidate["task_id"], "size": entry.size, "type": entry.kind}
                if entry.kind == "file" and entry.sha256 is not None:
                    artifact["fetch"] = f"/api/v1/{JOB_ROUTE_PREFIX}/{job_id}{FILES_SUFFIX}?commit={entry.commit}&path={quote(path, safe='/')}"
                artifacts.append(artifact)
        return artifacts

    def fetch_file(self, job_id: str, commit: Any, path: Any) -> tuple[bytes, str]:
        """``(the bytes, their SHA-256)`` of a file the job produced.  Only a (commit, path) pair that is among this job's own ``file`` artifacts is served: anything else (another job's commit, a path
        that is not listed, ``..``, an absolute path, a link or a submodule) raises ``FileNotListed`` and says nothing about whether the path exists.  The bytes are read from the Git object, and a
        file over 10 MiB raises ``FileTooLarge``.  Read-only."""
        if not (safe_commit(commit) and safe_path(path)) or self.job_row(job_id) is None:
            raise FileNotListed("That file is not one of this job's produced files.")
        shown = self._job_parts(job_id)[0]["job"]
        for candidate in self._candidates([task["task_id"] for task in shown["tasks"]]):
            if candidate["candidate"] != commit or path not in candidate["paths"]:
                continue
            repo, reader = self._repository(candidate["repository_id"]), self._job_files()
            entry: Entry | None = reader.entries(repo, commit, [path]).get(path)
            if entry is None or entry.kind != "file":
                continue      # (not there, a link or a submodule: never served)
            if entry.size is not None and entry.size > MAX_FETCH_BYTES:      # (listed, with a digest when it was small enough to hash, and refused here either way)
                raise FileTooLarge(f"This file is {entry.size:,} bytes, more than the {MAX_FETCH_BYTES:,} bytes the fetch route serves, so it was not sent. "
                                   + ("Its size and SHA-256 are in the job's result; read it from the repository instead." if entry.sha256 else
                                      "Its size is in the job's result (it is too large for the controller to hash); read it from the repository instead."))
            if entry.sha256 is None:
                continue
            data = reader.read_blob(repo, entry)
            listed = entry.sha256      # the digest the result lists for this artifact (the cached value), which the bytes must match
            if hashlib.sha256(data).hexdigest() != listed:
                raise ConductorError("The file in the repository no longer matches the digest the result lists for it, so it was not sent. Read the job's result again, and check the repository with: forgecommand doctor")
            return data, listed
        raise FileNotListed("That file is not one of this job's produced files.")

    # ---- who produced the work, and when (FC-21.4, B3)
    def _producers(self, job: Mapping[str, Any], task_ids: list[str]) -> list[dict[str, Any]]:
        """One entry per attempt of the job's tasks, plus the planner and each reviewer decision, as the controller recorded them.  Identity is what the controller dispatched or the runtime reported
        and recorded (evidence, not proof); a value that was not recorded is ``None`` and is never inferred."""
        entries: list[dict[str, Any]] = []

        def entry(**over: Any) -> dict[str, Any]:
            base: dict[str, Any] = {"task_id": None, "attempt_id": None, "attempt_number": None, "role": "implementation", "worker_id": None, "runtime_kind": None, "model_identity": None,
                                    "provider": None, "runtime_version": None, "machine_id": None, "started_at": None, "completed_at": None, "outcome": None}
            base.update(over)
            return base

        try:
            record = self._requests()._load(str(job["request_id"]))
            plan_id = record.get("objective_plan_id")
            planner = self.db.query("SELECT planner_identity,status FROM objective_plans WHERE plan_id=?", (plan_id,)) if plan_id else []
            if planner:
                entries.append(entry(role="planning", model_identity=_identity(planner[0]["planner_identity"]), outcome=_words(planner[0]["status"], 64) or None))
        except Exception:  # noqa: BLE001 - not recorded
            pass
        if not task_ids:
            return entries
        marks = ",".join("?" for _ in task_ids)
        try:
            roles: dict[str, str] = {}
            for node in self.db.query(f"SELECT task_id,capability_requirement_json FROM plan_nodes WHERE task_id IN ({marks})", tuple(task_ids)):
                with contextlib.suppress(ValueError, TypeError, AttributeError):
                    roles[str(node["task_id"])] = _role(json.loads(str(node["capability_requirement_json"])).get("model_role"))
            rows = self.db.query(
                "SELECT a.task_id,a.attempt_id,a.attempt_number,a.status,a.started_at,a.completed_at,COALESCE(l.worker_id,wt.worker_id) AS worker_id,w.runtime_kind,w.model_identity,w.configuration_json,"
                "COALESCE(l.machine_id,w.machine_id) AS machine_id FROM attempts a LEFT JOIN leases l ON l.attempt_id=a.attempt_id LEFT JOIN worktrees wt ON wt.attempt_id=a.attempt_id "
                f"LEFT JOIN workers w ON w.worker_id=COALESCE(l.worker_id,wt.worker_id) WHERE a.task_id IN ({marks}) ORDER BY a.task_id,a.attempt_number", tuple(task_ids))
            for row in rows:
                version = None
                with contextlib.suppress(ValueError, TypeError, AttributeError):
                    version = _identity(json.loads(str(row["configuration_json"])).get("runtime_version"))
                entries.append(entry(task_id=str(row["task_id"]), attempt_id=str(row["attempt_id"]), attempt_number=int(row["attempt_number"]), role=roles.get(str(row["task_id"]), "implementation"),
                                     worker_id=_identity(row["worker_id"]), runtime_kind=_identity(row["runtime_kind"]), model_identity=_identity(row["model_identity"]), runtime_version=version,
                                     machine_id=_identity(row["machine_id"]), started_at=row["started_at"] or None, completed_at=row["completed_at"] or None, outcome=_words(row["status"], 64) or None))
            for row in self.db.query(f"SELECT task_id,attempt_id,decision,reviewer_provider,reviewer_served_model_id,reviewer_adapter_id,reviewer_machine_id,created_at FROM review_decisions "
                                     f"WHERE task_id IN ({marks}) ORDER BY sequence_id", tuple(task_ids)):
                entries.append(entry(task_id=str(row["task_id"]), attempt_id=str(row["attempt_id"]), role="review", runtime_kind=_identity(row["reviewer_adapter_id"]),
                                     model_identity=_identity(row["reviewer_served_model_id"]), provider=_identity(row["reviewer_provider"]), machine_id=_identity(row["reviewer_machine_id"]),
                                     completed_at=row["created_at"] or None, outcome=_words(row["decision"], 64) or None))
        except Exception:  # noqa: BLE001 - unreadable records are not filled in
            LOG.warning("job %s: who produced its work could not be read completely", job.get("job_id"))
        return entries

    def _decisions(self, events: list[Mapping[str, Any]], task_ids: list[str]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for event in events:
            details = json.loads(str(event["details_json"])) if event.get("details_json") else {}
            if event["kind"] == CONFIRMED_BY_TEMPLATE:
                out.append({"kind": "CONFIRMED_BY_TEMPLATE", "by": "controller", "at": event["created_at"],
                            "words": f"The plan stayed inside plan template {details.get('template_id')} (version {details.get('template_version')}), so it was confirmed without a person."})
            elif event["kind"] == HELD_FOR_PERSON:
                out.append({"kind": "HELD_FOR_PERSON", "by": "controller", "at": event["created_at"], "words": _words(" ".join(details.get("refusals") or []), 600) or "The plan waits for a person."})
            else:
                out.append({"kind": "CANCEL_REQUESTED", "by": str(event["actor"]), "at": event["created_at"], "words": "The job's automation principal canceled the job."})
        try:
            if task_ids:
                marks = ",".join("?" for _ in task_ids)
                for row in self.db.query(f"SELECT occurred_at,actor,task_id FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id IN ({marks}) ORDER BY audit_id LIMIT 20", tuple(task_ids)):
                    out.append({"kind": "PERSON_APPROVED", "by": _words(row["actor"], 128), "at": str(row["occurred_at"]), "words": f"A person approved the change of task {row['task_id']}."})
        except Exception:  # noqa: BLE001
            pass
        return sorted(out, key=lambda item: str(item["at"]))
