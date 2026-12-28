"""The operator's job intents (Stage 17b.1, D-027, D-028, D-038): ``jobs.assign`` and ``jobs.qualify``.

Operators (people with the operator role, or a token holding the scope ``jobs:assign``) choose which model connections each job uses and in what order; they cannot add or change a
connection (that is the administrator's, on the Admin page) and never choose a program to run.  Both intents go through the one write door:

* ``jobs.assign`` has a preview (what would change, in words), a digest of the state it was computed from, and ``based_on``, the settings version the person looked at; a stale
  version is refused with "This changed since you looked".  An entry that is not qualified for the job is refused with the command that qualifies it.  The change is a new immutable
  settings version, audited with who made it.
* ``jobs.qualify`` puts a connection to an agent command-line tool through the job's short synthetic cases, in the background (it can take a while), only while cloud connections are
  on and the air-gapped lock is off.  A local model is qualified through the Fleet instead.  It takes ``job`` (one) or ``jobs`` (1 to 4 distinct jobs, FC-31.4); every refusal is judged
  for every job before any run starts, and the jobs of one request run one after another.

The Status page's "Jobs and their model lists" card shows ``view()``: every job's list with the state of each entry, which one is in use, and when its qualification ends.  The view never contains a program path.
"""
from __future__ import annotations

import threading
from contextlib import closing
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import agent_tools
from . import connections as connections_module
from . import job_qualification as jq
from .admin import OUTDATED, AdminError
from .connections import JOB_WORDS, JOBS, LOCAL_MODEL, MAX_LIST
from .job_routes import JobRoutes, endpoint_role_fix, waiting_subjects
from .settings_store import JOBS_ASSIGNMENTS, SettingsError, SettingsStore
from .structured_agents import StructuredAgentError, StructuredAgentUnavailable

SCOPE = "jobs:assign"
REASON = "changed on the Status page"
_ID_LIMIT = 40
MAX_QUALIFY_JOBS = 4         # FC-31.4: one request may qualify a connection for every job, never more


class JobIntents:
    """The validators, facts, previews and executors of the two job intents, bound to one ``IntentService``."""

    def __init__(self, service: Any) -> None:
        self.service = service
        self._lock = threading.Lock()
        self._running: dict[tuple[str, str], str] = {}     # (connection id, job) -> when it started; in memory, a restart simply forgets it
        self._waiting: set[tuple[str, str]] = set()        # FC-31.4: accepted jobs of a run of several that have not started yet (they are also in ``_running``)
        self._last: dict[tuple[str, str], str] = {}        # the plain outcome of the last background qualification of a pair

    # ------------------------------------------------------------------------------------------------ small parts
    @property
    def db(self) -> Any:
        return self.service.db

    def _store(self) -> SettingsStore:
        return SettingsStore(self.db)

    def _routes(self) -> JobRoutes:
        return self.service._controller().job_routes()

    @staticmethod
    def _invalid(message: str) -> Exception:
        from .intents import IntentInvalid
        return IntentInvalid(message)

    @staticmethod
    def _only(params: Mapping[str, Any], allowed: set[str]) -> None:
        extra = sorted(set(params) - allowed - {"actor"})
        if extra:
            raise JobIntents._invalid(f"These parameters are not used by this change: {', '.join(extra[:5])}.")

    @staticmethod
    def _check_step_params(params: Mapping[str, Any]) -> None:
        problem = connections_module.step_params_problem(params)
        if problem is not None:
            raise JobIntents._invalid(problem)

    def _changed_since_review(self, connection_id: str, connection: Mapping[str, Any] | None, params: Mapping[str, Any]) -> str | None:
        """FC-ASSIST-KEY AK2a (S4): when the request says what the person reviewed (``expected_connection``, ``consented_host``), the stored connection must still be that; else the plain
        refusal ("Something changed, review it: ..."), judged before anything else is looked at.  A request that says nothing about it (the command line, the older pages) is not changed."""
        return self.service.admin.keys.connection_changed(connection, expected=params.get("expected_connection"), consented_host=params.get("consented_host"), connection_id=connection_id)

    # ------------------------------------------------------------------------------------------------ jobs.assign
    def validate_assign(self, target: str, params: dict[str, Any]) -> None:
        if target not in JOBS:
            raise self._invalid(f"The target of this change is a job: {', '.join(JOBS)}.")
        self._only(params, {"entries", "based_on", "connection", *connections_module.STEP_PARAMS})
        self._check_step_params(params)
        if "connection" in params:
            if not isinstance(params.get("entries"), list) or params["connection"] not in params["entries"]:
                raise self._invalid("params.connection must be one of the connection ids in params.entries.")
        elif any(name in params for name in connections_module.STEP_PARAMS):
            raise self._invalid("Say which of the entries the digest or host describes (params.connection) when you send params.expected_connection or params.consented_host.")
        entries = params.get("entries")
        if not isinstance(entries, list) or len(entries) > MAX_LIST or any(not isinstance(item, str) or not 1 <= len(item) <= _ID_LIMIT for item in entries):
            raise self._invalid(f"params.entries must be a list of at most {MAX_LIST} connection ids, in the order they should be tried (an empty list clears the job).")
        if len(set(entries)) != len(entries):
            raise self._invalid("A connection can be listed only once for a job.")
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise self._invalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")

    def facts_assign(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self._store().current()
        return {"job": target, "settings_version": record.version, "readable": record.readable, "entries": connections_module.entries_of(record.assignments, target)}

    def _updates(self, target: str, params: Mapping[str, Any]) -> tuple[dict[str, Any], Any]:
        store = self._store()
        record = store.current()
        assignments = record.assignments
        wanted = list(params["entries"])
        if wanted:
            assignments[target] = wanted
        else:
            assignments.pop(target, None)
        return {JOBS_ASSIGNMENTS: assignments}, record

    def _refusal(self, target: str, params: Mapping[str, Any], record: Any) -> str | None:
        if not record.readable:
            return "The stored settings could not be read, so no list can be changed until an administrator fixes them (forgecommand settings show)."
        if "connection" in params:
            changed = self._changed_since_review(str(params["connection"]), connections_module.by_id(record.connections).get(str(params["connection"])), params)
            if changed is not None:
                return changed
        found = self._routes().assignment_refusal(target, list(params["entries"]))
        return None if found is None else found[1]

    def preview_assign(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        updates, record = self._updates(target, params)
        refusal = self._refusal(target, params, record)
        plan = self._store().plan(updates, record=record) if refusal is None else None
        blocked = refusal or plan.blocked
        if blocked is None and int(params["based_on"]) != plan.based_on:
            blocked = OUTDATED
        if blocked is None and not plan.changed:
            blocked = "That list is already assigned; nothing would change."
        changes = list(plan.lines) if plan is not None and plan.lines else ["Nothing would change."]
        warnings = list(plan.notes) if plan is not None else []
        wanted = list(params["entries"])
        return {"title": f"Set the {JOB_WORDS[target].lower()} list", "changes": changes, "warnings": warnings, "blocked": blocked, "ends_your_session": False,
                "confirm_label": "Change the list" if wanted else "Clear the list"}

    def execute_assign(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        updates, record = self._updates(target, params)
        refusal = self._refusal(target, params, record)
        if refusal is not None:
            raise AdminError(refusal)
        try:
            done = self._store().change(updates, based_on=int(params["based_on"]), actor=principal.principal_id, reason=REASON, may_remove_lock=False)
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        return {"job": target, "settings_version": done["version"], "was_version": done["was_version"], "changed": done["changed"], "unchanged": done["unchanged"],
                "entries": list(params["entries"]), "jobs": self.view_data()}

    # ------------------------------------------------------------------------------------------------ jobs.qualify
    # params: exactly one of ``job`` (one job, the original form) or ``jobs`` (a list of 1 to MAX_QUALIFY_JOBS distinct jobs, FC-31.4).  Several jobs run one after another.
    def validate_qualify(self, target: str, params: dict[str, Any]) -> None:
        if not isinstance(target, str) or not 1 <= len(target) <= _ID_LIMIT:
            raise self._invalid("The target of this change is a model connection id.")
        self._only(params, {"job", "jobs", *connections_module.STEP_PARAMS})
        self._check_step_params(params)
        if "job" in params and "jobs" in params:
            raise self._invalid("Give either params.job (one job) or params.jobs (a list of jobs), not both.")
        if "jobs" in params:
            jobs = params["jobs"]
            if not isinstance(jobs, list) or not 1 <= len(jobs) <= MAX_QUALIFY_JOBS or any(not isinstance(item, str) for item in jobs):
                raise self._invalid(f"params.jobs must be a list of 1 to {MAX_QUALIFY_JOBS} jobs, from: {', '.join(JOBS)}.")
            if len(set(jobs)) != len(jobs):
                raise self._invalid("A job can be named only once in params.jobs.")
            unknown = [item for item in jobs if item not in JOBS]
            if unknown:
                raise self._invalid(f"{', '.join(repr(item[:40]) for item in unknown)} {'is' if len(unknown) == 1 else 'are'} not a job. The jobs are: {', '.join(JOBS)}.")
            return
        if "job" not in params:
            raise self._invalid(f"Say which job (params.job: {', '.join(JOBS)}) or which jobs (params.jobs, a list).")
        if params.get("job") not in JOBS:
            raise self._invalid(f"params.job must be one of: {', '.join(JOBS)}.")

    @staticmethod
    def _qualify_jobs(params: Mapping[str, Any]) -> list[str]:
        """The jobs a ``jobs.qualify`` asks for, in the order given (already validated)."""
        return list(params["jobs"]) if "jobs" in params else [str(params["job"])]

    def facts_qualify(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self._store().current()
        with self._lock:
            running_jobs = [name for name in JOBS if (target, name) in self._running]
            single = (target, str(params.get("job"))) in self._running
        if "jobs" in params:
            asked = [item for item in params["jobs"] if isinstance(item, str)]
            return {"connection": target, "jobs": asked, "cloud_state": record.state, "settings_version": record.version,
                    "running": any(name in running_jobs for name in asked), "running_jobs": running_jobs}
        return {"connection": target, "job": params.get("job"), "cloud_state": record.state, "settings_version": record.version, "running": single}

    def _qualify_refusal(self, target: str, params: Mapping[str, Any], claim: str | None = None) -> tuple[str | None, dict[str, Any] | None]:
        """``(plain refusal or None, the connection)``.  Judged for every job asked for, before any run starts: if one job is refused nothing runs, and the answer names each refusal.

        With ``claim`` (the start time) the jobs are also registered as running in the same step that checked nobody else is running them, under one hold of the lock, so two requests
        for the same connection that arrive together cannot both start."""
        record = self._store().current()
        if not record.readable:
            return "The stored settings could not be read, so nothing was asked of the tool.", None
        connection = connections_module.by_id(record.connections).get(target)
        if connection is None:
            changed = self._changed_since_review(target, None, params)
            return changed or f"{target!r} is not a model connection. Nothing was asked of any tool.", None
        changed = self._changed_since_review(target, connection, params)
        if changed is not None:
            return changed, connection
        jobs = self._qualify_jobs(params)
        if connection["kind"] == LOCAL_MODEL:
            fix = endpoint_role_fix(str(connection.get("endpoint_id") or "") or None, connections_module.JOB_ROLES[jobs[0]] if jobs else None, (*(connections_module.JOB_ROLES[name] for name in jobs[1:]), *self._routes().held_roles_of(connection)))
            return f"{target!r} is a local model, so it is qualified through the Fleet like every other role: {fix}.", connection
        unsupported = agent_tools.unsupported_reason(connection["kind"])
        if unsupported is not None:
            return f"{target!r} cannot be qualified. {unsupported}", connection
        if record.state != "on":
            why = {"locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read", "off": "cloud connections are off"}[record.state]
            return f"{target!r} is {'a hosted API' if connection['kind'] == 'hosted-api' else 'an agent command-line tool'}, which is a cloud route, and {why}, so it was not asked anything.", connection
        with self._lock:
            busy = [name for name in JOBS if (target, name) in self._running]
            if "jobs" not in params:
                refusal = "This connection is already being qualified for this job. Wait for it to finish." if jobs[0] in busy else None
            elif busy:       # several jobs run one after another and never beside another run of the same tool, so any run for this connection holds them back
                asked = [name for name in jobs if name in busy]
                refusal = (f"This connection is already being qualified for the {self._job_list(busy)} job{'s' if len(busy) > 1 else ''}"
                           f"{'' if asked else ' (which you did not choose, but one tool is never asked twice at once)'}. Wait for it to finish; nothing was started.")
            else:
                refusal = None
            if refusal is None and claim is not None:
                for name in jobs:
                    self._running[(target, name)] = claim        # held from the moment it is accepted, so none can be started twice while it waits its turn
                    self._waiting.add((target, name))
                    self._last.pop((target, name), None)
        return refusal, connection

    @staticmethod
    def _job_list(jobs: list[str]) -> str:
        words = [JOB_WORDS[name].lower() for name in jobs]
        return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]

    def preview_qualify(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refusal, connection = self._qualify_refusal(target, params)
        jobs = self._qualify_jobs(params)
        many = "jobs" in params
        changes = ["Nothing has been asked of the tool yet."]
        if connection is not None and connection["kind"] != LOCAL_MODEL:
            hosted = connection["kind"] == "hosted-api"
            who = connections_module.describe({**connection, 'executable': None})
            using = f"the stored key `{connection.get('key')}`." if hosted else "the account the tool is signed in with."
            lasts = "No repository data is sent. A pass lasts 30 days and applies only to this exact model, effort and " + ("API address; a new version of the key does not disturb it." if hosted else "tool version.")
            if many:
                changes = [f"Ask {who} a few synthetic questions for each of these jobs, using {using} This calls the cloud route, and the jobs run one after another, never at the same time:",
                           *[f"{number}. {JOB_WORDS[name]}" for number, name in enumerate(jobs, 1)], lasts + " One failure does not stop the others."]
            else:
                changes = [f"Ask {who} a few synthetic questions for the {JOB_WORDS[jobs[0]].lower()} job, using {using}", lasts]
        one = len(jobs) == 1
        return {"title": f"Qualify {target} for the {JOB_WORDS[jobs[0]].lower()} job" if one else f"Qualify {target} for {len(jobs)} jobs: {self._job_list(jobs)}",
                "changes": changes, "warnings": [], "blocked": refusal, "ends_your_session": False, "confirm_label": "Qualify it now" if one else "Qualify the selected jobs"}

    def execute_qualify(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        started = datetime.now(UTC).replace(microsecond=0).isoformat()
        refusal, connection = self._qualify_refusal(target, params, claim=started)          # checks and registers in one step
        if refusal is not None or connection is None:
            raise AdminError(refusal or "Nothing was asked of any tool.")
        jobs = self._qualify_jobs(params)
        actor = principal.principal_id
        routes = self._routes()

        def one(job: str) -> None:
            key = (target, job)
            with self._lock:
                self._waiting.discard(key)
                self._running[key] = datetime.now(UTC).replace(microsecond=0).isoformat()
            outcome = "The qualification could not be completed."
            try:
                identity = routes.tool_identity(connection)
                adapter = routes._adapter(job, connection, None)[0]
                results = jq.run_job_cases(job, adapter, created_at=started, before_case=lambda: self._require_cloud(routes))
                done = routes.qualifications().record(target, job, identity, results, actor=actor)
                outcome = ("Qualified. It lasts until " + str(done["expires_at"])[:10] + ".") if done["result"] == "PASS" else \
                    "Not qualified: " + "; ".join(f"{item['name']}: {item.get('reason')}" for item in done["cases"] if not item["passed"])[:300]
            except StructuredAgentError as exc:
                outcome = f"Nothing was recorded, because the tool could not be asked: {str(exc)[:200]}"
            except Exception as exc:  # noqa: BLE001 - never leaves a thread dying silently; the panel shows this
                outcome = f"The qualification stopped ({type(exc).__name__}); nothing was recorded."
            finally:
                with self._lock:
                    self._running.pop(key, None)
                    self._waiting.discard(key)
                    self._last[key] = outcome

        def work() -> None:
            try:
                for job in jobs:                                # one after another; a failure never stops the next job
                    one(job)
            finally:
                with self._lock:                                # nothing stays held if the loop itself was cut short
                    for name in jobs:
                        self._running.pop((target, name), None)
                        self._waiting.discard((target, name))

        try:
            (self.service._start_thread or self._spawn)(work)
        except BaseException:
            with self._lock:                                    # the run never began: nothing stays held
                for name in jobs:
                    self._running.pop((target, name), None)
                    self._waiting.discard((target, name))
            raise
        if "jobs" in params:
            return {"started": True, "connection_id": target, "jobs": jobs,
                    "words": f"Asking {target} the {self._job_list(jobs)} cases now, one job after another. This can take a few minutes; each result appears under \"Jobs and their model lists\" on the Status page."}
        return {"started": True, "connection_id": target, "job": jobs[0],
                "words": f"Asking {target} the {JOB_WORDS[jobs[0]].lower()} cases now. This can take a few minutes; the result appears under \"Jobs and their model lists\" on the Status page."}

    @staticmethod
    def _require_cloud(routes: JobRoutes) -> None:
        """Read the cloud settings again: a run that is asking a cloud route stops, recording nothing, when connections were turned off or the lock was set while it ran."""
        if routes.record().state != "on":
            raise StructuredAgentUnavailable("Cloud connections were turned off (or the air-gapped lock was set) while the cases were running, so the run stopped.")

    @staticmethod
    def _spawn(work: Callable[[], None]) -> None:
        threading.Thread(target=work, name="job-qualification", daemon=True).start()

    # ------------------------------------------------------------------------------------------------ the Status page's "Jobs and their model lists" card
    MAX_WAITING_ITEMS = 5

    def waiting_work(self, subjects: Mapping[str, list[str]], reading: Any) -> dict[str, dict[str, Any]]:
        """Per job, the work waiting for it as the reader may see it (FC-31.6k2): ``count`` is all of it (the plain "work is waiting" already says some exists); ``items`` holds at most
        ``MAX_WAITING_ITEMS`` tasks this reader may read, each with a title and, when there is one the reader may open, a link (the review page of its request, else its thread,
        else the Work page's "needs you" section for approval advice).  Never a title or link for work the reader cannot read; any failure gives the count with no items."""
        from . import queries, visibility
        out: dict[str, dict[str, Any]] = {job: {"count": len(tasks), "items": []} for job, tasks in subjects.items()}
        if reading is None:
            return out
        try:
            ids = sorted({task for tasks in subjects.values() for task in tasks})
            readable = [task for task in ids if reading.task_ok(task, None)]
            if not readable:
                return out
            with closing(self.db.connect()) as connection:
                names, requests, threads = queries.task_link_facts(connection, readable, reading)
            for job, tasks in subjects.items():
                items: list[dict[str, str]] = []
                for task in sorted(tasks):
                    if task not in readable or len(items) >= self.MAX_WAITING_ITEMS:
                        continue
                    request = requests.get(task)
                    link = visibility.work_link(request, False) if request and reading.request_ok(request) else threads.get(task)
                    if link is None and job == "approval_recommender":
                        link = visibility.NEEDS_YOU_LINK
                    item = {"task_id": task, "title": names.get(task) or task}
                    if link:
                        item["link"] = link
                    items.append(item)
                out[job]["items"] = items
        except Exception:  # noqa: BLE001 - the card still says how much work is waiting
            for entry in out.values():
                entry["items"] = []
        return out

    @staticmethod
    def _is_qualified(routes: JobRoutes, connection: Mapping[str, Any] | None, job: str) -> bool:
        """Is the connection qualified for the job right now, from the stored record (never raises; a connection that is gone is not)."""
        try:
            return connection is not None and bool(routes.status(connection, job).ok)
        except Exception:  # noqa: BLE001 - an unreadable record is "not qualified", never an error page
            return False

    def view_data(self, reading: Any = None) -> dict[str, Any]:
        """Every job's list with the state of each entry (no program path), and what is being qualified now.  With a ``reading`` each job also names the waiting work its reader may see."""
        routes = self._routes()
        subjects = waiting_subjects(self.db)
        overview = routes.overview(work_waiting={job: bool(tasks) for job, tasks in subjects.items()})
        connections = [{key: value for key, value in item.items() if key != "executable"} for item in overview["connections"]]
        with self._lock:
            running = [{"connection_id": key[0], "job": key[1], "since": since, "waiting": key in self._waiting} for key, since in sorted(self._running.items())]
            finished = sorted(self._last.items())
        known = connections_module.by_id(overview["connections"])
        last = [{"connection_id": key[0], "job": key[1], "words": words, "qualified": self._is_qualified(routes, known.get(key[0]), key[1])} for key, words in finished]       # (AK2b: the durable answer, not a reading of the words)
        waiting = self.waiting_work(subjects, reading)
        jobs = [{**item, "waiting_work": waiting.get(str(item.get("job")), {"count": 0, "items": []})} for item in overview["jobs"]]
        return {"settings_version": overview["version"], "readable": overview["readable"], "cloud_state": overview["cloud_state"], "connections": connections,
                "jobs": jobs, "running": running, "last": last, "max_entries": MAX_LIST}

    def view(self, principal: Any, viewer: Any, reading: Any = None) -> dict[str, Any] | None:
        """The panel for a person who may change the lists, otherwise ``None`` (everyone else sees the Status items)."""
        if SCOPE not in principal.scopes or not principal.is_human or not (viewer.operator or viewer.acts_all) or viewer.blocked:
            return None
        try:
            return self.view_data(reading)
        except Exception:  # noqa: BLE001 - an unreadable view shows no panel, never an error page
            return {"readable": False, "jobs": [], "connections": [], "running": [], "last": [], "settings_version": 0, "cloud_state": "unreadable", "max_entries": MAX_LIST}
