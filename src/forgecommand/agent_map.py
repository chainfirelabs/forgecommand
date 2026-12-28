"""The Agent Map read model: who is doing what (FC-22.1, D-062).

A read-only picture of the configured agents (the job connections and the Fleet's worker capabilities), the machines, the execution instances (attempts) and the work that links them
(requests, plans, tasks and sets of work).  It is built from the controller's own durable records only; nothing here starts, changes or contacts anything, and nothing a worker, model or
terminal said is used as evidence except what the controller itself recorded (the stopped-work classifier's cause, a review decision, a lease).

Two layers:

* ``load`` reads every record it needs in ONE read transaction (so the map is consistent: no attempt edge points at a task the same answer lacks), each table with its own LIMIT.
* ``build`` is pure: records in, map out.  No database, no clock, no settings.  It decides who may see each task from a ``visibility.Reading`` (the Status page rule, D-033): a task the
  reader may not read is only a shape ("a task in a project not shared with you") with an opaque id that is new in every response and not derived from the real one.  Anything that
  cannot be decided fails closed, which means anonymous.

FC-22.4 (D-067) adds the state rules.  Every node gets a ``condition`` from the closed set ``CONDITIONS`` and the words for it (``condition_words``), decided HERE from records and nowhere
else: a stop request alone is never "Stopped", no evidence for a stop being finished is "Unable to confirm", an unknown cause is "reason unknown", and nobody is named unless the record says
who and the reader may see everyone (``Reading.sees_all``).  Colours, icons and shapes are still not here: the page maps each condition to them (``agent-map.js``, ``agent-map.css``).
``load`` has two steps.  First the database snapshot, in one read transaction (including the stop evidence, the stop deadline setting and who asked for each stop).  Then, OUTSIDE that
transaction, the file-backed step: the corrected plans that wait for a person, read through ``RequestFlow`` (its own reader of the request files) and ``WorkPlans`` (the plan files).  The two
steps may differ by a moment (a plan confirmed between them shows a badge once more); the next poll converges.  A file that cannot be read is counted (``counts.files_unreadable``) and never guessed.

The actions are not here either: the page sends the existing intents (FC-22.3).  This module only supplies the evidence the page
needs to offer them: whether a task is held by a person (``held``, ``hold_mode``, ``held_since``), the request a task belongs to (``request_id``, only for a reader who may open it) and the
state of a set of work (``set_state``, only for a reader who may read every repository in it).  No model, provider or product name appears in
this module; model identities in an answer are data from the records.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import change_sets, operator_state, project_holds, skill_store, stopped_work, task_holds, task_names, visibility
from .capability_views import clean
from .connections import JOB_WORDS, JOBS
from .errors import ConductorError
from .queue_reason import ACTIVITY_STALE_SECONDS, _parse as _queue_parse, last_activity   # noqa: PLC2701 - the one last-activity rule (F-072)
from .request_flow import TASK_WORDS, _ENDED as ENDED_STATES   # noqa: PLC2701 - the one list of states a task has finished in
from .worker_protocol import HEARTBEAT_SECONDS

SCHEMA_VERSION = "1.0"
SCHEMA_VERSION_1_1 = "1.1"        # FC-33.3 (D-109): asked for with ?schema=1.1; the same answer plus the condition DISCONNECTED (schemas/agent-map-v1.1.schema.json)
SCHEMA_VERSION_1_2 = "1.2"        # P10-01: asked for with ?schema=1.2; schema 1.1 plus the condition NO_ACTIVITY and the last-activity facts (schemas/agent-map-v1.2.schema.json)
SCHEMAS = (SCHEMA_VERSION, SCHEMA_VERSION_1_1, SCHEMA_VERSION_1_2)
FILTERS = ("current", "completed", "history")
DEFAULT_FILTER = "current"
DEFAULT_SINCE_DAYS = 7
MAX_RANGE_DAYS = 90
MAX_NODES = 500
MAX_EDGES = 2000
MAX_PROJECTS = 500                   # FC-22.6: the most registered projects the answer lists for the picker (``projects_truncated`` says when there were more)
MAX_BYTES = 900_000                  # under the 1 MiB bound every read response has (queries: "response exceeds bound")
# Each table read has its own LIMIT; a table that reaches it makes the answer ``truncated`` (never a silent cut).
LIMITS = {"tasks": 1500, "attempts": 3000, "plans": 1500, "plan_nodes": 3000, "plan_requests": 1500, "sets": 1500, "dependencies": 6000, "reviews": 3000, "capabilities": 200,
          "machines": 200, "causes": 200, "stop_events": 3000, "stop_intents": 1500}
CHUNK = 400
MAX_LABEL = 120
MAX_GRANT_NAME = 60      # the longest name a folder grant can have
MAX_TEXT = 80
PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
STOPPED = stopped_work.STOPPED_STATES
UNKNOWN_CAUSE_LABEL = "reason unknown"
# The published schemas (1.0, 1.1 and 1.2) are closed sets that never change, so a cause the classifier learned after them is given as the published cause that
# fits it, while cause_label keeps its own words.  SENT_BACK (a person rejected the work, which waits for a person to start the next attempt) is a result that was not accepted.
PUBLISHED_CAUSE = {stopped_work.SENT_BACK: stopped_work.WORKER_OUTCOME,
                   stopped_work.RUNTIME_SESSION_REUSED: stopped_work.WORKER_OUTCOME,      # (FUN-01: the agent program's own output was not accepted)
                   stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE: stopped_work.WORKER_OUTCOME}      # (FUN-10: a write outside the file scope was refused)
HUMAN_STATES = frozenset({"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"})
LIVE_ATTEMPT_STATUSES = frozenset({"DISPATCHING", "LEASED", "RUNNING"})
LIVE_LEASE_STATES = frozenset({"ACTIVE", "SUSPENDED"})
ATTEMPT_WORDS = {"CREATED": "Prepared, not handed to a worker yet", "DISPATCHING": "Being handed to a worker", "LEASED": "Reserved for a worker", "RUNNING": "Being worked on",
                 "DISPATCH_FAILED": "Could not be handed to a worker", "CANCELED": "Canceled", "MACHINE_ABANDONED": "Its machine went away",
                 "INTERRUPTED": "Stopped so the step can start again; its partial work is kept"}
CAPABILITY_WORDS = {"AVAILABLE": "Ready for work", "STALE": "Not checked recently", "UNAVAILABLE": "Not available", "UNKNOWN": "State not known"}
MACHINE_WORDS = {"APPROVED": "An approved machine", "QUARANTINED": "A machine that is waiting for approval", "REFUSED": "A machine that was refused", "REVOKED": "A machine whose approval was withdrawn"}
ROLE_STATE_WORDS = {"configured": "Connections are assigned", "unassigned": "No connection is assigned", "unknown": "The settings could not be read"}
TASK_PROGRESS_STATES = frozenset({"LEASED", "RUNNING", "RESULT_PENDING", "RECONCILE_PENDING", "VERIFYING_CODE", "VERIFYING_DOCS", "CODE_VALID", "DOC_IMPACT_CHECK", "DOCUMENTING",
                                  "READY_FOR_INTEGRATION", "AUTOMATED_REVIEW", "INTEGRATING"})
RUNNING_NOW_STATES = frozenset({"LEASED", "RUNNING"})
WAITING_STATES = frozenset({"QUEUED", "READY"})
DONE_STATES = frozenset({"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"})
# ---- FC-22.4: the closed set of conditions (the table of D-067) and the words each carries.  The page draws them; this module decides them.
CONDITIONS = ("RUNNING", "HOLD_REQUESTED", "HELD", "BLOCKED", "STOP_REQUESTED", "STOP_UNCONFIRMED", "STOPPED", "REVIEW_REQUIRED", "NEEDS_PERSON", "APPROVED_NOT_PUBLISHED", "WAITING", "DONE", "FAILED",
              "IDLE", "ACTIVE_AGENT", "UNAVAILABLE", "UNKNOWN")
CONDITIONS_1_1 = CONDITIONS[:16] + ("DISCONNECTED",) + CONDITIONS[16:]      # FC-33.3: the closed set of schema 1.1 (the only difference from 1.0 is DISCONNECTED, after UNAVAILABLE)
CONDITIONS_1_2 = CONDITIONS_1_1[:1] + ("NO_ACTIVITY",) + CONDITIONS_1_1[1:]      # P10-01: the closed set of schema 1.2 (1.1 plus NO_ACTIVITY, after RUNNING); 1.0 and 1.1 never change
# FC-33.3 (D-109): when a machine or a worker capability counts as "not answering".  A machine is disconnected when the durable time the controller last heard from it (``last_contact_at``) is older than
# DISCONNECTED_AFTER_SECONDS: three heartbeats, and never less than a minute (a waiting worker contacts the controller at least every 30 seconds).  Exactly the bound is not disconnected.  A time in the
# future by more than CLOCK_SKEW_SECONDS, one that cannot be read, or none at all is not evidence of anything: that machine is UNAVAILABLE (shown, never hidden), not disconnected.
DISCONNECTED_AFTER_SECONDS = max(3 * HEARTBEAT_SECONDS, 60)
CLOCK_SKEW_SECONDS = 60
DISCONNECTED_WORDS = {"capability": "Disconnected: its last check has expired, so the controller cannot tell it is there",
                      "machine": "Disconnected: the controller has not heard from this machine recently"}
DEPENDED_ON_WORDS = ". Work in progress depends on it"      # P10-02 (ECO-D-071, schema 1.1): added to a DISCONNECTED or UNAVAILABLE agent that a live attempt uses
RED_CONDITIONS = frozenset({"NO_ACTIVITY", "BLOCKED", "STOP_REQUESTED", "STOP_UNCONFIRMED", "STOPPED", "FAILED"})
BADGES = ("REVIEW_REQUIRED", "REPLANNING", "PLAN_EXPIRED")
NO_ACTIVITY_NEXT_STEP = "Open the task and choose Cancel there to stop it. If Cancel is refused because the run has ended, an administrator can choose Declare the run ended."


def no_activity_words(quiet_seconds: int) -> str:
    """P10-01: the words of a run that is alive but silent (the Status page says the same)."""
    minutes = max(1, int(quiet_seconds) // 60)
    return f"No activity for {minutes} minute{'' if minutes == 1 else 's'} - it may be stuck. {NO_ACTIVITY_NEXT_STEP}"


HOLD_REQUESTED_WORDS = "Hold requested: the running step finishes, nothing further starts"
STOP_REQUESTED_WORDS = "Stop requested"
STOP_UNCONFIRMED_WORDS = "Unable to confirm the stop: the worker has not been proven stopped"
APPROVED_NOT_PUBLISHED_WORDS = "Approved, not published: publication is off in SHADOW mode, so nobody needs to act"
REVIEW_REQUIRED_WORDS = "Review required: a corrected plan is waiting for confirmation"
REPLANNING_WORDS = "A corrected plan is being prepared"
PLAN_EXPIRED_WORDS = "The corrected plan expired before it was confirmed (plans last 30 minutes)"
UNKNOWN_WORDS = "State not recognized"
BADGE_WORDS = {"REVIEW_REQUIRED": REVIEW_REQUIRED_WORDS, "REPLANNING": REPLANNING_WORDS, "PLAN_EXPIRED": PLAN_EXPIRED_WORDS}
STOPPED_KINDS = ("person", "automation", "controller", "replaced", "unknown")
STOPPED_KIND_WORDS = {"person": "Stopped by a person", "automation": "Stopped by an automation principal", "controller": "Stopped by the controller",
                      "replaced": "Stopped: replaced by a corrected plan", "unknown": "Stopped (who is not recorded)"}
CANCEL_INTENT_TYPES = ("task.cancel", "changeset.stop", "job.cancel")      # the intents that stop work and name what they stop
REPLACED_INTENT_TYPE = "work.confirm"                                      # confirming a corrected plan stops what remains of the work it continues
DEFAULT_STOP_AFTER_SECONDS = 120
EDGE_KINDS = ("request_plan", "plan_task", "depends_on", "planned_by", "task_attempt", "runs_on", "uses", "reviewed_by", "set_task")
NODE_KINDS = ("connection", "capability", "machine", "request", "plan", "task", "work_set", "attempt")


class AgentMapInvalid(ConductorError):
    """The question asked of the map is not valid; the message says what to change."""


# ============================================================================================================ the question
def parse_query(query: Mapping[str, str], now: datetime) -> tuple[str, datetime | None, str | None]:
    """(filter, since, project) from the three optional parameters, or ``AgentMapInvalid`` in plain words.

    ``current`` (the default) ignores ``since``.  ``completed`` defaults ``since`` to seven days ago; ``history`` requires it.  The range ends now and is at most 90 days."""
    unknown = sorted(set(query) - {"filter", "since", "project", "schema"})
    if unknown:
        raise AgentMapInvalid("The agent map takes only filter, since, project and schema. Remove the other options and ask again.")
    filter_name = query.get("filter", DEFAULT_FILTER)
    if filter_name not in FILTERS:
        raise AgentMapInvalid(f"filter must be one of {', '.join(FILTERS)}. For example: /api/v1/agent-map?filter=current")
    project = query.get("project")
    if project is not None and not PROJECT.fullmatch(project):
        raise AgentMapInvalid("project must be a repository id such as example/example-project.")
    raw = query.get("since")
    if filter_name == "current":
        return filter_name, None, project
    if raw is None:
        if filter_name == "history":
            raise AgentMapInvalid("The history filter needs since, the start of the period, for example since=2026-10-01T00:00:00Z. The period may be at most 90 days.")
        return filter_name, now - timedelta(days=DEFAULT_SINCE_DAYS), project
    try:
        since = datetime.fromisoformat(re.sub(r" (\d\d:\d\d)$", r"+\1", raw))      # (a "+" in a web address arrives as a space)
    except ValueError as exc:
        raise AgentMapInvalid("since must be a time such as 2026-10-01T00:00:00Z (ISO 8601, with a zone).") from exc
    if since.tzinfo is None or since.utcoffset() is None:
        raise AgentMapInvalid("since must include a zone, for example 2026-10-01T00:00:00Z or 2026-10-01T00:00:00+00:00.")
    since = since.astimezone(UTC)
    if since > now:
        raise AgentMapInvalid("since is in the future. Give a time up to now.")
    if now - since > timedelta(days=MAX_RANGE_DAYS):
        raise AgentMapInvalid(f"since is more than {MAX_RANGE_DAYS} days ago. Ask for a period of at most {MAX_RANGE_DAYS} days.")
    return filter_name, since, project


def parse_schema(query: Mapping[str, str]) -> str:
    """The version of the answer asked for: ``1.0`` when the option is left out (the answer every 1.0 client has always had), ``1.1`` or ``1.2`` when asked for, otherwise ``AgentMapInvalid``."""
    asked = query.get("schema", SCHEMA_VERSION)
    if asked not in SCHEMAS:
        raise AgentMapInvalid(f"schema must be one of {', '.join(SCHEMAS)}. Leave it out to get {SCHEMA_VERSION}. For example: /api/v1/agent-map?schema=1.2")
    return asked


def _stamp(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


# ============================================================================================================ the snapshot
def _chunks(values: Sequence[str]) -> Iterable[Sequence[str]]:
    for start in range(0, len(values), CHUNK):
        yield values[start:start + CHUNK]


def _marks(count: int) -> str:
    return ",".join("?" * count)


def load(db: Any, settings: Any, *, project: str | None = None, filter: str = DEFAULT_FILTER, since: datetime | None = None, now: datetime,   # noqa: A002 - the name of the route's parameter
         replans: Callable[[datetime], Mapping[str, Any]] | None = None, _after_table: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Every record the map needs, read in ONE read transaction and bounded per table.

    ``settings`` is the controller configuration (only used to name the Fleet endpoint of a capability and to hide a local capability that is no longer configured, D-026), or ``None``
    when that is not known (nothing is then hidden and no endpoint is named).  The job connections and their assignments come from the stored settings, read in the same transaction.
    ``replans`` is the file-backed step (``RequestFlow.pending_replans``): it is called AFTER the snapshot, outside its transaction, with ``now``, and returns the corrected plans that wait
    for a person.  With none given nothing is attached and nothing is counted as unreadable.  ``_after_table`` is for tests: it is called after each table has been read."""
    from .settings_store import SettingsStore
    limited: list[str] = []
    hook = _after_table or (lambda name: None)

    def fetch(connection: Any, table: str, sql: str, parameters: Sequence[Any] = ()) -> list[dict[str, Any]]:
        rows = [dict(row) for row in connection.execute(f"{sql} LIMIT {LIMITS[table] + 1}", tuple(parameters))]
        if len(rows) > LIMITS[table]:
            rows = rows[:LIMITS[table]]
            if table not in limited:
                limited.append(table)
        hook(table)
        return rows

    def fetch_in(connection: Any, table: str, sql: str, ids: Sequence[str]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for part in _chunks(list(ids)):
            if len(out) > LIMITS[table]:
                break
            out.extend(dict(row) for row in connection.execute(sql.format(marks=_marks(len(part))), tuple(part)))
        if len(out) > LIMITS[table]:
            out = out[:LIMITS[table]]
            if table not in limited:
                limited.append(table)
        hook(table)
        return out

    records: dict[str, Any] = {}
    with db.transaction(immediate=False) as connection:
        stored = SettingsStore(db).current(connection)
        records["roles_readable"] = bool(stored.readable)
        records["stop_after_seconds"] = stored.stop_unconfirmed_after_seconds      # FC-22.4: the deadline after which a stop request is "unable to confirm"
        records["connections"] = [{key: item.get(key) for key in ("id", "kind", "label", "endpoint_id", "model") if item.get(key) is not None}
                                  for item in stored.connections if isinstance(item, Mapping)]
        records["assignments"] = {str(role): [str(entry) for entry in entries] for role, entries in stored.assignments.items() if isinstance(entries, list)}
        hook("settings")
        # ---- the work
        where, values = [], []
        if project is not None:
            where.append("repository_id=?")
            values.append(project)
        ended = tuple(sorted(ENDED_STATES))
        if filter == "current":
            where.append(f"state NOT IN ({_marks(len(ended))})")
            values.extend(ended)
        else:
            if filter == "completed":
                where.append(f"state IN ({_marks(len(ended))})")
                values.extend(ended)
            if since is not None:
                where.append("updated_at>=?")
                values.append(_iso(since))
        tasks = fetch(connection, "tasks", "SELECT task_id,repository_id,state,objective,display_name,current_attempt,attempt_limit,created_at,updated_at FROM tasks"
                      + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY updated_at DESC,task_id", values)
        records["tasks"] = tasks
        ids = [str(row["task_id"]) for row in tasks]
        plan_nodes = fetch_in(connection, "plan_nodes", "SELECT plan_id,node_id,task_id FROM plan_nodes WHERE task_id IN ({marks})", ids)
        records["plan_nodes"] = plan_nodes
        plan_ids = sorted({str(row["plan_id"]) for row in plan_nodes})
        records["plans"] = fetch_in(connection, "plans", "SELECT plan_id,repository_id,planner_identity,status,created_at FROM objective_plans WHERE plan_id IN ({marks})", plan_ids)
        records["plan_requests"] = fetch_in(connection, "plan_requests", "SELECT objective_plan_id plan_id,request_id FROM request_plan_links WHERE objective_plan_id IN ({marks})", plan_ids)
        records["sets"] = fetch_in(connection, "sets", "SELECT m.objective_plan_id plan_id,s.set_id,s.request_id,s.group_id FROM work_set_members m JOIN work_sets s ON s.set_id=m.set_id "
                                   "WHERE m.objective_plan_id IN ({marks})", plan_ids)
        records["holds"] = task_holds.held_among(connection, ids)      # FC-22.3: the active hold of each task (an ended task has none)
        ended = {str(row["task_id"]) for row in tasks if str(row.get("state")) in task_holds.ENDED_STATES}
        records["paused"] = {task_id: found for task_id, found in project_holds.paused_among(connection, ids).items() if task_id not in ended}      # FC-31.2: the pause of the work project a task belongs to (kept apart from a person's task hold)
        records["set_info"] = _set_info(connection, sorted({str(row["set_id"]) for row in records["sets"]}))
        records["dependencies"] = fetch_in(connection, "dependencies", "SELECT task_id,depends_on_task_id FROM dependencies WHERE task_id IN ({marks})", ids)
        # The current map shows the attempts that are live and, since FC-22.5, the LAST attempt of a task that stopped (or that waits to start again after a response): it is the only record of
        # which machine and which capability the task depended on, and a person who answers a stopped task has to be told when one of them is gone.  (State names come from this module.)
        last_names = ",".join(f"'{name}'" for name in sorted(STOPPED | WAITING_STATES))
        live = "" if filter != "current" else (" AND (a.status IN ('DISPATCHING','LEASED','RUNNING') OR l.state IN ('ACTIVE','SUSPENDED') "
                                               f"OR (t.state IN ({last_names}) AND a.attempt_number=t.current_attempt))")
        records["attempts"] = fetch_in(
            connection, "attempts",
            "SELECT a.attempt_id,a.task_id,a.attempt_number,a.dispatch_id,a.status,a.started_at,a.completed_at,l.lease_id,l.state lease_state,l.lease_started,l.last_heartbeat lease_heartbeat,l.machine_id lease_machine_id,"
            "w.worker_id,w.model_identity,w.runtime_kind,w.machine_id worker_machine_id,w.configuration_json,"
            "(SELECT c.capability_id FROM capability_claims c WHERE c.attempt_id=a.attempt_id LIMIT 1) claim_capability_id "
            "FROM attempts a JOIN tasks t ON t.task_id=a.task_id LEFT JOIN leases l ON l.attempt_id=a.attempt_id LEFT JOIN workers w ON w.worker_id=l.worker_id WHERE a.task_id IN ({marks})" + live
            + " ORDER BY a.started_at DESC,a.attempt_id", ids)
        for row in records["attempts"]:
            row["configured_capability_id"] = _capability_of(row.pop("configuration_json", None))
            began, beat, lease_began = _queue_parse(row.get("started_at")), _queue_parse(row.pop("lease_heartbeat", None)), _queue_parse(row.pop("lease_started", None))
            if str(row.get("status")) in LIVE_ATTEMPT_STATUSES:      # P10-01: when the run last showed life, by the one rule the capacity route uses (never guessed)
                last, source = last_activity(connection, row.get("attempt_id"), began, lease_began, beat)
                last = None if began is None and source == "agent" else last      # (no start time, no way to tell agent progress from older marks)
                row["activity_last"], row["activity_source"] = None if last is None else last.isoformat(timespec="seconds"), source
        records["reviews"] = fetch_in(connection, "reviews", "SELECT task_id,decision FROM review_decisions WHERE reviewer_provider IS NOT NULL AND task_id IN ({marks}) ORDER BY sequence_id", ids)
        # ---- what stopped work says about itself (the classifier's cause, never a guess) and who is waiting for a person
        stopped = [row for row in tasks if str(row["state"]) in STOPPED][:LIMITS["causes"]]
        if sum(1 for row in tasks if str(row["state"]) in STOPPED) > LIMITS["causes"]:
            limited.append("causes")
        causes: dict[str, str] = {}
        subjects: dict[str, dict[str, Any]] = {}      # FC-22.6: the skill or connection a "capability unavailable" stop names, with its name from the registry as it is now
        # Row 11e F19: in SHADOW mode a person's approval is a record and the task stays in its decision state; the rule is the one the Review page and the CLI use (``approval_record``: an approval made since the
        # task last entered a decision state, so a new candidate needs a new decision).  Such a task is approved and waiting for publication, which is off: nobody needs to act.
        approved = {str(row["task_id"]) for row in tasks if str(row["state"]) in HUMAN_STATES and operator_state.approval_recorded(connection, str(row["task_id"]))}
        needs_human = {str(row["task_id"]) for row in tasks if str(row["state"]) in HUMAN_STATES} - approved
        for row in stopped:
            task_id = str(row["task_id"])
            try:
                found, evidence = stopped_work.cause_facts(connection, task_id)
                causes[task_id] = str(found.get("cause") or stopped_work.UNKNOWN)
                subject = stopped_work.unavailable_subject(evidence) if causes[task_id] == stopped_work.CAPABILITY_UNAVAILABLE else None
                if subject is not None:
                    registry = {"skill": stored.skills, "connection": stored.mcp_connections}.get(subject["kind"])      # (a shared folder is in no registry: its name is the grant's, found by id even when revoked)
                    entry = skill_store.by_id(registry).get(subject["id"]) if registry is not None else None
                    if subject["kind"] == "folder":
                        grant = connection.execute("SELECT name FROM project_path_grants WHERE grant_id=?", (subject["id"],)).fetchone()
                        subjects[task_id] = {**subject, "name": clean(grant[0], MAX_GRANT_NAME) or None if grant is not None and grant[0] is not None else None}
                    else:
                        subjects[task_id] = {**subject, "name": clean(entry.get("name"), MAX_LABEL) or None if entry is not None else None}
            except Exception:   # noqa: BLE001 - a task whose records cannot be classified says so
                causes[task_id] = stopped_work.UNKNOWN
            if str(row["state"]) != "REWORK":
                needs_human.add(task_id)
            else:
                waiting = connection.execute("SELECT status FROM retry_decisions WHERE task_id=? ORDER BY created_at DESC,decision_id DESC LIMIT 1", (task_id,)).fetchone()
                if waiting is not None and str(waiting[0]) == "WAITING_APPROVAL":
                    needs_human.add(task_id)
        records["causes"], records["cause_subjects"], records["needs_human"], records["approved"] = causes, subjects, sorted(needs_human), sorted(approved)
        hook("causes")
        records.update(_stop_evidence(connection, tasks, records, fetch_in))
        hook("stops")
        # ---- the configured agents and the machines
        capabilities = fetch(connection, "capabilities", "SELECT capability_id,runtime_adapter,model_identity,availability,dispatchable,observed_at,stale_after,machine_id "
                             "FROM worker_capabilities ORDER BY cost_rank,capability_id")
        endpoints = _endpoint_names(settings)
        if endpoints is not None:       # (D-026: a local server no longer in the configuration is history, not an agent; with no configuration known nothing is hidden)
            capabilities = [row for row in capabilities if str(row["machine_id"]) != "local" or str(row["capability_id"]) in endpoints]
        for row in capabilities:
            if endpoints is not None and str(row["capability_id"]) in endpoints:
                row["endpoint_id"] = endpoints[str(row["capability_id"])]
        records["capabilities"] = capabilities
        # The approved machines, and (FC-22.5) any machine a loaded attempt ran on that is no longer approved: a task that stopped because its machine went away must be able to say so.
        used = sorted({str(row[key]) for row in records["attempts"] for key in ("lease_machine_id", "worker_machine_id") if row.get(key) not in (None, "", "local")})
        records["machines"] = fetch(connection, "machines", "SELECT machine_id,kind,state,last_contact_at FROM machine_identities WHERE state='APPROVED'"
                                    + (f" OR machine_id IN ({_marks(len(used))})" if used else "") + " ORDER BY machine_id", used)
    # ---- the file-backed step (outside the snapshot): corrected plans that wait for a person
    records["pending_replans"], records["files_unreadable"] = [], 0
    if replans is not None:
        try:
            found = replans(now)
            items = found.get("items") if isinstance(found, Mapping) else None
            records["pending_replans"] = [dict(item) for item in items if isinstance(item, Mapping)] if isinstance(items, list) else []
            records["files_unreadable"] = max(0, int(found.get("unreadable") or 0)) if isinstance(found, Mapping) else 1
            if not isinstance(items, list):
                records["files_unreadable"] += 1
        except Exception:   # noqa: BLE001 - files that cannot be read give no badge, and say so
            records["pending_replans"], records["files_unreadable"] = [], 1
    hook("files")
    records["limited"] = sorted(limited)
    return records


def _stop_evidence(connection: Any, tasks: Sequence[Mapping[str, Any]], records: Mapping[str, Any], fetch_in: Callable[..., list[dict[str, Any]]]) -> dict[str, Any]:
    """What the controller recorded about stops, for the tasks that are CANCEL_REQUESTED or CANCELED (FC-22.4): when the stop was requested, who asked, and the intents that explain it.

    * ``stop_audit``: per task, the newest audit row that moved it to CANCEL_REQUESTED (its time, actor and intent) and to CANCELED (its actor and intent), and ``cancel_requested``
      when a ``TASK_CANCEL_REQUESTED`` row (a person's or an automation's request) exists for it.
    * ``stop_intents``: the SUCCEEDED intents those audit rows point at (who, of what kind).
    * ``stop_target_intents``: per task, when no audit row names a usable intent, the newest SUCCEEDED ``task.cancel``, ``changeset.stop`` or ``job.cancel`` whose target covers the task: the task
      itself, the set of work that holds it, or the job that owns its request.  Nothing is guessed: with no intent there is no name."""
    states = {str(row["task_id"]): str(row["state"]) for row in tasks}
    wanted = [task_id for task_id, state in states.items() if state in {"CANCEL_REQUESTED", "CANCELED"}]
    out: dict[str, Any] = {"stop_audit": {}, "stop_intents": {}, "stop_target_intents": {}}
    if not wanted:
        return out
    audit = out["stop_audit"]
    rows = fetch_in(connection, "stop_events",
                    "SELECT audit_id,task_id,actor,occurred_at,intent_id,json_extract(details_json,'$.to') target FROM audit_events WHERE event_type='TASK_STATE_CHANGED' AND task_id IN ({marks}) "
                    "AND json_extract(details_json,'$.to') IN ('CANCEL_REQUESTED','CANCELED') ORDER BY audit_id", wanted)
    for row in rows:      # (oldest first, so the newest row of each kind wins)
        entry = audit.setdefault(str(row["task_id"]), {})
        if row["target"] == "CANCEL_REQUESTED":
            entry.update(requested_at=row["occurred_at"], requested_actor=row["actor"], requested_intent_id=row["intent_id"])
        else:
            entry.update(completed_actor=row["actor"], completed_intent_id=row["intent_id"])
    # R24-TASK-LINKS: a TASK_CANCEL_REQUESTED row means somebody asked (the controller's own cancel writes none), whatever name the row records
    for row in fetch_in(connection, "stop_events", "SELECT DISTINCT task_id FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED' AND task_id IN ({marks})", wanted):
        audit.setdefault(str(row["task_id"]), {})["cancel_requested"] = True
    linked = sorted({str(value) for entry in audit.values() for key, value in entry.items() if key.endswith("_intent_id") and value})
    intent_sql = "SELECT intent_id,principal_id,principal_kind,intent_type FROM controller_intents WHERE outcome='SUCCEEDED' AND intent_id IN ({marks})"
    for row in fetch_in(connection, "stop_intents", intent_sql, linked):
        out["stop_intents"][str(row["intent_id"])] = {key: row[key] for key in ("principal_id", "principal_kind", "intent_type")}
    # tasks of a stop that no audit row explains: look for the intent that named the task, its set of work or its job
    unexplained = [task_id for task_id in wanted if states[task_id] == "CANCELED"
                   and not any(str(audit.get(task_id, {}).get(key) or "") in out["stop_intents"] for key in ("requested_intent_id", "completed_intent_id"))]
    if not unexplained:
        return out
    plan_of = {str(row["task_id"]): str(row["plan_id"]) for row in records.get("plan_nodes") or []}
    set_of = {str(row["plan_id"]): str(row["set_id"]) for row in records.get("sets") or []}
    request_of: dict[str, str] = {str(row["plan_id"]): str(row["request_id"]) for row in records.get("plan_requests") or []}
    for row in records.get("sets") or []:
        request_of.setdefault(str(row["plan_id"]), str(row.get("request_id") or ""))
    jobs_of: dict[str, list[str]] = {}
    requests = sorted({request for request in (request_of.get(plan_of.get(task_id, ""), "") for task_id in unexplained) if request})
    for row in fetch_in(connection, "stop_intents", "SELECT job_id,request_id FROM external_jobs WHERE request_id IN ({marks})", requests):
        jobs_of.setdefault(str(row["request_id"]), []).append(str(row["job_id"]))
    covers: dict[str, list[str]] = {}
    for task_id in unexplained:
        plan_id = plan_of.get(task_id, "")
        covers[task_id] = [task_id, *([set_of[plan_id]] if plan_id in set_of else []), *jobs_of.get(request_of.get(plan_id, ""), [])]
    targets = sorted({target for values in covers.values() for target in values})
    types = ",".join(f"'{name}'" for name in CANCEL_INTENT_TYPES)      # (fixed names from this module, never from a record)
    newest: dict[str, dict[str, Any]] = {}
    for row in fetch_in(connection, "stop_intents",
                        f"SELECT intent_id,principal_id,principal_kind,intent_type,target,created_at FROM controller_intents WHERE outcome='SUCCEEDED' AND intent_type IN ({types}) "
                        "AND target IN ({marks}) ORDER BY created_at,intent_id", targets):
        newest[str(row["target"])] = dict(row)      # (oldest first, so the newest intent of each target wins)
    for task_id in unexplained:
        found = [newest[target] for target in covers[task_id] if target in newest]
        if found:
            best = max(found, key=lambda item: (str(item["created_at"]), str(item["intent_id"])))
            out["stop_target_intents"][task_id] = {key: best[key] for key in ("principal_id", "principal_kind", "intent_type")}
    return out


def _set_info(connection: Any, set_ids: Sequence[str]) -> dict[str, dict[str, Any]]:
    """{set id: {state, members}} for the sets of the selected work: the derived state of the set and the repositories it was planned for (so the builder can tell whether a reader may read
    all of them).  A set whose state cannot be derived is left out, never guessed."""
    out: dict[str, dict[str, Any]] = {}
    for set_id in set_ids[:LIMITS["sets"]]:
        try:
            view = change_sets.derive(connection, set_id)
            out[set_id] = {"state": str(view["state"]), "members": change_sets.snapshot_members(view)}
        except Exception:   # noqa: BLE001 - a set that cannot be read has no state in the answer
            continue
    return out


def _capability_of(configuration: Any) -> str | None:
    try:
        value = json.loads(configuration) if isinstance(configuration, str) and configuration else None
    except ValueError:
        return None
    found = value.get("capability_id") if isinstance(value, dict) else None
    return found if isinstance(found, str) and found else None


def _endpoint_names(settings: Any) -> dict[str, str] | None:
    """{worker capability id: endpoint id} for the endpoints in the controller configuration, or ``None`` when that is not known."""
    if settings is None:
        return None
    try:
        from .qualification_gate import dispatch_capability_id
        return {dispatch_capability_id(settings, endpoint.endpoint_id): endpoint.endpoint_id for endpoint in settings.inference_endpoints}
    except Exception:   # noqa: BLE001 - an unreadable configuration hides nothing and names nothing
        return None


# ============================================================================================================ the map
_DENY = visibility.Reading(False, False, lambda task_id, repository_id: False, lambda repository_id: False, lambda request_id: False)


class _Hidden:
    """Who may read what, decided once per task and failing closed."""

    def __init__(self, reading: visibility.Reading | None) -> None:
        self.reading = reading if reading is not None else _DENY

    def task(self, task_id: str, repository_id: str | None) -> bool:
        try:
            return bool(self.reading.task_ok(task_id, repository_id))
        except Exception:   # noqa: BLE001 - unknown visibility is no visibility
            return False

    def request(self, request_id: str) -> bool:
        try:
            return bool(self.reading.request_ok(request_id))
        except Exception:   # noqa: BLE001
            return False


def _member_ok(seen: _Hidden, repository_id: str) -> bool:
    try:
        return bool(seen.reading.project_ok(repository_id))
    except Exception:   # noqa: BLE001 - unknown visibility is no visibility
        return False


def _nid(kind: str, value: Any) -> str:
    """A node id: the kind and the record id, cleaned and bounded the same way everywhere so that an edge always resolves to its node."""
    return f"{kind}:{clean(value, 200)}"


def _put(node: dict[str, Any], **fields: Any) -> dict[str, Any]:
    node.update({key: value for key, value in fields.items() if value is not None and value != ""})
    return node


def _role_nodes(records: Mapping[str, Any]) -> list[dict[str, Any]]:
    by_id = {str(item.get("id")): item for item in records.get("connections") or [] if isinstance(item, Mapping)}
    assignments = records.get("assignments") if isinstance(records.get("assignments"), Mapping) else {}
    readable = records.get("roles_readable", True)
    roles = [*JOBS, *sorted(str(role) for role in assignments if str(role) not in JOBS)]
    out = []
    for role in roles:
        entries = [str(entry) for entry in assignments.get(role, [])][:5]
        state = "unknown" if not readable else ("configured" if entries else "unassigned")
        head = by_id.get(entries[0]) if entries else None
        node = {"id": _nid("connection", role), "kind": "connection", "label": clean(JOB_WORDS.get(role) or role.replace("_", " ").capitalize(), MAX_TEXT), "state": state,
                "words": ROLE_STATE_WORDS[state], "role": clean(role, MAX_TEXT)}
        if entries:
            _put(node, connection_id=clean(entries[0], MAX_TEXT), connection_ids=[clean(entry, MAX_TEXT) for entry in entries])
        if head is not None:
            _put(node, adapter_kind=clean(head.get("kind"), MAX_TEXT), model_identity=clean(head.get("model"), MAX_TEXT), endpoint_id=clean(head.get("endpoint_id"), MAX_TEXT))
        out.append(node)
    return out


def _capability_nodes(records: Mapping[str, Any], now: datetime) -> list[dict[str, Any]]:
    out = []
    for row in records.get("capabilities") or []:
        identifier = str(row.get("capability_id") or "")
        if not identifier:
            continue
        observed, stale_after = _stamp(row.get("observed_at")), _stamp(row.get("stale_after"))
        if observed is None or stale_after is None or observed > stale_after:
            state = "UNKNOWN"
        elif now > stale_after:
            state = "STALE"
        else:
            state = "AVAILABLE" if str(row.get("availability")) == "AVAILABLE" else "UNAVAILABLE"
        node = {"id": _nid("capability", identifier), "kind": "capability", "label": clean(row.get("endpoint_id") or identifier, MAX_LABEL), "state": state, "words": CAPABILITY_WORDS[state],
                "capability_id": clean(identifier, 200), "dispatchable": bool(row.get("dispatchable"))}
        _put(node, endpoint_id=clean(row.get("endpoint_id"), MAX_TEXT), model_identity=clean(row.get("model_identity"), MAX_TEXT), adapter_kind=clean(row.get("runtime_adapter"), MAX_TEXT),
             machine_id=clean(row.get("machine_id"), MAX_TEXT))
        out.append(node)
    return out


def _machine_nodes(records: Mapping[str, Any]) -> list[dict[str, Any]]:
    out = []
    for row in records.get("machines") or []:
        identifier = str(row.get("machine_id") or "")
        if identifier:
            state = clean(row.get("state"), MAX_TEXT) or "APPROVED"
            out.append(_put({"id": _nid("machine", identifier), "kind": "machine", "label": clean(identifier, MAX_LABEL), "state": state,
                             "words": MACHINE_WORDS.get(state, "A machine that is not approved"), "machine_id": clean(identifier, MAX_TEXT)}, adapter_kind=clean(row.get("kind"), MAX_TEXT),
                            last_contact_at=clean(row.get("last_contact_at"), 40)))
    return out


def _selected(records: Mapping[str, Any], filter_name: str, since: datetime | None, now: datetime, project: str | None) -> list[dict[str, Any]]:
    out = []
    for row in records.get("tasks") or []:
        state, updated = str(row.get("state")), _stamp(row.get("updated_at"))
        if project is not None and str(row.get("repository_id")) != project:
            continue
        ended = state in ENDED_STATES
        if filter_name == "current":
            keep = not ended
        elif updated is None or updated > now or (since is not None and updated < since):
            keep = False
        else:
            keep = ended if filter_name == "completed" else True
        if keep:
            out.append(dict(row))
    out.sort(key=lambda row: (str(row.get("updated_at") or ""), str(row["task_id"])), reverse=True)
    return out


def _is_live(attempt: Mapping[str, Any]) -> bool:
    return str(attempt.get("status")) in LIVE_ATTEMPT_STATUSES or str(attempt.get("lease_state")) in LIVE_LEASE_STATES


# ============================================================================================================ the state rules (FC-22.4, D-067)
def _stop_age_condition(audit: Mapping[str, Any] | None, deadline: int, now: datetime) -> str:
    """STOP_REQUESTED while the stop request is younger than the deadline, STOP_UNCONFIRMED at and after it.  A request whose time cannot be found or read counts as old: with no evidence of
    the stop having been confirmed, the answer is that it could not be confirmed (fail closed).  This changes what is shown, never the task."""
    requested = _stamp((audit or {}).get("requested_at"))
    if requested is None or now - requested >= timedelta(seconds=deadline):
        return "STOP_UNCONFIRMED"
    return "STOP_REQUESTED"


def _intent_kind(intent: Mapping[str, Any]) -> tuple[str, str | None]:
    if str(intent.get("intent_type")) == REPLACED_INTENT_TYPE:
        return "replaced", None
    kind = {"human": "person", "automation": "automation"}.get(str(intent.get("principal_kind")))
    return (kind, str(intent.get("principal_id") or "") or None) if kind else ("unknown", None)


def _stopped_by(task_id: str, records: Mapping[str, Any]) -> tuple[str, str | None]:
    """(kind, principal id) of who stopped a CANCELED task, from the records only.  The intent the audit row names comes first; then the newest successful stop intent aimed at the task, its set
    of work or its job; then, only when the controller itself recorded the stop with no request before it, the controller.  Anything else is "unknown": nobody is guessed."""
    audit = records.get("stop_audit") if isinstance(records.get("stop_audit"), Mapping) else {}
    intents = records.get("stop_intents") if isinstance(records.get("stop_intents"), Mapping) else {}
    by_target = records.get("stop_target_intents") if isinstance(records.get("stop_target_intents"), Mapping) else {}
    row = audit.get(task_id) if isinstance(audit.get(task_id), Mapping) else {}
    for key in ("requested_intent_id", "completed_intent_id"):
        intent = intents.get(str(row.get(key))) if row.get(key) else None
        if isinstance(intent, Mapping):
            return _intent_kind(intent)
    target = by_target.get(task_id)
    if isinstance(target, Mapping):
        return _intent_kind(target)
    # The controller's word alone does not say the controller stopped it: a device named before R27 may carry it.  The row must also show nobody asked: no intent on either
    # audit row (an intent in flight is linked to every row it writes) and no TASK_CANCEL_REQUESTED row (R24-TASK-LINKS).
    if row.get("cancel_requested") or row.get("requested_intent_id") or row.get("completed_intent_id"):
        return ("unknown", None)
    actor = row.get("requested_actor") if row.get("requested_actor") is not None else row.get("completed_actor")
    return ("controller", None) if actor is not None and str(actor) == "controller" else ("unknown", None)


def _hidden_condition(state: str) -> str:
    """The condition of a task the reader may not read: from its state alone, one of six, so the shape is the same as on the Status page.  No cause, no who, no hold, no plan."""
    if state == "CANCELED":
        return "STOPPED"
    if state == "FAILED":
        return "FAILED"
    if state in STOPPED or state == "CANCEL_REQUESTED":
        return "BLOCKED"
    if state in DONE_STATES:
        return "DONE"
    return "RUNNING" if state in TASK_PROGRESS_STATES else "WAITING"


def _quiet(attempt: Mapping[str, Any] | None, now: datetime) -> dict[str, Any] | None:
    """P10-01: how long a live attempt has shown no activity, from the records ``load`` kept: its last activity, else the time since it started (as the Status page counts).  None for an attempt that
    is not live or whose start cannot be read.  ``stale`` is true past ACTIVITY_STALE_SECONDS, unless the lease is suspended (paused on purpose)."""
    if attempt is None or str(attempt.get("status")) not in LIVE_ATTEMPT_STATUSES:
        return None
    started, last = _stamp(attempt.get("started_at")), _stamp(attempt.get("activity_last"))
    since = last if last is not None else started
    if since is None:
        return None
    last_seconds = None if last is None else max(0, int((now - last).total_seconds()))
    quiet = max(0, int((now - since).total_seconds()))
    return {"last_activity_at": None if last is None else last.isoformat(timespec="seconds"), "last_activity_seconds": last_seconds, "quiet_seconds": quiet,
            "activity_source": attempt.get("activity_source") if attempt.get("activity_source") in {"agent", "worker"} else "worker", "stale_after_seconds": ACTIVITY_STALE_SECONDS,
            "stale": quiet > ACTIVITY_STALE_SECONDS and str(attempt.get("lease_state")) != "SUSPENDED"}


def _task_condition(state: str, *, held: bool, needs_human: bool, cause: str, stop: str, review: bool, approved: bool = False, quiet: bool = False) -> str:
    """The condition of a task the reader may read.  Evidence in this order: what ended or stopped it (red), a corrected plan that waits for a person, a person's decision that is due, a
    hold, then plain progress.  A state the rules do not name is UNKNOWN."""
    if state == "CANCELED":
        return "STOPPED"
    if state == "CANCEL_REQUESTED":
        return stop
    if state in STOPPED:
        return "FAILED" if state == "FAILED" and cause == stopped_work.UNKNOWN else "BLOCKED"      # (FAILED with no recorded cause is a plain failure)
    if review:
        return "REVIEW_REQUIRED"
    if approved and state in HUMAN_STATES:
        return "APPROVED_NOT_PUBLISHED"
    if state in HUMAN_STATES or needs_human:
        return "NEEDS_PERSON"
    if held:
        return "HOLD_REQUESTED" if state in RUNNING_NOW_STATES else "HELD"
    if quiet and state in RUNNING_NOW_STATES:
        return "NO_ACTIVITY"
    if state in TASK_PROGRESS_STATES:
        return "RUNNING"
    if state in DONE_STATES:
        return "DONE"
    return "WAITING" if state in WAITING_STATES else "UNKNOWN"


def _attempt_condition(status: str, quiet: Mapping[str, Any] | None = None) -> str:
    if quiet is not None and quiet["stale"]:
        return "NO_ACTIVITY"
    return {"CREATED": "WAITING", "DISPATCHING": "RUNNING", "LEASED": "RUNNING", "RUNNING": "RUNNING", "SUCCEEDED": "DONE", "CANCELED": "STOPPED", "DISPATCH_FAILED": "FAILED",
            "RESULT_REJECTED": "FAILED", "MACHINE_ABANDONED": "BLOCKED", "INTERRUPTED": "STOPPED"}.get(status, "UNKNOWN")


def _pending_plans(records: Mapping[str, Any], selected: set[str]) -> dict[str, dict[str, Any]]:
    """{task id: the corrected plan that waits for a person}, from the file-backed step of ``load``.  A plan in a state this model does not know is ignored; the first (newest) record of a task wins."""
    out: dict[str, dict[str, Any]] = {}
    for item in records.get("pending_replans") or []:
        if not isinstance(item, Mapping):
            continue
        task_id, status = str(item.get("task_id") or ""), str(item.get("status") or "")
        if task_id in selected and status in {"PLANNING", "READY", "EXPIRED"}:
            out.setdefault(task_id, dict(item))
    return out


def build(records: Mapping[str, Any], reading: visibility.Reading | None, *, filter: str = DEFAULT_FILTER, since: datetime | None = None, now: datetime,   # noqa: A002
          project: str | None = None, schema: str = SCHEMA_VERSION) -> dict[str, Any]:
    """The Agent Map for one reader, from records (see ``load``).  Pure: no database, no clock, no settings.

    ``schema`` is the version of the answer: ``1.0`` (the default) is exactly the answer it has always been; ``1.1`` (FC-33.3) is the same answer in which a capability or a machine that is not
    answering has the condition ``DISCONNECTED`` (see ``_agent_conditions``) and ``schema_version`` says ``1.1``; ``1.2`` (P10-01) is 1.1 plus ``NO_ACTIVITY`` for a live run that has gone quiet (and its last-activity facts).  1.0 and 1.1 never carry them."""
    if filter not in FILTERS:
        raise AgentMapInvalid(f"filter must be one of {', '.join(FILTERS)}.")
    if schema not in SCHEMAS:
        raise AgentMapInvalid(f"schema must be one of {', '.join(SCHEMAS)}.")
    seen = _Hidden(reading)
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add(node: dict[str, Any]) -> None:
        nodes.setdefault(node["id"], node)

    for node in (*_role_nodes(records), *_capability_nodes(records, now), *_machine_nodes(records)):   # configured agents and machines first: they are kept when the map is cut
        add(node)
    assigned = records.get("assignments") if isinstance(records.get("assignments"), Mapping) else {}
    planner_connections = {str(entry) for entry in assigned.get("planner", [])} if isinstance(assigned, Mapping) else set()

    tasks = _selected(records, filter, since, now, project)
    selected_ids = {str(row["task_id"]) for row in tasks}
    causes = records.get("causes") if isinstance(records.get("causes"), Mapping) else {}
    needs_human = {str(item) for item in records.get("needs_human") or []}
    holds = records.get("holds") if isinstance(records.get("holds"), Mapping) else {}
    paused_with = records.get("paused") if isinstance(records.get("paused"), Mapping) else {}
    set_info = records.get("set_info") if isinstance(records.get("set_info"), Mapping) else {}
    plan_of = {str(row["task_id"]): str(row["plan_id"]) for row in records.get("plan_nodes") or [] if str(row.get("task_id")) in selected_ids}
    plans = {str(row["plan_id"]): row for row in records.get("plans") or []}
    request_of: dict[str, str] = {str(row["plan_id"]): str(row["request_id"]) for row in records.get("plan_requests") or []}
    set_of: dict[str, dict[str, Any]] = {}
    for row in records.get("sets") or []:
        set_of[str(row["plan_id"])] = row
        request_of.setdefault(str(row["plan_id"]), str(row.get("request_id") or ""))
    attempts_of: dict[str, list[dict[str, Any]]] = {}
    for row in records.get("attempts") or []:
        if str(row.get("task_id")) in selected_ids:
            attempts_of.setdefault(str(row["task_id"]), []).append(dict(row))
    reviews_of: dict[str, int] = {}
    for row in records.get("reviews") or []:
        reviews_of[str(row.get("task_id"))] = reviews_of.get(str(row.get("task_id")), 0) + 1

    deadline = records.get("stop_after_seconds")
    deadline = deadline if isinstance(deadline, int) and not isinstance(deadline, bool) and deadline > 0 else DEFAULT_STOP_AFTER_SECONDS
    pending = _pending_plans(records, selected_ids)
    visible: dict[str, bool] = {str(row["task_id"]): seen.task(str(row["task_id"]), str(row.get("repository_id"))) for row in tasks}
    node_of: dict[str, str] = {}
    counter = 0
    for row in tasks:
        task_id = str(row["task_id"])
        if visible[task_id]:
            node_of[task_id] = _nid("task", task_id)
        else:
            counter += 1
            node_of[task_id] = f"hidden:{counter}"

    def link_for(task_id: str) -> str | None:
        plan_id = plan_of.get(task_id)
        request_id = request_of.get(plan_id or "")
        decides = task_id in needs_human
        owner = set_of.get(plan_id or "")
        info = set_info.get(str(owner["set_id"])) if owner is not None else None
        if decides and isinstance(info, Mapping):      # FC-22.5: the Work page lists a set of work that waits for a decision only for a reader of every repository in it, so no other reader is sent there
            decides = bool(seen.reading.sees_all or all(_member_ok(seen, str(member)) for member in info.get("members") or []))
        return visibility.work_link(request_id if request_id and seen.request(request_id) else None, decides)

    def edge(kind: str, source: str, target: str, task_id: str | None = None) -> None:
        item: dict[str, Any] = {"kind": kind, "from": source, "to": target}
        if task_id is not None and visible.get(task_id):
            item["task_id"] = clean(task_id, 200)
            link = link_for(task_id)
            if link:
                item["link"] = link
        edges.append(item)

    emitted: set[tuple[str, str, str]] = set()

    def edge_once(kind: str, source: str, target: str, task_id: str | None = None) -> None:
        if (kind, source, target) not in emitted:
            emitted.add((kind, source, target))
            edge(kind, source, target, task_id)

    machine_of: dict[str, str | None] = {}
    capability_of: dict[str, str | None] = {}
    for rows in attempts_of.values():
        for attempt in rows:
            machine_of[str(attempt["attempt_id"])] = next((str(attempt[key]) for key in ("lease_machine_id", "worker_machine_id") if attempt.get(key) not in (None, "", "local")), None)
            capability_of[str(attempt["attempt_id"])] = next((str(attempt[key]) for key in ("claim_capability_id", "configured_capability_id") if attempt.get(key)), None)
    # ---- the nodes, task by task (newest activity first, so a cut keeps the current work)
    for row in tasks:
        task_id, identifier = str(row["task_id"]), node_of[str(row["task_id"])]
        state = str(row.get("state"))
        words = TASK_WORDS.get(state, state.replace("_", " ").title())
        plan_id = plan_of.get(task_id)
        if not visible[task_id]:
            add({"id": identifier, "kind": "task", "label": visibility.ANONYMOUS_LABEL, "anonymous": True, "state": clean(state, MAX_TEXT), "words": words, "condition": _hidden_condition(state)})
            continue
        hold = holds.get(task_id) if isinstance(holds.get(task_id), Mapping) else None
        template_hold = hold is not None and task_holds.is_template_high_risk({"intent_id": hold.get("intent_id"), "kind": task_holds.HOLD})      # R23-HIGH-RISK-HOLD item 3b: no person held it
        if template_hold:
            words = task_holds.TEMPLATE_HELD_WORDS
        elif hold is not None:      # FC-22.3: a person's hold, in the words every surface uses; a step that is running now says so as well (it finishes, and nothing follows)
            words = task_holds.HELD_WORDS if state in {"QUEUED", "READY"} or state not in {"LEASED", "RUNNING"} else f"{words}, held by a person, so nothing further starts"
        node = {"id": identifier, "kind": "task", "label": clean(task_names.fallback_name(row.get("display_name"), row.get("objective")), MAX_LABEL) or task_id, "state": clean(state, MAX_TEXT), "words": words, "task_id": clean(task_id, 200),
                "held": hold is not None}
        _put(node, repository_id=clean(row.get("repository_id"), 200), updated_at=clean(row.get("updated_at"), 40))
        if hold is not None:
            _put(node, hold_mode=clean(hold.get("mode"), MAX_TEXT), held_since=clean(hold.get("since"), 40))
        if template_hold:      # the page offers an administrator the plan's release, never the person's Release on the task; the plan id is the release's target (refusals stay with the controller)
            node["template_hold"] = True
            if plan_id:
                node["plan_id"] = clean(plan_id, 200)
        owning_request = request_of.get(plan_of.get(task_id) or "")
        if owning_request and seen.request(owning_request):      # FC-22.3: so the page can steer the right request without guessing; only for a reader who may open it
            _put(node, request_id=clean(owning_request, 40))
        if int(row.get("current_attempt") or 0) > 0:
            node["attempt_number"] = int(row["current_attempt"])
        if state in STOPPED:
            cause = str(causes.get(task_id) or stopped_work.UNKNOWN)
            cause = cause if cause in stopped_work.CAUSE_LABELS else stopped_work.UNKNOWN
            node["cause"] = PUBLISHED_CAUSE.get(cause, cause)
            node["cause_label"] = UNKNOWN_CAUSE_LABEL if cause == stopped_work.UNKNOWN else stopped_work.CAUSE_LABELS[cause]
            subject = (records.get("cause_subjects") or {}).get(task_id)
            if cause == stopped_work.CAPABILITY_UNAVAILABLE and isinstance(subject, Mapping):      # FC-22.6: only on a task the reader may read (a hidden one is a shape above)
                node["cause_subject"] = {"kind": clean(subject.get("kind"), 20), "id": clean(subject.get("id"), 80), "name": subject.get("name")}
        if task_id in needs_human:
            node["needs_human"] = True
        current = next((item for item in attempts_of.get(task_id, []) if int(item.get("attempt_number") or 0) == int(row.get("current_attempt") or 0)), None)
        quiet = _quiet(current, now) if schema == SCHEMA_VERSION_1_2 else None      # P10-01: schema 1.2 only; 1.0 and 1.1 answers are exactly what they were
        _condition_fields(node, state, records, seen, task_id, hold is not None, task_id in needs_human, str(node.get("cause") or stopped_work.UNKNOWN), str(node.get("cause_label") or ""),
                          pending.get(task_id), deadline, now, quiet)
        if quiet is not None and state in RUNNING_NOW_STATES:
            _put(node, last_activity_at=quiet["last_activity_at"], activity_source=quiet["activity_source"])
        if hold is None and isinstance(paused_with.get(task_id), Mapping):      # FC-31.2: the work project is paused (a person's task hold, if there is one, wins and keeps its own words)
            node["paused_with_project"] = True
            if state in {"QUEUED", "READY"} and node.get("condition") in {"WAITING", "UNKNOWN"}:
                node["words"] = node["condition_words"] = project_holds.PAUSED_WORDS
            elif state in {"LEASED", "RUNNING"}:
                node["condition_words"] = clean(f"{node.get('condition_words') or node['words']}. Its work project is paused, so nothing further starts", 400)
        add(node)
        # the plan, the request and the set of work are shown only through a task the reader may read
        plan = plans.get(plan_id or "")
        if plan_id and plan is not None:
            add(_put({"id": _nid("plan", plan_id), "kind": "plan", "label": f"Plan {clean(plan_id, 100)}", "state": clean(plan.get("status"), MAX_TEXT) or "UNKNOWN"},
                     plan_id=clean(plan_id, 200), repository_id=clean(plan.get("repository_id"), 200), created_at=clean(plan.get("created_at"), 40)))
        request_id = request_of.get(plan_id or "")
        if plan_id and request_id and seen.request(request_id):
            add({"id": _nid("request", request_id), "kind": "request", "label": f"Request {clean(request_id, 40)}", "request_id": clean(request_id, 40)})
        owner_set = set_of.get(plan_id or "")
        if owner_set is not None:
            info = set_info.get(str(owner_set["set_id"])) if isinstance(set_info.get(str(owner_set["set_id"])), Mapping) else None
            readable_set = info is not None and (seen.reading.sees_all or all(_member_ok(seen, str(member)) for member in info.get("members") or []))
            add(_put({"id": _nid("work_set", owner_set['set_id']), "kind": "work_set", "label": f"Set of work for group {clean(owner_set.get('group_id'), 60)}",
                      "set_id": clean(owner_set["set_id"], 40), "group_id": clean(owner_set.get("group_id"), 60)},
                     set_state=clean(info["state"], MAX_TEXT) if readable_set else None))      # FC-22.3: the set's state only for a reader of every repository in it
        for attempt in attempts_of.get(task_id, []):
            attempt_id, status = str(attempt["attempt_id"]), str(attempt.get("status"))
            quiet = _quiet(attempt, now) if schema == SCHEMA_VERSION_1_2 else None
            add(_put({"id": _nid("attempt", attempt_id), "kind": "attempt", "label": f"{clean(task_names.fallback_name(row.get('display_name'), row.get('objective')), 100)} attempt {int(attempt.get('attempt_number') or 0)}", "state": clean(status, MAX_TEXT),
                      "words": ATTEMPT_WORDS.get(status, status.replace("_", " ").capitalize()), "task_id": clean(task_id, 200), "attempt_id": clean(attempt_id, 200),
                      "attempt_number": int(attempt.get("attempt_number") or 0)}, dispatch_id=clean(attempt.get("dispatch_id"), 200), lease_id=clean(attempt.get("lease_id"), 200),
                     worker_id=clean(attempt.get("worker_id"), 200), model_identity=clean(attempt.get("model_identity"), MAX_TEXT), adapter_kind=clean(attempt.get("runtime_kind"), MAX_TEXT),
                     machine_id=clean(machine_of[attempt_id], MAX_TEXT), capability_id=clean(capability_of[attempt_id], 200), started_at=clean(attempt.get("started_at"), 40),
                     completed_at=clean(attempt.get("completed_at"), 40), condition=_attempt_condition(status, quiet),
                     condition_words=clean(no_activity_words(quiet["quiet_seconds"]) if quiet is not None and quiet["stale"] else ATTEMPT_WORDS.get(status, status.replace("_", " ").capitalize()), 300),
                     **({} if quiet is None else {key: quiet[key] for key in ("last_activity_at", "last_activity_seconds", "activity_source", "stale_after_seconds")})))
    # ---- the edges, in the order the map keeps them when it must cut
    for row in tasks:
        task_id, identifier = str(row["task_id"]), node_of[str(row["task_id"])]
        plan_id = plan_of.get(task_id)
        if plan_id and _nid("plan", plan_id) in nodes:
            request_id = request_of.get(plan_id)
            if request_id and _nid("request", request_id) in nodes:
                edge_once("request_plan", _nid("request", request_id), _nid("plan", plan_id))
            if str(plans.get(plan_id, {}).get("planner_identity")) in planner_connections:      # (a plan names its planner by a connection id; any other name is not guessed at)
                edge_once("planned_by", "connection:planner", _nid("plan", plan_id))
            edge("plan_task", _nid("plan", plan_id), identifier, task_id)
        owner_set = set_of.get(plan_id or "")
        if owner_set is not None and _nid("work_set", owner_set['set_id']) in nodes:
            edge("set_task", _nid("work_set", owner_set['set_id']), identifier, task_id)
        for attempt in attempts_of.get(task_id, []):
            attempt_id = str(attempt["attempt_id"])
            machine, capability = machine_of.get(attempt_id), capability_of.get(attempt_id)
            if visible[task_id]:
                edge("task_attempt", identifier, _nid("attempt", attempt_id), task_id)
                source = _nid("attempt", attempt_id)
            elif _is_live(attempt):      # (someone else's work is only a shape: its attempt is not a node, but the machine and the capability it uses are everyone's)
                source = identifier
            else:
                continue
            if machine and _nid("machine", machine) in nodes and (visible[task_id] or nodes[_nid("machine", machine)].get("state") == "APPROVED"):      # (FC-22.5: work the reader may not read never brings a machine that is no longer approved into the picture)
                edge_once("runs_on", source, _nid("machine", machine), task_id if visible[task_id] else None)
            if capability and _nid("capability", capability) in nodes:
                edge_once("uses", source, _nid("capability", capability), task_id if visible[task_id] else None)
        for _ in range(reviews_of.get(task_id, 0)):
            (edge if visible[task_id] else edge_once)("reviewed_by", "connection:reviewer", identifier, task_id)      # (how often a hidden task was reviewed is not the reader's to know)
    for row in records.get("dependencies") or []:
        source, target = str(row.get("task_id")), str(row.get("depends_on_task_id"))
        if source in node_of and target in node_of:
            edge("depends_on", node_of[source], node_of[target], source)
    linked = {item["to"] for item in edges if item["kind"] == "runs_on"}      # FC-22.5: a machine that is no longer approved is on the map only where work of this reader's picture ran on it
    for identifier in [key for key, node in nodes.items() if node["kind"] == "machine" and node.get("state") != "APPROVED" and key not in linked]:
        del nodes[identifier]
    _agent_conditions(nodes, attempts_of, machine_of, capability_of, now=now, disconnected=schema in {SCHEMA_VERSION_1_1, SCHEMA_VERSION_1_2})
    return _finish(nodes, edges, records, filter, since, now, project, schema)


def _condition_fields(node: dict[str, Any], state: str, records: Mapping[str, Any], seen: _Hidden, task_id: str, held: bool, needs_human: bool, cause: str, cause_label: str,
                      pending: Mapping[str, Any] | None, deadline: int, now: datetime, quiet: Mapping[str, Any] | None = None) -> None:
    """Add ``condition``, ``condition_words``, ``badge``, ``pending_plan`` and who stopped the task to a task node the reader may read."""
    audit = records.get("stop_audit") if isinstance(records.get("stop_audit"), Mapping) else {}
    stop = _stop_age_condition(audit.get(task_id) if isinstance(audit.get(task_id), Mapping) else None, deadline, now) if state == "CANCEL_REQUESTED" else "STOP_REQUESTED"
    status = str((pending or {}).get("status") or "")
    condition = _task_condition(state, held=held, needs_human=needs_human, cause=cause, stop=stop, review=status == "READY", approved=task_id in (records.get("approved") or ()),
                               quiet=quiet is not None and quiet["stale"])
    base = TASK_WORDS.get(state, state.replace("_", " ").title())
    if condition == "HOLD_REQUESTED":
        base = HOLD_REQUESTED_WORDS
    elif condition == "HELD":
        base = task_holds.TEMPLATE_HELD_WORDS if node.get("template_hold") is True else task_holds.HELD_WORDS
    elif condition == "BLOCKED":
        base = f"Blocked: {cause_label or UNKNOWN_CAUSE_LABEL}"
    elif condition == "NO_ACTIVITY" and quiet is not None:
        base = no_activity_words(quiet["quiet_seconds"])
    elif condition == "STOP_REQUESTED":
        base = STOP_REQUESTED_WORDS
    elif condition == "STOP_UNCONFIRMED":
        base = STOP_UNCONFIRMED_WORDS
    elif condition == "REVIEW_REQUIRED":
        base = REVIEW_REQUIRED_WORDS
    elif condition == "APPROVED_NOT_PUBLISHED":
        base = APPROVED_NOT_PUBLISHED_WORDS
    elif condition == "UNKNOWN":
        base = UNKNOWN_WORDS
    elif condition == "STOPPED":
        kind, who = _stopped_by(task_id, records)
        node["stopped_by_kind"] = kind
        base = STOPPED_KIND_WORDS[kind]
        if who and kind in {"person", "automation"} and seen.reading.sees_all:      # names only for a reader who may see everyone; every other reader gets the kind alone
            node["stopped_by"] = clean(who, MAX_TEXT)
            base = f"Stopped by {clean(who, MAX_TEXT)} ({'a person' if kind == 'person' else 'an automation principal'})"
    badge = None
    if pending is not None:
        pending_fields: dict[str, Any] = {"status": status, "expires_at": clean(pending.get("expires_at"), 40) or None}
        request_id = str(pending.get("request_id") or "")
        if request_id and seen.request(request_id):      # the ids of the plan and the request only for a reader who may open the request
            pending_fields.update(plan_id=clean(pending.get("plan_id"), 200), request_id=clean(request_id, 40))
        node["pending_plan"] = {key: value for key, value in pending_fields.items() if value}
        if status == "READY" and condition in RED_CONDITIONS:
            badge = "REVIEW_REQUIRED"
        elif status == "PLANNING":
            badge = "REPLANNING"
        elif status == "EXPIRED":
            badge = "PLAN_EXPIRED"
    words = base
    if held and condition in RED_CONDITIONS | {"NEEDS_PERSON", "REVIEW_REQUIRED"}:
        words += ". Held until an administrator releases the plan" if node.get("template_hold") is True else ". Held by a person"
    if badge:
        node["badge"] = badge
        words += f". {BADGE_WORDS[badge]}"
    node["condition"], node["condition_words"] = condition, clean(words, 400)


def _disconnected(node: Mapping[str, Any], now: datetime) -> bool | None:
    """Whether a configured agent or machine is not answering (FC-33.3, D-109), from the controller's own records only; ``None`` when there is no usable evidence either way.

    * A capability is disconnected when its own check has expired: its ``state`` is STALE (``observed_at`` and ``stale_after`` read, ``stale_after`` passed).  A missing or malformed ``stale_after`` is
      "not known" (UNKNOWN), which stays UNAVAILABLE: that is not evidence of a silence.
    * A machine that is APPROVED is disconnected when ``last_contact_at`` is older than ``DISCONNECTED_AFTER_SECONDS`` (equal is not).  No contact on record, a time that cannot be read, or one later than
      now by more than ``CLOCK_SKEW_SECONDS`` gives ``None``: no evidence, so UNAVAILABLE and shown.  A machine that is not APPROVED is judged as before.
    * A connection (a job role) has no liveness record, so it is never disconnected."""
    kind = node.get("kind")
    if kind == "capability":
        return True if node.get("state") == "STALE" else None
    if kind != "machine":
        return None
    return machine_disconnected(node.get("last_contact_at"), node.get("state"), now)


def machine_disconnected(last_contact_at: Any, state: Any, now: datetime) -> bool | None:
    """FC-31.6d1 (D-196): the one rule for a machine, shared by the map and the capacity count: ``False`` heard from within DISCONNECTED_AFTER_SECONDS, ``True`` silent longer, ``None`` no evidence
    (not APPROVED, no contact on record, unreadable, or later than ``now`` by more than CLOCK_SKEW_SECONDS)."""
    if state != "APPROVED":
        return None
    contact = _stamp(last_contact_at)
    if contact is None or contact - now > timedelta(seconds=CLOCK_SKEW_SECONDS):
        return None
    return now - contact > timedelta(seconds=DISCONNECTED_AFTER_SECONDS)


def _agent_conditions(nodes: Mapping[str, dict[str, Any]], attempts_of: Mapping[str, Sequence[Mapping[str, Any]]], machine_of: Mapping[str, str | None],
                      capability_of: Mapping[str, str | None], *, now: datetime | None = None, disconnected: bool = False) -> None:
    """IDLE, ACTIVE_AGENT or UNAVAILABLE for the configured agents and the machines (and, in schema 1.1 only, DISCONNECTED).  An agent is active while a live attempt uses its machine or capability
    (attempts of work the reader may not read count: that the machine and the capability are busy is everyone's to know).  A job connection has no attempt of its own in the records, so a configured one is idle.

    Schema 1.1 (``disconnected=True``): DISCONNECTED (see ``_disconnected``) wins over IDLE and ACTIVE_AGENT, so a silent machine that has an attempt on it is a problem to see; the attempt keeps its own
    condition.  A machine with no usable contact record is UNAVAILABLE in 1.1.  P10-02 (ECO-D-071): in 1.1 a DISCONNECTED or UNAVAILABLE agent that a live attempt uses says so in its words
    (DEPENDED_ON_WORDS); the page always shows such an agent, in red.  Schema 1.0 is decided exactly as it always was."""
    busy_machines, busy_capabilities = set(), set()
    for rows in attempts_of.values():
        for attempt in rows:
            if _is_live(attempt):
                attempt_id = str(attempt["attempt_id"])
                busy_machines.add(machine_of.get(attempt_id))
                busy_capabilities.add(capability_of.get(attempt_id))
    for node in nodes.values():
        kind = node.get("kind")
        if kind not in {"connection", "capability", "machine"}:
            continue
        state = str(node.get("state"))
        if kind == "connection":
            available = state == "configured"
        elif kind == "capability":
            available = state == "AVAILABLE"
        else:
            available = state == "APPROVED"
        busy = (kind == "capability" and node.get("capability_id") in busy_capabilities) or (kind == "machine" and node.get("machine_id") in busy_machines)
        node["condition"] = "UNAVAILABLE" if not available else ("ACTIVE_AGENT" if busy else "IDLE")
        node["condition_words"] = clean(f"{node.get('words') or ''}, in use now" if node["condition"] == "ACTIVE_AGENT" else node.get("words") or "", 300)
        if disconnected and now is not None and kind in {"capability", "machine"}:
            silent = _disconnected(node, now)
            if silent is True:
                node["condition"], node["condition_words"] = "DISCONNECTED", DISCONNECTED_WORDS[str(kind)]
            elif silent is None and kind == "machine" and state == "APPROVED":
                node["condition"], node["condition_words"] = "UNAVAILABLE", "No recent contact is recorded for this machine, so it is not known to be there"
            if busy and node["condition"] in {"DISCONNECTED", "UNAVAILABLE"}:      # P10-02 (ECO-D-071): the page always shows this agent, in red; the words say why
                node["condition_words"] = clean(f"{node['condition_words']}{DEPENDED_ON_WORDS}", 300)


def _finish(nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]], records: Mapping[str, Any], filter_name: str, since: datetime | None, now: datetime, project: str | None,
            schema: str = SCHEMA_VERSION) -> dict[str, Any]:
    all_nodes, all_edges = list(nodes.values()), list(edges)
    kept_nodes = all_nodes[:MAX_NODES]
    ids = {node["id"] for node in kept_nodes}
    usable = [item for item in all_edges if item["from"] in ids and item["to"] in ids]
    kept_edges = usable[:MAX_EDGES]
    limited = [str(name) for name in records.get("limited") or []]
    truncated = bool(len(all_nodes) > len(kept_nodes) or len(all_edges) > len(kept_edges) or limited)

    def assemble(shown_nodes: list[dict[str, Any]], shown_edges: list[dict[str, Any]]) -> dict[str, Any]:
        bundles: dict[str, int] = {}
        for item in shown_edges:
            key = f"{item['from']}|{item['to']}"
            bundles[key] = bundles.get(key, 0) + 1
        final = [{**item, "bundle": f"{item['from']}|{item['to']}", "bundle_count": 1 if "hidden:" in (item["from"] + "|" + item["to"]) else bundles[f"{item['from']}|{item['to']}"]} for item in shown_edges]
        return {"schema_version": schema, "generated_at": _iso(now), "filter": filter_name, "since": None if since is None else _iso(since), "project": project,
                "nodes": shown_nodes, "edges": final, "truncated": truncated,
                "counts": {"nodes": len(shown_nodes), "edges": len(final), "nodes_left_out": len(all_nodes) - len(shown_nodes), "edges_left_out": len(all_edges) - len(final),
                           "tables_limited": limited, "files_unreadable": max(0, int(records.get("files_unreadable") or 0))}}
    answer = assemble(kept_nodes, kept_edges)
    while len(json.dumps(answer, separators=(",", ":")).encode()) > MAX_BYTES and (kept_edges or len(kept_nodes) > 1):      # (the response bound: cut from the end, and say so)
        truncated = True
        if kept_edges:
            kept_edges = kept_edges[:int(len(kept_edges) * 0.9)]
        else:
            kept_nodes = kept_nodes[:int(len(kept_nodes) * 0.9)]
        ids = {node["id"] for node in kept_nodes}
        kept_edges = [item for item in kept_edges if item["from"] in ids and item["to"] in ids]
        answer = assemble(kept_nodes, kept_edges)
    return answer
