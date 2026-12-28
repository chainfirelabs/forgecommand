from __future__ import annotations

import json
import hashlib
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping, cast

from . import visibility
from .capabilities import normalize_tier
from .database import CURRENT_SCHEMA_VERSION, read_only_connection
from .evidence import bounded_redacted, immutable_artifact_reference, json_or_none, safe_text, sensitive_key
from .environment_contracts import FleetManifest, ManualPublicationRecord, canonical_json_bytes, effective_time_limits
from .errors import ConductorError
from .metrics import derive as derive_metrics
from .operator_state import APPROVED_NOT_MERGED, ATTENTION_GUIDANCE, NO_SERVER_GUIDE_LINK, REVIEW_APPROVAL_STATES,_set_of, approval_recorded, attempts_spent_of, classify_task, effective_task_counts, no_capability_status, objective_effective_status,operator_view, rollup, status_summary
from . import queue_reason
from .queue_reason import ACTIVITY_STALE_SECONDS, last_activity
from .runtime.omp import canonical_capability_id, capability_id_spellings
from .states import TERMINAL_STATES, TaskState

API_SCHEMA_VERSION = "1.0"
MAX_PAGE_SIZE = 100
# The most confirmed environments that are not queued yet one Environments read lists (newest first); meta["confirmed_more"] counts the rest.  Confirming is never refused
# for this.  100 is twice the page the Environments page asks for (50), so a normal backlog is shown whole and the read stays small however many pile up.
CONFIRMED_LIST_LIMIT = 100
# 1 when a confirmed saga could still be queued, 0 when its own stored payload proves it never can: the payload is valid JSON and has no string
# check_catalog_digest, which ``environment execute`` refuses (contract_ledger.execute_environment_saga), and a saga row never changes.  A payload that is not
# valid JSON proves nothing, so it counts as 1 and the saga stays listed.  The list and meta["confirmed_more"] cover only the 1 rows; meta["confirmed_unqueueable"] counts the 0 rows.
QUEUEABLE_SAGA = "COALESCE(CASE WHEN json_valid(payload_json) THEN json_type(payload_json,'$.check_catalog_digest')='text' ELSE 1 END,0)"
# 1 when a confirmed saga holds a string check_catalog_digest that differs from :catalog, the digest of the controller's current check catalog
# (check_catalog.catalog_digest, the digest ``environment execute`` compares it with), so it cannot be queued until the catalog is put back or the environment
# is drafted and confirmed again.  Never 1 for a row QUEUEABLE_SAGA counts as 0.  The list and meta["confirmed_more"] leave these rows out; meta["confirmed_catalog_changed"] counts them.
CATALOG_CHANGED_SAGA = "COALESCE(CASE WHEN json_valid(payload_json) AND json_type(payload_json,'$.check_catalog_digest')='text' THEN json_extract(payload_json,'$.check_catalog_digest')<>:catalog ELSE 0 END,0)"
INTEGRITY_CACHE_SECONDS = 300.0
MAX_INT64 = (1 << 63) - 1
_FORBIDDEN_FIELDS = ("path", "url", "credential", "packet", "_json", "stdout", "stderr")

# This is deliberately shared by the compact overview, the blockers route,
# and the dashboard snapshot.  Presentation may add an explanation, but it
# must never quietly broaden or narrow the controller's attention predicate.
ATTENTION_STATES = (
    "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "FAILED", "HUMAN_APPROVAL_REQUIRED",
    "POLICY_BLOCKED", "PUBLICATION_REVIEW_REQUIRED", "READY_FOR_MANUAL_PUBLICATION",
    "RECONCILE_PENDING", "REMOTE_DIVERGENCE", "REWORK", "STALLED",
)
# The dashboard must not invent a narrower definition of active work.  Every
# canonical non-terminal task is still in controller ownership, including
# queued, ready, and attention states.
_ACTIVE_TASK_STATES = tuple(state.value for state in TaskState if state not in TERMINAL_STATES)
_ATTENTION_GUIDANCE = ATTENTION_GUIDANCE  # one source: operator_state


def _in_clause(values: tuple[str, ...]) -> str:
    """Return placeholders only for fixed, module-owned state vocabularies."""
    return ",".join("?" for _ in values)


def _aware_timestamp(value: Any) -> datetime | None:
    """Parse only an explicit, timezone-aware ISO timestamp."""
    if not isinstance(value, str) or len(value.encode("utf-8")) > 128:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo is not None and parsed.utcoffset() is not None else None


def _bounded_evidence_object(value: Any, *, deadline: float) -> dict[str, Any] | None:
    """Evidence is local input, not an excuse to exceed the HTTP deadline."""
    _deadline(deadline)
    if not isinstance(value, str) or len(value.encode("utf-8")) > 65536:
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return None
    _deadline(deadline)
    return parsed if isinstance(parsed, dict) else None


_safe_text = safe_text


def _readiness(raw: Mapping[str, Any], safe_settings: Mapping[str, Any], *, now: datetime, deadline: float) -> str:
    """One capability's persisted readiness (AVAILABLE, STALE, UNAVAILABLE or UNKNOWN); shared by the dashboard snapshot and the Status page."""
    observed_at = _aware_timestamp(raw["observed_at"])
    stale_after = _aware_timestamp(raw["stale_after"])
    if observed_at is None or stale_after is None or observed_at > stale_after or now < observed_at:
        return "UNKNOWN"
    if now > stale_after:
        return "STALE"
    evidence = _bounded_evidence_object(raw["evidence_json"], deadline=deadline)
    configured = safe_settings.get("endpoint_identities", {}).get(raw["capability_id"])
    current = (
        isinstance(evidence, dict) and isinstance(configured, dict)
        and evidence.get("health_source") == "controller-runtime-refresh-v1"
        and evidence.get("inference_endpoint_healthy") is True
        and evidence.get("inference_endpoint_id") == configured.get("endpoint_id")
        and evidence.get("inference_harness") == configured.get("harness")
        and evidence.get("inference_model_identity") == raw["model_identity"]
        and configured.get("model_identity") == raw["model_identity"]
    )
    return ("STALE" if stale_after < now else
            ("AVAILABLE" if raw["availability"] == "AVAILABLE" and raw["dispatchable"] == 1 and current else "UNAVAILABLE"))


def _not_dispatchable_reason(raw: Mapping[str, Any], *, deadline: float) -> str | None:
    """The plain reason the controller recorded for not using this capability (G13-3), or None."""
    evidence = _bounded_evidence_object(raw["evidence_json"], deadline=deadline)
    reason = evidence.get("not_dispatchable_reason") if isinstance(evidence, dict) else None
    return reason if isinstance(reason, str) else None


def reason_field(reason: str | None) -> dict[str, str]:
    return {"not_dispatchable_reason": reason} if reason else {}


def recorded_not_dispatchable_reason(connection: Any, capability_id: str, *, deadline: float) -> str | None:
    """The reason line for one local capability row (ECO-D-174): the same ``_not_dispatchable_reason`` the Status page shows, read from the row, no second probe."""
    row = connection.execute("SELECT evidence_json FROM worker_capabilities WHERE capability_id=? AND machine_id='local'", (capability_id,)).fetchone()
    return _not_dispatchable_reason({"evidence_json": row["evidence_json"]}, deadline=deadline) if row is not None else None


def recorded_endpoint_reason(connection: Any, endpoint_id: str) -> str | None:
    """The same reason for a model endpoint named by id (either transport's capability id), for the Models card."""
    deadline = time.monotonic() + 2.0
    # The row stores its own runtime_adapter, so the capability id is that adapter plus the endpoint id; no adapter names here.
    for row in connection.execute("SELECT evidence_json FROM worker_capabilities WHERE machine_id='local' AND capability_id = runtime_adapter || ':' || ? ORDER BY capability_id", (endpoint_id,)).fetchall():
        reason = _not_dispatchable_reason({"evidence_json": row["evidence_json"]}, deadline=deadline)
        if reason:
            return reason
    return None


def _evidence_reference(value: str | None, *, record_id: str) -> dict[str, Any] | None:
    if value is None:
        return None
    encoded = value.encode("utf-8")
    # Evidence may contain opaque nested output; emit an immutable reference
    # but never a browser-visible raw/evaluated preview.
    preview = "[evidence preview omitted]"
    return {"storage": "controller_sqlite", "record_type": "evidence", "record_id": record_id,
            "sha256": hashlib.sha256(encoded).hexdigest(), "byte_count": len(encoded),
            "preview": preview, "preview_truncated": len(encoded) > 500,
            "redactions_applied": True}


def _project_record(row: dict[str, Any], *, kind: str) -> dict[str, Any]:
    """Explicit final allowlist filter shared by typed SQL projections.

    SQL selects only route-owned columns.  This last layer makes accidental
    addition of a path, URL, raw JSON packet, or credential field fail closed.
    """
    result: dict[str, Any] = {}
    for field, value in row.items():
        normalized = field.lower()
        if any(marker in normalized for marker in _FORBIDDEN_FIELDS):
            continue
        if field in {"objective", "reason"}:
            result[f"{field}_evidence"] = _safe_text(value)
        elif isinstance(value, str):
            # No outer slice: bounded_redacted already bounds the string and ends a cut one in "[truncated]" (FR-13).
            result[field] = str(bounded_redacted(value, maximum_string=1000))
        else:
            result[field] = value
    return result


def _names_of_tasks(connection: Any, task_ids: list[str]) -> dict[str, str]:
    """{task id: the name the task is shown by} (FC-33.2): its stored name, else its objective's first line.  Two or three queries for the whole list; the raw id stays the identity."""
    from . import task_names
    ids = sorted({str(item) for item in task_ids if item})
    found: dict[str, str] = {}
    for start in range(0, len(ids), 400):
        chunk = ids[start:start + 400]
        for row in connection.execute(f"SELECT task_id,display_name,objective FROM tasks WHERE task_id IN ({','.join('?' for _ in chunk)})", tuple(chunk)):
            found[str(row["task_id"])] = task_names.fallback_name(row["display_name"], row["objective"])
    return found


_THREAD_PROJECT = re.compile(r"^pj-[0-9a-f]{16}$")
_THREAD_MESSAGE = re.compile(r"^m-[0-9a-f]{16}$")


def _thread_links(connection: Any, task_ids: list[str], reading: Any) -> dict[str, str]:
    """{task id: "/work/<project>/<message>"} (FC-33.2): the newest message of a work project's thread that names the task (refs.task), for the tasks whose project this reader may read.

    One indexed range for each chunk of task ids (project_messages_task_ref_idx).  Without a ``reading`` (the workstation's own use, the read-only loopback listener) there are no links: they lead to a page that
    needs a sign-in.  A project the reader may not read, a missing one and a task no message names are all simply absent, so nothing says which it was."""
    if reading is None:
        return {}
    ids = sorted({str(item) for item in task_ids if item})
    found: dict[str, str] = {}
    for start in range(0, len(ids), 400):
        chunk = ids[start:start + 400]
        marks = ",".join("?" for _ in chunk)
        for row in connection.execute(
                "SELECT task_ref,work_project_id,message_id FROM (SELECT json_extract(refs_json,'$.task') AS task_ref,work_project_id,message_id,"
                "ROW_NUMBER() OVER (PARTITION BY json_extract(refs_json,'$.task') ORDER BY seq DESC) AS newest FROM project_messages "
                f"WHERE json_extract(refs_json,'$.task') IN ({marks})) WHERE newest=1", tuple(chunk)):
            project, message = str(row["work_project_id"]), str(row["message_id"])
            if _THREAD_PROJECT.fullmatch(project) and _THREAD_MESSAGE.fullmatch(message) and reading.thread_ok(project):
                found[str(row["task_ref"])] = f"/work/{project}/{message}"
    return found


REQUEST_TITLE_CHARS = 80


def request_title(body: str) -> str:
    """The first line of a request's text that has any words on it, trimmed and cut to a short title ("" when the text has none)."""
    for line in str(body).splitlines():
        line = " ".join(line.split())
        if line:
            return line if len(line) <= REQUEST_TITLE_CHARS else line[:REQUEST_TITLE_CHARS - 1].rstrip() + "…"
    return ""


def _request_threads(connection: Any, request_ids: list[str], reading: Any) -> dict[str, tuple[str, str]]:
    """{request id: (title, "/work/<project>/<message>")} for the requests whose project this reader may read (the same rule as ``_thread_links``).

    The request's own text is a message of its project's thread (source ``request:<id>:text``); the title is its first line.  A request without that message, in a project the
    reader may not read, or without a reading (the read-only loopback listener) is simply absent."""
    if reading is None:
        return {}
    ids = sorted({str(item) for item in request_ids if item})
    found: dict[str, tuple[str, str]] = {}
    for start in range(0, len(ids), 400):
        chunk = ids[start:start + 400]
        marks = ",".join("?" for _ in chunk)
        for row in connection.execute(
                "SELECT wr.request_id,m.work_project_id,m.message_id,m.body FROM work_project_requests wr JOIN project_messages m "
                "ON m.work_project_id=wr.work_project_id AND m.source_event='request:'||wr.request_id||':text' "
                f"WHERE wr.request_id IN ({marks})", tuple(chunk)):
            project, message, title = str(row["work_project_id"]), str(row["message_id"]), request_title(row["body"])
            if title and _THREAD_PROJECT.fullmatch(project) and _THREAD_MESSAGE.fullmatch(message) and reading.thread_ok(project):
                found[str(row["request_id"])] = (title, f"/work/{project}/{message}")
    return found


def _requests_of_tasks(connection: Any, task_ids: list[str]) -> dict[str, str]:
    """{task id: the request that made it} for the tasks a request made (a task added from the command line has none), in two queries for the whole list.

    The same relation ``documents.request_for_task`` reads (a confirmed plan is linked to its request, the newest link wins); the plans of a set of work across a group
    belong to the set's request.  It names a request only; whether the reader may open it is decided by ``visibility`` before anything is sent."""
    if not task_ids:
        return {}
    marks = ",".join("?" for _ in task_ids)
    found: dict[str, str] = {}
    for row in connection.execute(
        "SELECT pn.task_id,l.request_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id "
        f"WHERE pn.task_id IN ({marks}) ORDER BY l.linked_at,l.request_id", tuple(task_ids)
    ):
        found[str(row[0])] = str(row[1])    # ascending, so the newest link is the one kept
    missing = [task_id for task_id in task_ids if task_id not in found]
    if missing:
        for row in connection.execute(
            "SELECT pn.task_id,s.request_id FROM plan_nodes pn JOIN work_set_members m ON m.objective_plan_id=pn.plan_id JOIN work_sets s ON s.set_id=m.set_id "
            f"WHERE pn.task_id IN ({','.join('?' for _ in missing)})", tuple(missing)
        ):
            found.setdefault(str(row[0]), str(row[1]))
    return found


def task_link_facts(connection: Any, task_ids: list[str], reading: Any) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """For a list of tasks the reader may read: ({task id: name}, {task id: request id}, {task id: thread link}) from the same reads the Status page uses (FC-31.6k2).
    Whether the reader may open a request is decided by the caller with ``reading.request_ok`` before a link is made."""
    return _names_of_tasks(connection, task_ids), _requests_of_tasks(connection, task_ids), _thread_links(connection, task_ids, reading)


def _running_workers(connection: Any, now: datetime, limit: int, deadline: float) -> list[dict[str, Any]]:
    """The workers running now (a lease ACTIVE or SUSPENDED), oldest first, with the last-activity facts the Status page's Workers card and the health summary's Worker activity row both read."""
    running: list[dict[str, Any]] = []
    for row in connection.execute(
            "SELECT w.worker_id,w.state worker_state,l.state lease_state,l.task_id,l.attempt_id,a.attempt_number,a.started_at,t.repository_id,l.lease_started,l.last_heartbeat,"
            "(SELECT cc.capability_id FROM capability_claims cc WHERE cc.attempt_id=l.attempt_id AND cc.state='ACTIVE' LIMIT 1) capability_id,"
            "(SELECT pn.capability_requirement_json FROM plan_nodes pn WHERE pn.task_id=l.task_id LIMIT 1) requirement "
            "FROM leases l JOIN workers w ON w.worker_id=l.worker_id JOIN attempts a ON a.attempt_id=l.attempt_id JOIN tasks t ON t.task_id=l.task_id "
            "WHERE l.state IN ('ACTIVE','SUSPENDED') ORDER BY a.started_at,l.lease_id LIMIT ?", (limit,)):
        _deadline(deadline)
        try:
            role = str(json.loads(row["requirement"]).get("model_role") or "") if row["requirement"] else ""
        except (TypeError, ValueError, AttributeError):
            role = ""
        started = _aware_timestamp(row["started_at"])
        # F-072: the agent's last reported progress (its runtime's progress mark after the attempt began); a worker that does not report
        # progress falls back to its own check-in (a lease heartbeat after the lease began); None when none was recorded, never guessed.
        last, source = last_activity(connection, row["attempt_id"], started, _aware_timestamp(row["lease_started"]), _aware_timestamp(row["last_heartbeat"]))
        last = None if started is None and source == "agent" else last      # (no start time, no way to tell agent progress from older marks)
        running.append(_project_record({
            "worker_id": row["worker_id"], "task_id": row["task_id"], "repository_id": row["repository_id"], "attempt_number": row["attempt_number"],
            "role": role or None, "capability_id": row["capability_id"], "started_at": row["started_at"],
            "elapsed_seconds": None if started is None else max(0, int((now - started).total_seconds())),
            "last_activity_at": None if last is None else last.isoformat(timespec="seconds"),
            "last_activity_seconds": None if last is None else max(0, int((now - last).total_seconds())),
            "activity_source": source, "stale_after_seconds": ACTIVITY_STALE_SECONDS,
            "state": "SUSPENDED" if row["lease_state"] == "SUSPENDED" else str(row["worker_state"]),
        }, kind="worker"))
    return running


_HEALTH_WORKER_LIMIT = 1000      # the most running workers the health summary looks at; far above any worker limit


def _deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise ConductorError("dashboard query deadline exceeded")


def _publication_receipts(connection: Any, *, publication_id: str, deadline: float) -> list[dict[str, Any]]:
    """Read one bounded, validated receipt chain rooted at an approved intent."""
    rows = list(connection.execute("""WITH RECURSIVE chain(publication_id,depth) AS (
        SELECT publication_id,0 FROM manual_publication_records WHERE publication_id=?
        UNION ALL
        SELECT child.publication_id,chain.depth+1 FROM manual_publication_records child
          JOIN chain ON child.predecessor_publication_id=chain.publication_id
         WHERE chain.depth < 128
    ) SELECT record.*,chain.depth FROM manual_publication_records record
      JOIN chain ON chain.publication_id=record.publication_id
      ORDER BY chain.depth,record.sequence_id""", (publication_id,)))
    if not rows or len(rows) > 128:
        raise ConductorError("publication receipt chain is malformed")
    values: list[dict[str, Any]] = []
    predecessor: str | None = None
    for row in rows:
        _deadline(deadline)
        try:
            item = ManualPublicationRecord.from_object({"schema_version": row["schema_version"],
                "object_id": row["publication_id"], "payload": json.loads(row["payload_json"]),
                "payload_sha256": row["payload_sha256"]})
        except (TypeError, ValueError, ConductorError) as exc:
            raise ConductorError("database publication receipt projection is malformed") from exc
        if item.digest != row["payload_sha256"] or row["predecessor_publication_id"] != predecessor:
            raise ConductorError("database publication receipt chain is malformed")
        payload = item.envelope.payload
        if (payload.get("environment_id"), payload.get("repository_id"), payload.get("receipt_state"),
            payload.get("observed_at"), payload.get("expires_at"), payload.get("supersedes_record_id")) != (
            row["environment_id"], row["repository_id"], row["receipt_state"], row["observed_at"],
            row["expires_at"], row["predecessor_publication_id"],
        ):
            raise ConductorError("database publication receipt projection is malformed")
        values.append(_project_record({"publication_id": row["publication_id"],
            "receipt_state": row["receipt_state"], "observed_at": row["observed_at"],
            "expires_at": row["expires_at"], "predecessor_publication_id": predecessor,
            "payload_sha256": row["payload_sha256"]}, kind="publication"))
        predecessor = row["publication_id"]
    # The recursive query cannot otherwise distinguish an out-of-band fork.
    if connection.execute("SELECT COUNT(*) FROM manual_publication_records WHERE predecessor_publication_id=?", (predecessor,)).fetchone()[0] > 1:
        raise ConductorError("database publication receipt chain is forked")
    return values


def _current_catalog_digest(connection: Any) -> str | None:
    """The digest of the controller's current check catalog, from the newest stored policies document (the one the controller queues under), or None when
    nothing is stored yet, the stored document fails its digest, or its catalog is missing or malformed.  One row of at most 64 KiB is read."""
    from .check_catalog import catalog_digest
    from .errors import ConfigurationError
    from .policy_store import POLICIES, PolicyStoreError, current_on
    try:
        current = current_on(connection, POLICIES)
        return None if current is None else catalog_digest(current.document)
    except (ConfigurationError, PolicyStoreError):
        return None


def _derived_execution(connection: Any, execution_id: str) -> dict[str, Any] | None:
    """The ledger's own status of one execution (its state and part states), or None when it has more than 128 events or parts.
    The detail read and the list read both take the state from here (ECO-D-292: a closing state is derived, never stored)."""
    from .contract_ledger import ContractLedger
    raw_execution = connection.execute("SELECT * FROM environment_executions WHERE execution_id=?", (execution_id,)).fetchone()
    raw_events = list(connection.execute("SELECT * FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id LIMIT 129", (execution_id,)))
    raw_nodes = list(connection.execute("SELECT node_id,member_id,task_id,node_kind FROM environment_execution_nodes WHERE execution_id=? ORDER BY node_id LIMIT 129", (execution_id,)))
    if raw_execution is None or len(raw_events) > 128 or len(raw_nodes) > 128:
        return None
    return ContractLedger._derive_execution_status(raw_execution, raw_events, raw_nodes)


def _environment_events(connection: Any, *, execution_id: str, limit: int, offset: int,
                        deadline: float) -> tuple[list[dict[str, Any]], bool]:
    rows = list(connection.execute("""SELECT event_id,payload_sha256,payload_json,event_type,node_id,task_id,
       attempt_id,artifact_evidence_digest,predecessor_event_id,predecessor_event_digest,recorded_at
       FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id,event_id LIMIT 129""",
       (execution_id,)))
    if not rows:
        raise ConductorError("environment execution event chain is missing")
    if len(rows) > 128:
        raise ConductorError("environment execution event chain exceeds bound")
    predecessor_id = predecessor_digest = None
    values: list[dict[str, Any]] = []
    for row in rows:
        _deadline(deadline)
        try:
            payload = json.loads(row["payload_json"])
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
        except (TypeError, ValueError) as exc:
            raise ConductorError("environment execution event chain is malformed") from exc
        if (digest != row["payload_sha256"] or row["predecessor_event_id"] != predecessor_id
            or row["predecessor_event_digest"] != predecessor_digest
            or any(payload.get(key) != row[key] for key in ("event_id", "event_type", "node_id", "task_id", "attempt_id", "artifact_evidence_digest", "predecessor_event_id", "predecessor_event_digest"))):
            raise ConductorError("environment execution event chain is malformed")
        values.append(_project_record({"event_id": row["event_id"], "event_type": row["event_type"],
            "node_id": row["node_id"], "task_id": row["task_id"], "attempt_id": row["attempt_id"],
            "artifact_evidence_digest": row["artifact_evidence_digest"], "recorded_at": row["recorded_at"],
            "payload_sha256": row["payload_sha256"]}, kind="environment_event"))
        predecessor_id, predecessor_digest = row["event_id"], row["payload_sha256"]
    return values[offset:offset + limit], len(values) > offset + limit


def _current_publication_counts(connection: Any, *, deadline: float) -> dict[str, int]:
    """Count one validated current receipt head for every publication intent."""
    counts: dict[str, int] = {}
    intents = list(connection.execute(
        "SELECT publication_id FROM environment_publication_intents ORDER BY intent_id LIMIT 1001"
    ))
    if len(intents) > 1000:
        raise ConductorError("publication history exceeds dashboard bound")
    for row in intents:
        _deadline(deadline)
        state = _publication_receipts(
            connection, publication_id=row["publication_id"], deadline=deadline,
        )[-1]["receipt_state"]
        counts[state] = counts.get(state, 0) + 1
    return counts


def _endpoint_state(connection: Any, endpoint_id: str) -> dict[str, Any]:
    """FC-43e1: ``hold`` (reason code, plain words, source, set time, or None) and ``running`` (active claims on the endpoint) for one manifest endpoint."""
    from .endpoint_hold import active_hold, hold_words
    hold = active_hold(connection, endpoint_id)
    escaped = endpoint_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    running = int(connection.execute("SELECT COUNT(*) FROM capability_claims WHERE state='ACTIVE' AND capability_id LIKE ? ESCAPE '\\'", ("%:" + escaped,)).fetchone()[0])
    # Work on a machine's own model server is claimed as ``<adapter>:<endpoint>@<machine>``; it is shown beside ``running`` and never added to it (the guards that read ``running`` mean the controller's own server).
    on_machines = int(connection.execute("SELECT COUNT(*) FROM capability_claims WHERE state='ACTIVE' AND capability_id LIKE ? ESCAPE '\\'", ("%:" + escaped + "@%",)).fetchone()[0])
    return {"hold": None if hold is None else {"reason_code": hold["reason_code"], "words": hold_words(str(hold["reason_code"])), "source": hold["source"], "set_at": hold["set_at"]},
            "running": running, "running_on_machines": on_machines}


def _fleet_heads(connection: Any, *, limit: int, offset: int,
                 deadline: float) -> tuple[list[dict[str, Any]], bool]:
    """Validate activation envelopes and return only one unforked head per fleet."""
    raw = list(connection.execute("SELECT event_id,payload_sha256,payload_json,event_type,fleet_id,manifest_digest,deployment_profile_id,occurred_at,recorded_at,predecessor_event_id,predecessor_event_digest FROM fleet_activation_events ORDER BY sequence_id,event_id LIMIT 1001"))
    if len(raw) > 1000:
        raise ConductorError("fleet activation history exceeds dashboard bound")
    latest: dict[str, dict[str, Any]] = {}
    children: dict[str, int] = {}
    known: dict[str, str] = {}
    for row in raw:
        _deadline(deadline)
        try:
            payload=json.loads(row["payload_json"])
            digest=hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
        except (TypeError, ValueError) as exc:
            raise ConductorError("database fleet activation is malformed") from exc
        # The payload links its predecessor as {"event_id", "payload_sha256"} (FleetLifecycle._activation_row_valid); the columns mirror it.
        link=payload.get("predecessor") if isinstance(payload, dict) else object()
        linked=(None,None) if link is None else (link.get("event_id"),link.get("payload_sha256")) if isinstance(link,dict) and set(link)=={"event_id","payload_sha256"} else (object(),object())
        if (digest != row["payload_sha256"] or any(payload.get(key) != row[key] for key in
            ("event_id","event_type","fleet_id","manifest_digest","deployment_profile_id"))
                or linked != (row["predecessor_event_id"],row["predecessor_event_digest"])):
            raise ConductorError("database fleet activation projection is malformed")
        predecessor=row["predecessor_event_id"]
        if predecessor is not None:
            if known.get(predecessor) != row["predecessor_event_digest"]:
                raise ConductorError("database fleet activation chain is malformed")
            children[predecessor]=children.get(predecessor,0)+1
        known[row["event_id"]]=row["payload_sha256"]
        latest[row["fleet_id"]]=dict(row)
    if any(count > 1 for count in children.values()):
        raise ConductorError("database fleet activation chain is forked")
    values=[]
    for row in latest.values():
        _deadline(deadline)
        manifest_row = connection.execute(
            "SELECT schema_version,payload_json,payload_sha256 FROM fleet_manifests "
            "WHERE fleet_id=? AND payload_sha256=?",
            (row["fleet_id"], row["manifest_digest"]),
        ).fetchone()
        if manifest_row is None:
            raise ConductorError("database fleet manifest binding is missing")
        try:
            manifest = FleetManifest.from_object({
                "schema_version": manifest_row["schema_version"],
                "object_id": row["fleet_id"],
                "payload": json.loads(manifest_row["payload_json"]),
                "payload_sha256": manifest_row["payload_sha256"],
            })
        except (TypeError, ValueError, ConductorError) as exc:
            raise ConductorError("database fleet manifest projection is malformed") from exc
        payload = manifest.envelope.payload
        item=_project_record({key: row[key] for key in ("fleet_id","event_id","payload_sha256","event_type","manifest_digest","deployment_profile_id","occurred_at","recorded_at")},kind="fleet")
        item["endpoints"]=[{
            "endpoint_id": endpoint["endpoint_id"], "capability_id": endpoint["capability_id"],
            "roles": endpoint["roles"], "tier": normalize_tier(endpoint["tier"]),  # an older manifest spelling is shown by its current name
            "resource_profile": endpoint["resource_profile"], "slots": endpoint["slots"], "max_risk": endpoint["max_risk"],
            **_endpoint_state(connection, endpoint["endpoint_id"]),      # FC-43e1: the endpoint's hold and how many claims run on it (no digests, no observation output)
            **reason_field(recorded_not_dispatchable_reason(connection, endpoint["capability_id"], deadline=deadline)),   # ECO-D-174: only when recorded
        } for endpoint in payload["endpoints"]]
        item["required_suites"]=[{
            "capability_id": suite["capability_id"], "role": suite["role"],
            "suite_id": suite["suite_id"], "suite_version": suite["suite_version"],
        } for suite in payload["activation_policy"]["required_suites"]]
        if row["event_type"] == "ACTIVATED":      # FC-QT-ADMIN QTA-c (A2.2): the running version's case time limits, whose they are, and whether it is an assistant Fleet (the limits are fixed there)
            policy = payload["activation_policy"]["health_policy"]
            item["time_limits"] = effective_time_limits(policy)
            item["time_limits_source"] = "fleet" if "time_limits" in policy else "default"
            item["assistant_fleet"] = any("assistant_endpoint" in endpoint for endpoint in payload["endpoints"])
        values.append(item)
    values.sort(key=lambda item:(item["recorded_at"],item["fleet_id"]))
    return values[offset:offset + limit],len(values)>offset + limit


def _slash_id_ok(route: str, identifier: str) -> bool:
    """FC-37.5c6: a repository id is ``owner/name``, so only the repository route may carry "/" in its identifier, and only as clean segments."""
    return route == "repository" and all(part not in ("", ".", "..") for part in identifier.split("/"))


class QueryService:
    """Schema-23 HTTP projector with no Controller or writer-DB reference."""
    def __init__(self, database_path: str | Path, *, safe_settings: Mapping[str, Any] | None = None,
                 deadline_seconds: float = 3.0, _after_snapshot: Callable[[], None] | None = None,
                 settings_provider: Callable[[], Any] | None = None):
        self.database_path = Path(database_path)
        self.start_safe_settings = dict(safe_settings or {})
        # D-014: the controller's current Settings (read-only use) so the qualification operator item is derived like the CLI's `status` does.
        self.settings_provider = settings_provider
        self.deadline_seconds = deadline_seconds
        self._after_snapshot = _after_snapshot
        self._integrity_cache: tuple[float, str] | None = None

    def accounts_in_use(self) -> bool:
        """P1-02: whether any account exists.  Fails closed: if this cannot be read, the answer is True (accounts are treated as in use)."""
        try:
            with read_only_connection(self.database_path, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False, timeout_seconds=self.deadline_seconds) as connection:
                return connection.execute("SELECT 1 FROM accounts LIMIT 1").fetchone() is not None
        except Exception:      # noqa: BLE001 - any failure to read is "in use": the refusal is the safe side
            return True

    def _active_why(self, connection: Any, row: Any, reading: Any, queue_ctx: dict[str, Any] | None) -> tuple[str | None, dict[str, str] | None]:
        """FC-31.6c: one fixed line saying why a QUEUED task has not started, why a REWORK task needs a repair, or why no model server here can take a READY task; ``None``
        for any other state or when the records do not say.

        A reader who cannot read a step this task waits for does not get its title (the words name steps by title, and a step may be in another project): see ``queue_reason.for_reader``."""
        state = str(row["state"])
        if state == "REWORK":
            from . import stopped_work
            return stopped_work.repair_why(connection, str(row["task_id"])), None
        if state == "READY":
            return no_capability_status(connection, str(row["task_id"])), None
        if state != "QUEUED" or queue_ctx is None:
            return None, None
        found = queue_reason.for_task(connection, str(row["task_id"]), state=state, ctx=queue_ctx)
        if found is None:
            return None, None
        if reading is not None and not reading.sees_all:
            found = queue_reason.for_reader(found, lambda task_id: reading.task_ok(task_id, None))      # (FC-31.6c1, D-119) the one shared check
        return str(found["words"]) or None, found.get("sentence_time")      # (FC-31.6g3) the time text inside the words, for the page to show in the viewer's zone

    def _settings(self) -> Any:
        """The controller's current Settings for read-only derivations, or None when unavailable (the caller then reports unknown, never healthy)."""
        try:
            return None if self.settings_provider is None else self.settings_provider()
        except Exception:  # noqa: BLE001
            return None

    @property
    def safe_settings(self) -> dict[str, Any]:
        """The settings the read routes judge by.  The values a guided setting or a new model server can change (rollout mode, worker limit, slot count, primary harness, endpoint identities)
        come from the configuration re-read now through the stat-cached provider; the start-time map answers only when the configuration cannot be read.  No probe, no Controller."""
        merged = dict(self.start_safe_settings)
        settings = self._settings()
        if settings is None:
            return merged
        try:
            from .qualification_gate import dispatch_capability_id
            merged.update(
                rollout_mode=settings.rollout_mode, configured_worker_limit=settings.worker_limit,
                inference_slot_count=settings.inference_slots, inference_primary_harness=settings.inference_primary_harness,
                endpoint_identities={dispatch_capability_id(settings, endpoint.endpoint_id): {
                    "endpoint_id": endpoint.endpoint_id, "harness": endpoint.harness, "model_identity": endpoint.model_identity}
                    for endpoint in settings.inference_endpoints})
        except Exception:  # noqa: BLE001 - settings that cannot be read this way keep the start-time answer
            return dict(self.start_safe_settings)
        return merged

    def _configured_endpoints(self, settings: Any) -> dict[str, str] | None:
        """{worker capability id: endpoint id} for the endpoints in the controller configuration now, or None when that is unknown."""
        if settings is not None:
            from .qualification_gate import dispatch_capability_id
            return {dispatch_capability_id(settings, endpoint.endpoint_id): endpoint.endpoint_id for endpoint in settings.inference_endpoints}
        identities = self.safe_settings.get("endpoint_identities")
        if isinstance(identities, dict) and identities:
            return {str(key): str(value.get("endpoint_id")) for key, value in identities.items() if isinstance(value, dict)}
        return None

    def _integrity(self, connection: Any) -> str:
        """ok, failed or unknown.  The check is cached for five minutes so a page that refreshes every few seconds does not rescan the database."""
        cached = self._integrity_cache
        if cached is not None and time.monotonic() - cached[0] < INTEGRITY_CACHE_SECONDS:
            return cached[1]
        try:
            rows = [str(row[0]) for row in connection.execute("PRAGMA quick_check")]
            value = "ok" if rows == ["ok"] else "failed"
        except Exception:  # noqa: BLE001 - a check cut short by the deadline is unknown, not failed and not ok
            return "unknown"
        self._integrity_cache = (time.monotonic(), value)
        return value

    @staticmethod
    def _with_effective_status(connection: Any, objective: dict[str, Any]) -> None:
        """Add ``effective_status`` (additive; ``status`` stays the stored value) to an objective row: a step a person approved in SHADOW mode counts as settled (F-086)."""
        steps = [(row["task_id"], row["state"]) for row in connection.execute(
            "SELECT t.task_id,t.state FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id WHERE pn.plan_id=?", (objective["plan_id"],))]
        objective["effective_status"], approved = objective_effective_status(str(objective["status"]), steps, connection)
        if approved:
            objective["approved_tasks"] = approved

    def _activity(self, connection: Any, deadline: float) -> dict[str, Any]:
        """FC-26 (D-074): the counts-only answer the hub polls.  Only numbers, switches and the newest audit time: no task, request, project, account, machine or endpoint name or id, and nothing that
        depends on who asks.  One read transaction; each count comes from a state set the Status page or the Agent Map already uses (docs/activity-api.md defines them)."""
        from . import __version__
        from .agent_map import HUMAN_STATES, STOPPED, TASK_PROGRESS_STATES, WAITING_STATES
        from .request_flow import _ENDED
        settings = self._settings()
        switches = {r["key"]: str(r["value"]).lower() in {"1", "true", "yes"} for r in connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")}
        _deadline(deadline)
        by_state = {str(r["state"]): int(r["count"]) for r in connection.execute("SELECT state,COUNT(*) count FROM tasks GROUP BY state")}
        _deadline(deadline)
        since = (datetime.now(UTC) - timedelta(hours=24)).isoformat(timespec="seconds")
        ended = tuple(sorted(_ENDED))
        finished = int(connection.execute(f"SELECT COUNT(*) FROM tasks WHERE state IN ({_in_clause(ended)}) AND updated_at>=?", (*ended, since)).fetchone()[0])
        _deadline(deadline)
        newest = connection.execute("SELECT occurred_at FROM audit_events ORDER BY audit_id DESC LIMIT 1").fetchone()      # the newest row by primary key: no scan of the audit log
        _deadline(deadline)
        counts = self._operator(connection)["counts"]
        _deadline(deadline)

        def total(states: Any) -> int:
            return sum(by_state.get(state, 0) for state in states)
        return {"product": "forgecommand", "version": __version__, "database_schema_version": CURRENT_SCHEMA_VERSION,
                "rollout_mode": str(self.safe_settings.get("rollout_mode") or (None if settings is None else settings.rollout_mode) or "UNKNOWN"),
                "integrity": self._integrity(connection),
                "switches": {"paused": switches.get("paused", False), "draining": switches.get("workers_drain", False), "emergency_stop": switches.get("emergency_stop", False)},
                "work": {"running": total(TASK_PROGRESS_STATES), "queued": total(WAITING_STATES), "needs_person": total(HUMAN_STATES), "stopped": total(STOPPED), "finished_last_24h": finished},
                "operator": {name: int(counts.get(name, 0)) for name in ("HEALTHY", "WAITING", "DEGRADED", "BLOCKED", "NEEDS_OPERATOR_ACTION", "FAILED")},
                "last_activity_at": None if newest is None else str(newest[0])}

    def _operator(self, connection: Any, *, limit: int | None = None) -> dict[str, Any]:
        """The operator summary every status surface shows, plus the qualification item (healthy or not) for positive visibility."""
        try:
            settings = None if self.settings_provider is None else self.settings_provider()
        except Exception:  # noqa: BLE001 - an unreadable configuration only omits the qualification item
            settings = None
        items, truncated = operator_view(connection, settings=settings)
        # (FC-31.6p) health first, then interrupted requests, then tasks, each group in its own order: a long list of waiting tasks never
        # pushes the emergency stop or the pause off a limited list such as the dashboard's
        shown = sorted((item for item in items if item["state"] != "HEALTHY"),
                       key=lambda item: 0 if str(item["subject"]).startswith("health:") else 1 if str(item["subject"]).startswith("intent:") else 2)
        return {**rollup(items, tasks_truncated=truncated), "items": shown if limit is None else shown[:limit],
                "qualification": next((item for item in items if item["subject"] == "health:qualification"), None)}

    def project(self, route: str, *, identifier: str | None = None, limit: int = 50, offset: int = 0, after: int = 0,
                filters: Mapping[str, str] | None = None, reading: "visibility.Reading | None" = None) -> dict[str, Any]:
        """One read route.  ``reading`` is how much of the work the signed-in reader may see (D-033): the Status snapshot, the capacity view and the
        timeline describe work the reader may not read only as "a task in a project not shared with you", and sign-in activity is for administrators.
        ``None`` means the workstation's own use: everything."""
        if limit < 1 or limit > 100 or offset < 0 or after < 0 or offset > MAX_INT64 or after > MAX_INT64:
            raise ConductorError("pagination requires bounded signed-int64 values")
        if not route or "/" in route or (identifier is not None and (
            not identifier or len(identifier.encode("utf-8")) > 256 or ("/" in identifier and not _slash_id_ok(route, identifier))
            or any(ord(character) < 32 for character in identifier)
        )):
            raise ConductorError("invalid resource identifier")
        if route == "dashboard" and (offset != 0 or after != 0):
            raise ConductorError("dashboard snapshots do not support pagination")
        with read_only_connection(self.database_path, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False, timeout_seconds=self.deadline_seconds) as connection:
            connection.execute("BEGIN")
            try:
                deadline = time.monotonic() + self.deadline_seconds
                connection.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
                watermark=int(connection.execute("SELECT COALESCE(MAX(audit_id),0) FROM audit_events").fetchone()[0])
                if self._after_snapshot is not None:
                    self._after_snapshot()
                meta={"source":"controller_sqlite","collected_at":datetime.now(UTC).isoformat(timespec="seconds"),"database_schema_version":CURRENT_SCHEMA_VERSION,"audit_high_watermark":watermark}
                def rows(sql: str, values: tuple[Any,...]=(), *, kind: str = "record") -> list[dict[str,Any]]:
                    projected=[]
                    for row in connection.execute(sql, values):
                        _deadline(deadline)
                        projected.append(_project_record(dict(row), kind=kind))
                    _deadline(deadline)
                    return projected
                if route == "health":
                    data={"loopback_only":True,"database_schema_version":CURRENT_SCHEMA_VERSION}
                    if visibility.signed_in(reading):
                        # PX-11 P4 S4 (ECO-D-142, D-126): the reader-ceiling event (process memory first, then its persisted record) for a signed-in reader only; a caller without
                        # sign-in and the hub's narrow token (no ``reading``) get the two keys above and nothing more
                        from .operator_state import input_reader_ceiling_event
                        settings = self._settings()
                        data["input_reader_ceiling"] = input_reader_ceiling_event(getattr(settings, "database", None) or self.database_path)
                elif route == "dashboard":
                    # One read transaction is the dashboard's consistency boundary.  It
                    # projects durable controller evidence only: no Controller, service,
                    # runtime, network, or provider call is reachable from this route.
                    attention_limit = min(limit, 50)
                    task_counts = {r["state"]: r["count"] for r in connection.execute(
                        "SELECT state,COUNT(*) count FROM tasks GROUP BY state ORDER BY state"
                    )}
                    _deadline(deadline)
                    # F-108: the effective view.  ``work_counts`` stays the stored states; a step a person approved in SHADOW mode stays in its decision state
                    # (F-086) and so is counted here as APPROVED_NOT_MERGED, not as waiting for a decision.  The same rule `attention` and `status` use.
                    effective_counts = effective_task_counts(connection, task_counts)
                    _deadline(deadline)
                    switches = {r["key"]: str(r["value"]).lower() in {"1", "true", "yes"}
                                for r in connection.execute(
                                    "SELECT key,value FROM controller_metadata "
                                    "WHERE key IN ('paused','workers_drain','emergency_stop')"
                                )}
                    _deadline(deadline)
                    attention_raw = list(connection.execute(
                        "SELECT task_id,repository_id,state,current_attempt,attempt_limit,updated_at,display_name "
                        f"FROM tasks WHERE state IN ({_in_clause(ATTENTION_STATES)}) "
                        "ORDER BY updated_at DESC,task_id LIMIT ?", (*ATTENTION_STATES, attention_limit + 1)
                    ))
                    attention = []
                    for row in attention_raw[:attention_limit]:
                        _deadline(deadline)
                        item = _project_record(dict(row), kind="task")
                        item["state_reason"], item["next_step"] = _ATTENTION_GUIDANCE[row["state"]]
                        # F-086: a SHADOW approval leaves the task in its decision state; it stays listed (the predicate is unchanged) but settled, as in `status`.
                        approved = row["state"] in REVIEW_APPROVAL_STATES and approval_recorded(connection, row["task_id"])
                        from . import stopped_work
                        operator = classify_task(row["task_id"], row["state"], row["updated_at"], approval_recorded=approved,
                                                 change_set=_set_of(connection, row["task_id"]) if row["state"] in REVIEW_APPROVAL_STATES else None,
                                                 stranded=stopped_work.stranded_rework(connection, row["task_id"]) if row["state"] == "REWORK" else None,
                                                 attempts_spent=attempts_spent_of(row))
                        item.update(operator_state=operator["state"], operator_reason=operator["reason"], next_action=operator["next_action"])
                        if approved:
                            item["approval_recorded"] = True
                        attention.append(item)
                    active_raw = list(connection.execute(
                        "SELECT task_id,repository_id,state,current_attempt,attempt_limit,updated_at,display_name "
                        f"FROM tasks WHERE state IN ({_in_clause(_ACTIVE_TASK_STATES)}) "
                        "ORDER BY updated_at DESC,task_id LIMIT ?", (*_ACTIVE_TASK_STATES, attention_limit + 1)
                    ))
                    active_tasks = []
                    shown_active = active_raw[:attention_limit]
                    # F-108: the request that made each task (one query for the whole list), so the Status page can open the review of that request.
                    requests_of = _requests_of_tasks(connection, [row["task_id"] for row in shown_active])
                    queue_ctx: dict[str, Any] | None = None        # FC-31.6c: the facts every queued task shares, read once and only when one is shown
                    for row in shown_active:
                        _deadline(deadline)
                        if queue_ctx is None and row["state"] == "QUEUED" and self._settings() is not None:
                            queue_ctx = queue_reason.context(connection, self._settings())
                        item = _project_record(dict(row), kind="task")
                        approved = row["state"] in REVIEW_APPROVAL_STATES and approval_recorded(connection, row["task_id"])
                        needs_decision = row["state"] in REVIEW_APPROVAL_STATES and not approved
                        if approved:
                            item["approval_recorded"] = True
                            item["effective_state"] = APPROVED_NOT_MERGED
                        request_id = requests_of.get(row["task_id"])
                        if request_id:
                            item["request_id"] = request_id
                        item["needs_decision"] = needs_decision
                        link = visibility.work_link(request_id, needs_decision)
                        if link:
                            item["link"] = link
                        why, why_time = self._active_why(connection, row, reading, queue_ctx)
                        if why:
                            item["why"] = why
                            if row["state"] == "READY":      # a ready task with a reason is one that waiting will not start
                                item["cannot_start"] = True
                                item["guide"] = NO_SERVER_GUIDE_LINK
                            if why_time:
                                item["why_time"] = why_time
                        active_tasks.append(item)
                    _deadline(deadline)
                    shown_ids = [row["task_id"] for row in shown_active]
                    thread_of = _thread_links(connection, shown_ids, reading)
                    threads_of_requests = _request_threads(connection, sorted({str(item["request_id"]) for item in active_tasks if item.get("request_id")}), reading)
                    for item in active_tasks:      # FC-33.2: the newest message of the task in its project's thread, for a reader of that project
                        if item["task_id"] in thread_of:
                            item["thread_link"] = thread_of[item["task_id"]]
                        if item.get("request_id") in threads_of_requests:      # the request's own text in that thread: its first line, and where it is
                            item["request_title"], item["request_link"] = threads_of_requests[item["request_id"]]
                    _deadline(deadline)
                    workers_raw = list(connection.execute(
                        "SELECT worker_id,runtime_kind,model_identity,state,last_seen,created_at "
                        "FROM workers ORDER BY created_at DESC,worker_id LIMIT ?", (attention_limit + 1,)
                    ))
                    workers = []
                    for row in workers_raw[:attention_limit]:
                        _deadline(deadline)
                        workers.append(_project_record(dict(row), kind="worker"))
                    _deadline(deadline)
                    raw_capabilities = list(connection.execute(
                        "SELECT capability_id,runtime_adapter,model_identity,availability,dispatchable,"
                        "slot_count,observed_at,stale_after,evidence_json "
                        "FROM worker_capabilities ORDER BY cost_rank,capability_id LIMIT ?",
                        (attention_limit + 1,),
                    ))
                    # ECO-D-326 B: claims are read under every stored spelling of each id and summed by the id they mean
                    capability_ids = tuple(dict.fromkeys(spelling for row in raw_capabilities for spelling in capability_id_spellings(row["capability_id"])))
                    active_claims: dict[str, int] = {}
                    for row in (connection.execute(
                            "SELECT capability_id,SUM(slots) used_slots FROM capability_claims "
                            f"WHERE state='ACTIVE' AND capability_id IN ({_in_clause(capability_ids)}) "
                            "GROUP BY capability_id", capability_ids) if capability_ids else ()):
                        key = canonical_capability_id(row["capability_id"])
                        active_claims[key] = active_claims.get(key, 0) + int(row["used_slots"])
                    _deadline(deadline)
                    now = datetime.now(UTC)
                    capabilities = []
                    for raw in raw_capabilities[:attention_limit]:
                        _deadline(deadline)
                        item = _project_record({key: raw[key] for key in (
                            "capability_id", "runtime_adapter", "model_identity", "availability",
                            "dispatchable", "slot_count", "observed_at", "stale_after",
                        )}, kind="capability")
                        readiness = _readiness(raw, self.safe_settings, now=now, deadline=deadline)
                        used_slots = active_claims.get(canonical_capability_id(raw["capability_id"]), 0)
                        item["readiness"] = readiness
                        item["used_slots"] = used_slots
                        # A remaining-slot number is only meaningful when the
                        # persisted readiness evidence is current and available.
                        item["remaining_slots"] = (max(int(raw["slot_count"]) - used_slots, 0)
                                                   if readiness == "AVAILABLE" else None)
                        capabilities.append(item)
                    integration_raw = list(connection.execute(
                        "SELECT integration_job_id,repository_id,task_id,attempt_id,status,created_at,completed_at "
                        "FROM integration_jobs ORDER BY created_at DESC,integration_job_id DESC LIMIT ?",
                        (attention_limit + 1,),
                    ))
                    integration = []
                    for row in integration_raw[:attention_limit]:
                        _deadline(deadline)
                        item = _project_record(dict(row), kind="integration")
                        item["local_truth"] = ("Local simulation" if row["status"] == "SIMULATED"
                                               else "Local integration status recorded")
                        integration.append(item)
                    publication_raw = list(connection.execute(
                        "SELECT intent_id,publication_id,task_id,repository_id,root_receipt_state,expires_at "
                        "FROM environment_publication_intents ORDER BY sequence_id DESC,intent_id LIMIT ?",
                        (attention_limit + 1,),
                    ))
                    publications = []
                    for row in publication_raw[:attention_limit]:
                        _deadline(deadline)
                        receipts = _publication_receipts(
                            connection, publication_id=row["publication_id"], deadline=deadline,
                        )
                        item = _project_record(dict(row), kind="publication")
                        item["receipt_state"] = receipts[-1]["receipt_state"]
                        item["published"] = False
                        publications.append(item)
                    _deadline(deadline)
                    # FC-33.2: the name of each task shown, and the link to the task's newest thread message for a reader of its project
                    listed = [str(row["task_id"]) for row in integration_raw[:attention_limit] + publication_raw[:attention_limit] if row["task_id"]] + [str(row["task_id"]) for row in attention_raw[:attention_limit]]
                    named = _names_of_tasks(connection, listed)
                    thread_of = _thread_links(connection, listed, reading)
                    for item in integration + publications:
                        if item.get("task_id") in named:
                            item["task_name"] = named[item["task_id"]]
                        if item.get("task_id") in thread_of:
                            item["thread_link"] = thread_of[item["task_id"]]
                    for item in attention:
                        if item.get("task_id") in thread_of:
                            item["thread_link"] = thread_of[item["task_id"]]
                    latest_raw = list(connection.execute(
                        "SELECT audit_id,occurred_at,event_type,repository_id,task_id,attempt_id "
                        "FROM audit_events ORDER BY audit_id DESC LIMIT ?", (attention_limit + 1,)
                    ))
                    latest_events = []
                    for row in latest_raw[:attention_limit]:
                        _deadline(deadline)
                        latest_events.append(_project_record(dict(row), kind="audit"))
                    _deadline(deadline)
                    operator = self._operator(connection, limit=attention_limit)
                    _deadline(deadline)
                    data = {
                        "operator": operator,
                        "controller": {
                            "rollout_mode": self.safe_settings.get("rollout_mode"),
                            "paused": switches.get("paused"),
                            "workers_drain": switches.get("workers_drain"),
                            "emergency_stop": switches.get("emergency_stop"),
                            "data_source": "controller_sqlite",
                        },
                        "work_counts": task_counts,
                        "work_counts_effective": effective_counts,
                        "needs_attention": attention,
                        "needs_attention_has_more": len(attention_raw) > attention_limit,
                        "active_tasks": active_tasks,
                        "active_tasks_has_more": len(active_raw) > attention_limit,
                        "workers": workers,
                        "workers_has_more": len(workers_raw) > attention_limit,
                        "capabilities": capabilities,
                        "capabilities_has_more": len(raw_capabilities) > attention_limit,
                        "local_integration": integration,
                        "local_integration_has_more": len(integration_raw) > attention_limit,
                        "publications": publications,
                        "publications_has_more": len(publication_raw) > attention_limit,
                        "recent_activity": latest_events,
                        "recent_activity_has_more": len(latest_raw) > attention_limit,
                        "recent_activity_selection": "latest_audit_id_desc",
                    }
                elif route == "overview":
                    data={"tasks":{r["state"]:r["count"] for r in connection.execute("SELECT state,COUNT(*) count FROM tasks GROUP BY state ORDER BY state")},"attention_count":int(connection.execute(f"SELECT COUNT(*) FROM tasks WHERE state IN ({_in_clause(ATTENTION_STATES)})", ATTENTION_STATES).fetchone()[0]),"publication_counts":_current_publication_counts(connection, deadline=deadline),"switches":{r["key"]:str(r["value"]).lower() in {'1','true','yes'} for r in connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")}}
                elif route == "status":
                    switches={r["key"]:str(r["value"]).lower() in {'1','true','yes'} for r in connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")}
                    active_workers=int(connection.execute("SELECT COUNT(*) FROM workers WHERE state IN ('LEASED','RUNNING','WAITING_INFERENCE')").fetchone()[0])
                    data={"tasks":{r["state"]:r["count"] for r in connection.execute("SELECT state,COUNT(*) count FROM tasks GROUP BY state")},"paused":switches.get("paused",False),"workers_drain":switches.get("workers_drain",False),"emergency_stop":switches.get("emergency_stop",False),"health":"UNKNOWN","rollout_mode":self.safe_settings.get("rollout_mode"),"active_worker_count":active_workers,"configured_worker_limit":self.safe_settings.get("configured_worker_limit"),"inference_slot_count":self.safe_settings.get("inference_slot_count"),"herdr":{"healthy":None,"reason":"UNKNOWN"},"inference_primary_healthy":None,"inference_primary_harness":self.safe_settings.get("inference_primary_harness"),"database_integrity":"AVAILABLE"}
                    data["operator"]=self._operator(connection)
                elif route == "tasks": data=rows("SELECT task_id,repository_id,state,objective,priority,risk_class,current_attempt,attempt_limit,created_at,updated_at FROM tasks ORDER BY priority,created_at,task_id LIMIT ? OFFSET ?",(limit+1,offset))
                elif route == "objectives":
                    data=rows("SELECT plan_id,brief_id,repository_id,status,created_at FROM objective_plans ORDER BY created_at DESC,plan_id LIMIT ? OFFSET ?",(limit+1,offset))
                    for objective in data[:limit]: self._with_effective_status(connection, objective)
                elif route == "task":
                    data=rows("SELECT task_id,repository_id,state,objective,priority,risk_class,current_attempt,attempt_limit,created_at,updated_at FROM tasks WHERE task_id=?",(identifier or "",))
                    if not data: raise ConductorError("unknown resource")
                    task=data[0]
                    dependencies=rows("SELECT depends_on_task_id,accepted_sha FROM dependencies WHERE task_id=? ORDER BY depends_on_task_id LIMIT ? OFFSET ?",(identifier or "",limit+1,offset))
                    attempts=rows("SELECT attempt_id,attempt_number,dispatch_id,base_sha,result_commit_sha,status,started_at,completed_at FROM attempts WHERE task_id=? ORDER BY attempt_number DESC,attempt_id DESC LIMIT ? OFFSET ?",(identifier or "",limit+1,offset))
                    jobs=rows("SELECT integration_job_id,attempt_id,candidate_sha,expected_head_sha,integration_sha,status,created_at,completed_at FROM integration_jobs WHERE task_id=? ORDER BY created_at DESC,integration_job_id DESC LIMIT ? OFFSET ?",(identifier or "",limit+1,offset))
                    task["dependencies"],task["dependencies_has_more"]=dependencies[:limit],len(dependencies)>limit
                    task["attempts"],task["attempts_has_more"]=attempts[:limit],len(attempts)>limit
                    task["integration_jobs"],task["integration_jobs_has_more"]=jobs[:limit],len(jobs)>limit
                    task["dependencies_next_offset"]=offset+limit if len(dependencies)>limit else None
                    task["attempts_next_offset"]=offset+limit if len(attempts)>limit else None
                    task["integration_jobs_next_offset"]=offset+limit if len(jobs)>limit else None
                    if task["state"] in {"QUEUED","READY"}:
                        from . import stopped_work
                        space=stopped_work.space_note(connection,task["task_id"])
                        if space is not None:
                            task["space_reason"]=space
                    data=task
                elif route == "repositories":
                    # FC-37.5r (D-033): a reader sees only the projects they may read.  The cut is made before the page is taken, so a hidden project never takes a place in the page.
                    columns="repository_id,provider,owner_or_namespace,default_branch,visibility,network_requirement,policy_profile,paused,updated_at"
                    if reading is None or reading.sees_all:
                        data=rows(f"SELECT {columns} FROM repositories ORDER BY repository_id LIMIT ? OFFSET ?",(limit+1,offset))
                    else:
                        data=[row for row in rows(f"SELECT {columns} FROM repositories ORDER BY repository_id") if reading.project_ok(row["repository_id"])][offset:offset+limit+1]
                elif route == "repository":
                    data=rows("SELECT repository_id,provider,owner_or_namespace,default_branch,visibility,network_requirement,policy_profile,integration_strategy,paused,created_at,updated_at FROM repositories WHERE repository_id=?",(identifier or "",))
                    if not data or not (reading is None or reading.sees_all or reading.project_ok(identifier)): raise ConductorError("unknown resource")      # FC-37.5r: a project the reader may not read is not found
                    data=data[0]
                elif route == "fleet":
                    activations, activations_has_more = _fleet_heads(connection,limit=limit,offset=offset,deadline=deadline)
                    qualifications=rows("SELECT qualification_id,manifest_digest,capability_id,endpoint_id,suite_id,suite_version,result,observed_at,expires_at FROM qualification_records ORDER BY sequence_id DESC,qualification_id DESC LIMIT ? OFFSET ?",(limit+1,offset))
                    now=datetime.now(UTC)
                    for qualification in qualifications:
                        _deadline(deadline)
                        revoked=connection.execute(
                            "SELECT 1 FROM qualification_events WHERE record_id=? AND event_type IN ('REVOKED','SUPERSEDED') LIMIT 1",
                            (qualification["qualification_id"],),
                        ).fetchone() is not None
                        try: expiry=datetime.fromisoformat(str(qualification["expires_at"]).replace("Z","+00:00"))
                        except ValueError: raise ConductorError("qualification freshness is malformed")
                        qualification["freshness"]="STALE" if expiry < now else ("AVAILABLE" if qualification.get("result") == "PASS" and not revoked else "UNAVAILABLE")
                    data={"activation_head":activations[-1] if activations else None,"activation_heads":activations,"activations_has_more":activations_has_more,"activations_next_offset":offset+limit if activations_has_more else None,"qualifications":qualifications[:limit],"qualifications_has_more":len(qualifications)>limit,"qualifications_next_offset":offset+limit if len(qualifications)>limit else None}
                elif route == "environments":
                    # FC-PX-9 D7a: the executions first (newest first, as before), then the confirmed sagas that have not been queued for execution yet (ids and digests only; ``execution_id`` is null for these), so a confirmed-but-unqueued saga is visible.
                    # ECO-D-240: only the executions are paged (``limit``/``offset``, ``has_more``).  The first page carries the confirmed-but-unqueued sagas whatever is queued: the newest
                    # ``CONFIRMED_LIST_LIMIT`` of them, with meta["confirmed_more"] counting the rest (0 on every other page).  The route is for administrators only and ``anonymise``
                    # leaves its rows as they are, so the count is over the same rows the reader could be shown.  A saga that can never be queued (QUEUEABLE_SAGA is 0) is left out of
                    # the list and of confirmed_more before the newest are chosen, and meta["confirmed_unqueueable"] counts it (0 on every other page).  A saga whose check catalog
                    # changed since it was confirmed (CATALOG_CHANGED_SAGA) is left out the same way and meta["confirmed_catalog_changed"] counts it (0 on every other page).
                    confirmed_more=confirmed_unqueueable=confirmed_catalog_changed=0
                    data=rows("SELECT execution_id,environment_id,saga_id,spec_digest,recorded_at FROM environment_executions ORDER BY sequence_id DESC LIMIT ? OFFSET ?",(limit+1,offset))
                    queued_more=len(data)>limit
                    data=data[:limit]
                    for item in data:      # ECO-D-292: each queued environment's state, derived the way the detail read derives it (UNKNOWN past the detail read's bound)
                        _deadline(deadline)
                        derived=_derived_execution(connection,str(item["execution_id"]))
                        item["state"]="UNKNOWN" if derived is None else derived["state"]
                    if offset == 0:
                        catalog=_current_catalog_digest(connection)
                        _deadline(deadline)
                        changed=CATALOG_CHANGED_SAGA if catalog is not None else "0"      # the current catalog cannot be read: list the sagas as before
                        data += rows(f"SELECT NULL AS execution_id,environment_id,saga_id,spec_digest,recorded_at,NULL AS state FROM environment_sagas WHERE saga_id NOT IN (SELECT saga_id FROM environment_executions) AND {QUEUEABLE_SAGA} AND NOT {changed} ORDER BY sequence_id DESC LIMIT :limit",{"catalog":catalog,"limit":CONFIRMED_LIST_LIMIT})
                        waiting,unqueueable,catalog_changed=connection.execute(f"SELECT COALESCE(SUM({QUEUEABLE_SAGA} AND NOT {changed}),0),COALESCE(SUM(NOT {QUEUEABLE_SAGA}),0),COALESCE(SUM({changed}),0) FROM environment_sagas WHERE saga_id NOT IN (SELECT saga_id FROM environment_executions)",{"catalog":catalog}).fetchone()
                        confirmed_more=max(0,int(waiting)-CONFIRMED_LIST_LIMIT)
                        confirmed_unqueueable=int(unqueueable)
                        confirmed_catalog_changed=int(catalog_changed)
                elif route == "environment":
                    execution = rows("SELECT execution_id,environment_id,saga_id,spec_digest,recorded_at FROM environment_executions WHERE execution_id=?",(identifier or "",))
                    if not execution: raise ConductorError("unknown resource")
                    events, events_has_more = _environment_events(connection, execution_id=identifier or "", limit=limit, offset=offset, deadline=deadline)
                    nodes=rows("SELECT node_id,node_kind,member_id,repository_id,base_sha,task_id,dependencies_digest FROM environment_execution_nodes WHERE execution_id=? ORDER BY node_id LIMIT ? OFFSET ?",(identifier or "",limit+1,offset))
                    stored={str(r["node_id"]):r["payload_json"] for r in connection.execute("SELECT node_id,payload_json FROM environment_execution_nodes WHERE execution_id=? ORDER BY node_id LIMIT ? OFFSET ?",(identifier or "",limit+1,offset))}
                    for node in nodes:      # FC-PX-9 W3: the node ids a node waits for (ids only), so the page can list the parts in dependency order; the stored payload itself never leaves
                        try:
                            waits=json.loads(str(stored.get(node["node_id"])))["node"]["depends_on"]
                        except (KeyError,TypeError,ValueError):
                            waits=[]
                        node["depends_on"]=[str(item)[:128] for item in waits[:64]] if isinstance(waits,list) else []
                    _deadline(deadline)
                    derived=_derived_execution(connection,identifier or "")
                    if derived is None:
                        raise ConductorError("environment execution exceeds dashboard bound")
                    latest={event["node_id"]:event for event in events if event.get("node_id") is not None}
                    for node in nodes[:limit]:
                        event=latest.get(node["node_id"])
                        node["event_head_id"]=None if event is None else event["event_id"]
                        state=next((item for item in derived["nodes"] if item["node_id"]==node["node_id"]),None)
                        node["state"]="UNKNOWN" if state is None else state["state"]
                        node["blocker"]=None if state is None else state["blocker"]
                        if state is not None and state.get("review_missing"):      # RC-E3c: a part stopped with no review run; the page says so
                            node["review_missing"]=True
                        if state is not None and "cancel" in state:      # ECO-D-294 (b): why the part was canceled (a part-cancel record only; bounded and redacted by the ledger read)
                            node["cancel"]=state["cancel"]
                    data={"execution":{**execution[0],"state":derived["state"],"event_head":derived["event_head"]},"nodes":nodes[:limit],"nodes_has_more":len(nodes)>limit,"nodes_next_offset":offset+limit if len(nodes)>limit else None,"events":events,"events_has_more":events_has_more,"events_next_offset":offset+limit if events_has_more else None}
                elif route == "publications":
                    raw_intents=list(connection.execute("SELECT intent_id,publication_id,environment_id,repository_id,task_id,attempt_id,base_sha,candidate_sha,integration_sha,expected_remote,expected_ref,expires_at,root_receipt_state FROM environment_publication_intents ORDER BY sequence_id DESC,intent_id LIMIT ? OFFSET ?",(limit+1,offset)))
                    data=[]
                    for intent_row in raw_intents:
                        item=_project_record(dict(intent_row),kind="publication")
                        _deadline(deadline)
                        receipts=_publication_receipts(connection,publication_id=intent_row["publication_id"],deadline=deadline)
                        item["receipt_state"]=receipts[-1]["receipt_state"]
                        item["receipt_count"]=len(receipts)
                        item["published"]=False
                        data.append(item)
                elif route == "publication":
                    intent = rows("SELECT intent_id,publication_id,environment_id,repository_id,task_id,attempt_id,base_sha,candidate_sha,integration_sha,expected_remote,expected_ref,expires_at,root_receipt_state FROM environment_publication_intents WHERE intent_id=?",(identifier or "",))
                    if not intent: raise ConductorError("unknown resource")
                    receipts = _publication_receipts(connection, publication_id=intent[0]["publication_id"], deadline=deadline)
                    data={"intent":intent[0],"receipts":receipts[offset:offset+limit],"receipts_has_more":len(receipts)>offset+limit,"receipts_next_offset":offset+limit if len(receipts)>offset+limit else None,"published":False}
                elif route == "events":
                    clauses, values_ = ["audit_id>?"], [after]
                    for name, column in (("task_id", "task_id"), ("machine_id", "machine_id"), ("dispatch_id", "dispatch_id")):
                        wanted = (filters or {}).get(name)
                        if wanted is not None:
                            if not isinstance(wanted, str) or not wanted or len(wanted) > 256 or any(ord(c) < 32 for c in wanted):
                                raise ConductorError(f"invalid {name} filter")
                            clauses.append(f"{column}=?"); values_.append(wanted)
                    if set(filters or {}) - {"task_id", "machine_id", "dispatch_id"}:
                        raise ConductorError("events can be filtered by task, machine, or dispatch only")
                    raw_events = [dict(row) for row in connection.execute("SELECT audit_id,occurred_at,actor,event_type,repository_id,task_id,attempt_id,commit_sha,reason,policy_version,controller_version,details_json,project_id,dispatch_id,lease_id,machine_id,runner_id,capability_id,review_decision_id,integration_job_id,publication_intent_id,effective_policy_digest,outcome_class,intent_id FROM audit_events WHERE " + " AND ".join(clauses) + " ORDER BY audit_id LIMIT ?",(*values_,limit+1))]
                    values=[]
                    for raw in raw_events:
                        item=_project_record(raw, kind="audit")
                        item["evidence"]=_evidence_reference(raw.get("details_json"),record_id=str(raw["audit_id"]))
                        values.append(item)
                    data=values; meta.update({"after":after})
                elif route == "dependencies": data=rows("SELECT task_id,depends_on_task_id,accepted_sha FROM dependencies ORDER BY task_id,depends_on_task_id LIMIT ? OFFSET ?",(limit+1,offset))
                elif route == "attempts": data=rows("SELECT attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_commit_sha,status,started_at,completed_at FROM attempts ORDER BY rowid DESC LIMIT ? OFFSET ?",(limit+1,offset))
                elif route == "workers": data=rows("SELECT worker_id,runtime_kind,model_identity,state,last_seen,created_at FROM workers ORDER BY created_at DESC LIMIT ? OFFSET ?",(limit+1,offset))
                elif route == "blockers": data=rows(f"SELECT task_id,repository_id,state,objective,updated_at FROM tasks WHERE state IN ({_in_clause(ATTENTION_STATES)}) ORDER BY updated_at DESC,task_id LIMIT ? OFFSET ?",(*ATTENTION_STATES,limit+1,offset))
                elif route == "jobs":
                    integration=rows("SELECT integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,integration_sha,status,created_at,completed_at FROM integration_jobs ORDER BY created_at DESC,integration_job_id DESC LIMIT ? OFFSET ?",(limit+1,offset))
                    documentation=rows("SELECT documentation_job_id,task_id,attempt_id,impact,status,result_commit_sha,created_at,completed_at FROM documentation_jobs ORDER BY created_at DESC,documentation_job_id DESC LIMIT ? OFFSET ?",(limit+1,offset))
                    data={"integration":integration[:limit],"integration_has_more":len(integration)>limit,"integration_next_offset":offset+limit if len(integration)>limit else None,"documentation":documentation[:limit],"documentation_has_more":len(documentation)>limit,"documentation_next_offset":offset+limit if len(documentation)>limit else None}
                elif route == "capabilities": data=rows("SELECT capability_id,schema_version,runtime_adapter,model_identity,availability,dispatchable,slot_count,context_capacity,max_risk,current_load,cost_rank,observed_at,stale_after FROM worker_capabilities ORDER BY cost_rank,capability_id LIMIT ? OFFSET ?",(limit+1,offset))
                elif route == "retry-decisions": data=rows("SELECT decision_id,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,deferred_until,approval_required,status,created_at,applied_at FROM retry_decisions ORDER BY created_at DESC,decision_id LIMIT ? OFFSET ?",(limit+1,offset))
                elif route == "readiness":
                    raw_capabilities=[dict(row) for row in connection.execute("SELECT capability_id,model_identity,availability,dispatchable,observed_at,stale_after,evidence_json FROM worker_capabilities ORDER BY capability_id LIMIT ? OFFSET ?",(limit+1,offset))]
                    capability_rows=[_project_record(row,kind="capability") for row in raw_capabilities]
                    now=datetime.now(UTC)
                    for capability, raw in zip(capability_rows, raw_capabilities):
                        try: stale=datetime.fromisoformat(str(capability["stale_after"]).replace("Z","+00:00"))
                        except ValueError: capability["health"]="UNKNOWN"
                        else:
                            try: evidence=json.loads(raw["evidence_json"])
                            except (TypeError, ValueError): evidence={}
                            configured = self.safe_settings.get("endpoint_identities", {}).get(raw["capability_id"])
                            authoritative = (
                                isinstance(evidence,dict)
                                and isinstance(configured,dict)
                                and evidence.get("health_source") == "controller-runtime-refresh-v1"
                                and evidence.get("inference_endpoint_healthy") is True
                                and evidence.get("inference_endpoint_id") == configured.get("endpoint_id")
                                and evidence.get("inference_harness") == configured.get("harness")
                                and evidence.get("inference_model_identity") == raw.get("model_identity")
                                and raw.get("model_identity") == configured.get("model_identity")
                            )
                            capability["health"]="STALE" if stale < now else ("AVAILABLE" if capability.get("availability") == "AVAILABLE" and raw.get("dispatchable") == 1 and authoritative else "UNAVAILABLE")
                    healths={item["health"] for item in capability_rows}
                    observed=capability_rows[0]["observed_at"] if capability_rows else None
                    stale_after=capability_rows[0]["stale_after"] if capability_rows else None
                    aggregate="UNKNOWN" if not capability_rows else ("AVAILABLE" if "AVAILABLE" in healths else ("STALE" if "STALE" in healths else "UNAVAILABLE"))
                    data={"database":{"status":"AVAILABLE","source":"controller_sqlite","observed_at":meta["collected_at"],"stale_after":None},"runtime":{"status":aggregate,"source":"persisted_capability","observed_at":observed,"stale_after":stale_after},"inference":{"status":aggregate,"source":"persisted_capability","observed_at":observed,"stale_after":stale_after},"capabilities":capability_rows[:limit],"capabilities_has_more":len(capability_rows)>limit,"capabilities_next_offset":offset+limit if len(capability_rows)>limit else None}
                elif route == "metrics":
                    # FR-42: the same derivation the CLI shows (metrics.derive), recomputed from durable rows on this snapshot.
                    # ``samples`` stays in the response for compatibility; the legacy ``metrics`` table is never populated, so it is empty.
                    data={"samples":[],"samples_has_more":False,"samples_next_offset":None,"summary":derive_metrics(connection)}
                elif route == "health-summary":
                    # Stage 16c (D-024): one row per area for the Status page and the safety bar.  Persisted facts and read-only host checks only;
                    # no Controller, runtime, network or provider call is reachable from here.
                    settings = self._settings()
                    now = datetime.now(UTC)
                    raw_servers = [dict(row) for row in connection.execute(
                        "SELECT capability_id,model_identity,availability,dispatchable,observed_at,stale_after,evidence_json,machine_id FROM worker_capabilities "
                        "ORDER BY cost_rank,capability_id LIMIT 50")]
                    # D-026: a local model server that is no longer in the controller configuration is not shown at all (its row stays in the
                    # database, unavailable, as history).  When the configuration cannot be read nothing is hidden.
                    configured_endpoints = self._configured_endpoints(settings)
                    if configured_endpoints is not None:
                        raw_servers = [raw for raw in raw_servers if raw["machine_id"] != "local" or raw["capability_id"] in configured_endpoints]
                    servers = [_project_record({"capability_id": raw["capability_id"], "endpoint_id": (configured_endpoints or {}).get(raw["capability_id"]),
                                                "model_identity": raw["model_identity"],
                                                "readiness": _readiness(raw, self.safe_settings, now=now, deadline=deadline), "last_check": raw["observed_at"],
                                                "not_dispatchable_reason": _not_dispatchable_reason(raw, deadline=deadline)}, kind="server")
                               for raw in raw_servers]
                    _deadline(deadline)
                    listener = None
                    if settings is not None:
                        try:
                            from .intents import api_listener_status
                            record = api_listener_status(Path(settings.database).parent)
                            listener = {key: record[key] for key in ("enabled", "stale", "address", "allowed_origins")}
                        except Exception:  # noqa: BLE001 - unreadable is reported as unknown
                            listener = None
                    from . import __version__
                    from .doctor import host_facts
                    host = host_facts(settings.root if settings is not None else self.database_path.parent)
                    _deadline(deadline)
                    # ECO-D-309 A: the Worker activity row counts only the running workers this reader may read (the capacity view makes the others anonymous and does not judge them)
                    readable_workers = [worker for worker in _running_workers(connection, now, _HEALTH_WORKER_LIMIT, deadline)
                                        if reading is None or reading.sees_all or reading.task_ok(worker.get("task_id"), worker.get("repository_id"))]
                    _deadline(deadline)
                    # PX-11 X2 (D-126): the reader-ceiling fact goes only to a signed-in reader (``reading`` is set only for a signed-in principal; None is a caller without sign-in)
                    data = status_summary(connection, settings, host=host, servers=servers, listener=listener, now=now, signed_in=visibility.signed_in(reading), workers=readable_workers, reading=reading,
                                          controller={"version": __version__, "schema": CURRENT_SCHEMA_VERSION, "rollout_mode": self.safe_settings.get("rollout_mode") or (None if settings is None else settings.rollout_mode),
                                                      "integrity": self._integrity(connection)})
                    _deadline(deadline)
                elif route == "activity":
                    data = self._activity(connection, deadline)
                elif route == "host":
                    settings = self._settings()
                    from .doctor import host_facts
                    data = {**host_facts(settings.root if settings is not None else self.database_path.parent), "observed_at": meta["collected_at"]}
                elif route == "capacity":
                    settings = self._settings()
                    now = datetime.now(UTC)
                    running = _running_workers(connection, now, limit + 1, deadline)
                    claims = connection.execute("SELECT COALESCE(SUM(slots),0) FROM capability_claims WHERE state='ACTIVE'").fetchone()[0]
                    total_slots = connection.execute("SELECT COALESCE(SUM(slot_count),0) FROM worker_capabilities WHERE dispatchable=1").fetchone()[0]
                    # FC-31.6d1 (D-196): counts only, never ids.  Approved machines by the one liveness rule (agent_map.machine_disconnected); the controller's own machine
                    # counts when it has a dispatchable capability, and is online because it is answering this read.  No usable contact time is "unknown", never online.
                    from .agent_map import machine_disconnected
                    machines = {"total": 0, "online": 0, "unknown": 0}
                    for row in connection.execute("SELECT state,last_contact_at FROM machine_identities WHERE state='APPROVED'"):
                        _deadline(deadline)
                        silent = machine_disconnected(row["last_contact_at"], row["state"], now)
                        machines["total"] += 1
                        if silent is None:
                            machines["unknown"] += 1
                        elif silent is False:
                            machines["online"] += 1
                    if connection.execute("SELECT 1 FROM worker_capabilities WHERE dispatchable=1 AND machine_id='local' LIMIT 1").fetchone() is not None:
                        machines["total"] += 1
                        machines["online"] += 1
                    recent = []
                    for row in connection.execute(
                            "SELECT attempt_id,task_id,attempt_number,status,started_at,completed_at FROM attempts WHERE completed_at IS NOT NULL "
                            "ORDER BY completed_at DESC,attempt_id DESC LIMIT 10"):
                        _deadline(deadline)
                        recent.append(_project_record(dict(row), kind="attempt"))
                    thread_of = _thread_links(connection, [str(item["task_id"]) for item in running[:limit]], reading)      # P10-01: where a quiet run's task cell leads, for a reader of its project
                    for item in running[:limit]:
                        if item["task_id"] in thread_of:
                            item["thread_link"] = thread_of[item["task_id"]]
                    names = _names_of_tasks(connection, [str(item["task_id"]) for item in [*running[:limit], *recent]])      # the page shows a task by name, not id
                    for item in [*running[:limit], *recent]:
                        if item["task_id"] in names:
                            item["display_name"] = str(bounded_redacted(names[item["task_id"]], maximum_string=1000))      # (as _project_record treats the Status rows' names)
                    data = {"running": running[:limit], "running_has_more": len(running) > limit,
                            "slots": {"in_use": int(claims), "model_slots": int(total_slots), "worker_limit": None if settings is None else int(settings.worker_limit)},
                            "machines": machines, "recent_attempts": recent}
                elif route == "timeline":
                    from . import timeline
                    kind = (filters or {}).get("kind")
                    log = (filters or {}).get("log")      # FC-31.6b: the cancellation log, a named list of event types
                    if log is not None and (kind is not None or log not in timeline.LOG_FILTERS):
                        raise ConductorError("invalid kind filter")
                    hidden_kinds = reading.hidden_kinds() if reading is not None else frozenset()
                    if kind is not None and (kind not in timeline.KINDS or kind in hidden_kinds):
                        raise ConductorError("invalid kind filter")
                    scan = connection.execute(
                        "SELECT audit_id,occurred_at,event_type,repository_id,task_id,details_json,reason FROM audit_events ORDER BY audit_id DESC LIMIT ?", (timeline.SCAN_LIMIT,))

                    def newest_first():
                        for audit_row in scan:
                            _deadline(deadline)
                            yield dict(audit_row)

                    def sign_in_of(principal_id):      # row 78: an admin session row names only its sign-in; the record outlives the sign-in
                        found = connection.execute("SELECT device_label,address FROM password_sessions WHERE principal_id=?", (principal_id,)).fetchone()
                        return None if found is None else dict(found)

                    def step_names(task_ids):      # ECO-D-224: collect asks only for tasks this reader may read; a name is a person's text, so it is shown as one
                        from . import task_names
                        return {task_id: task_names.shown(name, None) for task_id, name in _names_of_tasks(connection, task_ids).items()}
                    administrator = reading is not None and reading.administrator      # ECO-D-231: an administrator reads the task id in a sentence, everyone else the step's title
                    entries, more = timeline.collect(newest_first(), limit=limit, kind=kind, reading=reading, with_task=True, log=log, sign_in_of=sign_in_of,
                                                     names_of=None if administrator else step_names)
                    _deadline(deadline)
                    thread_of = _thread_links(connection, [str(entry.get("task_id")) for entry in entries if entry.get("task_id")], reading)      # FC-33.2: for a reader of the task's project only
                    named = step_names([str(entry["task_id"]) for entry in entries if entry.get("task_id")]) if log is not None else {}      # (the log's Work item column; only tasks collect did not hide carry an id)
                    for entry in entries:
                        task_ref = entry.pop("task_id", None)
                        if task_ref in thread_of:
                            entry["thread_link"] = thread_of[task_ref]
                        if log is not None and task_ref:
                            entry["work_item"] = named.get(str(task_ref)) or str(task_ref)
                    data = {"events": entries, "has_more": more, "kind": kind,
                            "kinds": [{"kind": name, "label": timeline.KIND_WORDS[name]} for name in timeline.KINDS if name not in hidden_kinds],
                            "scanned_latest": timeline.SCAN_LIMIT}
                    if log is not None:
                        cast(dict[str, Any], data)["log"] = log      # (only a log read carries the key)
                elif route == "objective":
                    data=rows("SELECT plan_id,brief_id,repository_id,status,created_at FROM objective_plans WHERE plan_id=?",(identifier or "",))
                    if not data: raise ConductorError("unknown resource")
                    objective=data[0]
                    self._with_effective_status(connection, objective)
                    nodes=rows("SELECT node_id,task_id,position,assigned_capability_id,status FROM plan_nodes WHERE plan_id=? ORDER BY position,node_id LIMIT ? OFFSET ?",(identifier or "",limit+1,offset))
                    objective["nodes"],objective["nodes_has_more"]=nodes[:limit],len(nodes)>limit
                    objective["nodes_next_offset"]=offset+limit if len(nodes)>limit else None
                    data=objective
                else: raise ConductorError("unknown resource")
                data = visibility.anonymise(route, data, reading)
                _deadline(deadline)
                if route == "environments":
                    has_more=queued_more      # ECO-D-240: the confirmed rows past ``limit`` are not cut
                    meta["confirmed_more"]=confirmed_more
                    meta["confirmed_unqueueable"]=confirmed_unqueueable
                    meta["confirmed_catalog_changed"]=confirmed_catalog_changed
                else:
                    has_more=isinstance(data,list) and len(data)>limit
                    if has_more: data=data[:limit]
                if route == "events":
                    meta["next_cursor"]=data[-1]["audit_id"] if data else after
                meta.update({"limit":limit,"offset":offset,"has_more":has_more})
                if route == "dashboard":
                    meta["pagination"] = "not_supported"
                _deadline(deadline)
                body={"schema_version":API_SCHEMA_VERSION,"data":data,"meta":meta}
                _deadline(deadline)
                if len(json.dumps(body,default=str).encode())>1048576: raise ConductorError("response exceeds bound")
                _deadline(deadline)
                connection.rollback(); return body
            except Exception:
                connection.rollback(); raise
def _sensitive_key(value: Any) -> bool:
    return sensitive_key(value)


def _bounded(value: Any, *, depth: int = 0) -> Any:
    return bounded_redacted(value, depth=depth)


def _json_or_none(value: str | None) -> Any:
    return json_or_none(value)


def _artifact_reference(value: str | None) -> dict[str, Any] | None:
    if value is None:
        return None
    reference = immutable_artifact_reference(
        value, storage="controller_sqlite", record_type="evidence", record_id="inline",
    )
    assert reference is not None
    safe_preview: Any
    try:
        safe_preview = json.dumps(_bounded(json.loads(value)), sort_keys=True)[:500]
    except (TypeError, ValueError):
        safe_preview = "[unstructured evidence omitted]"
    return {
        "sha256": reference["sha256"],
        "byte_count": reference["byte_count"],
        "preview": safe_preview,
        "truncated": len(value) > 500,
    }
