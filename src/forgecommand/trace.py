"""Read-only trace of one task across audit, retry, review, transfer, integration, and publication records (Stage 11B).

Joins by identifiers only, over a read-only connection, and redacts every free
value with the shared bounded/redacting helpers.  Rows written before schema 38
have no audit correlation; they are still found by task and attempt.
"""
from __future__ import annotations

import sqlite3
import json
from typing import Any

from .database import CORRELATION_KEYS
from .errors import ConductorError
from .evidence import bounded_redacted, json_or_none, safe_text
from .failure_hints import load_hints, remediation_for
from . import stopped_work
from .operator_state import REVIEW_APPROVAL_STATES, _set_of, approval_recorded, classify_task, latest_refusals, transfer_alert

TRACE_SCHEMA_VERSION = "1.0"
MAX_AUDIT_ROWS = 200
MAX_ROWS = 100
MAX_CHANGED_FILES = 100


def _clean(row: sqlite3.Row, *, drop: tuple[str, ...] = (), prose: tuple[str, ...] = ()) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in row.keys():
        if key in drop:
            continue
        value = row[key]
        if key in prose:
            out[key] = safe_text(value)  # free text (audit and retry reasons) is shown as digest and size, never as text
        else:
            out[key] = bounded_redacted(value, maximum_string=300) if isinstance(value, str) else value
    return out


def _file_list(value: Any) -> tuple[list[str], bool]:
    """Bounded, redacted list of path strings from an untrusted JSON value; anything else is an empty list."""
    if not isinstance(value, list):
        return [], False
    names = [bounded_redacted(item, maximum_string=300) for item in value if isinstance(item, str)]
    return names[:MAX_CHANGED_FILES], len(names) > MAX_CHANGED_FILES


def _json_object(text: Any) -> dict[str, Any]:
    try:
        value = json.loads(text) if isinstance(text, str) and text else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _execution_identity(connection: sqlite3.Connection, task_id: str, attempts: list[sqlite3.Row]) -> list[dict[str, Any]]:
    """Per attempt: runtime, provider/model, machine, and changed files, from rows the controller already wrote (read-only joins).

    Worker-reported changed files are labelled as claims; files recorded by controller verification are separate evidence.
    """
    rows = []
    for attempt in attempts:
        attempt_id = attempt["attempt_id"]
        item: dict[str, Any] = {"attempt_id": attempt_id}
        claim = connection.execute(
            "SELECT c.capability_id,c.machine_id,c.slots,c.state,c.dimension_vector_json,w.runtime_adapter,w.model_identity FROM capability_claims c "
            "LEFT JOIN worker_capabilities w ON w.capability_id=c.capability_id WHERE c.attempt_id=?", (attempt_id,)).fetchone()
        if claim is not None:
            item["capability"] = _clean(claim, drop=("dimension_vector_json",))
            vector = _json_object(claim["dimension_vector_json"])
            item["claim_vector"] = bounded_redacted(vector, maximum_string=200) if vector else None
        run = connection.execute(
            "SELECT * FROM runtime_runs WHERE attempt_id=?", (attempt_id,)).fetchone()
        # Process, socket, and token identity stay out of a trace; the runtime kind, version, state, and outcome are shown.
        item["runtime_run"] = _clean(run, drop=("token_digest", "control_socket_path", "pid", "boot_id", "process_start_ticks", "evidence_json", "session_id", "last_heartbeat", "task_id", "dispatch_id")) if run is not None else None
        binding = connection.execute(
            "SELECT runtime_adapter_id,model_id,endpoint_id,fleet_id,qualification_id FROM runtime_adapter_bindings WHERE attempt_id=?", (attempt_id,)).fetchone()
        item["provider_binding"] = _clean(binding) if binding is not None else None
        stored = connection.execute("SELECT result_packet_json,verification_json FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
        reported, reported_more = _file_list(_json_object(stored["result_packet_json"]).get("changed_files")) if stored else ([], False)
        verified, verified_more = _file_list(_json_object(stored["verification_json"]).get("changed_files")) if stored else ([], False)
        item["changed_files"] = {"worker_reported": reported, "worker_reported_truncated": reported_more,
                                 "controller_verified": verified, "controller_verified_truncated": verified_more}
        rows.append(item)
    return rows


def _selection_exclusions(connection: sqlite3.Connection, task_id: str) -> dict[str, Any] | None:
    """The newest selection-time exclusion evidence (why unchosen capabilities and machines were not used), or None."""
    row = connection.execute(
        "SELECT audit_id,occurred_at,details_json FROM audit_events WHERE task_id=? AND event_type='DISPATCH_CAPABILITY_EXCLUDED' ORDER BY audit_id DESC LIMIT 1", (task_id,)).fetchone()
    if row is None:
        return None
    details = _json_object(row["details_json"])
    return {"audit_id": row["audit_id"], "occurred_at": row["occurred_at"], "selected": bounded_redacted(details.get("selected"), maximum_string=200),
            "excluded": bounded_redacted(details.get("excluded", {}), maximum_string=200), "excluded_count": details.get("excluded_count")}


def _attempt_endpoints(connection: sqlite3.Connection, attempts: list[sqlite3.Row]) -> dict[str, str]:
    """attempt_id -> inference endpoint ID, from the adapter binding or else the capability's recorded endpoint (read-only)."""
    found: dict[str, str] = {}
    for attempt in attempts:
        attempt_id = attempt["attempt_id"]
        binding = connection.execute("SELECT endpoint_id FROM runtime_adapter_bindings WHERE attempt_id=?", (attempt_id,)).fetchone()
        if binding is not None and binding["endpoint_id"]:
            found[attempt_id] = str(binding["endpoint_id"])
            continue
        claim = connection.execute(
            "SELECT w.evidence_json FROM capability_claims c JOIN worker_capabilities w ON w.capability_id=c.capability_id WHERE c.attempt_id=?", (attempt_id,)).fetchone()
        endpoint = _json_object(claim["evidence_json"]).get("inference_endpoint_id") if claim is not None else None
        if isinstance(endpoint, str) and endpoint:
            found[attempt_id] = endpoint
    return found


def _retry_remediation(connection: sqlite3.Connection, retries: list[sqlite3.Row], attempts: list[sqlite3.Row], settings: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Class-level advice per retry decision, plus any operator-configured provider/endpoint hint for the attempt's endpoint."""
    hints, problem = load_hints(getattr(settings, "root", None))
    endpoints = _attempt_endpoints(connection, attempts)
    output = []
    for row in retries:
        endpoint_id = endpoints.get(row["attempt_id"])
        provider = None
        if endpoint_id is not None and settings is not None:
            try:
                provider = settings.find_endpoint(endpoint_id)[0].provider      # a retired endpoint still resolves (FC-47e3)
            except ConductorError:
                provider = None
        output.append({"decision_id": row["decision_id"], **remediation_for(str(row["failure_class"]), hints, endpoint_id=endpoint_id, provider=provider)})
    return output, problem


def trace_task(connection: sqlite3.Connection, task_id: str, *, settings: Any = None) -> dict[str, Any]:
    if not isinstance(task_id, str) or not task_id or len(task_id) > 256 or any(ord(character) < 32 for character in task_id):
        raise ConductorError("trace needs one task ID")
    connection.row_factory = sqlite3.Row
    task = connection.execute("SELECT task_id,repository_id,state,risk_class,current_attempt,attempt_limit,created_at,updated_at FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task is None:
        raise ConductorError(f"task {task_id!r} is not known to this controller; nothing was traced")

    def fetch(sql: str, params: tuple = (), limit: int = MAX_ROWS) -> list[sqlite3.Row]:
        return list(connection.execute(sql + f" LIMIT {int(limit)}", params))

    attempts = fetch("SELECT attempt_id,attempt_number,dispatch_id,status,base_sha,result_commit_sha,started_at,completed_at,effective_policy_digest FROM attempts WHERE task_id=? ORDER BY attempt_number", (task_id,))
    # The newest rows, shown oldest-first: a long-running task's recent history matters more than its first 200 events.
    audit_newest = fetch(
        "SELECT audit_id,occurred_at,actor,event_type,attempt_id,commit_sha,reason,details_json," + ",".join(CORRELATION_KEYS)
        + " FROM audit_events WHERE task_id=? ORDER BY audit_id DESC", (task_id,), MAX_AUDIT_ROWS + 1)
    audit_truncated = len(audit_newest) > MAX_AUDIT_ROWS
    audit = list(reversed(audit_newest[:MAX_AUDIT_ROWS]))
    events = []
    for row in audit:
        item = _clean(row, drop=("details_json",), prose=("reason",))
        item["details"] = json_or_none(row["details_json"])
        item["correlation"] = {key: item.pop(key) for key in CORRELATION_KEYS if item.get(key) is not None}
        for key in CORRELATION_KEYS:
            item.pop(key, None)
        events.append(item)
    retries = fetch("SELECT decision_id,attempt_id,failure_class,action,reason,retry_count,deferred_until,status,created_at,applied_at,effective_policy_digest FROM retry_decisions WHERE task_id=? ORDER BY created_at", (task_id,))
    remediation, remediation_problem = _retry_remediation(connection, retries, attempts, settings)
    reviews = fetch("SELECT decision_id,attempt_id,policy_id,rule_id,mode,independence_basis,decision,failure_class,human_gated,created_at,effective_policy_digest FROM review_decisions WHERE task_id=? ORDER BY sequence_id", (task_id,))
    transfers = fetch("SELECT transfer_id,attempt_id,machine_id,state,rejection_code,requested_at,quarantined_at,verified_at,rejected_at,remote_candidate_sha,local_candidate_sha FROM result_transfers WHERE task_id=? ORDER BY requested_at", (task_id,))
    integration = fetch("SELECT integration_job_id,attempt_id,status,candidate_sha,integration_sha,created_at,completed_at,effective_policy_digest FROM integration_jobs WHERE task_id=? ORDER BY created_at", (task_id,))
    publications = fetch("SELECT intent_id,publication_id,attempt_id,integration_job_id,root_receipt_state,expected_remote,expected_ref,approved_at,approved_by,effective_policy_digest FROM environment_publication_intents WHERE task_id=? ORDER BY sequence_id", (task_id,))
    # D-013: whether each attempt's capability held a valid qualification at dispatch.  An attempt with no row predates schema 42 and is
    # treated as unqualified (human-gated).
    qualifications = fetch("SELECT q.attempt_id,q.capability_id,q.status,q.reason_code,q.qualification_id,q.qualification_digest,q.kind,q.fleet_id,q.manifest_digest,q.activation_event_id,q.controller_build,q.policy_required,q.recorded_at FROM attempt_qualifications q JOIN attempts a ON a.attempt_id=q.attempt_id WHERE a.task_id=? ORDER BY a.attempt_number", (task_id,))
    recorded = {row["attempt_id"] for row in qualifications}
    digests = sorted({row["effective_policy_digest"] for group in (attempts, retries, reviews, integration, publications) for row in group if row["effective_policy_digest"]})
    policies = []
    for digest in digests:
        policy = connection.execute("SELECT digest,repository_profile_id,operating_profile_id,recorded_at FROM effective_policies WHERE digest=?", (digest,)).fetchone()
        policies.append(_clean(policy) if policy is not None else {"digest": digest, "recorded": False})
    dispatches = sorted({row["dispatch_id"] for row in attempts if row["dispatch_id"]})
    machines = sorted({event["correlation"]["machine_id"] for event in events if "machine_id" in event["correlation"]} | {row["machine_id"] for row in transfers})
    # The same refusal facts `status` uses, so a trace and a status never classify one task differently.
    capacity_refusal, dispatch_deferral = latest_refusals(connection, task_id) if task["state"] == "READY" else (None, None)
    queued = None
    if task["state"] == "QUEUED":
        from . import queue_reason
        queued = queue_reason.queued_reason(connection, task_id, state="QUEUED", settings=settings)
    approved = task["state"] in REVIEW_APPROVAL_STATES and approval_recorded(connection, task_id)
    operator = classify_task(task_id, task["state"], task["updated_at"], capacity_refusal=capacity_refusal, dispatch_deferral=dispatch_deferral, queued_reason=queued,
                             approval_recorded=approved, change_set=_set_of(connection, task_id) if task["state"] in REVIEW_APPROVAL_STATES else None,
                             transfer_alert=transfer_alert(connection, task_id) if task["state"] == "RESULT_PENDING" else None,
                             stranded=stopped_work.stranded_rework(connection, task_id) if task["state"] == "REWORK" else None)
    return {
        "schema_version": TRACE_SCHEMA_VERSION, "read_only": True,
        "task": _clean(task), "operator_state": {key: operator[key] for key in ("state", "reason", "next_action", "auto_recoverable")},
        "selection_exclusions": _selection_exclusions(connection, task_id),
        "execution": _execution_identity(connection, task_id, attempts),
        "chain": {"dispatches": dispatches, "machines": machines, "effective_policy_digests": digests},
        "attempts": [_clean(row) for row in attempts], "audit_events": events,
        "audit_events_truncated": audit_truncated, "audit_events_order": "newest_window_oldest_first",
        "retry_decisions": [_clean(row) for row in retries],
        "failure_remediation": remediation, "failure_remediation_notice": remediation_problem, "review_decisions": [_clean(row) for row in reviews],
        "result_transfers": [_clean(row) for row in transfers], "integration_jobs": [_clean(row) for row in integration],
        "publication_intents": [_clean(row) for row in publications], "effective_policies": policies,
        "attempt_qualifications": [_clean(row) for row in qualifications],
        "attempts_without_qualification_record": [row["attempt_id"] for row in attempts if row["attempt_id"] not in recorded],
    }
