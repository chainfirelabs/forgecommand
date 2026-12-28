"""FC-PX-9 W2: environment confirm, queue and "start ready parts" from the app, and the controller's performing pass.

``environment.advance`` from a browser never starts anything itself.  It writes one durable mark (a ``controller_metadata`` row, no migration) and the service tick performs it on its next pass,
so no Git read, reviewer run, merge or worktree creation happens inside a request (invariant 6).  The mark is taken in one transaction (switches re-checked, a conditional delete, an audit row),
an expired mark, a mark whose requester is no longer an active administrator, or one for a finished execution is dropped with one plain audit row, and at most one request is performed per pass.

Audit rows hold ids, digests, counts and fixed words only: never a path, a preview body, an exception text or a model name.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Mapping

from . import __version__, time_words
from .contract_ledger import ADD_CHECK_WORDS, NO_CHECK_CATALOG_WORDS, PART_OVER_STATES, EnvironmentPlanRecorded
from .database import CURRENT_INTENT_ID
from .environment_saga import CONTROLLER_SWITCH_WORDS, CONTROLLER_SWITCHES, controller_switch_on
from .environment_app import CHANGED_WORDS, FORBIDDEN_KEYS, NOT_A_PREVIEW, EnvironmentInputError, EnvironmentRefused, _checkouts, _inspection_of, _scrub
from .environment_preview import EnvironmentPreview, EnvironmentRepositoryRefused, authority_export, reinspect_registered
from .errors import ConductorError, ConfigurationError

LOG = logging.getLogger("forgecommand")
INTENTS = frozenset({"environment.confirm", "environment.execute", "environment.advance", "environment.withdraw"})
EXECUTION_ID = re.compile(r"^execution-[0-9a-f]{48}$")
SAGA_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
MARK_PREFIX = "environment_advance_requested:"
MARK_END = "environment_advance_requested;"          # (the next character after ':' so a primary-key range finds exactly the marks; LIKE would treat '_' as a wildcard)
PHASE = "perform_environment_advance_requests"
DEFAULT_HOURS = 24
MAX_SCAN = 16                                       # (rows looked at in one pass; at most ONE request is performed per pass)
MAX_REASON = 500
EVENT_REQUESTED, EVENT_TAKEN, EVENT_OUTCOME, EVENT_DROPPED = ("ENVIRONMENT_ADVANCE_REQUESTED", "ENVIRONMENT_ADVANCE_TAKEN", "ENVIRONMENT_ADVANCE_PERFORMED", "ENVIRONMENT_ADVANCE_DROPPED")
EVENT_CONFIRMED, EVENT_QUEUED = "ENVIRONMENT_CONFIRM_REQUESTED", "ENVIRONMENT_EXECUTE_REQUESTED"
EVENT_WITHDRAWN = "ENVIRONMENT_ADVANCE_WITHDRAWN"    # ECO-D-236: an administrator took the request back before the controller took it (audit_events has no event-type list; no migration)
OUTCOME_EVENTS = (EVENT_OUTCOME, EVENT_DROPPED, EVENT_WITHDRAWN)
FINISHED_NODE_STATES = PART_OVER_STATES      # (one list with the ledger read, which closes an environment on it: ECO-D-292)

SWITCH_REFUSALS = {key: CONTROLLER_SWITCH_WORDS[key].split(" It starts")[0] + " Nothing was requested. Ask again after the switch is turned off." for key in CONTROLLER_SWITCHES}
ALREADY = "A start for this environment is already requested. The controller starts the eligible parts on its next pass, so nothing new was written."
REQUESTED = "Requested. The controller starts the eligible parts on its next pass; refresh this view to see what it started."
DROP_WORDS = {
    "EXPIRED": "The start request was dropped because it waited too long (the controller was stopped or paused). Request it again.",
    "REQUESTER_NOT_ADMIN": "The start request was dropped because the person who asked is no longer an active administrator. Ask again as an administrator.",
    "FINISHED": "The start request was dropped because the environment has finished or was canceled. Nothing was started.",
    "UNKNOWN": "The start request was dropped because the environment is unknown to the controller. Nothing was started.",
    "MALFORMED": "The start request was dropped because it could not be read. Request it again.",
}
WITHDRAWN = "Withdrawn. The start request was removed before the controller acted on it, so nothing was started."
TAKEN_WORDS = "The controller already took this start request at {at}, so it cannot be withdrawn. Parts it started keep running; cancel a part's task to stop it."
NO_REQUEST = "No start request is waiting for this environment, so nothing was withdrawn."
FAILED_WORDS = "The controller could not start the parts of this environment on its pass (details are in the controller log). Nothing is half-started that the next pass cannot see; request it again."


class AdvanceRequestFault(Exception):
    """A fixed-words fault for the phase-fault row: the real exception text can carry a path and never reaches an audit row."""


class EnvironmentRequestRefused(ConfigurationError):
    detail_code = "environment_request_refused"


class EnvironmentRequestInvalid(EnvironmentInputError):
    """The request itself is wrong; the intent layer reports it as an invalid request."""


# ------------------------------------------------------------------------------------------------ validation (shape only; no database)
def _fields(params: Mapping[str, Any], allowed: set[str], required: set[str]) -> None:
    forbidden = sorted(str(key) for key in params if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS)
    if forbidden:
        raise EnvironmentRequestInvalid("An environment is acted on by its id; a directory, path, registry or policy is never accepted from a request. Nothing was changed.")
    if "nodes" in params or "node_ids" in params or "node" in params or "node_id" in params:
        raise EnvironmentRequestInvalid("The controller chooses which parts start; a request never names them. Nothing was changed.")
    extra = sorted(str(key)[:40] for key in params if key not in allowed)
    if extra:
        raise EnvironmentRequestInvalid(f"params has unsupported field(s): {', '.join(extra[:4])}. Allowed: {', '.join(sorted(allowed))}.")
    missing = sorted(required - set(params))
    if missing:
        raise EnvironmentRequestInvalid(f"params is missing: {', '.join(missing)}.")
    reason = params.get("reason")
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= MAX_REASON:
        raise EnvironmentRequestInvalid(f"params.reason is required: a short sentence (at most {MAX_REASON} characters) saying why.")


def validate_confirm(target: str, params: Mapping[str, Any]) -> None:
    _fields(params, {"preview", "confirm", "reason", "step_up"}, {"preview", "confirm", "reason"})
    preview, confirm = params.get("preview"), params.get("confirm")
    if not isinstance(preview, dict):
        raise EnvironmentRequestInvalid("params.preview is the preview the controller drafted, unchanged.")
    if not isinstance(confirm, str) or not DIGEST.fullmatch(confirm):
        raise EnvironmentRequestInvalid("params.confirm is the preview's digest: 64 lowercase hexadecimal characters.")
    if target != confirm:
        raise EnvironmentRequestInvalid("The target of this intent is the preview's digest (the same value as params.confirm).")
    step = params.get("step_up")
    if "step_up" in params and (not isinstance(step, str) or not 1 <= len(step) <= 64):
        raise EnvironmentRequestInvalid("params.step_up must be the confirmation value the step-up gave you, unchanged (text of at most 64 characters). Confirm again and use the new one. Nothing was confirmed.")


def validate_execute(target: str, params: Mapping[str, Any]) -> None:
    _fields(params, {"saga_id", "reason"}, {"saga_id", "reason"})
    saga_id = params.get("saga_id")
    if not isinstance(saga_id, str) or not SAGA_ID.fullmatch(saga_id) or target != saga_id:
        raise EnvironmentRequestInvalid("params.saga_id is the id of a confirmed environment, and it is also the target of this intent.")


def validate_advance(target: str, params: Mapping[str, Any]) -> None:
    _fields(params, {"execution_id", "reason"}, {"execution_id", "reason"})
    execution_id = params.get("execution_id")
    if not isinstance(execution_id, str) or not EXECUTION_ID.fullmatch(execution_id) or target != execution_id:
        raise EnvironmentRequestInvalid("params.execution_id is the id of a queued environment (execution- followed by 48 hexadecimal characters), and it is also the target of this intent.")


# ------------------------------------------------------------------------------------------------ facts about an execution
def execution_finished(status: Mapping[str, Any]) -> bool:
    """Cancelled, completed with no change, finished with some parts canceled, or every part with a task already in a final state."""
    if status.get("state") != "STARTED":
        return True
    parts = [node for node in status.get("nodes", []) if node.get("task_id") is not None]
    return bool(parts) and all(str(node.get("state")) in FINISHED_NODE_STATES for node in parts)


def _hours(controller: Any) -> int:
    value = getattr(getattr(controller, "settings", None), "environment_advance_request_hours", DEFAULT_HOURS)
    return value if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 168 else DEFAULT_HOURS


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _audit(controller: Any, connection: Any, *, actor: str, event: str, reason: str, details: dict[str, Any], outcome: str | None = None) -> None:
    controller.db.audit(connection, actor=actor, event_type=event, reason=reason, controller_version=__version__, policy_version=controller.policy.version, details=details,
                        correlation=None if outcome is None else {"outcome_class": outcome})


def digest_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


PLAN_CHANGE_WORDS = "To record another environment, change the plan, for example its parts or their order, then draft it again and confirm the new draft."
# R49 item 2a: a saga recorded before confirm refused a missing catalog.  Once the controller has checks, the plan's policy digest holds the catalog's,
# so the same repositories drafted again are a new environment id (tests.test_environment_preview proves it) and confirm normally.
NO_CATALOG_SAGA_WORDS = ("This environment was confirmed without a check catalog, so it can never be queued, and nothing was queued. "
                         f"If the controller has no checks yet: {ADD_CHECK_WORDS} Then draft and confirm the environment again. The new draft gets a new environment id.")
CATALOG_CHANGED_WORDS = "The checks the controller offers changed since this environment was confirmed, so nothing was queued. Draft and confirm the environment again."
# A check the environment uses was removed: the ledger's message is check_catalog.absent_words(id) plus a note naming the environment's check; the id and the note are free, the rest is fixed.
REMOVED_CHECK = re.compile(r"^check `[^`\n]+` is not in the check catalog; add it with `forgecommand policy set check [^`\n]+ -- PROGRAM \[ARG \.\.\.\]` \(the environment check .+\)$", re.DOTALL)
REMOVED_CHECK_WORDS = ("A check this environment uses is no longer in the controller's check catalog, so nothing was queued. "
                       f"{ADD_CHECK_WORDS} Then draft and confirm the environment again.")
# The two messages the ledger and the check catalog raise for a damaged record; matched in full, never as part of a longer text.
LEDGER_SNAPSHOT_MESSAGE = "environment execution check catalog snapshot is inconsistent"
CHECK_ENTRY_MESSAGE = "controller check catalog entry is malformed"
SNAPSHOT_DAMAGED_WORDS = ("This environment was queued before, but its stored record does not agree with itself, so nothing was queued again. "
                          "Ask an administrator to check the stored record of this environment. Drafting the same plan again records the same environment, so it will not help.")
OTHER_RECORD_DAMAGED_WORDS = ("The stored record of a queued environment does not agree with itself, so nothing was queued. "
                              "Ask an administrator to check the stored records of queued environments. Drafting this environment again will not help until then.")
CHECK_ENTRY_DAMAGED_WORDS = ("One of the checks the controller offers is stored damaged, so nothing was queued. "
                             "Ask an administrator to look at the controller's checks with `forgecommand policy show` and fix the damaged one. Drafting the environment again will not help until then.")

# The two check refusals that name their own fix, matched by their fixed text (check_catalog.resolve_node_checks); the ids in them are free, the rest is not.
CHECK_NOT_FOR_REPOSITORY = re.compile(r"^check `[^`\n]+` is not for the repository [^\s;]+; add one for it with (`forgecommand policy set check [^`\n]+`)$")
CHECK_CANNOT_BE_USED = re.compile(r"^check `[^`\n]+` cannot be used: its short name '[^'\n]*' matches the repository \S+, so the controller cannot tell which repository it is for\. (Rename it with the command line: .+)$", re.DOTALL)
CHECK_MISFIT_WORDS = ("A check this environment uses does not fit its repository, so nothing was queued. {fix} "
                      "Drafting the environment again will not help until the check is fixed.")
CHECK_NOT_FOR_REPOSITORY_FIX = "Add one for the repository with {command}."
FALLBACK_WORDS = ("The environment could not be queued, so nothing was queued. "
                  "Ask an administrator to look at the environment's stored record and at the controller's checks with `forgecommand policy show`. "
                  "If the record is damaged, drafting the same plan again records the same environment, so it will not help.")


def already_recorded_words(recorded: EnvironmentPlanRecorded, *, command: bool = False) -> str:
    """R23-ENV-POLISH item 3: the same plan confirmed again, in plain words.  Names the recorded environment the way each surface shows it
    (the page lists it by its execution id once queued, else its saga id; the command line reads it with ``execution-status`` or queues it
    with ``execute``) and what to do instead.  Ids only: no request text, no path."""
    ident = recorded.execution_id or recorded.saga_id
    lead = f"This exact plan is already recorded as environment {ident}. Nothing was changed."
    if recorded.other_draft:      # R49 item 2c: another preview of the same plan; the ledger keeps one confirmation per plan
        lead = (f"This plan is already confirmed as environment {ident}, from another draft, so nothing was changed. "
                "A new description alone does not make a new environment, and the confirmed one keeps the description it was confirmed with.")
    elif not recorded.matches:
        return (f"This exact plan is already recorded as environment {ident}, but its stored record does not match this plan, so nothing was changed. "
                f"Ask an administrator to check the stored record of that environment. {PLAN_CHANGE_WORDS}")
    if command:
        where = (f"Open it with: forgecommand environment execution-status {ident}" if recorded.execution_id
                 else f"Queue it with: forgecommand environment execute {ident} and add --actor with your name and --reason with why you are queuing it.")
    else:
        where = "Open it in the Environments list." if recorded.execution_id else "It is in the Environments list as confirmed. Use Queue it there."
    return f"{lead} {PLAN_CHANGE_WORDS} {where}"


# ------------------------------------------------------------------------------------------------ the intents
def record_request(controller: Any, event: str, *, actor: str, reason: str, details: dict[str, Any], outcome: str = "SUCCEEDED") -> None:
    """One audit row for a confirm or execute request and its outcome: ids and digests only."""
    with controller.db.transaction() as connection:
        _audit(controller, connection, actor=actor, event=event, reason=reason[:200], details=details, outcome=outcome)


def confirm(controller: Any, params: Mapping[str, Any], *, actor: str) -> dict[str, Any]:
    """Confirm a held preview: the one code path the command line uses (``prepare_environment_saga``), from the controller's own authority export.  Returns ids, the digest and the member count."""
    checkouts = _checkouts(controller)
    try:
        try:
            held = EnvironmentPreview.from_object(params["preview"])
        except (ConductorError, TypeError, KeyError, ValueError):
            raise EnvironmentRefused(NOT_A_PREVIEW) from None
        if held.digest != params["confirm"]:
            raise EnvironmentRefused("The confirmation digest is not this preview's digest, so nothing was confirmed. Use the digest the controller returned with the preview.")
        export = controller.environment_authority_export()
        _entries, _policy, _digest = authority_export(export)
        try:
            current = reinspect_registered(_inspection_of(held), export)
        except EnvironmentRepositoryRefused:
            raise
        except ConfigurationError as exc:
            if "facts changed" in str(exc):
                raise EnvironmentRefused(CHANGED_WORDS) from None
            raise
        if current.digest != held.envelope["payload"]["inspection"]["payload_sha256"]:
            raise EnvironmentRefused(CHANGED_WORDS)
        with tempfile.TemporaryDirectory(prefix="fc-environment-") as private:      # (0700; holds the controller's own export for the ledger's file-reading path and is removed at once)
            exported = Path(private) / "authority.json"
            exported.write_text(json.dumps(export, sort_keys=True), encoding="utf-8")
            exported.chmod(0o600)
            result = controller.prepare_environment_saga(held, registry_path=str(exported), policy_path=str(exported), confirmation=str(params["confirm"]), actor=actor, reason=str(params["reason"]))
    except (EnvironmentRepositoryRefused, EnvironmentRefused):
        raise
    except EnvironmentPlanRecorded as recorded:
        raise EnvironmentRefused(already_recorded_words(recorded)) from None
    except (ConductorError, OSError, ValueError, KeyError, TypeError) as exc:
        text = _scrub(str(exc), checkouts) if isinstance(exc, ConductorError) else ""
        if "check catalog is unavailable" in text or text == NO_CHECK_CATALOG_WORDS:      # R49 item 2d: no draft confirms until a check exists, so say how to add one
            raise EnvironmentRefused(NO_CHECK_CATALOG_WORDS) from None
        if any(part in text for part in ("facts changed", "authority changed", "does not match controller truth")):
            raise EnvironmentRefused(CHANGED_WORDS) from None
        if not text or len(text) > 400:
            raise EnvironmentRefused("The environment could not be confirmed. Nothing was changed. Draft it again and confirm that preview.") from None
        raise EnvironmentRefused(f"The environment could not be confirmed: {text.rstrip('.')}. Nothing was changed. Draft it again and confirm that preview.") from None
    members = held.envelope["payload"]["inspection"]["payload"]["members"]
    answer = {"status": result["status"], "saga_id": result["saga_id"], "environment_id": result["environment_id"], "spec_digest": result["spec_digest"], "preview_digest": held.digest,
              "member_count": len(members), "idempotent": bool(result.get("idempotent")), "stored": "ids and digests only",
              "next": "Queue it (environment.execute) to record the queued parts; nothing starts until a start is requested."}
    record_request(controller, EVENT_CONFIRMED, actor=actor, reason="an administrator confirmed an environment preview",
                   details={"saga_id": answer["saga_id"], "preview_digest": held.digest, "spec_digest": answer["spec_digest"], "member_count": answer["member_count"], "result": "CONFIRMED"})
    return answer


def execute(controller: Any, params: Mapping[str, Any], *, actor: str) -> dict[str, Any]:
    """Queue a confirmed environment (queued-only evidence; nothing is dispatched).  An unknown saga is refused plainly; a repeat follows the ledger's idempotent retry."""
    saga_id = str(params["saga_id"])
    if not controller.db.query("SELECT 1 FROM environment_sagas WHERE saga_id=?", (saga_id,)):
        raise EnvironmentRequestRefused("This environment is not confirmed here (no confirmed environment has that id), so nothing was queued. Confirm the environment first, then queue it.")
    try:
        result = controller.execute_environment_saga(saga_id, actor=actor, reason=str(params["reason"]))
    except ConductorError as exc:
        words = str(exc)
        if "lacks confirmed check catalog" in words:      # R49 item 2a: recorded before confirm refused a missing catalog; a draft made once there are checks is a new environment
            raise EnvironmentRequestRefused(NO_CATALOG_SAGA_WORDS) from None
        if words == LEDGER_SNAPSHOT_MESSAGE:      # the stored record of a queued environment does not agree with itself: nothing changed since confirmation, and drafting again records the same environment
            queued_before = controller.db.query("SELECT 1 FROM environment_executions WHERE saga_id=?", (saga_id,))
            raise EnvironmentRequestRefused(SNAPSHOT_DAMAGED_WORDS if queued_before else OTHER_RECORD_DAMAGED_WORDS) from None
        if words == CHECK_ENTRY_MESSAGE:      # the controller's own stored check entry is damaged, which is not a change since confirmation
            raise EnvironmentRequestRefused(CHECK_ENTRY_DAMAGED_WORDS) from None
        if REMOVED_CHECK.fullmatch(words):      # a check was removed: adding it back comes before drafting again
            raise EnvironmentRequestRefused(REMOVED_CHECK_WORDS) from None
        if "check catalog" in words:      # the saga holds a catalog digest, so the catalog existed at confirmation and changed since (digest differs, no catalog now, or a check removed)
            raise EnvironmentRequestRefused(CATALOG_CHANGED_WORDS) from None
        not_for = CHECK_NOT_FOR_REPOSITORY.fullmatch(words)
        if not_for:
            raise EnvironmentRequestRefused(CHECK_MISFIT_WORDS.format(fix=CHECK_NOT_FOR_REPOSITORY_FIX.format(command=not_for.group(1)))) from None
        unusable = CHECK_CANNOT_BE_USED.fullmatch(words)
        if unusable:
            raise EnvironmentRequestRefused(CHECK_MISFIT_WORDS.format(fix=unusable.group(1))) from None
        raise EnvironmentRequestRefused(FALLBACK_WORDS) from None
    answer = {"status": result.get("status", "STARTED"), "execution_id": result.get("execution_id"), "queued_nodes": result.get("queued_nodes"), "idempotent": bool(result.get("idempotent")),
              "note": "Queued only: no work has started. Request a start to let the controller begin the eligible parts."}
    record_request(controller, EVENT_QUEUED, actor=actor, reason="an administrator queued a confirmed environment",
                   details={"saga_id": saga_id, "execution_id": answer["execution_id"], "queued_nodes": answer["queued_nodes"], "idempotent": answer["idempotent"], "result": "QUEUED"})
    return answer


def advance_request(controller: Any, params: Mapping[str, Any], *, actor: str, account_id: str | None) -> dict[str, Any]:
    """Validate the execution and write one durable mark; nothing else (no Git, reviewer, merge or lock beyond this row)."""
    execution_id = str(params["execution_id"])
    with controller.db.transaction(immediate=False) as connection:
        switch = controller_switch_on(connection)
    if switch is not None:
        raise EnvironmentRequestRefused(SWITCH_REFUSALS[switch])
    try:
        status = controller.contract_ledger.environment_execution_status(execution_id)
    except ConductorError:
        raise EnvironmentRequestRefused("This environment is not queued here (no queued environment has that id), so nothing was requested. Queue the environment first.") from None
    if execution_finished(status):
        raise EnvironmentRequestRefused("This environment has finished or was canceled, so there is nothing left to start and nothing was requested.")
    now = _now()
    value = json.dumps({"actor": actor, "account_id": account_id, "reason_digest": digest_of(str(params["reason"])), "intent_id": CURRENT_INTENT_ID.get(), "requested_at": _iso(now)},
                       sort_keys=True, separators=(",", ":"))
    with controller.db.transaction() as connection:
        switch = controller_switch_on(connection)
        if switch is not None:
            raise EnvironmentRequestRefused(SWITCH_REFUSALS[switch])
        cursor = connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO NOTHING", (MARK_PREFIX + execution_id, value, _iso(now)))
        written = cursor.rowcount == 1
        _audit(controller, connection, actor=actor, event=EVENT_REQUESTED, reason="an administrator asked the controller to start the eligible parts of an environment",
               details={"execution_id": execution_id, "reason_digest": digest_of(str(params["reason"])), "result": "REQUESTED" if written else "ALREADY_REQUESTED"}, outcome="SUCCEEDED" if written else "DEFERRED")
    return {"status": "REQUESTED" if written else "ALREADY_REQUESTED", "execution_id": execution_id, "words": REQUESTED if written else ALREADY, "performed_by": "the controller's next pass"}


def withdraw(controller: Any, params: Mapping[str, Any], *, actor: str) -> dict[str, Any]:
    """ECO-D-236: take a start request back.  One immediate transaction deletes the exact stored mark and writes the audit row; the controller's take deletes the
    same exact row in its own immediate transaction, so only one of them can succeed.  Allowed while a controller switch is on: it starts nothing."""
    execution_id = str(params["execution_id"])
    key = MARK_PREFIX + execution_id
    with controller.db.transaction() as connection:
        row = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (key,)).fetchone()
        if row is not None and connection.execute("DELETE FROM controller_metadata WHERE key=? AND value=?", (key, row[0])).rowcount == 1:
            body = _parse(str(row[0])) or {}
            _audit(controller, connection, actor=actor, event=EVENT_WITHDRAWN, reason="an administrator withdrew a start request before the controller took it",
                   details={"execution_id": execution_id, "result": "WITHDRAWN", "requested_by": body.get("actor"), "reason_digest": digest_of(str(params["reason"])), "words": WITHDRAWN}, outcome="CANCELED")
            return {"status": "WITHDRAWN", "execution_id": execution_id, "words": WITHDRAWN}
        last = connection.execute("SELECT event_type,occurred_at FROM audit_events WHERE event_type IN (?,?,?) AND details_json LIKE ? ORDER BY audit_id DESC LIMIT 1",
                                  (EVENT_TAKEN, EVENT_WITHDRAWN, EVENT_DROPPED, f'%"{execution_id}"%')).fetchone()
    if last is not None and last[0] == EVENT_TAKEN:
        return {"status": "ALREADY_TAKEN", "execution_id": execution_id, "words": TAKEN_WORDS.format(at=time_words.words(last[1], exact=True))}
    return {"status": "NO_REQUEST", "execution_id": execution_id, "words": NO_REQUEST}


# ------------------------------------------------------------------------------------------------ the tick phase
def _active_admin(controller: Any, account_id: Any) -> bool:
    if not isinstance(account_id, str) or not account_id:
        return False
    rows = controller.db.query("SELECT role,state FROM accounts WHERE account_id=?", (account_id,))
    return bool(rows and rows[0]["role"] == "admin" and rows[0]["state"] == "active")


def _drop(controller: Any, key: str, value: str, execution_id: str, code: str, *, actor: str = "controller") -> bool:
    """Delete a mark (conditionally) and write the one plain audit row, in one transaction."""
    with controller.db.transaction() as connection:
        if connection.execute("DELETE FROM controller_metadata WHERE key=? AND value=?", (key, value)).rowcount != 1:
            return False
        _audit(controller, connection, actor=actor, event=EVENT_DROPPED, reason=DROP_WORDS[code][:200], details={"execution_id": execution_id, "code": code, "words": DROP_WORDS[code]}, outcome="CANCELED")
    return True


def _parse(value: str) -> dict[str, Any] | None:
    try:
        body = json.loads(value)
        moment = datetime.strptime(body["requested_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        return None
    if not isinstance(body, dict) or not isinstance(body.get("actor"), str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,256}", body["actor"]):
        return None
    body["_at"] = moment
    return body


def _summary(report: list[dict[str, Any]]) -> dict[str, Any]:
    blocked: dict[str, int] = {}
    for item in report:
        for code in item.get("blocked", []) if isinstance(item.get("blocked"), list) else []:
            if isinstance(code, str) and re.fullmatch(r"[A-Z0-9_]{1,64}", code):
                blocked[code] = blocked.get(code, 0) + 1
    return {"entries": len(report), "started": sum(1 for item in report if "runner_id" in item and not item.get("idempotent_replay")),
            "reconciled": sum(1 for item in report if item.get("result_reconciled")), "waiting": sum(1 for item in report if item.get("pending_gate")), "blocked": dict(sorted(blocked.items())[:12])}


def perform(controller: Any) -> list[str]:
    """The tick phase: perform at most ONE requested advance per pass (oldest first).  Skipped while any controller switch is on.  A reviewer run inside it holds the execution lock for its duration."""
    with controller.db.transaction(immediate=False) as connection:
        if controller_switch_on(connection) is not None:
            return []
    rows = controller.db.query("SELECT key,value,updated_at FROM controller_metadata WHERE key>=? AND key<? ORDER BY updated_at,key LIMIT ?", (MARK_PREFIX, MARK_END, MAX_SCAN))
    limit = timedelta(hours=_hours(controller))
    for row in rows:
        key, value = str(row["key"]), str(row["value"])
        execution_id = key[len(MARK_PREFIX):]
        body = _parse(value)
        if body is None or not EXECUTION_ID.fullmatch(execution_id):
            controller.record_phase_fault(PHASE, AdvanceRequestFault("a start request could not be read and was dropped"), subject=execution_id[:80] or None)
            with controller.db.transaction() as connection:
                connection.execute("DELETE FROM controller_metadata WHERE key=? AND value=?", (key, value))
            continue
        try:
            status = controller.contract_ledger.environment_execution_status(execution_id)
        except ConductorError as exc:
            if "unknown" in str(exc):
                _drop(controller, key, value, execution_id, "UNKNOWN")
            else:
                controller.record_phase_fault(PHASE, AdvanceRequestFault("an environment could not be read for a start request"), subject=execution_id)
            continue
        if _now() - body["_at"] > limit:
            _drop(controller, key, value, execution_id, "EXPIRED")
            continue
        if not _active_admin(controller, body.get("account_id")):
            _drop(controller, key, value, execution_id, "REQUESTER_NOT_ADMIN")
            continue
        if execution_finished(status):
            _drop(controller, key, value, execution_id, "FINISHED")
            continue
        actor = body["actor"]
        with controller.db.transaction() as connection:       # take: re-check the switches, delete the exact mark, record that it was taken, all in one transaction
            if controller_switch_on(connection) is not None:
                return []
            if connection.execute("DELETE FROM controller_metadata WHERE key=? AND value=?", (key, value)).rowcount != 1:
                continue
            _audit(controller, connection, actor="controller", event=EVENT_TAKEN, reason="the controller took a requested start of an environment",
                   details={"execution_id": execution_id, "requested_by": actor, "reason_digest": body.get("reason_digest"), "request_intent_id": body.get("intent_id")}, outcome="PENDING")
        try:
            report = controller.environment_advance(execution_id, actor=actor, reason="requested start of eligible environment parts", _allow_launch=True, checks="job")
            outcome, details = "SUCCEEDED", {"execution_id": execution_id, "requested_by": actor, "result": "PERFORMED", **_summary(report)}
        except Exception as exc:  # noqa: BLE001 - recorded with fixed words; the exception text can carry a path and is only logged by type
            LOG.warning("environment advance request failed execution=%s error=%s", execution_id, type(exc).__name__)
            controller.record_phase_fault(PHASE, AdvanceRequestFault(FAILED_WORDS), subject=execution_id)
            outcome, details = "FAILED", {"execution_id": execution_id, "requested_by": actor, "result": "FAILED", "words": FAILED_WORDS}
        with controller.db.transaction() as connection:
            _audit(controller, connection, actor="controller", event=EVENT_OUTCOME, reason="the controller performed a requested start of an environment" if outcome == "SUCCEEDED" else FAILED_WORDS[:200],
                   details=details, outcome=outcome)
        return [execution_id]
    return []


# ------------------------------------------------------------------------------------------------ D7(b): what the detail view says about a start
def request_note(controller: Any, execution_id: str) -> dict[str, Any] | None:
    """"start requested at T by A" while a mark exists; "taken at T, no outcome recorded: request it again" when it was taken with no outcome; else the last outcome.  No path, no digest of a person."""
    if not EXECUTION_ID.fullmatch(execution_id):
        return None
    rows = controller.db.query("SELECT value FROM controller_metadata WHERE key=?", (MARK_PREFIX + execution_id,))
    if rows:
        body = _parse(str(rows[0]["value"]))
        if body is None:
            return None
        return {"state": "REQUESTED", "at": body["requested_at"], "by": body["actor"], "words": f"Start requested at {time_words.words(body['requested_at'], exact=True)} by {body['actor']}. The controller starts the eligible parts on its next pass."}
    taken = controller.db.query("SELECT audit_id,occurred_at FROM audit_events WHERE event_type=? AND details_json LIKE ? ORDER BY audit_id DESC LIMIT 1", (EVENT_TAKEN, f'%"{execution_id}"%'))
    outcome = controller.db.query(f"SELECT audit_id,occurred_at,details_json FROM audit_events WHERE event_type IN ({','.join('?' for _ in OUTCOME_EVENTS)}) AND details_json LIKE ? ORDER BY audit_id DESC LIMIT 1",
                                  (*OUTCOME_EVENTS, f'%"{execution_id}"%'))
    if taken and (not outcome or int(outcome[0]["audit_id"]) < int(taken[0]["audit_id"])):
        return {"state": "TAKEN", "at": str(taken[0]["occurred_at"]), "words": f"The controller took the start request at {time_words.words(taken[0]['occurred_at'], exact=True)} but recorded no outcome. Request it again."}
    if outcome:
        try:
            details = json.loads(str(outcome[0]["details_json"]))
        except json.JSONDecodeError:
            return None
        result = str(details.get("result") or details.get("code") or "")
        words = details.get("words") if isinstance(details.get("words"), str) else None
        if words is None:
            words = (f"Last start at {time_words.words(outcome[0]['occurred_at'], exact=True)}: {details.get('started', 0)} started, {details.get('reconciled', 0)} results reconciled, {details.get('waiting', 0)} waiting "
                     f"on checks, {sum((details.get('blocked') or {}).values())} blocked.")
        return {"state": result or "DONE", "at": str(outcome[0]["occurred_at"]), "words": words}
    return None
