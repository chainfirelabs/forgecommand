"""Queued instructions: what a person asked to have done next in a work project (FC-30, D-085, migration 072).

* **Queue.**  ``queue`` appends a ``QUEUED`` instruction (text 1 to 20,000 characters; at most 50 queued in a project) and shows it in the thread as an operator message.  Steering needs nothing
  new: it is ``request.direction`` on the project's active request, which the project read names (``active_request_id``).
* **Run.**  ``run`` is a pass of the projector sweep.  An instruction starts when its project is idle (no linked request outside the end states) and nothing earlier is queued or running; one at
  a time for each project, in order.  It starts through ``start``, which the intent service supplies: the same path as ``work.submit``, with the person's role and the repository rules judged again
  at that moment.  When the request reaches an end state the instruction is ``APPLIED`` with that state as its reason.
* **Paused.**  While a person has paused the work project (``project_holds``, FC-31.2) none of its instructions starts; they stay queued and start in order after the resume.  Ending the work project withdraws them.
* **Never silently.**  A start that is refused on purpose ends the instruction as ``WITHDRAWN`` with a reason code (``access_lost``, ``project_inactive`` or ``refused``) and a controller message in
  plain words.  That is final.
* **A passing error is not a refusal (P12-04).**  When the start fails for a reason that is not a decision (a locked database, a full disk), the instruction stays ``QUEUED`` at its place, so
  later instructions keep waiting and the order is kept.  Each such try writes one ``PROJECT_INSTRUCTION_START_DEFERRED`` audit row (instruction id, attempt number, the time, plain words); the
  count is read back from the audit trail, so it survives a restart.  The next try waits ``min(30 s * 2**(attempt-1), 10 minutes)``.  After ``MAX_START_TRIES`` (6) deferred tries the
  instruction is withdrawn with reason code ``refused`` and words that say it could not be started after 6 tries.  ``list_for`` shows a waiting instruction's ``start_problem``.
* **A final refusal holds the later instructions (P12-04 part 2).**  When a start ends as ``refused`` or ``access_lost`` and a later instruction is still ``QUEUED``, the same transaction creates one
  ``instruction_refused`` decision (``Decisions.create_instruction_hold``); ``run`` skips a project while it is pending.  Continue lifts the hold; Withdraw (``withdraw_waiting``) withdraws every waiting instruction.
* **Files (FC-32.3).**  ``queue`` may name the person's own waiting uploads (``document_ids``, and ``send_anyway`` for those with secret-scan findings), validated like a direction's: uploaded by the same
  person, not yet attached, at most 20 files and 25 MB.  They are recorded in ``project_instruction_documents`` in the same transaction as the instruction, kept from the 24-hour sweep while it waits, and
  attached to its request when it starts (``documents_to_attach``).  A withdrawn instruction releases them to the normal sweep.
* A queued instruction is a request for later: it holds no authority of its own and widens nothing.  No model is called here.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__
from . import project_holds
from . import project_messages as pm
from .database import CURRENT_INTENT_ID
from .errors import ConductorError
from .projects import NOT_FOUND, WorkProjectError, WorkProjectNotFound
from .security import looks_secret, redact_text

POLICY = "project-instructions-1"
MAX_TEXT = pm.MAX_ENTRY_CHARS
MAX_QUEUED = 50
PROJECTS_PER_PASS = 20
ID_PREFIX = "in-"
MAX_START_TRIES = 6
RETRY_FIRST_SECONDS = 30
RETRY_MAX_SECONDS = 600
DEFERRED_EVENT = "PROJECT_INSTRUCTION_START_DEFERRED"
NEWEST = "(SELECT e.state FROM project_instruction_events e WHERE e.instruction_id=i.instruction_id ORDER BY e.event_id DESC LIMIT 1)"
HELD = ("EXISTS (SELECT 1 FROM decisions hd WHERE hd.work_project_id={project} AND hd.source='instruction_refused' "
        "AND (SELECT he.state FROM decision_events he WHERE he.decision_id=hd.decision_id ORDER BY he.event_id DESC LIMIT 1)='PENDING')")      # (P12-04b: a refusal holds the project's queue until a person answers)
_END_STATES_LOWER = {"ANSWERED": "answered", "APPROVED": "approved", "PUBLISHED": "published", "CANCELLED": "cancelled", "FAILED": "failed", "EXPIRED": "expired"}


class InstructionError(WorkProjectError):
    """An instruction change was refused; the text says what failed, why it matters and what to do."""


def clean_text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT or any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
        raise InstructionError(f"An instruction is text of 1 to {MAX_TEXT:,} characters. Nothing was queued.")
    if looks_secret(value):
        raise InstructionError("The instruction looks like it contains a password, key or token. It is passed on to the planner and the workers, so it was not queued. "
                               "Take the secret out and describe it in words instead, then queue it again.")
    return value.strip()


def _stamp(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).isoformat(timespec="seconds")


def write_message(connection: sqlite3.Connection, event_id: int) -> None:
    """The thread message for one instruction event (idempotent on its source event).  Used right after an event is written and by the projector, so a rebuild gives the same thread."""
    row = connection.execute("SELECT e.state,e.reason_code,e.request_id,e.created_at,i.instruction_id,i.work_project_id,i.author_id,i.text FROM project_instruction_events e "
                             "JOIN project_instructions i ON i.instruction_id=e.instruction_id WHERE e.event_id=?", (event_id,)).fetchone()
    if row is None:
        return
    refs = {"instruction": str(row["instruction_id"]), **({"request": str(row["request_id"])} if row["request_id"] else {})}
    source = f"instruction:{row['instruction_id']}:{str(row['state']).lower()}"
    project, when, state, reason = str(row["work_project_id"]), str(row["created_at"]), str(row["state"]), row["reason_code"]
    if state == "QUEUED":
        pm.append(connection, project, "operator", f"person:{row['author_id']}", redact_text(str(row["text"])), source, refs=refs, created_at=when)
        return
    if state == "STARTED":
        text = pm.WORDING["instruction_started"]
    elif state == "APPLIED":
        text = pm.WORDING["instruction_applied"].format(state="canceled" if reason == "cancelled" else str(reason))
    elif reason in ("access_lost", "project_inactive"):
        text = pm.WORDING["instruction_" + str(reason)]
    elif reason == "refused":
        text = pm.WORDING["instruction_refused"].format(reason=pm.quote(_refusal_words(connection, event_id)) or "no detail was recorded.")
    else:
        text = pm.WORDING["instruction_withdrawn"]
    pm.append(connection, project, "controller", "controller", text, source, refs=refs, created_at=when)


def _refusal_words(connection: sqlite3.Connection, event_id: int) -> str:
    """The plain-words reason of a refused start, kept in the audit trail beside the event (the event itself holds only the closed code)."""
    row = connection.execute("SELECT reason FROM audit_events WHERE event_type='PROJECT_INSTRUCTION_WITHDRAWN' AND details_json LIKE ? ORDER BY audit_id DESC LIMIT 1", (f'%"event_id": {event_id},%',)).fetchone()
    return str(row[0]) if row else ""


class ProjectInstructions:
    def __init__(self, db: Any, clock: Callable[[], datetime] | None = None) -> None:
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- reads
    def get(self, instruction_id: str) -> dict[str, Any] | None:
        rows = self.db.query(f"SELECT i.*, {NEWEST} AS state FROM project_instructions i WHERE i.instruction_id=?", (instruction_id,))
        return dict(rows[0]) if rows else None

    def facts(self, instruction_id: str) -> dict[str, Any]:
        """What a withdrawal is bound to: the instruction's newest state."""
        found = self.get(instruction_id)
        return {"instruction_id": instruction_id, "exists": found is not None, **({"state": found["state"]} if found else {})}

    def queued_count(self, work_project_id: str, connection: sqlite3.Connection | None = None) -> int:
        rows = self.db.query(f"SELECT COUNT(*) FROM project_instructions i WHERE i.work_project_id=? AND {NEWEST}='QUEUED'", (work_project_id,), connection=connection)
        return int(rows[0][0])

    def documents_to_attach(self, instruction_id: str) -> tuple[list[str], list[str]]:
        """(the document ids an instruction holds, in the order they were attached; those among them the person sent anyway), for the start of its request."""
        rows = self.db.query("SELECT document_id,send_anyway FROM project_instruction_documents WHERE instruction_id=? ORDER BY rowid", (instruction_id,))
        return [str(row["document_id"]) for row in rows], [str(row["document_id"]) for row in rows if row["send_anyway"]]

    def documents_of(self, instruction_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
        """The files each instruction holds, as the page shows them (name, type, size, whether the text was read), by instruction id."""
        from .documents import Documents
        found: dict[str, list[dict[str, Any]]] = {}
        for start in range(0, len(instruction_ids), 400):
            chunk = instruction_ids[start:start + 400]
            marks = ",".join("?" * len(chunk))
            for row in self.db.query(f"SELECT l.instruction_id AS instruction_id, d.* FROM project_instruction_documents l JOIN request_documents d ON d.document_id=l.document_id "
                                     f"WHERE l.instruction_id IN ({marks}) ORDER BY l.rowid", tuple(chunk)):
                found.setdefault(str(row["instruction_id"]), []).append(Documents.attachment_view(row))
        return found

    def list_for(self, work_project_id: str, limit: int = 200) -> list[dict[str, Any]]:
        """The project's instructions in order with their newest state (at most ``limit``, the newest positions)."""
        rows = self.db.query(
            "SELECT i.instruction_id,i.position,i.text,i.author_id,i.created_at,e.state,e.reason_code,e.request_id,e.created_at AS state_at FROM project_instructions i "
            "JOIN project_instruction_events e ON e.event_id=(SELECT MAX(x.event_id) FROM project_instruction_events x WHERE x.instruction_id=i.instruction_id) "
            "WHERE i.work_project_id=? ORDER BY i.position DESC LIMIT ?", (work_project_id, limit))
        held = self.documents_of([str(r["instruction_id"]) for r in rows])
        problems = {str(r["instruction_id"]): self.start_problem(str(r["instruction_id"])) for r in rows if r["state"] == "QUEUED"}
        from .decisions import Decisions
        hold = Decisions(self.db, self._clock).held_by(work_project_id) if problems else None      # (P12-04b: ``held_by`` on every queued entry while a refusal's question is pending)
        return [{**({"start_problem": problems[str(r["instruction_id"])]} if problems.get(str(r["instruction_id"])) else {}), **({"held_by": hold} if hold and r["state"] == "QUEUED" else {}), "instruction_id": str(r["instruction_id"]), "position": int(r["position"]), "text": str(r["text"]), "author_id": str(r["author_id"]), "state": str(r["state"]),
                 "reason_code": r["reason_code"], "request_id": r["request_id"], "created_at": str(r["created_at"]), "state_at": str(r["state_at"]),
                 "attachments": held.get(str(r["instruction_id"]), [])} for r in reversed(rows)]

    def _deferrals(self, instruction_id: str) -> list[dict[str, Any]]:
        """The deferred starts of an instruction, oldest first, read from the audit trail (the row's own ``at`` holds the injected-clock time, so the back-off is testable and survives a restart)."""
        found: list[dict[str, Any]] = []
        for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type=? AND details_json LIKE ? ORDER BY audit_id", (DEFERRED_EVENT, f'%"instruction_id": "{instruction_id}"%')):
            try:
                details = json.loads(row[0])
            except (TypeError, ValueError):
                continue
            if isinstance(details, dict) and details.get("instruction_id") == instruction_id:
                found.append(details)
        return found

    @staticmethod
    def _next_try(last: Mapping[str, Any]) -> datetime | None:
        try:
            return datetime.fromisoformat(str(last["at"])) + timedelta(seconds=min(RETRY_FIRST_SECONDS * 2 ** (int(last["attempt"]) - 1), RETRY_MAX_SECONDS))
        except (KeyError, TypeError, ValueError):
            return None

    def start_problem(self, instruction_id: str) -> dict[str, Any] | None:
        """For a queued instruction whose start was deferred: ``{"words", "attempts", "next_try_at"}``; ``None`` when no start was deferred."""
        found = self._deferrals(instruction_id)
        if not found:
            return None
        retry = self._next_try(found[-1])
        return {"words": str(found[-1].get("reason") or ""), "attempts": len(found), "next_try_at": retry.astimezone(UTC).isoformat(timespec="seconds") if retry else None}

    # ---- changes
    def _event(self, connection: sqlite3.Connection, instruction_id: str, state: str, actor: str, *, reason: str | None = None, request_id: str | None = None) -> int:
        cursor = connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,?,?,?,?,?)",
                                    (instruction_id, state, reason, request_id, actor[:200], _stamp(self._clock)))
        write_message(connection, int(cursor.lastrowid))
        return int(cursor.lastrowid)

    def _audit(self, connection: sqlite3.Connection, actor: str, event: str, reason: str, details: Mapping[str, Any]) -> None:
        self.db.audit(connection, actor=actor, event_type=event, reason=reason[:300], controller_version=__version__, policy_version=POLICY, details=dict(details),
                      correlation={"outcome_class": "SUCCEEDED"})

    def queue(self, work_project_id: str, text: Any, *, author_id: str, principal_id: str, is_local: bool, actor: str,
              document_ids: list[str] | None = None, send_anyway: list[str] | None = None, approved_task: str | None = None) -> dict[str, Any]:
        """Queue an instruction.  ``document_ids`` are the person's own waiting uploads to hold for it (FC-32.3): all or none, judged again inside the transaction that writes the instruction.

        ``approved_task`` (FC-33.2) says the instruction is the direction of a person's "Approve with direction" for that step, given when the request had nothing left to steer: the one thread
        message of the act reads "Approved with direction: ..." (written first, under the instruction's own source, so the usual message of the queued instruction is the same message and is skipped)."""
        body = clean_text(text)
        held = list(dict.fromkeys(document_ids or []))
        approved = set(send_anyway or [])
        instruction_id = ID_PREFIX + secrets.token_hex(8)
        with self.db.transaction() as connection:
            project = connection.execute("SELECT state FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
            if project is None or project["state"] == "DELETED":
                raise WorkProjectNotFound(NOT_FOUND)
            if project["state"] == "ARCHIVED":
                raise InstructionError("This project is archived. Unarchive it to continue. Nothing was queued.")
            if project["state"] != "ACTIVE":
                raise InstructionError("This project is not active, so it takes no new instructions. Ask its owner to continue it, or start a new project. Nothing was queued.")
            if self.queued_count(work_project_id, connection) >= MAX_QUEUED:
                raise InstructionError(f"This project already has {MAX_QUEUED} instructions waiting. Wait for some to start, or withdraw one. Nothing was queued.")
            if held:
                self._check_files(connection, principal_id, held, approved)
            position = int(connection.execute("SELECT COALESCE(MAX(position),0) FROM project_instructions WHERE work_project_id=?", (work_project_id,)).fetchone()[0]) + 1
            connection.execute("INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES(?,?,?,?,?,?,?,?)",
                               (instruction_id, work_project_id, author_id[:200], principal_id[:200], 1 if is_local else 0, body, position, _stamp(self._clock)))
            for document_id in held:
                connection.execute("INSERT INTO project_instruction_documents(instruction_id,document_id,send_anyway) VALUES(?,?,?)", (instruction_id, document_id, 1 if document_id in approved else 0))
            if approved_task is not None:
                pm.append(connection, work_project_id, "operator", f"person:{author_id[:200]}", pm.WORDING["approved_with_direction"].format(direction=redact_text(body)),
                          f"instruction:{instruction_id}:queued", refs={"instruction": instruction_id, "task": approved_task}, created_at=_stamp(self._clock))
            self._event(connection, instruction_id, "QUEUED", actor)
            self._audit(connection, actor, "PROJECT_INSTRUCTION_QUEUED", "an instruction was queued", {"work_project_id": work_project_id, "instruction_id": instruction_id, "position": position,
                                                                                                      **({"documents": held, "sent_anyway": sorted(approved)} if held else {})})
        return {"instruction_id": instruction_id, "work_project_id": work_project_id, "position": position, "state": "QUEUED", **({"documents": held} if held else {})}

    def _check_files(self, connection: sqlite3.Connection, principal_id: str, held: list[str], approved: set[str]) -> None:
        """Inside the queue transaction: the uploads are the person's own, waiting, readable, not held by another instruction, within the limits and (when they have findings) sent anyway on purpose."""
        from .documents import MAX_PER_REQUEST, MAX_REQUEST_BYTES, UNATTACHED_SECONDS
        if len(held) > MAX_PER_REQUEST:
            raise InstructionError(f"An instruction can hold at most {MAX_PER_REQUEST} files. Attach fewer files, or combine some of them. Nothing was queued.")
        cutoff = (self._clock() - timedelta(seconds=UNATTACHED_SECONDS)).astimezone(UTC).isoformat(timespec="seconds")
        total = 0
        for document_id in held:
            row = connection.execute("SELECT * FROM request_documents WHERE document_id=?", (document_id,)).fetchone()
            if (row is None or row["uploader"] != principal_id or row["request_id"] is not None or row["removed_at"] is not None or str(row["uploaded_at"]) < cutoff
                    or connection.execute("SELECT 1 FROM project_instruction_documents WHERE document_id=?", (document_id,)).fetchone() is not None):
                raise InstructionError("One of the attached files is not available any more (files that are not attached within 24 hours are removed, and you can only attach your own uploads). "
                                       "Attach the file again. Nothing was queued.")
            if row["scan_status"] == "findings" and document_id not in approved:
                raise InstructionError(f"The file {row['name']!r} may contain secrets ({row['scan_summary']}) and was not attached. Remove it, or choose \"send anyway\" for it if you are sure it is safe to share. "
                                       "Nothing was queued.")
            total += int(row["size_bytes"])
        if total > MAX_REQUEST_BYTES:
            raise InstructionError(f"The files for one instruction can be at most {MAX_REQUEST_BYTES // (1024 * 1024)} MB in total. Leave some out, or attach smaller files. Nothing was queued.")

    def withdraw(self, instruction_id: str, actor: str) -> dict[str, Any]:
        with self.db.transaction() as connection:
            row = connection.execute(f"SELECT i.work_project_id, {NEWEST} AS state FROM project_instructions i WHERE i.instruction_id=?", (instruction_id,)).fetchone()
            if row is None:
                raise WorkProjectNotFound(NOT_FOUND)
            if row["state"] != "QUEUED":
                raise InstructionError("This instruction already started or ended, so it cannot be withdrawn. To change course, add a direction to the running request. Nothing was changed.")
            event = self._event(connection, instruction_id, "WITHDRAWN", actor, reason="withdrawn")
            self._audit(connection, actor, "PROJECT_INSTRUCTION_WITHDRAWN", "an instruction was withdrawn by a person", {"instruction_id": instruction_id, "event_id": event, "reason_code": "withdrawn"})
        return {"instruction_id": instruction_id, "state": "WITHDRAWN", "reason_code": "withdrawn"}

    def queued_for(self, work_project_id: str, connection: sqlite3.Connection | None = None) -> list[dict[str, Any]]:
        """The ``QUEUED`` instructions of a project in order, as ``{"instruction_id", "author_id"}`` (what the answer to an ``instruction_refused`` question is judged by and bound to)."""
        rows = self.db.query(f"SELECT i.instruction_id,i.author_id FROM project_instructions i WHERE i.work_project_id=? AND {NEWEST}='QUEUED' ORDER BY i.position", (work_project_id,), connection=connection)
        return [{"instruction_id": str(row["instruction_id"]), "author_id": str(row["author_id"])} for row in rows]

    def withdraw_waiting(self, connection: sqlite3.Connection, work_project_id: str, actor: str) -> list[str]:
        """In the caller's transaction: withdraw every ``QUEUED`` instruction of the project for the person who answered (reason code ``withdrawn``).  Nothing is started.  Returns the ids."""
        ids = [item["instruction_id"] for item in self.queued_for(work_project_id, connection)]
        for instruction_id in ids:
            event = self._event(connection, instruction_id, "WITHDRAWN", actor, reason="withdrawn")
            self._audit(connection, actor, "PROJECT_INSTRUCTION_WITHDRAWN", "an instruction was withdrawn by a person", {"instruction_id": instruction_id, "event_id": event, "reason_code": "withdrawn"})
        return ids

    def withdraw_all_for_end(self, connection: sqlite3.Connection, work_project_id: str, actor: str) -> list[str]:
        """In the caller's transaction: withdraw every queued instruction of a work project that is being ended (FC-31.2).

        The event's reason code is ``project_inactive``, the closed code for "the project is no longer active" (a closed set of the schema, so no table is rebuilt); the audit row says
        ``project_ended``, which is the reason a reader of the trail wants.  Nothing is started.  Returns the withdrawn instruction ids."""
        ids = [str(row[0]) for row in connection.execute(f"SELECT i.instruction_id FROM project_instructions i WHERE i.work_project_id=? AND {NEWEST}='QUEUED' ORDER BY i.position", (work_project_id,))]
        for instruction_id in ids:
            event = self._event(connection, instruction_id, "WITHDRAWN", actor, reason="project_inactive")
            self._audit(connection, actor, "PROJECT_INSTRUCTION_WITHDRAWN", "the work project was ended, so a queued instruction was withdrawn",
                        {"instruction_id": instruction_id, "event_id": event, "reason_code": "project_ended"})
        return ids

    # ---- the runner (one pass of the projector sweep)
    def run(self, start: Callable[[Mapping[str, Any]], tuple], request_states: Callable[[list[str]], Mapping[str, str | None]],
            find: Callable[[Mapping[str, Any]], str | None] | None = None) -> dict[str, int]:
        """End the instructions whose request ended, then start the next instruction of each idle project.  ``start(row)`` returns ``("started", request_id)``,
        ``("withdrawn", reason_code, words)``, ``("skipped",)`` (the work project was paused just now: the instruction stays queued) or ``("deferred", words)`` (a passing error: the
        instruction stays queued at its place, one ``PROJECT_INSTRUCTION_START_DEFERRED`` audit row is written, the next try waits ``min(30 s * 2**(attempt-1), 10 min)``, and the
        ``MAX_START_TRIES``-th deferred try withdraws it as ``refused``); ``request_states`` turns request ids into request states (``None`` for a request file that is gone)."""
        from .request_flow import _TERMINAL
        counts = {"instructions_applied": 0, "instructions_started": 0, "instructions_withdrawn": 0, "instructions_deferred": 0}
        running = self.db.query(f"SELECT i.instruction_id, (SELECT x.request_id FROM project_instruction_events x WHERE x.instruction_id=i.instruction_id AND x.state='STARTED' LIMIT 1) AS request_id "
                                f"FROM project_instructions i WHERE {NEWEST}='STARTED' ORDER BY i.created_at LIMIT 200")
        states = request_states([str(row["request_id"]) for row in running])
        for row in running:
            state = states.get(str(row["request_id"]))
            if state in _TERMINAL:
                with self.db.transaction() as connection:
                    if connection.execute(f"SELECT 1 FROM project_instructions i WHERE i.instruction_id=? AND {NEWEST}='STARTED'", (row["instruction_id"],)).fetchone() is None:
                        continue
                    self._event(connection, str(row["instruction_id"]), "APPLIED", "controller", reason=_END_STATES_LOWER[str(state)], request_id=str(row["request_id"]))
                counts["instructions_applied"] += 1
        # the next instruction of each project: the lowest position that has not ended, and only when that one is still waiting (so one runs at a time and the order is kept)
        waiting = self.db.query(
            f"SELECT i.* FROM project_instructions i WHERE {NEWEST}='QUEUED' AND i.position=(SELECT MIN(j.position) FROM project_instructions j WHERE j.work_project_id=i.work_project_id "
            f"AND (SELECT y.state FROM project_instruction_events y WHERE y.instruction_id=j.instruction_id ORDER BY y.event_id DESC LIMIT 1) IN ('QUEUED','STARTED')) "
            f"AND NOT {project_holds.paused_project_sql('i.work_project_id')} AND NOT {HELD.format(project='i.work_project_id')} ORDER BY i.created_at LIMIT ?",      # (FC-31.2: a paused work project starts nothing; its queue waits for the resume)
            (PROJECTS_PER_PASS,))
        for row in waiting:
            found = find(row) if find is not None else None
            if found:      # an earlier start made its request and stopped before recording it: record that start, never make a second request
                with self.db.transaction() as connection:
                    if connection.execute(f"SELECT 1 FROM project_instructions i WHERE i.instruction_id=? AND {NEWEST}='QUEUED'", (row["instruction_id"],)).fetchone() is not None:
                        self._event(connection, str(row["instruction_id"]), "STARTED", "controller", request_id=found)
                        counts["instructions_started"] += 1
                continue
            ids = [str(r[0]) for r in self.db.query("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at DESC, request_id DESC LIMIT 50", (row["work_project_id"],))]
            if any(state is not None and state not in _TERMINAL for state in request_states(ids).values()):
                continue      # the project is not idle: a request of it is still going
            earlier = self._deferrals(str(row["instruction_id"]))
            due = self._next_try(earlier[-1]) if earlier else None
            if due is not None and self._clock() < due:
                continue      # a deferred start waits out its back-off; later instructions wait behind it
            outcome = start(row)
            if outcome[0] == "skipped":      # (paused between the selection and the start: nothing happened, and the instruction stays queued)
                continue
            actor = "controller"
            with self.db.transaction() as connection:
                if connection.execute(f"SELECT 1 FROM project_instructions i WHERE i.instruction_id=? AND {NEWEST}='QUEUED'", (row["instruction_id"],)).fetchone() is None:
                    continue
                if outcome[0] == "deferred":
                    attempt = len(earlier) + 1
                    words = pm.quote(outcome[1], 280) or "The controller hit a temporary error."
                    if attempt < MAX_START_TRIES:
                        self._audit(connection, actor, DEFERRED_EVENT, "a queued instruction could not be started now and stays queued",
                                    {"instruction_id": str(row["instruction_id"]), "attempt": attempt, "reason": words, "at": _stamp(self._clock)})
                        counts["instructions_deferred"] += 1
                        continue
                    outcome = ("withdrawn", "refused", f"The controller could not start it after {MAX_START_TRIES} tries ({words.rstrip('.')}).")
                if outcome[0] == "started":
                    self._event(connection, str(row["instruction_id"]), "STARTED", actor, request_id=str(outcome[1]))
                    counts["instructions_started"] += 1
                else:
                    event_id = int(connection.execute("SELECT COALESCE(MAX(event_id),0) FROM project_instruction_events").fetchone()[0]) + 1
                    self._audit(connection, actor, "PROJECT_INSTRUCTION_WITHDRAWN", pm.quote(outcome[2], 280) or "the instruction was withdrawn",
                                {"instruction_id": str(row["instruction_id"]), "event_id": event_id, "reason_code": outcome[1]})
                    self._event(connection, str(row["instruction_id"]), "WITHDRAWN", actor, reason=str(outcome[1]))
                    counts["instructions_withdrawn"] += 1
                    if outcome[1] in ("refused", "access_lost"):      # P12-04b: a final refusal holds the later instructions and asks a person (same transaction; nothing queued after it, no question)
                        later = int(connection.execute(f"SELECT COUNT(*) FROM project_instructions i WHERE i.work_project_id=? AND i.position>? AND {NEWEST}='QUEUED'",
                                                       (row["work_project_id"], row["position"])).fetchone()[0])
                        if later:
                            from .decisions import Decisions
                            Decisions(self.db, self._clock).create_instruction_hold(connection, str(row["work_project_id"]), str(row["instruction_id"]), str(outcome[2]), later)
        return counts
