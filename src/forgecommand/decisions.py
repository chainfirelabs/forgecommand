"""Decisions: the questions the controller is waiting on a person for, mirrored from where they really live (FC-30, D-085, migration 072).

A decision is a *view* of something that already exists: a plan waiting for confirmation, the planner's clarification questions, or a live agent's question.  Nothing is decided here.
* **Mirror.**  ``mirror`` is a pass of the projector sweep.  It creates one ``PENDING`` decision (and one ``decision`` message in the project's thread) for each of those that is waiting and has none
  yet, and it settles a decision whose source was settled somewhere else (the old page, the command line, expiry): ``SUPERSEDED`` or ``EXPIRED``, with no action.
* **Answer.**  ``apply`` records ``ANSWERED`` then ``APPLIED`` and a ``decision_answer`` message in one transaction, and only while the decision is still ``PENDING`` (the double-apply guard).
  The intent service runs the existing action first (confirm or discard a plan, add a direction, answer an agent) with the same internal function the existing intent uses, after judging the role
  in the project *and* the authority that action needs today; when the action fails nothing is written here.
* **A written answer (FC-33.4).**  The card's *Other* and the project's message box send the same ``decision.answer`` with ``choice: other``.  It settles only a source on ``TYPED_SOURCES`` (a closed list, checked
  on the server beside the stored ``allows_text``); every other source, including one this version does not know, is answered on its card.  On a plan the words only plan again; they never confirm.
* The recommended and alternative options are fixed labels (a plan: confirm or discard); a clarification and an agent question are answered in words.  No model is called.
* **Attachments the controller cannot read (FC-32.3, ``cloud_analysis``).**  A request whose planning waits for the person's choice about pictures or documents that cannot be read as text here
  (``request_flow.NEEDS_ANALYSIS``) gets one decision, once: *Allow cloud access for this request* (runs ``request.allow_cloud``: the explicit per-request consent, then planning goes on) or *Continue
  without image or document analysis* (``RequestFlow.continue_without_analysis``: planning goes on with the parsed text only).  When cloud reading cannot be offered (the air-gapped lock is on, cloud
  connections are off, or no cloud route is set up) only the second is offered, with the reason in plain words.  Whoever may run ``allow_cloud`` for the request may answer either way.
  A request on a folder (FC-37.13c2c, D-136) is offered only the second, since choosing cloud needs the digest of the folder's check; it is judged by the edit level and rule 2 of the writable folders.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import sqlite3
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import __version__
from . import project_messages as pm
from .database import CURRENT_INTENT_ID
from .projects import WorkProjectError
from .security import redact_text

POLICY = "decisions-1"
STATES = ("PENDING", "ANSWERED", "APPLIED", "SUPERSEDED", "EXPIRED")
LIST_DEFAULT, LIST_MAX = 50, 200
REQUESTS_SCANNED = 200
NEWEST = "(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1)"
CHOICES = ("recommended", "alternative", "other")
# FC-33.4: the sources whose question a person may answer in their own words (the card's "Other" and the project's message box).  A closed list, checked on the server beside the stored ``allows_text``: a source
# that is not named here (a new one, an unknown one) is answered on its card only.  A written answer is always ``choice: other``: it can re-plan (``plan_confirmation``), answer the planner (``clarification``)
# or reply to an agent (``agent_question``); it can never confirm a plan, allow cloud use, share a directory or approve anything.
TYPED_SOURCES = ("clarification", "agent_question", "plan_confirmation")
# POSTM2-P12-04 part 2: a queued instruction was refused for good (refused or access_lost) while later ones waited.  The pending decision holds the project's queue (the runner skips a project with one);
# Continue lifts the hold, Withdraw withdraws every waiting instruction.  No written answer: a message cannot move the queue.
INSTRUCTION_SOURCE = "instruction_refused"
INSTRUCTION_RECOMMENDED = {"label": "Continue with the next instructions", "action": "instruction.continue",
                           "description": "The waiting instructions start in order. Each is checked again when it starts."}
INSTRUCTION_ALTERNATIVE = {"label": "Withdraw the waiting instructions", "action": "instruction.withdraw_waiting",
                           "description": "Withdraws every instruction still waiting in this project. Nothing is started."}
INSTRUCTION_OWNER_WORDS = "Only the project owner can withdraw instructions other people queued. Withdraw your own from the list, or ask the owner."
UNUSED_ACTOR = "controller (planning not started)"      # the actor of a decision closed because planning could not be started (FC-33.4a).  It picks the thread's wording and cannot be a person: an account name has no spaces or brackets, and the answer text is free text
ANALYSIS_RECOMMENDED = {"label": "Allow cloud access for this request", "action": "request.allow_cloud",
                      "description": "Allows cloud access for this request only: the request and its pictures may be sent to a cloud route, with secrets removed from text first."}
ANALYSIS_ALTERNATIVE = {"label": "Continue without image or document analysis", "action": "request.continue_without_analysis",
                        "description": "Planning goes on with the text that could be read here. Nothing is sent to the cloud."}
ANALYSIS_FOLDER = "Cloud reading for a request on a folder needs the check of the folder first: run the check on the folder, then choose cloud for this request."
ANALYSIS_PROMPT = "No local image or document analysis is available for this request."
ANALYSIS_REASONS = {
    "locked": "The air-gapped lock is on, so nothing can be sent to the cloud. The only choice is to continue without analysis; the files stay attached and workers still get them.",
    "off": "Cloud connections are off, so these files cannot be read in the cloud. An administrator can turn them on in the Admin page; until then the only choice is to continue without analysis.",
    "not_configured": "Cloud connections are on, but no cloud route is set up, so these files cannot be read in the cloud. An administrator can set one up; until then the only choice is to continue without analysis.",
    "unreadable": "The cloud settings could not be read, so they are treated as off. The only choice is to continue without analysis; try again shortly if you want cloud reading.",
}


class DecisionError(WorkProjectError):
    """A decision could not be answered; the text says what failed, why it matters and what to do."""


def accepts_text(source: Any, allows_text: Any) -> bool:
    """Whether a written answer may settle a decision of this source: the stored flag AND the closed list of sources."""
    return bool(allows_text) and str(source) in TYPED_SOURCES


def _stamp(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).isoformat(timespec="seconds")


def _already_told(connection: sqlite3.Connection, project: str, decision_id: str, source_ref: str, words: str) -> bool:
    """FC-33.4: whether the thread already holds exactly these words, written for this decision's own earlier ``decision.answer`` try (its direction, or its reply to an agent) before the answer was recorded."""
    said = redact_text(words)
    for kind, key, sql in (("direction", "$.direction_id", "REQUEST_DIRECTION_ADDED"), ("question", "$.question_id", "AGENT_QUESTION_ANSWERED")):
        for row in connection.execute("SELECT DISTINCT json_extract(a.details_json,?) AS ref FROM audit_events a JOIN controller_intents i ON i.intent_id=a.intent_id "
                                      "WHERE a.event_type=? AND i.intent_type='decision.answer' AND i.target=?", (key, sql, decision_id)).fetchall():
            if row["ref"] is None:
                continue
            found = connection.execute("SELECT body FROM project_messages WHERE work_project_id=? AND source_event=?",
                                       (project, f"direction:{row['ref']}" if kind == "direction" else f"question:{row['ref']}:answered")).fetchone()
            if found is not None and str(found["body"]) in (said, pm.WORDING["agent_answered"].format(answer=said)):
                return True
    return False


def write_message(connection: sqlite3.Connection, event_id: int) -> None:
    """The thread message for one decision event (idempotent on its source event); used right after an event is written and by the projector, so a rebuild gives the same thread."""
    row = connection.execute("SELECT e.state,e.choice,e.answer_text,e.actor,e.created_at,d.decision_id,d.work_project_id,d.source,d.source_ref,d.prompt,d.recommended_json,d.alternative_json,d.blocks_json "
                             "FROM decision_events e JOIN decisions d ON d.decision_id=e.decision_id WHERE e.event_id=?", (event_id,)).fetchone()
    if row is None or row["state"] == "ANSWERED":
        return
    refs = {"decision": str(row["decision_id"])}
    link = connection.execute("SELECT request_id FROM work_project_requests WHERE request_id=?", (str(row["source_ref"]).split(":")[0],)).fetchone()
    if link is not None:
        refs["request"] = str(link[0])
    blocks = json.loads(str(row["blocks_json"]))
    if blocks:
        refs["task"] = str(blocks[0])
    state, project, when, source = str(row["state"]), str(row["work_project_id"]), str(row["created_at"]), f"decision:{row['decision_id']}:{str(row['state']).lower()}"
    if state == "PENDING":
        options = ""
        for key, word in (("recommended_json", "Recommended"), ("alternative_json", "Alternative")):
            if row[key]:
                options += f"\n{word}: {json.loads(str(row[key]))['label']}"
        model_text = str(row["source"]) in ("clarification", "agent_question") or (str(row["source"]) == "directory_access" and json.loads(str(row["recommended_json"])).get("origin") == "agent")
        pm.append(connection, project, "decision", f"agent:{blocks[0]}" if str(row["source"]) == "agent_question" and blocks else "controller", str(row["prompt"]) + options, source, refs=refs,
                  model_text=model_text, created_at=when)
    elif state == "APPLIED":
        choice = str(row["choice"])
        label = json.loads(str(row[{"recommended": "recommended_json", "alternative": "alternative_json"}[choice]]))["label"] if choice != "other" else redact_text(str(row["answer_text"] or ""))
        body = pm.WORDING["decision_answered"].format(answer=label)
        if choice == "other" and _already_told(connection, project, str(row["decision_id"]), str(row["source_ref"]), str(row["answer_text"] or "")):
            body = pm.WORDING["decision_answered_above"]      # FC-33.4: the same words are already in the thread (a try that failed, written after its grace): they are not repeated
        pm.append(connection, project, "decision_answer", f"person:{pm.member_of(None, str(row['actor']), connection)}", body, source, refs=refs, created_at=when)
    elif state == "SUPERSEDED" and row["actor"] == UNUSED_ACTOR:      # FC-33.4a: closed because planning could not be started; whatever was sent for it did not reach the planner
        pm.append(connection, project, "event", "controller", pm.WORDING["decision_unused"], source, refs=refs, created_at=when)
    elif state == "SUPERSEDED" and row["answer_text"]:      # (FC-32.1e: closed by ending the project; the reason is the person's)
        pm.append(connection, project, "event", "controller", pm.WORDING["decision_ended"].format(why=pm.quote(row["answer_text"]).rstrip(".") + "."), source, refs=refs, created_at=when)
    else:
        pm.append(connection, project, "event", "controller", pm.WORDING["decision_superseded" if state == "SUPERSEDED" else "decision_expired"], source, refs=refs, created_at=when)


class Decisions:
    def __init__(self, db: Any, clock: Callable[[], datetime] | None = None) -> None:
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- reads
    @staticmethod
    def _render(row: Mapping[str, Any]) -> dict[str, Any]:
        return {"decision_id": str(row["decision_id"]), "work_project_id": str(row["work_project_id"]), "source": str(row["source"]), "source_ref": str(row["source_ref"]),
                "blocks": json.loads(str(row["blocks_json"])), "prompt": str(row["prompt"]), "recommended": json.loads(row["recommended_json"]) if row["recommended_json"] else None,
                "alternative": json.loads(row["alternative_json"]) if row["alternative_json"] else None, "allows_text": bool(row["allows_text"]),
                "typed_answer": accepts_text(row["source"], row["allows_text"]), "state": str(row["state"]),
                "created_at": str(row["created_at"]), "state_at": str(row["state_at"])}

    def get(self, decision_id: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT d.*, e.state AS state, e.created_at AS state_at FROM decisions d JOIN decision_events e ON e.event_id=(SELECT MAX(x.event_id) FROM decision_events x WHERE x.decision_id=d.decision_id) "
                             "WHERE d.decision_id=?", (decision_id,))
        return self._render(rows[0]) if rows else None

    def list_for(self, viewer_projects: Callable[[sqlite3.Connection], list[str] | None], state: str | None, work_project_id: str | None, limit: Any, offset: Any) -> dict[str, Any]:
        """The decisions in the projects ``viewer_projects`` allows (``None``: every project), optionally by state and project, newest first."""
        size = pm.clean_limit(limit, LIST_DEFAULT, LIST_MAX)
        skip = pm.clean_cursor(offset, "offset") or 0
        if state is not None and state not in STATES:
            raise pm.MessageInvalid(f"state must be one of: {', '.join(STATES)}.")
        with self.db.transaction(immediate=False) as connection:
            allowed = viewer_projects(connection)
            where, args = [], []
            if allowed is not None:
                if not allowed:
                    return {"decisions": [], "has_more": False}
                where.append("d.work_project_id IN (%s)" % ",".join("?" for _ in allowed))
                args += allowed
            if work_project_id:
                where.append("d.work_project_id=?")
                args.append(work_project_id)
            if state:
                where.append("e.state=?")
                args.append(state)
            rows = connection.execute(
                "SELECT d.*, e.state AS state, e.created_at AS state_at, (SELECT m.message_id FROM project_messages m WHERE m.work_project_id=d.work_project_id AND m.source_event='decision:'||d.decision_id||':pending') AS message_id "
                "FROM decisions d JOIN decision_events e ON e.event_id=(SELECT MAX(x.event_id) FROM decision_events x WHERE x.decision_id=d.decision_id) "
                + ("WHERE " + " AND ".join(where) if where else "") + " ORDER BY d.created_at DESC, d.decision_id DESC LIMIT ? OFFSET ?", (*args, size + 1, skip)).fetchall()
        shown = [{**self._render(row), "message_id": row["message_id"]} for row in rows[:size]]
        return {"decisions": shown, "has_more": len(rows) > size}

    def pending_counts(self, connection: sqlite3.Connection, project_ids: list[str]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for project in project_ids:
            counts[project] = int(connection.execute(f"SELECT COUNT(*) FROM decisions d WHERE d.work_project_id=? AND {NEWEST}='PENDING'", (project,)).fetchone()[0])
        return counts

    # ---- writes
    def _event(self, connection: sqlite3.Connection, decision_id: str, state: str, actor: str, *, choice: str | None = None, text: str | None = None) -> int:
        cursor = connection.execute("INSERT INTO decision_events(decision_id,state,choice,answer_text,actor,intent_id,created_at) VALUES(?,?,?,?,?,?,?)",
                                    (decision_id, state, choice, text, actor[:200], CURRENT_INTENT_ID.get(), _stamp(self._clock)))
        write_message(connection, int(cursor.lastrowid))
        return int(cursor.lastrowid)

    def _audit(self, connection: sqlite3.Connection, actor: str, event: str, reason: str, details: Mapping[str, Any]) -> None:
        self.db.audit(connection, actor=actor, event_type=event, reason=reason[:300], controller_version=__version__, policy_version=POLICY, details=dict(details),
                      correlation={"outcome_class": "SUCCEEDED"})

    def apply(self, decision_id: str, choice: str, text: str | None, actor: str, *, connection: sqlite3.Connection | None = None) -> dict[str, Any]:
        """Record the answer (``ANSWERED`` then ``APPLIED``) once, and only while the decision is pending.  Call it after the chosen action succeeded.

        With ``connection`` (FC-32.2: a directory grant, whose row and answer are one transaction) the answer is written in that transaction and the caller commits; without it, in a transaction of its own."""
        if connection is not None:
            return self._apply(connection, decision_id, choice, text, actor)
        with self.db.transaction() as own:
            return self._apply(own, decision_id, choice, text, actor)

    def _apply(self, connection: sqlite3.Connection, decision_id: str, choice: str, text: str | None, actor: str) -> dict[str, Any]:
        row = connection.execute(f"SELECT d.decision_id, {NEWEST} AS state FROM decisions d WHERE d.decision_id=?", (decision_id,)).fetchone()
        if row is None or row["state"] != "PENDING":
            raise DecisionError("This question was already answered or closed another way, so nothing was applied. Look at the project's thread for what happened.")
        self._event(connection, decision_id, "ANSWERED", actor, choice=choice, text=text)
        self._event(connection, decision_id, "APPLIED", actor, choice=choice, text=text)
        self._audit(connection, actor, "DECISION_APPLIED", "a decision was answered and its action applied", {"decision_id": decision_id, "choice": choice})
        return {"decision_id": decision_id, "state": "APPLIED", "choice": choice}

    def supersede_for_project(self, connection: sqlite3.Connection, work_project_id: str, actor: str, why: str, *, cause: str = "work_project.end") -> list[str]:
        """FC-32.1e: in the caller's transaction (ending, or archiving or deleting a project that already ended), settle every still-pending decision of the project as ``SUPERSEDED`` with ``why`` (for
        example "The project was ended: <the person's reason>"): one event, one thread message and one audit row each.  Nothing is allowed, approved, answered or sent by it: no action runs and no
        option is chosen.  A decision already settled is left alone (idempotent); a settled decision cannot be answered later (``_apply`` and ``decision.answer`` accept only ``PENDING``).  Returns the
        decision ids."""
        found = [str(row[0]) for row in connection.execute(f"SELECT d.decision_id FROM decisions d WHERE d.work_project_id=? AND {NEWEST}='PENDING' ORDER BY d.created_at, d.decision_id", (work_project_id,))]
        for decision_id in found:
            self._event(connection, decision_id, "SUPERSEDED", actor, text=why[:1000])
            self._audit(connection, actor, "DECISION_SETTLED", "a decision was closed together with its project: superseded",
                        {"decision_id": decision_id, "state": "SUPERSEDED", "work_project_id": work_project_id, "cause": cause})
        return found

    def create_directory_request(self, connection: sqlite3.Connection, work_project_id: str, path: str, *, who: str, why: str, agent: bool, task_id: str | None = None) -> str:
        """FC-32.2: the ``directory_access`` decision for a directory a person or an agent asked to read, in the caller's transaction (after the caller validated the path).  Its recommended option carries
        the validated path; allowing it is answered by ``DirectoryGrants.approve``, never by an existing action.  Returns the decision id."""
        flat = redact_text(" ".join(str(why or "").split()))[:500]
        prompt = f"{who} asks to read {path} and everything under it, read-only. Agents of this project will be able to read these files." + (f"\nReason given: {flat}" if flat else "")
        decision_id = "dc-" + secrets.token_hex(8)
        recommended = {"label": "Allow read-only access", "action": "directory.allow", "path": path, "origin": "agent" if agent else "person"}
        connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (decision_id, work_project_id, "directory_access", f"{work_project_id}:{secrets.token_hex(8)}", "[]", prompt, json.dumps(recommended, sort_keys=True),
                            json.dumps({"label": "Do not allow", "action": "directory.decline"}), 0, _stamp(self._clock)))
        self._event(connection, decision_id, "PENDING", "controller")
        self._audit(connection, "controller", "DECISION_CREATED", "a decision was created for a directory request", {"decision_id": decision_id, "source": "directory_access"})
        return decision_id

    def create_instruction_hold(self, connection: sqlite3.Connection, work_project_id: str, instruction_id: str, reason: str, waiting: int) -> str | None:
        """POSTM2-P12-04 part 2: in the caller's transaction (the one that withdraws the refused instruction), the ``instruction_refused`` decision that holds the project's queue.  One at most for each
        refused instruction (``source_ref`` is its id); returns the decision id, or ``None`` when one exists already."""
        if connection.execute("SELECT 1 FROM decisions WHERE source=? AND source_ref=?", (INSTRUCTION_SOURCE, instruction_id)).fetchone() is not None:
            return None
        why = pm.quote(reason, 280).rstrip(".") + "."
        prompt = pm.WORDING["instruction_hold_prompt" if waiting != 1 else "instruction_hold_prompt_one"].format(reason=why, n=waiting)
        decision_id = "dc-" + secrets.token_hex(8)
        connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (decision_id, work_project_id, INSTRUCTION_SOURCE, instruction_id, "[]", prompt, json.dumps(INSTRUCTION_RECOMMENDED, sort_keys=True),
                            json.dumps(INSTRUCTION_ALTERNATIVE, sort_keys=True), 0, _stamp(self._clock)))
        self._event(connection, decision_id, "PENDING", "controller")
        self._audit(connection, "controller", "DECISION_CREATED", "a decision was created because a queued instruction was refused", {"decision_id": decision_id, "source": INSTRUCTION_SOURCE})
        return decision_id

    def held_by(self, work_project_id: str) -> dict[str, str] | None:
        """The pending ``instruction_refused`` decision that holds this project's queue, as ``{"decision_id", "words"}``; ``None`` when none does."""
        rows = self.db.query(f"SELECT d.decision_id FROM decisions d WHERE d.work_project_id=? AND d.source=? AND {NEWEST}='PENDING' ORDER BY d.created_at, d.decision_id LIMIT 1", (work_project_id, INSTRUCTION_SOURCE))
        return {"decision_id": str(rows[0]["decision_id"]), "words": pm.WORDING["instruction_hold_queued"]} if rows else None

    # ---- the mirror (one pass of the projector sweep)
    def mirror(self, requests: pm.RequestSource, plan_status: Callable[[str], str | None], lock: Callable[[], Any] | None = None,
               analysis: Callable[[], Mapping[str, Any]] | None = None) -> dict[str, int]:
        """Create the decisions that are waiting and settle those that no longer are.  ``plan_status(plan_id)`` is the plan's status (``None`` when unknown).

        ``lock`` is the execution lock the intent executors hold: every write here takes it and looks at the state again under it, so a settle can never fall between the action of
        ``decision.answer`` and the record of its answer.  The files and statuses are read outside it.  ``analysis()`` (FC-32.3) says whether cloud reading can be offered now:
        ``{"cloud": "on" | "off" | "locked" | "unreadable", "route": bool}``; without it only the alternative is offered."""
        from .request_flow import CONFIRMED, FAILED, EXPIRED as REQUEST_EXPIRED, NEEDS_ANALYSIS, PLANNING
        guard = lock or contextlib.nullcontext
        from . import work_plans
        created = settled = 0
        candidates: list[dict[str, Any]] = []
        for row in self.db.query("SELECT request_id,work_project_id FROM work_project_requests ORDER BY linked_at DESC, request_id DESC LIMIT ?", (REQUESTS_SCANNED,)):
            record = requests.load(str(row["request_id"]))
            if record is None:
                continue
            state = record.get("state")
            if state == PLANNING and record.get("plan_id") and plan_status(str(record["plan_id"])) == work_plans.READY:
                candidates.append({"source": "plan_confirmation", "source_ref": str(record["plan_id"]), "project": str(row["work_project_id"]), "blocks": [], "prompt": pm.WORDING["plan_prompt"],
                                   "recommended": {"label": pm.WORDING["recommended_label"], "action": "work.confirm", "description": pm.WORDING["recommended_description"]}, "alternative": {"label": pm.WORDING["alternative_label"], "action": "work.discard", "description": pm.WORDING["alternative_description"]},
                                   "allows_text": 1})
            elif state == NEEDS_ANALYSIS and isinstance(record.get("analysis_hold"), dict):
                candidates.append(self._analysis_candidate(record, str(row["work_project_id"]), analysis))
            elif state in (FAILED, REQUEST_EXPIRED, CONFIRMED) and isinstance(record.get("questions"), list) and record["questions"]:      # (``direct`` takes questions on a confirmed request as a clarification too)
                questions = [redact_text(str(item)) for item in record["questions"][:8]]
                digest = hashlib.sha256(json.dumps(questions).encode()).hexdigest()[:12]
                candidates.append({"source": "clarification", "source_ref": f"{record['request_id']}:{digest}", "project": str(row["work_project_id"]), "blocks": [],
                                   "prompt": pm.WORDING["clarification_prompt"].format(questions="\n".join(f"- {item}" for item in questions))[:8000], "recommended": None, "alternative": None, "allows_text": 1})
        for row in self.db.query("SELECT q.question_id,q.task_id,q.question,l.request_id FROM runtime_questions q JOIN plan_nodes pn ON pn.task_id=q.task_id "
                                 "JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id WHERE q.state='PENDING' LIMIT 200"):
            project = self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (row["request_id"],))
            if project:
                candidates.append({"source": "agent_question", "source_ref": str(row["question_id"]), "project": str(project[0][0]), "blocks": [str(row["task_id"])],
                                   "prompt": pm.WORDING["agent_prompt"].format(question=redact_text(str(row["question"])))[:8000], "recommended": None, "alternative": None, "allows_text": 1})
        for item in candidates:
            if self.db.query("SELECT 1 FROM decisions WHERE source=? AND source_ref=?", (item["source"], item["source_ref"])):
                continue
            with guard(), self.db.transaction() as connection:
                if connection.execute("SELECT 1 FROM decisions WHERE source=? AND source_ref=?", (item["source"], item["source_ref"])).fetchone() is not None:
                    continue
                decision_id = "dc-" + secrets.token_hex(8)
                connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                   (decision_id, item["project"], item["source"], item["source_ref"], json.dumps(item["blocks"]), item["prompt"],
                                    json.dumps(item["recommended"]) if item["recommended"] else None, json.dumps(item["alternative"]) if item["alternative"] else None, item["allows_text"], _stamp(self._clock)))
                self._event(connection, decision_id, "PENDING", "controller")
                self._audit(connection, "controller", "DECISION_CREATED", "a decision was mirrored from a waiting item", {"decision_id": decision_id, "source": item["source"]})
            created += 1
        for row in self.db.query(f"SELECT d.decision_id,d.source,d.source_ref,d.work_project_id FROM decisions d WHERE {NEWEST}='PENDING' ORDER BY d.created_at LIMIT 500"):
            outcome = self._settled(row, requests, plan_status)
            if outcome is None:
                continue
            unused = outcome == "SUPERSEDED" and self._closed_by_unstarted_planning(row, requests)
            with guard(), self.db.transaction() as connection:
                if connection.execute(f"SELECT 1 FROM decisions d WHERE d.decision_id=? AND {NEWEST}='PENDING'", (row["decision_id"],)).fetchone() is None:
                    continue
                self._event(connection, str(row["decision_id"]), outcome, UNUSED_ACTOR if unused else "controller")
                self._audit(connection, "controller", "DECISION_SETTLED", f"a decision was settled elsewhere: {outcome.lower()}", {"decision_id": str(row["decision_id"]), "state": outcome})
            settled += 1
        return {"decisions_created": created, "decisions_settled": settled}

    def _closed_by_unstarted_planning(self, row: Mapping[str, Any], requests: pm.RequestSource) -> bool:
        """FC-33.4a: whether this question closed because its request was stopped by planning that could not be started (the request carries that record for its current round).  Only a
        clarification (its request id is in the reference) and a plan question (the discarded plan is on the request's record) are asked; any doubt is no."""
        try:
            source, ref = str(row["source"]), str(row["source_ref"])
            if source == "clarification":
                found = [requests.load(ref.split(":")[0])]
            elif source == "plan_confirmation":
                found = [requests.load(str(link["request_id"])) for link in self.db.query("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at DESC, request_id DESC LIMIT ?",
                                                                                       (str(row["work_project_id"]), REQUESTS_SCANNED))]
            else:
                return False
            for record in found:
                record = record or {}
                mark = record.get("planning_not_started")
                if not isinstance(mark, dict) or record.get("state") != "FAILED" or mark.get("epoch") != int(record.get("epoch") or 0):
                    continue
                if source == "clarification" or (mark.get("plan_id") and str(mark["plan_id"]) == ref):
                    return True
        except Exception:  # noqa: BLE001 - doubt is no: the ordinary wording stands
            return False
        return False

    @staticmethod
    def _analysis_candidate(record: Mapping[str, Any], project: str, analysis: Callable[[], Mapping[str, Any]] | None) -> dict[str, Any]:
        """The ``cloud_analysis`` decision of a request that waits for its person's choice about attachments (see the module text).  Only the alternative when cloud reading cannot be offered."""
        hold = record["analysis_hold"]
        pictures, unread = int(hold.get("pictures") or 0), int(hold.get("unread") or 0)
        parts = ([f"{pictures} picture{'s' if pictures != 1 else ''}"] if pictures else []) + ([f"{unread} document{'s' if unread != 1 else ''} that could not be read as text"] if unread else [])
        try:
            found = dict(analysis()) if analysis is not None else {}
        except Exception:  # noqa: BLE001 - unknown means cloud reading is not offered
            found = {"cloud": "unreadable"}
        cloud = found.get("cloud") if found.get("cloud") in ("on", "off", "locked", "unreadable") else "unreadable"
        offered = cloud == "on" and bool(found.get("route"))
        folder = bool(record.get("folder_path"))      # FC-37.13c2c: a folder's request chooses cloud with the digest of its check (D-135), which this card cannot send, so it never offers it
        reason = ("\n" + ANALYSIS_FOLDER if folder else "") if offered else "\n" + ANALYSIS_REASONS["not_configured" if cloud == "on" else cloud]
        prompt = (ANALYSIS_PROMPT + f"\nThis request has {' and '.join(parts)}." + "\nReading them in the cloud needs your consent for this request: the request and these files would be sent to a cloud route, with secrets redacted from text. "
                  "Continuing without analysis plans with the text that could be read here, and sends nothing to the cloud." + reason)[:8000]
        return {"source": "cloud_analysis", "source_ref": str(record["request_id"]), "project": project, "blocks": [], "prompt": prompt,
                "recommended": ANALYSIS_RECOMMENDED if offered and not folder else None, "alternative": ANALYSIS_ALTERNATIVE, "allows_text": 0}

    def _anchor_ended(self, record: Mapping[str, Any]) -> bool:
        """Whether a clarification on a confirmed request hangs on a step that has ended (the rule ``RequestFlow._answer_clarification`` applies).  Only a known, ended state counts: an unknown task keeps the question open."""
        from .request_flow import CONFIRMED, _ENDED
        anchor = record.get("clarification_task_id")
        if record.get("state") != CONFIRMED or not anchor:
            return False
        found = self.db.query("SELECT state FROM tasks WHERE task_id=?", (str(anchor),))
        return bool(found) and str(found[0][0]) in _ENDED

    def _settled(self, row: Mapping[str, Any], requests: pm.RequestSource, plan_status: Callable[[str], str | None]) -> str | None:
        """``None`` while the source still waits; ``SUPERSEDED`` when it was settled elsewhere; ``EXPIRED`` when it ran out."""
        from . import work_plans
        from .request_flow import CONFIRMED, FAILED, EXPIRED as REQUEST_EXPIRED
        source, ref = str(row["source"]), str(row["source_ref"])
        if source == "plan_confirmation":
            status = plan_status(ref)
            if status in (work_plans.READY, work_plans.CONFIRMING):
                return None
            return "SUPERSEDED" if status in (work_plans.CONFIRMED, work_plans.DISCARDED) else "EXPIRED"
        if source == "clarification":
            record = requests.load(ref.split(":")[0])
            if record is not None and record.get("state") in (FAILED, REQUEST_EXPIRED, CONFIRMED) and isinstance(record.get("questions"), list) and record["questions"]:
                questions = [redact_text(str(item)) for item in record["questions"][:8]]
                if hashlib.sha256(json.dumps(questions).encode()).hexdigest()[:12] == ref.split(":")[1]:
                    if self._anchor_ended(record):      # FC-33.4 (R3): the step it hangs on has ended, so the answer could never be applied ("The earlier work has finished"): the question has run out
                        return "EXPIRED"
                    return None
            return "SUPERSEDED"
        if source == "cloud_analysis":      # waits while the request does; settled somewhere else when it moved on (cancelled, allowed on its own card, switched)
            from .request_flow import NEEDS_ANALYSIS
            record = requests.load(ref)
            return None if record is not None and record.get("state") == NEEDS_ANALYSIS and isinstance(record.get("analysis_hold"), dict) else "SUPERSEDED"
        if source == INSTRUCTION_SOURCE:      # waits while the project is active and an instruction still waits in it (each was withdrawn by hand otherwise)
            from .project_instructions import NEWEST as INSTRUCTION_NEWEST
            active = self.db.query("SELECT 1 FROM work_projects WHERE work_project_id=? AND state='ACTIVE'", (str(row["work_project_id"]),))
            queued = self.db.query(f"SELECT 1 FROM project_instructions i WHERE i.work_project_id=? AND {INSTRUCTION_NEWEST}='QUEUED' LIMIT 1", (str(row["work_project_id"]),))
            return None if active and queued else "SUPERSEDED"
        if source == "agent_question":
            found = self.db.query("SELECT state FROM runtime_questions WHERE question_id=?", (ref,))
            state = str(found[0][0]) if found else "ABANDONED"
            return None if state == "PENDING" else "SUPERSEDED" if state in ("ANSWERED", "DELIVERED") else "EXPIRED"
        return None
