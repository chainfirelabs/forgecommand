"""The conversation of a work project: the message store, its reads, the projector that fills it, and the linker that maps requests to work projects (FC-30, D-085).

Every work project has a thread of messages kept in ``project_messages`` (migration 071): append-only, never changed, never truncated.  The thread is a *projection*: the controller's existing records
(request audit events, a person's directions, task holds, automated reviews, an agent's questions) are turned into short fixed sentences by one projector, idempotently on ``source_event``.  Nothing
here is a new event system, nothing here calls a model, and nothing here is authority: a message describes what the controller already decided, it never decides.

* **Store.**  ``append`` writes one message inside the caller's transaction: ``seq`` is the project's highest ``seq`` plus one (the transaction is ``BEGIN IMMEDIATE``, so two writers never share a
  number) and a ``source_event`` that is already there is ignored, which is what makes every projection safe to repeat.
* **Reads.**  ``page`` and ``search`` open a read snapshot and write nothing, ever.  A page is at most 200 messages, found by the primary key ``(work_project_id, seq)``.  Search is a bounded, escaped
  ``LIKE`` over the newest messages of one project; the full-text index is a later, derived addition that will not change this interface.
* **Projector.**  ``ProjectProjector.run_once`` is one bounded pass (at most 500 rows of each source) driven by the serving loop every few seconds; ``start_sweep`` is the throttled, threaded form the
  loop calls.  Each source keeps a cursor (``project_projector_cursors``).  A row that cannot be placed yet (its request or plan is not linked to a work project) is tried again on later passes and
  is skipped, and counted, only once more than 1,000 rows have been passed.
* **Linker.**  Maps every request file without a ``work_project_requests`` row to a work project: the one named in the file (an interrupted submit), else a new project owned by the asker (the
  existing requests, once).  At most 200 request files are read in a pass.
* **Subjects and the group-follow step (FC-32.1b).**  After the sources, two passes run: one records what a project was started on when its first request file says so and it was not recorded yet (at most 50
  projects a pass), and one keeps the links of a project started on a repository group in step with the group (``WorkProjects.follow_groups``: at most 100 projects and 100 link changes a pass).  Neither
  is a source with a cursor of its own meaning; they read the current state, so running them again changes nothing.
* **Wording.**  ``WORDING`` is the one table of sentences.  Quoted free text is passed through ``security.redact_text``.

Mapping of source to message (every row is tested):

====================================  ==========  =======================================================================
source and ``source_event``          kind        sentence (``{...}`` is filled in)
====================================  ==========  =======================================================================
``request:<id>:text``                 operator    the request's own text
``direction:<direction_id>``          operator    the direction's text (none when the direction was a written answer to a question: the answer message of that question is the one record, FC-33.4)
``project_event:<event_id>`` RENAMED  controller  The project was renamed from "{old}" to "{new}".
``project_event:<event_id>`` STATE    controller  A person ended the work project ... / ... continued the work project.
``project_event:<event_id>`` STATE    controller  A person archived / unarchived / deleted / recovered the project ... (FC-32.1a; the event's ``action`` says which)
``project_hold:<event_id>``           controller  A person paused the work project ... / ... resumed the work project.
``repository_link:<event_id>``        controller  Repository {repository} joined / left the repository group this project follows, so it was linked / unlinked (FC-32.1b; written by the follow step)
``group_gone:<created_event>``        controller  The repository group this project was started on was deleted or replaced. The project keeps its repositories; link or unlink them by hand.
``group_links_capped``                controller  The repository group has more repositories than a project can link ({limit}), so some were not linked. Link the ones you need by hand.
``group_follow_backfill:<project>``   controller  This project now follows the repository group it was started on: repositories that join the group are linked to it, and ones that leave it are unlinked if the group linked them. Links a person made stay as they are. (FC-32.1c; written once by the operator's backfill command)
``instruction:<id>:queued``           operator    the instruction's text
``instruction:<id>:started``          controller  The next queued instruction started as a new request.
``instruction:<id>:applied``          controller  A queued instruction is done: its request ended as {state}.
``instruction:<id>:withdrawn``        controller  A queued instruction was withdrawn. / ... because the person no longer has the access it needs / the project is not active / the controller refused to start it: {reason}
``decision:<id>:pending``             decision    the question (plan, planner clarification, agent question) with the recommended and alternative labels
``decision:<id>:applied``             decision_answer  Answered: {the chosen label, or the person's words}  (or "Answered with the words above." when the same words are already in the thread from a try of this answer that failed, FC-33.4)
``decision:<id>:superseded`` / ``:expired``  event  This question was closed another way, so it needs no answer. / ... expired before anyone answered it.
``decision:<id>:superseded`` (actor "controller (planning not started)")  event  This question was closed because planning could not be started. Anything you sent for it did not reach the planner and was not used. (FC-33.4a)
``audit:<id>`` REQUEST_SORTED         controller  The request was sorted as work. / ... as a question.
TASK_APPROVED (SHADOW mode)           event       Approved: {objective}. ... nothing was merged ... (FC-33.2; an approval that carries a direction is told by that direction's message, "Approved with direction: {direction}")
REQUEST_ANALYSIS_SKIPPED              controller  Planning continues with the text that could be read here. Pictures, and documents that could not be read as text, were not analyzed ...
REQUEST_SORT_UNAVAILABLE              controller  The controller could not tell whether this is a question or work, so you were asked to choose.
REQUEST_ANSWERED                      controller  The question was answered. Nothing was created or changed.
``request:<id>:answer`` (from REQUEST_ANSWERED)  event  the answer's own text (model text, author ``answer:<connection>``; refs ``endpoint``, ``model``, ``truncated``: "yes" when cut short)
REQUEST_ANSWER_FAILED                 controller  The question could not be answered.
REQUEST_CANCELLED                     controller  The request was canceled.
REQUEST_SWITCHED                      controller  The request was switched to a question. / ... to work.
REQUEST_CLOUD_ALLOWED                 controller  Cloud planning and review were allowed for this request.
REQUEST_CLOUD_REVOKED                 controller  Cloud use for this request was stopped.
REQUEST_CLARIFICATION_ANSWERED        controller  The planner's question was answered and the request is being planned again.
REQUEST_PLANNING_NOT_STARTED            controller  The request could not be sent to the planner because of an unexpected problem inside the controller ... marked failed ... send the request again as a new request (FC-33.4a); + "The plan you were reviewing for it was discarded." when a plan was discarded; + one sentence per kind of plan that could not be removed (waiting to be confirmed / still being made / already confirmed / unknown), each naming where the person can act
REQUEST_CONFIRMED                     controller  The plan was confirmed.
REQUEST_REPLANNED                     controller  A corrected plan was requested because the confirmed plan could not run.
REQUEST_REPLAN_CONFIRMED              controller  The corrected plan was confirmed and the earlier unfinished steps were canceled.
TASK_STATE_CHANGED to RUNNING         event       A step started: {objective}.
... to HUMAN_APPROVAL_REQUIRED or    event       A step is ready for your review: {objective}.
PUBLICATION_REVIEW_REQUIRED
... to ACCEPTED                       event       A step finished and was accepted: {objective}.
... to READY_FOR_MANUAL_PUBLICATION   event       A step was approved and is ready for you to publish: {objective}.
... to FAILED                         event       A step failed a controller check: {objective}.
... to CANCELED                       event       A step was canceled: {objective}.
... to REWORK                         event       A step needs another attempt: {objective}.
RETRY_DECISION_RECORDED (FAIL)        event       A step used up its retries and waits for you: {objective}. Retry it with direction or cancel it.
... to REWORK by a person's intent    event       Sent back with direction: {reason} (step: {objective})
AGENT_QUESTION_ASKED                  event       the agent's question (model text, author ``agent:<task>``)
AGENT_QUESTION_ANSWERED               event       A person answered the agent's question: {answer}  (none when the answer was written to the question's decision: its answer message is the one record, FC-33.4)
AGENT_QUESTION_EXPIRED / _ABANDONED   event       The agent stopped waiting before the answer arrived, so the answer was not used: {answer} (only for a question that had a saved answer never delivered, FC-33.4)
``hold:<event_id>`` HOLD              event       A step was put on hold ...: {reason}  /  RELEASE: A step was released from hold: {reason}
``review:<sequence_id>``              controller  Automated review passed / found problems with / asked a person to decide on a step ...
====================================  ==========  =======================================================================

Event types and states not in the table are ignored.  The decision messages (``decision``, ``decision_answer``) are written by the decision store, not by this projector.

**Attachments (FC-32.3).**  A person's message may carry files: the request's own text (the files attached at submission), a direction (the files sent with it) and a queued instruction (the files it
holds).  A read adds ``attachments`` to such a message when it has any: each file's name, type, size, whether its text was read here (``parse``, ``parse_words``) and its download address.  The list is looked up
when the thread is read, never stored in the message (so a purged or removed document shows as removed, and a rebuilt thread is the same); it carries no content, digest or path.  Whether a reader may
download a file is judged again by the download itself.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
import threading
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Protocol

from . import accounts as acc
from . import task_names, work_where
from .security import redact_text

LOG = logging.getLogger("forgecommand")
POLICY = "project-messages-1"
STOPPED_STEP_REF = "stopped_step"      # RC-RUNNER-EXIT: a line with this reference ("yes") is a step that waits for a person; the thread adds its Retry and Cancel buttons
KINDS = ("operator", "controller", "controller_explained", "decision", "decision_answer", "event")
MAX_ENTRY_CHARS = 20_000          # what a person may type into one message (an instruction, a direction); a request's own text has its own, larger limit
MAX_BODY_CHARS = 100_000          # what the table holds whole (a request's text is at most this long)
PAGE_DEFAULT, PAGE_MAX = 50, 200
SEARCH_DEFAULT, SEARCH_MAX, SEARCH_QUERY_MAX = 20, 50, 200
SEARCH_WINDOW = 20_000            # a search looks at the newest this many messages of one project
SOURCE_ROWS_PER_PASS = 500
LINKS_PER_PASS = 200
SUBJECTS_PER_PASS = 50            # work projects looked at in a pass to record what they were started on
UNPLACED_DISTANCE = 1_000         # a row that still cannot be placed after this many newer rows were passed is skipped and counted
SWEEP_SECONDS = 5.0
ANSWER_INTENT_GRACE_SECONDS = 600      # (FC-33.4) how long a written answer that is still being applied holds back the thread messages it would repeat; after that the messages are written as they are
QUOTE_CHARS = 300                 # a quoted reason, finding or objective in a fixed sentence

# --- the fixed sentences (American English; no model or vendor names)
WORDING: dict[str, str] = {
    "sorted_work": "The request was sorted as work.",
    "sorted_question": "The request was sorted as a question.",
    "sort_unavailable": "The controller could not tell whether this is a question or work, so you were asked to choose.",
    "answered": "The question was answered. Nothing was created or changed.",
    "answer_failed": "The question could not be answered.",
    "cancelled": "The request was canceled.",
    "switched_work": "The request was switched to work.",
    "switched_question": "The request was switched to a question.",
    "cloud_allowed": "Cloud planning and review were allowed for this request.",
    "cloud_revoked": "Cloud use for this request was stopped.",
    "analysis_skipped": "Planning continues with the text that could be read here. Pictures, and documents that could not be read as text, were not analyzed and were not sent to the cloud.",
    "clarification_answered": "The planner's question was answered and the request is being planned again.",
    "planning_not_started": "The request could not be sent to the planner because of an unexpected problem inside the controller. Planning did not start, so any words you sent for it did not reach the planner "
                            "and were not used, and nothing was sent again. The request was stopped (marked failed). To try again, send the request, with your words, again as a new request in this project.",
    "planning_not_started_discarded": "The plan you were reviewing for it was discarded.",
    "planning_not_started_left_ready": "A plan for this request is waiting to be confirmed and could not be discarded. Do not confirm it. Discard it under User attention required on the Work page "
                                       "(or with forgecommand attention), or leave it: a plan nobody confirms expires after 30 minutes.",
    "planning_not_started_left_planning": "A plan for this request may still be being made, and the controller could not stop it. There is nothing to discard until it is ready. If it then appears under "
                                          "User attention required on the Work page as waiting to be confirmed, do not confirm it: discard it there, or leave it to expire after 30 minutes.",
    "planning_not_started_left_confirmed": "A plan for this request was already confirmed, so it cannot be discarded and its steps may have started. They are not listed on this request. Open the Agent Map, "
                                           "find its steps there, and stop the ones you do not want.",
    "planning_not_started_left_unknown": "The controller could not check whether a plan was made for this request. Look under User attention required on the Work page for a plan waiting to be confirmed; "
                                         "do not confirm one you did not mean to keep, and discard it there.",
    "decision_unused": "This question was closed because planning could not be started. Anything you sent for it did not reach the planner and was not used.",
    "confirmed": "The plan was confirmed.",
    "replanned": "A corrected plan was requested because the confirmed plan could not run.",
    "replan_confirmed": "The corrected plan was confirmed and the earlier unfinished steps were canceled.",
    "step_running": "A step started: {objective}.",
    "step_review": "A step is ready for your review: {objective}.",
    "step_accepted": "A step finished and was accepted: {objective}.",
    "step_publish": "A step was approved and is ready for you to publish: {objective}.",
    "step_failed": "A step failed a controller check: {objective}.",
    "step_cancelled": "A step was canceled: {objective}.",
    "step_rework": "A step needs another attempt: {objective}.",
    "step_budget_spent": "A step used up its retries and waits for you: {objective}. Retry it with direction or cancel it.",
    "step_stopped": "A step stopped and waits for you (attempt {attempt} of {limit}): {objective}. Retry it with direction or cancel it.",
    "step_no_result": "The agent stopped without returning a result (attempt {attempt} of {limit}), so there is nothing to review: {objective}. Retry it with direction or cancel it.",
    "step_no_result_spent": "The agent stopped without returning a result and the step has no attempts left ({attempt} of {limit}), so there is nothing to review: {objective}. Retry it with direction or cancel it.",
    "step_sent_back": "Sent back with direction: {reason} (step: {objective})",
    "step_approved_shadow": "Approved: {objective}. ForgeCommand is in SHADOW mode, so nothing was merged, pushed or published.",
    "approved_with_direction": "Approved with direction: {direction}",
    "approval_direction_failed": "A person approved a step ({objective}), but the direction sent with it was not delivered: {reason} The approval stands.",
    "agent_answered": "A person answered the agent's question: {answer}",
    "agent_answer_unused": "The agent stopped waiting before the answer arrived, so the answer was not used: {answer} If it still matters, send a direction.",
    "hold_finish": "A step was put on hold; it stops when its current step finishes. Reason: {reason}",
    "hold_interrupt": "A step was put on hold and its running attempt was interrupted. Reason: {reason}",
    "hold_release": "A step was released from hold. Reason: {reason}",
    "review_pass": "Automated review passed a step.",
    "review_rework": "Automated review found problems with a step, so it needs another attempt: {finding}",
    "review_escalate": "Automated review asked a person to decide on a step: {finding}",
    "renamed": "The project was renamed from \"{old}\" to \"{new}\".",
    "project_paused": "A person paused the work project. Nothing new of it starts until it is resumed; steps already running finish, and nothing is canceled. Reason: {reason}",
    "project_resumed": "A person resumed the work project. Its steps start again. A step held on its own stays held. Reason: {reason}",
    "project_ended": "A person ended the work project. Its unfinished work was canceled, its queued instructions were withdrawn, and the work already produced is kept. Reason: {reason}",
    "project_continued": "A person continued the work project. It is active again; work that was canceled does not restart by itself.",
    "project_archived": "A person archived the project. It is read-only until it is unarchived.",
    "project_unarchived": "A person unarchived the project. It is back in the state it had.",
    "project_deleted": "A person deleted the project. Its owner can recover it until its purge date.",
    "project_recovered": "A person recovered the project. It is back in the state it had.",
    "group_joined": "Repository {repository} joined the repository group this project follows, so it was linked to this project.",
    "group_left": "Repository {repository} left the repository group this project follows, so it was unlinked from this project.",
    "group_gone": "The repository group this project was started on was deleted or replaced. The project keeps its repositories; link or unlink them by hand.",
    "group_links_capped": "The repository group has more repositories than a project can link ({limit}), so some were not linked. Link the ones you need by hand.",
    "group_follow_backfill": "This project now follows the repository group it was started on: repositories that join the group are linked to it, and ones that leave it are unlinked if the group linked "
                             "them. Links a person made stay as they are.",
    "instruction_started": "The next queued instruction started as a new request.",
    "instruction_applied": "A queued instruction is done: its request ended as {state}.",
    "instruction_withdrawn": "A queued instruction was withdrawn.",
    "instruction_access_lost": "A queued instruction was withdrawn because the person who queued it no longer has the access it needs. Nothing was started.",
    "instruction_project_inactive": "A queued instruction was withdrawn because the project is not active. Nothing was started.",
    "instruction_refused": "A queued instruction was withdrawn because the controller refused to start it: {reason} Nothing was started. Queue it again to retry.",
    "decision_answered": "Answered: {answer}",
    "decision_answered_above": "Answered with the words above.",
    "instruction_hold_prompt": "A queued instruction could not be started: {reason} The {n} instructions after it are waiting so they do not run without it. Continue with them, or withdraw them.",
    "instruction_hold_prompt_one": "A queued instruction could not be started: {reason} The 1 instruction after it is waiting so it does not run without it. Continue with it, or withdraw it.",
    "instruction_hold_queued": "Waiting: an earlier instruction could not be started. Answer the question in the thread.",
    "decision_superseded": "This question was closed another way, so it needs no answer.",
    "decision_ended": "This question was closed and needs no answer. {why} Nothing was allowed, answered or sent.",
    "decision_expired": "This question expired before anyone answered it.",
    "plan_prompt": "The plan for this request is ready. Confirm it to start the work, or discard it.",
    "clarification_prompt": "The planner needs more information before it can plan this request:\n{questions}",
    "agent_prompt": "An agent working on a step asks:\n{question}",
    "recommended_label": "Confirm the plan",
    "alternative_label": "Discard the plan",
    "recommended_description": "Starts the work as planned.",
    "alternative_description": "Discards the plan. Nothing is started.",
}

# audit event type -> (wording key, or a function of the details) for the request events; the task and question events are handled by their own functions
_REQUEST_EVENTS: dict[str, str] = {
    "REQUEST_SORT_UNAVAILABLE": "sort_unavailable", "REQUEST_ANSWERED": "answered", "REQUEST_ANSWER_FAILED": "answer_failed", "REQUEST_CANCELLED": "cancelled",
    "REQUEST_CLOUD_ALLOWED": "cloud_allowed", "REQUEST_CLOUD_REVOKED": "cloud_revoked", "REQUEST_CLARIFICATION_ANSWERED": "clarification_answered", "REQUEST_ANALYSIS_SKIPPED": "analysis_skipped",
    "REQUEST_PLANNING_NOT_STARTED": "planning_not_started",
    "REQUEST_CONFIRMED": "confirmed", "REQUEST_REPLANNED": "replanned", "REQUEST_REPLAN_CONFIRMED": "replan_confirmed",
}
_STEP_STATES: dict[str, str] = {
    "RUNNING": "step_running", "HUMAN_APPROVAL_REQUIRED": "step_review", "PUBLICATION_REVIEW_REQUIRED": "step_review", "ACCEPTED": "step_accepted",
    "READY_FOR_MANUAL_PUBLICATION": "step_publish", "FAILED": "step_failed", "CANCELED": "step_cancelled", "REWORK": "step_rework",
}
_AUDIT_TYPES = tuple(sorted({*_REQUEST_EVENTS, "REQUEST_SORTED", "REQUEST_SWITCHED", "TASK_STATE_CHANGED", "RETRY_DECISION_RECORDED", "TASK_APPROVED", "AGENT_QUESTION_ASKED", "AGENT_QUESTION_ANSWERED", "AGENT_QUESTION_EXPIRED", "AGENT_QUESTION_ABANDONED"}))

# --- the statements the reads use, kept here so a test can ask SQLite how it runs them
LATEST_SQL = "SELECT COALESCE(MAX(seq),0) FROM project_messages WHERE work_project_id=?"
COLUMNS = "seq,message_id,kind,author,model_text,body,refs_json,created_at"
PAGE_AFTER_SQL = f"SELECT {COLUMNS} FROM project_messages WHERE work_project_id=? AND seq>? ORDER BY seq ASC LIMIT ?"
PAGE_BEFORE_SQL = f"SELECT {COLUMNS} FROM project_messages WHERE work_project_id=? AND seq<? ORDER BY seq DESC LIMIT ?"
PAGE_NEWEST_SQL = f"SELECT {COLUMNS} FROM project_messages WHERE work_project_id=? ORDER BY seq DESC LIMIT ?"
SEARCH_SQL = f"SELECT {COLUMNS} FROM project_messages WHERE work_project_id=? AND seq>? AND body LIKE ? ESCAPE '\\' ORDER BY seq DESC LIMIT ?"

_MESSAGE_ID = re.compile(r"^m-[0-9a-f]{16}$")
_LIKE_SPECIAL = re.compile(r"([\\%_])")


class MessageInvalid(ValueError):
    """The options of a read are not usable; the text is plain words for the person."""


class MessageNotFound(LookupError):
    """The message named by ``around`` is not in this work project (or does not exist); the same answer for both."""


def _stamp(clock: Callable[[], datetime] | None = None) -> str:
    return (clock() if clock else datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds")


def quote(text: Any, limit: int = QUOTE_CHARS) -> str:
    """Free text as it goes into a fixed sentence: one line, redacted, cut at ``limit`` characters (the full text stays where it came from)."""
    flat = " ".join(str(text or "").split())
    flat = redact_text(flat)
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


# ============================================================================================================ the store
def append(connection: sqlite3.Connection, work_project_id: str, kind: str, author: str, body: str, source_event: str, *, refs: Mapping[str, str] | None = None,
           model_text: bool = False, created_at: str | None = None, clock: Callable[[], datetime] | None = None) -> int | None:
    """Write one message inside the caller's transaction.  Returns its ``seq``, or ``None`` when ``source_event`` was already written for this project (nothing is changed then).

    The body is stored whole; it must be 1 to 100,000 characters (the entry points that take a person's typing hold it to 20,000)."""
    if kind not in KINDS:
        raise ValueError(f"unknown message kind {kind!r}")
    if not 1 <= len(body) <= MAX_BODY_CHARS:
        raise ValueError("a message body is 1 to 100,000 characters")
    if connection.execute("SELECT 1 FROM project_messages WHERE work_project_id=? AND source_event=?", (work_project_id, source_event)).fetchone() is not None:
        return None
    if connection.execute("SELECT 1 FROM work_project_purges WHERE work_project_id=? AND finished_at IS NOT NULL", (work_project_id,)).fetchone() is not None:
        return None      # (FC-32.1a: a purged project keeps only its tombstone; nothing is written to its thread again, not even by a rebuild from the events that were kept)
    seq = int(connection.execute(LATEST_SQL, (work_project_id,)).fetchone()[0]) + 1
    connection.execute(
        "INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (work_project_id, seq, "m-" + secrets.token_hex(8), kind, author, 1 if model_text else 0, body, json.dumps(dict(refs or {}), sort_keys=True, separators=(",", ":")),
         source_event, created_at or _stamp(clock)))
    connection.execute("UPDATE work_projects SET last_activity_at=max(last_activity_at,?) WHERE work_project_id=?", (created_at or _stamp(clock), work_project_id))
    return seq


def _render(row: sqlite3.Row) -> dict[str, Any]:
    try:
        refs = json.loads(str(row["refs_json"]))
    except ValueError:
        refs = {}
    return {"message_id": str(row["message_id"]), "seq": int(row["seq"]), "kind": str(row["kind"]), "author": str(row["author"]), "model_text": bool(row["model_text"]),
            "body": str(row["body"]), "refs": refs if isinstance(refs, dict) else {}, "created_at": str(row["created_at"])}


def with_attachments(connection: sqlite3.Connection, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add ``attachments`` to the person's messages that carry files (see the module text).  One query for each kind of message that has any; the messages are changed in place and returned."""
    from .documents import Documents
    instructions = {m["refs"]["instruction"] for m in messages if m["kind"] == "operator" and isinstance(m["refs"].get("instruction"), str)}
    directions = {m["refs"]["direction"] for m in messages if m["kind"] == "operator" and isinstance(m["refs"].get("direction"), str)}
    requests = {m["refs"]["request"] for m in messages if m["kind"] == "operator" and isinstance(m["refs"].get("request"), str) and not m["refs"].get("direction")}
    held: dict[str, list[dict[str, Any]]] = {}
    for key, ids, sql in (("instruction", sorted(instructions), "SELECT l.instruction_id AS ref, d.* FROM project_instruction_documents l JOIN request_documents d ON d.document_id=l.document_id WHERE l.instruction_id IN ({marks}) ORDER BY l.rowid"),
                          ("direction", sorted(directions), "SELECT d.direction_id AS ref, d.* FROM request_documents d WHERE d.direction_id IN ({marks}) ORDER BY d.attached_at, d.rowid"),
                          ("request", sorted(requests), "SELECT d.request_id AS ref, d.* FROM request_documents d WHERE d.request_id IN ({marks}) AND d.direction_id IS NULL ORDER BY d.attached_at, d.rowid")):
        for start in range(0, len(ids), 400):
            chunk = ids[start:start + 400]
            for row in connection.execute(sql.format(marks=",".join("?" * len(chunk))), tuple(chunk)).fetchall():
                held.setdefault(f"{key}:{row['ref']}", []).append(Documents.attachment_view(row))
    for message in messages:
        if message["kind"] != "operator":
            continue
        refs = message["refs"]
        found = (held.get(f"instruction:{refs['instruction']}") if isinstance(refs.get("instruction"), str) else
                 held.get(f"direction:{refs['direction']}") if isinstance(refs.get("direction"), str) else
                 held.get(f"request:{refs['request']}") if isinstance(refs.get("request"), str) else None)
        if found:
            message["attachments"] = found
    return messages


def clean_limit(value: Any, default: int, maximum: int) -> int:
    if value is None:
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise MessageInvalid("limit must be a whole number.") from None
    if number < 1:
        raise MessageInvalid("limit must be at least 1.")
    return min(number, maximum)


def clean_cursor(value: Any, name: str) -> int | None:
    if value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise MessageInvalid(f"{name} must be a message number (seq), a whole number from 1.") from None
    if number < 0:
        raise MessageInvalid(f"{name} must be a message number (seq), a whole number from 1.")
    return number


class ProjectMessages:
    """The reads of a work project's thread.  They open a read snapshot and never write."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def latest_seq(self, work_project_id: str, connection: sqlite3.Connection | None = None) -> int:
        if connection is not None:
            return int(connection.execute(LATEST_SQL, (work_project_id,)).fetchone()[0])
        with self.db.transaction(immediate=False) as opened:
            return int(opened.execute(LATEST_SQL, (work_project_id,)).fetchone()[0])

    def page(self, work_project_id: str, *, after: Any = None, before: Any = None, limit: Any = None, around: Any = None) -> dict[str, Any]:
        """A page of at most ``limit`` (default 50, at most 200) messages, ascending by ``seq``.  ``after`` and ``before`` are message numbers and exclusive of each other; neither gives the newest page.

        ``has_more`` says whether more messages exist beyond the page in the direction it was read (later ones for ``after``, earlier ones otherwise).

        ``around`` (FC-31.2) is a message id (``m-`` and 16 hex characters) of this work project: the page holds that message with about half the page before it and half after (the page slides when the
        message is near either end).  It excludes ``after`` and ``before``.  The rows are the same; ``around`` names the message, ``has_more_before`` and ``has_more_after`` say which directions go on, and
        ``has_more`` is true when either does.  A message of another project, or none, is ``MessageNotFound`` (the same answer for both)."""
        if around is not None:
            if after is not None or before is not None:
                raise MessageInvalid("Give around by itself, or after or before, not both.")
            return self._around(work_project_id, around, limit)
        after_seq, before_seq = clean_cursor(after, "after"), clean_cursor(before, "before")
        if after_seq is not None and before_seq is not None:
            raise MessageInvalid("Give either after or before, not both.")
        size = clean_limit(limit, PAGE_DEFAULT, PAGE_MAX)
        with self.db.transaction(immediate=False) as connection:
            latest = self.latest_seq(work_project_id, connection)
            if after_seq is not None:
                rows = connection.execute(PAGE_AFTER_SQL, (work_project_id, after_seq, size + 1)).fetchall()
                more = len(rows) > size
                rows = rows[:size]
            else:
                rows = connection.execute(PAGE_BEFORE_SQL if before_seq is not None else PAGE_NEWEST_SQL,
                                          (work_project_id, before_seq, size + 1) if before_seq is not None else (work_project_id, size + 1)).fetchall()
                more = len(rows) > size
                rows = list(reversed(rows[:size]))
            messages = with_attachments(connection, [_render(row) for row in rows])
        return {"messages": messages, "first_seq": messages[0]["seq"] if messages else None, "last_seq": messages[-1]["seq"] if messages else None, "latest_seq": latest, "has_more": more}

    def _around(self, work_project_id: str, message_id: Any, limit: Any) -> dict[str, Any]:
        if not isinstance(message_id, str) or not _MESSAGE_ID.fullmatch(message_id):
            raise MessageInvalid("around is a message id such as m-0123456789abcdef.")
        size = clean_limit(limit, PAGE_DEFAULT, PAGE_MAX)
        with self.db.transaction(immediate=False) as connection:
            latest = self.latest_seq(work_project_id, connection)
            target = connection.execute(f"SELECT {COLUMNS} FROM project_messages WHERE work_project_id=? AND message_id=?", (work_project_id, message_id)).fetchone()
            if target is None:
                raise MessageNotFound("That message is not in this project.")
            seq = int(target["seq"])
            earlier = connection.execute(PAGE_BEFORE_SQL, (work_project_id, seq, size)).fetchall()      # (nearest first)
            later = connection.execute(PAGE_AFTER_SQL, (work_project_id, seq, size)).fetchall()
        want_before = size // 2
        want_after = size - 1 - want_before
        if len(earlier) < want_before:
            take_before = len(earlier)
            take_after = min(len(later), size - 1 - take_before)
        elif len(later) < want_after:
            take_after = len(later)
            take_before = min(len(earlier), size - 1 - take_after)
        else:
            take_before, take_after = want_before, want_after
        rows = list(reversed(earlier[:take_before])) + [target] + later[:take_after]
        with self.db.transaction(immediate=False) as connection:
            messages = with_attachments(connection, [_render(row) for row in rows])
        more_before, more_after = len(earlier) > take_before, len(later) > take_after
        return {"messages": messages, "first_seq": messages[0]["seq"], "last_seq": messages[-1]["seq"], "latest_seq": latest, "has_more": more_before or more_after,
                "around": message_id, "has_more_before": more_before, "has_more_after": more_after}

    def search(self, work_project_id: str, query: Any, limit: Any = None) -> dict[str, Any]:
        """The newest messages whose body contains ``query`` (1 to 200 characters, matched as plain text, ignoring ASCII case), newest first, at most 50.

        Only the newest 20,000 messages of the project are searched (``complete`` is false when older ones exist that were not looked at)."""
        if not isinstance(query, str) or not 1 <= len(query) <= SEARCH_QUERY_MAX or any(ord(ch) < 32 for ch in query):
            raise MessageInvalid(f"q must be 1 to {SEARCH_QUERY_MAX} characters of text.")
        size = clean_limit(limit, SEARCH_DEFAULT, SEARCH_MAX)
        pattern = "%" + _LIKE_SPECIAL.sub(r"\\\1", query) + "%"
        with self.db.transaction(immediate=False) as connection:
            latest = self.latest_seq(work_project_id, connection)
            floor = max(0, latest - SEARCH_WINDOW)
            rows = connection.execute(SEARCH_SQL, (work_project_id, floor, pattern, size)).fetchall()
            found = with_attachments(connection, [_render(row) for row in rows])
        return {"messages": found, "query": query, "latest_seq": latest, "complete": floor == 0}


# ============================================================================================================ cursors
def _cursor(connection: sqlite3.Connection, source: str) -> int:
    row = connection.execute("SELECT position FROM project_projector_cursors WHERE source=?", (source,)).fetchone()
    return 0 if row is None else int(row[0])


def _set_cursor(connection: sqlite3.Connection, source: str, position: int, now: str) -> None:
    connection.execute("INSERT INTO project_projector_cursors(source,position,updated_at) VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET position=excluded.position,updated_at=excluded.updated_at",
                       (source, position, now))


def unplaced_count(db: Any) -> int:
    """How many source rows the projector skipped because they could not be placed in any work project (the ``projector_unplaced`` counter of the read model)."""
    rows = db.query("SELECT position FROM project_projector_cursors WHERE source='unplaced'")
    return int(rows[0]["position"]) if rows else 0


# ============================================================================================================ the projector
DONE, WAIT = "done", "wait"      # what a handler says about one source row: finished (written, or nothing to write), or not placeable yet


class RequestSource(Protocol):
    """Where the request files are read from (the request flow adapts itself to this; the projector never learns the file layout)."""

    def ids(self) -> list[str]: ...

    def load(self, request_id: str) -> dict[str, Any] | None: ...


class ProjectProjector:
    """Turns the controller's existing records into the threads of work projects, and links request files to work projects.  See the module description."""

    def __init__(self, db: Any, requests: RequestSource, clock: Callable[[], datetime] | None = None, *, extra_parts: Callable[[], list[Callable[[], dict[str, int]]]] | None = None) -> None:
        self.db = db
        self.requests = requests
        self._extra_parts = extra_parts      # passes that run after the sources (the instruction runner, the decision mirror); they report counts like the others
        self._clock = clock or (lambda: datetime.now(UTC))
        self._run_lock = threading.Lock()      # one pass at a time
        self._gate = threading.Lock()          # the sweep thread's bookkeeping (never held while a pass runs)
        self._written = 0
        self._subjects_settled: set[str] = set()      # (FC-32.1b: projects whose earliest request finished without saying what it was about)
        self._purged_requests: set[str] = set()      # (FC-32.1a: request files that name a purged work project; the linker leaves them alone, and does not read them again)
        self._sweeper: threading.Thread | None = None
        self._last_sweep: datetime | None = None
        self._stopping = False      # set by stop(): no new pass is started
        self._sources: list[tuple[str, str, Callable[[sqlite3.Connection, sqlite3.Row], str]]] = [
            ("audit", "SELECT audit_id AS pos, * FROM audit_events WHERE audit_id>? AND audit_id<=? ORDER BY audit_id LIMIT ?", self._handle_audit),
            ("direction", "SELECT rowid AS pos, * FROM request_directions WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT ?", self._handle_direction),
            ("hold", "SELECT event_id AS pos, * FROM task_hold_events WHERE event_id>? AND event_id<=? ORDER BY event_id LIMIT ?", self._handle_hold),
            ("review", "SELECT sequence_id AS pos, decision_id, task_id, attempt_id, decision, findings_json, created_at FROM review_decisions WHERE sequence_id>? AND sequence_id<=? "
                       "ORDER BY sequence_id LIMIT ?", self._handle_review),
            ("request", "SELECT rowid AS pos, request_id, work_project_id FROM work_project_requests WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT ?", self._handle_request_text),
            ("project_event", "SELECT event_id AS pos, work_project_id, kind, detail_json, created_at FROM work_project_events WHERE event_id>? AND event_id<=? ORDER BY event_id LIMIT ?",
             self._handle_project_event),
            ("project_hold", "SELECT event_id AS pos, event_id FROM work_project_holds WHERE event_id>? AND event_id<=? ORDER BY event_id LIMIT ?", self._handle_project_hold),
            ("instruction_event", "SELECT event_id AS pos FROM project_instruction_events WHERE event_id>? AND event_id<=? ORDER BY event_id LIMIT ?", self._handle_instruction_event),
            ("decision_event", "SELECT event_id AS pos FROM decision_events WHERE event_id>? AND event_id<=? ORDER BY event_id LIMIT ?", self._handle_decision_event),
            ("answer", "SELECT audit_id AS pos, audit_id, details_json, occurred_at FROM audit_events WHERE event_type='REQUEST_ANSWERED' AND audit_id>? AND audit_id<=? ORDER BY audit_id LIMIT ?",
             self._handle_answer),      # (RC-ANSWER-IN-THREAD: its own cursor, which starts at 0, so answers recorded before this source existed are written on the next pass)
        ]

    # ---- one pass
    def run_once(self) -> dict[str, int]:
        """One bounded pass: the linker, then each source.  Returns how many request files were linked and messages written.  Safe to call at any time and from tests; a fault in one part never
        stops the others (it is logged by the caller's warning, and the part is tried again on the next pass)."""
        counts = {"linked": 0, "messages": 0, "skipped": 0}
        with self._run_lock:
            for part in (self._link, *(lambda s=s: self._run_source(*s) for s in self._sources), self._subjects, self._follow_groups, *(self._extra_parts() if self._extra_parts else ())):
                try:
                    done = part()
                except Exception as exc:  # noqa: BLE001 - one part failing must not stop the others; it is tried again on the next pass
                    LOG.warning("work project messages: part of a projection pass failed (%s)", type(exc).__name__)
                    continue
                for key, number in done.items():
                    counts[key] = counts.get(key, 0) + number
        return counts

    def start_sweep(self, *, wait: bool = False) -> bool:
        """Start a pass on its own thread when one is due (at most every five seconds) and none is running; return at once.  ``wait`` is for tests."""
        now = self._clock()
        with self._gate:
            if self._stopping or (self._sweeper is not None and self._sweeper.is_alive()) or (self._last_sweep is not None and (now - self._last_sweep).total_seconds() < SWEEP_SECONDS):
                return False
            thread = threading.Thread(target=self._guarded, name="forgecommand-project-projector", daemon=True)
            thread.start()      # (started under the gate, then recorded: stop() never sees a recorded thread that is not started; the pass never takes the gate)
            self._sweeper = thread
            self._last_sweep = now
        if wait:
            thread.join()
        return True

    def stop(self, timeout: float = 3.0) -> bool:
        """Start no further pass and wait up to ``timeout`` seconds for a running one to end (serve() calls this at shutdown, so nothing writes after it returns).  Returns whether it ended."""
        with self._gate:
            self._stopping = True
            thread = self._sweeper
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
            return not thread.is_alive()
        return True

    def _guarded(self) -> None:
        try:
            self.run_once()
        except Exception:  # noqa: BLE001 - a projection problem must never stop the controller loop
            LOG.warning("work project messages could not be projected")

    def _run_source(self, name: str, select: str, handler: Callable[[sqlite3.Connection, sqlite3.Row], str]) -> dict[str, int]:
        """One source: new rows after the frontier, then a retry window for rows that could not be placed.  ``name`` is the cursor (the frontier); ``name:floor`` is the oldest row not yet resolved."""
        skipped = 0
        self._written = 0
        now = _stamp(self._clock)
        with self.db.transaction() as connection:
            frontier, floor = _cursor(connection, name), _cursor(connection, name + ":floor")
            floor = min(floor, frontier)
            fresh = connection.execute(select, (frontier, 2**62, SOURCE_ROWS_PER_PASS)).fetchall()
            unresolved: list[int] = []
            for row in fresh:
                if handler(connection, row) == WAIT:
                    unresolved.append(int(row["pos"]))
            new_frontier = int(fresh[-1]["pos"]) if fresh else frontier
            window_end: int | None = None
            if floor < frontier:
                again = connection.execute(select, (floor, frontier, SOURCE_ROWS_PER_PASS)).fetchall()
                for row in again:
                    if handler(connection, row) == WAIT:
                        unresolved.append(int(row["pos"]))
                if len(again) >= SOURCE_ROWS_PER_PASS:
                    window_end = int(again[-1]["pos"])
            unresolved = sorted(set(unresolved))
            while unresolved and new_frontier - unresolved[0] > UNPLACED_DISTANCE:      # (the oldest first, so the floor always passes a row that was skipped and it is never counted twice)
                unresolved.pop(0)
                skipped += 1
            new_floor = (unresolved[0] - 1) if unresolved else new_frontier
            if window_end is not None:
                new_floor = min(new_floor, window_end)
            _set_cursor(connection, name, new_frontier, now)
            _set_cursor(connection, name + ":floor", max(floor, new_floor), now)
            if skipped:
                _set_cursor(connection, "unplaced", _cursor(connection, "unplaced") + skipped, now)
        return {"messages": self._written, "skipped": skipped}

    @staticmethod
    def _stopped_wording(connection: sqlite3.Connection, task_id: str, details: Mapping[str, Any], reason: str) -> tuple[str, int, int]:
        """(wording key, attempt number, attempt limit) for a step that stopped for a person (RC-RUNNER-EXIT).  "Used up its retries" is said only when the attempts are spent; a runner that
        ended with no result says so, and that there is nothing to review."""
        found = connection.execute("SELECT current_attempt,attempt_limit FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        attempt, limit = (int(found[0] or 0), int(found[1] or 0)) if found is not None else (0, 0)
        spent = reason.startswith(("retry budget exhausted", "task attempt limit reached")) or (limit > 0 and attempt >= limit)
        if details.get("failure_class") == "MISSING_RESULT":
            return ("step_no_result_spent" if spent else "step_no_result"), attempt, limit
        return ("step_budget_spent" if spent else "step_stopped"), attempt, limit

    def _add(self, connection: sqlite3.Connection, *args: Any, **kwargs: Any) -> None:
        if append(connection, *args, **kwargs) is not None:
            self._written += 1

    # ---- placement
    @staticmethod
    def _request_project(connection: sqlite3.Connection, request_id: Any) -> str | None:
        if not isinstance(request_id, str):
            return None
        row = connection.execute("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,)).fetchone()
        return None if row is None else str(row[0])

    def _task_project(self, connection: sqlite3.Connection, task_id: Any) -> tuple[str, str] | str | None:
        """(work project, request) the task belongs to; ``None`` when the task is not part of any plan (nothing to place); ``WAIT`` when its plan is not linked to a work project yet."""
        if not isinstance(task_id, str):
            return None
        node = connection.execute("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone()
        if node is None:
            return None
        plan_id = str(node[0])
        row = connection.execute("SELECT work_project_id,request_id FROM work_project_plans WHERE plan_id=?", (plan_id,)).fetchone()
        if row is not None:
            return str(row[0]), str(row[1])
        link = connection.execute("SELECT request_id FROM request_plan_links WHERE objective_plan_id=?", (plan_id,)).fetchone()
        if link is None:
            return WAIT
        project = self._request_project(connection, link[0])
        if project is None:
            return WAIT
        self._record_plan(connection, plan_id, str(link[0]), project)
        return project, str(link[0])

    def _record_plan(self, connection: sqlite3.Connection, plan_id: str, request_id: str, project: str) -> None:
        connection.execute("INSERT OR IGNORE INTO work_project_plans(plan_id,request_id,work_project_id,recorded_at) VALUES(?,?,?,?)", (plan_id, request_id, project, _stamp(self._clock)))

    @staticmethod
    def _objective(connection: sqlite3.Connection, task_id: str) -> str:
        row = connection.execute("SELECT objective,display_name FROM tasks WHERE task_id=?", (task_id,)).fetchone()      # (FC-33.2: the task's name, unique within the project; a task never named shows its objective's first line)
        return quote(task_names.fallback_name(row[1], row[0]), 120) if row is not None else "a step"

    # ---- the handlers (each returns DONE or WAIT; a row with nothing to say is DONE)
    def _handle_audit(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        event = str(row["event_type"])
        if event not in _AUDIT_TYPES:
            return DONE
        try:
            details = json.loads(str(row["details_json"] or "{}"))
        except ValueError:
            details = {}
        if not isinstance(details, dict):
            details = {}
        key, when = f"audit:{int(row['audit_id'])}", str(row["occurred_at"])
        if event.startswith("REQUEST_"):
            request_id = details.get("request_id")
            project = self._request_project(connection, request_id)
            if project is None:
                return WAIT if isinstance(request_id, str) else DONE
            if event == "REQUEST_SORTED":
                text = WORDING["sorted_question"] if str(details.get("kind")) == "QUESTION" else WORDING["sorted_work"]
            elif event == "REQUEST_SWITCHED":
                text = WORDING["switched_question"] if str(details.get("kind")) == "QUESTION" else WORDING["switched_work"]
            else:
                text = WORDING[_REQUEST_EVENTS[event]]
                if event == "REQUEST_PLANNING_NOT_STARTED":      # FC-33.4a: what else is true of this stop, from the event's own facts (never from request or error text)
                    text = " ".join([text, *([WORDING["planning_not_started_discarded"]] if details.get("discarded") is True else []),
                                     *(WORDING[f"planning_not_started_left_{kind}"] for kind in ("ready", "planning", "confirmed", "unknown")
                                       if isinstance(details.get("plans_left"), list) and kind in details["plans_left"])])
            if event in ("REQUEST_CONFIRMED", "REQUEST_REPLANNED", "REQUEST_REPLAN_CONFIRMED"):
                for plan_id in (details.get("objective_plan_id"), details.get("replaced_plan_id")):
                    if isinstance(plan_id, str) and 1 <= len(plan_id) <= 200:
                        self._record_plan(connection, plan_id, str(request_id), project)
            self._add(connection, project, "controller", "controller", text, key, refs={"request": str(request_id)}, created_at=when)
            if event == "REQUEST_CONFIRMED":
                self._link_repositories(connection, project, str(request_id))
            return DONE
        task_id = row["task_id"]
        placed = self._task_project(connection, task_id)
        if placed is None:
            return DONE
        if placed == WAIT:
            return WAIT
        project, request_id = placed   # type: ignore[misc]
        refs = {"request": request_id, "task": str(task_id), **({"attempt": str(row["attempt_id"])} if row["attempt_id"] else {})}
        if event == "TASK_STATE_CHANGED":
            wording = _STEP_STATES.get(str(details.get("to")))
            if wording is None:
                return DONE
            reason = " ".join(str(row["reason"] or "").split())
            if wording == "step_rework" and row["intent_id"] and reason:      # FC-31.2: a person (through an intent) sent the step back, and said what to do differently; it never cancels
                said = reason[len("Sent back with the whole set: "):] if reason.startswith("Sent back with the whole set: ") else reason
                self._add(connection, project, "event", "controller", WORDING["step_sent_back"].format(reason=quote(said), objective=self._objective(connection, str(task_id))), key, refs=refs, created_at=when)
                return DONE
            text = WORDING[wording].format(objective=self._objective(connection, str(task_id)))
            if wording == "step_cancelled":      # RC-WORK-WHERE: say where the newest work is kept (the branch name stays in the reference; only an administrator's page shows it)
                branch = work_where.newest_branch(connection, str(task_id))
                if branch:
                    text, refs = f"{text} {work_where.PLAIN}", {**refs, work_where.BRANCH_REF: branch}
            self._add(connection, project, "event", "controller", text, key, refs=refs, created_at=when)
            return DONE
        if event == "RETRY_DECISION_RECORDED":      # a spent retry budget leaves the step in rework with nothing queued, so it waits for a person; only a final FAIL says so
            if details.get("action") == "FAIL" and details.get("failure_class") != "POLICY_DENIAL":
                wording, attempt, limit = self._stopped_wording(connection, str(task_id), details, str(row["reason"] or ""))
                text = WORDING[wording].format(objective=self._objective(connection, str(task_id)), attempt=attempt, limit=limit)
                stopped_refs = {**refs, STOPPED_STEP_REF: "yes"}
                branch = work_where.newest_branch(connection, str(task_id))      # RC-WORK-WHERE
                if branch:
                    text, stopped_refs = f"{text} {work_where.PLAIN}", {**stopped_refs, work_where.BRANCH_REF: branch}
                self._add(connection, project, "event", "controller", text, key, refs=stopped_refs, created_at=when)      # (the thread shows Retry and Cancel buttons on a line that carries this reference)
            return DONE
        if event == "TASK_APPROVED":      # FC-33.2: a SHADOW approval changes no state, so nothing else would say it happened.  One that carries a direction is told by the message of that direction instead.
            if details.get("rollout_mode") == "SHADOW" and not details.get("with_direction"):
                self._add(connection, project, "event", "controller", WORDING["step_approved_shadow"].format(objective=self._objective(connection, str(task_id))), key, refs=refs, created_at=when)
            return DONE
        question_id = details.get("question_id")
        if not isinstance(question_id, str):
            return DONE
        found = connection.execute("SELECT question,answer,replied_by,delivered_at FROM runtime_questions WHERE question_id=?", (question_id,)).fetchone()
        if found is None:
            return DONE
        if event == "AGENT_QUESTION_ASKED":
            self._add(connection, project, "event", f"agent:{task_id}", redact_text(str(found["question"])), f"question:{question_id}:asked", refs=refs, model_text=True, created_at=when)
        elif event in ("AGENT_QUESTION_EXPIRED", "AGENT_QUESTION_ABANDONED"):      # FC-33.4 (D3): a saved answer the agent never read is said plainly, whoever wrote it
            if found["answer"] is not None and found["delivered_at"] is None:
                self._add(connection, project, "event", "controller", WORDING["agent_answer_unused"].format(answer=quote(found["answer"], 300)), f"question:{question_id}:undelivered", refs=refs, created_at=when)
        elif found["answer"] is not None:
            settled = self._written_answer(connection, row["intent_id"])
            if settled == WAIT:
                return WAIT
            if settled == DONE:      # (the answer was written to the question's decision: its "Answered: ..." message is the one record)
                return DONE
            replied_by = str(found["replied_by"] or "")
            author = f"person:{member_of(self.db, replied_by, connection)}" if replied_by else "controller"
            self._add(connection, project, "event", author, WORDING["agent_answered"].format(answer=redact_text(str(found["answer"]))), f"question:{question_id}:answered", refs=refs, created_at=when)
        return DONE

    def _handle_answer(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        """RC-ANSWER-IN-THREAD: the model's answer to a question, as its own message after the fixed "The question was answered" line.  The text comes from the request record (``answer.text``),
        redacted, and is marked model text; the author names the answering connection, and ``refs`` carry the connection, the served model and whether the model cut the answer short.  The text is
        never logged.  A record with no answer text (an old or damaged file) writes nothing."""
        try:
            details = json.loads(str(row["details_json"] or "{}"))
        except ValueError:
            details = {}
        request_id = details.get("request_id") if isinstance(details, dict) else None
        project = self._request_project(connection, request_id)
        if project is None:
            return WAIT if isinstance(request_id, str) else DONE
        record = self.requests.load(str(request_id))
        answer = record.get("answer") if isinstance(record, dict) else None
        text = answer.get("text") if isinstance(answer, dict) else None
        if not isinstance(text, str) or not text.strip():
            return DONE
        body = redact_text(text)
        cut = len(body) > MAX_BODY_CHARS
        if cut:
            body = body[:MAX_BODY_CHARS]
        endpoint = " ".join(str(answer.get("endpoint_id") or "").split())[:120]
        model = " ".join(str(answer.get("model") or "").split())[:120]
        refs = {"request": str(request_id), **({"endpoint": endpoint} if endpoint else {}), **({"model": model} if model else {}),
                **({"truncated": "yes"} if cut or answer.get("truncated") is True else {})}
        self._add(connection, project, "event", f"answer:{endpoint}" if endpoint else "answer", body, f"request:{request_id}:answer", refs=refs, model_text=True,
                  created_at=str(answer.get("answered_at") or row["occurred_at"]))
        return DONE

    def _link_repositories(self, connection: sqlite3.Connection, project: str, request_id: str) -> None:
        """The repository (or the repositories of a group) the confirmed plan runs on become links of the request's project, source ``request``."""
        from . import projects
        record = self.requests.load(request_id)
        if record is None:
            return
        group = record.get("group") if isinstance(record.get("group"), Mapping) else {}
        members = [str(item) for item in (group.get("members") or [])]
        wanted = ([str(record["repository_id"])] if record.get("repository_id") else []) + members
        store = projects.WorkProjects(self.db, self._clock)
        for repository in dict.fromkeys(wanted):
            store.link_planned_repository(connection, project, repository, store.group_actor(record) if repository in members else "controller")      # (FC-32.1b: a group's members are recorded as the group's links)

    def _handle_request_text(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        """The request's own text as an operator message (written at submit and by the linker as well; here it makes a rebuild complete).  A request file that is gone leaves nothing to write."""
        from . import projects
        request_id, project = str(row["request_id"]), str(row["work_project_id"])
        if connection.execute("SELECT 1 FROM project_messages WHERE work_project_id=? AND source_event=?", (project, f"request:{request_id}:text")).fetchone() is not None:
            return DONE
        record = self.requests.load(request_id)
        if record is None:
            return DONE
        projects.WorkProjects._text_message(connection, request_id, project, str(record.get("text") or ""), member_of(self.db, str(record.get("principal_id") or ""), connection),
                                            str(record.get("created_at") or "") or None)
        self._written += 1
        return DONE

    def _handle_project_event(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        if row["kind"] not in ("RENAMED", "STATE"):
            return DONE
        try:
            detail = json.loads(str(row["detail_json"]))
        except ValueError:
            return DONE
        if row["kind"] == "STATE":      # FC-31.2: the work project was ended or continued (the intent writes the same message, so a rebuilt thread is the same)
            action = {"archive": "project_archived", "unarchive": "project_unarchived", "delete": "project_deleted", "recover": "project_recovered"}.get(str(detail.get("action")))
            text = WORDING[action] if action else WORDING["project_ended"].format(reason=quote(detail.get("reason")) or "none given") if detail.get("to") == "ENDED" else WORDING["project_continued"] if detail.get("to") == "ACTIVE" else None
            if text is not None:
                self._add(connection, str(row["work_project_id"]), "controller", "controller", text, f"project_event:{row['pos']}", refs={}, created_at=str(row["created_at"]))
            return DONE
        self._add(connection, str(row["work_project_id"]), "controller", "controller", WORDING["renamed"].format(old=quote(detail.get("from"), 120), new=quote(detail.get("to"), 120)),
                  f"project_event:{row['pos']}", refs={}, created_at=str(row["created_at"]))
        return DONE

    def _handle_project_hold(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        from . import projects
        projects.write_hold_message(connection, int(row["pos"]))
        return DONE

    def _handle_instruction_event(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        from . import project_instructions
        project_instructions.write_message(connection, int(row["pos"]))
        return DONE

    def _handle_decision_event(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        from . import decisions
        decisions.write_message(connection, int(row["pos"]))
        return DONE

    def _written_answer(self, connection: sqlite3.Connection, intent_id: Any) -> str | None:
        """FC-33.4: whether a row (a direction, an agent's reply) was made by a ``decision.answer`` intent, which writes its own "Answered: ..." message so the thread shows the answer once.

        ``DONE``: the intent succeeded, or failed and the same question was answered by another try (write nothing: that message is the record).  ``WAIT``: the intent is still being applied, or failed
        and the question is still open, so another try may come (try again on a later pass).  After ``ANSWER_INTENT_GRACE_SECONDS`` nothing is waited for, so a crash or an answer never sent again loses
        nothing: the row is written as it is.  ``None``: it was not made by such an intent, or the question was settled otherwise, so the row is written as it is."""
        if not isinstance(intent_id, str) or not intent_id:
            return None
        found = connection.execute("SELECT intent_type,target,outcome,created_at FROM controller_intents WHERE intent_id=?", (intent_id,)).fetchone()
        if found is None or found["intent_type"] != "decision.answer":
            return None
        if found["outcome"] == "SUCCEEDED":
            return DONE
        newest = connection.execute("SELECT e.state FROM decision_events e WHERE e.decision_id=? ORDER BY e.event_id DESC LIMIT 1", (str(found["target"]),)).fetchone()
        state = None if newest is None else str(newest[0])
        if state == "APPLIED":      # (answered by another try, at any time: that answer's message holds the words; never repeated here, however late this row is seen)
            return DONE
        try:
            age = (self._clock() - datetime.fromisoformat(str(found["created_at"]))).total_seconds()
        except ValueError:
            return None
        if age >= ANSWER_INTENT_GRACE_SECONDS:
            return None
        if found["outcome"] == "PENDING":
            return WAIT
        return WAIT if state == "PENDING" else None

    def _handle_direction(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        project = self._request_project(connection, row["request_id"])
        if project is None:
            return WAIT
        found = connection.execute("SELECT a.intent_id FROM audit_events a WHERE a.event_type='REQUEST_DIRECTION_ADDED' AND a.intent_id IS NOT NULL AND json_extract(a.details_json,'$.direction_id')=?",
                                   (str(row["direction_id"]),)).fetchone()
        settled = self._written_answer(connection, found[0] if found else None)
        if settled == WAIT:
            return WAIT
        if settled == DONE:      # FC-33.4: a direction that is a written answer to a question: the question's "Answered: ..." message is the one record of it
            return DONE
        author = f"person:{member_of(self.db, str(row['principal_id']), connection)}"
        self._add(connection, project, "operator", author, redact_text(str(row["note"])), f"direction:{row['direction_id']}", refs={"request": str(row["request_id"]), "direction": str(row["direction_id"])},
               created_at=str(row["created_at"]))
        return DONE

    def _handle_hold(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        placed = self._task_project(connection, row["task_id"])
        if placed is None:
            return DONE
        if placed == WAIT:
            return WAIT
        project, request_id = placed   # type: ignore[misc]
        key = "hold_release" if row["kind"] == "RELEASE" else "hold_interrupt" if row["mode"] == "INTERRUPT" else "hold_finish"
        self._add(connection, project, "event", "controller", WORDING[key].format(reason=quote(row["reason"]) or "none given"), f"hold:{row['event_id']}",
               refs={"request": request_id, "task": str(row["task_id"])}, created_at=str(row["created_at"]))
        return DONE

    def _handle_review(self, connection: sqlite3.Connection, row: sqlite3.Row) -> str:
        placed = self._task_project(connection, row["task_id"])
        if placed is None:
            return DONE
        if placed == WAIT:
            return WAIT
        project, request_id = placed   # type: ignore[misc]
        try:
            findings = json.loads(str(row["findings_json"] or "[]"))
        except ValueError:
            findings = []
        finding = quote(findings[0] if isinstance(findings, list) and findings else "") or "no detail was recorded."
        decision = str(row["decision"])
        text = WORDING["review_pass"] if decision == "PASS" else WORDING["review_rework"].format(finding=finding) if decision == "REWORK" else WORDING["review_escalate"].format(finding=finding)
        self._add(connection, project, "controller", "controller", text, f"review:{row['pos']}", refs={"request": request_id, "task": str(row["task_id"]), "attempt": str(row["attempt_id"])},
               created_at=str(row["created_at"]))
        return DONE

    # ---- the subjects and the group-follow step (FC-32.1b)
    def _subjects(self) -> dict[str, int]:
        """Record what a project was started on when it is not recorded yet: from its earliest request file, read now (a project made by ``register_submitted`` has it already; this fills the older ones and the
        requests that were still being sorted).  Nothing is guessed: a request that does not say, or whose file cannot be read, leaves the project "not recorded" and is looked at again later.  At most
        ``SUBJECTS_PER_PASS`` projects are looked at in a pass; a cursor carries on and starts over at the end."""
        from . import projects
        from .request_flow import _TERMINAL
        store = projects.WorkProjects(self.db, self._clock)
        recorded = 0
        with self.db.transaction() as connection:
            position = _cursor(connection, "subjects")
            rows = connection.execute("SELECT rowid AS pos,work_project_id FROM work_projects WHERE subject_kind IS NULL AND rowid>? ORDER BY rowid LIMIT ?", (position, SUBJECTS_PER_PASS)).fetchall()
            for row in rows:
                project = str(row["work_project_id"])
                if project in self._subjects_settled:
                    continue
                first = connection.execute("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at, rowid LIMIT 1", (project,)).fetchone()
                record = None if first is None else self.requests.load(str(first[0]))
                if record is None:
                    continue
                subject = projects.subject_of(record)
                if subject is not None:
                    recorded += 1 if store.record_subject(connection, project, subject) else 0
                elif str(record.get("state")) in _TERMINAL:
                    self._subjects_settled.add(project)      # (finished without saying: not read again until the controller restarts)
            end = rows[-1]["pos"] if len(rows) == SUBJECTS_PER_PASS else 0
            if end != position:
                _set_cursor(connection, "subjects", int(end), _stamp(self._clock))
        return {"subjects": recorded} if recorded else {}

    def _follow_groups(self) -> dict[str, int]:
        """The links of projects started on a repository group follow the group (``WorkProjects.follow_groups``)."""
        from . import projects
        return projects.WorkProjects(self.db, self._clock).follow_groups()

    # ---- the linker
    def _link(self) -> dict[str, int]:
        """Map request files that have no ``work_project_requests`` row to a work project (the interrupted submit, and every request that existed before work projects).  Idempotent."""
        from . import projects
        known = {str(row[0]) for row in self.db.query("SELECT request_id FROM work_project_requests")}
        purged = {str(row[0]) for row in self.db.query("SELECT work_project_id FROM work_project_purges WHERE finished_at IS NOT NULL")}
        todo = [request_id for request_id in self.requests.ids() if request_id not in known and request_id not in self._purged_requests][:LINKS_PER_PASS]
        linked = 0
        for request_id in todo:
            record = self.requests.load(request_id)
            if record is None:
                continue
            if purged and record.get("work_project_id") in purged:      # its project was purged: the request file is kept, its link to the project is gone for good
                self._purged_requests.add(request_id)
                continue
            try:
                projects.WorkProjects(self.db, self._clock).link_existing_request(record)
            except (ValueError, sqlite3.IntegrityError):
                continue
            linked += 1
        return {"linked": linked}


def member_of(db: Any, principal_id: str, connection: sqlite3.Connection | None = None) -> str:
    """The member id of a principal: its account id when it belongs to an account, else the principal id (the convention of ``ui_layouts``)."""
    try:
        account = acc.account_of_principal(db, principal_id) if connection is None else _account_on(connection, principal_id)
    except sqlite3.Error:
        account = None
    return str(account["account_id"]) if account else principal_id


def _account_on(connection: sqlite3.Connection, principal_id: str) -> Mapping[str, Any] | None:
    row = connection.execute("SELECT a.account_id FROM account_devices d JOIN accounts a ON a.account_id=d.account_id WHERE d.principal_id=?", (principal_id,)).fetchone()
    return None if row is None else {"account_id": row[0]}
