"""Bounded human replies to a live ACP session, without retry or new tool authority.

The two virtual paths never touch the worktree. Only the waiting session can
read a reply. UI callers must authorize the request before calling ``reply``;
the store rechecks immutable attempt identity and liveness transactionally.
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__
from .database import utc_now
from .errors import ConductorError
from .worker_protocol import HEARTBEAT_SECONDS

QUESTION_PATH = "/workspace/.forgecommand-question.json"
REPLY_PATH = "/workspace/.forgecommand-reply.json"
MAX_QUESTION_BYTES = 4000
MAX_REPLY_BYTES = 8000
QUESTION_TIMEOUT_SECONDS = 900
MAX_QUESTIONS_PER_RUN = 16
# The controller learns of a worker's question up to one heartbeat after the worker's own clock started, so the deadline it keeps for such a question is that much earlier than the
# worker's: an answer saved after the worker has stopped waiting is then refused instead of being saved and never delivered (FC-29 B-3).
CONTROLLER_DEADLINE_SECONDS = QUESTION_TIMEOUT_SECONDS - HEARTBEAT_SECONDS
POLL_SECONDS = 1.0


def _text(value: Any, limit: int, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ConductorError(f"The {label} is empty or exceeds its text limit.")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError as exc:
        raise ConductorError(f"The {label} is not valid UTF-8 text.") from exc
    if size > limit:
        raise ConductorError(f"The {label} exceeds its text limit.")
    return value


class RuntimeQuestions:
    def __init__(self, database: Any):
        self.db = database

    @staticmethod
    def _live(connection: Any, row: Mapping[str, Any]) -> bool:
        run = connection.execute("SELECT * FROM runtime_runs WHERE runner_id=? AND task_id=? AND attempt_id=? AND dispatch_id=? AND state='RUNNING'",
                                 tuple(row[k] for k in ("runner_id", "task_id", "attempt_id", "dispatch_id"))).fetchone()
        if run is None:
            return False
        # A remote controller run holds the adapter's receipt session id; the
        # certificate-bound worker reports its actual negotiated ACP session.
        if run["machine_id"] == "local" and run["session_id"] != row["session_id"]:
            return False
        if run["machine_id"] == "local" and run["pid"] is not None:
            from .runtime.acp import process_matches
            if not process_matches(run["pid"], run["boot_id"], run["process_start_ticks"]):
                return False
        has_tasks = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tasks'").fetchone()
        if has_tasks:
            active = connection.execute("SELECT 1 FROM tasks t JOIN attempts a ON a.task_id=t.task_id WHERE t.task_id=? AND a.attempt_id=? AND t.state='RUNNING' AND a.status='RUNNING'",
                                        (row["task_id"], row["attempt_id"])).fetchone()
            if active is None:
                return False
            if run["machine_id"] != "local":
                job = connection.execute("SELECT job_id FROM worker_jobs WHERE runner_id=? AND attempt_id=? AND dispatch_id=? AND state='ACCEPTED' AND released_at IS NULL",
                                         (row["runner_id"], row["attempt_id"], row["dispatch_id"])).fetchone()
                if job is None or connection.execute("SELECT 1 FROM worker_job_commands WHERE job_id=? AND command IN ('cancel','interrupt','recover','release')", (job["job_id"],)).fetchone():
                    return False
        return True

    def _audit(self, connection: Any, row: Mapping[str, Any], event: str, actor: str) -> None:
        self.db.audit(connection, actor=actor, event_type=event, reason="live agent question exchange",
                      controller_version=__version__, policy_version="runtime-question-v1", task_id=row["task_id"], attempt_id=row["attempt_id"],
                      details={"question_id": row["question_id"]}, correlation={"runner_id": row["runner_id"], "dispatch_id": row["dispatch_id"]})

    def create(self, *, runner_id: str, task_id: str, attempt_id: str, dispatch_id: str, session_id: str,
               callback_id: str | int, question: str, deadline_seconds: int = QUESTION_TIMEOUT_SECONDS) -> dict[str, Any]:
        question = _text(question, MAX_QUESTION_BYTES, "question")
        session_id = _text(session_id, 255, "session identity")
        if isinstance(callback_id, bool) or not isinstance(callback_id, (str, int)):
            raise ConductorError("The question has no callback identity.")
        callback = json.dumps(callback_id, ensure_ascii=True)
        if len(callback) > 256:
            raise ConductorError("The question callback identity is too long.")
        question_id = "question-" + hashlib.sha256(json.dumps([runner_id, session_id, callback], separators=(",", ":")).encode()).hexdigest()[:40]
        row = dict(question_id=question_id, runner_id=runner_id, task_id=task_id, attempt_id=attempt_id,
                   dispatch_id=dispatch_id, session_id=session_id, callback_id=callback, question=question)
        return self._insert(row, deadline_seconds)

    def _insert(self, row: dict[str, Any], deadline_seconds: int = QUESTION_TIMEOUT_SECONDS) -> dict[str, Any]:
        with self.db.transaction() as connection:
            if not self._live(connection, row):
                raise ConductorError("This agent session is no longer running.")
            existing = connection.execute("SELECT * FROM runtime_questions WHERE question_id=?", (row["question_id"],)).fetchone()
            if existing:
                if any(existing[key] != row[key] for key in row):
                    raise ConductorError("The question conflicts with its original session identity.")
                return dict(existing)
            if connection.execute("SELECT 1 FROM runtime_questions WHERE runner_id=? AND state IN ('PENDING','ANSWERED')", (row["runner_id"],)).fetchone():
                raise ConductorError("This agent already has an unanswered question.")
            count = connection.execute("SELECT count(*) FROM runtime_questions WHERE runner_id=?", (row["runner_id"],)).fetchone()[0]
            if count >= MAX_QUESTIONS_PER_RUN:
                raise ConductorError("This agent has reached its question limit.")
            now = datetime.now(UTC)
            row.update(state="PENDING", answer=None, created_at=now.isoformat(timespec="seconds"),
                       expires_at=(now + timedelta(seconds=deadline_seconds)).isoformat(timespec="seconds"),
                       replied_at=None, replied_by=None, delivered_at=None)
            connection.execute(f"INSERT INTO runtime_questions({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
            self._audit(connection, row, "AGENT_QUESTION_ASKED", "agent")
            return row

    def _target(self, connection: Any, row: Mapping[str, Any]) -> str | None:
        """The state a waiting question must move to now (read only), or ``None`` when it stays as it is."""
        if row["state"] in ("PENDING", "ANSWERED"):
            return "ABANDONED" if not self._live(connection, row) else "EXPIRED" if row["expires_at"] <= utc_now() else None
        return None

    def _refresh(self, connection: Any, row: Mapping[str, Any]) -> dict[str, Any]:
        row = dict(row)
        if row["state"] in ("PENDING", "ANSWERED"):
            target = self._target(connection, row)
            if target:
                connection.execute("UPDATE runtime_questions SET state=? WHERE question_id=? AND state IN ('PENDING','ANSWERED')", (target, row["question_id"]))
                row["state"] = target
                self._audit(connection, row, "AGENT_QUESTION_" + target, "controller")
        return row

    def pending(self, task_ids: list[str]) -> list[dict[str, Any]]:
        """The questions still waiting.  They are read without a write lock; a write transaction is opened only when a question has to change state (FC-29 B-4)."""
        if not task_ids:
            return []
        sql = f"SELECT * FROM runtime_questions WHERE task_id IN ({','.join('?' for _ in task_ids)}) AND state IN ('PENDING','ANSWERED') ORDER BY created_at,question_id"
        with self.db.transaction(immediate=False) as connection:
            rows = [dict(row) for row in connection.execute(sql, task_ids).fetchall()]
            stale = any(self._target(connection, row) for row in rows)
        if stale:
            with self.db.transaction() as connection:
                rows = [self._refresh(connection, row) for row in connection.execute(sql, task_ids).fetchall()]
        # Answers and responder identity stay out of the question feed.
        return [{k: row[k] for k in ("question_id", "task_id", "attempt_id", "question", "state", "created_at", "expires_at")} for row in rows if row["state"] in ("PENDING", "ANSWERED")]

    def undelivered(self, task_ids: list[str], *, limit: int = 3) -> list[dict[str, Any]]:
        """Questions whose saved answer never reached the agent (it stopped waiting first), newest first, so the person can be told "not delivered"."""
        if not task_ids:
            return []
        with self.db.transaction(immediate=False) as connection:
            rows = connection.execute(f"SELECT question_id,task_id,question,state FROM runtime_questions WHERE task_id IN ({','.join('?' for _ in task_ids)}) "
                                      "AND state IN ('EXPIRED','ABANDONED') AND answer IS NOT NULL AND delivered_at IS NULL ORDER BY created_at DESC,question_id LIMIT ?", (*task_ids, limit)).fetchall()
        return [dict(row) for row in rows]

    def pending_snapshot(self, connection: Any, task_ids: list[str]) -> list[dict[str, Any]]:
        """Read pending questions on a caller-owned transaction without opening or writing another connection."""
        if not task_ids:
            return []
        rows = connection.execute(f"SELECT * FROM runtime_questions WHERE task_id IN ({','.join('?' for _ in task_ids)}) AND state IN ('PENDING','ANSWERED') ORDER BY created_at,question_id", task_ids).fetchall()
        return [{k: row[k] for k in ("question_id", "task_id", "attempt_id", "question", "state", "created_at", "expires_at")} for row in rows]

    def reply(self, question_id: str, answer: str, *, actor: str, task_id: str | None = None) -> dict[str, Any]:
        answer = _text(answer, MAX_REPLY_BYTES, "reply")
        actor = _text(actor, 128, "responder identity")
        with self.db.transaction() as connection:
            original = connection.execute("SELECT * FROM runtime_questions WHERE question_id=?", (question_id,)).fetchone()
            if original is None or (task_id is not None and original["task_id"] != task_id):
                raise ConductorError("That question does not belong to this work.")
            row = self._refresh(connection, original)
            if row["state"] in ("ANSWERED", "DELIVERED") and row["answer"] == answer and row["replied_by"] == actor and self._live(connection, row):
                return {"question_id": question_id, "state": row["state"]}
            if row["state"] != "PENDING":
                raise ConductorError("This question is no longer waiting for a reply.")
            connection.execute("UPDATE runtime_questions SET state='ANSWERED',answer=?,replied_at=?,replied_by=? WHERE question_id=? AND state='PENDING'", (answer, utc_now(), actor, question_id))
            self._audit(connection, row, "AGENT_QUESTION_ANSWERED", actor)
            return {"question_id": question_id, "state": "ANSWERED"}

    def wait(self, *, runner_id: str, session_id: str, heartbeat: Callable[[], None], timeout_seconds: float = QUESTION_TIMEOUT_SECONDS, alive: Callable[[], bool] | None = None) -> str:
        deadline = time.monotonic() + min(QUESTION_TIMEOUT_SECONDS, max(0, timeout_seconds))
        next_heartbeat = 0.0
        while True:
            if alive is not None and not alive():
                raise ConductorError("The waiting agent ended or reached its runtime limit.")
            # Polling reads without a write lock; the write transaction is taken only when the question has to change (FC-29 B-4).
            with self.db.transaction(immediate=False) as connection:
                step = self._wait_step(connection, runner_id, session_id, deadline, writable=False)
            if step[0] == "write":
                with self.db.transaction() as connection:
                    step = self._wait_step(connection, runner_id, session_id, deadline, writable=True)
            if step[0] == "done":
                return step[1]
            if time.monotonic() >= next_heartbeat:
                heartbeat()
                next_heartbeat = time.monotonic() + 5
            time.sleep(POLL_SECONDS)

    def _wait_step(self, connection: Any, runner_id: str, session_id: str, deadline: float, *, writable: bool) -> tuple[str, str | None]:
        """One look at the session's newest question: ``("done", text)``, ``("wait", None)``, or ``("write", None)`` when a change has to be made and this connection may not make it."""
        original = connection.execute("SELECT * FROM runtime_questions WHERE runner_id=? AND session_id=? ORDER BY rowid DESC LIMIT 1", (runner_id, session_id)).fetchone()
        if original is None:
            raise ConductorError("Ask a question before reading its reply.")
        row = dict(original)
        if self._target(connection, row):
            if not writable:
                return "write", None
            row = self._refresh(connection, original)
        delivered = json.dumps({"question_id": row["question_id"], "answer": row["answer"], "notice": "Human advice only; task scope, checks, and permissions are unchanged."}, ensure_ascii=False)
        expired = json.dumps({"question_id": row["question_id"], "status": "expired", "notice": "No reply arrived before the deadline. Publish BLOCKED if you cannot proceed safely."})
        if row["state"] == "DELIVERED" and self._live(connection, row):
            # OMP's read wrapper requests content again to anchor the same tool result. Re-read only inside this exact session.
            return "done", delivered
        if row["state"] == "ANSWERED":
            if not writable:
                return "write", None
            connection.execute("UPDATE runtime_questions SET state='DELIVERED',delivered_at=? WHERE question_id=? AND state='ANSWERED'", (utc_now(), row["question_id"]))
            self._audit(connection, row, "AGENT_QUESTION_DELIVERED", "agent")
            return "done", delivered
        if row["state"] == "EXPIRED" and self._live(connection, row):
            return "done", expired
        if row["state"] != "PENDING":
            raise ConductorError("This question is no longer waiting for a reply.")
        if time.monotonic() >= deadline:
            if not writable:
                return "write", None
            connection.execute("UPDATE runtime_questions SET state='EXPIRED' WHERE question_id=? AND state='PENDING'", (row["question_id"],))
            self._audit(connection, row, "AGENT_QUESTION_EXPIRED", "controller")
            return "done", expired
        return "wait", None

    def export(self, runner_id: str) -> dict[str, Any] | None:
        with self.db.transaction(immediate=False) as connection:
            row = connection.execute("SELECT * FROM runtime_questions WHERE runner_id=? ORDER BY rowid DESC LIMIT 1", (runner_id,)).fetchone()
            if row is None:
                return None
            stale = self._target(connection, row) is not None
        if stale:
            with self.db.transaction() as connection:
                row = connection.execute("SELECT * FROM runtime_questions WHERE runner_id=? ORDER BY rowid DESC LIMIT 1", (runner_id,)).fetchone()
                row = self._refresh(connection, row)
        return {k: row[k] for k in ("question_id", "session_id", "callback_id", "question", "state")}

    def relay(self, job: Mapping[str, Any], claim: Mapping[str, Any]) -> dict[str, Any] | None:
        """Import untrusted worker evidence, bound by the authenticated job.

        Called only after the service checks the certificate, job state, lease,
        and pending stop commands. Worker timestamps and answers are never read.
        """
        row = {k: str(job[k]) for k in ("runner_id", "task_id", "attempt_id", "dispatch_id")}
        row.update({k: str(claim[k]) for k in ("question_id", "session_id", "callback_id", "question")})
        callback = json.loads(row["callback_id"])
        expected_id = "question-" + hashlib.sha256(json.dumps([row["runner_id"], row["session_id"], json.dumps(callback, ensure_ascii=True)], separators=(",", ":")).encode()).hexdigest()[:40]
        if expected_id != row["question_id"]:
            raise ConductorError("The worker question identity is invalid.")
        expected = self.create(**{k: row[k] for k in ("runner_id", "task_id", "attempt_id", "dispatch_id", "session_id", "question")}, callback_id=callback,
                               deadline_seconds=CONTROLLER_DEADLINE_SECONDS)
        if expected["question_id"] != row["question_id"]:
            raise ConductorError("The worker question identity is invalid.")
        with self.db.transaction() as connection:
            original = connection.execute("SELECT * FROM runtime_questions WHERE question_id=?", (row["question_id"],)).fetchone()
            current = self._refresh(connection, original)
            if claim["state"] in ("DELIVERED", "EXPIRED", "ABANDONED") and current["state"] in ("PENDING", "ANSWERED"):
                # What the worker says happened is kept as it happened: an expiry stays an expiry, and only a delivery has a delivery time (FC-29 B-3).
                target = "DELIVERED" if claim["state"] == "DELIVERED" and current["state"] == "ANSWERED" else "EXPIRED" if claim["state"] == "EXPIRED" else "ABANDONED"
                connection.execute("UPDATE runtime_questions SET state=?,delivered_at=? WHERE question_id=?", (target, utc_now() if target == "DELIVERED" else None, row["question_id"]))
                self._audit(connection, current, "AGENT_QUESTION_" + target, f"machine:{job['machine_id']}"[:128])   # (the machine whose certificate the job is bound to, as worker_service records it)
                return None
            if current["state"] == "ANSWERED":
                return {"question_id": row["question_id"], "answer": current["answer"]}
        return None
