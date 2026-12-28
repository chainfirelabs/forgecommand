"""The audited removal of one held folder copy on a machine, asked for from the Admin machine card (RC-F2b, contract items 8 and 9).

A copy of a shared folder that may still be on a machine (state UNCONFIRMED) can be removed by an administrator.  This follows the retained-folder release
(``retained_release.py``): the audit trail is the record and the queue, so nothing here changes the schema.  A request is the audit row
``FOLDER_COPY_REMOVAL_REQUESTED``; its row id plus ``ID_BASE`` is the ``command_id``.  The machine's answer is ``FOLDER_COPY_REMOVAL_RESULT``.  A request with no final answer an hour
after it was asked is ``FOLDER_COPY_REMOVAL_EXPIRED`` (one row, never sent again; the person may ask again), and an answer to an expired request is
``FOLDER_COPY_REMOVAL_LATE_RESULT`` and changes nothing.

The answer never closes the copy by itself.  The copy closes when the machine's tombstone arrives (``folder_snapshot.record_tombstone``), as for any other removal.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__, folder_snapshot
from .errors import ConductorError

COMMAND = "remove-folder-copy"
REQUESTED = "FOLDER_COPY_REMOVAL_REQUESTED"
RESULT = "FOLDER_COPY_REMOVAL_RESULT"
EXPIRED = "FOLDER_COPY_REMOVAL_EXPIRED"
LATE = "FOLDER_COPY_REMOVAL_LATE_RESULT"
POLICY_VERSION = "folder-copy-removal"
VALID_SECONDS = 3600
ID_BASE = 3_000_000_000      # (restart commands count up from 1, releases from 1_000_000_000, forgets from 2_000_000_000)
MAX_BATCH = 4
MAX_REASON = 300
OUTCOMES = ("released", "refused", "failed")      # (the commandResult outcomes this uses: released = the copy was removed)
JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
REMOVABLE = ("UNCONFIRMED",)      # (the copy states a person may ask a machine to remove)


class RemovalRefused(ConductorError):
    """A plain refusal.  Nothing was changed: no audit row, no command."""


def _when(text: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _details(row: Any) -> dict[str, Any]:
    try:
        found = json.loads(row["details_json"] or "{}")
    except (TypeError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def is_removal_result(item: Mapping[str, Any]) -> bool:
    """Whether a worker's command result answers this command.  Matched on ``command`` and the id."""
    return item.get("command") == COMMAND and isinstance(item.get("command_id"), int) and not isinstance(item.get("command_id"), bool)


class FolderCopyRemovals:
    """The requests and answers, in the controller's audit trail only."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self._sent: set[int] = set()

    # ---- reading
    def _requests(self, machine_id: str, limit: int = 60) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT audit_id,occurred_at,actor,details_json FROM audit_events WHERE event_type=? AND machine_id=? ORDER BY audit_id DESC LIMIT ?", (REQUESTED, machine_id, limit))
        found = []
        for row in rows:
            body, asked = _details(row), _when(row["occurred_at"])
            if isinstance(body.get("job_id"), str) and isinstance(body.get("manifest_digest"), str) and asked is not None:
                found.append({"command_id": ID_BASE + int(row["audit_id"]), "requested_at": row["occurred_at"], "requested_by": str(body.get("requested_by") or row["actor"]),
                              "job_id": body["job_id"], "grant_id": body.get("grant_id"), "manifest_digest": body["manifest_digest"], "reason": str(body.get("reason") or ""),
                              "deadline": asked + timedelta(seconds=VALID_SECONDS)})
        return found

    def _answers(self, machine_id: str, event: str, limit: int = 200) -> dict[int, list[dict[str, Any]]]:
        rows = self.db.query("SELECT audit_id,occurred_at,details_json FROM audit_events WHERE event_type=? AND machine_id=? ORDER BY audit_id DESC LIMIT ?", (event, machine_id, limit))
        found: dict[int, list[dict[str, Any]]] = {}
        for row in reversed(rows):
            body = _details(row)
            if isinstance(body.get("command_id"), int):
                found.setdefault(body["command_id"], []).append({**body, "answered_at": row["occurred_at"]})
        return found

    def _results(self, machine_id: str) -> dict[int, dict[str, Any]]:
        return {command_id: rows[-1] for command_id, rows in self._answers(machine_id, RESULT).items()}

    def _state(self, item: Mapping[str, Any], results: Mapping[int, Any], expired: Mapping[int, Any]) -> str:
        outcome = (results.get(int(item["command_id"])) or {}).get("outcome")
        if outcome in OUTCOMES:
            return {"released": "removed"}.get(str(outcome), str(outcome))
        if int(item["command_id"]) in expired or self._clock() >= item["deadline"]:
            return "expired"
        return "sent"

    def expire_overdue(self, machine_id: str) -> int:
        """Write the ONE ``FOLDER_COPY_REMOVAL_EXPIRED`` row for each request with no final answer whose hour has passed.  Checked again inside the write transaction."""
        overdue = [item for item in self._requests(machine_id, 200) if self._clock() >= item["deadline"]]
        if not overdue:
            return 0
        results = self._results(machine_id)
        overdue = [item for item in overdue if (results.get(item["command_id"]) or {}).get("outcome") not in OUTCOMES]
        written = 0
        if not overdue:
            return 0
        with self.db.transaction() as connection:
            done = set()
            for (details,) in connection.execute("SELECT details_json FROM audit_events WHERE event_type=? AND machine_id=?", (EXPIRED, machine_id)).fetchall():
                try:
                    done.add(int(json.loads(details or "{}").get("command_id")))
                except (TypeError, ValueError, AttributeError):
                    continue
            for item in overdue:
                if item["command_id"] in done:
                    continue
                body = {"machine_id": machine_id, "job_id": item["job_id"], "manifest_digest": item["manifest_digest"], "command_id": item["command_id"],
                        "requested_by": item["requested_by"], "expired_at": item["deadline"].isoformat(timespec="seconds"), "state": "expired"}
                self.db.audit(connection, actor="controller", event_type=EXPIRED, controller_version=__version__, policy_version=POLICY_VERSION,
                              reason=f"a removal of a folder copy had no answer from the machine within {VALID_SECONDS} s; it is no longer sent and may be asked again", details=body,
                              correlation={"machine_id": machine_id, "outcome_class": "FAILED"})
                written += 1
        return written

    def pending(self, machine_id: str) -> list[dict[str, Any]]:
        """The requests still ``sent``, oldest first.  Any overdue request is first recorded as expired."""
        self.expire_overdue(machine_id)
        results, expired = self._results(machine_id), self._answers(machine_id, EXPIRED)
        return [item for item in reversed(self._requests(machine_id)) if self._state(item, results, expired) == "sent"]

    def recent(self, machine_id: str, limit: int = 20) -> list[dict[str, Any]]:
        """For the Admin card: the latest request for each copy (newest first), its state (``sent``, ``removed``, ``refused``, ``failed``, ``expired``) and the machine's words."""
        self.expire_overdue(machine_id)
        results, expired, late = self._results(machine_id), self._answers(machine_id, EXPIRED), self._answers(machine_id, LATE)
        seen, shown = set(), []
        for item in self._requests(machine_id):
            key = (item["job_id"], item["manifest_digest"])
            if key in seen:
                continue
            seen.add(key)
            answer, last_late = results.get(item["command_id"]) or {}, (late.get(item["command_id"]) or [{}])[-1]
            state = self._state(item, results, expired)
            shown.append({**{name: value for name, value in item.items() if name != "deadline"}, "state": state, "detail": str(answer.get("detail") or "")[:200],
                          "answered_at": answer.get("answered_at"), "expired_at": item["deadline"].isoformat(timespec="seconds") if state == "expired" else None,
                          "late_result": last_late.get("outcome"), "late_detail": str(last_late.get("detail") or "")[:200] or None})
            if len(shown) >= limit:
                break
        return shown

    # ---- asking
    def problem_for(self, machine_id: str, job_id: str, manifest_digest: str) -> str | None:
        """Plain words saying why this copy cannot be asked for now, or None.  The copy must be one the controller still counts as possibly on the machine."""
        if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id) or not isinstance(manifest_digest, str) or not DIGEST.fullmatch(manifest_digest):
            return "The copy is named by its job id and its manifest digest, as the machine's card lists them. Nothing was changed."
        with self.db.transaction(immediate=False) as connection:
            found = [item for item in folder_snapshot.copies_for(connection, machine_id) if item["job_id"] == job_id and item["manifest_digest"] == manifest_digest]
        if not found:
            return f"The controller sent no copy of that folder for {job_id[:60]} to this machine. Nothing was changed."
        if found[0]["state"] not in REMOVABLE:
            return f"The copy for {job_id[:60]} is {found[0]['state'].lower().replace('_', ' ')}, so the machine is not asked to remove it. Nothing was changed."
        waiting = [item for item in self.pending(machine_id) if item["job_id"] == job_id and item["manifest_digest"] == manifest_digest]
        if waiting:
            return f"A removal of this copy is already waiting for the machine (asked by {waiting[0]['requested_by']}). Wait for its answer. Nothing was changed."
        return None

    def request(self, machine_id: str, job_id: str, manifest_digest: str, *, requested_by: str, reason: str, is_admin: bool) -> dict[str, Any]:
        """Write the audit row, which queues the command.  Raises ``RemovalRefused`` (nothing written) for anyone but an administrator or when the copy cannot be asked for."""
        if not is_admin:
            raise RemovalRefused("Only an administrator can ask a machine to remove a folder copy. Nothing was changed.")
        problem = self.problem_for(machine_id, job_id, manifest_digest)
        if problem:
            raise RemovalRefused(problem)
        by, reason = (requested_by or "").strip()[:120], (reason or "").strip()[:MAX_REASON]
        if not by:
            raise RemovalRefused("A removal must name the person who asked. Nothing was changed.")
        grant = next((item["grant_id"] for item in self._copies(machine_id) if item["job_id"] == job_id and item["manifest_digest"] == manifest_digest), None)
        with self.db.transaction() as connection:
            row_id = self.db.audit(connection, actor=by, event_type=REQUESTED, controller_version=__version__, policy_version=POLICY_VERSION,
                                   reason=reason or "a folder copy was asked to be removed from the Admin page",
                                   details={"machine_id": machine_id, "job_id": job_id, "grant_id": grant, "manifest_digest": manifest_digest, "reason": reason, "requested_by": by, "command": COMMAND},
                                   correlation={"machine_id": machine_id, "outcome_class": "PENDING"})
        return {"command_id": ID_BASE + int(row_id), "machine_id": machine_id, "job_id": job_id, "manifest_digest": manifest_digest, "requested_by": by, "reason": reason}

    def _copies(self, machine_id: str) -> list[dict[str, Any]]:
        with self.db.transaction(immediate=False) as connection:
            return folder_snapshot.copies_for(connection, machine_id)

    # ---- the machine's channel
    def pending_for(self, machine_id: str, *, fresh_only: bool = False) -> list[dict[str, Any]]:
        """The commands a machine has no final answer for, in a report answer.  A command repeats until its result arrives or it expires; a wait for work carries it only once."""
        now = self._clock()
        rows = [item for item in self.pending(machine_id) if not (fresh_only and item["command_id"] in self._sent) and int((item["deadline"] - now).total_seconds()) >= 1][:MAX_BATCH]
        for item in rows:
            self._sent.add(int(item["command_id"]))
        if len(self._sent) > 4096:
            self._sent.clear()
        return [{"command_id": item["command_id"], "command": COMMAND, "job_id": item["job_id"], "manifest_digest": item["manifest_digest"],
                 "valid_for_seconds": min(VALID_SECONDS, int((item["deadline"] - now).total_seconds())), "requested_by": item["requested_by"],
                 **({"reason": item["reason"]} if item["reason"] else {})} for item in rows]

    def accept_results(self, machine_id: str, results: list[Mapping[str, Any]]) -> None:
        """Keep the machine's answers.  Matched on ``(command, command_id)``.  Ignored: another machine's id, an unknown outcome, a second answer after a final one.  An answer to an
        expired request is kept as ``FOLDER_COPY_REMOVAL_LATE_RESULT`` (once per outcome) and never changes its state."""
        wanted = [item for item in results if is_removal_result(item) and item.get("outcome") in OUTCOMES]
        if not wanted:
            return
        self.expire_overdue(machine_id)
        asked = {item["command_id"]: item for item in self._requests(machine_id, 200)}
        known, expired = self._results(machine_id), self._answers(machine_id, EXPIRED)
        late = {(command_id, row.get("outcome")) for command_id, rows in self._answers(machine_id, LATE).items() for row in rows}
        with self.db.transaction() as connection:
            for item in wanted:
                command_id = int(item["command_id"])
                if command_id not in asked or command_id in known:
                    continue
                body = {"command_id": command_id, "command": COMMAND, "machine_id": machine_id, "job_id": asked[command_id]["job_id"], "manifest_digest": asked[command_id]["manifest_digest"],
                        "outcome": item["outcome"], "detail": str(item.get("detail") or "")[:200]}
                if command_id in expired:
                    if (command_id, item["outcome"]) in late:
                        continue
                    self.db.audit(connection, actor=f"machine:{machine_id}"[:128], event_type=LATE, controller_version=__version__, policy_version=POLICY_VERSION,
                                  reason=f"the machine answered an expired removal of a folder copy: {body['outcome']}; the request stays expired", details={**body, "state": "expired"},
                                  correlation={"machine_id": machine_id, "outcome_class": "FAILED"})
                    late.add((command_id, item["outcome"]))
                    continue
                self.db.audit(connection, actor=f"machine:{machine_id}"[:128], event_type=RESULT, controller_version=__version__, policy_version=POLICY_VERSION,
                              reason=f"the machine answered a removal of a folder copy: {body['outcome']}", details=body,
                              correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED" if body["outcome"] == "released" else "FAILED"})
                known[command_id] = body
