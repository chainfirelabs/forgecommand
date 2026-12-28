"""The audited, per-folder release of a RETAINED worker folder, from the Admin page (PX-R8 S5, ECO-D-145, ECO-D-146).

A RETAINED folder is a job folder the worker's audited ``space-guard-reset`` found and could not explain.  The worker lists them in its report (``space_guard.retained``).  An administrator may ask the
machine to delete exactly one of them.  Contract: ``results/px11-r8-retained-contract.md`` (wire shape, frozen).

What a release is not: it never reopens admission, never replaces the command-line ``space-guard-reset`` and never clears an uncertain process identity.  The worker re-checks everything and refuses
while the folder's job group is live or unreadable; this module only refuses what the machine's own latest report already shows it would refuse.

Storage: the controller's append-only audit trail is the record AND the queue, so this needs no schema change.  A request is the audit row ``RETAINED_RELEASE_REQUESTED`` (who, when, machine, folder,
retention_id, reason); its row id plus ``ID_BASE`` is the ``command_id``.  The row is written first and nothing can be sent without it.  A machine's answer is the audit row ``RETAINED_RELEASE_RESULT``.

PX-R9 (contract v2, ``results/px11-r9-contract.md``): S5 the folder is named by the worker's durable ``retention_id`` (never by ``(job_id, retained_at)``), and only a worker reporting
``retained_contract: 2`` is asked; S3 a request with no final answer is sent (with ``valid_for_seconds``, what is left of ``VALID_SECONDS``) until ``VALID_SECONDS`` after it was asked, then it is
``expired``: ONE audit row ``RETAINED_RELEASE_EXPIRED``, never sent again, shown on the card, and the person may ask again (a new ``command_id``); a later answer is the audit row
``RETAINED_RELEASE_LATE_RESULT`` and changes nothing; S6 an answer is matched on ``(command, command_id)``; S2 a repeated answer writes no second row and never re-queues a final one.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__
from .errors import ConductorError

COMMAND = "release-retained-folder"
REQUESTED = "RETAINED_RELEASE_REQUESTED"
RESULT = "RETAINED_RELEASE_RESULT"
EXPIRED = "RETAINED_RELEASE_EXPIRED"
LATE = "RETAINED_RELEASE_LATE_RESULT"
POLICY_VERSION = "retained-release"
VALID_SECONDS = 3600            # S3: a request with no final answer this long after it was asked is expired (audited), no longer sent, and a new one may be made
RETAINED_CONTRACT = 2           # S5: a release command is sent only to a worker whose report says space_guard.retained_contract 2
RETENTION_ID = re.compile(r"^[0-9a-f]{32}$")
LIMITATION_L1 = ("Limitation (ECO-D-157): the runtime stop guard is Preview, off by default, and gives no stop guarantee: a job that exceeds its disk estimate can fill the worker disk. "
                 "Only what a job is admitted with is bounded (its estimate must fit the free space).")
MAX_BATCH = 4
OUTCOMES = ("released", "accepted", "refused", "failed")
_FINAL = ("released", "refused", "failed")
JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
MAX_REASON = 300
ID_BASE = 1_000_000_000        # a release command id is this plus the audit row id: it never meets a restart command id (those count up from 1 in machine_commands)


class ReleaseRefused(ConductorError):
    """A plain refusal.  Nothing was changed: no audit row, no command."""


def _now() -> datetime:
    return datetime.now(UTC)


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


GUARD_OFF_MARK = "guard is OFF"      # (ECO-D-157: a guard-off worker's fixed words read "Preview: the runtime stop guard is OFF on this worker; ...")


def guard_off(report: Mapping[str, Any] | None) -> bool:
    """ECO-D-157: whether a machine's space guard report is that of a worker whose runtime stop guard is off (Preview, the default): its words say the guard is OFF, or its
    ``signal_bound`` is unqualified with the reason ``limits_unknown``.  The ONE test the controller and the Admin page use (admin.js ``guardOff`` mirrors it): a guard-off worker is
    never offered a retained-folder release or a working process-group opt-in, and its card never shows the ``limits_unknown`` reason text."""
    if not isinstance(report, Mapping):
        return False
    words = report.get("words")
    if isinstance(words, str) and GUARD_OFF_MARK in words:
        return True
    bound = report.get("signal_bound")
    return isinstance(bound, Mapping) and bound.get("qualified") is False and bound.get("reason") == "limits_unknown"


def retained_entry(report: Mapping[str, Any] | None, job_id: str, retention_id: str) -> dict[str, Any] | None:
    """The report's RETAINED entry for this folder and this one retention (S5: the worker's durable ``retention_id``; ``retained_at`` is display only), or None."""
    for item in (report or {}).get("retained") or []:
        if isinstance(item, Mapping) and item.get("job_id") == job_id and isinstance(retention_id, str) and item.get("retention_id") == retention_id:
            return dict(item)
    return None


def refusal_for(report: Mapping[str, Any] | None, job_id: str, retention_id: str) -> str | None:
    """Plain words saying why the machine's latest fresh report does not allow a release of this folder, or None when it does."""
    if report is None:
        return "The machine has no fresh report of its space guard, so what it retains cannot be confirmed. Wait for its next report, then try again. Nothing was changed."
    if guard_off(report):
        return "The runtime stop guard is off on this machine (Preview, off by default), so it keeps no RETAINED folder to release. Nothing was changed."
    if report.get("retained_contract") != RETAINED_CONTRACT:
        return "This worker needs updating before a RETAINED folder can be released (it does not name its folders by a retention id). Nothing was changed."
    entry = retained_entry(report, job_id, retention_id)
    if entry is None:
        listed = report.get("retained") or []
        more = " The machine lists only its oldest 64 RETAINED folders." if int(report.get("retained_count") or 0) > len(listed) >= 64 else ""
        return (f"The machine does not list {job_id[:60]} as RETAINED with that retention id (it may have been released, or retained again since, which gives it a new id). Refresh the page and "
                f"look again.{more} Nothing was changed.")
    if entry.get("group") in ("live", "unreadable"):
        what = "has live processes" if entry["group"] == "live" else "cannot be read"
        return f"The job group of {job_id[:60]} {what}, so the machine refuses to delete the folder. Nothing was changed."
    if entry.get("releasable") is not True:
        return (f"The machine says it would refuse to release {job_id[:60]} now (its recovery record cannot be written, or the job is held or has processes that outlived their stop). "
                "A release never clears those; fix them on the machine first. Nothing was changed.")
    return None


class RetainedReleases:
    """The requests and answers, in the controller's audit trail only (a ``Database``; nothing else is needed)."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or _now
        self._sent: set[int] = set()        # (in memory) the command ids already put in a report answer: a wait for work carries a command only the first time

    # ---- reading
    def _requests(self, machine_id: str, limit: int = 60) -> list[dict[str, Any]]:
        """The requests of this machine, newest first.  A PX-R8 row (named by ``retained_at``, no ``retention_id``) is not a request of this protocol: it is never sent and not listed (PX-R8 was never released, so no installation holds one)."""
        rows = self.db.query("SELECT audit_id,occurred_at,actor,details_json FROM audit_events WHERE event_type=? AND machine_id=? ORDER BY audit_id DESC LIMIT ?", (REQUESTED, machine_id, limit))
        found = []
        for row in rows:
            body = _details(row)
            asked = _when(row["occurred_at"])
            if isinstance(body.get("job_id"), str) and isinstance(body.get("retention_id"), str) and RETENTION_ID.fullmatch(body["retention_id"]) and asked is not None:
                retained_at = body.get("retained_at")
                found.append({"command_id": ID_BASE + int(row["audit_id"]), "requested_at": row["occurred_at"], "requested_by": str(body.get("requested_by") or row["actor"]),
                              "job_id": body["job_id"], "retention_id": body["retention_id"], "reason": str(body.get("reason") or ""),
                              "retained_at": retained_at if isinstance(retained_at, int) and not isinstance(retained_at, bool) else None,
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
        """The latest answer for each command id (a final answer is never replaced; ``accepted`` may be followed by one)."""
        return {command_id: rows[-1] for command_id, rows in self._answers(machine_id, RESULT).items()}

    def _state(self, item: Mapping[str, Any], results: Mapping[int, Any], expired: Mapping[int, Any]) -> str:
        """The contract's controller state (S3): ``released`` / ``refused`` / ``failed`` (a final answer), ``expired`` (no final answer within ``VALID_SECONDS``), else ``sent``."""
        outcome = (results.get(int(item["command_id"])) or {}).get("outcome")
        if outcome in _FINAL:
            return str(outcome)
        if int(item["command_id"]) in expired or self._clock() >= item["deadline"]:
            return "expired"
        return "sent"

    def expire_overdue(self, machine_id: str) -> int:
        """S3: write the ONE audit row ``RETAINED_RELEASE_EXPIRED`` for each request that has no final answer and whose ``VALID_SECONDS`` have passed.  Checked again inside the write
        transaction, so two callers never write two rows.  Returns how many were written."""
        overdue = [item for item in self._requests(machine_id, 200) if self._clock() >= item["deadline"]]
        if not overdue:
            return 0
        results = self._results(machine_id)
        overdue = [item for item in overdue if (results.get(item["command_id"]) or {}).get("outcome") not in _FINAL]
        if not overdue:
            return 0
        written = 0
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
                body = {"machine_id": machine_id, "job_id": item["job_id"], "retention_id": item["retention_id"], "command_id": item["command_id"], "requested_by": item["requested_by"],
                        "requested_at": item["requested_at"], "expired_at": item["deadline"].isoformat(timespec="seconds"), "state": "expired"}
                self.db.audit(connection, actor="controller", event_type=EXPIRED, controller_version=__version__, policy_version=POLICY_VERSION,
                              reason=f"a release of a RETAINED folder had no answer from the machine within {VALID_SECONDS} s; it is no longer sent and may be asked again", details=body,
                              correlation={"machine_id": machine_id, "outcome_class": "FAILED"})
                done.add(item["command_id"])
                written += 1
        return written

    def pending(self, machine_id: str) -> list[dict[str, Any]]:
        """The requests still ``sent`` (no final answer, not expired), oldest first.  Any overdue request is first recorded as expired (S3)."""
        self.expire_overdue(machine_id)
        results, expired = self._results(machine_id), self._answers(machine_id, EXPIRED)
        return [item for item in reversed(self._requests(machine_id)) if self._state(item, results, expired) == "sent"]

    def recent(self, machine_id: str, limit: int = 20) -> list[dict[str, Any]]:
        """For the Admin card: the latest request for each retained folder (newest first) with its state (``sent``, ``released``, ``refused``, ``failed``, ``expired``) and the machine's words.
        An ``accepted`` answer keeps the state ``sent`` (the command is still sent until the final answer) and is shown as ``accepted: true``; a late answer is shown, never a state change."""
        self.expire_overdue(machine_id)
        results, expired, late = self._results(machine_id), self._answers(machine_id, EXPIRED), self._answers(machine_id, LATE)
        seen, shown = set(), []
        for item in self._requests(machine_id):
            key = (item["job_id"], item["retention_id"])
            if key in seen:
                continue
            seen.add(key)
            answer = results.get(int(item["command_id"])) or {}
            last_late = (late.get(int(item["command_id"])) or [{}])[-1]
            shown.append({**{name: value for name, value in item.items() if name != "deadline"}, "state": self._state(item, results, expired), "accepted": answer.get("outcome") == "accepted",
                          "detail": str(answer.get("detail") or "")[:200], "released_at": answer.get("released_at"), "answered_at": answer.get("answered_at"),
                          "expired_at": item["deadline"].isoformat(timespec="seconds") if self._state(item, results, expired) == "expired" else None,
                          "late_result": last_late.get("outcome"), "late_detail": str(last_late.get("detail") or "")[:200] or None})
            if len(shown) >= limit:
                break
        return shown

    # ---- asking
    def request(self, machine_id: str, job_id: str, retention_id: str, *, requested_by: str, reason: str, report: Mapping[str, Any] | None) -> dict[str, Any]:
        """Write the audit row, which queues the command.  Raises ``ReleaseRefused`` (nothing written) when the machine's latest report does not allow it or one is already waiting for this folder."""
        if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id) or not isinstance(retention_id, str) or not RETENTION_ID.fullmatch(retention_id):
            raise ReleaseRefused("The folder is named by its job id and its retention id, as the machine reports them. Nothing was changed.")
        problem = refusal_for(report, job_id, retention_id)
        if problem:
            raise ReleaseRefused(problem)
        reason = (reason or "").strip()[:MAX_REASON]
        by = (requested_by or "").strip()[:120]
        if not by:
            raise ReleaseRefused("A release must name the person who asked. Nothing was changed.")
        entry = retained_entry(report, job_id, retention_id) or {}
        waiting = [item for item in self.pending(machine_id) if item["job_id"] == job_id]
        with self.db.transaction() as connection:
            if waiting:
                raise ReleaseRefused(f"A release of {job_id[:60]} is already waiting for the machine (asked by {waiting[0]['requested_by']}). Wait for its answer. Nothing was changed.")
            row_id = self.db.audit(connection, actor=by, event_type=REQUESTED, controller_version=__version__, policy_version=POLICY_VERSION,
                                   reason=reason or "a RETAINED worker folder was asked to be released from the Admin page",
                                   details={"machine_id": machine_id, "job_id": job_id, "retention_id": retention_id, "retained_at": entry.get("retained_at"), "reason": reason,
                                            "requested_by": by, "command": COMMAND, "group": entry.get("group")},
                                   correlation={"machine_id": machine_id, "outcome_class": "PENDING"})
        return {"command_id": ID_BASE + int(row_id), "machine_id": machine_id, "job_id": job_id, "retention_id": retention_id, "requested_by": by, "reason": reason}

    # ---- the machine's channel
    def pending_for(self, machine_id: str, *, fresh_only: bool = False) -> list[dict[str, Any]]:
        """The release commands for a machine that has no final answer yet, in the shape of contract v2 (S3, S5).  A command repeats in every report answer until its final result arrives or it
        expires; a wait for work (``fresh_only``) carries it only the first time.  ``valid_for_seconds`` is what is left of ``VALID_SECONDS`` at this send (1..3600)."""
        now = self._clock()
        rows = [item for item in self.pending(machine_id) if not (fresh_only and item["command_id"] in self._sent) and int((item["deadline"] - now).total_seconds()) >= 1][:MAX_BATCH]
        for item in rows:
            self._sent.add(int(item["command_id"]))
        if len(self._sent) > 4096:
            self._sent.clear()
        return [{"command_id": item["command_id"], "command": COMMAND, "job_id": item["job_id"], "retention_id": item["retention_id"],
                 "valid_for_seconds": min(VALID_SECONDS, int((item["deadline"] - now).total_seconds())), "requested_by": item["requested_by"],
                 **({"reason": item["reason"]} if item["reason"] else {})} for item in rows]

    def accept_results(self, machine_id: str, results: list[Mapping[str, Any]]) -> None:
        """Keep the answers for release commands that are this machine's (S2, S3, S6).  An answer is matched on ``(command, command_id)``; one without ``command`` (a pre-R9 worker) is matched by
        the id range as before.  Ignored: another machine's command id, a restart command, an unknown outcome, a repeat of the answer already kept, anything after a final answer.  An answer
        to an expired request is kept as ``RETAINED_RELEASE_LATE_RESULT`` (once per outcome) and never changes its state."""
        wanted = [item for item in results if is_release_result(item) and item.get("outcome") in OUTCOMES]
        if not wanted:
            return
        self.expire_overdue(machine_id)
        asked = {item["command_id"]: item for item in self._requests(machine_id, 200)}
        known, expired = self._results(machine_id), self._answers(machine_id, EXPIRED)
        late = {(command_id, row.get("outcome")) for command_id, rows in self._answers(machine_id, LATE).items() for row in rows}
        with self.db.transaction() as connection:
            for item in wanted:
                command_id = int(item["command_id"])
                if command_id not in asked:
                    continue
                before = (known.get(command_id) or {}).get("outcome")
                if before in _FINAL or (before == "accepted" and item["outcome"] == "accepted"):
                    continue        # (a repeated or later answer: the first final one stands; no second row)
                released_at = item.get("released_at")
                body = {"command_id": command_id, "command": COMMAND, "machine_id": machine_id, "job_id": asked[command_id]["job_id"], "retention_id": asked[command_id]["retention_id"],
                        "outcome": item["outcome"], "detail": str(item.get("detail") or "")[:200],
                        "released_at": released_at if isinstance(released_at, int) and not isinstance(released_at, bool) else None}
                if command_id in expired:
                    if (command_id, item["outcome"]) in late:
                        continue
                    self.db.audit(connection, actor=f"machine:{machine_id}"[:128], event_type=LATE, controller_version=__version__, policy_version=POLICY_VERSION,
                                  reason=f"the machine answered an expired release of a RETAINED folder: {body['outcome']}; the request stays expired", details={**body, "state": "expired"},
                                  correlation={"machine_id": machine_id, "outcome_class": "FAILED"})
                    late.add((command_id, item["outcome"]))
                    continue
                self.db.audit(connection, actor=f"machine:{machine_id}"[:128], event_type=RESULT, controller_version=__version__, policy_version=POLICY_VERSION,
                              reason=f"the machine answered a release of a RETAINED folder: {body['outcome']}", details=body,
                              correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED" if body["outcome"] in ("released", "accepted") else "FAILED"})
                known[command_id] = body


def is_release_result(item: Mapping[str, Any]) -> bool:
    """S6 / ruling B1-a: whether a worker's command result answers a release command.  Matched on ``command`` when the worker sends it; a result without it (a pre-R9 worker) by the id range."""
    command = item.get("command")
    if command is None:
        return isinstance(item.get("command_id"), int) and ID_BASE <= int(item["command_id"]) < 2_000_000_000      # (from 2_000_000_000 the ids are forget_projects commands)
    return command == COMMAND
