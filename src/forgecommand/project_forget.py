"""``forget_projects``: the controller asks one machine to forget its cached project copies (PX-11 W3, D9 r1).

An administrator (or the controller, when a repository's access is removed) asks a machine to forget the copies of all its projects, or of the listed repositories.  Nothing is deleted by
the controller: the machine deletes its own cache and answers in its next report.  The command only removes, so it needs no step-up.

What happens at once, on the controller, when the request is made (claim C7(e): a forgotten copy is never advertised or used again): the machine's ``machine_project_bases`` rows for
those repositories are dropped and the in-memory inventory is forgotten, so no incremental bundle is cut against a copy the machine was told to forget.

Storage: the controller's append-only audit trail is the record AND the queue (as for the RETAINED folder release, ``retained_release.py``); no schema change.  A request is the audit row
``PROJECT_FORGET_REQUESTED``; its row id plus ``ID_BASE`` is the ``command_id``.  The first report answer (or wait for work) that carries a command writes the audit row
``PROJECT_FORGET_DELIVERED`` (S6, A5/C3): a result is kept only for a command delivered to that machine.  The machine's answer is the audit row ``PROJECT_FORGET_RESULT`` (matched on
``(command, command_id)``).  An answer that does not settle the request leaves it pending, so it is sent again: a ``forgotten`` whose ``remaining`` names a requested repository (or, for
all repositories, names any) is not kept at all; a ``failed`` with a non-empty ``remaining`` (the machine could not finish, for example a busy project) is kept for the machine page once and
the request stays pending.

Negotiation (C9, S5): the command goes only to a machine whose fresh project cache inventory is version 2 (``ProjectCache.speaks_w3``); a pre-W3 worker, or one with no cache, is never sent
it, and the request waits (it never expires).

Wire (additive, ``worker-protocol-v1.schema.json``): the report answer's ``commands`` carries
``{"command_id": N, "command": "forget_projects", "params": {"repository_ids": ["repo-a", ...] | null}, "requested_by": "..."}``; the machine's next report carries a ``command_results`` item
``{"command_id": N, "command": "forget_projects", "outcome": "forgotten" | "refused" | "failed", "detail": "...", "forgotten": [ids], "remaining": [ids]}``.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from .errors import ConductorError

COMMAND = "forget_projects"
REQUESTED = "PROJECT_FORGET_REQUESTED"
RESULT = "PROJECT_FORGET_RESULT"
DELIVERED = "PROJECT_FORGET_DELIVERED"
POLICY_VERSION = "project-forget"
ID_BASE = 2_000_000_000          # a forget command id is this plus the audit row id: it never meets a restart id (counts up from 1) or a RETAINED release id (1_000_000_000 + row)
# (no expiry: a deletion obligation is kept and sent until the machine answers it, C7(e); forgetting is idempotent, so a repeat does no harm)
MAX_BATCH = 2
MAX_IDS = 64
OUTCOMES = ("forgotten", "refused", "failed")
REPOSITORY_ID = re.compile(r"^[^\s\x00-\x1f]{1,128}$")
MAX_REASON = 300


class ForgetRefused(ConductorError):
    """A plain refusal.  Nothing was changed: no audit row, no command, no row dropped."""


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


def is_forget_result(item: Mapping[str, Any]) -> bool:
    """Matched on ``command``: a result that does not say ``forget_projects`` is never a forget answer, whatever its ``command_id``."""
    return item.get("command") == COMMAND


def settles(body: Mapping[str, Any]) -> bool:
    """Whether a kept answer ends the request: every answer but a ``failed`` that names repositories still held (the machine asks to be sent the request again)."""
    return not (body.get("outcome") == "failed" and bool(body.get("remaining")))


def contradicts(outcome: Any, remaining: list[str] | None, requested: list[str] | None) -> bool:
    """A ``forgotten`` answer whose ``remaining`` still names a requested repository (for a request of every repository: names any) says the request was not done."""
    if outcome != "forgotten" or not remaining:
        return False
    return requested is None or bool(set(remaining) & set(requested))


def _ids(value: Any) -> list[str] | None:
    """A list of repository ids from a machine's answer (bounded, each checked), or None when it is not one."""
    if not isinstance(value, list) or len(value) > MAX_IDS:
        return None
    if not all(isinstance(item, str) and REPOSITORY_ID.fullmatch(item) for item in value):
        return None
    return list(value)


class ProjectForgets:
    """The requests and answers, in the controller's audit trail only (a ``Database``)."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, project_cache: Any = None) -> None:
        self.db = database
        self._clock = clock or _now
        self._carried: dict[str, dict[int, int]] = {}      # (machine -> command -> carry sequence, in memory only: the last-carried order; empty after a restart, which falls back to the durable order)
        self._carry_seq = 0
        self.project_cache = project_cache      # (None: no cache here, so no machine is judged to speak W3 and no command is sent)

    # ---- reading
    def _requests(self, machine_id: str, limit: int | None = None) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT audit_id,occurred_at,actor,details_json FROM audit_events WHERE event_type=? AND machine_id=? ORDER BY audit_id DESC LIMIT ?", (REQUESTED, machine_id, -1 if limit is None else limit))
        found = []
        for row in rows:
            body = _details(row)
            asked = _when(row["occurred_at"])
            ids = body.get("repository_ids")
            if asked is None or not (ids is None or isinstance(ids, list)):
                continue
            found.append({"command_id": ID_BASE + int(row["audit_id"]), "requested_at": row["occurred_at"], "requested_by": str(body.get("requested_by") or row["actor"]),
                          "repository_ids": ids})
        return found

    def _results(self, machine_id: str, limit: int | None = None) -> dict[int, dict[str, Any]]:
        """Each command's answer: the first that settles it (it stands), else the first kept that did not (a ``failed`` naming what is still held)."""
        rows = self.db.query("SELECT audit_id,occurred_at,details_json FROM audit_events WHERE event_type=? AND machine_id=? ORDER BY audit_id DESC LIMIT ?", (RESULT, machine_id, -1 if limit is None else limit))
        found: dict[int, dict[str, Any]] = {}
        for row in reversed(rows):
            body = _details(row)
            if not isinstance(body.get("command_id"), int):
                continue
            kept = found.get(body["command_id"])
            if kept is None or (not settles(kept) and settles(body)):
                found[body["command_id"]] = {**body, "answered_at": row["occurred_at"]}
        return found

    def _delivered(self, machine_id: str) -> set[int]:
        """The command ids a report answer or a wait for work has carried to this machine (durable: the ``PROJECT_FORGET_DELIVERED`` audit rows)."""
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type=? AND machine_id=?", (DELIVERED, machine_id))
        return {body["command_id"] for body in map(_details, rows) if isinstance(body.get("command_id"), int)}

    def pending(self, machine_id: str) -> list[dict[str, Any]]:
        """Every request with no settling answer yet, oldest first (all of them, not a recent window; none expires)."""
        results = self._results(machine_id)
        return [item for item in reversed(self._requests(machine_id)) if item["command_id"] not in results or not settles(results[item["command_id"]])]

    def _carry_order(self, machine_id: str) -> list[dict[str, Any]]:
        """The pending requests in the order they are carried (ECO-D-162, C7(e)), from durable rows only: those never carried first (oldest first), then those carried but not settled, ordered
        by their latest activity (the later of the newest ``PROJECT_FORGET_DELIVERED`` row and the kept answer), oldest first, so a request just answered ``failed`` and carried again goes to the back."""
        latest: dict[int, int] = {}
        for row in self.db.query("SELECT audit_id,details_json FROM audit_events WHERE event_type=? AND machine_id=?", (DELIVERED, machine_id)):
            command = _details(row).get("command_id")
            if isinstance(command, int):
                latest[command] = max(latest.get(command, 0), int(row["audit_id"]))
        for row in self.db.query("SELECT audit_id,details_json FROM audit_events WHERE event_type=? AND machine_id=?", (RESULT, machine_id)):
            command = _details(row).get("command_id")
            if isinstance(command, int) and command in latest:
                latest[command] = max(latest[command], int(row["audit_id"]))
        memory = self._carried.get(machine_id, {})      # (every carried request goes to the back, also one the machine never answers: it keeps no old activity value that sorts it first)
        return sorted(self.pending(machine_id), key=lambda item: (item["command_id"] in latest, item["command_id"] in memory, memory.get(item["command_id"], latest.get(item["command_id"], 0)), item["command_id"]))

    def speaks(self, machine_id: str) -> bool:
        """C9 (S5): the machine advertised W3 (its fresh project cache inventory is version 2), so it takes ``forget_projects``."""
        cache = self.project_cache
        return cache is not None and bool(cache.speaks_w3(machine_id))

    def recent(self, machine_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """For the machine page: the latest requests with their state and the machine's words and lists.  States: ``forgotten``, ``refused``, ``failed`` (settled), ``retrying`` (a kept ``failed``
        answer that still names repositories: it is sent again), ``waiting`` (no answer and the machine does not speak W3 yet), ``sent`` (no answer; ``delivered`` says whether the machine has been
        sent it)."""
        results = self._results(machine_id)
        speaks, delivered = self.speaks(machine_id), self._delivered(machine_id)
        shown = []
        for item in self._requests(machine_id, limit * 2)[:limit]:
            answer = results.get(item["command_id"])
            if answer:
                state = "retrying" if not settles(answer) else answer["outcome"]
            else:
                state = "sent" if speaks else "waiting"
            shown.append({"command_id": item["command_id"], "requested_at": item["requested_at"], "requested_by": item["requested_by"], "repository_ids": item["repository_ids"], "state": state,
                          "detail": str((answer or {}).get("detail") or "")[:200], "answered_at": (answer or {}).get("answered_at"),
                          "forgotten": (answer or {}).get("forgotten"), "remaining": (answer or {}).get("remaining"), "delivered": item["command_id"] in delivered})
        return shown

    def last_report(self, machine_id: str) -> dict[str, Any] | None:
        """The last answer a machine gave to a forget command, as the machine page shows it: when, what it forgot and which project copies it said it still holds; None before any answer."""
        results = self._results(machine_id)
        answered = [body for body in results.values() if body.get("outcome") == "forgotten" and isinstance(body.get("remaining"), list)]
        if not answered:
            return None
        last = max(answered, key=lambda body: int(body["command_id"]))
        return {"answered_at": last["answered_at"], "forgotten": list(last.get("forgotten") or []), "remaining": list(last["remaining"]), "command_id": last["command_id"]}

    # ---- asking
    def request(self, machine_id: str, repository_ids: Sequence[str] | None, *, requested_by: str, reason: str = "") -> dict[str, Any]:
        """Write the audit row (which queues the command) and, in the same transaction, drop the machine's cache rows for those repositories, so nothing is selected for an incremental bundle
        meanwhile.  ``repository_ids`` None means every repository.  Raises ``ForgetRefused`` (nothing written) for a bad id list, an unknown machine, or no named person."""
        from .project_cache import ProjectCache
        ids: list[str] | None = None
        if repository_ids is not None:
            ids = sorted(set(repository_ids))
            if not ids or len(ids) > MAX_IDS or not all(isinstance(item, str) and REPOSITORY_ID.fullmatch(item) for item in ids):
                raise ForgetRefused(f"Name between 1 and {MAX_IDS} repository ids (or all of them). Nothing was changed.")
        by = (requested_by or "").strip()[:120]
        if not by:
            raise ForgetRefused("A request to forget project copies must name the person who asked. Nothing was changed.")
        if not self.db.query("SELECT 1 FROM machine_identities WHERE machine_id=?", (machine_id,)):
            raise ForgetRefused(f"No machine called {machine_id[:60]} has enrolled. Nothing was changed.")
        reason = (reason or "").strip()[:MAX_REASON]
        with self.db.transaction() as connection:
            dropped = ProjectCache.drop_rows(connection, machine_id, ids)
            row_id = self.db.audit(connection, actor=by, event_type=REQUESTED, controller_version=__version__, policy_version=POLICY_VERSION,
                                   reason=reason or "a machine was asked to forget its cached project copies",
                                   details={"machine_id": machine_id, "repository_ids": ids, "requested_by": by, "command": COMMAND, "dropped_rows": dropped},
                                   correlation={"machine_id": machine_id, "outcome_class": "PENDING"})
        if self.project_cache is not None:
            self.project_cache.forget_inventory(machine_id)
        return {"command_id": ID_BASE + int(row_id), "machine_id": machine_id, "repository_ids": ids, "requested_by": by, "dropped_rows": dropped}

    # ---- the machine's channel
    def pending_for(self, machine_id: str, *, fresh_only: bool = False) -> list[dict[str, Any]]:
        """The forget commands for a machine that has no settling answer yet, only when the machine speaks W3 (C9).  A command repeats in every report answer until its result arrives; a wait for
        work carries it only when no answer has carried it yet.  The first carrying writes the ``PROJECT_FORGET_DELIVERED`` row (S6), which ``accept_results`` requires."""
        if not self.speaks(machine_id):
            return []
        delivered = self._delivered(machine_id)
        rows = [item for item in self._carry_order(machine_id) if not (fresh_only and item["command_id"] in delivered)][:MAX_BATCH]
        results = self._results(machine_id)
        fresh = [item for item in rows if item["command_id"] not in delivered or item["command_id"] in results]      # (a request carried again after a kept ``failed`` answer writes a row too: it moves to the back)
        if fresh:
            with self.db.transaction() as connection:
                for item in fresh:
                    self.db.audit(connection, actor="controller", event_type=DELIVERED, controller_version=__version__, policy_version=POLICY_VERSION,
                                  reason="a request to forget project copies was carried to the machine", details={"command_id": item["command_id"], "command": COMMAND, "machine_id": machine_id},
                                  correlation={"machine_id": machine_id, "outcome_class": "PENDING"})
        memory = self._carried.setdefault(machine_id, {})
        for item in rows:
            self._carry_seq += 1
            memory[item["command_id"]] = self._carry_seq
        return [{"command_id": item["command_id"], "command": COMMAND, "params": {"repository_ids": item["repository_ids"]}, "requested_by": item["requested_by"]} for item in rows]

    def accept_results(self, machine_id: str, results: list[Mapping[str, Any]]) -> None:
        """Keep the answers to forget commands that are this machine's, matched on ``(command, command_id)``.  Ignored: another command, another machine's id, a command never delivered to this
        machine (S6), an unknown outcome, malformed lists, a ``forgotten`` whose ``remaining`` names a requested repository (the request stays pending), a repeat of an answer already kept (the
        first settling answer stands, no second row; a not-settling ``failed`` is kept once)."""
        wanted = [item for item in results if is_forget_result(item) and isinstance(item.get("command_id"), int) and not isinstance(item.get("command_id"), bool) and item.get("outcome") in OUTCOMES]
        if not wanted:
            return
        asked = {item["command_id"]: item for item in self._requests(machine_id)}
        known = self._results(machine_id)
        delivered = self._delivered(machine_id)
        with self.db.transaction() as connection:
            for item in wanted:
                command_id = int(item["command_id"])
                if command_id not in asked or command_id not in delivered or (command_id in known and settles(known[command_id])):
                    continue            # (a settling answer stands)
                forgotten, remaining = _ids(item.get("forgotten")), _ids(item.get("remaining"))
                if item["outcome"] == "forgotten" and (forgotten is None or remaining is None):
                    continue            # (a "forgotten" answer must say what; anything else is not kept)
                if contradicts(item["outcome"], remaining, asked[command_id]["repository_ids"]):
                    continue            # (S6: it says it forgot a repository it still holds; not kept, so the request is sent again)
                body = {"command_id": command_id, "command": COMMAND, "machine_id": machine_id, "outcome": item["outcome"], "detail": str(item.get("detail") or "")[:200],
                        "forgotten": forgotten, "remaining": remaining, "repository_ids": asked[command_id]["repository_ids"]}
                if command_id in known and not settles(body):
                    continue            # (a not-settling "failed" is kept once; the request is pending and sent again)
                self.db.audit(connection, actor=f"machine:{machine_id}"[:128], event_type=RESULT, controller_version=__version__, policy_version=POLICY_VERSION,
                              reason=f"the machine answered a request to forget project copies: {body['outcome']}", details=body,
                              correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED" if body["outcome"] == "forgotten" else "FAILED"})
                known[command_id] = body
