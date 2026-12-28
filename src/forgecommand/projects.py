"""Work projects: the conversation workspaces that Work requests belong to (FC-30, D-085).

A *work project* is not a repository.  What the code, ``INTENT_ACCESS``, ``project_grants``, ``project_owners`` and ``ui_layouts.project_id`` call a "project" is a repository, and none of that is
renamed; a work project is always ``work_project`` / ``work_project_id`` (``pj-`` plus 16 hex) in code and SQL, and the interface will call it a project.

* **What it holds.**  A name (generated from the first request, renamable), an owner, members with a role (viewer, collaborator, owner), the repositories linked to it, the request files that belong to
  it, and the thread of messages (``project_messages``).  Every change is an append-only event row, written in the same transaction as the change, and audited.
* **Authority.**  A role maps onto the existing levels (``request_authority.WORK_PROJECT_ROLE_LEVEL``) and only ever narrows: it never adds access to a repository.  A person who is not a member gets the
  same "not found" as for a project that does not exist.  Reading never writes.
* **Links are records.**  The repositories linked to a project are recorded and shown; this package does not make them an access rule.  ``request_authority`` stays the rule for what a request may act on.
* **No model call anywhere here.**  Names and messages are deterministic.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping, NamedTuple, Sequence

from . import __version__, time_words
from . import accounts as acc
from . import project_holds
from . import project_messages as pm
from . import request_authority
from .database import CURRENT_INTENT_ID
from .errors import ConductorError
from .groups import GROUP_ID
from .security import looks_secret, redact_text

POLICY = "work-projects-1"
ID = re.compile(r"^pj-[0-9a-f]{16}$")
NAME_MAX, AUTO_NAME_MAX, DEFAULT_NAME = 120, 80, "New project"
MAX_MEMBERS, MAX_LINKS = 100, 50
MEMBER_ROLES = ("viewer", "collaborator")          # the roles a person can be given (the owner is the person who owns the project)
LIST_DEFAULT, LIST_MAX = 50, 200
REQUESTS_SHOWN = 50
NOT_FOUND = "That project is not known to you."
ARCHIVED_WORDS = "This project is archived. Unarchive it to continue."
TOMBSTONE_NAME = "Purged project"      # (FC-32.1a: what a purged project's row is named; the row stays so the audit trail still names an id that exists)
END_TO_STOP = "End the project to stop them,"      # (FC-32.1e: the sentence the sidebar looks for to offer "End project" inside the archive and delete windows)
PURGED_WORDS = "This project was permanently deleted, so nothing of it can be restored."
LIVE_STATES = ("ACTIVE", "COMPLETED", "ENDED", "ARCHIVED")
SUBJECT_KINDS = ("repository", "group", "new")      # (FC-32.1b: what a project was started on; shared contract C1)
HIDDEN_GROUP = "A repository group"      # what a reader who may not see the group is told; never its id, label or members
FOLLOW_STATES = ("ACTIVE", "COMPLETED", "ENDED")      # the projects whose links follow their group (an archived project is read-only; a deleted one is not shown)
FOLLOW_PROJECTS_PER_PASS, FOLLOW_CHANGES_PER_PASS = 100, 100
BACKFILL_LISTED = 500      # (FC-32.1c: the most projects the backfill report lists; the totals always count them all)
_NEWEST_INSTRUCTION = "(SELECT e.state FROM project_instruction_events e WHERE e.instruction_id=i.instruction_id ORDER BY e.event_id DESC LIMIT 1)"
_NEWEST_DECISION = "(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1)"


class WorkProjectError(ConductorError):
    """A work project change or read was refused; the text says what failed, why it matters and what to do."""


class LiveWorkBlocks(WorkProjectError):
    """FC-32.1e: archive or delete was refused because the project has live work that ending it would stop (``detail_code`` ``live_work_end_clears``: pages offer "End project")."""

    detail_code = "live_work_end_clears"


class WorkProjectNotFound(WorkProjectError):
    """The project does not exist, or the reader may not know it (the same answer for both, so a project's existence is never revealed)."""


class Standing(NamedTuple):
    exists: bool
    readable: bool
    level: int
    role: str | None


def new_id() -> str:
    return "pj-" + secrets.token_hex(8)


def write_hold_message(connection: sqlite3.Connection, event_id: int) -> None:
    """The thread message for one pause or resume event (idempotent on its source event).  Used right after the event is written and by the projector, so a rebuild gives the same thread."""
    row = connection.execute("SELECT work_project_id,kind,reason,created_at FROM work_project_holds WHERE event_id=?", (event_id,)).fetchone()
    if row is None:
        return
    key = "project_resumed" if row["kind"] == project_holds.RELEASE else "project_paused"
    pm.append(connection, str(row["work_project_id"]), "controller", "controller", pm.WORDING[key].format(reason=pm.quote(row["reason"]) or "none given"), f"project_hold:{event_id}",
              refs={}, created_at=str(row["created_at"]))


_LEADING_MARKS = re.compile(r"^[\s#>*+\-=_~`|]+")     # (issue 192: a Markdown heading, quote, list or rule mark in front of the first line)


def name_from_text(text: str) -> str:
    """The generated name of a project: the first line of the request with text in it, its leading Markdown marks and its bold marks taken off, whitespace collapsed,
    cut at a word boundary to at most 80 characters with an ellipsis; "New project" when empty."""
    lines = (_LEADING_MARKS.sub("", line).replace("**", "").rstrip(" #*`") for line in str(text or "").splitlines())
    first = next((line for line in lines if line.strip()), "")
    flat = redact_text(" ".join(first.split()))
    if not flat:
        return DEFAULT_NAME
    if len(flat) <= AUTO_NAME_MAX:
        return flat
    cut = flat[: AUTO_NAME_MAX - 1]
    if " " in cut and flat[AUTO_NAME_MAX - 1] != " ":
        cut = cut[: cut.rindex(" ")]
    return cut.rstrip(" .,;:-") + "…"


def clean_name(value: Any) -> str:
    if not isinstance(value, str):
        raise WorkProjectError("A project name is text of 1 to 120 characters. Nothing was changed.")
    name = " ".join(value.split())
    if not 1 <= len(name) <= NAME_MAX or any(ord(ch) < 32 for ch in name):
        raise WorkProjectError("A project name is 1 to 120 characters on one line. Nothing was changed.")
    return name


def member_id_of(viewer: request_authority.Viewer) -> str:
    """Who a signed-in principal is as a member: its account, or the principal itself when it belongs to none (the convention of ``ui_layouts``)."""
    return str(viewer.account["account_id"]) if viewer.account is not None and viewer.account.get("account_id") else viewer.principal_id


def _stamp(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).isoformat(timespec="seconds")


class Subject(NamedTuple):
    """What a work project was started on: ``kind`` (repository, group or new), ``ref`` (the repository id, the group id or the new project's name) and, for a group, the id of its CREATED event."""
    kind: str
    ref: str
    group_event: int | None = None


def subject_of(record: Mapping[str, Any] | None) -> Subject | None:
    """The subject a request file records, or ``None`` when it does not say yet (a request still being sorted, a question, an unreadable file).  Nothing is guessed: a group record that cannot be read
    is not turned into a repository."""
    if not isinstance(record, Mapping):
        return None
    group = record.get("group")
    if group is not None:
        if isinstance(group, Mapping):
            group_id, event = group.get("group_id"), group.get("created_event")
            if isinstance(group_id, str) and GROUP_ID.fullmatch(group_id) and isinstance(event, int) and not isinstance(event, bool) and event >= 1:
                return Subject("group", group_id, event)
        return None
    new = record.get("new_project")
    if isinstance(new, str) and 1 <= len(new) <= 200:
        return Subject("new", new)
    repository = record.get("repository_id")
    if isinstance(repository, str) and 1 <= len(repository) <= 200:
        return Subject("repository", repository)
    return None


class WorkProjects:
    """Work projects over the controller database.  ``clock`` returns the current time (tests pass their own)."""

    def __init__(self, db: Any, clock: Callable[[], datetime] | None = None) -> None:
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    # ============================================================================================ lookups (read only)
    def get(self, work_project_id: str, connection: sqlite3.Connection | None = None) -> sqlite3.Row | None:
        rows = self.db.query("SELECT * FROM work_projects WHERE work_project_id=?", (work_project_id,), connection=connection)
        return rows[0] if rows else None

    def role_of(self, work_project_id: str, member_id: str, connection: sqlite3.Connection | None = None) -> str | None:
        rows = self.db.query("SELECT role FROM work_project_members WHERE work_project_id=? AND member_id=?", (work_project_id, member_id), connection=connection)
        return str(rows[0]["role"]) if rows else None

    def standing(self, viewer: request_authority.Viewer, work_project_id: str) -> Standing:
        """What this viewer may do in one work project.  ``readable`` is false for a missing project and for one the viewer is not a member of (callers answer both with ``NOT_FOUND``)."""
        project = self.get(work_project_id) if ID.fullmatch(work_project_id or "") else None
        if project is None:
            return Standing(False, False, 0, None)
        role = self.role_of(work_project_id, member_id_of(viewer))
        readable, level = request_authority.work_project_standing(viewer, role)
        if project["state"] == "DELETED" and not (viewer.acts_all or role == "owner"):      # FC-32.1a: a deleted project is "not found" for everyone but its owner and an administrator
            return Standing(True, False, 0, role)
        return Standing(True, readable, level, role)

    def readable_among(self, viewer: request_authority.Viewer, work_project_ids: Any) -> set[str]:
        """Which of these work project ids the viewer may read now, in a few queries (FC-32.1b: the sidebar folders).  A project that is missing, purged, deleted or not shared with the viewer is simply not in
        the answer, so nothing says which of those it was.  A deleted project is left out even for its owner: the Recently deleted section lists it, a folder does not."""
        wanted = [item for item in dict.fromkeys(work_project_ids) if isinstance(item, str) and ID.fullmatch(item)]
        if viewer.blocked or not wanted:
            return set()
        found: set[str] = set()
        everyone = viewer.sees_all or viewer.acts_all
        member = member_id_of(viewer)
        for start in range(0, len(wanted), 400):
            chunk = wanted[start:start + 400]
            marks = ",".join("?" * len(chunk))
            if everyone:
                rows = self.db.query(f"SELECT work_project_id FROM work_projects WHERE state<>'DELETED' AND work_project_id IN ({marks})", tuple(chunk))
            else:
                rows = self.db.query(f"SELECT p.work_project_id FROM work_projects p JOIN work_project_members m ON m.work_project_id=p.work_project_id AND m.member_id=? "
                                     f"WHERE p.state<>'DELETED' AND p.work_project_id IN ({marks})", (member, *chunk))
            found.update(str(row[0]) for row in rows)
        return found

    def archived_among(self, work_project_ids: Any) -> set[str]:
        """Which of these work project ids are archived now (FC-32.1b: an archived project can be taken out of a folder but not filed).  Judge readability first: this says nothing about who may read them."""
        wanted = [item for item in dict.fromkeys(work_project_ids) if isinstance(item, str) and ID.fullmatch(item)]
        found: set[str] = set()
        for start in range(0, len(wanted), 400):
            chunk = wanted[start:start + 400]
            found.update(str(row[0]) for row in self.db.query(f"SELECT work_project_id FROM work_projects WHERE state='ARCHIVED' AND work_project_id IN ({','.join('?' * len(chunk))})", tuple(chunk)))
        return found

    def require(self, viewer: request_authority.Viewer, work_project_id: str, level: str) -> Standing:
        """The standing, or ``WorkProjectNotFound`` (not a member, or no such project) / a plain refusal (a member whose role is too low)."""
        found = self.standing(viewer, work_project_id)
        if not found.readable:
            raise WorkProjectNotFound(NOT_FOUND)
        if found.level < request_authority.LEVEL_RANK[level]:
            who = {"approve": "the project's owner", "edit": "a collaborator or the owner"}.get(level, "a member")
            raise WorkProjectError(f"Your role in this project ({found.role or 'administrator'}) does not allow that. It needs {who}. Ask the owner to change your role.")
        return found

    def current_repositories(self, work_project_id: str, connection: sqlite3.Connection | None = None) -> list[str]:
        rows = self.db.query(
            "SELECT e.repository_id FROM work_project_repositories e WHERE e.work_project_id=? AND e.kind='LINKED' "
            "AND e.event_id=(SELECT MAX(x.event_id) FROM work_project_repositories x WHERE x.work_project_id=e.work_project_id AND x.repository_id=e.repository_id) ORDER BY e.repository_id",
            (work_project_id,), connection=connection)
        return [str(row[0]) for row in rows]

    def facts(self, work_project_id: str) -> dict[str, Any]:
        """The state a precondition digest covers: the project's state and name, how far its member and repository histories have gone, and its newest pause or resume event, so a stale change is refused (412)."""
        project = self.get(work_project_id) if ID.fullmatch(work_project_id or "") else None
        if project is None:
            return {"work_project_id": work_project_id, "exists": False}
        members = self.db.query("SELECT COALESCE(MAX(event_id),0) FROM work_project_member_events WHERE work_project_id=?", (work_project_id,))[0][0]
        links = self.db.query("SELECT COALESCE(MAX(event_id),0) FROM work_project_repositories WHERE work_project_id=?", (work_project_id,))[0][0]
        hold = self.db.query("SELECT COALESCE(MAX(event_id),0) FROM work_project_holds WHERE work_project_id=?", (work_project_id,))[0][0]
        return {"work_project_id": work_project_id, "exists": True, "state": str(project["state"]), "name": str(project["name"]), "member_events": int(members), "repository_events": int(links),
                "hold_event": int(hold)}      # (FC-31.2: the newest pause or resume, so Pause, Resume, End and Continue are refused as stale once either has moved)

    # ============================================================================================ creating and linking requests
    def _audit(self, connection: sqlite3.Connection, actor: str, event: str, reason: str, details: Mapping[str, Any]) -> None:
        self.db.audit(connection, actor=actor, event_type=event, reason=reason[:300], controller_version=__version__, policy_version=POLICY, details=dict(details),
                      correlation={"outcome_class": "SUCCEEDED"})

    def _event(self, connection: sqlite3.Connection, work_project_id: str, kind: str, detail: Mapping[str, Any], actor: str) -> int:
        cursor = connection.execute("INSERT INTO work_project_events(work_project_id,kind,detail_json,actor,intent_id,created_at) VALUES(?,?,?,?,?,?)",
                                    (work_project_id, kind, json.dumps(dict(detail), sort_keys=True), actor[:200], CURRENT_INTENT_ID.get(), _stamp(self._clock)))
        return int(cursor.lastrowid)

    def _create(self, connection: sqlite3.Connection, work_project_id: str, name: str, owner_id: str, actor: str, source: str, created_at: str | None = None, subject: Subject | None = None) -> None:
        now = created_at or _stamp(self._clock)
        connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at,subject_kind,subject_ref,subject_group_event) VALUES(?,?,?,'ACTIVE',?,?,?,?,?)",
                           (work_project_id, name, owner_id, now, now, *(subject or (None, None, None))))
        connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,?,'owner',?,?)", (work_project_id, owner_id, actor[:200], now))
        connection.execute("INSERT INTO work_project_member_events(work_project_id,member_id,kind,role,previous_role,actor,intent_id,created_at) VALUES(?,?,'GRANTED','owner',NULL,?,?,?)",
                           (work_project_id, owner_id, actor[:200], CURRENT_INTENT_ID.get(), _stamp(self._clock)))
        self._event(connection, work_project_id, "CREATED", {"name": name, "owner": owner_id, "source": source}, actor)
        self._audit(connection, actor, "WORK_PROJECT_CREATED", "a work project was created", {"work_project_id": work_project_id, "owner": owner_id, "source": source})

    def register_submitted(self, request_id: str, work_project_id: str, text: str, owner_id: str, actor: str, created_at: str | None = None, subject: Subject | None = None) -> str:
        """Right after a request file is written: link it to its work project (created now, owned by ``owner_id``, when it does not exist yet, with the ``subject`` its first request records) and add the
        request's own text as a message.  Idempotent."""
        with self.db.transaction() as connection:
            if connection.execute("SELECT 1 FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone() is None:
                self._create(connection, work_project_id, name_from_text(text), owner_id, actor, "submit", subject=subject)
            connection.execute("INSERT OR IGNORE INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,'submit')", (request_id, work_project_id, _stamp(self._clock)))
            self._text_message(connection, request_id, work_project_id, text, owner_id, created_at)
        return work_project_id

    @staticmethod
    def _text_message(connection: sqlite3.Connection, request_id: str, work_project_id: str, text: str, member_id: str, created_at: str | None) -> None:
        body = redact_text(text.strip() or "(empty request)")[: pm.MAX_BODY_CHARS]
        pm.append(connection, work_project_id, "operator", f"person:{member_id}", body, f"request:{request_id}:text", refs={"request": request_id}, created_at=created_at)

    def link_existing_request(self, record: Mapping[str, Any]) -> str | None:
        """Linker (R6): map one request file that has no ``work_project_requests`` row.  A file that names a work project (a submit that stopped before its row was written) is repaired into that
        project, which is created when it is missing; any other (a request from before work projects) gets a new project of its own, owned by its asker, and the repository it runs on is linked
        with source ``backfill``.  Idempotent."""
        request_id, asker = str(record["request_id"]), str(record.get("principal_id") or "unknown")
        text, created = str(record.get("text") or ""), str(record.get("created_at") or "") or None
        named = record.get("work_project_id")
        wp = named if isinstance(named, str) and ID.fullmatch(named) else None
        owner = pm.member_of(self.db, asker)
        with self.db.transaction() as connection:
            if wp is not None and self.is_purged(connection, wp):      # (FC-32.1a: a purged project's requests are not linked to its tombstone again)
                return None
            if connection.execute("SELECT 1 FROM work_project_requests WHERE request_id=?", (request_id,)).fetchone() is not None:
                return None
            existed = wp is not None and connection.execute("SELECT 1 FROM work_projects WHERE work_project_id=?", (wp,)).fetchone() is not None
            if not existed:
                wp = wp or new_id()
                self._create(connection, wp, name_from_text(text), owner, "controller", "submit" if named else "backfill", created_at=created if created and len(created) >= 10 else None, subject=subject_of(record))
            source = "submit" if named else "backfill"
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", (request_id, wp, _stamp(self._clock), source))
            if source == "backfill":
                members = [str(item) for item in ((record.get("group") or {}).get("members") or [])] if isinstance(record.get("group"), Mapping) else []
                if record.get("repository_id"):
                    self._link(connection, str(wp), str(record["repository_id"]), "backfill", "controller", enforce_cap=False)
                for repository in members:
                    self._link(connection, str(wp), repository, "backfill", self.group_actor(record), enforce_cap=False)
            self._text_message(connection, request_id, str(wp), text, owner, created)
        return str(wp)

    @staticmethod
    def group_actor(record: Mapping[str, Any]) -> str:
        """Who a link is recorded as made by when it comes from the group a request names (FC-32.1b): ``group:<group id>``, which is how the follow step knows which links came from the group."""
        group = record.get("group")
        return f"group:{group['group_id']}" if isinstance(group, Mapping) and isinstance(group.get("group_id"), str) else "controller"

    def link_planned_repository(self, connection: sqlite3.Connection, work_project_id: str, repository_id: str, actor: str = "controller") -> bool:
        """Projector, inside its transaction: the repository a request's plan was made for, linked to the request's work project with source ``request``.  Done once for a repository: a link a
        person removed afterwards is not put back."""
        if connection.execute("SELECT 1 FROM work_project_repositories WHERE work_project_id=? AND repository_id=? AND source='request'", (work_project_id, repository_id)).fetchone() is not None:
            return False
        return self._link(connection, work_project_id, repository_id, "request", actor, enforce_cap=False)

    def record_subject(self, connection: sqlite3.Connection, work_project_id: str, subject: Subject) -> bool:
        """Set the subject of a project that has none yet (the trigger refuses any later change).  Returns whether it was set."""
        cursor = connection.execute("UPDATE work_projects SET subject_kind=?,subject_ref=?,subject_group_event=? WHERE work_project_id=? AND subject_kind IS NULL",
                                    (subject.kind, subject.ref, subject.group_event, work_project_id))
        return cursor.rowcount > 0

    # ============================================================================================ changes a person makes
    def _live(self, connection: sqlite3.Connection, work_project_id: str) -> sqlite3.Row:
        row = connection.execute("SELECT * FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
        if row is None or row["state"] == "DELETED":
            raise WorkProjectNotFound(NOT_FOUND)
        return row

    @staticmethod
    def _writable(row: sqlite3.Row) -> None:
        """An archived project is read-only (FC-32.1a): everything but unarchive, delete, rename and member changes is refused in the same words."""
        if row["state"] == "ARCHIVED":
            raise WorkProjectError(ARCHIVED_WORDS + " Nothing was changed.")

    def rename(self, work_project_id: str, name: Any, actor: str) -> dict[str, Any]:
        new = clean_name(name)
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            old = str(row["name"])
            if old == new:
                return {"work_project_id": work_project_id, "name": old, "changed": False}
            connection.execute("UPDATE work_projects SET name=? WHERE work_project_id=?", (new, work_project_id))
            event = self._event(connection, work_project_id, "RENAMED", {"from": old, "to": new}, actor)
            pm.append(connection, work_project_id, "controller", "controller", pm.WORDING["renamed"].format(old=pm.quote(old, NAME_MAX), new=pm.quote(new, NAME_MAX)),
                      f"project_event:{event}", refs={}, clock=self._clock)
            self._audit(connection, actor, "WORK_PROJECT_RENAMED", "a work project was renamed", {"work_project_id": work_project_id})
        return {"work_project_id": work_project_id, "name": new, "changed": True}

    def _known_member(self, member_id: str) -> None:
        """A member is an account, or an automation or person principal that belongs to no account.  A device of an account is shared through its account."""
        if acc.account_by_id(self.db, member_id) is not None:
            return
        if self.db.query("SELECT 1 FROM operator_principals WHERE principal_id=?", (member_id,)):
            account = acc.account_of_principal(self.db, member_id)
            if account is not None:
                raise WorkProjectError("That id belongs to a device. Share the project with the person's account instead. Nothing was changed.")      # (no account name or id is given away)
            return
        raise WorkProjectError("That person is not known to the controller. Type the name of an account (any letter case) or its id (an administrator can list the accounts with: forgecommand account list). Nothing was changed.")

    def resolve_member(self, value: Any) -> Any:
        """The id of the person typed: an account id or a principal id as it is, else the account whose name is exactly the text (FC-32.1a; the name column is unique).  There is no search and no list:
        a text that is neither is returned unchanged and ``_known_member`` answers it with the one "not known" wording."""
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 200:
            return value
        text = value.strip()
        if acc.account_by_id(self.db, text) is not None or self.db.query("SELECT 1 FROM operator_principals WHERE principal_id=?", (text,)):
            return text
        rows = self.db.query("SELECT account_id FROM accounts WHERE name=?", (text,))
        return str(rows[0]["account_id"]) if rows else text

    def set_member(self, work_project_id: str, member_id: Any, role: Any, actor: str) -> dict[str, Any]:
        if role == "owner":
            raise WorkProjectError("A project has one owner, the person who owns it. Give the role viewer or collaborator. Nothing was changed.")
        if role not in MEMBER_ROLES:
            raise WorkProjectError("A role is viewer (can read) or collaborator (can read and ask for work). Nothing was changed.")
        if not isinstance(member_id, str) or not 1 <= len(member_id) <= 200:
            raise WorkProjectError("member_id is the name or id of an account (or the id of a principal). Nothing was changed.")
        member_id = self.resolve_member(member_id)
        self._known_member(member_id)
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            if member_id == row["owner_id"]:
                raise WorkProjectError("That person owns this project and already has every right in it. Nothing was changed.")
            current = connection.execute("SELECT role FROM work_project_members WHERE work_project_id=? AND member_id=?", (work_project_id, member_id)).fetchone()
            if current is not None and current["role"] == role:
                return {"work_project_id": work_project_id, "member_id": member_id, "role": role, "changed": False}
            if current is None and int(connection.execute("SELECT COUNT(*) FROM work_project_members WHERE work_project_id=?", (work_project_id,)).fetchone()[0]) >= MAX_MEMBERS:
                raise WorkProjectError(f"A project has at most {MAX_MEMBERS} members. Remove a member first. Nothing was changed.")
            now = _stamp(self._clock)
            if current is None:
                connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,?,?,?,?)", (work_project_id, member_id, role, actor[:200], now))
            else:
                connection.execute("UPDATE work_project_members SET role=?,granted_by=?,granted_at=? WHERE work_project_id=? AND member_id=?", (role, actor[:200], now, work_project_id, member_id))
            connection.execute("INSERT INTO work_project_member_events(work_project_id,member_id,kind,role,previous_role,actor,intent_id,created_at) VALUES(?,?,?,?,?,?,?,?)",
                               (work_project_id, member_id, "GRANTED" if current is None else "CHANGED", role, None if current is None else current["role"], actor[:200], CURRENT_INTENT_ID.get(), now))
            self._audit(connection, actor, "WORK_PROJECT_MEMBER_SET", "a work project member's role was set", {"work_project_id": work_project_id, "member_id": member_id, "role": role,
                                                                                                          "previous_role": None if current is None else current["role"]})
        return {"work_project_id": work_project_id, "member_id": member_id, "role": role, "changed": True}

    def remove_member(self, work_project_id: str, member_id: Any, actor: str) -> dict[str, Any]:
        if not isinstance(member_id, str) or not 1 <= len(member_id) <= 200:
            raise WorkProjectError("member_id is the id of an account or principal. Nothing was changed.")
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            if member_id == row["owner_id"]:
                raise WorkProjectError("The owner cannot be removed from their own project. Nothing was changed.")
            current = connection.execute("SELECT role FROM work_project_members WHERE work_project_id=? AND member_id=?", (work_project_id, member_id)).fetchone()
            if current is None:
                return {"work_project_id": work_project_id, "member_id": member_id, "removed": False}
            connection.execute("DELETE FROM work_project_members WHERE work_project_id=? AND member_id=?", (work_project_id, member_id))
            connection.execute("INSERT INTO work_project_member_events(work_project_id,member_id,kind,role,previous_role,actor,intent_id,created_at) VALUES(?,?,'REMOVED',NULL,?,?,?,?)",
                               (work_project_id, member_id, current["role"], actor[:200], CURRENT_INTENT_ID.get(), _stamp(self._clock)))
            self._audit(connection, actor, "WORK_PROJECT_MEMBER_REMOVED", "a work project member was removed", {"work_project_id": work_project_id, "member_id": member_id, "previous_role": current["role"]})
        return {"work_project_id": work_project_id, "member_id": member_id, "removed": True}

    def _link(self, connection: sqlite3.Connection, work_project_id: str, repository_id: str, source: str, actor: str, *, enforce_cap: bool = True) -> bool:
        latest = connection.execute("SELECT kind FROM work_project_repositories WHERE work_project_id=? AND repository_id=? ORDER BY event_id DESC LIMIT 1", (work_project_id, repository_id)).fetchone()
        if latest is not None and latest["kind"] == "LINKED":
            return False
        if len(self.current_repositories(work_project_id, connection)) >= MAX_LINKS:
            if enforce_cap:
                raise WorkProjectError(f"A project has at most {MAX_LINKS} linked repositories. Unlink one first. Nothing was changed.")
            return False      # (links the controller makes itself stop at the same limit)
        connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,'LINKED',?,?,?,?)",
                           (work_project_id, repository_id[:200], source, actor[:200], CURRENT_INTENT_ID.get(), _stamp(self._clock)))
        return True

    def link_repository(self, work_project_id: str, repository_id: Any, actor: str) -> dict[str, Any]:
        """Record a link to a repository the caller already checked the actor may ask on.  The repository must be registered with the controller."""
        if not isinstance(repository_id, str) or not 1 <= len(repository_id) <= 200:
            raise WorkProjectError("repository_id is the id of a registered repository. Nothing was changed.")
        if not self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (repository_id,)):
            raise WorkProjectError("That repository is not registered with the controller, so it cannot be linked. Nothing was changed.")
        with self.db.transaction() as connection:
            self._writable(self._live(connection, work_project_id))
            changed = self._link(connection, work_project_id, repository_id, "selected", actor)
            if changed:
                self._audit(connection, actor, "WORK_PROJECT_REPOSITORY_LINKED", "a repository was linked to a work project", {"work_project_id": work_project_id, "repository_id": repository_id})
        return {"work_project_id": work_project_id, "repository_id": repository_id, "linked": True, "changed": changed}

    def unlink_repository(self, work_project_id: str, repository_id: Any, actor: str) -> dict[str, Any]:
        if not isinstance(repository_id, str) or not 1 <= len(repository_id) <= 200:
            raise WorkProjectError("repository_id is the id of a linked repository. Nothing was changed.")
        with self.db.transaction() as connection:
            self._writable(self._live(connection, work_project_id))
            latest = connection.execute("SELECT kind FROM work_project_repositories WHERE work_project_id=? AND repository_id=? ORDER BY event_id DESC LIMIT 1", (work_project_id, repository_id)).fetchone()
            if latest is None or latest["kind"] != "LINKED":
                return {"work_project_id": work_project_id, "repository_id": repository_id, "linked": False, "changed": False}
            connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,'UNLINKED','selected',?,?,?)",
                               (work_project_id, repository_id, actor[:200], CURRENT_INTENT_ID.get(), _stamp(self._clock)))
            self._audit(connection, actor, "WORK_PROJECT_REPOSITORY_UNLINKED", "a repository was unlinked from a work project", {"work_project_id": work_project_id, "repository_id": repository_id})
        return {"work_project_id": work_project_id, "repository_id": repository_id, "linked": False, "changed": True}

    # ============================================================================================ links that follow a group (FC-32.1b)
    def follow_group(self, work_project_id: str, members: frozenset[str] | None, budget: int) -> tuple[int, bool]:
        """Keep one group project's links in step with its group, in one transaction.  ``members`` is the group's members now, or ``None`` when the group no longer exists as the one the project was
        started on (deleted, or made again: its CREATED event is another).  Returns ``(changes, complete)``; ``complete`` is false when ``budget`` ran out first (the next pass continues).

        * A repository now in the group that the project does not have is linked (source ``request``, actor ``group:<id>``), unless a person unlinked it.  One the group's own earlier step unlinked is
          linked again when the group takes it back.
        * A repository no longer in the group is unlinked only when the link came from the group (source ``request`` or ``backfill`` and actor ``group:<id>``): a link a person made, and a link of a
          later request, stay.
        * A deleted or replaced group ends the following with one thread message and unlinks nothing.
        * At most ``MAX_LINKS`` repositories are linked; when the group has more, the thread says so once.

        A project that has no link made for its group yet (no confirmed plan, or started before schema 75) is left alone.  Links are records, not authority; this changes no access, no running work and no
        snapshot a request keeps.  Idempotent: a second pass finds nothing to do."""
        with self.db.transaction(immediate=False) as connection:
            plan = self._follow_plan(connection, work_project_id, members)
        if plan is None:
            return 0, True      # (nothing to do: a read, no write lock)
        with self.db.transaction() as connection:
            plan = self._follow_plan(connection, work_project_id, members)      # (judged again inside the write transaction)
            if plan is None:
                return 0, True
            actor, unlink, link, gone, capped = plan
            if gone:
                pm.append(connection, work_project_id, "controller", "controller", pm.WORDING["group_gone"], f"group_gone:{gone}", refs={}, clock=self._clock)
                return 0, True
            changes = 0
            for name in unlink:
                if changes >= budget:
                    return changes, False
                self._follow(connection, work_project_id, name, "UNLINKED", actor, "group_left")
                changes += 1
            for name in link:
                if changes >= budget:
                    return changes, False
                self._follow(connection, work_project_id, name, "LINKED", actor, "group_joined")
                changes += 1
            if capped:
                pm.append(connection, work_project_id, "controller", "controller", pm.WORDING["group_links_capped"].format(limit=MAX_LINKS), "group_links_capped", refs={}, clock=self._clock)
        return changes, True

    def _follow_plan(self, connection: sqlite3.Connection, work_project_id: str, members: frozenset[str] | None,
                     assume_marked: Sequence[str] = ()) -> tuple[str, list[str], list[str], int, bool] | None:
        """What ``follow_group`` would do now: ``(actor, repositories to unlink, repositories to link, the group's CREATED event when the "stopped" message is still to be written else 0, whether the
        "too many" message is still to be written)``, or ``None`` when there is nothing to do.  ``assume_marked`` (FC-32.1c, the backfill's dry run) judges as if those repositories had already been
        marked as the group's links."""
        row = connection.execute("SELECT * FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
        if row is None or row["subject_kind"] != "group" or row["state"] not in FOLLOW_STATES:
            return None
        group_id, event = str(row["subject_ref"]), int(row["subject_group_event"])
        actor = f"group:{group_id}"
        history = list(connection.execute("SELECT repository_id,kind,source,actor FROM work_project_repositories WHERE work_project_id=? ORDER BY event_id", (work_project_id,)).fetchall())
        history += [{"repository_id": name, "kind": "LINKED", "source": "backfill", "actor": actor} for name in assume_marked]
        if not any(item["actor"] == actor for item in history):
            return None
        def written(key):
            return connection.execute("SELECT 1 FROM project_messages WHERE work_project_id=? AND source_event=?", (work_project_id, key)).fetchone() is not None
        if members is None:
            return None if written(f"group_gone:{event}") else (actor, [], [], event, False)
        latest = {str(item["repository_id"]): item for item in history}
        current = {name for name, item in latest.items() if item["kind"] == "LINKED"}
        unlink = sorted(name for name in current - members if latest[name]["source"] in ("request", "backfill") and latest[name]["actor"] == actor)
        link = sorted(name for name in members - current if name not in latest or (latest[name]["kind"] == "UNLINKED" and latest[name]["actor"] == actor))
        room = max(0, MAX_LINKS - (len(current) - len(unlink)))
        capped = len(link) > room
        link = link[:room]
        capped = capped and not written("group_links_capped")
        return (actor, unlink, link, 0, capped) if unlink or link or capped else None

    def _follow(self, connection: sqlite3.Connection, work_project_id: str, repository_id: str, kind: str, actor: str, wording: str) -> None:
        """One link or unlink the group made: the ledger row, its thread message and its audit row."""
        now = _stamp(self._clock)
        event = int(connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,?,'request',?,?,?)",
                                       (work_project_id, repository_id[:200], kind, actor, CURRENT_INTENT_ID.get(), now)).lastrowid)
        pm.append(connection, work_project_id, "controller", "controller", pm.WORDING[wording].format(repository=pm.quote(repository_id, 200)), f"repository_link:{event}",
                  refs={"repository": repository_id[:200]}, created_at=now)
        self._audit(connection, actor, "WORK_PROJECT_REPOSITORY_LINKED" if kind == "LINKED" else "WORK_PROJECT_REPOSITORY_UNLINKED",
                    "the repository group a work project follows changed", {"work_project_id": work_project_id, "repository_id": repository_id, "followed_group": actor[len("group:"):]})

    def follow_groups(self) -> dict[str, int]:
        """One bounded pass of the group-follow step over the projects started on a group (at most ``FOLLOW_PROJECTS_PER_PASS`` of them and ``FOLLOW_CHANGES_PER_PASS`` link changes; a cursor carries on
        in the next pass and starts over at the end).  Run by the projector."""
        from .groups import Groups
        with self.db.transaction(immediate=False) as connection:
            position = pm._cursor(connection, "group_follow")
            rows = connection.execute("SELECT rowid AS pos,work_project_id,subject_ref,subject_group_event FROM work_projects WHERE subject_kind='group' AND state IN ('ACTIVE','COMPLETED','ENDED') AND rowid>? "
                                      "ORDER BY rowid LIMIT ?", (position, FOLLOW_PROJECTS_PER_PASS)).fetchall()
        if not rows:
            if position:
                with self.db.transaction() as connection:
                    pm._set_cursor(connection, "group_follow", 0, _stamp(self._clock))
            return {}
        groups = Groups(self.db)
        state = groups.state()
        created = {str(item[0]): int(item[1]) for item in self.db.query("SELECT group_id,MAX(event_id) FROM repository_group_events WHERE event_type='CREATED' GROUP BY group_id")}
        changes, reached = 0, position
        for row in rows:
            group_id = str(row["subject_ref"])
            same = group_id in state and created.get(group_id) == row["subject_group_event"]
            done, complete = self.follow_group(str(row["work_project_id"]), frozenset(state[group_id]["members"]) if same else None, FOLLOW_CHANGES_PER_PASS - changes)
            changes += done
            if not complete:
                break
            reached = int(row["pos"])
        with self.db.transaction() as connection:
            pm._set_cursor(connection, "group_follow", 0 if reached == int(rows[-1]["pos"]) and len(rows) < FOLLOW_PROJECTS_PER_PASS else reached, _stamp(self._clock))
        return {"group_links": changes} if changes else {}

    # ============================================================================================ group projects from before schema 75 (FC-32.1c)
    @staticmethod
    def _snapshot_members(members_json: Any) -> set[str]:
        """The repositories a ``work_sets.members_json`` snapshot names: a list of objects with a ``repository_id`` (a plain id is read too).  A snapshot that cannot be read names nothing."""
        try:
            items = json.loads(str(members_json))
        except ValueError:
            return set()
        names = ((item.get("repository_id") if isinstance(item, Mapping) else item) for item in (items if isinstance(items, list) else []))
        return {name for name in names if isinstance(name, str) and 1 <= len(name) <= 200}

    def _backfill_judge(self, connection: sqlite3.Connection, row: sqlite3.Row, groups: Mapping[str, Any], created: Mapping[str, int],
                        requests: Callable[[str], Mapping[str, Any] | None] | None) -> dict[str, Any] | None:
        """What the backfill would do for one project, judged on ``connection``: the report entry, or ``None`` for a project that already follows its group (counted, not listed).

        Marked are the repositories that are linked now, whose newest link came from a request (or the backfill of old request files) and was made by ``controller`` (how a link was recorded before the
        group's own links had an actor), that are in the snapshot of a request of this project across this very group, and that are in the group now.  A repository that is the repository of any
        other request of the project (one that is not across this group, as this incarnation of it) is not marked: a link of such a request looks the same in the ledger.  Those request files are read
        with ``requests`` (request id to its record, or ``None`` when it cannot be read); if one cannot be read, nothing is marked (it is not known which links came from the group)."""
        wp, kind = str(row["work_project_id"]), row["subject_kind"]
        entry: dict[str, Any] = {"work_project_id": wp, "group_id": str(row["subject_ref"]) if kind == "group" else None, "mark": [], "skipped_reason": None, "then_follow": None}
        if kind != "group":
            entry["skipped_reason"] = ("This project's subject is not recorded yet, so it is not known which group it was started on. The controller records it on its next pass; run this command again after that. "
                                       "Nothing was changed.")
            return entry
        group_id, event = str(row["subject_ref"]), int(row["subject_group_event"])
        actor = f"group:{group_id}"
        history = connection.execute("SELECT repository_id,kind,source,actor FROM work_project_repositories WHERE work_project_id=? ORDER BY event_id", (wp,)).fetchall()
        if any(item["actor"] == actor for item in history):
            return None
        if group_id not in groups or created.get(group_id) != event:
            entry["skipped_reason"] = "The repository group this project was started on was deleted or made again, so there is nothing to follow. The project keeps its repositories."
            return entry
        latest = {str(item["repository_id"]): item for item in history}
        legacy = {name for name, item in latest.items() if item["kind"] == "LINKED" and item["source"] in ("request", "backfill") and item["actor"] == "controller"}
        snapshot: set[str] = set()
        for found in connection.execute("SELECT s.members_json FROM work_sets s JOIN work_project_requests q ON q.request_id=s.request_id WHERE q.work_project_id=? AND s.group_id=? AND s.group_created_event=?",
                                        (wp, group_id, event)).fetchall():
            snapshot |= self._snapshot_members(found["members_json"])
        members = frozenset(groups[group_id]["members"])
        wanted = legacy & snapshot & members
        nothing = ("None of this project's linked repositories were linked for its group and are still in it, so there is nothing to mark. "
                   "Links a person made, repositories linked by another request, and repositories that left the group are never marked.")
        if not wanted:
            entry["skipped_reason"] = nothing
            return entry
        of_group = {str(item[0]) for item in connection.execute("SELECT s.request_id FROM work_sets s JOIN work_project_requests q ON q.request_id=s.request_id "
                                                                "WHERE q.work_project_id=? AND s.group_id=? AND s.group_created_event=?", (wp, group_id, event))}
        elsewhere: set[str] = set()
        for found in connection.execute("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY rowid", (wp,)).fetchall():
            if str(found[0]) in of_group:
                continue
            record = requests(str(found[0])) if requests is not None else None
            if not isinstance(record, Mapping):
                entry["skipped_reason"] = ("A request of this project could not be read, so it is not known which links came from the group; link or unlink its repositories by hand. "
                                           "Nothing was changed.")
                return entry
            if isinstance(record.get("repository_id"), str) and record["repository_id"]:
                elsewhere.add(record["repository_id"])
        entry["mark"] = sorted(wanted - elsewhere)
        if not entry["mark"]:
            entry["skipped_reason"] = nothing
            return entry
        plan = self._follow_plan(connection, wp, members, assume_marked=entry["mark"])
        _, unlink, link, _, capped = plan if plan is not None else ("", [], [], 0, False)
        entry["then_follow"] = {"link": link, "unlink": unlink, "cap_message": pm.WORDING["group_links_capped"].format(limit=MAX_LINKS) if capped else None}
        return entry

    def backfill_group_links(self, *, actor: str, apply: bool = False, requests: Callable[[str], Mapping[str, Any] | None] | None = None) -> dict[str, Any]:
        """Let group projects from before schema 75 follow their group (FC-32.1c, operator-run).

        Before schema 75 a link made for a group request was recorded as ``controller``'s, so the follow step cannot tell it from any other and leaves the project alone.  This marks the links that
        came from the group's snapshot as the group's own (a new ``LINKED`` row, source ``backfill``, actor ``group:<id>``); it never unlinks, never changes a subject, and never marks a link a person
        made, and never a link another request of the project made (``requests`` reads a request file: its record, or ``None`` when it cannot be read, which stops that project).  Without ``apply`` nothing is written.  One transaction for each project, judged again inside it; a second run finds nothing to do.  ``actor`` is recorded in the audit row."""
        from .groups import Groups
        with self.db.transaction(immediate=False) as connection:
            rows = connection.execute(
                "SELECT rowid AS pos,* FROM work_projects WHERE state IN ('ACTIVE','COMPLETED','ENDED') AND (subject_kind='group' OR (subject_kind IS NULL AND EXISTS("
                "SELECT 1 FROM work_project_requests q JOIN work_sets s ON s.request_id=q.request_id WHERE q.work_project_id=work_projects.work_project_id))) ORDER BY rowid").fetchall()
            groups = Groups(self.db).state(connection)
            created = {str(item[0]): int(item[1]) for item in connection.execute("SELECT group_id,MAX(event_id) FROM repository_group_events WHERE event_type='CREATED' GROUP BY group_id")}
            judged = [(row, self._backfill_judge(connection, row, groups, created, requests)) for row in rows]
        entries, following = [], sum(1 for _, entry in judged if entry is None)
        for row, entry in judged:
            if entry is None:
                continue
            entry["applied"] = False
            if apply and entry["mark"]:
                entry = self._backfill_apply(str(row["work_project_id"]), actor, entry, requests)
            entries.append(entry)
        entries.sort(key=lambda item: 0 if item["mark"] else 1)      # (the projects that are marked come first, then the skipped ones; each in the order of the projects)
        marked = sum(1 for item in entries if item["mark"])      # (in an applied run a project that changed meanwhile has nothing left to mark and is counted as skipped)
        totals = {"examined": len(entries) + following, "marked" if apply else "would_mark": marked, "skipped": len(entries) - marked, "already_following": following}
        return {"dry_run": not apply, "totals": totals, "projects": entries[:BACKFILL_LISTED], "not_listed": max(0, len(entries) - BACKFILL_LISTED)}

    def _backfill_apply(self, work_project_id: str, actor: str, seen: dict[str, Any], requests: Callable[[str], Mapping[str, Any] | None] | None = None) -> dict[str, Any]:
        """Mark one project's repositories in one write transaction, after judging it again there (a change since it was looked at, or a concurrent run, leaves it as it is)."""
        from .groups import Groups
        with self.db.transaction() as connection:
            row = connection.execute("SELECT rowid AS pos,* FROM work_projects WHERE work_project_id=? AND state IN ('ACTIVE','COMPLETED','ENDED')", (work_project_id,)).fetchone()
            created = {str(item[0]): int(item[1]) for item in connection.execute("SELECT group_id,MAX(event_id) FROM repository_group_events WHERE event_type='CREATED' GROUP BY group_id")}
            entry = None if row is None else self._backfill_judge(connection, row, Groups(self.db).state(connection), created, requests)
            if entry is None or not entry["mark"]:
                reason = "The project changed while the command ran (it now follows its group, or its repositories or group changed), so nothing was marked." if entry is None or not entry["skipped_reason"] \
                    else entry["skipped_reason"]
                return {**seen, "mark": [], "skipped_reason": reason, "then_follow": None, "applied": False}
            group_actor, now = f"group:{entry['group_id']}", _stamp(self._clock)
            for name in entry["mark"]:
                connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,'LINKED','backfill',?,NULL,?)",
                                   (work_project_id, name[:200], group_actor, now))
            pm.append(connection, work_project_id, "controller", "controller", pm.WORDING["group_follow_backfill"], f"group_follow_backfill:{work_project_id}", refs={}, created_at=now)
            self._audit(connection, actor, "WORK_PROJECT_GROUP_LINKS_BACKFILLED", "a work project from before schema 75 now follows its repository group",
                        {"work_project_id": work_project_id, "group_id": entry["group_id"], "repositories": entry["mark"]})
            return {**entry, "applied": True}

    # ============================================================================================ pause, resume, end and continue (FC-31.2)
    @staticmethod
    def clean_reason(value: Any, *, required: bool) -> str:
        """The person's reason for a pause, resume or end: plain text of 1 to 500 characters (it is shown in the thread and kept in the audit trail), never a secret.  Empty is allowed only when ``required`` is false."""
        if value is None and not required:
            return ""
        if not isinstance(value, str) or not value.strip() or len(value) > project_holds.MAX_REASON or any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
            raise WorkProjectError(f"Say why in 1 to {project_holds.MAX_REASON} characters of plain text. Nothing was changed.")
        if looks_secret(value):
            raise WorkProjectError("The reason looks like it contains a password, key or token. It is shown in the thread and kept in the audit trail, so it was not used. Take the secret out and say why in words. Nothing was changed.")
        return " ".join(value.split())

    @staticmethod
    def _state_words(state: str) -> str:
        return {"COMPLETED": "completed", "ENDED": "ended", "ARCHIVED": "archived", "DELETED": "deleted"}.get(state, state.lower())

    def pause(self, work_project_id: str, reason: Any, actor: str) -> dict[str, Any]:
        """Pause a work project: nothing new of it starts until it is resumed.  A person's pause on one task stays as it is.  Judged again inside the transaction that records it."""
        text = self.clean_reason(reason, required=False)
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            self._writable(row)
            if row["state"] != "ACTIVE":
                raise WorkProjectError(f"This work project is {self._state_words(str(row['state']))}, so it cannot be paused. "
                                       + ("Continue it first if you want to work in it again. " if row["state"] in ("ENDED", "COMPLETED") else "") + "Nothing was changed.")
            existing = project_holds.pause_of(connection, work_project_id)
            if existing is not None:
                raise WorkProjectError(f"This work project is already paused (since {time_words.words(existing['since'], exact=True)}). Resume it when you are ready. Nothing was changed.")
            event = project_holds.append(connection, work_project_id, project_holds.HOLD, text, actor, CURRENT_INTENT_ID.get() or "none", _stamp(self._clock))
            write_hold_message(connection, event)
            self._audit(connection, actor, "WORK_PROJECT_PAUSED", (text or "a person paused the work project")[:300], {"work_project_id": work_project_id, "reason": text, "hold_event": event})
        return {"work_project_id": work_project_id, "paused": True, "reason": text,
                "message": "The work project is paused. Nothing new of it starts; steps already running finish, and nothing is canceled. Resume it when you are ready."}

    def resume(self, work_project_id: str, reason: Any, actor: str) -> dict[str, Any]:
        """Resume a paused work project.  It never lifts a person's hold on one task."""
        text = self.clean_reason(reason, required=False)
        with self.db.transaction() as connection:
            self._writable(self._live(connection, work_project_id))
            if project_holds.pause_of(connection, work_project_id) is None:
                raise WorkProjectError("This work project is not paused, so there is nothing to resume. Nothing was changed.")
            event = project_holds.append(connection, work_project_id, project_holds.RELEASE, text, actor, CURRENT_INTENT_ID.get() or "none", _stamp(self._clock))
            write_hold_message(connection, event)
            self._audit(connection, actor, "WORK_PROJECT_RESUMED", (text or "a person resumed the work project")[:300], {"work_project_id": work_project_id, "reason": text, "hold_event": event})
        return {"work_project_id": work_project_id, "paused": False, "reason": text,
                "message": "The work project is resumed. Its steps start again as they would have. A step you held yourself stays held until you release it."}

    def require_endable(self, work_project_id: str) -> sqlite3.Row:
        """The project row, or a plain refusal when it cannot be ended (not found, already ended, archived)."""
        row = self.get(work_project_id)
        if row is None or row["state"] == "DELETED":
            raise WorkProjectNotFound(NOT_FOUND)
        self._writable(row)
        if row["state"] == "ENDED":
            raise WorkProjectError(f"This work project already ended on {time_words.words(row['closed_at'] or 'an earlier date', exact=True)}. Continue it if you want to work in it again. Nothing was changed.")
        if row["state"] not in ("ACTIVE", "COMPLETED"):
            raise WorkProjectError(f"This work project is {self._state_words(str(row['state']))}, so it cannot be ended. Nothing was changed.")
        return row

    def finish_end(self, connection: sqlite3.Connection, work_project_id: str, reason: str, actor: str, summary: Mapping[str, Any]) -> int:
        """In the caller's transaction: set the state ENDED and ``closed_at``, write the STATE event and the controller message, and audit it.  The caller canceled the work first and withdrew the queued
        instructions in the same transaction; this is only the project's own record.  Returns the event id."""
        row = self._live(connection, work_project_id)
        if row["state"] not in ("ACTIVE", "COMPLETED"):
            raise WorkProjectError(f"This work project is {self._state_words(str(row['state']))} now, so it was not ended. Nothing was changed.")
        now = _stamp(self._clock)
        connection.execute("UPDATE work_projects SET state='ENDED',closed_at=? WHERE work_project_id=?", (now, work_project_id))
        event = self._event(connection, work_project_id, "STATE", {"from": str(row["state"]), "to": "ENDED", "reason": reason}, actor)
        pm.append(connection, work_project_id, "controller", "controller", pm.WORDING["project_ended"].format(reason=pm.quote(reason) or "none given"), f"project_event:{event}", refs={}, created_at=now)
        self._audit(connection, actor, "WORK_PROJECT_ENDED", (reason or "a person ended the work project")[:300], {"work_project_id": work_project_id, "reason": reason, **dict(summary)})
        return event

    def continue_project(self, work_project_id: str, actor: str) -> dict[str, Any]:
        """Move an ended or completed work project back to active.  Work that was canceled does not restart by itself; a person asks again."""
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            self._writable(row)
            if row["state"] == "ACTIVE":
                raise WorkProjectError("This work project is already active, so there is nothing to continue. Nothing was changed.")
            if row["state"] not in ("ENDED", "COMPLETED"):
                raise WorkProjectError(f"This work project is {self._state_words(str(row['state']))}, so it cannot be continued. Nothing was changed.")
            now = _stamp(self._clock)
            connection.execute("UPDATE work_projects SET state='ACTIVE',closed_at=NULL WHERE work_project_id=?", (work_project_id,))
            event = self._event(connection, work_project_id, "STATE", {"from": str(row["state"]), "to": "ACTIVE"}, actor)
            pm.append(connection, work_project_id, "controller", "controller", pm.WORDING["project_continued"], f"project_event:{event}", refs={}, created_at=now)
            self._audit(connection, actor, "WORK_PROJECT_CONTINUED", "a person continued the work project", {"work_project_id": work_project_id, "from": str(row["state"])})
        return {"work_project_id": work_project_id, "state": "ACTIVE",
                "message": "The work project is active again. Work that was canceled does not restart by itself; ask for it again, or queue an instruction."}

    # ============================================================================================ archive, delete, recover and the purge date (FC-32.1a)
    @staticmethod
    def purge_due(row: Mapping[str, Any]) -> str | None:
        """When a deleted project may be purged, and the last moment before which it can be recovered: ``deleted_at`` plus ``retention_days`` (UTC, to the second).  ``None`` when it was not deleted."""
        if row["deleted_at"] is None:
            return None
        try:
            moment = datetime.fromisoformat(str(row["deleted_at"]).replace("Z", "+00:00"))
        except ValueError:
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return (moment + timedelta(days=int(row["retention_days"]))).astimezone(UTC).isoformat(timespec="seconds")

    @staticmethod
    def is_purged(connection: sqlite3.Connection, work_project_id: str) -> bool:
        return connection.execute("SELECT 1 FROM work_project_purges WHERE work_project_id=? AND finished_at IS NOT NULL", (work_project_id,)).fetchone() is not None

    def _require_idle(self, connection: sqlite3.Connection, work_project_id: str, outside: Mapping[str, int], verb: str) -> None:
        """Archiving or deleting needs a project with no live work.  The caller counted what lives in request files and tasks (``outside``: ``requests``, ``steps``); the instructions and decisions are
        counted here, inside the transaction that changes the state."""
        counts = {
            ("unfinished request", "unfinished requests"): int(outside.get("requests", 0)), ("unfinished step", "unfinished steps"): int(outside.get("steps", 0)),
            ("queued or running instruction", "queued or running instructions"): int(connection.execute(f"SELECT COUNT(*) FROM project_instructions i WHERE i.work_project_id=? AND {_NEWEST_INSTRUCTION} IN ('QUEUED','STARTED')", (work_project_id,)).fetchone()[0]),
            ("question waiting for an answer", "questions waiting for an answer"): int(connection.execute(f"SELECT COUNT(*) FROM decisions d WHERE d.work_project_id=? AND {_NEWEST_DECISION}='PENDING'", (work_project_id,)).fetchone()[0]),
        }
        busy = [f"{count} {one if count == 1 else many}" for (one, many), count in counts.items() if count]
        if busy:
            state = connection.execute("SELECT state FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
            action = "archive" if verb == "archived" else "delete"
            ended = bool(state) and state[0] == "ENDED"
            what_next = f"The project is already ended, so wait until they finish, then {action} it." if ended else f"{END_TO_STOP} then {action} it."      # (End is refused for an ended project: it would only repeat itself)
            error = WorkProjectError if ended else LiveWorkBlocks
            raise error(f"This project still has work in progress ({', '.join(busy)}), so it cannot be {verb}. {what_next} Nothing was changed.")

    def _previous_state(self, connection: sqlite3.Connection, work_project_id: str, entered: str) -> str:
        """The state the project had before its newest move into ``entered`` (ARCHIVED or DELETED), from the STATE event that recorded it; ENDED or ACTIVE (by ``closed_at``) when no event says."""
        for row in connection.execute("SELECT detail_json FROM work_project_events WHERE work_project_id=? AND kind='STATE' ORDER BY event_id DESC", (work_project_id,)):
            try:
                detail = json.loads(str(row[0]))
            except ValueError:
                continue
            if detail.get("to") == entered and detail.get("from") in LIVE_STATES and detail.get("from") != entered:
                return str(detail["from"])
        closed = connection.execute("SELECT closed_at FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
        return "ENDED" if closed is not None and closed[0] else "ACTIVE"

    def _move(self, connection: sqlite3.Connection, row: sqlite3.Row, to: str, action: str, wording: str, actor: str, *, deleted_at: str | None) -> int:
        """One state move: the new state (and ``deleted_at``), the STATE event with the state it left, the thread message and the audit row.  Returns the event id."""
        now = _stamp(self._clock)
        connection.execute("UPDATE work_projects SET state=?,deleted_at=? WHERE work_project_id=?", (to, deleted_at, row["work_project_id"]))
        event = self._event(connection, str(row["work_project_id"]), "STATE", {"from": str(row["state"]), "to": to, "action": action}, actor)
        pm.append(connection, str(row["work_project_id"]), "controller", "controller", pm.WORDING[wording], f"project_event:{event}", refs={}, created_at=now)
        past = {"archive": "archived", "unarchive": "unarchived", "delete": "deleted", "recover": "recovered"}[action]
        self._audit(connection, actor, f"WORK_PROJECT_{past.upper()}", f"a person {past} the work project", {"work_project_id": str(row["work_project_id"]), "from": str(row["state"]), "to": to})
        return event

    def archive(self, work_project_id: str, actor: str, outside: Mapping[str, int], settle: Callable[[sqlite3.Connection], list[str]] | None = None) -> dict[str, Any]:
        """Archive a work project that has no live work: it leaves the project list for the Archived section and becomes read-only.  Unarchive restores the state it had."""
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            if row["state"] == "ARCHIVED":
                raise WorkProjectError("This project is already archived. Nothing was changed.")
            closed = settle(connection) if settle is not None and row["state"] == "ENDED" else []      # (FC-32.1e: an ended project's waiting questions no longer wait; if live work still blocks, all of this rolls back)
            self._require_idle(connection, work_project_id, outside, "archived")
            self._move(connection, row, "ARCHIVED", "archive", "project_archived", actor, deleted_at=None)
        return {"work_project_id": work_project_id, "state": "ARCHIVED", **({"decisions_superseded": len(closed)} if closed else {}),
                "message": "The project is archived. It is read-only now; unarchive it to work in it again." + (f" {len(closed)} {'question' if len(closed) == 1 else 'questions'} still waiting for an answer {'was' if len(closed) == 1 else 'were'} closed." if closed else "")}

    def unarchive(self, work_project_id: str, actor: str) -> dict[str, Any]:
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            if row["state"] != "ARCHIVED":
                raise WorkProjectError("This project is not archived, so there is nothing to unarchive. Nothing was changed.")
            back = self._previous_state(connection, work_project_id, "ARCHIVED")
            self._move(connection, row, back, "unarchive", "project_unarchived", actor, deleted_at=None)
        return {"work_project_id": work_project_id, "state": back, "message": f"The project is back in the state it had ({self._state_words(back)})."}

    def delete(self, work_project_id: str, confirm_name: Any, actor: str, outside: Mapping[str, int], settle: Callable[[sqlite3.Connection], list[str]] | None = None) -> dict[str, Any]:
        """Delete a work project that has no live work, after the person typed its current name.  It stays recoverable by its owner until ``deleted_at`` plus ``retention_days``; only then can an
        administrator purge it (see ``work_project_purge``)."""
        with self.db.transaction() as connection:
            row = self._live(connection, work_project_id)
            if not isinstance(confirm_name, str) or confirm_name != str(row["name"]):      # (exactly: case and spaces count)
                raise WorkProjectError("The name you typed is not this project's current name, so the project was not deleted. Type the name exactly as it is shown. Nothing was changed.")
            closed = settle(connection) if settle is not None and row["state"] == "ENDED" else []      # (FC-32.1e, as for archive)
            self._require_idle(connection, work_project_id, outside, "deleted")
            self._move(connection, row, "DELETED", "delete", "project_deleted", actor, deleted_at=_stamp(self._clock))
            due = self.purge_due(connection.execute("SELECT deleted_at,retention_days FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone())
        return {"work_project_id": work_project_id, "state": "DELETED", "purge_on": due, **({"decisions_superseded": len(closed)} if closed else {}),
                "message": f"The project is deleted. Its owner can recover it until {due}; after that an administrator can purge it for good."
                           + (f" {len(closed)} {'question' if len(closed) == 1 else 'questions'} still waiting for an answer {'was' if len(closed) == 1 else 'were'} closed." if closed else "")}

    def recover(self, work_project_id: str, actor: str) -> dict[str, Any]:
        """Restore a deleted work project to the state it had, until its purge date.  A purged project cannot be restored."""
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
            if row is None:
                raise WorkProjectNotFound(NOT_FOUND)
            if self.is_purged(connection, work_project_id):
                raise WorkProjectError(PURGED_WORDS + " Nothing was changed.")
            if row["state"] != "DELETED":
                raise WorkProjectError("This project is not deleted, so there is nothing to recover. Nothing was changed.")
            due = self.purge_due(row)
            if due is None or _stamp(self._clock) >= due:
                raise WorkProjectError("This project is past its recovery date and is waiting to be purged, so it cannot be recovered. Nothing was changed.")
            back = self._previous_state(connection, work_project_id, "DELETED")
            self._move(connection, row, back, "recover", "project_recovered", actor, deleted_at=None)
        return {"work_project_id": work_project_id, "state": back, "message": f"The project is recovered, in the state it had ({self._state_words(back)})."}

    # ============================================================================================ reads (never write)
    def subject_view(self, row: sqlite3.Row, viewer: request_authority.Viewer, cache: dict[str, Any]) -> dict[str, Any] | None:
        """What the project was started on, for this reader: ``{"kind", "label"}``, or ``None`` when it was not recorded.  A repository shows its id and a new project its name, as the project's other reads
        do.  A group shows its label only to a reader who may see it (an administrator, or a person who may ask for work across every member, the rule of ``session.groups``) and only while it is the
        same group; for anyone else, and for a group that was deleted or made again, the answer is ``A repository group``, with no id, label or member.  ``cache`` holds the group ledger for one read."""
        kind = row["subject_kind"]
        if kind is None:
            return None
        if kind != "group":
            return {"kind": str(kind), "label": str(row["subject_ref"])}
        label = HIDDEN_GROUP
        if not viewer.blocked and (viewer.admin or viewer.is_human):
            from .group_planning import MAX_GROUP_MEMBERS
            from .groups import Groups
            if "state" not in cache:
                groups = Groups(self.db)
                cache["state"] = groups.state()
                cache["created"] = {str(item[0]): int(item[1]) for item in self.db.query("SELECT group_id,MAX(event_id) FROM repository_group_events WHERE event_type='CREATED' GROUP BY group_id")}
            group_id = str(row["subject_ref"])
            item = cache["state"].get(group_id)
            if item is not None and cache["created"].get(group_id) == row["subject_group_event"]:
                members = list(item["members"])
                if viewer.admin or (1 <= len(members) <= MAX_GROUP_MEMBERS and viewer.may_ask_all(members)):
                    label = str(item.get("label") or group_id)
        return {"kind": "group", "label": label}

    def _summary(self, connection: sqlite3.Connection, row: sqlite3.Row, role: str | None, viewer: request_authority.Viewer | None = None, cache: dict[str, Any] | None = None) -> dict[str, Any]:
        latest = pm.ProjectMessages(self.db).latest_seq(str(row["work_project_id"]), connection)
        summary = {"work_project_id": str(row["work_project_id"]), "name": str(row["name"]), "state": str(row["state"]), "role": role or "administrator",
                "paused": project_holds.is_paused(connection, str(row["work_project_id"])),      # (FC-31.2: the list shows a paused project apart from its state)
                "member_count": int(connection.execute("SELECT COUNT(*) FROM work_project_members WHERE work_project_id=?", (row["work_project_id"],)).fetchone()[0]),      # (FC-32.1a: more than one is "Shared")
                "pending_decisions": int(connection.execute("SELECT COUNT(*) FROM decisions d WHERE d.work_project_id=? AND (SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1)='PENDING'",
                                                              (row["work_project_id"],)).fetchone()[0]),
                "latest_seq": latest, "updated_at": str(row["last_activity_at"]), "created_at": str(row["created_at"]),
                "subject": None if viewer is None else self.subject_view(row, viewer, cache if cache is not None else {})}      # (FC-32.1b: what it was started on, when that was recorded)
        if row["state"] == "DELETED":      # FC-32.1a: when it can no longer be recovered (and may be purged)
            due = self.purge_due(row)
            summary.update({"deleted_at": row["deleted_at"], "purge_on": due, "recoverable": due is not None and _stamp(self._clock) < due})
        return summary

    def _list_deleted(self, viewer: request_authority.Viewer, size: int, skip: int) -> dict[str, Any]:
        """The deleted projects the viewer may still recover: their own (as owner), or every one for an administrator.  A purged project's tombstone is not listed."""
        member = member_id_of(viewer)
        tombstone = "NOT EXISTS (SELECT 1 FROM work_project_purges u WHERE u.work_project_id=p.work_project_id AND u.finished_at IS NOT NULL)"
        with self.db.transaction(immediate=False) as connection:
            if viewer.acts_all:
                rows = connection.execute(f"SELECT p.*, m.role AS member_role FROM work_projects p LEFT JOIN work_project_members m ON m.work_project_id=p.work_project_id AND m.member_id=? "
                                          f"WHERE p.state='DELETED' AND {tombstone} ORDER BY p.deleted_at DESC, p.work_project_id DESC LIMIT ? OFFSET ?", (member, size + 1, skip)).fetchall()
            else:
                rows = connection.execute(f"SELECT p.*, m.role AS member_role FROM work_project_members m JOIN work_projects p ON p.work_project_id=m.work_project_id "
                                          f"WHERE m.member_id=? AND m.role='owner' AND p.state='DELETED' AND {tombstone} ORDER BY p.deleted_at DESC, p.work_project_id DESC LIMIT ? OFFSET ?",
                                          (member, size + 1, skip)).fetchall()
            more = len(rows) > size
            cache: dict[str, Any] = {}
            shown = [self._summary(connection, row, row["member_role"], viewer, cache) for row in rows[:size]]
        return {"work_projects": shown, "has_more": more, "projector_unplaced": pm.unplaced_count(self.db)}

    def list_for(self, viewer: request_authority.Viewer, limit: Any = None, offset: Any = None, state: Any = None) -> dict[str, Any]:
        """The work projects this viewer is a member of (an administrator, the workstation and the interim no-account mode: every one), newest first, with ``limit`` (default 50, at most 200) and ``offset``."""
        size = pm.clean_limit(limit, LIST_DEFAULT, LIST_MAX)
        skip = pm.clean_cursor(offset, "offset") or 0
        member = member_id_of(viewer)
        if viewer.blocked:
            return {"work_projects": [], "has_more": False, "projector_unplaced": 0}
        if state is not None:      # FC-32.1a: the one option is deleted
            if state != "deleted":
                raise WorkProjectError("state can only be deleted (the projects you may still recover). Nothing was changed.")
            return self._list_deleted(viewer, size, skip)
        with self.db.transaction(immediate=False) as connection:
            if viewer.sees_all:
                rows = connection.execute("SELECT p.*, m.role AS member_role FROM work_projects p LEFT JOIN work_project_members m ON m.work_project_id=p.work_project_id AND m.member_id=? "
                                          "WHERE p.state<>'DELETED' ORDER BY p.last_activity_at DESC, p.work_project_id DESC LIMIT ? OFFSET ?", (member, size + 1, skip)).fetchall()
            else:
                rows = connection.execute("SELECT p.*, m.role AS member_role FROM work_project_members m JOIN work_projects p ON p.work_project_id=m.work_project_id "
                                          "WHERE m.member_id=? AND p.state<>'DELETED' ORDER BY p.last_activity_at DESC, p.work_project_id DESC LIMIT ? OFFSET ?", (member, size + 1, skip)).fetchall()
            more = len(rows) > size
            cache: dict[str, Any] = {}
            shown = [self._summary(connection, row, row["member_role"], viewer, cache) for row in rows[:size]]
        return {"work_projects": shown, "has_more": more, "projector_unplaced": pm.unplaced_count(self.db)}

    def show(self, viewer: request_authority.Viewer, work_project_id: str, request_states: Callable[[list[str]], Mapping[str, str | None]]) -> dict[str, Any]:
        """One work project: the summary plus its members, linked repositories and requests (with their state), the request that is active now, and the number of queued instructions.

        ``request_states`` turns request ids into request states (the request flow supplies it; a request that cannot be read has the state ``None``)."""
        found = self.standing(viewer, work_project_id)
        if not found.readable:
            raise WorkProjectNotFound(NOT_FOUND)
        with self.db.transaction(immediate=False) as connection:
            row = connection.execute("SELECT * FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
            if row is None or row["state"] == "DELETED":
                raise WorkProjectNotFound(NOT_FOUND)
            summary = self._summary(connection, row, found.role, viewer)
            members = [{"member_id": str(item["member_id"]), "role": str(item["role"]), "name": str(item["name"] or item["member_id"])} for item in connection.execute(      # (FC-32.1a: the account's name, else the principal id)
                "SELECT m.member_id,m.role,a.name FROM work_project_members m LEFT JOIN accounts a ON a.account_id=m.member_id WHERE m.work_project_id=? "
                "ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'collaborator' THEN 1 ELSE 2 END, m.member_id", (work_project_id,))]
            request_ids = [str(item[0]) for item in connection.execute(
                "SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at DESC, request_id DESC LIMIT ?", (work_project_id, REQUESTS_SHOWN))]
            repositories = self.current_repositories(work_project_id, connection)
            queued = int(connection.execute("SELECT COUNT(*) FROM project_instructions i WHERE i.work_project_id=? AND (SELECT e.state FROM project_instruction_events e WHERE e.instruction_id=i.instruction_id "
                                            "ORDER BY e.event_id DESC LIMIT 1)='QUEUED'", (work_project_id,)).fetchone()[0])
            pause = project_holds.pause_of(connection, work_project_id)      # FC-31.2: read apart from a person's hold on one task
            closed_at = None if row["closed_at"] is None else str(row["closed_at"])
        states = request_states(request_ids)
        from .request_flow import _TERMINAL
        requests = [{"request_id": request_id, "state": states.get(request_id)} for request_id in request_ids]
        active = next((item["request_id"] for item in requests if item["state"] is not None and item["state"] not in _TERMINAL), None)
        return {**summary, "members": members, "repositories": repositories, "requests": requests, "active_request_id": active, "queued_instructions": queued,
                "pause": None if pause is None else {"reason": pause["reason"], "since": pause["since"]}, "closed_at": closed_at}


# ============================================================================================ a person's own preferences
PREFERENCES: dict[str, tuple[str, tuple[str, ...]]] = {"work.submit_default": ("queue", ("queue", "steer"))}      # key -> (default, allowed values)


class Preferences:
    """A person's own settings (``account_preferences``): the member id is the account, else the principal.  Only listed keys exist; a value outside its set is refused; every change is audited."""

    def __init__(self, db: Any, clock: Callable[[], datetime] | None = None) -> None:
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    def read(self, member_id: str) -> dict[str, Any]:
        """The person's preferences with the defaults filled in, and the version of each stored one (0 when still the default)."""
        stored = {str(row["key"]): (str(row["value"]), int(row["version"])) for row in self.db.query("SELECT key,value,version FROM account_preferences WHERE member_id=?", (member_id,))}
        return {"preferences": {key: stored.get(key, (default, 0))[0] for key, (default, _values) in PREFERENCES.items()},
                "versions": {key: stored.get(key, (default, 0))[1] for key, (default, _values) in PREFERENCES.items()},
                "defaults": {key: default for key, (default, _values) in PREFERENCES.items()}}

    def facts(self, member_id: str, key: str) -> dict[str, Any]:
        found = self.read(member_id)
        return {"key": key, "value": found["preferences"].get(key), "version": found["versions"].get(key)}

    def set(self, member_id: str, key: Any, value: Any, actor: str) -> dict[str, Any]:
        if key not in PREFERENCES:
            raise WorkProjectError(f"There is no preference called that. The preferences are: {', '.join(sorted(PREFERENCES))}. Nothing was changed.")
        if value not in PREFERENCES[key][1]:
            raise WorkProjectError(f"{key} is {' or '.join(PREFERENCES[key][1])}. Nothing was changed.")
        with self.db.transaction() as connection:
            row = connection.execute("SELECT value,version FROM account_preferences WHERE member_id=? AND key=?", (member_id, key)).fetchone()
            if (row["value"] if row else PREFERENCES[key][0]) == value and row is not None:
                return {"key": key, "value": value, "version": int(row["version"]), "changed": False}
            version = 1 if row is None else int(row["version"]) + 1
            now = _stamp(self._clock)
            if row is None:
                connection.execute("INSERT INTO account_preferences(member_id,key,value,version,updated_at) VALUES(?,?,?,?,?)", (member_id, key, value, version, now))
            else:
                connection.execute("UPDATE account_preferences SET value=?,version=?,updated_at=? WHERE member_id=? AND key=?", (value, version, now, member_id, key))
            self.db.audit(connection, actor=actor, event_type="PREFERENCE_SET", reason="a person changed a preference", controller_version=__version__, policy_version=POLICY,
                          details={"member_id": member_id, "key": key, "value": value, "version": version}, correlation={"outcome_class": "SUCCEEDED"})
        return {"key": key, "value": value, "version": version, "changed": True}
