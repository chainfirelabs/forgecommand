"""Saved page layouts: where a person put the nodes of the Agent Map (FC-22.2, D-063), and a person's own sidebar folders (FC-32.1b, D-093).

A layout is presentation data and nothing else.  It remembers where one person dragged each node on their own screen, so the map looks the same the next time they open it, on any device
they own.  It is kept in ``ui_layouts`` (migration 064): one row for each person, project and page.  No part of the controller reads it to decide anything, and it never holds or grants
authority, so, unlike the plan templates and the jobs, it is updated in place and is not an append-only ledger.  Every save and every reset still goes through the intent pipeline
(``ui.layout.save``, ``ui.layout.reset``), which audits it.

* **Whose it is.**  ``owner_of`` works the owner out from the signed-in principal: the account id when the principal belongs to an account, otherwise the principal id.  It is never a
  parameter, so one person can neither read nor write another person's layout.
* **What is accepted.**  ``clean_positions`` checks a save: a JSON object of at most 600 node ids (the Agent Map's id grammar, never a ``hidden:`` id, because those are new in every
  answer), each with finite ``x`` and ``y`` between -100,000 and 100,000, at most 64 KiB in all.  Anything else is refused in plain words and nothing is stored.
* **Sidebar folders.**  The second page, ``sidebar-folders`` (project ``""``), is one document for each person: ``{"folders": [{"id": "f-<8 hex>", "name": 1 to 60 characters, "open": true or false, "projects": [work
  project ids]}]}``, in the order shown.  ``clean_folders`` checks a save: at most 30 folders, 200 projects in a folder and 2,000 in all (so the document fits the 64 KiB the table allows), a project in at most
  one folder, and every id the shape of a work project id.  Folders grant nothing and confirm nothing: a read drops every id the reader cannot read now (missing, purged, deleted or no longer shared), so a folder
  never shows that a project exists, and a save that names one is refused in the same plain words as a project that does not exist.  The document may also carry one optional top-level key,
  ``projects_open`` (true or false; absent means open), which remembers whether the person left "Your projects" open or collapsed (FC-32.1d); a save carries it as a parameter of its own, a value that is not
  true or false is refused in plain words, and a save that leaves it out keeps the stored value.
* **Versions.**  The first save makes version 1 and every later save adds one.  A save names the version it was based on (``expected_version``; 0 for "nothing saved yet"); when the stored
  version has moved on, the save is refused, so a second window never silently overwrites the first.

Nothing here reads a repository, a model, a worker or the network.
"""
from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import __version__
from .errors import ConductorError

SCHEMA_VERSION = "1.0"
POLICY = "ui-layouts-1"
PAGE_AGENT_MAP = "agent-map"
PAGE_FOLDERS = "sidebar-folders"
PAGES = (PAGE_AGENT_MAP, PAGE_FOLDERS)
MAX_FOLDERS, MAX_FOLDER_PROJECTS, MAX_FOLDERED_PROJECTS, FOLDER_NAME_MAX = 30, 200, 2_000, 60
MAX_POSITIONS = 600
MAX_BYTES = 65_536
COORDINATE_LIMIT = 100_000
ALL_PROJECTS = ""            # the stored project of the view of every project
SAVED_EVENT, RESET_EVENT = "UI_LAYOUT_SAVED", "UI_LAYOUT_RESET"
# The Agent Map's node ids (FC-22.1): "<kind>:<record id>".  The record id is printable text with no space; "hidden:<n>" is a shape the reader may not read and is never a saved node.
NODE_KINDS = ("connection", "capability", "machine", "request", "plan", "task", "work_set", "attempt")
NODE_ID = re.compile(r"^(?:" + "|".join(NODE_KINDS) + r"):[^\s\x00-\x1f\x7f]{1,250}$")
FOLDER_ID = re.compile(r"^f-[0-9a-f]{8}$")
WORK_PROJECT_ID = re.compile(r"^pj-[0-9a-f]{16}$")
PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")      # the same grammar as the Agent Map's project option
STALE_WORDS = "Your layout changed in another window; reload to see it."
FOLDER_STALE_WORDS = "Your folders changed in another window; they were reloaded."
ARCHIVED_FILE = "An archived project can be taken out of a folder, but not filed. Unarchive it first. Nothing was changed."
NOT_KNOWN = "One of the projects in your folders is not known to you, so the folders were not saved. Reload the page and file the project again."


class LayoutInvalid(ConductorError):
    """The layout asked for is not valid; the message says what to change."""


class LayoutStale(ConductorError):
    """The saved layout moved on since the version the save was based on; ``current_version`` is the stored one."""

    def __init__(self, current_version: int, page: str = PAGE_AGENT_MAP) -> None:
        super().__init__(f"{FOLDER_STALE_WORDS if page == PAGE_FOLDERS else STALE_WORDS} (The saved layout is now at version {current_version}.)")
        self.current_version = current_version


# ============================================================================================================ validation (pure)
def clean_page(page: Any) -> str:
    if page not in PAGES:
        raise LayoutInvalid(f"page must be one of: {', '.join(PAGES)}.")
    return str(page)


def clean_project(project: Any) -> str:
    """The stored project: the repository id, or the empty text for the view of all projects."""
    if project is None or project == "":
        return ALL_PROJECTS
    if not isinstance(project, str) or not PROJECT.fullmatch(project):
        raise LayoutInvalid("project must be a repository id such as example/example-project, or left out for the view of all projects.")
    return project


def clean_expected_version(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise LayoutInvalid("expected_version must be the version you last read, a whole number from 0 (0 means nothing has been saved yet).")
    return value


def clean_positions(positions: Any) -> dict[str, dict[str, float | int]]:
    """The positions of a save, checked and in a canonical form; ``LayoutInvalid`` in plain words when anything is wrong."""
    if not isinstance(positions, dict):
        raise LayoutInvalid("positions must be an object that maps a node id to its position, for example {\"task:T-1\": {\"x\": 120, \"y\": 80}}.")
    if len(positions) > MAX_POSITIONS:
        raise LayoutInvalid(f"A layout holds at most {MAX_POSITIONS} node positions; this one has {len(positions)}. Reset the layout, or move fewer nodes.")
    cleaned: dict[str, dict[str, float | int]] = {}
    for node_id, position in positions.items():
        if not isinstance(node_id, str) or node_id.startswith("hidden:"):
            raise LayoutInvalid("A task in a project not shared with you has no saved position: its id changes with every answer, so it is always placed automatically.")
        if not NODE_ID.fullmatch(node_id):
            raise LayoutInvalid(f"{node_id[:60]!r} is not a node id of the Agent Map. A node id looks like task:T-1, attempt:att-1 or machine:machine-1.")
        if not isinstance(position, dict) or set(position) != {"x", "y"}:
            raise LayoutInvalid(f"The position of {node_id[:60]} must be an object with exactly x and y.")
        point: dict[str, float | int] = {}
        for axis in ("x", "y"):
            value = position[axis]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or abs(value) > COORDINATE_LIMIT:
                raise LayoutInvalid(f"{axis} of {node_id[:60]} must be a number between -{COORDINATE_LIMIT:,} and {COORDINATE_LIMIT:,}.")
            point[axis] = value
        cleaned[node_id] = point
    if len(_canonical(cleaned)) > MAX_BYTES:
        raise LayoutInvalid(f"A layout may be at most {MAX_BYTES // 1024} KiB; this one is larger. Reset the layout, or move fewer nodes.")
    return cleaned


def clean_folders(folders: Any) -> list[dict[str, Any]]:
    """The folders of a save, checked and in a canonical form; ``LayoutInvalid`` in plain words when anything is wrong.  Whether the reader may read each project is judged by the caller."""
    if not isinstance(folders, list):
        raise LayoutInvalid("folders must be a list of folders, for example [{\"id\": \"f-0123abcd\", \"name\": \"Docs\", \"open\": true, \"projects\": [\"pj-0123456789abcdef\"]}].")
    if len(folders) > MAX_FOLDERS:
        raise LayoutInvalid(f"You can keep at most {MAX_FOLDERS} folders; this has {len(folders)}. Delete a folder first.")
    cleaned: list[dict[str, Any]] = []
    folder_ids: set[str] = set()
    filed: set[str] = set()
    for folder in folders:
        if not isinstance(folder, dict) or set(folder) != {"id", "name", "open", "projects"}:
            raise LayoutInvalid("Each folder is an object with exactly id, name, open and projects.")
        folder_id, name, is_open, projects = folder["id"], folder["name"], folder["open"], folder["projects"]
        if not isinstance(folder_id, str) or not FOLDER_ID.fullmatch(folder_id) or folder_id in folder_ids:
            raise LayoutInvalid("A folder id is f- and 8 lowercase hex digits (for example f-0123abcd), and each folder has its own.")
        folder_ids.add(folder_id)
        flat = " ".join(name.split()) if isinstance(name, str) else ""
        if not 1 <= len(flat) <= FOLDER_NAME_MAX or any(ord(character) < 32 for character in flat):
            raise LayoutInvalid(f"A folder name is 1 to {FOLDER_NAME_MAX} characters of plain text on one line.")
        if not isinstance(is_open, bool):
            raise LayoutInvalid("open must be true or false.")
        if not isinstance(projects, list) or len(projects) > MAX_FOLDER_PROJECTS:
            raise LayoutInvalid(f"projects is a list of at most {MAX_FOLDER_PROJECTS} project ids for each folder.")
        for project in projects:
            if not isinstance(project, str) or not WORK_PROJECT_ID.fullmatch(project):
                raise LayoutInvalid(f"{str(project)[:60]!r} is not a project id. A project id is pj- and 16 lowercase hex digits.")
            if project in filed:
                raise LayoutInvalid("A project can be in only one folder. Take it out of the other folder first.")
            filed.add(project)
        cleaned.append({"id": folder_id, "name": flat, "open": is_open, "projects": list(projects)})
    if len(filed) > MAX_FOLDERED_PROJECTS:
        raise LayoutInvalid(f"Your folders hold at most {MAX_FOLDERED_PROJECTS} projects in all; this has {len(filed)}. Take some out of their folders.")
    if len(_canonical({"folders": cleaned})) > MAX_BYTES:
        raise LayoutInvalid(f"Your folders may be at most {MAX_BYTES // 1024} KiB in all; this is larger. Take some projects out of their folders.")
    return cleaned


def clean_projects_open(value: Any) -> bool:
    """``projects_open`` of a save: exactly true or false (FC-32.1d); ``LayoutInvalid`` in plain words otherwise."""
    if not isinstance(value, bool):
        raise LayoutInvalid("projects_open must be true or false: whether your list of projects is left open (true) or collapsed (false). Nothing was changed.")
    return value


def folder_project_ids(folders: list[dict[str, Any]]) -> list[str]:
    return [project for folder in folders for project in folder["projects"]]


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def owner_of(principal_id: str, account: Mapping[str, Any] | None) -> str:
    """The owner of a person's layouts: their account when they have one (so every device of the person shows the same arrangement), otherwise the signed-in principal itself."""
    return str(account["account_id"]) if account is not None and account.get("account_id") else str(principal_id)


# ============================================================================================================ the store
class UiLayouts:
    """The ``ui_layouts`` table.  ``db`` is the controller database; ``clock`` returns the current time (tests pass their own)."""

    def __init__(self, db: Any, clock: Callable[[], datetime] | None = None) -> None:
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    def _stamp(self) -> str:
        return self._clock().astimezone(UTC).isoformat(timespec="seconds")

    def read(self, owner: str, project: str, page: str) -> dict[str, Any]:
        """The owner's saved layout, or an empty layout at version 0 when nothing is saved.  ``positions`` is exactly what was saved."""
        rows = self.db.query("SELECT layout_json,version,updated_at FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, project, page))
        if not rows:
            return {"schema_version": SCHEMA_VERSION, "page": page, "project": project or None, "positions": {}, "version": 0, "updated_at": None}
        row = rows[0]
        try:
            positions = json.loads(str(row["layout_json"]))
            positions = clean_positions(positions)
        except (ValueError, LayoutInvalid):
            positions = {}      # (a row that cannot be read as positions is shown as empty, never half-used; the next save replaces it)
        return {"schema_version": SCHEMA_VERSION, "page": page, "project": project or None, "positions": positions, "version": int(row["version"]), "updated_at": str(row["updated_at"])}

    def current_version(self, owner: str, project: str, page: str) -> int:
        rows = self.db.query("SELECT version FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, project, page))
        return int(rows[0]["version"]) if rows else 0

    def save(self, owner: str, project: str, page: str, positions: Mapping[str, Any], expected_version: int, *, actor: str) -> dict[str, Any]:
        """Store the positions as the next version, or raise ``LayoutStale`` when the stored version is not ``expected_version``.  Audited in the same transaction."""
        cleaned = clean_positions(dict(positions))
        return self._write(owner, project, page, cleaned, expected_version, actor, f"a person saved how they arranged the {page} page", {"positions": len(cleaned)}, {"positions": len(cleaned)})

    def _write(self, owner: str, project: str, page: str, document: Any, expected_version: int, actor: str, reason: str, audited: dict[str, Any], returned: dict[str, Any]) -> dict[str, Any]:
        text = _canonical(document).decode("utf-8")
        now = self._stamp()
        with self.db.transaction() as connection:
            row = connection.execute("SELECT version FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, project, page)).fetchone()
            current = int(row["version"]) if row is not None else 0
            if current != expected_version:
                raise LayoutStale(current, page)
            version = current + 1
            if row is None:
                connection.execute("INSERT INTO ui_layouts(owner_id,project_id,page,layout_json,version,updated_at) VALUES(?,?,?,?,?,?)", (owner, project, page, text, version, now))
            else:
                connection.execute("UPDATE ui_layouts SET layout_json=?,version=?,updated_at=? WHERE owner_id=? AND project_id=? AND page=?", (text, version, now, owner, project, page))
            self.db.audit(connection, actor=actor, event_type=SAVED_EVENT, reason=reason, controller_version=__version__, policy_version=POLICY, details={"page": page, **audited, "version": version})
        return {"page": page, "project": project or None, "version": version, **returned, "updated_at": now}

    def read_folders(self, owner: str, readable: Callable[[list[str]], set[str]]) -> dict[str, Any]:
        """The owner's folders with every project the reader cannot read now left out (``readable`` answers which of the ids it is given may be read), at the stored version; no folders at version 0 when
        nothing is saved.  Nothing about a project the reader cannot read is ever in the answer."""
        rows = self.db.query("SELECT layout_json,version,updated_at FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, ALL_PROJECTS, PAGE_FOLDERS))
        if not rows:
            return {"schema_version": SCHEMA_VERSION, "page": PAGE_FOLDERS, "project": None, "folders": [], "version": 0, "updated_at": None}
        row = rows[0]
        try:
            folders = clean_folders(json.loads(str(row["layout_json"])).get("folders"))
        except (ValueError, AttributeError, LayoutInvalid):
            folders = []      # (a row that cannot be read as folders is shown as empty, never half-used; the next save replaces it)
        ids = folder_project_ids(folders)
        allowed = readable(ids) if ids else set()
        shown = [{**folder, "projects": [project for project in folder["projects"] if project in allowed]} for folder in folders]
        answer = {"schema_version": SCHEMA_VERSION, "page": PAGE_FOLDERS, "project": None, "folders": shown, "version": int(row["version"]), "updated_at": str(row["updated_at"])}
        projects_open = self._stored_projects_open(str(row["layout_json"]))
        if projects_open is not None:
            answer["projects_open"] = projects_open      # (FC-32.1d: only when saved; absent means open)
        return answer

    @staticmethod
    def _stored_projects_open(layout_json: str) -> bool | None:
        """``projects_open`` as stored (FC-32.1d), or None when the document has none or something that is not true or false (read as absent, so open)."""
        try:
            value = json.loads(layout_json).get("projects_open")
        except (ValueError, AttributeError):
            return None
        return value if isinstance(value, bool) else None

    def stored_folder_ids(self, owner: str) -> set[str]:
        """Every project id in the owner's stored folders, as stored (before any are left out for the reader)."""
        rows = self.db.query("SELECT layout_json FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, ALL_PROJECTS, PAGE_FOLDERS))
        try:
            return set(folder_project_ids(clean_folders(json.loads(str(rows[0]["layout_json"])).get("folders")))) if rows else set()
        except (ValueError, AttributeError, LayoutInvalid):
            return set()

    def refuse_unfit(self, owner: str, ids: list[str], readable: Callable[[list[str]], set[str]], archived: Callable[[list[str]], set[str]]) -> None:
        """``LayoutInvalid`` when a project in a save is not one the reader may read now (the same words whether it is missing or not shared), or is archived and was not already in the stored folders
        (an archived project can be taken out of a folder, and stays in one it is in, but is not filed)."""
        if not ids:
            return
        if set(ids) - readable(ids):
            raise LayoutInvalid(NOT_KNOWN)
        fresh = [project for project in ids if project not in self.stored_folder_ids(owner)]
        if fresh and archived(fresh):
            raise LayoutInvalid(ARCHIVED_FILE)

    def save_folders(self, owner: str, folders: Any, expected_version: int, *, actor: str, readable: Callable[[list[str]], set[str]], archived: Callable[[list[str]], set[str]],
                     projects_open: Any = None) -> dict[str, Any]:
        """Store the folders as the next version.  Refused (``LayoutInvalid``) when a project in them is not one the reader may read now, or is archived and not already filed (``refuse_unfit``);
        ``LayoutStale`` when the stored version is not ``expected_version``.  ``projects_open`` (FC-32.1d) is true or false, or None to keep the stored value (the document carries it only once it was saved)."""
        cleaned = clean_folders(folders)
        ids = folder_project_ids(cleaned)
        self.refuse_unfit(owner, ids, readable, archived)
        document: dict[str, Any] = {"folders": cleaned}
        audited = returned = {"folders": len(cleaned), "projects": len(ids)}
        if projects_open is not None:
            document["projects_open"] = clean_projects_open(projects_open)
            audited = returned = {**returned, "projects_open": document["projects_open"]}
        else:
            kept = self.db.query("SELECT layout_json FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, ALL_PROJECTS, PAGE_FOLDERS))
            stored = self._stored_projects_open(str(kept[0]["layout_json"])) if kept else None
            if stored is not None:
                document["projects_open"] = stored      # (a save that does not mention it, such as one from an older page, keeps the person's choice)
        return self._write(owner, ALL_PROJECTS, PAGE_FOLDERS, document, expected_version, actor, "a person saved their sidebar folders", audited, returned)

    def reset(self, owner: str, project: str, page: str, *, actor: str) -> dict[str, Any]:
        """Delete the saved layout.  Resetting a layout that is not saved changes nothing (``reset`` is false), and is still audited as asked."""
        with self.db.transaction() as connection:
            cursor = connection.execute("DELETE FROM ui_layouts WHERE owner_id=? AND project_id=? AND page=?", (owner, project, page))
            removed = cursor.rowcount > 0
            self.db.audit(connection, actor=actor, event_type=RESET_EVENT, reason=f"a person reset how they arranged the {page} page" if removed else f"a person asked to reset the {page} page, which had no saved layout",
                          controller_version=__version__, policy_version=POLICY, details={"page": page, "removed": removed})
        return {"page": page, "project": project or None, "reset": removed, "version": 0}
