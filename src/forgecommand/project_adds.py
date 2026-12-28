"""The add journal for "add a project" and the start-up recovery that settles an add stopped half way (FC-M2P2-PX1h-2a, contract F6r2 as refined by PX1h r3 and r4).

One row of ``project_adds`` for each confirmed add.  The caller (the controller's add path, in a later slice) takes ``_registry_lock``, then walks the steps; every step is its own committed
transaction so a stop leaves exactly the rows the step before it committed::

    start(...)                  state started    the temporary name is chosen and recorded; nothing is on disk yet
    (mkdirat)
    created(add_id, dev, ino)   state created    right after the entry was made, before any Git
    (rename; Git)
    moved(add_id, dev, ino)     state moved      the identity re-read at the final name
    (registry write: the existing file fsync, rename, directory fsync)
    done(add_id, ...)           state done       the owner row, the PROJECT_ADDED audit and the state, in ONE transaction

A folder add (nothing is made) goes started -> done.  ``abandoned`` and ``lost`` are the two ways an add ends without a project.

Authority.  The journal is the controller's own record of what an add made; the file system is evidence only.  Nothing is removed unless its device and inode match what the journal recorded, and a
row never holds a credential, a URL or file contents.  Recovery never writes the registry; it only reads it.

Recovery rules (``recover``; PX1h r4).  Recovery decides only from the journal row and the controller's own registry.  It performs NO file-system operation on any journaled path: no open,
no status read, no removal.  (A path in the journal is untrusted evidence; the only safe thing to do with a leftover folder is to tell a person where it is.)

* ``started``: ``abandoned`` and an Admin notice naming the path (the temporary name is only a name; nothing about it was recorded).
* ``created`` / ``moved``, entry not in the registry: ``abandoned`` and an Admin notice naming the path and the recorded device and inode: "ForgeCommand left a folder here while adding a
  project; check it and remove it if it is not yours."
* ``moved``, entry in the registry: ``done`` (owner row, audit, state in one transaction; safe to run again).
* ``done``, entry absent from the registry: ``lost`` (the owner row this add wrote is removed in the same transaction, a ``PROJECT_ADD_LOST`` audit and an Admin notice).
The journaled ``path`` is the project's resolved absolute path (what the registry stores as ``local_checkout``); recovery compares it as text.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .database import Database, utc_now
from .errors import ConductorError

LOG = logging.getLogger(__name__)
KINDS = ("folder", "init", "url")
STATES = ("started", "created", "moved", "done", "abandoned", "lost")
IN_FLIGHT = ("started", "created", "moved")
OWNER_HOW = "added"                  # project_owners.assigned_by of the owner row an add writes (the one row schema 92 lets a lost add delete)
EVENT_ADDED, EVENT_LOST, EVENT_ABANDONED = "PROJECT_ADDED", "PROJECT_ADD_LOST", "PROJECT_ADD_ABANDONED"
EVENT_ACKNOWLEDGED = "PROJECT_ADD_NOTICE_ACKNOWLEDGED"

# Test seam (deterministic tests only; production leaves it None): ``FAULT(point)`` may raise inside ``done`` / ``lost`` to prove each is one transaction.
FAULT: Callable[[str], None] | None = None


class ProjectAddError(ConductorError):
    """A journal step that is not allowed or whose facts do not hold; nothing was changed."""


def _fault(point: str) -> None:
    if FAULT is not None:
        FAULT(point)


def _repository_ref(connection: Any, repository_id: str) -> str | None:
    """The audit table's repository column is a foreign key to ``repositories``; an add that never reached the registry has no such row, so the id is then kept in the details only."""
    return repository_id if connection.execute("SELECT 1 FROM repositories WHERE repository_id=?", (repository_id,)).fetchone() else None


def _text(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]


def _simple_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 255 or value in (".", "..") or "/" in value or "\0" in value:
        raise ProjectAddError(f"The {label} of the entry an add makes must be one plain name, so nothing was journaled.")
    return value


def _absolute(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or "\0" in value or len(value) > 4096:
        raise ProjectAddError(f"The {label} of an add must be an absolute path, so nothing was journaled.")
    return value


def _identity(dev: Any, ino: Any) -> tuple[int, int]:
    if not all(isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**63 for value in (dev, ino)):
        raise ProjectAddError("The device and inode of an entry must be non-negative integers, so nothing was recorded.")
    return int(dev), int(ino)


def get(db: Database, add_id: str) -> dict[str, Any] | None:
    rows = db.query("SELECT * FROM project_adds WHERE add_id=?", (add_id,))
    return dict(rows[0]) if rows else None


def _step(db: Database, add_id: str, allowed: tuple[str, ...], target: str, assignments: dict[str, Any], *, extra: Callable[[Any, dict[str, Any]], None] | None = None) -> dict[str, Any]:
    """One committed transition ``allowed -> target``: compare-and-swap on the state, so two writers can never both take the step."""
    with db.transaction() as connection:
        row = connection.execute("SELECT * FROM project_adds WHERE add_id=?", (add_id,)).fetchone()
        if row is None:
            raise ProjectAddError("That add is not in the journal, so nothing was changed.")
        row = dict(row)
        if row["state"] not in allowed:
            raise ProjectAddError(f"An add that is {row['state']} cannot become {target}, so nothing was changed.")
        if extra is not None:
            extra(connection, row)
        columns = {**assignments, "state": target, "updated_at": utc_now()}
        cursor = connection.execute(f"UPDATE project_adds SET {','.join(f'{name}=?' for name in columns)} WHERE add_id=? AND state=?",  # noqa: S608 - names are this module's own
                                    (*columns.values(), add_id, row["state"]))
        if cursor.rowcount != 1:
            raise ProjectAddError("The add changed while it was being updated, so nothing was changed.")
        return {**row, **columns}


def start(db: Database, *, account_id: str, plan_digest: str, source_kind: str, repository_id: str, path: str, parent_path: str | None = None, temp_name: str | None = None,
          final_name: str | None = None, add_id: str | None = None) -> str:
    """Journal a confirmed add as ``started`` (committed) and return its id.  An add that makes an entry (``init``, ``url``) names the directory it will make it in and the temporary and final
    names, before anything is made.  A second add for the same repository id while one is in flight is refused."""
    if source_kind not in KINDS:
        raise ProjectAddError("An add's source must be folder, init or url, so nothing was journaled.")
    if not isinstance(plan_digest, str) or not 1 <= len(plan_digest) <= 100 or not isinstance(repository_id, str) or not 1 <= len(repository_id) <= 200:
        raise ProjectAddError("An add needs its plan digest and the repository id the registry will hold, so nothing was journaled.")
    _absolute(path, "path")
    if source_kind == "folder":
        if parent_path is not None or temp_name is not None or final_name is not None:
            raise ProjectAddError("A folder add makes no entry, so it has no temporary name, so nothing was journaled.")
    else:
        _absolute(parent_path, "parent folder")
        _simple_name(temp_name, "temporary name")
        _simple_name(final_name, "final name")
    identifier = add_id or "pa-" + uuid.uuid4().hex[:24]
    now = utc_now()
    try:
        with db.transaction() as connection:
            connection.execute("INSERT INTO project_adds(add_id,account_id,plan_digest,source_kind,repository_id,path,parent_path,temp_name,final_name,state,started_at,updated_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,'started',?,?)", (identifier, account_id, plan_digest, source_kind, repository_id, path, parent_path, temp_name, final_name, now, now))
    except Exception as exc:
        if isinstance(exc, sqlite3.IntegrityError):
            raise ProjectAddError("An add of that project is already in progress, or the add could not be recorded, so nothing was journaled.") from exc
        raise
    return identifier


def created(db: Database, add_id: str, *, dev: int, ino: int) -> None:
    """Record the device and inode of the entry just made (right after ``mkdirat``, before any Git); ``started -> created``."""
    dev, ino = _identity(dev, ino)

    def needs_entry(_connection: Any, row: dict[str, Any]) -> None:
        if row["source_kind"] == "folder":
            raise ProjectAddError("A folder add makes no entry, so there is nothing to record, so nothing was changed.")
    _step(db, add_id, ("started",), "created", {"created_dev": dev, "created_ino": ino}, extra=needs_entry)


def moved(db: Database, add_id: str, *, dev: int, ino: int) -> None:
    """Record the identity re-read at the final name (after the rename); ``created -> moved``."""
    dev, ino = _identity(dev, ino)
    _step(db, add_id, ("created",), "moved", {"moved_dev": dev, "moved_ino": ino})


def _write_owner_and_audit(connection: Any, db: Database, row: dict[str, Any], *, actor: str, controller_version: str, policy_version: str, recovered: bool) -> None:
    existing = connection.execute("SELECT account_id FROM project_owners WHERE project_id=?", (row["repository_id"],)).fetchone()
    if existing is None:
        connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES(?,?,?,?)", (row["repository_id"], row["account_id"], utc_now(), OWNER_HOW))
    elif str(existing[0]) != row["account_id"]:
        raise ProjectAddError("The project already has a different owner, so the add was not completed and nothing was changed.")
    _fault("after_owner")
    details = {"add_id": row["add_id"], "repository_id": row["repository_id"], "source_kind": row["source_kind"], "account_id": row["account_id"], "plan_digest": row["plan_digest"], "path": row["path"]}
    if recovered:
        details["recovered_at_start"] = True
    db.audit(connection, actor=actor, event_type=EVENT_ADDED, reason="a project was added", controller_version=controller_version, policy_version=policy_version,
             repository_id=_repository_ref(connection, row["repository_id"]), details=details)
    _fault("after_audit")


def done(db: Database, add_id: str, *, actor: str | None = None, controller_version: str = __version__, policy_version: str = "unrecorded", recovered: bool = False) -> None:
    """The owner row, the ``PROJECT_ADDED`` audit and ``state = done`` in ONE transaction.  ``moved -> done`` (a folder add: ``started -> done``).  Safe to run again: an owner row the add already
    wrote is kept, and a row that is already done is refused rather than audited twice."""
    def write(connection: Any, row: dict[str, Any]) -> None:
        if row["source_kind"] != "folder" and row["state"] != "moved":
            raise ProjectAddError("An add that made an entry is done only after the entry was moved into place, so nothing was changed.")
        if row["source_kind"] == "folder" and row["state"] != "started":
            raise ProjectAddError("A folder add is done only from started, so nothing was changed.")
        _write_owner_and_audit(connection, db, row, actor=actor or row["account_id"], controller_version=controller_version, policy_version=policy_version, recovered=recovered)
    _step(db, add_id, ("started", "moved"), "done", {}, extra=write)


def abandoned(db: Database, add_id: str, *, reason: str, notice: str | None = None, seen: tuple[int, int] | None = None, controller_version: str = __version__,
              policy_version: str = "unrecorded") -> None:
    """End an add without a project: ``started``, ``created`` or ``moved`` -> ``abandoned`` with a short reason, an optional Admin notice and the audit, in one transaction.  ``seen`` is the
    device and inode of an object that was left in place; it goes into the reason (the journal's own recorded identities are already in the row)."""
    why = _text(reason, 250)
    if seen is not None:
        dev, ino = _identity(*seen)
        why = f"{why} (left: device {dev}, inode {ino})"[:300]

    def audit(connection: Any, row: dict[str, Any]) -> None:
        db.audit(connection, actor="controller", event_type=EVENT_ABANDONED, reason=why, controller_version=controller_version, policy_version=policy_version,
                 repository_id=_repository_ref(connection, row["repository_id"]),
                 details={"add_id": add_id, "repository_id": row["repository_id"], "source_kind": row["source_kind"], "from_state": row["state"], "notice": notice is not None})
    _step(db, add_id, IN_FLIGHT, "abandoned", {"reason": why, "notice": _text(notice, 600) if notice else None}, extra=audit)


def lost(db: Database, add_id: str, *, notice: str, controller_version: str = __version__, policy_version: str = "unrecorded") -> None:
    """``done`` -> ``lost``: the registry no longer lists the project.  The owner row this add wrote is removed in the same transaction (the database allows that delete only for a lost add's own
    ``added`` row), a ``PROJECT_ADD_LOST`` audit is written and the Admin notice is stored."""
    why = "the registry no longer lists the project"
    with db.transaction() as connection:
        row = connection.execute("SELECT * FROM project_adds WHERE add_id=?", (add_id,)).fetchone()
        if row is None or row["state"] != "done":
            raise ProjectAddError("Only an add that is done can be lost, so nothing was changed.")
        row = dict(row)
        cursor = connection.execute("UPDATE project_adds SET state='lost', reason=?, notice=?, updated_at=? WHERE add_id=? AND state='done'", (why, _text(notice, 600), utc_now(), add_id))
        if cursor.rowcount != 1:
            raise ProjectAddError("The add changed while it was being updated, so nothing was changed.")
        connection.execute("DELETE FROM project_owners WHERE project_id=? AND account_id=? AND assigned_by=?", (row["repository_id"], row["account_id"], OWNER_HOW))      # (allowed only now: the row is lost)
        _fault("after_owner_removed")
        db.audit(connection, actor="controller", event_type=EVENT_LOST, reason="the registry lost a project that was added", controller_version=controller_version, policy_version=policy_version,
                 repository_id=_repository_ref(connection, row["repository_id"]), details={"add_id": add_id, "repository_id": row["repository_id"], "account_id": row["account_id"], "path": row["path"]})


ACKNOWLEDGEABLE = ("lost", "abandoned")      # Q7r15: the two terminal states whose notices an administrator acknowledges; listing and the atomic update use the same predicate
_ACKNOWLEDGEABLE_SQL = "(" + ",".join(f"'{name}'" for name in ACKNOWLEDGEABLE) + ")"


def acknowledge_notice(db: Database, add_id: str, *, actor: str, controller_version: str | None = None, policy_version: str | None = None) -> bool:
    """An administrator has seen the notice of an add; it leaves the Status page.  False when there is no unacknowledged notice for that add.  With the versions given (the admin intent),
    the acknowledgement is audited in the same transaction (names the add and its project, never the notice text or a path).  A cloud-wish notice (its id starts ``cw-``) is dismissed
    the same way; that grants nothing."""
    if add_id.startswith(WISH_PREFIX):
        return close_cloud_wish(db, add_id, actor=actor, controller_version=controller_version or __version__, policy_version=policy_version or "unrecorded")
    with db.transaction() as connection:
        cursor = connection.execute(f"UPDATE project_adds SET notice_acked_at=?, notice_acked_by=? WHERE add_id=? AND state IN {_ACKNOWLEDGEABLE_SQL} AND notice IS NOT NULL AND notice_acked_at IS NULL",
                                    (utc_now(), _text(actor, 128) or "unknown", add_id))
        if cursor.rowcount != 1:
            return False
        if controller_version is not None and policy_version is not None:
            row = connection.execute("SELECT repository_id,state FROM project_adds WHERE add_id=?", (add_id,)).fetchone()
            db.audit(connection, actor=actor, event_type=EVENT_ACKNOWLEDGED, reason="an administrator acknowledged the notice of a project add", controller_version=controller_version,
                     policy_version=policy_version, details={"add_id": add_id, "repository_id": row["repository_id"], "state": row["state"]})
        return True


# ---------------------------------------------------------------------------
# The cloud wish of a person who may not grant cloud access (ECO-D-616 option 1, issue 204).  The wish is an Admin notice kept in the audit log, so it needs no schema change:
# one PROJECT_CLOUD_WISH audit row opens it (who asked, which project; the row's time is when) and one PROJECT_CLOUD_WISH_CLOSED row names the wish it closes.  A notice is
# open while no closing row names it.  Closing grants nothing; the administrator grants on the cloud card as today.
# ---------------------------------------------------------------------------
EVENT_CLOUD_WISH, EVENT_CLOUD_WISH_CLOSED = "PROJECT_CLOUD_WISH", "PROJECT_CLOUD_WISH_CLOSED"
WISH_PREFIX = "cw-"


def _open_wish_rows(connection: Any, db: Database | None = None) -> list[dict[str, Any]]:
    """The open notices, read on ``connection`` (inside a write transaction) or, with none, through ``db``'s read path."""
    def read(sql: str, parameters: tuple[Any, ...]) -> Any:
        return connection.execute(sql, parameters) if connection is not None else db.query(sql, parameters)  # type: ignore[union-attr]
    closed = set()
    for row in read("SELECT details_json FROM audit_events WHERE event_type=?", (EVENT_CLOUD_WISH_CLOSED,)):
        try:
            closed.add(int(json.loads(row[0])["wish_id"]))
        except (ValueError, KeyError, TypeError):
            continue
    found = []
    for row in read("SELECT audit_id,occurred_at,details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (EVENT_CLOUD_WISH,)):
        if int(row[0]) in closed:
            continue
        try:
            details = json.loads(row[2])
        except ValueError:
            continue
        found.append({"add_id": f"{WISH_PREFIX}{int(row[0])}", "kind": "cloud_wish", "repository_id": str(details.get("repository_id", "")), "state": "cloud_wish",
                      "notice": str(details.get("notice", "")), "updated_at": str(row[1]), "account_id": str(details.get("account_id", ""))})
    return found


def file_cloud_wish(db: Database, *, account_id: str, repository_id: str, controller_version: str = __version__, policy_version: str = "unrecorded") -> bool:
    """Open the Admin notice for a member's cloud wish.  False, and nothing written, when that project already has an open one."""
    with db.transaction() as connection:
        if any(item["repository_id"] == repository_id for item in _open_wish_rows(connection)):
            return False
        named = connection.execute("SELECT name FROM accounts WHERE account_id=?", (account_id,)).fetchone()
        who = _text(str(named[0]), 120) if named and named[0] else "A member"
        when = utc_now()
        notice = f"{who} asked for cloud access for the project {_text(repository_id, 120)} when adding it, on {when[:10]}. The project works on this machine now and has no cloud access until an administrator grants it."
        db.audit(connection, actor=account_id, event_type=EVENT_CLOUD_WISH, reason="a member asked for cloud access when adding a project", controller_version=controller_version,
                 policy_version=policy_version, repository_id=_repository_ref(connection, repository_id), details={"repository_id": repository_id, "account_id": account_id, "notice": _text(notice, 600)})
        return True


def waiting_cloud_wishes(db: Database) -> list[dict[str, Any]]:
    """The open cloud-wish notices, oldest first (a read; no table, no notices)."""
    try:
        return _open_wish_rows(None, db)
    except Exception:  # noqa: BLE001
        return []


def close_cloud_wish(db: Database, wish_id: str, *, actor: str, controller_version: str = __version__, policy_version: str = "unrecorded") -> bool:
    """Dismiss the notice.  Grants nothing.  False when that wish is not open."""
    with db.transaction() as connection:
        match = next((item for item in _open_wish_rows(connection) if item["add_id"] == wish_id), None)
        if match is None:
            return False
        db.audit(connection, actor=actor, event_type=EVENT_CLOUD_WISH_CLOSED, reason="an administrator dismissed a cloud wish notice", controller_version=controller_version, policy_version=policy_version,
                 repository_id=_repository_ref(connection, match["repository_id"]), details={"wish_id": int(wish_id[len(WISH_PREFIX):]), "repository_id": match["repository_id"]})
        return True


def waiting_notices(db: Database) -> list[dict[str, Any]]:
    """The same list for a caller with no connection of its own (a read; it takes no write lock, so it is safe inside a request that holds one)."""
    try:
        return [dict(row) for row in db.query(f"SELECT add_id,repository_id,state,notice,updated_at FROM project_adds WHERE state IN {_ACKNOWLEDGEABLE_SQL} AND notice IS NOT NULL AND notice_acked_at IS NULL ORDER BY updated_at,add_id")]
    except Exception:  # noqa: BLE001 - no table: nothing to show
        return []


def unacknowledged_notices(connection: Any) -> list[dict[str, Any]]:
    """The Admin notices waiting for a person (read-only; an older database without the table has none)."""
    try:
        return [dict(row) for row in connection.execute(f"SELECT add_id,repository_id,state,notice,updated_at FROM project_adds WHERE state IN {_ACKNOWLEDGEABLE_SQL} AND notice IS NOT NULL AND notice_acked_at IS NULL ORDER BY updated_at,add_id")]
    except Exception:  # noqa: BLE001 - no table: nothing to show
        return []


# ---------------------------------------------------------------------------
# Start-up recovery
# ---------------------------------------------------------------------------

def _listed(registry: Any, row: dict[str, Any]) -> str:
    """``present`` (the registry lists the id at this add's path), ``absent`` or ``other`` (the id is listed for a different path: not this add's).  Text comparison only."""
    entry = registry.repositories.get(row["repository_id"])
    if entry is None:
        return "absent"
    return "present" if str(entry.local_checkout) == os.path.normpath(row["path"]) else "other"


def _leftover_notice(row: dict[str, Any]) -> str:
    """The Admin notice for an add that stopped with an entry that may be on disk: where, and what was recorded.  The controller does not look and does not remove."""
    names = [row["temp_name"], row["final_name"]] if row["state"] != "started" else [row["temp_name"]]
    where = " or ".join(str(Path(row["parent_path"]) / name) for name in dict.fromkeys(names))
    identity = ""
    for label, dev, ino in (("made", row["created_dev"], row["created_ino"]), ("moved", row["moved_dev"], row["moved_ino"])):
        if dev is not None:
            identity += f" Recorded when it was {label}: device {dev}, inode {ino}."
    return f"ForgeCommand left a folder here while adding the project {row['repository_id']}: {where}. Check it and remove it if it is not yours.{identity}"


def recover(settings: Any, db: Database, registry: Any, *, controller_version: str = __version__, policy_version: str = "unrecorded") -> list[dict[str, Any]]:
    """Settle every add the journal does not show as finished (the rules are in the module text).  The caller holds the registry lock and has not started serving.  Reads the registry, never
    writes it, and touches no file.  A row whose step fails is left as it was and tried again at the next start.  Returns one dict per row touched (``add_id``, ``from``, ``to``, ``note``)."""
    results: list[dict[str, Any]] = []
    for row in (dict(item) for item in db.query("SELECT * FROM project_adds WHERE state IN ('started','created','moved','done') ORDER BY started_at, add_id")):
        add_id, state, name = row["add_id"], row["state"], row["repository_id"]
        try:
            listed = _listed(registry, row)
            versions = {"controller_version": controller_version, "policy_version": policy_version}
            if state == "done":
                if listed == "present":
                    continue
                # F6r15: the id listed at another path is not this add's project: the same outcome as an id that is gone (only this add's own owner row is removed; the other project's entry and rows stay)
                lost(db, add_id, notice=(f"The project {name} was added but the controller's list of projects lost it; add it again." if listed == "absent"
                                         else f"The project {name} was added, but the controller's list of projects now holds that id for another folder, so this add no longer owns it. Nothing about the other folder was changed."), **versions)
                results.append({"add_id": add_id, "from": state, "to": "lost", "note": "the registry no longer lists the project" if listed == "absent" else "the registry lists the id for another folder"})
            elif listed == "present" and (state == "moved" or (state == "started" and row["source_kind"] == "folder")):
                done(db, add_id, actor="controller", recovered=True, **versions)
                results.append({"add_id": add_id, "from": state, "to": "done", "note": "the registry already lists the project"})
            elif listed == "other":
                abandoned(db, add_id, reason="the registry lists that project id for another folder; nothing was changed",
                          notice=f"The add of {name} was stopped before it finished, and the registry lists that project id for another folder. Nothing was changed.", **versions)
                results.append({"add_id": add_id, "from": state, "to": "abandoned", "note": "registry lists the id elsewhere"})
            elif listed == "present":      # started or created for an add that makes an entry, yet the registry has the project: not this add's doing
                abandoned(db, add_id, reason="the registry already lists that project; nothing was changed",
                          notice=f"The add of {name} was stopped before it finished, and the registry already lists that project. Nothing was changed.", **versions)
                results.append({"add_id": add_id, "from": state, "to": "abandoned", "note": "registry lists the project"})
            elif row["source_kind"] == "folder":
                abandoned(db, add_id, reason="the add was stopped before the project was listed", notice=f"The add of {name} was stopped before the project was listed. Nothing was made. Add it again if you still want it.", **versions)
                results.append({"add_id": add_id, "from": state, "to": "abandoned", "note": "folder add stopped"})
            else:      # started, created or moved; the registry does not list the project
                abandoned(db, add_id, reason="the add was stopped before the project was listed; nothing was removed", notice=_leftover_notice(row), **versions)
                results.append({"add_id": add_id, "from": state, "to": "abandoned", "note": "left for a person to check"})
        except Exception:  # noqa: BLE001 - fail closed: the row stays as it was and the next start tries again
            LOG.exception("The add %s of project %s could not be settled at start-up, so its record was left as it was.", add_id, name)
    return results
