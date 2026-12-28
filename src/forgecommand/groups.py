"""Repository groups (Stage 17b.3a, D-041).

A group is a named set of registered repositories that administrators define.  **A group grants nobody anything**: it is a way to name several repositories in one
change.  A change applied to a group (sharing, cloud access, a policy profile) is previewed with a line for each repository and applies to the group's *current members*
only.  A repository added later gains nothing: the preview of adding it says which of the group's earlier actions it did not receive, and none is applied to it
automatically (D-027, D-041).

The group, its label and its members are an append-only event ledger (``repository_group_events``), like ``repository_cloud_events``: the newest event of a repository
in a group wins, and members count only after the group's newest CREATED event.  What was applied to the members a group had is a second ledger
(``repository_group_actions``).  Every change is also an audit row (``GROUP_*``).  Nothing here plans or runs work across repositories (that is a later slice).
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any, Callable, Iterable, Mapping

from . import __version__
from .errors import ConductorError
from .folder_import import PRIVATE_FOLDER_WORDS, is_folder_repository
from .policy_rules import weakened_lines

POLICY = "groups-1"
GROUP_ID = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
MAX_GROUPS = 100
MAX_MEMBERS = 200
MAX_LABEL = 80
_ACCOUNT_ID = re.compile(r"^ac-[0-9a-f]{16}$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
ACTION_TYPES = ("SHARE_GRANTED", "SHARE_REVOKED", "CLOUD_GRANTED", "CLOUD_REVOKED", "PROFILE_ASSIGNED")
NOT_AUTOMATIC = ("A repository added to a group gains nothing from the group: the actions listed here are not applied to it. To give it the same, apply the action to it again "
                 "(on its own, or to the group's current members).")
EXAMPLE_GROUP = "example-group"


class GroupError(ConductorError):
    """A plain refusal about a repository group; nothing was changed."""


def clean_group_id(value: Any) -> str:
    text = str(value or "").strip()
    if not GROUP_ID.fullmatch(text):
        raise GroupError(f"{text[:60]!r} is not a group id. A group id is 1 to 48 characters: lowercase letters, digits and hyphens, starting with a letter "
                         f"(for example {EXAMPLE_GROUP}). Nothing was changed.")
    return text


def clean_label(value: Any) -> str:
    text = str(value or "").strip()
    if not 1 <= len(text) <= MAX_LABEL or any(ord(character) < 32 for character in text):
        raise GroupError(f"A group's label is 1 to {MAX_LABEL} characters of plain text (for example 'Example group'). Nothing was changed.")
    return text


def clean_repositories(values: Any) -> list[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        raise GroupError("Name the repositories as a list, for example: example/repo. Nothing was changed.")
    seen: list[str] = []
    for item in values:
        text = str(item or "").strip()
        if not _REPOSITORY.fullmatch(text):
            raise GroupError(f"{text[:80]!r} is not a repository id. The ids are shown by `forgecommand repo list`. Nothing was changed.")
        if text not in seen:
            seen.append(text)
    if not seen:
        raise GroupError("Name at least one repository, for example: example/repo. Nothing was changed.")
    if len(seen) > MAX_MEMBERS:
        raise GroupError(f"At most {MAX_MEMBERS} repositories can be changed at once. Nothing was changed.")
    return seen


def fold_events(rows: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """The groups that exist, with their label and members, from the event rows in order."""
    groups: dict[str, dict[str, Any]] = {}
    for row in rows:
        group, kind = str(row["group_id"]), str(row["event_type"])
        if kind == "CREATED":
            groups[group] = {"group_id": group, "label": str(row["label"]), "created_at": str(row["occurred_at"]), "created_by": str(row["actor"]), "members": set(), "changed_at": str(row["occurred_at"])}
        elif kind == "DELETED":
            groups.pop(group, None)
        elif group in groups:
            item = groups[group]
            item["changed_at"] = str(row["occurred_at"])
            if kind == "RENAMED":
                item["label"] = str(row["label"])
            elif kind == "MEMBER_ADDED":
                item["members"].add(str(row["repository_id"]))
            elif kind == "MEMBER_REMOVED":
                item["members"].discard(str(row["repository_id"]))
    return groups


def action_words(action: Mapping[str, Any]) -> str:
    detail = action.get("detail") or {}
    kind = action.get("action_type")
    if kind == "SHARE_GRANTED":
        return f"shared with {detail.get('account')} at the {detail.get('level')} level"
    if kind == "SHARE_REVOKED":
        return f"stopped being shared with {detail.get('account')}"
    if kind == "CLOUD_GRANTED":
        return "granted cloud access"
    if kind == "CLOUD_REVOKED":
        return "made local-only again"
    if kind == "PROFILE_ASSIGNED":
        return f"assigned the policy profile {detail.get('profile')}"
    return str(kind)


class Groups:
    """Read and change repository groups.  Reads are fresh each time (nothing is cached); every change is one transaction with its audit rows."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    def _now(self) -> str:
        return self._clock().astimezone(UTC).isoformat(timespec="seconds")

    # ---- reading
    def _events(self, connection: Any | None = None) -> list[Any]:
        return self.db.query("SELECT event_id,group_id,event_type,repository_id,label,occurred_at,actor FROM repository_group_events ORDER BY event_id", connection=connection)

    def _registered(self, connection: Any | None = None) -> set[str]:
        return {str(row[0]) for row in self.db.query("SELECT repository_id FROM repositories", connection=connection)}

    def state(self, connection: Any | None = None) -> dict[str, dict[str, Any]]:
        """Every group that exists now: its label and its current members (only repositories that are still registered), sorted."""
        folded = fold_events(self._events(connection))
        registered = self._registered(connection)
        for item in folded.values():
            item["members"] = sorted(item["members"] & registered)
        return folded

    def get(self, group_id: str, connection: Any | None = None) -> dict[str, Any]:
        group = clean_group_id(group_id)
        found = self.state(connection).get(group)
        if found is None:
            known = ", ".join(sorted(self.state(connection))[:5]) or "none yet"
            raise GroupError(f"There is no group called {group!r}. The groups are: {known}. Nothing was changed.")
        return found

    def members(self, group_id: str, connection: Any | None = None) -> list[str]:
        return list(self.get(group_id, connection)["members"])

    def snapshot(self, group_id: str, connection: Any | None = None) -> dict[str, Any]:
        """The group as it is now, for work asked for across it (Stage 17b.3b): its id, the id of its CREATED event (so a group deleted and made again is a different one) and its
        members, sorted.  Refuses a group with no repository and one with more than eight (a set of work is planned by one call that sees every member)."""
        from .group_planning import MAX_GROUP_MEMBERS
        found = self.get(group_id, connection)
        members = sorted(found["members"])
        if not members:
            raise GroupError(f"The group {group_id!r} has no repositories yet, so there is nothing to work on. An administrator can add some on the Admin page. Nothing was started.")
        if len(members) > MAX_GROUP_MEMBERS:
            raise GroupError(f"The group {group_id!r} has {len(members)} repositories, and one request can span at most {MAX_GROUP_MEMBERS}. Ask for work in a smaller group. Nothing was started.")
        return {"group_id": clean_group_id(group_id), "created_event": self._created_event(clean_group_id(group_id), connection), "members": members}

    def member_map(self, connection: Any | None = None) -> dict[str, frozenset[str]]:
        """{group id: its current members}, read fresh: this is what a capacity pool on a group counts, so a membership change takes effect at the next claim."""
        return {name: frozenset(item["members"]) for name, item in self.state(connection).items()}

    def groups_of(self, repository_id: str, connection: Any | None = None) -> list[str]:
        return sorted(name for name, item in self.state(connection).items() if repository_id in item["members"])

    def _created_event(self, group_id: str, connection: Any | None = None) -> int:
        rows = self.db.query("SELECT MAX(event_id) FROM repository_group_events WHERE group_id=? AND event_type='CREATED'", (group_id,), connection=connection)
        return int(rows[0][0] or 0)

    def actions(self, group_id: str, limit: int | None = 50, connection: Any | None = None) -> list[dict[str, Any]]:
        """What was applied to the group as it is now (an earlier group of the same id, since deleted, has no say), newest first; ``limit=None`` is all of it."""
        sql = "SELECT * FROM repository_group_actions WHERE group_id=? AND group_created_event=? ORDER BY action_id DESC"
        parameters: tuple[Any, ...] = (group_id, self._created_event(group_id, connection))
        if limit is not None:
            sql += " LIMIT ?"
            parameters += (max(1, min(int(limit), 200)),)
        found = []
        for row in self.db.query(sql, parameters, connection=connection):
            try:
                found.append({"action_id": int(row["action_id"]), "action_type": str(row["action_type"]), "detail": json.loads(row["detail_json"]), "members": json.loads(row["members_json"]),
                              "at": row["occurred_at"], "by": row["actor"]})
            except ValueError:
                continue
        return found

    def capacity_document(self, connection: Any | None = None) -> Mapping[str, Any] | None:
        """The capacity pools in force now, read with the caller's connection when it has one (so a decision and the read it rests on are in one transaction)."""
        from .policy_store import CAPACITY, PolicyStore
        found = PolicyStore(self.db).current(CAPACITY, connection)
        return None if found is None else found.document

    def pools_naming(self, group_id: str, connection: Any | None = None) -> list[str]:
        return sorted(str(pool.get("pool_id")) for pool in (self.capacity_document(connection) or {}).get("pools", []) if group_id in (pool.get("selector") or {}).get("group", []))

    def references(self, group_id: str, *, capacity_document: Mapping[str, Any] | None, connection: Any | None = None) -> dict[str, list[str]]:
        """What still names the group: capacity pools that select it, and repositories whose current policy profile was assigned through it."""
        pools = sorted(str(pool.get("pool_id")) for pool in (capacity_document or {}).get("pools", []) if group_id in (pool.get("selector") or {}).get("group", []))
        rows = self.db.query("""SELECT a.repository_id FROM repository_profile_assignments a
                                WHERE a.via_group=? AND a.assignment_id=(SELECT MAX(assignment_id) FROM repository_profile_assignments WHERE repository_id=a.repository_id)
                                ORDER BY a.repository_id""", (group_id,), connection=connection)
        return {"pools": pools, "assignments": [str(row[0]) for row in rows]}

    def missed_actions(self, group_id: str, repository_id: str) -> list[dict[str, Any]]:
        """The group's standing actions (the newest of each kind and subject, however long ago) that did not reach this repository, newest first."""
        seen: set[tuple[str, str]] = set()
        missed = []
        for action in self.actions(group_id, None):
            kind = action["action_type"]
            subject = (kind.split("_")[0], str((action["detail"] or {}).get("account", "")))
            if subject in seen:
                continue
            seen.add(subject)
            if kind in {"SHARE_GRANTED", "CLOUD_GRANTED", "PROFILE_ASSIGNED"} and repository_id not in action["members"]:
                missed.append(action)
        return missed

    def listing(self, *, capacity_document: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        out = []
        for name, item in sorted(self.state().items()):
            references = self.references(name, capacity_document=capacity_document)
            out.append({"group_id": name, "label": item["label"], "members": list(item["members"]), "created_at": item["created_at"], "created_by": item["created_by"],
                        "changed_at": item["changed_at"], "pools": references["pools"], "assignments": references["assignments"],
                        "actions": [{**action, "words": action_words(action)} for action in self.actions(name, 5)]})
        return out

    # ---- planning (read-only)
    def plan_create(self, group_id: str, label: str) -> dict[str, Any]:
        group, text = clean_group_id(group_id), clean_label(label)
        groups = self.state()
        blocked = None
        if group in groups:
            blocked = f"There is already a group called {group!r}. Choose another id, or rename that group."
        elif len(groups) >= MAX_GROUPS:
            blocked = f"There are already {MAX_GROUPS} groups, which is the most this controller keeps. Delete one you do not use."
        return {"group": group, "label": text, "blocked": blocked, "lines": [f"Create the group {group!r} ({text}) with no members.", "A group grants nobody anything: it only names repositories for changes that you preview first."]}

    def plan_rename(self, group_id: str, label: str) -> dict[str, Any]:
        found = self.get(group_id)
        text = clean_label(label)
        return {"group": found["group_id"], "label": text, "blocked": f"The group already has the label {text!r}." if found["label"] == text else None,
                "lines": [f"Label of {found['group_id']!r}: {found['label']!r} → {text!r}"]}

    def plan_delete(self, group_id: str, *, connection: Any | None = None) -> dict[str, Any]:
        found = self.get(group_id, connection)
        references = self.references(found["group_id"], capacity_document=self.capacity_document(connection), connection=connection)
        blocked = None
        if references["pools"]:
            pools = references["pools"]
            blocked = (f"The capacity pool(s) {', '.join(pools[:5])} limit this group. Remove or change them first (on the Admin page under Capacity limits; at the workstation: "
                       f"forgecommand limits remove-pool {pools[0]}). Nothing was changed.")
        elif references["assignments"]:
            blocked = (f"The policy profile of {', '.join(references['assignments'][:5])}{' and more' if len(references['assignments']) > 5 else ''} was assigned through this group. Those repositories "
                       "keep their profile, but the record names the group: assign each its profile on its own first (a repository that already has the profile is recorded as assigned on its own). Nothing was changed.")
        lines = [f"Delete the group {found['group_id']!r} ({found['label']}), which has {len(found['members'])} member(s).",
                 "No repository, no sharing, no cloud access and no policy profile changes: a group grants nothing, so deleting it takes nothing away."]
        return {"group": found["group_id"], "blocked": blocked, "lines": lines, "members": list(found["members"])}

    def plan_members(self, group_id: str, repositories: Any, *, add: bool) -> dict[str, Any]:
        found = self.get(group_id)
        names = clean_repositories(repositories)
        registered = self._registered()
        unknown = [name for name in names if name not in registered]
        present = set(found["members"])
        change = [name for name in names if name in registered and ((name not in present) if add else (name in present))]
        unchanged = [name for name in names if name in registered and name not in change]
        lines, notes, weakened = [], [], []
        pools = self.pools_naming(found["group_id"])
        for name in change:
            lines.append(f"{name}: {'not a member → member of ' + found['group_id'] if add else 'member of ' + found['group_id'] + ' → not a member'}")
            if add:
                for action in self.missed_actions(found["group_id"], name):
                    lines.append(f"{name} does not receive: the group's earlier action, {action_words(action)} ({action['at'][:10]}).")
        if pools and change:
            names = ", ".join(change[:5]) + (" and more" if len(change) > 5 else "")
            for pool in pools:
                if add:
                    lines.append(f"The capacity pool {pool} limits this group's members together, so it will also limit the work of {names}; their running work counts against it.")
                else:
                    lines.append(f"The capacity pool {pool} limits this group's members together, so it will no longer limit the work of {names}.")
                    weakened.append({"kind": "pool_reach", "rule": f"pool.{pool}", "words": f"the capacity pool {pool} no longer limits the work of {names}"})
        if add and change:
            notes.append(NOT_AUTOMATIC + (" (A capacity pool that names the group is the exception: it limits the new member too, as listed.)" if pools else ""))
        if not add and change:
            notes.append("A repository removed from a group keeps everything that was applied to it" + (", except that a capacity pool naming the group stops limiting it (listed above)" if pools else "")
                         + "; removing it only stops later group changes from reaching it.")
        blocked = None
        private = [name for name in names if is_folder_repository(name)] if add else []
        if private:
            blocked = PRIVATE_FOLDER_WORDS.format(project=private[0]) + " It cannot join a group."
        elif unknown:
            blocked = f"{', '.join(repr(name[:80]) for name in unknown[:5])} {'is' if len(unknown) == 1 else 'are'} not registered (see `forgecommand repo list`)."
        elif add and len(present) + len(change) > MAX_MEMBERS:
            blocked = f"A group has at most {MAX_MEMBERS} members."
        elif not change:
            blocked = "Every repository named " + ("is already a member." if add else "is not a member.")
        return {"group": found["group_id"], "change": change, "unchanged": unchanged, "unknown": unknown, "lines": lines, "notes": notes, "weakened": weakened, "pools": pools, "blocked": blocked}

    # ---- changing
    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, **details: Any) -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason, controller_version=__version__, policy_version=POLICY, details=details)

    def create(self, group_id: str, label: str, *, actor: str) -> dict[str, Any]:
        group, text = clean_group_id(group_id), clean_label(label)
        with self.db.transaction() as connection:
            groups = fold_events(self._events(connection))
            if group in groups:
                raise GroupError(f"There is already a group called {group!r}. Nothing was changed.")
            if len(groups) >= MAX_GROUPS:
                raise GroupError(f"There are already {MAX_GROUPS} groups, which is the most this controller keeps. Nothing was changed.")
            connection.execute("INSERT INTO repository_group_events(group_id,event_type,label,occurred_at,actor) VALUES(?,?,?,?,?)", (group, "CREATED", text, self._now(), actor))
            self._audit(connection, actor, "GROUP_CREATED", "a repository group was created", group_id=group, label=text)
        return {"group_id": group, "label": text, "members": []}

    def rename(self, group_id: str, label: str, *, actor: str) -> dict[str, Any]:
        group, text = clean_group_id(group_id), clean_label(label)
        with self.db.transaction() as connection:
            groups = fold_events(self._events(connection))
            if group not in groups:
                raise GroupError(f"There is no group called {group!r}. Nothing was changed.")
            if groups[group]["label"] == text:
                return {"group_id": group, "label": text, "unchanged": True}
            connection.execute("INSERT INTO repository_group_events(group_id,event_type,label,occurred_at,actor) VALUES(?,?,?,?,?)", (group, "RENAMED", text, self._now(), actor))
            self._audit(connection, actor, "GROUP_RENAMED", "a repository group was renamed", group_id=group, label=text, was=groups[group]["label"])
        return {"group_id": group, "label": text, "unchanged": False}

    def delete(self, group_id: str, *, actor: str) -> dict[str, Any]:
        group = clean_group_id(group_id)
        with self.db.transaction() as connection:
            groups = fold_events(self._events(connection))
            if group not in groups:
                raise GroupError(f"There is no group called {group!r}. Nothing was changed.")
            plan = self.plan_delete(group, connection=connection)          # (read inside this transaction: a pool added a moment ago is seen)
            if plan["blocked"]:
                raise GroupError(plan["blocked"])
            connection.execute("INSERT INTO repository_group_events(group_id,event_type,occurred_at,actor) VALUES(?,?,?,?)", (group, "DELETED", self._now(), actor))
            self._audit(connection, actor, "GROUP_DELETED", "a repository group was deleted", group_id=group, members=len(groups[group]["members"]))
        return {"group_id": group, "deleted": True}

    def set_members(self, group_id: str, repositories: Any, *, add: bool, actor: str) -> dict[str, Any]:
        group = clean_group_id(group_id)
        names = clean_repositories(repositories)
        done: list[str] = []
        private = [name for name in names if is_folder_repository(name)] if add else []
        if private:
            raise GroupError(PRIVATE_FOLDER_WORDS.format(project=private[0]) + " It cannot join a group. Nothing was changed.")
        with self.db.transaction() as connection:
            groups = fold_events(self._events(connection))
            if group not in groups:
                raise GroupError(f"There is no group called {group!r}. Nothing was changed.")
            registered = self._registered(connection)
            unknown = [name for name in names if name not in registered]
            if unknown:
                raise GroupError(f"{', '.join(repr(name[:80]) for name in unknown[:5])} {'is' if len(unknown) == 1 else 'are'} not registered, so nothing was changed. "
                                 "The registered repositories are shown by `forgecommand repo list`.")
            present = set(groups[group]["members"])
            if add and len(present | set(names)) > MAX_MEMBERS:
                raise GroupError(f"A group has at most {MAX_MEMBERS} members. Nothing was changed.")
            now = self._now()
            for name in names:
                if (name in present) == add:
                    continue
                connection.execute("INSERT INTO repository_group_events(group_id,event_type,repository_id,occurred_at,actor) VALUES(?,?,?,?,?)",
                                   (group, "MEMBER_ADDED" if add else "MEMBER_REMOVED", name, now, actor))
                done.append(name)
            if done:
                pools = self.pools_naming(group, connection)
                extra: dict[str, Any] = {"pools": pools}
                if pools and not add:
                    extra["weakened"] = [f"the capacity pool {pool} no longer limits the work of {', '.join(done[:5])}" for pool in pools]
                self._audit(connection, actor, "GROUP_MEMBERS_ADDED" if add else "GROUP_MEMBERS_REMOVED",
                            "repositories were added to a group" if add else "repositories were removed from a group", group_id=group, repositories=done[:MAX_MEMBERS], **extra)
        return {"group_id": group, "changed": done, "unchanged": [name for name in names if name not in done], "added": add}

    def record_action(self, connection: Any, group_id: str, action_type: str, detail: Mapping[str, Any], members: list[str], *, actor: str) -> None:
        """Remember what was applied to which members, in the caller's transaction, so a later member can be told what it did not receive."""
        if action_type not in ACTION_TYPES:
            raise GroupError("That is not a group action.")
        detail_json, members_json = json.dumps(dict(detail), sort_keys=True), json.dumps(sorted(members))
        if len(detail_json) > 1000 or len(members_json) > 65536:
            raise GroupError("That action is too large to remember (a name or a list is too long). Nothing was changed.")
        created = self._created_event(group_id, connection)
        if created < 1:
            raise GroupError(f"There is no group called {group_id!r}. Nothing was changed.")
        connection.execute("INSERT INTO repository_group_actions(group_id,group_created_event,action_type,detail_json,members_json,occurred_at,actor) VALUES(?,?,?,?,?,?,?)",
                           (group_id, created, action_type, detail_json, members_json, self._now(), actor))
        self._audit(connection, actor, "GROUP_ACTION_APPLIED", "an action was applied to the current members of a group", group_id=group_id, action=action_type,
                    detail=dict(detail), repositories=sorted(members)[:MAX_MEMBERS])


class GroupActions:
    """What an administrator applies to a group's current members: sharing, and cloud access.  Each expands to the existing per-repository rule (``accounts.grant`` with its
    owner-up-to-own-level rule, ``cloud_access.plan/grant/revoke``), is previewed with a line for each member, and is remembered (``repository_group_actions``) so that a
    repository added later can be told what it did not receive.  Used by the Admin page and by ``forgecommand groups share|unshare|cloud``."""

    def __init__(self, database: Any, groups: Groups, accounts: Any, cloud: Any) -> None:
        self.db, self.groups, self.accounts, self.cloud = database, groups, accounts, cloud

    def members(self, group_id: str) -> list[str]:
        members = self.groups.members(group_id)
        if not members:
            raise GroupError(f"The group {group_id!r} has no members yet, so there is nothing to apply. Add repositories first.")
        return members

    def account(self, name: Any) -> dict[str, Any]:
        value = str(name or "").strip()
        rows = self.db.query("SELECT account_id,name,state FROM accounts WHERE account_id=?", (value,)) if _ACCOUNT_ID.fullmatch(value) else \
            self.db.query("SELECT account_id,name,state FROM accounts WHERE name=?", (value,))
        if not rows:
            raise GroupError(f"There is no account called {value[:60]!r}. The accounts are shown by `forgecommand account list`. Nothing was changed.")
        found = dict(rows[0])
        found["removed"] = bool(self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (found["account_id"],)))
        return found

    def plan_share(self, group_id: str, to: Any, level: str | None, *, may_grant: Callable[[str, str], str | None] | None, emergency: bool = False) -> dict[str, Any]:
        """The preview of sharing the current members with an account at ``level`` (``None``: stop sharing).  Every member is judged by the same owner-up-to-own-level rule as
        sharing one project; one refusal stops the whole action, so it is never applied to some members only."""
        members = self.members(group_id)
        account = self.account(to)
        grant = level is not None
        levels = {share["project"]: share["level"] for share in self.accounts.shares() if share["account_id"] == account["account_id"]}
        lines, change, refused = [], [], []
        for member in members:
            before = levels.get(member)
            if grant and is_folder_repository(member):
                refused.append(f"{member}: " + PRIVATE_FOLDER_WORDS.format(project=member))
                continue
            if (grant and before == level) or (not grant and before is None):
                lines.append(f"{member}: {'already ' + str(level) if grant else 'not shared with ' + account['name']}; nothing to do")
                continue
            why = may_grant(member, level or "read") if may_grant is not None else None
            if why:
                refused.append(f"{member}: {why}")
                continue
            change.append(member)
            lines.append(f"{member}: {before or 'no access'} → {level if grant else 'no access'}")
        blocked = None
        if emergency:
            blocked = ("The emergency administrator makes admin changes only and cannot share projects, for a group or otherwise. Do it from an administrator's device, or at the "
                       "workstation (forgecommand groups share). Nothing was changed.")
        elif grant and (account["state"] != "active" or account["removed"]):
            blocked = f"The account {account['name']} cannot be given access (it is {'removed' if account['removed'] else account['state']})."
        elif refused:
            blocked = f"The owner rule stops this for {len(refused)} repositor{'y' if len(refused) == 1 else 'ies'}, so nothing is shared at all: " + "; ".join(refused[:3])
        elif not change:
            blocked = "Every current member already has this."
        notes = ["Each repository is shared on its own through the same rule as sharing one project: an owner can give up to their own level, and an administrator any level. "
                 f"A repository added to {group_id} later is not shared."]
        return {"group": group_id, "account": account, "members": members, "change": change, "lines": lines, "notes": notes, "blocked": blocked,
                "title": f"{'Share' if grant else 'Stop sharing'} the {len(members)} current member(s) of {group_id} with {account['name']}"}

    def apply_share(self, group_id: str, to: Any, level: str | None, *, may_grant: Callable[[str, str], str | None] | None, actor: str, emergency: bool = False) -> dict[str, Any]:
        """Share (or stop sharing) every current member in ONE transaction, with the record of the action: it is applied to all of them or to none.

        The owner rule is judged for every member first (it may read the admin session, so it is outside the write); inside the transaction the account and the members are read again,
        and a member that was added, removed or whose account changed meanwhile makes the whole action refuse."""
        plan = self.plan_share(group_id, to, level, may_grant=may_grant, emergency=emergency)
        if plan["blocked"]:
            raise GroupError(plan["blocked"] + " Nothing was changed.")
        account, done = plan["account"], []
        with self.db.transaction() as connection:
            if self.groups.members(group_id, connection) != plan["members"]:
                raise GroupError(f"The members of {group_id} changed while this was being prepared, so nothing was shared. Look at the group again. Nothing was changed.")
            row = self.accounts._find(connection, account["account_id"])
            if level is not None:
                self.accounts._live(connection, row)
                if row["state"] != "active":
                    raise GroupError(f"The account {row['name']} cannot be given access (it is {row['state']}). Nothing was changed.")
            for member in plan["change"]:
                if level is not None:
                    self.accounts._grant_in(connection, member, row["account_id"], level, actor=actor)
                else:
                    self.accounts._revoke_in(connection, member, row["account_id"], actor=actor)
                done.append(member)
            self.groups.record_action(connection, group_id, "SHARE_GRANTED" if level is not None else "SHARE_REVOKED",
                                      {"account": account["name"], **({"level": level} if level is not None else {})}, plan["members"], actor=actor)
        return {"group_id": group_id, "changed": done, "members": plan["members"], "account": account["name"], "level": level}

    def plan_cloud(self, group_id: str, grant: bool, *, emergency: bool = False) -> dict[str, Any]:
        members = self.members(group_id)
        plan = self.cloud.plan(members, grant=grant)
        blocked = None
        if emergency:
            blocked = ("The emergency administrator makes admin changes only and cannot change a repository's cloud access, for a group or otherwise. Do it from an administrator's "
                       "device, or at the workstation (forgecommand groups cloud). Nothing was changed.")
        elif not plan["change"]:
            blocked = "Every current member is already " + ("granted cloud access." if grant else "local-only.")
        lines = [*plan["lines"], *[f"{name}: already {'granted' if grant else 'local-only'}; nothing to do" for name in plan["unchanged"]]]
        notes = [*plan["notes"], f"This applies to the {len(members)} current member(s) of {group_id}. A repository added to the group later is not changed."]
        return {"group": group_id, "members": members, "change": plan["change"], "lines": lines, "notes": notes, "blocked": blocked,
                "title": f"{'Let' if grant else 'Make'} the current members of {group_id} {'use cloud connections' if grant else 'local-only again'}"}

    def apply_cloud(self, group_id: str, grant: bool, *, actor: str, emergency: bool = False) -> dict[str, Any]:
        plan = self.plan_cloud(group_id, grant, emergency=emergency)
        if plan["blocked"]:
            raise GroupError(plan["blocked"] + " Nothing was changed.")
        with self.db.transaction() as connection:
            if self.groups.members(group_id, connection) != plan["members"]:
                raise GroupError(f"The members of {group_id} changed while this was being prepared, so nothing was changed. Look at the group again.")
            done = self.cloud.grant(plan["members"], actor=actor, connection=connection) if grant else self.cloud.revoke(plan["members"], actor=actor, connection=connection)
            self.groups.record_action(connection, group_id, "CLOUD_GRANTED" if grant else "CLOUD_REVOKED", {}, plan["members"], actor=actor)
        return {"group_id": group_id, "changed": done["changed"], "members": plan["members"], "grant": grant}
