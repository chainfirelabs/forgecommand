"""Which repositories may use cloud connections, and the decision every planner and reviewer call takes (Stage 17a.3, D-027).

A cloud connection is an agent command-line tool signed in with the operator's own account, or a hosted API.  A local server on this machine or
the private network is not one.  The rule, read from durable state at the moment of each call and never from a cache:

* cloud connections are allowed for a repository only when the stored setting is ``on``, the air-gapped lock is off **and** the repository
  has been granted cloud access;
* anything else (off, locked, not granted, a repository the controller does not know, a setting or grant that cannot be read) means no cloud.
  The call then behaves exactly as ``local_only`` does: the local route, a person for HIGH and CRITICAL work, never a self-review.
* Work requests use their own immutable, audited choice instead of repository grants. Local or missing consent always stays local; consent
  covers only the resolved repository of that request and is checked against current account authority, revocations and settings at each call.

A grant never turns cloud connections on.  While connections are off or locked, grants are kept but have no effect.  Every grant and revocation
is one immutable row and one audit row.
"""
from __future__ import annotations

import re
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable, Iterable, Mapping

from . import __version__
from .errors import ConductorError
from .new_projects import FOLDER_REPOSITORY
from .settings_store import CONNECTIONS, LOCK, SettingsRecord, SettingsStore

POLICY = "cloud-access-1"
MAX_REPOSITORIES_AT_ONCE = 200
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")

WORDS_ALLOWED = "cloud allowed: cloud connections are on and this repository is granted cloud access"
WORDS_UNREADABLE = "cloud not used: the cloud settings could not be read, so cloud connections are treated as off"
ASSESSMENT_KEEPS_GOING = ("A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run's id and the stored key. Nothing new is sent. "
                          "Turning cloud connections off for everyone, or the air-gapped lock, stops that too.")       # (FC-37.15d: said wherever a project goes local-only)
WORDS_LOCKED = "cloud not used: the air-gapped lock is on"
WORDS_OFF = "cloud not used: cloud connections are off"
WORDS_UNGRANTED = "cloud not used: this repository is not granted cloud access"
WORDS_GRANTS_UNREADABLE = "cloud not used: the repository's cloud access could not be read, so it is treated as local-only"
WORDS_CHOSEN = "cloud allowed: cloud connections are on and the person chose cloud planning and review for this new project"

class CloudAccessError(ConductorError):
    """A plain refusal about repository cloud access; nothing was changed."""


@dataclass(frozen=True)
class CloudDecision:
    """Whether the cloud route may be used for one repository right now, and why, in plain words."""
    allowed: bool
    code: str
    words: str

    def evidence(self) -> dict[str, Any]:
        return {"cloud_allowed": self.allowed, "cloud_decision": self.code, "cloud_words": self.words}


def adapter_is_cloud(payload: Mapping[str, Any]) -> bool:
    """Whether an assistant adapter profile reaches a cloud connection.  A profile bound to a local endpoint with no credential and a local-only
    network policy is not a cloud route; an agent command-line tool, a credential or any other network policy is."""
    try:
        local = (payload.get("executable") is None and payload.get("endpoint_binding") is not None and payload.get("credential_profile_id") is None
                 and payload.get("network_policy") in {"LOCAL_ONLY", "DENY_EXTERNAL"})
    except AttributeError:
        return True
    return not local


def _first_entry_is_cloud(entries: Any) -> bool:
    items = list(entries)
    return bool(items) and bool(getattr(items[0], "cloud", False))


def cloud_route_configured(controller: Any, run_service: Any) -> bool:
    """Whether the first entry of the planner list or of the reviewer list is a cloud route (Stage 17b.1; this is what makes the request form offer the cloud choice).

    Read from the lists as they are stored now.  Anything unknown or unreadable is "no"."""
    try:
        if _first_entry_is_cloud(run_service.router.entries()):
            return True
        return _first_entry_is_cloud(controller._review_router().entries())
    except Exception:  # noqa: BLE001 - an unreadable configuration means no cloud route is claimed
        return False


def local_planner_configured(controller: Any, run_service: Any = None) -> bool:
    """Whether a local model is on the planner list.  Unknown counts as not configured."""
    try:
        router = run_service.router if run_service is not None else controller.job_routes().planner_router()
        return any(not getattr(entry, "cloud", True) for entry in router.entries())
    except Exception:  # noqa: BLE001
        return False


class CloudAccess:
    """Repository grants, the live decision and the one-line summary.  Reads are fresh each time; changes are audited."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, settings: SettingsStore | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self.settings = settings or SettingsStore(database, clock=self._clock)

    # ---- reading
    def _latest(self, connection: Any | None = None) -> dict[str, dict[str, Any]]:
        rows = self.db.query("""SELECT e.repository_id,e.action,e.occurred_at,e.actor FROM repository_cloud_events e
                                WHERE e.event_id=(SELECT MAX(event_id) FROM repository_cloud_events WHERE repository_id=e.repository_id)""", connection=connection)
        return {str(row["repository_id"]): {"action": str(row["action"]), "at": row["occurred_at"], "by": row["actor"]} for row in rows}

    def granted_ids(self) -> set[str]:
        """The repositories whose newest event is a grant, among those still registered.  Raises when the ledger cannot be read."""
        known = {str(row[0]) for row in self.db.query("SELECT repository_id FROM repositories")}
        return {repository for repository, item in self._latest().items() if item["action"] == "GRANTED" and repository in known}

    def decision(self, repository_id: str | None, *, record: SettingsRecord | None = None, chosen: bool = False, request_id: str | None = None, task_id: str | None = None) -> CloudDecision:
        """The decision for one repository from the durable state read now.  Never raises: anything unreadable is no cloud.

        ``chosen`` is for a project that is not registered yet: the person who asked for it chose cloud planning and review.  The connections and the lock are
        read now exactly as for a granted repository; the grant itself is recorded when the project is registered."""
        record = self.settings.current() if request_id is not None or task_id is not None else (record or self.settings.current())
        if not record.readable:
            return CloudDecision(False, "UNREADABLE", WORDS_UNREADABLE)
        if record.values.get(LOCK):
            return CloudDecision(False, "LOCKED", WORDS_LOCKED)
        if record.values.get(CONNECTIONS) != "on":
            return CloudDecision(False, "OFF", WORDS_OFF)
        if task_id is not None:
            try:
                task = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))
                if not task:
                    return CloudDecision(False, "REQUEST_UNPROVEN", "cloud not used: the task has no verified Work request permission")
                if str(task[0]["repository_id"]) != repository_id:
                    return CloudDecision(False, "REQUEST_MISMATCH", "cloud not used: the task belongs to a different repository")
                linked = self.request_for_task(task_id)
            except Exception:
                return CloudDecision(False, "REQUEST_UNREADABLE", "cloud not used: the task's request provenance could not be read")
            if request_id is not None and linked != request_id:
                return CloudDecision(False, "REQUEST_MISMATCH", "cloud not used: the task belongs to another Work request")
            if linked is None:
                try:
                    standalone = self._standalone_task(task_id)
                except Exception:
                    standalone = False
                if not standalone:
                    return CloudDecision(False, "REQUEST_UNPROVEN", "cloud not used: the task has no verified Work request permission")
            request_id = linked
        if request_id is not None:
            return self._request_decision(repository_id, request_id)
        if chosen:
            return CloudDecision(True, "CHOSEN", WORDS_CHOSEN)
        try:
            if not repository_id or str(repository_id) not in self.granted_ids():
                return CloudDecision(False, "NOT_GRANTED", WORDS_UNGRANTED)
        except Exception:  # noqa: BLE001 - an unreadable grant ledger means local-only
            return CloudDecision(False, "GRANTS_UNREADABLE", WORDS_GRANTS_UNREADABLE)
        return CloudDecision(True, "ALLOWED", WORDS_ALLOWED)

    def request_for_task(self, task_id: str) -> str | None:
        """Controller-written request association; packet text is never authority."""
        rows = self.db.query("SELECT l.request_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id "
                             "WHERE pn.task_id=? ORDER BY l.linked_at DESC LIMIT 2", (task_id,))
        identifiers = {str(row["request_id"]) for row in rows}
        origins = self.db.query("SELECT o.origin,o.request_id FROM plan_nodes pn JOIN plan_cloud_origins o ON o.objective_plan_id=pn.plan_id WHERE pn.task_id=?", (task_id,))
        work_origins = {str(row["request_id"]) for row in origins if row["origin"] == "WORK"}
        if len(identifiers) > 1 or len(work_origins) > 1 or (work_origins and work_origins != identifiers) or (identifiers and any(row["origin"] == "STANDALONE" for row in origins)):
            raise CloudAccessError("The task has missing or conflicting request provenance, so cloud access is refused.")
        return next(iter(identifiers), None)

    def _standalone_task(self, task_id: str) -> bool:
        """Only a controller-classified standalone plan (or an existing directly-added task) may use legacy repository grants."""
        plans = self.db.query("SELECT pn.plan_id,o.origin FROM plan_nodes pn LEFT JOIN plan_cloud_origins o ON o.objective_plan_id=pn.plan_id WHERE pn.task_id=?", (task_id,))
        if plans:
            return all(row["origin"] == "STANDALONE" for row in plans)
        return bool(self.db.query("SELECT 1 FROM tasks WHERE task_id=?", (task_id,)))

    @staticmethod
    def _group_scope(value: Mapping[str, Any]) -> dict[str, Any]:
        """An exact reviewed group incarnation and member snapshot; duplicates and unknown fields are refused."""
        from .groups import clean_group_id
        if not isinstance(value, Mapping) or set(value) != {"group_id", "created_event", "members"}:
            raise CloudAccessError("Cloud permission needs the exact repository group snapshot you reviewed.")
        members = value["members"]
        if (not isinstance(members, list) or not 1 <= len(members) <= 8 or any(not isinstance(item, str) or not _REPOSITORY.fullmatch(item) for item in members)
                or len(set(members)) != len(members) or members != sorted(members) or not isinstance(value["created_event"], int)
                or isinstance(value["created_event"], bool) or value["created_event"] <= 0):
            raise CloudAccessError("The repository group cloud snapshot is invalid; nothing was recorded.")
        return {"group_id": clean_group_id(value["group_id"]), "created_event": value["created_event"], "members": list(members)}

    def _current_group_scope(self, value: Mapping[str, Any], *, connection: Any = None) -> dict[str, Any]:
        from .groups import Groups
        scope = self._group_scope(value)
        if Groups(self.db).snapshot(scope["group_id"], connection=connection) != scope:
            raise CloudAccessError("The repository group changed since you reviewed it. Review its current members and start a new Work request; nothing was authorized.")
        return scope

    def set_group_choice(self, request_id: str, group_snapshot: Mapping[str, Any], *, allow: bool, actor: str, is_local: bool, human: bool,
                         renew: bool = False) -> dict[str, Any]:
        """One explicit cloud/local choice for every member of exactly this Work request's reviewed group snapshot."""
        scope = self._current_group_scope(group_snapshot)
        return self.set_request_choice(request_id, scope["members"][0], allow=allow, actor=actor, is_local=is_local, human=human, renew=renew, group=scope)

    def set_request_choice(self, request_id: str, repository_id: str, *, allow: bool, actor: str, is_local: bool, human: bool,
                           new_project: bool = False, renew: bool = False, group: Mapping[str, Any] | None = None, folder: bool = False) -> dict[str, Any]:
        """Record explicit consent for exactly this Work request, never a repository grant.

        Reusing the same choice is idempotent and cannot silently clear a later revocation. ``renew`` is reserved for a fresh explicit
        permission action. The request controller supplies authenticated actor facts and the resolved repository, including automatic selection.
        """
        from .request_authority import Viewer
        if not re.fullmatch(r"rq-[0-9a-f]{16}", request_id) or not _REPOSITORY.fullmatch(repository_id):
            raise CloudAccessError("The request or repository identity is invalid; no cloud choice was recorded.")
        if not isinstance(allow, bool) or not isinstance(is_local, bool) or not isinstance(human, bool) or not actor or len(actor) > 200:
            raise CloudAccessError("The cloud choice has invalid actor provenance; nothing was recorded.")
        if is_local and not actor.startswith("local:"):
            raise CloudAccessError("The cloud choice has no operating-system principal; nothing was recorded.")
        viewer = Viewer(self.db, actor, is_local=is_local, is_human=human)
        scope = self._current_group_scope(group) if group is not None else None
        if scope is not None:
            if new_project or repository_id != scope["members"][0]:
                raise CloudAccessError("A group cloud choice cannot be mixed with another project; nothing was recorded.")
            for member in scope["members"]:
                if not viewer.may_ask(member) or (allow and not viewer.may_grant_cloud(member)):
                    raise CloudAccessError("Cloud permission for this Work request needs edit and cloud-grant access on every repository in its group; nothing was recorded.")
        known = bool(self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (repository_id,)))
        if folder and (new_project or not FOLDER_REPOSITORY.fullmatch(repository_id)):      # FC-37.13c1: a folder's request is never a new project, and only a folder's own id can be recorded for it
            raise CloudAccessError("A folder's request can only be recorded under the folder's own name; nothing was recorded.")
        if folder and allow and not known:
            new_project = True      # FC-37.13c2b: the folder's first import has not made the repository yet, so the allowance is prospective, as for a new project (the caller has judged the digest of the checked list)
        if not known and not folder and not (new_project and re.fullmatch(r"local/[a-z0-9][a-z0-9-]{0,62}", repository_id)):
            raise CloudAccessError("This repository is not registered and is not the named new project; nothing was recorded.")
        if known and not viewer.may_ask(repository_id):
            raise CloudAccessError("You no longer have edit access to this repository; no cloud choice was recorded.")
        if allow:
            if not viewer.may_grant_cloud(repository_id, new_project=bool(new_project and not known), asker=actor):
                raise CloudAccessError("You may not allow cloud access for this Work request; ask an administrator.")
            state = self.settings.current()
            if not state.readable or state.state != "on":
                raise CloudAccessError("Cloud connections are off or locked; no cloud permission was recorded.")
        choice = "ALLOW" if allow else "LOCAL"
        account_id = None if viewer.account is None else str(viewer.account["account_id"])
        with self.db.transaction() as connection:
            if scope is not None:
                self._current_group_scope(scope, connection=connection)
            latest = connection.execute("SELECT * FROM request_cloud_events WHERE request_id=? ORDER BY event_id DESC LIMIT 1", (request_id,)).fetchone()
            if latest is not None:
                previous_scope = None if latest["group_json"] is None else {key: json.loads(latest["group_json"])[key] for key in ("group_id", "created_event", "members")}
                if latest["repository_id"] != repository_id or previous_scope != scope:
                    raise CloudAccessError("This Work request's cloud choice belongs to a different repository; choose permission again in a new request.")
                if not renew:
                    # A retry reuses the exact recorded choice, including local choice or revocation; only an explicit new choice may replace it.
                    return dict(latest)
            baseline = int(connection.execute("SELECT COALESCE(MAX(event_id),0) FROM repository_cloud_events WHERE repository_id=?", (repository_id,)).fetchone()[0])
            group_json = None
            if scope is not None:
                baselines = {member: int(connection.execute("SELECT COALESCE(MAX(event_id),0) FROM repository_cloud_events WHERE repository_id=?", (member,)).fetchone()[0]) for member in scope["members"]}
                group_json = json.dumps({**scope, "repository_events": baselines}, sort_keys=True, separators=(",", ":"))
            now = self._clock().astimezone(UTC).isoformat(timespec="seconds")
            cursor = connection.execute("INSERT INTO request_cloud_events(request_id,repository_id,choice,actor,actor_account_id,is_local,is_human,prospective,repository_event,group_json,occurred_at) "
                                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (request_id, repository_id, choice, actor, account_id, int(is_local), int(human), int(new_project), baseline, group_json, now))
            self.db.audit(connection, actor=actor, event_type="REQUEST_CLOUD_CHOICE", reason="cloud permission chosen for one Work request only",
                          controller_version=__version__, policy_version=POLICY, repository_id=repository_id if known else None,
                          details={"request_id": request_id, "repository_id": repository_id, "choice": choice, "event_id": cursor.lastrowid,
                                   "account_id": account_id, "is_local": is_local, "is_human": human, "prospective": bool(new_project), "repository_event": baseline, "group_json": group_json})
            return dict(connection.execute("SELECT * FROM request_cloud_events WHERE event_id=?", (cursor.lastrowid,)).fetchone())

    def revoke_request(self, request_id: str, *, actor: str, is_local: bool, human: bool) -> None:
        """Stop later cloud calls of one request; completed calls and their evidence are preserved."""
        from .request_authority import EDIT, Viewer
        rows = self.db.query("SELECT * FROM request_cloud_events WHERE request_id=? ORDER BY event_id DESC LIMIT 1", (request_id,))
        if not rows:
            raise CloudAccessError("There is no cloud permission recorded for this Work request.")
        row = rows[0]
        viewer = Viewer(self.db, actor, is_local=is_local, is_human=human)
        members = json.loads(row["group_json"])["members"] if row["group_json"] is not None else [row["repository_id"]]
        if not (all(viewer.may_ask(member) for member in members) or (row["prospective"] and viewer.level(None, row["actor"]) >= EDIT)):
            raise CloudAccessError("You may not revoke this Work request's cloud permission.")
        with self.db.transaction() as connection:
            cursor = connection.execute("INSERT INTO request_cloud_events(request_id,repository_id,choice,actor,is_local,is_human,prospective,repository_event,group_json,occurred_at) "
                                        "VALUES(?,?,'REVOKED',?,?,?,?,?,?,?)", (request_id, row["repository_id"], actor, int(is_local), int(human), row["prospective"],
                                                                           row["repository_event"], row["group_json"], self._clock().astimezone(UTC).isoformat(timespec="seconds")))
            self.db.audit(connection, actor=actor, event_type="REQUEST_CLOUD_REVOKED", reason="cloud permission revoked for one Work request",
                          controller_version=__version__, policy_version=POLICY, details={"request_id": request_id, "event_id": cursor.lastrowid})

    def _request_decision(self, repository_id: str | None, request_id: str) -> CloudDecision:
        from .request_authority import Viewer
        if not re.fullmatch(r"rq-[0-9a-f]{16}", str(request_id)):
            return CloudDecision(False, "REQUEST_INVALID", "cloud not used: the Work request identity is invalid")
        try:
            rows = self.db.query("SELECT * FROM request_cloud_events WHERE request_id=? ORDER BY event_id DESC LIMIT 1", (request_id,))
            if not rows:
                return CloudDecision(False, "REQUEST_NOT_CHOSEN", "cloud not used: cloud permission was not chosen for this Work request")
            row = rows[0]
            scope = None
            baseline = row["repository_event"]
            if row["group_json"] is not None:
                stored_group = json.loads(row["group_json"])
                if set(stored_group) != {"group_id", "created_event", "members", "repository_events"}:
                    return CloudDecision(False, "REQUEST_INVALID", "cloud not used: this Work request's group scope is invalid")
                scope = self._group_scope({key: stored_group[key] for key in ("group_id", "created_event", "members")})
                baselines = stored_group["repository_events"]
                if (not isinstance(baselines, dict) or set(baselines) != set(scope["members"]) or any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in baselines.values())):
                    return CloudDecision(False, "REQUEST_INVALID", "cloud not used: this Work request's member provenance is invalid")
                try:
                    self._current_group_scope(scope)
                except ConductorError:
                    return CloudDecision(False, "REQUEST_GROUP_CHANGED", "cloud not used: this Work request's repository group membership or identity changed")
                if repository_id not in scope["members"]:
                    return CloudDecision(False, "REQUEST_MISMATCH", "cloud not used: the repository is outside this Work request's group snapshot")
                baseline = baselines[repository_id]
            elif row["repository_id"] != repository_id:
                return CloudDecision(False, "REQUEST_MISMATCH", "cloud not used: this Work request's permission belongs to another repository")
            if row["choice"] != "ALLOW":
                return CloudDecision(False, "REQUEST_LOCAL" if row["choice"] == "LOCAL" else "REQUEST_REVOKED", "cloud not used: this Work request is local or its permission was revoked")
            if not row["actor"] or (row["is_local"] and not str(row["actor"]).startswith("local:")):
                return CloudDecision(False, "REQUEST_INVALID", "cloud not used: the Work request's permission has invalid actor provenance")
            audit = self.db.query("SELECT 1 FROM audit_events WHERE event_type='REQUEST_CLOUD_CHOICE' AND actor=? "
                                  "AND json_extract(details_json,'$.event_id')=? AND json_extract(details_json,'$.request_id')=? "
                                  "AND json_extract(details_json,'$.repository_id')=? AND json_extract(details_json,'$.choice')='ALLOW' "
                                  "AND json_extract(details_json,'$.group_json') IS ?", (row["actor"], row["event_id"], request_id, row["repository_id"], row["group_json"]))
            if not audit:
                return CloudDecision(False, "REQUEST_INVALID", "cloud not used: the Work request's permission has no matching audit provenance")
            known = bool(self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (repository_id,)))
            prospective = bool(row["prospective"] and not known and re.fullmatch(r"local/[a-z0-9][a-z0-9-]{0,62}", str(repository_id)))
            viewer = Viewer(self.db, str(row["actor"]), is_local=bool(row["is_local"]), is_human=bool(row["is_human"]))
            account_id = None if viewer.account is None else str(viewer.account["account_id"])
            if account_id != row["actor_account_id"]:
                return CloudDecision(False, "REQUEST_AUTHORITY_LOST", "cloud not used: the device that allowed this Work request now belongs to a different account")
            if not ((known and viewer.may_ask(repository_id)) or prospective) or not viewer.may_grant_cloud(repository_id, new_project=prospective, asker=str(row["actor"])):
                return CloudDecision(False, "REQUEST_AUTHORITY_LOST", "cloud not used: the person who allowed this Work request no longer has permission on its repository")
            revoked = self.db.query("SELECT actor FROM repository_cloud_events WHERE repository_id=? AND action='REVOKED' AND event_id>? ORDER BY event_id LIMIT 1", (repository_id, baseline))
            if revoked:
                return CloudDecision(False, "REQUEST_REVOKED", "cloud not used: repository cloud access was turned off by "
                                     f"{self._revoker(str(revoked[0]['actor']))} after this Work request's permission")
            return CloudDecision(True, "REQUEST_ALLOWED", "cloud allowed: the person allowed this Work request only, including its steps, retries and review")
        except Exception:
            return CloudDecision(False, "REQUEST_UNREADABLE", "cloud not used: this Work request's cloud permission could not be verified")

    def _revoker(self, actor: str) -> str:
        """Who turned a repository's cloud access off, for the words on the requests it stopped (FC-37.15c): the account name when the device belongs to one,
        "the workstation" for a local principal, else the recorded actor.  A name is a courtesy, so an unreadable account falls back to the actor."""
        from .request_authority import Viewer
        if actor == "local" or actor.startswith("local:"):
            return "the workstation"
        try:
            account = Viewer(self.db, actor, is_local=False, is_human=True).account
            name = " ".join(str(account["name"]).split())[:40] if account and account.get("name") else ""
        except Exception:  # noqa: BLE001 - the actor id still names who did it
            name = ""
        return name or " ".join(actor.split())[:128]

    def listing(self) -> list[dict[str, Any]]:
        """Every registered repository with its cloud access and whether that access has any effect now."""
        record = self.settings.current()
        rows = self.db.query("SELECT repository_id FROM repositories ORDER BY repository_id")
        try:
            latest = self._latest()
            readable = True
        except Exception:  # noqa: BLE001
            latest, readable = {}, False
        state = record.state
        items = []
        for row in rows:
            repository = str(row["repository_id"])
            event = latest.get(repository)
            granted = readable and event is not None and event["action"] == "GRANTED"
            if not readable:
                words, active = "local only (the grants could not be read)", False
            elif not granted:
                words, active = "local only", False
            elif state == "on":
                words, active = "granted cloud access", True
            elif state == "locked":
                words, active = "granted, inactive: the air-gapped lock is on", False
            elif state == "unreadable":
                words, active = "granted, inactive: the cloud settings could not be read", False
            else:
                words, active = "granted, inactive: cloud connections are off", False
            items.append({"repository_id": repository, "granted": bool(granted), "active": active, "words": words,
                          "since": event["at"] if granted and event else None, "by": event["by"] if granted and event else None})
        return items

    def summary(self) -> dict[str, Any]:
        """The one line Status shows to everyone, and the state behind it."""
        record = self.settings.current()
        state = record.state
        try:
            count = len(self.granted_ids())
        except Exception:  # noqa: BLE001
            count = 0
            if state == "on":
                state = "unreadable"
        if state == "locked":
            line = "Cloud connections: locked off (air-gapped)"
        elif state == "on":
            line = f"Cloud connections: on, {count} {'repository' if count == 1 else 'repositories'} may use them"
        elif state == "unreadable":
            line = "Cloud connections: off (the cloud settings could not be read)"
        else:
            line = "Cloud connections: off"
        return {"state": state, "granted_repositories": count, "line": line, "version": record.version}

    # ---- changing
    @staticmethod
    def _clean_repositories(repositories: Iterable[Any]) -> list[str]:
        if isinstance(repositories, (str, bytes)) or not isinstance(repositories, (list, tuple, set, frozenset)):
            raise CloudAccessError("Name the repositories as a list, for example: forgecommand repo cloud grant forgecommand. Nothing was changed.")
        seen: list[str] = []
        for item in repositories:
            value = str(item or "").strip()
            if not _REPOSITORY.fullmatch(value):
                raise CloudAccessError(f"{value[:80]!r} is not a repository id. The ids are shown by `forgecommand repo list`. Nothing was changed.")
            if value not in seen:
                seen.append(value)
        if not seen:
            raise CloudAccessError("Name at least one repository, for example: forgecommand repo cloud grant forgecommand. Nothing was changed.")
        if len(seen) > MAX_REPOSITORIES_AT_ONCE:
            raise CloudAccessError(f"At most {MAX_REPOSITORIES_AT_ONCE} repositories can be changed at once. Nothing was changed.")
        return seen

    def requests_can_use(self, repository_id: str, *, connection: Any | None = None) -> bool:
        """True when a Work request's newest choice for this repository (or a group holding it) is ALLOW and no revocation of the repository came after it: that request can
        still use cloud calls whatever the repository's own access reads.  Raises when the records cannot be read."""
        return bool(self.db.query(
            "SELECT 1 FROM request_cloud_events e WHERE (e.repository_id=? OR EXISTS(SELECT 1 FROM json_each(e.group_json,'$.members') WHERE value=?)) AND e.choice='ALLOW' "
            "AND e.event_id=(SELECT MAX(event_id) FROM request_cloud_events WHERE request_id=e.request_id) "
            "AND NOT EXISTS(SELECT 1 FROM repository_cloud_events r WHERE r.repository_id=? AND r.action='REVOKED' AND r.event_id>CASE WHEN e.group_json IS NULL THEN e.repository_event ELSE json_extract(e.group_json,?) END) LIMIT 1",
            (repository_id, repository_id, repository_id, '$.repository_events."' + repository_id + '"'), connection=connection))

    def stoppable_ids(self, names: Iterable[str]) -> set[str]:
        """Those of ``names`` that ``requests_can_use`` (the page's "can still use it").  Only repositories some live ALLOW choice mentions are asked, so a large list stays cheap."""
        mentioned: set[str] = set()
        for row in self.db.query("SELECT e.repository_id,e.group_json FROM request_cloud_events e WHERE e.choice='ALLOW' "
                                 "AND e.event_id=(SELECT MAX(event_id) FROM request_cloud_events WHERE request_id=e.request_id)"):
            mentioned.add(str(row["repository_id"]))
            if row["group_json"] is not None:
                mentioned.update(str(member) for member in json.loads(row["group_json"]).get("members", []))
        return {name for name in names if name in mentioned and self.requests_can_use(name)}

    def plan(self, repositories: Iterable[Any], *, grant: bool) -> dict[str, Any]:
        """What granting or revoking would do to each repository, read-only.  Unknown repositories are listed in ``unknown`` (the change refuses them)."""
        names = self._clean_repositories(list(repositories) if not isinstance(repositories, (str, bytes)) else repositories)
        known = {str(row[0]) for row in self.db.query("SELECT repository_id FROM repositories")}
        latest = self._latest()
        record = self.settings.current()
        change, same, unknown, still = [], [], [name for name in names if name not in known], []
        for name in names:
            if name in unknown:
                continue
            now_granted = latest.get(name, {}).get("action") == "GRANTED"
            if not grant and not now_granted and self.requests_can_use(name):   # reads "off" while a person's newer ALLOW choice is live (S1)
                change.append(name)
                still.append(name)
                continue
            (same if now_granted == grant else change).append(name)
        notes = []
        if grant and change and record.state != "on":
            why = {"locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read", "off": "cloud connections are off"}[record.state]
            notes.append(f"The access is kept but has no effect yet: {why}.")
        return {"repositories": names, "change": change, "unchanged": same, "unknown": unknown, "cloud_state": record.state, "still_usable": still,
                "lines": [f"{name}: {'local only → may use cloud connections' if grant else ('requests that were allowed cloud can still use it → cloud use stops' if name in still else 'may use cloud connections → local only')}" for name in change], "notes": notes}

    def _set(self, repositories: Iterable[Any], *, grant: bool, actor: str, connection: Any | None = None, reason: str | None = None) -> dict[str, Any]:
        """Grant or revoke.  With ``connection`` the writes join the caller's open transaction (a group action records itself in the same one)."""
        names = self._clean_repositories(list(repositories) if not isinstance(repositories, (str, bytes)) else repositories)
        if connection is not None:
            return self._set_in(connection, names, grant=grant, actor=actor, reason=reason)
        with self.db.transaction() as opened:
            return self._set_in(opened, names, grant=grant, actor=actor, reason=reason)

    def _set_in(self, connection: Any, names: list[str], *, grant: bool, actor: str, reason: str | None = None) -> dict[str, Any]:
        done, same = [], []
        known = {str(row[0]) for row in connection.execute("SELECT repository_id FROM repositories")}
        unknown = [name for name in names if name not in known]
        if unknown:
            raise CloudAccessError(f"{', '.join(repr(name[:80]) for name in unknown[:5])} {'is' if len(unknown) == 1 else 'are'} not registered, so nothing was changed. "
                                   "The registered repositories are shown by `forgecommand repo list`.")
        latest = self._latest(connection)
        now = self._clock().astimezone(UTC).isoformat(timespec="seconds")
        for name in names:
            scoped = not grant and self.requests_can_use(name, connection=connection)
            if (latest.get(name, {}).get("action") == "GRANTED") == grant and not scoped:
                same.append(name)
                continue
            connection.execute("INSERT INTO repository_cloud_events(repository_id,action,occurred_at,actor) VALUES(?,?,?,?)", (name, "GRANTED" if grant else "REVOKED", now, actor))
            self.db.audit(connection, actor=actor, event_type="CLOUD_ACCESS_GRANTED" if grant else "CLOUD_ACCESS_REVOKED",
                          reason=((reason or "").strip()[:300] or ("a repository was granted cloud access" if grant else "a repository's cloud access was revoked")), controller_version=__version__,
                          policy_version=POLICY, repository_id=name, details={"repository_id": name})
            done.append(name)
        return {"status": "GRANTED" if grant else "REVOKED", "changed": done, "unchanged": same}

    def refuse_folders(self, repositories: Iterable[Any]) -> None:
        """FC-37.13c1, c2b: a person's own folder (``local/folder-*``) never holds a standing cloud grant, by any route: cloud is chosen on each request with the digest of a check, and a standing grant would cover files nobody checked.  Raises the plain refusal."""
        names = self._clean_repositories(list(repositories) if not isinstance(repositories, (str, bytes)) else repositories)
        folders = [name for name in names if FOLDER_REPOSITORY.fullmatch(name)]
        if folders:
            raise CloudAccessError(f"{', '.join(repr(name[:80]) for name in folders[:5])} {'is' if len(folders) == 1 else 'are'} a folder of a person's own, so cloud access was not granted and nothing was changed. "
                                   "Cloud for a folder is chosen on each request, after a check of the files that would leave this machine, because a standing grant would cover files nobody checked. Other repositories can still be granted.")

    def grant(self, repositories: Iterable[Any], *, actor: str, connection: Any | None = None, reason: str | None = None) -> dict[str, Any]:
        self.refuse_folders(repositories)
        return self._set(repositories, grant=True, actor=actor, connection=connection, reason=reason)

    def revoke(self, repositories: Iterable[Any], *, actor: str, connection: Any | None = None, reason: str | None = None) -> dict[str, Any]:
        return self._set(repositories, grant=False, actor=actor, connection=connection, reason=reason)
