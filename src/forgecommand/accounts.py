"""People, their devices and per-project sharing (Stage 17a.1, D-028 and D-033).

A *device* is the human principal a token belongs to (``reader-phone``).  A *person* is an account that owns any number of devices.
Requests, plans and tasks keep recording the device that asked; who the person is gets resolved through the attachment when it is
read, so attaching the existing devices makes their past requests the account's and nothing is rewritten.

This module holds the durable facts and the audited changes to them.  The one rule for who may read or act on what lives in
``request_authority``; it reads the facts through the small functions here.

* Roles: ``operator`` (submits and reviews work, uses the safety bar, runs the Fleet) and ``admin`` (also sees and manages everyone's
  work and the accounts themselves).  The operator at the workstation (the operating-system user that owns the controller) is treated
  as an admin, as before.
* Sharing: a project (a repository id) is shared with one account at a level, each including the ones before it:
  ``read`` < ``edit`` < ``review`` < ``approve``.
* Nothing here holds a token or a secret, and nothing here can be reached by a request body: the changes run from the workstation
  command line or from the intent pipeline, after authentication.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import __version__
from . import operator_commands as oc
from .docs_sync import MOUNTED_AUTHOR, SHIPPED_AUTHOR
from .errors import ConductorError
from .folder_import import PRIVATE_FOLDER_WORDS, is_folder_repository

LEVELS = ("read", "edit", "review", "approve")
LEVEL_RANK = {name: rank for rank, name in enumerate(LEVELS, start=1)}
LEVEL_WORDS = {
    "read": "see the requests, plans, progress and results",
    "edit": "also cancel, clear and retry work with directions, and change or discard plans before they start",
    "review": "also record review findings and ask for changes",
    "approve": "also confirm plans and approve changed work",
}
ROLES = ("operator", "admin")
ROLE_WORDS = {"operator": "Operator", "admin": "Admin"}
POLICY = "accounts-1"

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_TOKEN_ID = re.compile(r"^[0-9a-f]{16}$")
_PRINCIPAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_ACCOUNT_ID = re.compile(r"^ac-[0-9a-f]{16}$")


class AccountError(ConductorError):
    """A plain refusal about accounts or sharing; nothing was changed."""


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def rank(level: str | None) -> int:
    return LEVEL_RANK.get(str(level), 0)


RESERVED_DEVICE_PREFIXES = ("local:", "emergency", "session:")

# The only fixed words the server records as an actor (in the audit trail and in who-did-it columns) when the system itself acted.  Anything a person or a
# machine did is recorded as that principal instead (``session:<id>``, a device, the local identity, ``machine:<id>``).
SYSTEM_ACTORS = (
    "controller",          # the controller acted on its own: dispatch, reconcile, cancel completion, expiry, time limits, lease and session ends
    "agent",               # a coding agent inside its lease asked a question or read its reply (AGENT_QUESTION_ASKED / _DELIVERED on this host)
    "identity provider",   # accounts.created_by / changed_by when the identity provider's sign-in or groups made or changed an account
    # the controller installing a document from the mounted documents folder, or a shipped guide, as a version of user_documents
    MOUNTED_AUTHOR,
    SHIPPED_AUTHOR,
)

# The emergency administrator: one fixed identity, signed in with the workstation's passphrase or a one-time link (Stage 17a.2).
EMERGENCY_ACTOR = "emergency-admin"
# Fixed words that name a real identity rather than the system.  A person acted, but that person has no other principal to record.
FIXED_IDENTITY_ACTORS = (EMERGENCY_ACTOR,)


def reserved_device_name(name: Any) -> bool:
    """Names no device may take: ``local:`` is the operating-system identity, ``emergency`` is the emergency administrator (Stage 17a.2) and ``session:`` is a password sign-in (Stage 17a.4), in any case."""
    return str(name or "").strip().lower().startswith(RESERVED_DEVICE_PREFIXES)


RESERVED_DEVICE_WORDS = ("A device name cannot start with 'local:' (the operating-system identity), 'emergency' (the emergency administrator) or 'session:' (a password sign-in); choose a name such as alex-phone.")

# Writer defaults: the words some writers record when nobody is named (a cancel or a task change without a principal records "human"; backup and upgrade default to
# "operator").  A device with one of these names would read, in the audit trail, as that default.
WRITER_DEFAULT_ACTORS = ("human", "operator")
# The ledger forms of the reserved prefixes: ``ledger_actor`` turns "local:uid:" into "local-uid-" and "session:" into "session-" in actor columns.
RESERVED_LEDGER_PREFIXES = ("local-uid-", "session-")
# An enrolled machine as the audit trail records it (``machine:<id>``: enrollment, the worker relay, retained results), and that prefix's ledger form (``ledger_actor`` turns the
# colon into a hyphen).  A device may not be named like one (R24-TASK-LINKS), but unlike the reserved prefixes an existing device with such a name keeps working.
MACHINE_ACTOR_PREFIX = "machine:"
MACHINE_ACTOR_PREFIXES = (MACHINE_ACTOR_PREFIX, "machine-")
_SYSTEM_LIKE_WORDS = frozenset(word.lower() for word in (*SYSTEM_ACTORS, *FIXED_IDENTITY_ACTORS, *WRITER_DEFAULT_ACTORS))


def system_like_device_name(name: Any) -> bool:
    """A name the audit trail uses for the system, the emergency administrator or a writer default, or that starts with the ledger form of a reserved prefix or with an
    enrolled machine's prefix (either form), in any case.

    Only a NEW device is refused such a name.  A device that already has one keeps working (its sign-in, its tokens, attach, detach and access changes), and the Admin page
    shows how to replace it."""
    value = str(name or "").strip().lower()
    return value in _SYSTEM_LIKE_WORDS or value.startswith(RESERVED_LEDGER_PREFIXES + MACHINE_ACTOR_PREFIXES)


def reserved_new_device_name(name: Any) -> bool:
    """Names a new device may not take: the reserved prefixes and the system-like names."""
    return reserved_device_name(name) or system_like_device_name(name)


RESERVED_NEW_DEVICE_WORDS = (
    "A device name cannot be a word the audit trail uses for the system or for an unnamed writer ("
    + ", ".join(sorted(_SYSTEM_LIKE_WORDS)) + "), in any capitalization. It also cannot start with 'local:' or 'local-uid-' (the operating-system identity), "
    "'emergency' (reserved for the emergency administrator), 'session:' or 'session-' (a password sign-in), or 'machine:' or 'machine-' (an enrolled machine). "
    "Choose a name such as alex-phone.")


def is_session_principal(name: Any) -> bool:
    """A password sign-in's own device (``session:<id>``, Stage 17a.4)."""
    return str(name or "").startswith("session:")


def device_label(principal_id: Any) -> str:
    """A device as a person says it: ``reader-phone`` and ``alice-phone`` are "the phone", the workstation's operating-system identity is "the workstation".

    Devices are named ``<who>-<kind>``; the last word is the kind of device when it is a plain word, and the whole name is used otherwise."""
    value = str(principal_id or "")
    if value.startswith("local:"):
        return "the workstation"
    if value.startswith("session:"):
        return "a signed-in browser"
    kind = value.rsplit("-", 1)[-1]
    if kind.isalpha() and len(kind) >= 3:
        return "the " + kind.lower()
    return value or "an unknown device"


def device_label_in(db: Any, principal_id: Any) -> str:
    """:func:`device_label`, but a password sign-in is told by the browser it was made in ("Firefox on Linux") when the controller remembers it."""
    value = str(principal_id or "")
    if is_session_principal(value):
        rows = db.query("SELECT device_label FROM password_sessions WHERE principal_id=?", (value,))
        if rows:
            return str(rows[0][0])
    return device_label(value)


# --------------------------------------------------------------------------------------------------- reads
def end_password_sessions(db: Any, connection: Any, account_id: str, *, actor: str, reason: str, now: str, keep: str | None = None) -> int:
    """End an account's live password sessions inside the caller's transaction (``keep`` is one session to leave alone).  One audit row; returns how many ended.

    Lives here so that disabling or removing an account ends its sessions in the same transaction as the change itself."""
    rows = connection.execute("SELECT session_id FROM password_sessions WHERE account_id=? AND ended_at IS NULL AND session_id IS NOT ?", (account_id, keep)).fetchall()
    if not rows:
        return 0
    connection.execute("UPDATE password_sessions SET ended_at=?,ended_reason=? WHERE account_id=? AND ended_at IS NULL AND session_id IS NOT ?", (now, reason[:200], account_id, keep))
    db.audit(connection, actor=actor, event_type="PASSWORD_SESSIONS_ENDED", reason=f"password sessions ended: {reason}"[:300], controller_version=__version__, policy_version=POLICY,
             details={"account_id": account_id, "sessions_ended": len(rows), "ended_because": reason[:200]}, correlation={"outcome_class": "SUCCEEDED"})
    return len(rows)


def accounts_exist(db: Any) -> bool:
    return bool(db.query("SELECT 1 FROM accounts LIMIT 1"))


def account_by_id(db: Any, account_id: str) -> dict[str, Any] | None:
    rows = db.query("SELECT account_id,name,role,state FROM accounts WHERE account_id=?", (account_id,))
    return dict(rows[0]) if rows else None


def account_of_principal(db: Any, principal_id: str) -> dict[str, Any] | None:
    """The account a device is attached to, or ``None``.  A broken attachment fails closed as no account."""
    rows = db.query("SELECT a.account_id,a.name,a.role,a.state FROM account_devices d JOIN accounts a ON a.account_id=d.account_id WHERE d.principal_id=?", (principal_id,))
    return dict(rows[0]) if rows else None


def devices_of(db: Any, account_id: str) -> frozenset[str]:
    return frozenset(str(row[0]) for row in db.query("SELECT principal_id FROM account_devices WHERE account_id=?", (account_id,)))


def grants_of(db: Any, account_id: str) -> dict[str, int]:
    return {str(row["project_id"]): rank(row["level"]) for row in db.query("SELECT project_id,level FROM project_grants WHERE account_id=?", (account_id,))}


def assigned_owner(db: Any, project_id: str) -> str | None:
    rows = db.query("SELECT account_id FROM project_owners WHERE project_id=?", (project_id,))
    return str(rows[0][0]) if rows else None


def account_for_principal_ids(db: Any, principal_ids: set[str]) -> dict[str, dict[str, Any]]:
    """{device: account} for the given devices (a device with no account is absent)."""
    if not principal_ids:
        return {}
    marks = ",".join("?" for _ in principal_ids)
    rows = db.query(f"SELECT d.principal_id,a.account_id,a.name,a.role,a.state FROM account_devices d JOIN accounts a ON a.account_id=d.account_id WHERE d.principal_id IN ({marks})", tuple(sorted(principal_ids)))
    return {str(row["principal_id"]): {"account_id": row["account_id"], "name": row["name"], "role": row["role"], "state": row["state"]} for row in rows}


def remember_first_owner(db: Any, project_id: str, account_id: str) -> None:
    """Keep the owner a project got from its first request, so that old requests being cleaned up later can never change who owns it.

    Best effort and idempotent: a read-only database or a project that already has an owner row changes nothing.  Audited when it writes."""
    try:
        with db.transaction() as connection:
            if connection.execute("SELECT 1 FROM project_owners WHERE project_id=?", (project_id,)).fetchone() is not None:
                return
            now = _iso(datetime.now(UTC))
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES(?,?,?,?)", (project_id, account_id, now, "first-request"))
            db.audit(connection, actor="controller", event_type="PROJECT_OWNER_ASSIGNED", reason="the project's owner is the account that made its first request",
                     controller_version=__version__, policy_version=POLICY, repository_id=project_id, details={"account_id": account_id, "how": "first request"})
    except Exception:  # noqa: BLE001 - a read-only or busy database only means the owner is derived again next time
        return


# --------------------------------------------------------------------------------------------------- writes
class Accounts:
    """Create, change and audit accounts, their devices and their project grants.  Every change is one transaction with one audit row."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- helpers
    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, *, repository_id: str | None = None, **details: Any) -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=POLICY,
                      repository_id=repository_id, details=details)

    @staticmethod
    def _clean_name(name: Any) -> str:
        if not isinstance(name, str) or not _NAME.fullmatch(name.strip()):
            raise AccountError("An account name is 1 to 40 characters: letters, digits, spaces and . _ - (it starts with a letter or digit). Nothing was created.")
        return name.strip()

    def _find(self, connection: Any, reference: Any) -> Any:
        """The account named by its name or its id; a plain refusal when there is none."""
        value = str(reference or "").strip()
        row = connection.execute("SELECT * FROM accounts WHERE account_id=?", (value,)).fetchone() if _ACCOUNT_ID.fullmatch(value) else \
            connection.execute("SELECT * FROM accounts WHERE name=?", (value,)).fetchone()
        if row is None:
            raise AccountError(f"There is no account called {value[:60]!r}. See the accounts with `forgecommand account list`. Nothing was changed.")
        return row

    @staticmethod
    def _view(row: Any) -> dict[str, Any]:
        return {"account_id": row["account_id"], "name": row["name"], "role": row["role"], "state": row["state"]}

    @staticmethod
    def _live(connection: Any, row: Any) -> None:
        """Refuse a change that would give a removed account a role, a device, a share or a way back in (Stage 17a.2): a removed account stays removed."""
        if connection.execute("SELECT 1 FROM account_removals WHERE account_id=?", (row["account_id"],)).fetchone() is not None:
            raise AccountError(f"The account {row['name']} was removed, so it can no longer be changed or used. Create a new account instead. Nothing was changed.")

    # ---- accounts
    def create(self, name: Any, role: Any, *, actor: str) -> dict[str, Any]:
        clean = self._clean_name(name)
        if role not in ROLES:
            raise AccountError("A role is 'operator' or 'admin'. Nothing was created.")
        now = _iso(self._clock())
        import secrets
        account_id = "ac-" + secrets.token_hex(8)
        with self.db.transaction() as connection:
            first = connection.execute("SELECT 1 FROM accounts LIMIT 1").fetchone() is None
            if connection.execute("SELECT 1 FROM accounts WHERE name=?", (clean,)).fetchone() is not None:
                raise AccountError(f"There is already an account called {clean!r}. Choose another name. Nothing was created.")
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,?,?,?,?,?,?,?)",
                               (account_id, clean, role, "active", now, actor, now, actor))
            self._audit(connection, actor, "ACCOUNT_CREATED", "an account was created", account_id=account_id, account_name=clean, role=role, first_account=first)
        return {"account_id": account_id, "name": clean, "role": role, "state": "active", "first_account": first}

    def rename(self, reference: Any, new_name: Any, *, actor: str) -> dict[str, Any]:
        clean = self._clean_name(new_name)
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            self._live(connection, row)   # a removed account keeps its name for good
            other = connection.execute("SELECT account_id FROM accounts WHERE name=?", (clean,)).fetchone()
            if other is not None and other["account_id"] != row["account_id"]:
                raise AccountError(f"There is already an account called {clean!r}. Choose another name. Nothing was changed.")
            connection.execute("UPDATE accounts SET name=?,changed_at=?,changed_by=? WHERE account_id=?", (clean, _iso(self._clock()), actor, row["account_id"]))
            self._audit(connection, actor, "ACCOUNT_RENAMED", "an account was renamed", account_id=row["account_id"], old_name=row["name"], account_name=clean)
        return {"account_id": row["account_id"], "name": clean, "role": row["role"], "state": row["state"], "was": row["name"]}

    def set_role(self, reference: Any, role: Any, *, actor: str) -> dict[str, Any]:
        if role not in ROLES:
            raise AccountError("A role is 'operator' or 'admin'. Nothing was changed.")
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            self._live(connection, row)
            if connection.execute("SELECT 1 FROM oidc_identities WHERE account_id=?", (row["account_id"],)).fetchone() is not None:
                raise AccountError(f"{row['name']} signs in through the identity provider, and the role comes from the person's groups there at every sign-in, so it cannot be changed here. "
                                   "Change the person's groups at the provider, or block the account. Nothing was changed.")
            if row["role"] == role:
                return {**self._view(row), "was": row["role"], "unchanged": True}
            connection.execute("UPDATE accounts SET role=?,changed_at=?,changed_by=? WHERE account_id=?", (role, _iso(self._clock()), actor, row["account_id"]))
            self._audit(connection, actor, "ACCOUNT_ROLE_CHANGED", "an account's role was changed", account_id=row["account_id"], account_name=row["name"], old_role=row["role"], role=role)
        return {**self._view(row), "role": role, "was": row["role"], "unchanged": False}

    def set_state(self, reference: Any, state: str, *, actor: str) -> dict[str, Any]:
        if state not in ("active", "disabled"):
            raise AccountError("An account is active or disabled. Nothing was changed.")
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            if state == "active":
                self._live(connection, row)
            if row["state"] == state:
                return {**self._view(row), "was": row["state"], "unchanged": True}
            connection.execute("UPDATE accounts SET state=?,changed_at=?,changed_by=? WHERE account_id=?", (state, _iso(self._clock()), actor, row["account_id"]))
            self._audit(connection, actor, "ACCOUNT_DISABLED" if state == "disabled" else "ACCOUNT_ENABLED",
                        "an account was disabled" if state == "disabled" else "an account was enabled again", account_id=row["account_id"], account_name=row["name"])
            if state == "disabled":   # a disabled account's password sessions end in the same change
                end_password_sessions(self.db, connection, row["account_id"], actor=actor, reason="the account was disabled", now=_iso(self._clock()))
        return {**self._view(row), "state": state, "was": row["state"], "unchanged": False}

    # ---- devices
    def resolve_device(self, device: Any) -> dict[str, Any]:
        """A device named by its principal or by one of its token ids, with what the controller knows about it."""
        value = str(device or "").strip()
        principal = value
        if _TOKEN_ID.fullmatch(value):
            rows = self.db.query("SELECT principal_id FROM operator_tokens WHERE token_id=?", (value,))
            if not rows:
                raise AccountError(f"There is no access token {value!r}. List the devices with `forgecommand token list`. Nothing was changed.")
            principal = str(rows[0][0])
        if not _PRINCIPAL.fullmatch(principal):
            raise AccountError("A device is the name of an access token's principal (for example reader-phone) or a 16-character token id. Nothing was changed.")
        if reserved_device_name(principal):
            raise AccountError(f"{RESERVED_DEVICE_WORDS} Nothing was changed.")
        rows = self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (principal,))
        if not rows:
            raise AccountError(f"There is no device called {principal!r}. List the devices with `forgecommand token list`. Nothing was changed.")
        if rows[0]["principal_kind"] != "human":
            raise AccountError(f"{principal!r} is an automation principal, and only a person's device belongs to an account. Nothing was changed.")
        return {"principal_id": principal, "account": account_of_principal(self.db, principal)}

    def attach(self, device: Any, reference: Any, *, actor: str) -> dict[str, Any]:
        info = self.resolve_device(device)
        principal = info["principal_id"]
        with self.db.transaction() as connection:
            row = self._find(connection, reference)
            self._live(connection, row)
            current = connection.execute("SELECT a.name FROM account_devices d JOIN accounts a ON a.account_id=d.account_id WHERE d.principal_id=?", (principal,)).fetchone()
            if current is not None:
                if current["name"] == row["name"]:
                    return {"device": principal, "account": row["name"], "account_id": row["account_id"], "unchanged": True}
                raise AccountError(f"{principal} already belongs to {current['name']}. A device belongs to one person: detach it first "
                                   f"(forgecommand account detach {principal}), then attach it again. Nothing was changed.")
            connection.execute("INSERT INTO account_devices(principal_id,account_id,attached_at,attached_by) VALUES(?,?,?,?)", (principal, row["account_id"], _iso(self._clock()), actor))
            self._audit(connection, actor, "ACCOUNT_DEVICE_ATTACHED", "a device was attached to an account", account_id=row["account_id"], account_name=row["name"], device=principal)
        return {"device": principal, "account": row["name"], "account_id": row["account_id"], "unchanged": False}

    def detach(self, device: Any, *, actor: str) -> dict[str, Any]:
        info = self.resolve_device(device)
        principal = info["principal_id"]
        with self.db.transaction() as connection:
            row = connection.execute("SELECT d.account_id,a.name FROM account_devices d JOIN accounts a ON a.account_id=d.account_id WHERE d.principal_id=?", (principal,)).fetchone()
            if row is None:
                return {"device": principal, "account": None, "unchanged": True}
            connection.execute("DELETE FROM account_devices WHERE principal_id=?", (principal,))
            self._audit(connection, actor, "ACCOUNT_DEVICE_DETACHED", "a device was detached from an account", account_id=row["account_id"], account_name=row["name"], device=principal)
        return {"device": principal, "account": row["name"], "account_id": row["account_id"], "unchanged": False}

    # ---- sharing
    def _project(self, connection: Any, project: Any) -> str:
        value = str(project or "").strip()
        if not _PROJECT.fullmatch(value) or connection.execute("SELECT 1 FROM repositories WHERE repository_id=?", (value,)).fetchone() is None:
            raise AccountError(f"{value[:80]!r} is not a project this controller knows. The projects are the registered repositories (`forgecommand repo list`). Nothing was changed.")
        return value

    @staticmethod
    def _refuse_folder(project: Any) -> None:
        """FC-37.13b rule 2a: the managed repository of one person's own folder is never shared and never given another owner, whether or not the folder has been bound yet."""
        value = str(project or "").strip()
        if is_folder_repository(value):
            raise AccountError(PRIVATE_FOLDER_WORDS.format(project=value) + " Nothing was changed.")

    def grant(self, project: Any, to: Any, level: Any, *, actor: str, may_grant: Callable[[str, str], str | None] | None = None) -> dict[str, Any]:
        """Share ``project`` with an account at ``level`` (or change the level it already has).

        ``may_grant(project, level)`` is the caller's rule for who may share: it returns a plain refusal, or ``None`` when allowed.  The
        workstation command line passes nothing (the operator there is an admin); the intent pipeline passes the owner-or-admin rule."""
        if level not in LEVEL_RANK:
            raise AccountError(f"A level is one of: {', '.join(LEVELS)}. Nothing was changed.")
        self._refuse_folder(project)
        if may_grant is not None:   # judged before the write transaction opens: the rule reads the database too
            refusal = may_grant(str(project or "").strip(), str(level))
            if refusal:
                raise AccountError(refusal)
        with self.db.transaction() as connection:
            return self._grant_in(connection, project, to, level, actor=actor)

    def _grant_in(self, connection: Any, project: Any, to: Any, level: str, *, actor: str) -> dict[str, Any]:
        """The write of ``grant`` in the caller's open transaction (a group share writes every member in one)."""
        self._refuse_folder(project)
        project_id = self._project(connection, project)
        row = self._find(connection, to)
        self._live(connection, row)
        existing = connection.execute("SELECT level FROM project_grants WHERE project_id=? AND account_id=?", (project_id, row["account_id"])).fetchone()
        now = _iso(self._clock())
        if existing is not None and existing["level"] == level:
            return {"project": project_id, "account": row["name"], "account_id": row["account_id"], "level": level, "was": level, "unchanged": True}
        if existing is None:
            connection.execute("INSERT INTO project_grants(project_id,account_id,level,granted_at,granted_by,changed_at,changed_by) VALUES(?,?,?,?,?,?,?)",
                               (project_id, row["account_id"], level, now, actor, now, actor))
        else:
            connection.execute("UPDATE project_grants SET level=?,changed_at=?,changed_by=? WHERE project_id=? AND account_id=?", (level, now, actor, project_id, row["account_id"]))
        self._audit(connection, actor, "PROJECT_SHARED", "a project was shared with an account" if existing is None else "an account's access to a project was changed",
                    repository_id=project_id, account_id=row["account_id"], account_name=row["name"], level=level, old_level=None if existing is None else existing["level"])
        return {"project": project_id, "account": row["name"], "account_id": row["account_id"], "level": level, "was": None if existing is None else existing["level"], "unchanged": False}

    def revoke(self, project: Any, from_: Any, *, actor: str, may_grant: Callable[[str, str], str | None] | None = None) -> dict[str, Any]:
        if may_grant is not None:
            refusal = may_grant(str(project or "").strip(), "read")
            if refusal:
                raise AccountError(refusal)
        with self.db.transaction() as connection:
            return self._revoke_in(connection, project, from_, actor=actor)

    def _revoke_in(self, connection: Any, project: Any, from_: Any, *, actor: str) -> dict[str, Any]:
        """The write of ``revoke`` in the caller's open transaction."""
        project_id = self._project(connection, project)
        row = self._find(connection, from_)
        existing = connection.execute("SELECT level FROM project_grants WHERE project_id=? AND account_id=?", (project_id, row["account_id"])).fetchone()
        if existing is None:
            return {"project": project_id, "account": row["name"], "account_id": row["account_id"], "was": None, "unchanged": True}
        connection.execute("DELETE FROM project_grants WHERE project_id=? AND account_id=?", (project_id, row["account_id"]))
        self._audit(connection, actor, "PROJECT_SHARING_REVOKED", "an account's access to a project was removed", repository_id=project_id,
                    account_id=row["account_id"], account_name=row["name"], old_level=existing["level"])
        return {"project": project_id, "account": row["name"], "account_id": row["account_id"], "was": existing["level"], "unchanged": False}

    def set_owner(self, project: Any, to: Any, *, actor: str) -> dict[str, Any]:
        """An administrator names the owner of a project, replacing the account that made its first request."""
        self._refuse_folder(project)
        with self.db.transaction() as connection:
            project_id = self._project(connection, project)
            row = self._find(connection, to)
            self._live(connection, row)
            existing = connection.execute("SELECT account_id FROM project_owners WHERE project_id=?", (project_id,)).fetchone()
            now = _iso(self._clock())
            if existing is not None and existing["account_id"] == row["account_id"]:
                return {"project": project_id, "account": row["name"], "account_id": row["account_id"], "unchanged": True}
            if existing is None:
                connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES(?,?,?,?)", (project_id, row["account_id"], now, actor))
            else:
                connection.execute("UPDATE project_owners SET account_id=?,assigned_at=?,assigned_by=? WHERE project_id=?", (row["account_id"], now, actor, project_id))
            self._audit(connection, actor, "PROJECT_OWNER_ASSIGNED", "a project's owner was assigned", repository_id=project_id, account_id=row["account_id"], account_name=row["name"])
        return {"project": project_id, "account": row["name"], "account_id": row["account_id"], "unchanged": False}

    # ---- listings (secret-free)
    def list(self) -> list[dict[str, Any]]:
        out = []
        removed = {str(item[0]) for item in self.db.query("SELECT account_id FROM account_removals")}
        for row in self.db.query("SELECT account_id,name,role,state,created_at,changed_at FROM accounts ORDER BY name COLLATE NOCASE"):
            out.append({**dict(row), "removed": row["account_id"] in removed, "devices": sorted(item for item in devices_of(self.db, row["account_id"]) if not is_session_principal(item)),
                        "shared_with_it": [{"project": grant["project_id"], "level": grant["level"]} for grant in
                                           self.db.query("SELECT project_id,level FROM project_grants WHERE account_id=? ORDER BY project_id", (row["account_id"],))]})
        return out

    def unattached_devices(self) -> list[str]:
        return [str(row[0]) for row in self.db.query(
            "SELECT p.principal_id FROM operator_principals p WHERE p.principal_kind='human' AND NOT EXISTS (SELECT 1 FROM account_devices d WHERE d.principal_id=p.principal_id) ORDER BY p.principal_id")]

    def shares(self, project: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT g.project_id,a.name,a.account_id,a.state,g.level,g.granted_at FROM project_grants g JOIN accounts a ON a.account_id=g.account_id"
        rows = self.db.query(sql + (" WHERE g.project_id=?" if project else "") + " ORDER BY g.project_id,a.name COLLATE NOCASE", (project,) if project else ())
        return [{"project": row["project_id"], "account": row["name"], "account_id": row["account_id"], "state": row["state"], "level": row["level"],
                 "granted_at": row["granted_at"]} for row in rows]

    def assigned_owners(self) -> dict[str, str]:
        return {str(row["project_id"]): str(row["name"]) for row in self.db.query("SELECT o.project_id,a.name FROM project_owners o JOIN accounts a ON a.account_id=o.account_id")}


# --------------------------------------------------------------------------------------------------- runnable examples (F-054)
def attach_command(device: str, account: str) -> str:
    return f"forgecommand account attach {oc._q(device)} --account {oc._q(account)}"


def example_attach_commands(devices: list[str], account: str) -> list[str]:
    return [attach_command(device, account) for device in devices]


def example_account_create(name: str | None = None, role: str = "admin") -> str:
    return f"forgecommand account create {oc._q(name or oc.suggested_actor())} --role {role}"


def example_share_grant(project: str | None, account: str | None, level: str = "read") -> str:
    return f"forgecommand share grant --project {oc._q(project or 'local/notes')} --to {oc._q(account or 'Sam')} --level {level}"


# --------------------------------------------------------------------------------------------------- sign-in activity (D-028 addendum)
SIGN_IN_IDLE_SECONDS = 30 * 60
FAILURES_BEFORE_WAIT = 5
FAILURE_WINDOW_SECONDS = 10 * 60
WAIT_STEPS = (10, 30, 60, 120, 300)   # seconds; the longest is five minutes, and nothing is ever blocked for good
MAX_TRACKED = 1024          # the visit log only: a flood of distinct tokens is not recorded visit by visit
FAILURE_BUCKETS = 4096      # failing addresses and account names live in a fixed array of this many buckets (B3: memory is fixed and the tracker never stops counting)
SAME_ATTEMPT_SECONDS = 60   # the same wrong credential again within a minute is the same attempt (F-058)


class SignInTracker:
    """Which devices are in the middle of a visit, and which addresses (or account names) keep failing.  In memory and bounded; a restart starts every device's next
    request as a new visit and forgets who was waiting (nothing is blocked for good), while the audit rows it wrote stay.

    Failures live in a **fixed array of buckets** indexed by a keyed hash (a random key per process) of the address or name, so the memory is fixed, an attacker cannot aim at
    a bucket, and a flood of distinct names or addresses can never push a real streak out or make the tracker stop counting: two keys that share a bucket only make the wait
    stricter, never looser (and ``succeeded`` clears a bucket only when the latest failure there was that same key).  With ``sticky`` (password sign-in, Stage 17a.4) a streak is remembered more slowly: ten quiet minutes forget the failure count but lower the wait
    level by one step only, and while the level is above zero the next failure waits at once, so pausing does not hand a guesser fresh attempts (the bound is one guess per
    five minutes per key once the longest wait is reached).  Without it (device tokens, F-058) the streak is simply forgotten after ten quiet minutes."""

    def __init__(self, monotonic: Callable[[], float], *, sticky: bool = False, buckets: int = FAILURE_BUCKETS) -> None:
        self._monotonic = monotonic
        self._sticky = sticky
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}
        self._key = secrets.token_bytes(16)
        self._slots: list[dict[str, Any] | None] = [None] * max(1, int(buckets))

    def _index(self, key: str) -> int:
        digest = hashlib.blake2b(str(key).encode("utf-8", "replace"), key=self._key, digest_size=8).digest()
        return int.from_bytes(digest, "big") % len(self._slots)

    def new_visit(self, key: str) -> bool:
        """True when ``key`` (a token) has not been heard from for 30 minutes: its next request starts a visit.  Records that it was heard from."""
        now = self._monotonic()
        with self._lock:
            last = self._seen.get(key)
            if len(self._seen) >= MAX_TRACKED and key not in self._seen:
                self._seen = {k: v for k, v in self._seen.items() if now - v < SIGN_IN_IDLE_SECONDS}
                if len(self._seen) >= MAX_TRACKED:
                    return False   # a flood of distinct tokens is not recorded visit by visit
            self._seen[key] = now
            return last is None or now - last >= SIGN_IN_IDLE_SECONDS

    def waiting_seconds(self, address: str) -> int:
        """Seconds this address (or name) still has to wait before its next sign-in attempt, or 0."""
        now = self._monotonic()
        with self._lock:
            entry = self._slots[self._index(address)]
            if entry is None or now >= entry["until"]:
                return 0
            entry["refused"] += 1
            return max(1, int(entry["until"] - now + 0.999))

    def succeeded(self, key: str) -> None:
        """A correct check for ``key``: forget its failures, so the next typo starts a fresh count.  Only when the latest failure in its bucket was this same key; a bucket
        another key failed in last is left as it is (shared buckets may only be stricter, never looser).  Never called during a wait."""
        with self._lock:
            index = self._index(key)
            entry = self._slots[index]
            if entry is not None and entry["label"] == key[:160]:
                self._slots[index] = None

    @staticmethod
    def _fresh(now: float) -> dict[str, Any]:
        return {"count": 0, "waits": 0, "until": 0.0, "last": now, "refused": 0, "announced": False, "label": "", "keys": {}}

    def failed(self, address: str, *, key: str | None = None) -> dict[str, Any]:
        """Count one failed attempt.  The fifth within ten minutes starts a wait; each failure made after a wait ended makes the next wait longer.
        ``key`` identifies the wrong credential (a short digest, never the credential): the same one again within a minute is the same attempt
        (a page sends several requests at once) and is not counted again (F-058).

        Returns ``{"failures", "wait_seconds", "first_wait"}``; ``first_wait`` is true exactly once per streak so it is recorded as one line."""
        now = self._monotonic()
        with self._lock:
            index = self._index(address)
            entry = self._slots[index]
            if entry is None:
                entry = self._slots[index] = self._fresh(now)
            elif now - entry["last"] >= FAILURE_WINDOW_SECONDS:
                if self._sticky:
                    quiet = int((now - entry["last"]) // FAILURE_WINDOW_SECONDS)
                    entry.update(count=0, waits=max(0, entry["waits"] - quiet), until=0.0, refused=0, announced=False, keys={})
                else:
                    entry = self._slots[index] = self._fresh(now)
            entry["label"] = address[:160]   # (the name shown on Status is the latest one that failed here)
            entry["last"] = now
            if key is not None:
                seen = entry["keys"]
                if key in seen and now - seen[key] < SAME_ATTEMPT_SECONDS:
                    seen[key] = now
                    return {"failures": entry["count"], "wait_seconds": 0, "first_wait": False}
                if len(seen) >= 64:
                    seen.clear()
                seen[key] = now
            entry["count"] += 1
            wait = 0
            first = False
            if (entry["count"] >= FAILURES_BEFORE_WAIT or (self._sticky and entry["waits"] > 0)) and now >= entry["until"]:
                wait = WAIT_STEPS[min(entry["waits"], len(WAIT_STEPS) - 1)]
                entry["waits"] = min(entry["waits"] + 1, len(WAIT_STEPS))
                entry["until"] = now + wait
                first = not entry["announced"]
                entry["announced"] = True
            return {"failures": entry["count"], "wait_seconds": wait, "first_wait": first}

    def warnings(self) -> list[dict[str, Any]]:
        """The addresses that keep failing (five or more attempts within ten minutes), for the Status page."""
        now = self._monotonic()
        with self._lock:
            return sorted(({"address": entry["label"], "failures": entry["count"], "refused_while_waiting": entry["refused"],
                            "waiting_seconds": max(0, int(entry["until"] - now)), "seen_seconds_ago": int(now - entry["last"])}
                           for entry in self._slots if entry is not None and entry["count"] >= FAILURES_BEFORE_WAIT and now - entry["last"] < FAILURE_WINDOW_SECONDS),
                          key=lambda item: (-item["failures"], item["address"]))

    def wait_words(self, seconds: int) -> str:
        return f"{seconds} second{'s' if seconds != 1 else ''}" if seconds < 120 else f"{(seconds + 59) // 60} minutes"


ACCOUNT_WINDOW_SECONDS = 120      # an account's wait for every address holds only while ...
ACCOUNT_WINDOW_FAILURES = 3       # ... this many attempts for the name failed within the last two minutes, from any addresses
ACCOUNT_WINDOW_EVENTS = 32        # the failures each bucket remembers (fixed, so memory is fixed)


class AccountWindow:
    """The account-wide part of the password wait: three bad attempts for an account every two minutes, from any addresses.  Every address, the ones that failed included,
    waits for the account while three or more attempts for the name failed within the last two minutes, and only for as long as that holds, so rotating addresses never
    buys more guesses; one or two wrong passwords never delay anyone else.  An address that failed for an account also keeps its own growing wait (a ``SignInTracker``
    keyed by the name and that address), and the longer of the two applies.

    Like ``SignInTracker`` the failures live in a fixed array of buckets indexed by a keyed hash, so memory is fixed and a flood of names cannot hide a streak: two names that
    share a bucket only make the wait stricter.  The addresses are kept as short keyed digests, never as text."""

    def __init__(self, monotonic: Callable[[], float], *, buckets: int = FAILURE_BUCKETS) -> None:
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._key = secrets.token_bytes(16)
        self._slots: list[list[tuple[float, bytes, str]] | None] = [None] * max(1, int(buckets))

    def _digest(self, text: str) -> bytes:
        return hashlib.blake2b(str(text).encode("utf-8", "replace"), key=self._key, digest_size=8).digest()

    def _recent(self, name: str, now: float) -> tuple[int, list[tuple[float, bytes, str]]]:
        index = int.from_bytes(self._digest("name:" + name), "big") % len(self._slots)
        return index, [event for event in (self._slots[index] or []) if now - event[0] < ACCOUNT_WINDOW_SECONDS]

    @staticmethod
    def _left(events: list[tuple[float, bytes, str]], now: float) -> int:
        if len(events) < ACCOUNT_WINDOW_FAILURES:
            return 0
        return max(1, int(events[-ACCOUNT_WINDOW_FAILURES][0] + ACCOUNT_WINDOW_SECONDS - now + 0.999))

    def failed(self, name: str, address: str, *, key: str | None = None) -> dict[str, Any]:
        """Count one failed attempt for ``name`` from ``address``.  The same wrong credential again within a minute is the same attempt.  Returns
        ``{"failures", "wait_seconds", "first_wait"}``; ``first_wait`` is true when this failure starts the account-wide wait."""
        now = self._monotonic()
        with self._lock:
            index, events = self._recent(name, now)
            if key is not None and any(event[2] == key and now - event[0] < SAME_ATTEMPT_SECONDS for event in events):
                return {"failures": len(events), "wait_seconds": 0, "first_wait": False}
            before = len(events) >= ACCOUNT_WINDOW_FAILURES
            events.append((now, self._digest(address), key or ""))
            events = events[-ACCOUNT_WINDOW_EVENTS:]
            self._slots[index] = events
            wait = self._left(events, now)
            return {"failures": len(events), "wait_seconds": wait, "first_wait": bool(wait) and not before}

    def waiting_seconds(self, name: str, address: str) -> int:
        """Seconds any address waits for the account ``name`` because three or more attempts for it failed within the last two minutes, or 0.  The same for every address,
        ``address`` included when it failed itself (its own growing wait is kept apart and the caller applies the longer)."""
        del address     # every address waits alike: the rule is per account
        now = self._monotonic()
        with self._lock:
            _index, events = self._recent(name, now)
            return self._left(events, now)


def describe_unattached(devices: Mapping[str, Any] | list[str]) -> str:
    names = list(devices)
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
