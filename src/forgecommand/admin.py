"""The admin page's engine (Stage 17a.2, D-028 and its 2026-10-10 addendum): admin sessions, admin changes with a preview, and the emergency local admin.

What lives here

* ``AdminSessions``: an admin session is held in memory and bound to the exact device token that started it.  It ends when the person ends it, after
  15 minutes without an admin request, when the token is revoked or restricted to reading, when the account is disabled, demoted or removed, and when the
  controller restarts (nothing is stored, so a restart fails closed).  Starting, ending and expiring are audited with the reason.
* ``AdminService``: the people, devices, sharing and sign-in views, and every admin change.  Each change has a *preview* (what will change, before and
  after, and what it will cost) and a *digest* of the state the preview was computed from; the intent pipeline refuses a change whose digest is stale.
  The rules that protect the system from locking itself out (the last administrator, the last full device) are enforced here, on the server.
* ``EmergencyAdmin``: the local administrator of last resort.  Its long generated passphrase is shown once; only a salted scrypt hash is stored.  It can
  sign in only from a browser on the workstation (the listener decides that), every use is audited and raises a red notice on Status until an
  administrator acknowledges it, and a used passphrase is spent until a new one is set.

Nothing here writes a token, a passphrase or a session secret to the database, an audit row, a log or an outcome record; the only place a new token or
passphrase leaves this module is the single return value of the call that created it.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import shlex
import threading
from dataclasses import dataclass
from functools import partial
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__, time_words
from . import accounts as acc
from . import qr
from . import timeline
from .cloud_access import CloudAccess
from .credentials import Credentials, CredentialError, SESSION_ID, SESSION_TOKEN_PREFIX, SETUP_CODE_HOURS, setup_link
from .adapter_builtins import HOSTED_KIND
from .admin_errors import AdminError, AdminInvalid
from .admin_machines import AdminMachineSections
from .admin_add_roles import INTENTS as ADD_ROLES_INTENTS, AdminAddRolesSections, refusal as add_roles_refusal
from .admin_repo_add import AdminRepoAddSections
from .admin_agent_setup import AdminAgentSetupSections
from .admin_maintenance import AdminMaintenanceSections
from .admin_network import AdminNetworkSections
from .admin_pictures import PICTURES_INTENT, AdminPicturesSections, refusal as pictures_refusal
from .admin_settings import AdminSettingsSections
from .admin_telemetry import AdminTelemetrySections
from .admin_policies import NEW_SECTION_INTENTS, AdminPolicySections
from .errors import ConductorError
from . import oidc as oidc_module
from .oidc import CONFIG_FIELDS as OIDC_FIELDS, OidcError, OidcService
from . import connections as connections_module
from .key_service import ADMIN_ENTRY_ON, KeyService, KeyUsersUnknown
from .key_store import StoredKeyError, checked_hosts, checked_name
from .settings_store import (CONNECTIONS, DEFAULTS, PROJECT_CACHE_CAP, value_words, LOCK, MODELS_CONNECTIONS, NEW_PROJECTS_DEFAULT, OUTDATED, SIGN_IN_OIDC, UNATTENDED_RENEWAL, SettingsError, SettingsStore, lock_removal_message,
                             parse_value)

POLICY = "admin-1"
_CACHE_KEYS = (PROJECT_CACHE_CAP,)      # PX-11 W3: the global worker setting the Admin page can change
_CLOUD_KEYS = (CONNECTIONS, LOCK, NEW_PROJECTS_DEFAULT)      # the small settings an admin cloud change can move; facts and results never carry the whole stored document
KEY_INTENTS = frozenset({"admin.keys.add", "admin.keys.rotate", "admin.keys.remove"})
EXECUTABLE_WORDS = ("The program a model connection runs can be set only at the workstation command line (forgecommand models add or change, with --executable), never from this page, "
                    "because it decides what the controller starts. Nothing was changed.")
_EXAMPLE_OIDC = {"issuer": "https://id.example.test", "client_id": "forgecommand", "client_secret_source": "systemd:forgecommand-oidc-secret", "admin_groups": ["forgecommand-admins"]}   # (a stand-in for checking fields on their own)
SESSION_IDLE_SECONDS = 15 * 60
LINK_KEY = "emergency_link"             # controller_metadata: the outstanding one-time link (digest, times, issuer; never the secret)
LINK_USED_KEY = "emergency_link_used"   # controller_metadata: present from a link's use until an administrator acknowledges it
LINK_MIN_MINUTES, LINK_MAX_MINUTES, LINK_DEFAULT_MINUTES = 1, 30, 10
LINK_SHAPE = re.compile(r"[A-Za-z0-9_-]{32,128}")
LINK_REFUSED_WORDS = ("That emergency link is not valid: it was used, replaced or expired. Ask someone who can run commands in the controller's container to issue a new one "
                      "with `forgecommand admin emergency link`.")
EMERGENCY_SESSION_LIMIT_SECONDS = 60 * 60   # an emergency session ends after an hour however busy it is
MAX_SESSIONS = 64
TOKEN_PRESETS = {"read-only": "dashboard-read", "full": "dashboard-actions"}
DEFAULT_TOKEN_DAYS = 90
MIN_TOKEN_DAYS, MAX_TOKEN_DAYS = 1, 366
MAX_ORIGIN_LENGTH = 100   # keeps the sign-in link (origin + "/#token=" + the token) inside the largest QR code
EMERGENCY_ACTOR = acc.EMERGENCY_ACTOR   # one source: accounts.FIXED_IDENTITY_ACTORS lists it
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
PASSPHRASE_BYTES = 20     # 160 bits
SIGN_IN_EVENTS = ("SIGN_IN", "AUTHENTICATION_FAILED", "PASSWORD_SIGN_IN_FAILED", "SIGN_IN_REPEATED_FAILURES", "EMERGENCY_ADMIN_USED", "EMERGENCY_ADMIN_SIGN_IN_FAILED")

_ACCOUNT_ID = re.compile(r"^ac-[0-9a-f]{16}$")
_TOKEN_ID = re.compile(r"^[0-9a-f]{16}$")
_DEVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_ORIGIN = re.compile(r"^https?://(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$")
_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


class PassphraseRejected(AdminError):
    """The emergency passphrase was wrong.  The caller counts it as a failed sign-in."""


class EmergencyLinkRejected(AdminError):
    """The emergency link was not valid (unknown, used, expired or replaced: one answer for all).  The caller counts it as a failed attempt."""


class EmergencyUnavailable(AdminError):
    """There is no emergency administrator to sign in as (not set up, or already used and not yet replaced)."""


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _loads(value: Any) -> dict[str, Any] | None:
    try:
        found = json.loads(value)
    except (TypeError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def _link_used_at(value: Any) -> str | None:
    found = _loads(value)
    return None if found is None else found.get("used_at")


def _parse(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value)).astimezone(UTC)
    except (TypeError, ValueError):
        return None


def _words_for_scopes(scopes: list[str] | tuple[str, ...]) -> str:
    return "read only" if not (set(scopes) - {"read", "hub:read"}) else "full (it can also act: approve, cancel, submit work and use the safety bar)"


def _hash(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * r * n + (1 << 20))


def normalise_passphrase(value: Any) -> str:
    """The passphrase as it was generated: letters and digits only, upper case (a person may type it with spaces or dashes in any case)."""
    return re.sub(r"[^A-Za-z0-9]", "", str(value or "")).upper()


def new_passphrase() -> str:
    """A fresh passphrase of 160 bits, as eight groups of four letters and digits, for example ``ABCD-EFGH-...`` (RFC 4648 base32)."""
    text = base64.b32encode(secrets.token_bytes(PASSPHRASE_BYTES)).decode("ascii")
    return "-".join(text[index:index + 4] for index in range(0, len(text), 4))


# ===================================================================================================== admin sessions
class AdminSessions:
    """Admin sessions bound to device tokens, in memory only.  ``validity`` says whether a session's token and account may still hold one."""

    def __init__(self, db: Any, monotonic: Callable[[], float], clock: Callable[[], datetime], *, validity: Callable[[str], str | None]) -> None:
        self.db = db
        self._monotonic = monotonic
        self._clock = clock
        self._validity = validity
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}

    # ---- audit
    def _audit(self, event_type: str, reason: str, session: Mapping[str, Any], **details: Any) -> None:
        try:
            with self.db.transaction() as connection:
                self.db.audit(connection, actor=str(session["device"]), event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=POLICY,
                              details={"account_id": session.get("account_id"), "account_name": session.get("account_name"), "device": session["device"],
                                       "token_id": session["token_id"], **details}, correlation={"outcome_class": "SUCCEEDED"})
        except Exception:  # noqa: BLE001 - the record of a session ending must never keep it open
            return

    # ---- lifecycle
    def start(self, *, token_id: str, device: str, account: Mapping[str, Any]) -> dict[str, Any]:
        now = self._monotonic()
        with self._lock:
            expired = self._drop_expired_locked(now)
        for gone in expired:   # idle sessions that nobody asked about are ended (and audited) here at the latest
            self._audit("ADMIN_SESSION_ENDED", "an admin session ended: it was idle for 15 minutes", gone, ended_because="idle for 15 minutes")
        with self._lock:
            if len(self._sessions) >= MAX_SESSIONS and token_id not in self._sessions:
                raise AdminError("Too many admin sessions are open at once. Ask an administrator to end one, or wait a few minutes. Nothing was started.")
            existing = self._sessions.get(token_id)
            session = {"token_id": token_id, "device": device, "account_id": account["account_id"], "account_name": account["name"],
                       "started_at": _iso(self._clock()), "last": now}
            self._sessions[token_id] = session
        if existing is None:
            self._audit("ADMIN_SESSION_STARTED", "an admin session was started", session, idle_limit_seconds=SESSION_IDLE_SECONDS)
        return self.describe(session)

    def end(self, token_id: str, reason: str) -> bool:
        with self._lock:
            session = self._sessions.pop(token_id, None)
        if session is None:
            return False
        self._audit("ADMIN_SESSION_ENDED", f"an admin session ended: {reason}", session, ended_because=reason)
        return True

    def _drop_expired_locked(self, now: float) -> list[dict[str, Any]]:
        expired = [session for session in self._sessions.values() if now - session["last"] >= SESSION_IDLE_SECONDS]
        for session in expired:
            self._sessions.pop(session["token_id"], None)
        return expired

    def get(self, token_id: str | None) -> dict[str, Any] | None:
        """The live session of this token, or ``None``.  An idle one is ended (and audited) here; it is not touched."""
        if not token_id:
            return None
        now = self._monotonic()
        with self._lock:
            session = self._sessions.get(token_id)
            idle = session is not None and now - session["last"] >= SESSION_IDLE_SECONDS
            if idle:
                self._sessions.pop(token_id, None)
        if idle and session is not None:
            self._audit("ADMIN_SESSION_ENDED", "an admin session ended: it was idle for 15 minutes", session, ended_because="idle for 15 minutes")
            return None
        return session

    def peek(self, token_id: str | None) -> bool:
        """Is there a live session for this token?  Pure: it neither ends an idle one nor writes an audit row (safe inside a transaction)."""
        if not token_id:
            return False
        with self._lock:
            session = self._sessions.get(token_id)
            return session is not None and self._monotonic() - session["last"] < SESSION_IDLE_SECONDS

    def touch(self, token_id: str) -> None:
        with self._lock:
            session = self._sessions.get(token_id)
            if session is not None:
                session["last"] = self._monotonic()

    def describe(self, session: Mapping[str, Any] | None) -> dict[str, Any] | None:
        if session is None:
            return None
        left = max(0, int(SESSION_IDLE_SECONDS - (self._monotonic() - session["last"])))
        return {"active": True, "started_at": session["started_at"], "idle_seconds_left": left, "idle_limit_seconds": SESSION_IDLE_SECONDS, "account": session["account_name"]}

    def revalidate_all(self) -> int:
        """End every session whose token or account no longer qualifies, or that has been idle too long.  Returns how many ended."""
        ended = 0
        with self._lock:
            snapshot = list(self._sessions.values())
        for session in snapshot:
            if self.get(session["token_id"]) is None:
                ended += 1
                continue
            why = self._validity(str(session["token_id"]))
            if why is not None:
                ended += 1 if self.end(str(session["token_id"]), why) else 0
        return ended

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)


# ===================================================================================================== the emergency admin
class EmergencyAdmin:
    """The emergency local administrator: set up, rotated and acknowledged from the workstation command line; signed in from the loopback address only."""

    def __init__(self, db: Any, *, clock: Callable[[], datetime], monotonic: Callable[[], float], scrypt_n: int = SCRYPT_N) -> None:
        self.db = db
        self._clock = clock
        self._monotonic = monotonic
        self._n = scrypt_n
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}   # sha256(session secret) -> {last request, start (monotonic), the passphrase it was opened with}

    # ---- reads
    def row(self) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM emergency_admin WHERE slot=1")
        return dict(rows[0]) if rows else None

    def status(self) -> dict[str, Any]:
        """Facts only (no hash, no salt): whether it is set up, whether it is spent, when it was last used and whether a use awaits acknowledgement."""
        row = self.row()
        link = self.link_state()
        used = self._link_used()
        extra = {"link_outstanding": link is not None, "link_expires_at": None if link is None else link["expires_at"], "link_last_used_at": None if used is None else used["used_at"]}
        if row is None:
            return {"set_up": False, "state": None, "spent": False, "created_at": None, "rotated_at": None, "last_used_at": None, "waiting_for_acknowledgement": used is not None, **extra}
        return {"set_up": True, "state": row["state"], "spent": row["state"] == "spent", "created_at": row["created_at"], "rotated_at": row["rotated_at"],
                "last_used_at": row["last_used_at"], "waiting_for_acknowledgement": bool(row["used_unacknowledged"]) or used is not None,
                "acknowledged_at": row["acknowledged_at"], **extra}

    # ---- the workstation command line
    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, **details: Any) -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=POLICY, details=details,
                      correlation={"outcome_class": "SUCCEEDED"})

    def initialize(self, *, actor: str) -> dict[str, Any]:
        """Set the emergency admin up.  Refused when one exists.  The passphrase is returned once and never stored."""
        if self.row() is not None:
            raise AdminError("An emergency administrator is already set up, so nothing was changed. To replace its passphrase, run `forgecommand admin emergency rotate`.")
        passphrase = new_passphrase()
        salt = secrets.token_bytes(16)
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            if connection.execute("SELECT 1 FROM emergency_admin WHERE slot=1").fetchone() is not None:
                raise AdminError("An emergency administrator is already set up, so nothing was changed. To replace its passphrase, run `forgecommand admin emergency rotate`.")
            connection.execute(
                "INSERT INTO emergency_admin(slot,state,hash_hex,salt_hex,scrypt_n,scrypt_r,scrypt_p,created_at,created_by,used_unacknowledged) VALUES(1,'ready',?,?,?,?,?,?,?,0)",
                (_hash(normalise_passphrase(passphrase), salt, self._n, SCRYPT_R, SCRYPT_P).hex(), salt.hex(), self._n, SCRYPT_R, SCRYPT_P, now, actor))
            self._audit(connection, actor, "EMERGENCY_ADMIN_INITIALIZED", "the emergency administrator was set up", created_at=now)
        return {"passphrase": passphrase, "created_at": now}

    def rotate(self, *, actor: str) -> dict[str, Any]:
        """Replace the passphrase (shown once).  The emergency admin is ready again; a use still waiting for acknowledgement stays waiting, and a session opened with the old passphrase ends at its next request."""
        if self.row() is None:
            raise AdminError("No emergency administrator is set up yet, so there is nothing to rotate. Set it up with `forgecommand admin emergency init`.")
        passphrase = new_passphrase()
        salt = secrets.token_bytes(16)
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            connection.execute("UPDATE emergency_admin SET state='ready',hash_hex=?,salt_hex=?,scrypt_n=?,scrypt_r=?,scrypt_p=?,rotated_at=? WHERE slot=1",
                               (_hash(normalise_passphrase(passphrase), salt, self._n, SCRYPT_R, SCRYPT_P).hex(), salt.hex(), self._n, SCRYPT_R, SCRYPT_P, now))
            self._audit(connection, actor, "EMERGENCY_ADMIN_ROTATED", "the emergency administrator's passphrase was replaced", rotated_at=now)
        return {"passphrase": passphrase, "rotated_at": now}   # a session opened with the old passphrase ends at its next request, in whichever process it is held

    def acknowledge(self, *, actor: str) -> dict[str, Any]:
        """An administrator confirms they know about the last use (of the passphrase or of an emergency link); the red notice on Status goes away."""
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            row = connection.execute("SELECT state,used_unacknowledged,last_used_at FROM emergency_admin WHERE slot=1").fetchone()
            used = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (LINK_USED_KEY,)).fetchone()
            if row is None and used is None and connection.execute("SELECT 1 FROM audit_events WHERE event_type='EMERGENCY_LINK_USED' LIMIT 1").fetchone() is not None:
                return {"acknowledged": False, "last_used_at": None, "unchanged": True}      # (a link was used before and its use is already acknowledged)
            if row is None and used is None:
                raise AdminError("No emergency administrator is set up, so there is nothing to acknowledge.")
            passphrase_waiting = row is not None and bool(row["used_unacknowledged"])
            if not passphrase_waiting and used is None:
                return {"acknowledged": False, "last_used_at": row["last_used_at"] if row is not None else None, "unchanged": True}
            last_used = row["last_used_at"] if row is not None else None
            if passphrase_waiting:
                connection.execute("UPDATE emergency_admin SET used_unacknowledged=0,acknowledged_at=?,acknowledged_by=? WHERE slot=1", (now, actor))
            if used is not None:
                connection.execute("DELETE FROM controller_metadata WHERE key=?", (LINK_USED_KEY,))
                last_used = last_used or _link_used_at(used["value"])
            self._audit(connection, actor, "EMERGENCY_ADMIN_ACKNOWLEDGED", "a use of the emergency administrator was acknowledged", last_used_at=last_used)
        return {"acknowledged": True, "last_used_at": last_used, "unchanged": False}

    # ---- the one-time emergency sign-in link (FC-EMERGENCY-EXEC): issued only from the command line inside the controller's environment, redeemed through a listener
    def link_state(self) -> dict[str, Any] | None:
        """The outstanding link's facts (when it was issued and when it expires; never its secret or digest), or ``None`` when there is none or it has expired."""
        rows = self.db.query("SELECT value FROM controller_metadata WHERE key=?", (LINK_KEY,))
        if not rows:
            return None
        record = _loads(rows[0]["value"])
        if record is None or str(record.get("expires_at") or "") <= _iso(self._clock()):
            return None
        return {"issued_at": record.get("issued_at"), "expires_at": record["expires_at"], "issued_by": record.get("issued_by")}

    def _link_used(self) -> dict[str, Any] | None:
        rows = self.db.query("SELECT value FROM controller_metadata WHERE key=?", (LINK_USED_KEY,))
        return None if not rows else {"used_at": _link_used_at(rows[0]["value"])}

    def issue_link(self, *, actor: str, minutes: int = LINK_DEFAULT_MINUTES, origin_host: str | None = None) -> dict[str, Any]:
        """Make a new one-time link secret (returned once; only its SHA-256 digest is stored).  It replaces an unredeemed one.  The passphrase is not touched."""
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not LINK_MIN_MINUTES <= minutes <= LINK_MAX_MINUTES:
            raise AdminError(f"The link can work for {LINK_MIN_MINUTES} to {LINK_MAX_MINUTES} minutes, so nothing was changed.")
        secret = secrets.token_urlsafe(32)
        issued = self._clock()
        expires = _iso(issued + timedelta(minutes=minutes))
        record = {"digest": hashlib.sha256(secret.encode()).hexdigest(), "issued_at": _iso(issued), "expires_at": expires, "issued_by": actor}
        with self.db.transaction() as connection:
            replaced = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (LINK_KEY,)).fetchone() is not None
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                               (LINK_KEY, json.dumps(record, sort_keys=True), record["issued_at"]))
            self._audit(connection, actor, "EMERGENCY_LINK_ISSUED", "a one-time emergency sign-in link was issued at the command line",
                        expires_at=expires, origin_host=(origin_host or None), replaced_unused_link=replaced)
        return {"secret": secret, "issued_at": record["issued_at"], "expires_at": expires, "replaced": replaced}

    def redeem_link(self, link: Any, *, address: str) -> dict[str, Any]:
        """Spend a link and open the one emergency session.  Unknown, used, expired and replaced links are refused with the same words."""
        refused = EmergencyLinkRejected(LINK_REFUSED_WORDS)
        if not isinstance(link, str) or not LINK_SHAPE.fullmatch(link):
            raise refused
        digest = hashlib.sha256(link.encode()).hexdigest()
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            found = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (LINK_KEY,)).fetchone()
            record = None if found is None else _loads(found["value"])
            if record is None or not hmac.compare_digest(str(record.get("digest")), digest) or str(record.get("expires_at") or "") <= now:
                raise refused
            if connection.execute("DELETE FROM controller_metadata WHERE key=? AND value=?", (LINK_KEY, found["value"])).rowcount != 1:
                raise refused
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                               (LINK_USED_KEY, json.dumps({"used_at": now}), now))
            self.db.audit(connection, actor=EMERGENCY_ACTOR, event_type="EMERGENCY_LINK_USED", reason="the emergency administrator signed in with a one-time link",
                          controller_version=__version__, policy_version=POLICY, details={"address": str(address)[:100], "method": "emergency link"}, correlation={"outcome_class": "SUCCEEDED"})
        secret = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions.clear()   # one emergency session at a time
            self._sessions[hashlib.sha256(secret.encode()).hexdigest()] = {"last": self._monotonic(), "started": self._monotonic(), "mark": self._mark_of("link")}
        return {"session": secret, "idle_seconds": SESSION_IDLE_SECONDS, "used_at": now}

    # ---- signing in (the loopback listener checks that the request comes from the workstation before it calls this)
    def sign_in(self, passphrase: Any, *, address: str) -> dict[str, Any]:
        """Check the passphrase.  On success the emergency admin is *spent* at once (the next sign-in needs a new passphrase) and a session secret is returned.

        Every refusal says the same thing about a wrong passphrase, so the answer never tells an attacker how close it was."""
        wrong = PassphraseRejected("That passphrase was not accepted. Check it against the copy you stored offline; letters and digits only, capitals or not, dashes optional.")
        row = self.row()
        if row is None:
            raise EmergencyUnavailable("No emergency administrator is set up on this workstation. It is set up from the command line: forgecommand admin emergency init")
        if row["state"] != "ready":
            raise EmergencyUnavailable("The emergency passphrase was already used, so it is spent. On the workstation command line, run `forgecommand admin emergency rotate` to set a new one.")
        candidate = normalise_passphrase(passphrase)
        if len(candidate) < 16 or len(candidate) > 128:
            raise wrong
        expected = bytes.fromhex(row["hash_hex"])
        actual = _hash(candidate, bytes.fromhex(row["salt_hex"]), int(row["scrypt_n"]), int(row["scrypt_r"]), int(row["scrypt_p"]))
        if not hmac.compare_digest(expected, actual):
            raise wrong
        now = _iso(self._clock())
        with self.db.transaction() as connection:
            changed = connection.execute("UPDATE emergency_admin SET state='spent',last_used_at=?,used_unacknowledged=1,acknowledged_at=NULL,acknowledged_by=NULL WHERE slot=1 AND state='ready' AND hash_hex=?",
                                         (now, row["hash_hex"])).rowcount
            if changed != 1:
                raise EmergencyUnavailable("The emergency passphrase was just used, so it is spent. On the workstation command line, run `forgecommand admin emergency rotate` to set a new one.")
            self.db.audit(connection, actor=EMERGENCY_ACTOR, event_type="EMERGENCY_ADMIN_USED", reason="the emergency administrator signed in at the workstation",
                          controller_version=__version__, policy_version=POLICY, details={"address": str(address)[:100], "method": "emergency admin", "device": "the workstation"},
                          correlation={"outcome_class": "SUCCEEDED"})
        secret = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions.clear()   # one emergency session at a time
            self._sessions[hashlib.sha256(secret.encode()).hexdigest()] = {"last": self._monotonic(), "started": self._monotonic(), "mark": (str(row["hash_hex"]), row["rotated_at"])}
        return {"session": secret, "idle_seconds": SESSION_IDLE_SECONDS, "used_at": now}

    @staticmethod
    def key_of(secret: Any) -> str | None:
        """The key a session secret is held under (its SHA-256); ``None`` when it cannot be a secret we issued."""
        if not isinstance(secret, str) or not 16 <= len(secret) <= 128:
            return None
        return hashlib.sha256(secret.encode()).hexdigest()

    def _mark_of(self, kind: str) -> tuple[str, str | None] | None:
        """What identifies the secret a session was opened with.  A passphrase session: the passphrase's hash and when it was last replaced.  A link session: the word "link" and when
        the passphrase was last replaced, so replacing the passphrase ends it too (a new link neither extends it nor ends it).  Read fresh, so a replacement made by another process counts."""
        row = self.row()
        if kind == "link":
            return ("link", None if row is None else row["rotated_at"])
        return None if row is None else (str(row["hash_hex"]), row["rotated_at"])

    def _mark(self, session: dict[str, Any] | None = None) -> tuple[str, str | None] | None:
        return self._mark_of("link" if session is not None and session["mark"] and session["mark"][0] == "link" else "passphrase")

    def _valid(self, key: str, *, touch: bool) -> bool:
        """Is the session under this key still live?  It ends (and is audited) when idle for 15 minutes, after 60 minutes in all, or once the passphrase it was
        opened with has been replaced by anyone, in any process: a session never outlives the secret that opened it."""
        now = self._monotonic()
        with self._lock:
            session = self._sessions.get(key)
        if session is None:
            return False
        why = None
        if now - session["last"] >= SESSION_IDLE_SECONDS:
            why = "idle for 15 minutes"
        elif now - session["started"] >= EMERGENCY_SESSION_LIMIT_SECONDS:
            why = "reached the 60-minute limit"
        elif self._mark(session) != session["mark"]:
            why = "the passphrase was replaced"
        if why is not None:
            with self._lock:
                gone = self._sessions.pop(key, None) is not None
            if gone:
                self._ended(why)
            return False
        if touch:
            with self._lock:
                if key in self._sessions:
                    self._sessions[key]["last"] = now
        return True

    def live_key(self, secret: Any) -> str | None:
        """The key of this session secret when it is live (and touch it); anything else is ``None``."""
        key = self.key_of(secret)
        return key if key is not None and self._valid(key, touch=True) else None

    def touch_key(self, key: str) -> bool:
        """Is the session under this key still live?  (Touches it.)"""
        return self._valid(key, touch=True)

    def seconds_left(self, key: str) -> int:
        with self._lock:
            session = self._sessions.get(key)
        if session is None:
            return 0
        now = self._monotonic()
        return max(0, int(min(SESSION_IDLE_SECONDS - (now - session["last"]), EMERGENCY_SESSION_LIMIT_SECONDS - (now - session["started"]))))

    def end_key(self, key: str) -> bool:
        with self._lock:
            had = self._sessions.pop(key, None) is not None
        if had:
            self._ended("ended by the person")
        return had

    def sweep(self) -> int:
        """End (and audit) every emergency session that is idle, past its hour or opened with a replaced passphrase.  Returns how many ended."""
        with self._lock:
            keys = list(self._sessions)
        return sum(1 for key in keys if not self._valid(key, touch=False))

    def end_all(self, why: str) -> None:
        with self._lock:
            had = bool(self._sessions)
            self._sessions.clear()
        if had:
            self._ended(why)

    def _ended(self, why: str) -> None:
        try:
            with self.db.transaction() as connection:
                self.db.audit(connection, actor=EMERGENCY_ACTOR, event_type="ADMIN_SESSION_ENDED", reason=f"the emergency admin session ended: {why}"[:300], controller_version=__version__,
                              policy_version=POLICY, details={"device": "the workstation", "account_name": None, "ended_because": why, "emergency": True}, correlation={"outcome_class": "SUCCEEDED"})
        except Exception:  # noqa: BLE001
            return


# ===================================================================================================== the admin service
@dataclass(frozen=True)
class AdminIntent:
    """One admin change: how to check it, what state it depends on, how to describe it before, and how to do it."""
    name: str
    validate: Callable[[str, dict[str, Any]], None]
    facts: Callable[[str, dict[str, Any]], dict[str, Any]]
    preview: Callable[[str, dict[str, Any], Any], dict[str, Any]]
    execute: Callable[[Any, str, dict[str, Any]], dict[str, Any]]
    prepare: Callable[[Any, str, dict[str, Any]], None] | None = None   # slow work with no state of its own (a network test), done before the execution lock is taken; execute uses its result


def _preview(title: str, changes: list[str], *, warnings: list[str] | None = None, blocked: str | None = None, ends_session: bool = False, confirm: str = "Confirm") -> dict[str, Any]:
    return {"title": title, "changes": changes, "warnings": list(warnings or []), "blocked": blocked, "ends_your_session": ends_session, "confirm_label": confirm}


class AdminService(AdminPolicySections, AdminMachineSections, AdminTelemetrySections, AdminSettingsSections, AdminNetworkSections, AdminMaintenanceSections, AdminAgentSetupSections, AdminRepoAddSections,
                   AdminAddRolesSections, AdminPicturesSections):
    """The people, devices, sharing and sign-in views of the admin page, and every change an administrator can make there."""

    def __init__(self, db: Any, *, clock: Callable[[], datetime], accounts: acc.Accounts, tokens: Any, sessions: AdminSessions, emergency: EmergencyAdmin,
                 projects: Callable[[], list[str]], allowed_origins: Callable[[], list[str]] = lambda: [], cloud: CloudAccess | None = None,
                 credentials: Credentials | None = None, oidc: OidcService | None = None, keys: KeyService | None = None,
                 start_line_origins: Callable[[], list[str]] = lambda: []) -> None:
        self._allowed_origins = allowed_origins
        self._start_line_origins = start_line_origins      # issues row 151: the dashboard addresses card lists them and its Remove dialog names them
        self.credentials = credentials or Credentials(db, clock=clock)   # Stage 17a.4: passwords, setup codes, sessions and authenticators
        self.cloud = cloud or CloudAccess(db, clock=clock)   # Stage 17a.3: the stored settings and which repositories may use cloud connections
        self.settings: SettingsStore = self.cloud.settings
        self.oidc = oidc or OidcService(db, settings=self.settings, credentials=self.credentials, clock=clock)   # Stage 17a.5: optional sign-in with an identity provider
        self.keys = keys or KeyService(db, clock=clock, credentials=self.credentials)   # Stage 17b.2: stored API keys (the Admin page may enter or rotate one when the workstation allows it)
        self.db = db
        self._clock = clock
        self._prepared = threading.local()       # the result of the slow work done before the lock (see AdminIntent.prepare), for the execute step of the same request
        self.accounts = accounts
        self.tokens = tokens
        self.sessions = sessions
        self.emergency = emergency
        self._projects = projects
        self.intents: dict[str, AdminIntent] = {}
        for item in (
            AdminIntent("admin.account.create", self._v_create, self._f_create, self._p_create, self._x_create),
            AdminIntent("admin.account.rename", self._v_rename, self._f_account, self._p_rename, self._x_rename),
            AdminIntent("admin.account.set_role", self._v_role, self._f_account, self._p_role, self._x_role),
            AdminIntent("admin.account.disable", self._v_account, self._f_account, self._p_disable, self._x_disable),
            AdminIntent("admin.account.enable", self._v_account, self._f_account, self._p_enable, self._x_enable),
            AdminIntent("admin.account.remove", self._v_account, self._f_account, self._p_remove, self._x_remove),
            AdminIntent("admin.token.issue", self._v_issue, self._f_issue, self._p_issue, self._x_issue),
            AdminIntent("admin.token.revoke", self._v_token, self._f_token, self._p_revoke, self._x_revoke),
            AdminIntent("admin.token.reissue", self._v_reissue, self._f_token, self._p_reissue, self._x_reissue),
            AdminIntent("admin.device.set_access", self._v_access, self._f_device, self._p_access, self._x_access),
            AdminIntent("admin.device.attach", self._v_attach, self._f_device, self._p_attach, self._x_attach),
            AdminIntent("admin.device.detach", self._v_device, self._f_device, self._p_detach, self._x_detach),
            AdminIntent("admin.signin.block", self._v_block, self._f_block, self._p_block, self._x_block),
            AdminIntent("admin.emergency.acknowledge", self._v_emergency, self._f_emergency, self._p_acknowledge, self._x_acknowledge),
            AdminIntent("admin.account.issue_setup_code", self._v_setup, self._f_credentials, self._p_setup, self._x_setup),
            AdminIntent("admin.account.reset_password", self._v_reset, self._f_credentials, self._p_reset, self._x_reset),
            AdminIntent("admin.account.end_sessions", self._v_account, self._f_credentials, self._p_end_sessions, self._x_end_sessions),
            AdminIntent("admin.signin_session.end", self._v_session_target, self._f_session_target, self._p_end_session, self._x_end_session),
            AdminIntent("admin.cloud.set_connections", partial(self._v_cloud, key=CONNECTIONS), self._f_cloud, partial(self._p_cloud, name="admin.cloud.set_connections"),
                        partial(self._x_cloud, name="admin.cloud.set_connections")),
            AdminIntent("admin.cloud.set_lock", partial(self._v_cloud, key=LOCK), self._f_cloud, partial(self._p_cloud, name="admin.cloud.set_lock"),
                        partial(self._x_cloud, name="admin.cloud.set_lock")),
            AdminIntent("admin.cloud.set_new_projects_default", partial(self._v_cloud, key=NEW_PROJECTS_DEFAULT), self._f_cloud,
                        partial(self._p_cloud, name="admin.cloud.set_new_projects_default"), partial(self._x_cloud, name="admin.cloud.set_new_projects_default")),
            AdminIntent("admin.qualification.set_unattended_renewal", self._v_renewal, self._f_renewal, self._p_renewal, self._x_renewal),
            AdminIntent("admin.workers.set_cache_setting", self._v_cache, self._f_cache, self._p_cache, self._x_cache),
            AdminIntent("admin.models.add", partial(self._v_model, verb="add"), self._f_models, partial(self._p_model, verb="add"), partial(self._x_model, verb="add")),
            AdminIntent("admin.models.change", partial(self._v_model, verb="change"), self._f_models, partial(self._p_model, verb="change"), partial(self._x_model, verb="change")),
            AdminIntent("admin.models.remove", partial(self._v_model, verb="remove"), self._f_models, partial(self._p_model, verb="remove"), partial(self._x_model, verb="remove")),
            AdminIntent("admin.models.test", self._v_model_test, self._f_models, self._p_model_test, self._x_model_test),
            AdminIntent("admin.keys.add", partial(self._v_key, verb="add"), self._f_key, partial(self._p_key, verb="add"), partial(self._x_key, verb="add")),
            AdminIntent("admin.keys.rotate", partial(self._v_key, verb="rotate"), self._f_key, partial(self._p_key, verb="rotate"), partial(self._x_key, verb="rotate")),
            AdminIntent("admin.keys.remove", partial(self._v_key, verb="remove"), self._f_key, partial(self._p_key, verb="remove"), partial(self._x_key, verb="remove")),
            AdminIntent("admin.signin.set_oidc", self._v_oidc_set, self._f_oidc, self._p_oidc_set, self._x_oidc_set, self._prepare_oidc),
            AdminIntent("admin.signin.test_oidc", self._v_oidc_test, self._f_oidc, self._p_oidc_test, self._x_oidc_test, self._prepare_oidc),
            AdminIntent("admin.signin.disable_oidc", self._v_oidc_disable, self._f_oidc, self._p_oidc_disable, self._x_oidc_disable),
        ):
            self.intents[item.name] = item
        self._init_policy_sections()         # Stage 17b.3a: repository groups, policies and limits (admin_policies)
        for item in self.policy_intents(AdminIntent):
            self.intents[item.name] = item
        for item in self.machine_intents(AdminIntent):   # Stage 18a: enrollment codes, revoking a machine, and declaring a lost machine's work abandoned
            self.intents[item.name] = item
        for item in self.certificate_intents(AdminIntent):   # SOL-MAX H-05 h05g2a: renewing a controller-issued certificate
            self.intents[item.name] = item
        for item in self.telemetry_intents(AdminIntent):   # FC-49r4c r4c5 (R12): a model server's telemetry source, changed with the setup command's plan and apply
            self.intents[item.name] = item
        for item in self.settings_intents(AdminIntent):   # FC-NOFILE NF3c: the controller settings, changed with `setup setting`'s plan and apply
            self.intents[item.name] = item
        for item in self.network_intents(AdminIntent):   # FC-ADMIN-NETSTMT: the inference network policy's statement and plain-HTTP switch, with `setup endpoint network`'s plan and apply
            self.intents[item.name] = item
        for item in self.maintenance_intents(AdminIntent):   # FC-PX-7 W1: `runners clean` and `work-projects backfill-group-links`, with the command line's dry run as the preview
            self.intents[item.name] = item
        for item in self.agent_setup_intents(AdminIntent):   # FC-AGENT-CONFIG-UI (11r): agent configuration choices and rollback, changed with `agent-config`'s plan and the settings store's change
            self.intents[item.name] = item
        for item in self.repo_add_intents(AdminIntent):   # FC-REPO-ADD-LIVE b1: an existing checkout registered while the controller runs (workstation only)
            self.intents[item.name] = item
        for item in self.add_roles_intents(AdminIntent):   # R22-ADD-ROLES-ADMIN: add roles to a model server and qualify the new Fleet version, with the command line's plan and confirm
            self.intents[item.name] = item
        for item in self.pictures_intents(AdminIntent):   # picture input on or off for one model server, with `setup endpoint pictures`'s plan and apply
            self.intents[item.name] = item

    # ================================================================================================= small reads
    def _account(self, reference: Any, *, missing_ok: bool = False) -> dict[str, Any] | None:
        value = str(reference or "").strip()
        rows = self.db.query("SELECT * FROM accounts WHERE account_id=?", (value,)) if _ACCOUNT_ID.fullmatch(value) else self.db.query("SELECT * FROM accounts WHERE name=?", (value,))
        if not rows:
            if missing_ok:
                return None
            raise AdminError(f"There is no account called {value[:60]!r}. The list on the admin page may be out of date: refresh it. Nothing was changed.")
        row = dict(rows[0])
        row["removed"] = bool(self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (row["account_id"],)))
        row["provider"] = bool(self.db.query("SELECT 1 FROM oidc_identities WHERE account_id=?", (row["account_id"],)))   # signs in through the identity provider (Stage 17a.5)
        return row

    def _account_devices(self, account_id: str) -> list[str]:
        return sorted(item for item in acc.devices_of(self.db, account_id) if not acc.is_session_principal(item))   # (sign-in sessions are listed apart)

    def _active_admins(self) -> list[str]:
        return [str(row[0]) for row in self.db.query("SELECT account_id FROM accounts WHERE role='admin' AND state='active' ORDER BY account_id")]

    def _token_items(self) -> list[dict[str, Any]]:
        return self.tokens.list()

    def _token(self, token_id: Any) -> dict[str, Any]:
        value = str(token_id or "")
        for item in self._token_items():
            if item["token_id"] == value:
                return item
        raise AdminError(f"There is no access token {value[:20]!r}. The list on the admin page may be out of date: refresh it. Nothing was changed.")

    def _device_tokens(self, principal_id: str) -> list[dict[str, Any]]:
        return [item for item in self._token_items() if item["principal_id"] == principal_id]

    def _full_active_tokens(self, account_id: str) -> list[dict[str, Any]]:
        devices = set(self._account_devices(account_id))
        return [item for item in self._token_items() if item["principal_id"] in devices and item["status"] == "ACTIVE" and item["principal_kind"] == "human" and set(item["scopes"]) - {"read"}]

    def _device_account(self, principal_id: str) -> dict[str, Any] | None:
        return acc.account_of_principal(self.db, principal_id)

    @staticmethod
    def _replace_note(item: Mapping[str, Any], owner: Mapping[str, Any] | None) -> dict[str, Any] | None:
        """R27-FIXED-ACTORS: an active device whose name new devices may no longer take (it reads like the system in the audit trail) keeps working; the page says how to
        replace it.  There is no device rename: the commands issue a token under a new name with the same permissions, attach it to the same account, then revoke the old token."""
        device = str(item["principal_id"])
        if item["status"] != "ACTIVE" or not acc.system_like_device_name(device):
            return None
        scopes = [part for scope in sorted(item["own_scopes"]) for part in ("--scope", scope)]
        commands = [shlex.join(["forgecommand", "token", "issue", "--principal", "NEW-NAME", "--kind", str(item["principal_kind"]), *scopes, "--expires-in", f"{DEFAULT_TOKEN_DAYS}d"])]
        if owner is not None:
            commands.append(shlex.join(["forgecommand", "account", "attach", "NEW-NAME", "--account", str(owner["name"])]))
        commands.append(shlex.join(["forgecommand", "token", "revoke", str(item["token_id"])]))
        return {"words": (f"The audit trail also uses the name {device} for the system, an enrolled machine or an unnamed writer, so this device's entries are easy to mistake for theirs, "
                          "and new devices can no longer take it. To replace the device, run these commands on the workstation with the new name in place of NEW-NAME. "
                          "The device works until its old token is revoked, and its history stays under its old name."),
                "commands": commands}

    @staticmethod
    def _you(principal: Any, *, device: str | None = None, token_id: str | None = None) -> bool:
        if principal is None:
            return False
        return (token_id is not None and principal.token_id == token_id) or (device is not None and principal.principal_id == device)

    # ----- the lockout rules (enforced here; the page only mirrors them)
    def _last_admin_block(self, account: Mapping[str, Any], what: str) -> str | None:
        if account["role"] == "admin" and account["state"] == "active" and self._active_admins() == [account["account_id"]]:
            return (f"{account['name']} is the last active administrator, so {what} from the admin page would leave nobody able to use it. "
                    "Make another account an administrator first. (The emergency administrator and the workstation command line can always recover.)")
        return None

    def _last_device_block(self, device: str, what: str, *, token_id: str | None = None) -> str | None:
        """Refuse ``what`` when it would remove the last full device of the last active administrator account."""
        account = self._device_account(device)
        if account is None or account["role"] != "admin" or account["state"] != "active" or self._active_admins() != [account["account_id"]]:
            return None
        full = self._full_active_tokens(account["account_id"])
        if token_id is not None:
            affected = [item for item in full if item["token_id"] == token_id]
        else:
            affected = [item for item in full if item["principal_id"] == device]
        if affected and len(affected) == len(full):
            return (f"That would {what}, and it is the last full device of {account['name']}, the last active administrator. Nobody could use the admin page afterward. "
                    "Issue a full token for another device first, or use re-issue, which replaces it in one step. (The emergency administrator and the workstation command line can always recover.)")
        return None

    # ================================================================================================= views for the page
    def _project_add_notices(self) -> list[dict[str, Any]]:
        """PX1h-2c: the notices of adds that ended without a project and are not yet acknowledged (an administrator's read; the Maintenance tab)."""
        from . import project_adds
        return [{"add_id": item["add_id"], "project": item["repository_id"], "state": item["state"], "notice": item["notice"], "updated_at": item["updated_at"], "kind": "add"} for item in project_adds.waiting_notices(self.db)[:50]] + [
            {"add_id": item["add_id"], "project": item["repository_id"], "state": item["state"], "notice": item["notice"], "updated_at": item["updated_at"], "kind": "cloud_wish"}
            for item in project_adds.waiting_cloud_wishes(self.db)[:50]]      # ECO-D-616: a member's wish for cloud access; the Admin page offers one button that opens the cloud card for the project

    def overview(self, principal: Any) -> dict[str, Any]:
        now = self._clock()
        accounts = [dict(row) for row in self.db.query("SELECT * FROM accounts ORDER BY name COLLATE NOCASE")]
        removed = {str(row[0]) for row in self.db.query("SELECT account_id FROM account_removals")}
        admins = self._active_admins()
        provider_accounts = {str(row[0]) for row in self.db.query("SELECT account_id FROM oidc_identities")}
        tokens = self._token_items()
        last_sign_in: dict[str, str] = {}
        for row in self.db.query("SELECT occurred_at,details_json FROM audit_events WHERE event_type='SIGN_IN' ORDER BY audit_id DESC LIMIT 2000"):
            try:
                device = json.loads(row["details_json"]).get("device")
            except (ValueError, AttributeError):
                continue
            if isinstance(device, str) and device not in last_sign_in:
                last_sign_in[device] = row["occurred_at"]
        by_device = {device: account for device, account in acc.account_for_principal_ids(self.db, {item["principal_id"] for item in tokens}).items()}
        people = []
        for account in accounts:
            gone = account["account_id"] in removed
            status = self.credentials.status_of(account["account_id"])
            people.append({"account_id": account["account_id"], "name": account["name"], "role": account["role"], "state": "removed" if gone else account["state"], "removed": gone,
                           "created_at": account["created_at"], "devices": self._account_devices(account["account_id"]),
                           "last_admin": account["account_id"] in admins and len(admins) == 1,
                           "password": status["has_password"], "password_set_at": status["password_set_at"], "authenticator": status["authenticator"],
                           "setup_code": status["setup_code"], "setup_code_expired": status["setup_code_expired"], "sessions": status["sessions"],
                           "provider": account["account_id"] in provider_accounts})
        devices = []
        for item in tokens:
            owner = by_device.get(item["principal_id"])
            devices.append({"token_id": item["token_id"], "device": item["principal_id"], "label": acc.device_label(item["principal_id"]), "kind": item["principal_kind"],
                            "account": None if owner is None else owner["name"], "account_id": None if owner is None else owner["account_id"],
                            "access": "read-only" if item["read_only"] else "full", "restricted": item["restricted"], "can_make_full": bool(item["restricted"]) and bool(set(item["own_scopes"]) - {"read"}),
                            "can_reissue": self._reissue_plan(item)[2] is None, "reissue_note": self._reissue_plan(item)[2],
                            "issued_at": item["issued_at"], "expires_at": item["expires_at"], "last_sign_in": last_sign_in.get(item["principal_id"]), "status": item["status"],
                            "you": self._you(principal, token_id=item["token_id"]), "your_device": self._you(principal, device=item["principal_id"]),
                            "replace_note": self._replace_note(item, owner)})
        projects = self._projects()
        shares = self.accounts.shares()
        sharing = [{"project": project, "grants": [{"account": share["account"], "account_id": share["account_id"], "level": share["level"], "state": share["state"]}
                                                   for share in shares if share["project"] == project]} for project in projects]
        activity = []
        marks = ",".join("?" for _ in SIGN_IN_EVENTS)
        for row in self.db.query(f"SELECT audit_id,occurred_at,event_type,details_json FROM audit_events WHERE event_type IN ({marks}) ORDER BY audit_id DESC LIMIT 60", SIGN_IN_EVENTS):
            try:
                body = json.loads(row["details_json"])
            except ValueError:
                body = {}
            body = body if isinstance(body, dict) else {}
            ok = row["event_type"] in {"SIGN_IN", "EMERGENCY_ADMIN_USED"}
            account = self._account(body.get("account_id"), missing_ok=True) if row["event_type"] == "SIGN_IN" and body.get("account_id") else None
            device = body.get("device") if isinstance(body.get("device"), str) else None
            address = str(body.get("address") or body.get("client") or "")[:100] or None
            technical = None
            if acc.is_session_principal(device):      # issue row 98: a password sign-in is told by its recorded browser and address; its id only under Technical details
                found = self.db.query("SELECT device_label,address FROM password_sessions WHERE principal_id=?", (device,))
                technical = [["Session id", device]]
                device, address = timeline.recorded_sign_in(dict(found[0]) if found else body)
            activity.append({**({"technical": technical} if technical else {}), "audit_id": int(row["audit_id"]), "at": row["occurred_at"], "result": "signed in" if ok else "refused",
                             "what": {"SIGN_IN": ("A person signed in with a password" if str(body.get("method", "")).startswith("password") else
                                   "A person signed in through the identity provider" if body.get("method") == "oidc" else "A device signed in"),
                                      "AUTHENTICATION_FAILED": "A sign-in was refused", "PASSWORD_SIGN_IN_FAILED": "A password sign-in was refused",
                                      "SIGN_IN_REPEATED_FAILURES": "Sign-ins kept failing; the address waits",
                                      "EMERGENCY_ADMIN_USED": "The emergency administrator signed in", "EMERGENCY_ADMIN_SIGN_IN_FAILED": "An emergency sign-in was refused"}[row["event_type"]],
                             "account": body.get("account_name"), "device": device, "address": address, "method": body.get("method"),
                             "reason": oidc_module.refusal_words(body.get("why")) if body.get("method") == "oidc" and not ok else None,
                             "can_block": row["event_type"] == "SIGN_IN" and (account is not None and account["state"] == "active" or (account is None and bool(body.get("device")))) })
        policies_view = self.policies_overview(principal)
        current = getattr(principal, "token_id", None) if getattr(principal, "via", "token") == "session" else None
        sessions = [{**item, "you": current == SESSION_TOKEN_PREFIX + item["session_id"]} for item in self.credentials.all_sessions()]
        return {"schema_version": "1.0", "people": people, "devices": devices, "sessions": sessions, "unattached_devices": self.accounts.unattached_devices(),
                "sharing": {"projects": sharing, "levels": list(acc.LEVELS), "level_words": acc.LEVEL_WORDS}, "sign_in_activity": activity,
                "emergency": self.emergency.status(), "project_add_notices": self._project_add_notices(), "cloud": self.cloud_overview(principal), "groups": self.groups_overview(principal), "policies": policies_view, "limits": self.limits_overview(principal, policies_view), "machines": self.machines_overview(principal), "certificates": self.certificates_overview(), "telemetry": self.telemetry_overview(), "pictures": self.pictures_overview(),"roles_versions": self.pending_roles_versions(),"settings": self.settings_overview(), "network": self.network_overview(), "agent_setup": self.agent_setup_overview(), "qualification": self.qualification_overview(), "workers": self.workers_overview(), "models": self.models_overview(), "capabilities": self.capabilities_overview(), "keys": self.keys_overview(principal), "sign_in_provider": self.oidc_overview(), "allowed_origins": list(self._allowed_origins()), "token_defaults": {"days": DEFAULT_TOKEN_DAYS, "min_days": MIN_TOKEN_DAYS, "max_days": MAX_TOKEN_DAYS, "presets": list(TOKEN_PRESETS)},
                "server_time": _iso(now)}

    # ================================================================================================= validation helpers
    @staticmethod
    def _only(params: Mapping[str, Any], allowed: set[str]) -> None:
        extra = sorted(set(params) - allowed - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(allowed)) or 'none'}.")

    @staticmethod
    def _need_account_id(target: str) -> None:
        if not _ACCOUNT_ID.fullmatch(target):
            raise AdminInvalid("The target of this change is an account id such as ac-0123456789abcdef (the admin page fills it in).")

    @staticmethod
    def _name(value: Any) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}", value.strip()):
            raise AdminInvalid("An account name is 1 to 40 characters: letters, digits, spaces and . _ - (it starts with a letter or digit).")
        return value.strip()

    @staticmethod
    def _role(value: Any) -> str:
        if value not in acc.ROLES:
            raise AdminInvalid("A role is 'operator' or 'admin'.")
        return str(value)

    @staticmethod
    def _days(value: Any) -> int:
        if value is None:
            return DEFAULT_TOKEN_DAYS
        if isinstance(value, bool) or not isinstance(value, int) or not MIN_TOKEN_DAYS <= value <= MAX_TOKEN_DAYS:
            raise AdminInvalid(f"A token lasts {MIN_TOKEN_DAYS} to {MAX_TOKEN_DAYS} days.")
        return value

    @staticmethod
    def _preset(value: Any) -> str:
        if value not in TOKEN_PRESETS:
            raise AdminInvalid("A token is 'read-only' or 'full'.")
        return str(value)

    @staticmethod
    def _origin(value: Any) -> str | None:
        if value is None or value == "":
            return None
        if not isinstance(value, str) or len(value) > MAX_ORIGIN_LENGTH or not _ORIGIN.fullmatch(value):
            raise AdminInvalid(f"params.origin must be the dashboard's address such as https://forge.example.test (at most {MAX_ORIGIN_LENGTH} characters), or left out.")
        return value

    def _checked_origin(self, value: Any) -> str | None:
        """The dashboard address for a QR sign-in link: well formed, and one of the addresses the listener was started for (``--api-allow-origin``)."""
        origin = self._origin(value)
        if origin is None:
            return None
        allowed = list(self._allowed_origins())
        if origin not in allowed:
            shown = ", ".join(allowed) if allowed else "none"
            raise AdminInvalid(f"params.origin {origin} is not one of the dashboard addresses this controller was started for ({shown}), so no sign-in link is made for it. "
                               "Leave the address out to get a QR code of the token only, or ask the operator to start the listener with --api-allow-origin for that address.")
        return origin

    @staticmethod
    def _device_name(target: str, what: str, *, allow_session: bool = False, new: bool = False) -> None:
        """``new``: the name of a device about to be made, which may not look like the system's own (an existing device keeps its name and keeps working)."""
        if new and _DEVICE.fullmatch(target) and acc.system_like_device_name(target):
            raise AdminInvalid(what + " " + acc.RESERVED_NEW_DEVICE_WORDS)
        if not _DEVICE.fullmatch(target) or (acc.reserved_device_name(target) and not (allow_session and acc.is_session_principal(target))):
            raise AdminInvalid(what + " " + acc.RESERVED_DEVICE_WORDS)

    # ================================================================================================= accounts
    def _v_create(self, target: str, params: dict[str, Any]) -> None:
        self._only(params, {"name", "role"})
        self._name(params.get("name"))
        self._role(params.get("role"))

    def _f_create(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        name = str(params.get("name") or "").strip()
        rows = self.db.query("SELECT 1 FROM accounts WHERE name=?", (name,))
        return {"name": name, "role": params.get("role"), "name_taken": bool(rows), "accounts": len(self.accounts.list())}

    def _p_create(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        name, role = self._name(params.get("name")), self._role(params.get("role"))
        taken = bool(self.db.query("SELECT 1 FROM accounts WHERE name=?", (name,)))
        return _preview(f"Create the account {name}", [f"Account: (none) → {name}, {acc.ROLE_WORDS[role]}", "Devices: none yet. Issue a token on the Devices list to give the person a device."],
                        warnings=["An administrator sees and manages everyone's work, the accounts and this admin page."] if role == "admin" else [],
                        blocked=f"There is already an account called {name}. Choose another name." if taken else None, confirm="Create the account")

    def _x_create(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        made = self.accounts.create(params["name"], params["role"], actor=principal.principal_id)
        return {"account": {"account_id": made["account_id"], "name": made["name"], "role": made["role"], "state": made["state"]}}

    def _v_account(self, target: str, params: dict[str, Any]) -> None:
        self._need_account_id(target)
        self._only(params, set())

    def _f_account(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._account(target)
        return {"account_id": account["account_id"], "name": account["name"], "role": account["role"], "state": account["state"], "removed": account["removed"],
                "active_admins": self._active_admins(), "devices": self._account_devices(account["account_id"]), "params": dict(params)}

    def _v_rename(self, target: str, params: dict[str, Any]) -> None:
        self._need_account_id(target)
        self._only(params, {"to"})
        self._name(params.get("to"))

    def _p_rename(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account, new = self._account(target), self._name(params.get("to"))
        other = self._account(new, missing_ok=True)
        blocked = f"There is already an account called {new}. Choose another name." if other is not None and other["account_id"] != account["account_id"] else None
        if account["removed"]:
            blocked = f"{account['name']} was removed, so it can no longer be changed; its name stays as it is."
        return _preview(f"Rename {account['name']}", [f"Name: {account['name']} → {new}", "Its devices, requests and sharing stay with it."], blocked=blocked, confirm="Rename")

    def _x_rename(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        done = self.accounts.rename(target, params["to"], actor=principal.principal_id)
        return {"account": {"account_id": done["account_id"], "name": done["name"]}, "was": done["was"]}

    def _v_role(self, target: str, params: dict[str, Any]) -> None:
        self._need_account_id(target)
        self._only(params, {"role"})
        self._role(params.get("role"))

    def _p_role(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account, role = self._account(target), self._role(params.get("role"))
        blocked = self._last_admin_block(account, "making this account an operator") if role != "admin" else None
        if account["removed"]:
            blocked = f"{account['name']} was removed and cannot be used again."
        elif account["provider"]:
            blocked = (f"{account['name']} signs in through the identity provider, and the role comes from their groups there at every sign-in. "
                       "Change their groups at the provider (or block the account); the role cannot be set here.")
        warnings = ["An administrator sees and manages everyone's work, the accounts and this admin page."] if role == "admin" else []
        mine = principal is not None and (self._device_account(principal.principal_id) or {}).get("account_id") == account["account_id"]
        if role != "admin" and account["role"] == "admin" and mine:
            warnings.append("This is your own account: your admin session ends as soon as you confirm.")
        return _preview(f"Change {account['name']}'s role", [f"Role: {acc.ROLE_WORDS[account['role']]} → {acc.ROLE_WORDS[role]}"], warnings=warnings, blocked=blocked,
                        ends_session=bool(role != "admin" and mine), confirm="Change the role")

    def _x_role(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._account(target)
        refusal = self._last_admin_block(account, "making this account an operator") if params["role"] != "admin" else None
        if refusal:
            raise AdminError(refusal)
        done = self.accounts.set_role(target, params["role"], actor=principal.principal_id)
        self.sessions.revalidate_all()
        return {"account": {"account_id": done["account_id"], "name": done["name"], "role": done["role"]}, "was": done["was"]}

    def _p_disable(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account = self._account(target)
        mine = principal is not None and (self._device_account(principal.principal_id) or {}).get("account_id") == account["account_id"]
        devices = self._account_devices(account["account_id"])
        return _preview(f"Disable {account['name']}", [f"State: {account['state']} → disabled", f"Every device of the account ({len(devices)}) is refused until it is enabled again. Nothing is deleted."],
                        warnings=["This is your own account: you would lock yourself out and your admin session ends."] if mine else [],
                        blocked=self._last_admin_block(account, "disabling this account"), ends_session=mine, confirm="Disable the account")

    def _x_disable(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refusal = self._last_admin_block(self._account(target), "disabling this account")
        if refusal:
            raise AdminError(refusal)
        done = self.accounts.set_state(target, "disabled", actor=principal.principal_id)
        self.sessions.revalidate_all()
        return {"account": {"account_id": done["account_id"], "name": done["name"], "state": done["state"]}, "was": done["was"]}

    def _p_enable(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account = self._account(target)
        blocked = f"{account['name']} was removed, so it cannot be enabled again. Create a new account instead." if account["removed"] else None
        return _preview(f"Enable {account['name']}", [f"State: {account['state']} → active", "Its devices work again."], blocked=blocked, confirm="Enable the account")

    def _x_enable(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        done = self.accounts.set_state(target, "active", actor=principal.principal_id)
        return {"account": {"account_id": done["account_id"], "name": done["name"], "state": done["state"]}, "was": done["was"]}

    def _p_remove(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account = self._account(target)
        mine = principal is not None and (self._device_account(principal.principal_id) or {}).get("account_id") == account["account_id"]
        live = [item for item in self._token_items() if item["principal_id"] in set(self._account_devices(account["account_id"])) and item["status"] == "ACTIVE"]
        blocked = f"{account['name']} was already removed." if account["removed"] else self._last_admin_block(account, "removing this account")
        return _preview(f"Remove {account['name']}", [f"State: {account['state']} → removed", f"{len(live)} active access token(s) of its devices are revoked now.",
                                                       "The account can no longer be used or enabled again. Its requests, sharing and history stay. Its name stays reserved."],
                        warnings=["This cannot be undone."] + (["This is your own account: you would lock yourself out and your admin session ends."] if mine else []),
                        blocked=blocked, ends_session=mine, confirm="Remove the account")

    def _x_remove(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        actor = principal.principal_id
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM accounts WHERE account_id=?", (target,)).fetchone()
            if row is None:
                raise AdminError("There is no such account. The list on the admin page may be out of date: refresh it. Nothing was changed.")
            if connection.execute("SELECT 1 FROM account_removals WHERE account_id=?", (target,)).fetchone() is not None:
                raise AdminError(f"{row['name']} was already removed. Nothing was changed.")
            admins = [str(item[0]) for item in connection.execute("SELECT account_id FROM accounts WHERE role='admin' AND state='active'")]
            if row["role"] == "admin" and row["state"] == "active" and admins == [target]:
                raise AdminError(self._last_admin_block(dict(row), "removing this account") or "That is the last active administrator. Nothing was changed.")
            devices = [str(item[0]) for item in connection.execute("SELECT principal_id FROM account_devices WHERE account_id=?", (target,))]
            now = _iso(self._clock())
            revoked = 0
            for device in devices:
                for token in connection.execute("SELECT token_id FROM operator_tokens WHERE principal_id=?", (device,)).fetchall():
                    if self.tokens.revoke_in(connection, token["token_id"], actor=actor, reason=f"the account {row['name']} was removed"):
                        revoked += 1
            connection.execute("UPDATE accounts SET state='disabled',changed_at=?,changed_by=? WHERE account_id=?", (now, actor, target))
            acc.end_password_sessions(self.db, connection, target, actor=actor, reason="the account was removed", now=now)
            connection.execute("INSERT INTO account_removals(account_id,removed_at,removed_by,tokens_revoked) VALUES(?,?,?,?)", (target, now, actor, revoked))
            self.db.audit(connection, actor=actor, event_type="ACCOUNT_REMOVED", reason="an account was removed", controller_version=__version__, policy_version=acc.POLICY,
                          details={"account_id": target, "account_name": row["name"], "tokens_revoked": revoked, "devices": devices})
        self.sessions.revalidate_all()
        return {"account": {"account_id": target, "name": row["name"], "state": "removed"}, "tokens_revoked": revoked}

    # ================================================================================================= tokens
    def _v_issue(self, target: str, params: dict[str, Any]) -> None:
        self._device_name(target, "A device name uses letters, digits and . _ : @ - (up to 128 characters), for example alex-phone.", new=True)
        self._only(params, {"preset", "days", "account", "origin"})
        self._preset(params.get("preset"))
        self._days(params.get("days"))
        self._checked_origin(params.get("origin"))
        if params.get("account") is not None and (not isinstance(params["account"], str) or not params["account"].strip() or len(params["account"]) > 40):
            raise AdminInvalid("params.account is an account's name.")

    def _issue_plan(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
        """(the account the device will belong to, the device's current account, the reason it cannot be done)."""
        rows = self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (target,))
        current = self._device_account(target) if rows else None
        if rows and rows[0]["principal_kind"] != "human":
            return None, None, f"{target} is an automation principal. A token issued here is always for a person's device; choose another device name."
        wanted = self._account(params["account"], missing_ok=True) if params.get("account") else None
        if params.get("account") and wanted is None:
            return None, current, f"There is no account called {str(params['account'])[:40]!r}. Create it first (People), then issue the token."
        if wanted is not None and (wanted["state"] != "active" or wanted["removed"]):
            return wanted, current, f"The account {wanted['name']} is not active, so it cannot get a new device."
        if current is not None and wanted is not None and current["account_id"] != wanted["account_id"]:
            return wanted, current, f"{target} already belongs to {current['name']}. Detach it first, or issue the token for that account."
        owner = wanted or current
        if owner is None:
            return None, current, "Choose the account this device belongs to. A token issued here is for a person's device."
        if current is not None and current["state"] != "active":
            return owner, current, f"The account {current['name']} is not active, so its device cannot get a new token."
        return owner, current, None

    def _f_issue(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        exists = bool(self.db.query("SELECT 1 FROM operator_principals WHERE principal_id=?", (target,)))
        owner, current, _ = self._issue_plan(target, params)
        return {"device": target, "exists": exists, "account": None if owner is None else owner["account_id"], "account_state": None if owner is None else owner["state"],
                "attached_to": None if current is None else current["account_id"], "active_tokens": len([item for item in self._device_tokens(target) if item["status"] == "ACTIVE"]),
                "params": {key: params.get(key) for key in ("preset", "days", "account")}}

    def _p_issue(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        owner, current, blocked = self._issue_plan(target, params)
        preset, days = self._preset(params.get("preset")), self._days(params.get("days"))
        exists = bool(self.db.query("SELECT 1 FROM operator_principals WHERE principal_id=?", (target,)))
        expires = _iso(self._clock() + timedelta(days=days))
        lines = [f"Device: {target} ({'existing' if exists else 'new'}) → belongs to {owner['name'] if owner else 'nobody yet'}",
                 f"Access: {preset} ({'read only' if preset == 'read-only' else 'read and act: approve, cancel, submit work, safety bar'})",
                 f"Valid for {days} day(s), until {expires[:10]}.", "The token is shown once, as text and as a QR code to scan on the device."]
        return _preview(f"Issue a {preset} token for {target}", lines, blocked=blocked,
                        warnings=["Anyone who holds this token can act as this device. It cannot be shown again."] if preset == "full" else [], confirm="Issue the token")

    def _x_issue(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        owner, current, blocked = self._issue_plan(target, params)
        if blocked:
            raise AdminError(blocked)
        assert owner is not None
        from .intents import TOKEN_PRESETS as SCOPE_PRESETS
        preset, days = self._preset(params.get("preset")), self._days(params.get("days"))
        issued = self.tokens.issue(principal_id=target, kind="human", scopes=list(SCOPE_PRESETS[TOKEN_PRESETS[preset]]), expires_in_seconds=days * 86_400, actor=principal.principal_id)
        try:
            if current is None:
                self.accounts.attach(target, owner["account_id"], actor=principal.principal_id)
        except ConductorError:
            self.tokens.revoke(issued["token_id"], actor=principal.principal_id, reason="the device could not be attached to its account")
            raise
        return self._issued(issued, owner, preset, params.get("origin"))

    def _issued(self, issued: Mapping[str, Any], owner: Mapping[str, Any] | None, preset: str, origin: Any) -> dict[str, Any]:
        """The result of issuing: everything that may be recorded, and (under ``once``) the secret that is returned to the caller only this one time."""
        token = str(issued["token"])
        link = f"{origin}/#token={token}" if origin else None
        code = qr.encode(link or token)
        return {"token_id": issued["token_id"], "device": issued["principal_id"], "account": None if owner is None else owner["name"], "access": preset,
                "scopes": issued["scopes"], "expires_at": issued["expires_at"], "secret_shown_once": True,
                "once": {"token": token, "sign_in_link": link, "qr_svg": code.svg(), "qr_encodes": "the sign-in link" if link else "the token only"}}

    def _v_token(self, target: str, params: dict[str, Any]) -> None:
        if not _TOKEN_ID.fullmatch(target):
            raise AdminInvalid("The target of this change is an access token id: 16 lowercase hex characters (the admin page fills it in).")
        self._only(params, set())

    def _f_token(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        item = self._token(target)
        return {"token_id": item["token_id"], "device": item["principal_id"], "status": item["status"], "scopes": item["scopes"], "restricted": item["restricted"],
                "expires_at": item["expires_at"], "params": {key: params.get(key) for key in ("days",)}}

    def _p_revoke(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        item = self._token(target)
        blocked = f"That token is already {item['status'].lower()}." if item["status"] != "ACTIVE" else (
            None if item["read_only"] else self._last_device_block(item["principal_id"], "revoke it", token_id=target))
        mine = self._you(principal, token_id=target)
        return _preview(f"Revoke the token of {item['principal_id']}", [f"Token {target}: active → revoked", "The device is signed out on its next request. This cannot be undone."],
                        warnings=["This is the token you are using: your admin session ends and you will be signed out."] if mine else [], blocked=blocked, ends_session=mine, confirm="Revoke the token")

    def _x_revoke(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        item = self._token(target)
        if item["status"] == "ACTIVE" and not item["read_only"]:
            refusal = self._last_device_block(item["principal_id"], "revoke it", token_id=target)
            if refusal:
                raise AdminError(refusal)
        done = self.tokens.revoke(target, actor=principal.principal_id, reason="revoked on the admin page")
        self.sessions.revalidate_all()
        return {"token_id": target, "device": done["principal_id"], "status": "REVOKED", "already_revoked": done["already_revoked"]}

    def _v_reissue(self, target: str, params: dict[str, Any]) -> None:
        if not _TOKEN_ID.fullmatch(target):
            raise AdminInvalid("The target of this change is an access token id: 16 lowercase hex characters (the admin page fills it in).")
        self._only(params, {"days", "origin"})
        self._days(params.get("days"))
        self._checked_origin(params.get("origin"))

    def _reissue_plan(self, item: Mapping[str, Any]) -> tuple[str | None, dict[str, Any] | None, str | None]:
        """(the preset the replacement is made with, the account the device belongs to, why it cannot be re-issued here).

        Only a person's token on an active account, holding nothing beyond the ``dashboard-read`` or ``dashboard-actions`` presets, is replaced on this page,
        and the replacement carries exactly the replaced token's permissions: the page never hands out a scope the workstation granted for another purpose, nor widens a device."""
        device = item["principal_id"]
        if item["status"] != "ACTIVE":
            return None, None, f"That token is {item['status'].lower()}. Issue a new token for the device instead."
        if item["principal_kind"] != "human":
            return None, None, (f"{device} is an automation token. Automation tokens are not re-issued on the admin page: issue its replacement at the workstation "
                                "(forgecommand token issue), then revoke this one here.")
        owner = self._device_account(device)
        gone = owner is not None and bool(self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (owner["account_id"],)))
        if owner is None or owner["state"] != "active" or gone:
            return None, owner, f"{device} does not belong to an active account, so its token is not re-issued here. Attach it to an account first, or revoke the token."
        from .intents import TOKEN_PRESETS as SCOPE_PRESETS
        held = set(item["own_scopes"])
        if not held - set(SCOPE_PRESETS["dashboard-read"]):
            return "read-only", owner, None
        extra = sorted(held - set(SCOPE_PRESETS["dashboard-actions"]))
        if extra:
            return None, owner, (f"This token holds permissions the admin page does not hand out ({', '.join(extra)}). Re-issue it at the workstation "
                                 "(forgecommand token issue), then revoke this one.")
        return "full", owner, None

    def _p_reissue(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        item = self._token(target)
        days = self._days(params.get("days"))
        preset, _owner, blocked = self._reissue_plan(item)
        mine = self._you(principal, token_id=target)
        return _preview(f"Re-issue the token of {item['principal_id']}", [f"Token {target}: active → revoked", f"A new {preset or 'replacement'} token for {item['principal_id']} with the same permissions ({', '.join(sorted(item['own_scopes']))}) is issued in the same step, valid for {days} day(s).",
                                                                   "The new token is shown once, as text and a QR code."],
                        warnings=["This is the token you are using: your admin session ends, and you sign in again with the new token."] if mine else [], blocked=blocked, ends_session=mine, confirm="Re-issue the token")

    def _x_reissue(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        item = self._token(target)
        preset, owner, blocked = self._reissue_plan(item)
        if blocked or preset is None:
            raise AdminError((blocked or "That token cannot be re-issued here.") + " Nothing was changed.")
        days = self._days(params.get("days"))
        # The same permissions as the token it replaces (already checked to lie within the page's presets): re-issuing never widens a device.
        issued = self.tokens.replace(target, scopes=sorted(item["own_scopes"]), expires_in_seconds=days * 86_400, actor=principal.principal_id,
                                     reason="re-issued on the admin page")
        self.sessions.revalidate_all()
        return {**self._issued(issued, owner, preset, params.get("origin")), "replaced_token_id": target}

    def _v_device(self, target: str, params: dict[str, Any]) -> None:
        self._device_name(target, "The target of this change is a device name such as alex-phone.")
        self._only(params, set())

    def _f_device(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (target,))
        account = self._device_account(target) if rows else None
        tokens = self._device_tokens(target)
        return {"device": target, "exists": bool(rows), "account": None if account is None else account["account_id"],
                "restricted": bool(self.db.query("SELECT 1 FROM device_restrictions WHERE principal_id=?", (target,))),
                "tokens": sorted((item["token_id"], item["status"], tuple(item["scopes"])) for item in tokens), "params": dict(params)}

    def _need_human_device(self, target: str) -> dict[str, Any]:
        rows = self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (target,))
        if not rows:
            raise AdminError(f"There is no device called {target!r}. The list on the admin page may be out of date: refresh it. Nothing was changed.")
        if rows[0]["principal_kind"] != "human":
            raise AdminError(f"{target} is an automation principal; only a person's device is managed here. Nothing was changed.")
        if acc.is_session_principal(target) and self._live_session_row(target) is None:
            raise AdminError("That sign-in has already ended, so there is nothing to change on it. Nothing was changed.")
        return {"principal_id": target}

    def _live_session_row(self, principal_id: str) -> Any | None:
        """The password sign-in behind a ``session:`` device while it is still live, else ``None``."""
        rows = self.db.query("SELECT * FROM password_sessions WHERE principal_id=?", (principal_id,))
        if not rows or rows[0]["ended_at"] is not None or self.credentials.lapsed(rows[0], self._clock()) is not None:
            return None
        return rows[0]

    def _access_items(self, target: str) -> list[dict[str, Any]]:
        """What read-only / full acts on for a device: its active tokens, or, for a password sign-in, the sign-in itself (one 'token' holding the dashboard-actions scopes)."""
        if acc.is_session_principal(target):
            if self._live_session_row(target) is None:
                return []
            from .intents import SESSION_EXTRA_SCOPES, TOKEN_PRESETS as SCOPE_PRESETS
            own = sorted(set(SCOPE_PRESETS["dashboard-actions"]) | SESSION_EXTRA_SCOPES)
            restricted = bool(self.db.query("SELECT 1 FROM device_restrictions WHERE principal_id=?", (target,)))
            return [{"token_id": target, "scopes": ["read"] if restricted else own, "own_scopes": own, "status": "ACTIVE"}]
        return [item for item in self._device_tokens(target) if item["status"] == "ACTIVE"]

    def _v_access(self, target: str, params: dict[str, Any]) -> None:
        self._device_name(target, "The target of this change is a device name such as alex-phone.", allow_session=True)   # a password sign-in is a device too
        self._only(params, {"mode"})
        if params.get("mode") not in {"read-only", "full"}:
            raise AdminInvalid("params.mode is 'read-only' or 'full'.")

    def _p_access(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        self._need_human_device(target)
        mode = params["mode"]
        tokens = self._access_items(target)
        restricted = bool(self.db.query("SELECT 1 FROM device_restrictions WHERE principal_id=?", (target,)))
        before = [sorted(item["scopes"]) for item in tokens]
        blocked, mine = None, self._you(principal, device=target)
        if mode == "read-only":
            after = [["read"] if "read" in item["scopes"] else [] for item in tokens]
            blocked = "That device is already read-only." if restricted or all(not (set(item["scopes"]) - {"read"}) for item in tokens) else self._last_device_block(target, "make it read-only")
        else:
            after = [sorted(item["own_scopes"]) for item in tokens]
            blocked = None if restricted else "That device has no restriction to remove. A token that was issued read-only stays read-only: issue a full token for the device instead."
        return _preview(f"Make {target} {mode}", [f"Access of {target}: {'full' if mode == 'read-only' else 'read-only'} → {mode}", f"Scopes before: {before or 'no active token'}", f"Scopes after: {after or 'no active token'}",
                                                  *(["This limits only this one sign-in. The person can sign in again and get a full one; to limit the person, change their role or disable the account."]
                                                    if acc.is_session_principal(target) else []),
                                                  "This is a restriction on the device, not a role; its tokens stay valid."],
                        warnings=["This is the device you are using: your admin session ends."] if mine and mode == "read-only" else [], blocked=blocked,
                        ends_session=bool(mine and mode == "read-only"), confirm=f"Make it {mode}")

    def _x_access(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        self._need_human_device(target)
        mode, actor = params["mode"], principal.principal_id
        with self.db.transaction() as connection:
            tokens = self._access_items(target)
            restricted = connection.execute("SELECT 1 FROM device_restrictions WHERE principal_id=?", (target,)).fetchone() is not None
            before = [{"token_id": item["token_id"], "scopes": sorted(item["scopes"])} for item in tokens]
            if mode == "read-only":
                if restricted or all(not (set(item["scopes"]) - {"read"}) for item in tokens):
                    raise AdminError("That device is already read-only. Nothing was changed.")
                refusal = self._last_device_block(target, "make it read-only")
                if refusal:
                    raise AdminError(refusal)
                connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (target, _iso(self._clock()), actor))
                after = [{"token_id": item["token_id"], "scopes": ["read"] if "read" in item["scopes"] else []} for item in tokens]
            else:
                if not restricted:
                    raise AdminError("That device has no restriction to remove, so nothing was changed. A token issued read-only stays read-only: issue a full token for the device instead.")
                connection.execute("DELETE FROM device_restrictions WHERE principal_id=?", (target,))
                after = [{"token_id": item["token_id"], "scopes": sorted(item["own_scopes"])} for item in tokens]
            self.db.audit(connection, actor=actor, event_type="TOKEN_SCOPES_CHANGED", reason=f"a device was made {mode}", controller_version=__version__, policy_version=POLICY,
                          details={"device": target, "mode": mode, "scopes_before": before, "scopes_after": after})
        self.sessions.revalidate_all()
        return {"device": target, "access": mode, "scopes_before": before, "scopes_after": after}

    def _v_attach(self, target: str, params: dict[str, Any]) -> None:
        self._v_device(target, {})
        self._only(params, {"account"})
        if not isinstance(params.get("account"), str) or not params["account"].strip():
            raise AdminInvalid("params.account is the account's name or id.")

    def _p_attach(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        self._need_human_device(target)
        account = self._account(params["account"])
        current = self._device_account(target)
        blocked = (f"{target} already belongs to {current['name']}. Detach it first." if current is not None and current["account_id"] != account["account_id"] else
                   f"{target} already belongs to {account['name']}." if current is not None else
                   f"The account {account['name']} is not active." if account["state"] != "active" or account["removed"] else None)
        return _preview(f"Attach {target} to {account['name']}", [f"Device {target}: belongs to nobody → belongs to {account['name']}", "Its past requests become the account's; nothing is rewritten."], blocked=blocked, confirm="Attach the device")

    def _x_attach(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        done = self.accounts.attach(target, params["account"], actor=principal.principal_id)
        self.sessions.revalidate_all()
        return {"device": target, "account": done["account"], "unchanged": done["unchanged"]}

    def _p_detach(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        self._need_human_device(target)
        current = self._device_account(target)
        blocked = f"{target} does not belong to an account." if current is None else self._last_device_block(target, "detach it from its account")
        mine = self._you(principal, device=target)
        return _preview(f"Detach {target}", [f"Device {target}: belongs to {'nobody' if current is None else current['name']} → belongs to nobody",
                                             "It then sees and changes only what it asked for itself. Its past requests stay as they are."],
                        warnings=["This is the device you are using: your admin session ends."] if mine else [], blocked=blocked, ends_session=mine, confirm="Detach the device")

    def _x_detach(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refusal = self._last_device_block(target, "detach it from its account")
        if refusal:
            raise AdminError(refusal)
        done = self.accounts.detach(target, actor=principal.principal_id)
        self.sessions.revalidate_all()
        return {"device": target, "was": done["account"], "unchanged": done["unchanged"]}

    # ================================================================================================= passwords, setup codes and sessions (Stage 17a.4)
    def _v_setup(self, target: str, params: dict[str, Any]) -> None:
        self._need_account_id(target)
        self._only(params, {"origin"})
        self._checked_origin(params.get("origin"))

    def _v_reset(self, target: str, params: dict[str, Any]) -> None:
        self._need_account_id(target)
        self._only(params, {"clear_authenticator", "origin"})
        if params.get("clear_authenticator") is not None and not isinstance(params["clear_authenticator"], bool):
            raise AdminInvalid("params.clear_authenticator is true or false.")
        self._checked_origin(params.get("origin"))

    def _v_session_target(self, target: str, params: dict[str, Any]) -> None:
        if not SESSION_ID.fullmatch(target):
            raise AdminInvalid("The target of this change is a sign-in session id: 16 lowercase hex characters (the admin page fills it in).")
        self._only(params, set())

    def _f_credentials(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._account(target)
        status = self.credentials.status_of(account["account_id"])
        return {"account_id": account["account_id"], "name": account["name"], "state": account["state"], "removed": account["removed"], "has_password": status["has_password"],
                "authenticator": status["authenticator"], "setup_code": status["setup_code"],
                "sessions": sorted(item["session_id"] for item in self.credentials.sessions_of(account["account_id"])),
                "params": {key: params.get(key) for key in ("clear_authenticator",)}}

    @staticmethod
    def _unusable(account: Mapping[str, Any]) -> str | None:
        if account["removed"]:
            return f"{account['name']} was removed, so it can no longer be used. Nothing can be changed."
        if account["state"] != "active":
            return f"{account['name']} is disabled. Enable the account first, then issue the code."
        if account.get("provider"):
            return f"{account['name']} signs in through the identity provider, so the account has no password and no setup code."
        return None

    def _mine_session(self, principal: Any, account_id: str) -> bool:
        """Does this administrator sign in with a password session of that account?  Ending or resetting it would end their own session."""
        if principal is None or getattr(principal, "via", "token") != "session":
            return False
        return (self._device_account(principal.principal_id) or {}).get("account_id") == account_id

    def _setup_once(self, done: Mapping[str, Any], origin: Any) -> dict[str, Any]:
        """The result of issuing a setup code: everything that may be recorded, and (under ``once``) the code, its link and its QR code, returned to the caller only this one time."""
        once = dict(done["once"])
        link = setup_link(str(origin), str(once["setup_code"])) if origin else None
        once["setup_code_link"] = link
        try:
            once["qr_svg"] = qr.encode(link or str(once["setup_code"])).svg()
        except qr.QrTooLong:
            once["qr_svg"] = None
        once["qr_encodes"] = "the sign-in link" if link else "the setup code only"
        return {**{key: value for key, value in done.items() if key != "once"}, "once": once}

    def _p_setup(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account = self._account(target)
        status = self.credentials.status_of(account["account_id"])
        lines = [f"Setup code for {account['name']}: {'a pending code from ' + time_words.words(status['setup_code']['issued_at'], exact=True) + ' → replaced by a new one' if status['setup_code'] else 'none → a new one'}",
                 f"The code works once and for {SETUP_CODE_HOURS} hours. {account['name']} enters it on the sign-in page and chooses a password.",
                 "It is shown once, as text and as a QR code. Only a digest of it is kept." ]
        if status["has_password"]:
            lines.append(f"{account['name']} already has a password. Using the code replaces it and ends every other sign-in of the account; until then the old password keeps working.")
        return _preview(f"Issue a setup code for {account['name']}", lines, blocked=self._unusable(account), confirm="Issue the setup code")

    def _x_setup(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._account(target)
        blocked = self._unusable(account)
        if blocked:
            raise AdminError(blocked)
        try:
            done = self.credentials.issue_setup_code(target, actor=principal.principal_id, origin=self._checked_origin(params.get("origin")))
        except CredentialError as exc:
            raise AdminError(str(exc)) from None
        return self._setup_once(done, params.get("origin"))

    def _p_reset(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account = self._account(target)
        status = self.credentials.status_of(account["account_id"])
        clear = bool(params.get("clear_authenticator"))
        mine = self._mine_session(principal, account["account_id"])
        lines = [f"Password of {account['name']}: {'set → removed (it stops working now)' if status['has_password'] else 'not set → still not set'}",
                 f"Sign-in sessions of {account['name']}: {status['sessions']} → 0 (every one ends now)",
                 f"Setup code: {'a pending code → replaced by a new one' if status['setup_code'] else 'none → a new one'} (once, for {SETUP_CODE_HOURS} hours). {account['name']} uses it to choose a new password."]
        if status["authenticator"] != "none":
            lines.append(f"Authenticator: {'set up → cleared (the person sets it up again afterward)' if clear else 'kept (the person still needs its code to sign in)'}")
        warnings = ["This is your own account: your own sign-in ends as soon as you confirm."] if mine else []
        if status["authenticator"] != "none" and not clear:
            warnings.append("If the person lost their authenticator, choose to clear it as well.")
        return _preview(f"Reset the password of {account['name']}", lines, warnings=warnings, blocked=self._unusable(account), ends_session=mine, confirm="Reset the password")

    def _x_reset(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._account(target)
        blocked = self._unusable(account)
        if blocked:
            raise AdminError(blocked)
        try:
            done = self.credentials.issue_setup_code(target, actor=principal.principal_id, reset=True, clear_authenticator=bool(params.get("clear_authenticator")),
                                                     origin=self._checked_origin(params.get("origin")))
        except CredentialError as exc:
            raise AdminError(str(exc)) from None
        self.sessions.revalidate_all()
        return self._setup_once(done, params.get("origin"))

    def _p_end_sessions(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        account = self._account(target)
        count = len(self.credentials.sessions_of(account["account_id"]))
        mine = self._mine_session(principal, account["account_id"])
        return _preview(f"End every sign-in of {account['name']}", [f"Sign-in sessions of {account['name']}: {count} → 0", "The person signs in again with their password. Passwords and access tokens are untouched."],
                        warnings=["This is your own account: your own sign-in ends as soon as you confirm."] if mine else [],
                        blocked=None if count else f"{account['name']} has no sign-in session to end.", ends_session=mine, confirm="End the sessions")

    def _x_end_sessions(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        done = self.credentials.end_sessions(target, actor=principal.principal_id, reason="an administrator ended them")
        self.sessions.revalidate_all()
        return {"account": {"account_id": done["account_id"], "name": done["account"]}, "sessions_ended": done["sessions_ended"]}

    def _session_row(self, session_id: str) -> Any:
        rows = self.db.query("SELECT s.*,a.name account_name FROM password_sessions s JOIN accounts a ON a.account_id=s.account_id WHERE s.session_id=?", (session_id,))
        if not rows:
            raise AdminError("There is no such sign-in session. The list on the admin page may be out of date: refresh it. Nothing was changed.")
        return rows[0]

    def _f_session_target(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        row = self._session_row(target)
        return {"session_id": target, "account_id": row["account_id"], "ended": row["ended_at"] is not None}

    def _p_end_session(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        row = self._session_row(target)
        mine = principal is not None and getattr(principal, "via", "token") == "session" and getattr(principal, "token_id", None) == SESSION_TOKEN_PREFIX + target
        return _preview(f"End a sign-in of {row['account_name']}", [f"Sign-in on {row['device_label']} ({row['address']}): signed in → ended"],
                        warnings=["This is the sign-in you are using: you will be signed out."] if mine else [], blocked="That sign-in has already ended." if row["ended_at"] else None,
                        ends_session=mine, confirm="End the sign-in")

    def _x_end_session(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            done = self.credentials.end_session(target, actor=principal.principal_id, reason="an administrator ended it")
        except CredentialError as exc:
            raise AdminError(str(exc)) from None
        self.sessions.end(SESSION_TOKEN_PREFIX + target, "the sign-in was ended")
        return {"session_id": target, "ended": done["ended"]}

    # ================================================================================================= sign-in activity
    def _v_block(self, target: str, params: dict[str, Any]) -> None:
        if not re.fullmatch(r"[0-9]{1,12}", target):
            raise AdminInvalid("The target of this change is a sign-in activity row number (the admin page fills it in).")
        self._only(params, set())

    def _sign_in_row(self, target: str) -> dict[str, Any]:
        rows = self.db.query("SELECT audit_id,occurred_at,event_type,details_json FROM audit_events WHERE audit_id=?", (int(target),))
        if not rows or rows[0]["event_type"] != "SIGN_IN":
            raise AdminError("That row is not a sign-in that can be blocked. Only a successful sign-in names an account or a device. Nothing was changed.")
        try:
            body = json.loads(rows[0]["details_json"])
        except ValueError:
            body = {}
        return {"audit_id": int(rows[0]["audit_id"]), "occurred_at": rows[0]["occurred_at"], "details": body if isinstance(body, dict) else {}}

    def _block_plan(self, target: str) -> tuple[str, dict[str, Any] | None, str | None, str | None]:
        row = self._sign_in_row(target)
        account_id = row["details"].get("account_id")
        device = row["details"].get("device") if isinstance(row["details"].get("device"), str) else None
        account = self._account(account_id, missing_ok=True) if account_id else None
        if account is not None:
            return "account", account, device, None
        if device and _DEVICE.fullmatch(device):
            return "device", None, device, None
        return "none", None, None, "That sign-in names neither an account nor a device, so there is nothing to block."

    def _f_block(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        kind, account, device, _why = self._block_plan(target)
        live = [item["token_id"] for item in self._device_tokens(device) if item["status"] == "ACTIVE"] if device else []
        return {"row": int(target), "kind": kind, "account": None if account is None else [account["account_id"], account["state"], account["role"]], "device": device, "active_tokens": live,
                "active_admins": self._active_admins()}

    def _p_block(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        kind, account, device, why = self._block_plan(target)
        if kind == "account":
            assert account is not None
            mine = principal is not None and (self._device_account(principal.principal_id) or {}).get("account_id") == account["account_id"]
            blocked = f"{account['name']} is already disabled." if account["state"] != "active" else self._last_admin_block(account, "blocking this account")
            return _preview(f"Block {account['name']}", [f"Account {account['name']}: {account['state']} → disabled", "Every device of the account is refused until it is enabled again. Nothing is deleted."],
                            warnings=["This is your own account: you would lock yourself out and your admin session ends."] if mine else [], blocked=blocked, ends_session=mine, confirm="Block the account")
        if kind == "device":
            live = [item for item in self._device_tokens(str(device)) if item["status"] == "ACTIVE"]
            blocked = f"{device} has no active token left to revoke." if not live else None
            if not blocked:
                blocked = next((message for item in live if not item["read_only"] for message in [self._last_device_block(str(device), "revoke it", token_id=item["token_id"])] if message), None)
            return _preview(f"Block the device {device}", [f"{len(live)} active token(s) of {device}: active → revoked", "The device has no account, so its tokens are revoked instead."],
                            warnings=["This is the device you are using: your admin session ends."] if self._you(principal, device=str(device)) else [], blocked=blocked,
                            ends_session=self._you(principal, device=str(device)), confirm="Revoke its tokens")
        return _preview("Block this sign-in", [why or "Nothing to block."], blocked=why)

    def _x_block(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        kind, account, device, why = self._block_plan(target)
        actor = principal.principal_id
        if kind == "account":
            assert account is not None
            refusal = self._last_admin_block(account, "blocking this account")
            if refusal:
                raise AdminError(refusal)
            done = self.accounts.set_state(account["account_id"], "disabled", actor=actor)
            self.sessions.revalidate_all()
            return {"blocked": "account", "account": done["name"], "unchanged": done["unchanged"]}
        if kind == "device":
            revoked = []
            for item in self._device_tokens(str(device)):
                if item["status"] != "ACTIVE":
                    continue
                if not item["read_only"]:
                    refusal = self._last_device_block(str(device), "revoke it", token_id=item["token_id"])
                    if refusal:
                        raise AdminError(refusal)
                self.tokens.revoke(item["token_id"], actor=actor, reason="blocked from sign-in activity")
                revoked.append(item["token_id"])
            self.sessions.revalidate_all()
            return {"blocked": "device", "device": device, "tokens_revoked": revoked}
        raise AdminError(why or "There is nothing to block. Nothing was changed.")

    # ================================================================================================= cloud connections (Stage 17a.3)
    def cloud_overview(self, principal: Any = None) -> dict[str, Any]:
        """The Cloud section of the admin page: the setting and the lock with their version, and every repository's access."""
        record = self.settings.current()
        summary = self.cloud.summary()
        can_remove = principal is not None and principal.auth_method == "emergency"
        return {"version": record.version, "readable": record.readable, "problem": record.problem, "state": summary["state"], "line": summary["line"],
                "connections": record.values.get(CONNECTIONS), "air_gapped_lock": bool(record.values.get(LOCK)), "new_projects_default": record.new_projects_default, "changed_at": record.changed_at, "changed_by": record.changed_by,
                "repositories": self.cloud.listing(), "granted_repositories": summary["granted_repositories"], "can_remove_lock": can_remove,
                "lock_removal": lock_removal_message(), "how_to_remove_lock": "forgecommand settings set cloud.air_gapped_lock false"}

    def extra_refusal(self, intent_type: str, params: Mapping[str, Any], principal: Any, target: str | None = None) -> str | None:
        """A refusal that depends on who asks: the air-gapped lock is removed only at the workstation or by the emergency administrator, never from an admin device; and where the
        provider's client secret is read from and sent to (address, client id, secret source, certificate authority file) is set only at the workstation command line."""
        from . import environment_app, environment_requests
        if intent_type in (environment_app.INTENTS | environment_requests.INTENTS) and (principal.auth_method in {"emergency", "local", "socket"} or not principal.is_human):
            return ("Drafting, confirming or starting an environment, or withdrawing its waiting start request, is done by a signed-in administrator on a device because an environment acts across "
                    "registered repositories, so the emergency administrator, an automation token and the workstation's own identity cannot do it. At the workstation use: forgecommand environment inspect (example: forgecommand environment inspect --help). Nothing was changed.")
        if intent_type in ADD_ROLES_INTENTS:
            return add_roles_refusal(principal)
        if intent_type == PICTURES_INTENT:
            return pictures_refusal(principal)
        if intent_type.startswith("admin.models.") and any(name in params for name in connections_module.WORKSTATION_ONLY_FIELDS):
            return EXECUTABLE_WORDS   # whoever asks, and from wherever: the program a connection runs is set only at the workstation command line
        if intent_type in NEW_SECTION_INTENTS:
            return self.policy_extra_refusal(intent_type, target, params, principal)
        if intent_type == "admin.repos.add":
            return self.repo_add_refusal(principal)
        if intent_type in KEY_INTENTS:
            return AdminService.key_entry_refusal(principal)
        if intent_type == "admin.models.test" and (getattr(principal, "via", "token") != "session" or principal.auth_method in {"emergency", "local", "socket"}):
            return ("A hosted connection is checked on the Admin page only by an administrator who has signed in as a person, not from a device token or the workstation's own identity. "
                    "At the workstation use: (example: forgecommand models test hosted-one). Nothing was sent.")
        if intent_type in {"admin.signin.set_oidc", "admin.signin.test_oidc"}:
            if principal.auth_method not in {"local", "socket"} and any(name in params for name in oidc_module.WORKSTATION_ONLY_FIELDS):
                return oidc_module.WORKSTATION_ONLY_WORDS
            return None
        if intent_type != "admin.cloud.set_lock" or principal.auth_method in {"emergency", "local", "socket"}:
            return None
        try:
            wanted = parse_value(LOCK, params.get("value"))      # every spelling the store accepts ("false", "FALSE", " Off", "no", ...) is judged as what it means
        except SettingsError:
            return None                                          # an unparseable value is refused as invalid by the change's own validation
        return None if wanted is True else lock_removal_message()

    @staticmethod
    def _cloud_target(target: str) -> None:
        if target != "cloud":
            raise AdminInvalid("The target of this change is 'cloud'.")

    def _v_cloud(self, target: str, params: dict[str, Any], *, key: str = CONNECTIONS) -> None:
        self._cloud_target(target)
        self._only(params, {"value", "based_on"})
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")
        if "value" not in params:
            raise AdminInvalid("Say the new value (value): on or off for cloud connections, true or false for the lock, local or cloud for the new-project default.")
        try:
            parse_value(key, params["value"])
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None

    def _f_cloud(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self.settings.current()
        # Only the three values a cloud change can move, never the whole stored document (it may hold 256 KiB); the version already binds the state of every other setting.
        return {"version": record.version, "readable": record.readable, "settings": {key: record.values.get(key) for key in _CLOUD_KEYS}, "params": dict(params)}

    def _cloud_update(self, intent_name: str, params: Mapping[str, Any]) -> dict[str, Any]:
        key = {"admin.cloud.set_lock": LOCK, "admin.cloud.set_new_projects_default": NEW_PROJECTS_DEFAULT}.get(intent_name, CONNECTIONS)
        try:
            return {key: parse_value(key, params.get("value"))}
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None

    def _p_cloud(self, target: str, params: dict[str, Any], principal: Any, *, name: str) -> dict[str, Any]:
        update = self._cloud_update(name, params)
        plan = self.settings.plan(update)
        blocked = plan.blocked
        if blocked is None and int(params.get("based_on", -1)) != plan.based_on:
            blocked = OUTDATED
        removing = name == "admin.cloud.set_lock" and not update[LOCK] and plan.before[LOCK]
        if blocked is None and removing and principal is not None and self.extra_refusal(name, {"value": False}, principal):
            blocked = lock_removal_message()
        if name == "admin.cloud.set_lock":
            title, confirm = ("Turn the air-gapped lock on", "Turn the lock on") if update[LOCK] else ("Remove the air-gapped lock", "Remove the lock")
        elif name == "admin.cloud.set_new_projects_default":
            title, confirm = (("Pre-select cloud planning and review for new projects", "Pre-select cloud") if update[NEW_PROJECTS_DEFAULT] == "cloud" else
                              ("Stop pre-selecting cloud for new projects", "Do not pre-select cloud"))
        else:
            title, confirm = ("Turn cloud connections on", "Turn cloud connections on") if update[CONNECTIONS] == "on" else ("Turn cloud connections off", "Turn cloud connections off")
        changes = list(plan.lines) or ["Nothing would change: the setting already has this value."]
        return _preview(title, [*changes, *plan.notes], blocked=blocked, confirm=confirm)

    def _x_cloud(self, principal: Any, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        update = self._cloud_update(name, params)
        try:
            done = self.settings.change(update, based_on=int(params["based_on"]), actor=principal.principal_id, reason="changed on the admin page",
                                        may_remove_lock=principal.auth_method in {"emergency", "local", "socket"})
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        return {"version": done["version"], "was_version": done["was_version"], "settings": {key: done["settings"].get(key) for key in _CLOUD_KEYS}, "changed": done["changed"],
                "unchanged": done["unchanged"], "cloud": self.cloud.summary()}

    # ================================================================================================= unattended renewal setting (FC-QUAL-FAST QF-6c)
    def qualification_overview(self) -> dict[str, Any]:
        """The Unattended renewal card of the admin page: the setting and the settings version a change is based on."""
        record = self.settings.current()
        return {"version": record.version, "readable": record.readable, "problem": record.problem, "unattended_renewal": "on" if record.unattended_renewal else "off"}

    def _v_renewal(self, target: str, params: dict[str, Any]) -> None:
        if target != "qualification":
            raise AdminInvalid("The target of this change is 'qualification'.")
        self._only(params, {"value", "based_on"})
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")
        if "value" not in params:
            raise AdminInvalid("Say the new value (value): on or off.")
        try:
            parse_value(UNATTENDED_RENEWAL, params["value"])
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None

    def _f_renewal(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self.settings.current()
        return {"version": record.version, "readable": record.readable, "settings": {UNATTENDED_RENEWAL: record.values.get(UNATTENDED_RENEWAL)}, "params": dict(params)}

    def _renewal_update(self, params: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return {UNATTENDED_RENEWAL: parse_value(UNATTENDED_RENEWAL, params.get("value"))}
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None

    def _p_renewal(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        update = self._renewal_update(params)
        plan = self.settings.plan(update)
        blocked = plan.blocked
        if blocked is None and int(params.get("based_on", -1)) != plan.based_on:
            blocked = OUTDATED
        on = update[UNATTENDED_RENEWAL] == "on"
        title, confirm = (("Turn unattended renewal on", "Turn unattended renewal on") if on else ("Turn unattended renewal off", "Turn unattended renewal off"))
        changes = list(plan.lines) or ["Nothing would change: the setting already has this value."]
        return _preview(title, [*changes, *plan.notes], blocked=blocked, confirm=confirm)

    def _x_renewal(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        update = self._renewal_update(params)
        try:
            done = self.settings.change(update, based_on=int(params["based_on"]), actor=principal.principal_id, reason="changed on the admin page", may_remove_lock=False)
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        return {"version": done["version"], "was_version": done["was_version"], "settings": {UNATTENDED_RENEWAL: done["settings"].get(UNATTENDED_RENEWAL)},
                "changed": done["changed"], "unchanged": done["unchanged"]}

    # ================================================================================================= project cache settings (PX-11 W3, D5 r1, D6): global only, no per-machine override
    def workers_overview(self) -> dict[str, Any]:
        """The project cache card of the admin page: the worker setting and the settings version a change is based on."""
        record = self.settings.current()
        return {"version": record.version, "readable": record.readable, "problem": record.problem, "project_cache_cap_bytes": record.project_cache_cap_bytes,
                "words": {key: value_words(key, record.values.get(key, DEFAULTS[key])) for key in _CACHE_KEYS}}

    def _v_cache(self, target: str, params: dict[str, Any]) -> None:
        if target != "workers":
            raise AdminInvalid("The target of this change is 'workers'.")
        self._only(params, {"key", "value", "based_on"})
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")
        if params.get("key") not in _CACHE_KEYS:
            raise AdminInvalid(f"Say which setting (key): {' or '.join(_CACHE_KEYS)}.")
        if "value" not in params:
            raise AdminInvalid("Say the new value (value): a size in bytes.")
        try:
            parse_value(params["key"], params["value"])
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None

    def _f_cache(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self.settings.current()
        return {"version": record.version, "readable": record.readable, "settings": {key: record.values.get(key) for key in _CACHE_KEYS}, "params": dict(params)}

    def _cache_update(self, params: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return {str(params.get("key")): parse_value(str(params.get("key")), params.get("value"))}
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None

    def _p_cache(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        update = self._cache_update(params)
        plan = self.settings.plan(update)
        blocked = plan.blocked
        if blocked is None and int(params.get("based_on", -1)) != plan.based_on:
            blocked = OUTDATED
        changes = list(plan.lines) or ["Nothing would change: the setting already has this value."]
        return _preview("Change a project cache setting", [*changes, *plan.notes], blocked=blocked, confirm="Change the setting")

    def _x_cache(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        update = self._cache_update(params)
        try:
            done = self.settings.change(update, based_on=int(params["based_on"]), actor=principal.principal_id, reason="changed on the admin page", may_remove_lock=False)
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        return {"version": done["version"], "was_version": done["was_version"], "settings": {key: done["settings"].get(key) for key in _CACHE_KEYS}, "changed": done["changed"], "unchanged": done["unchanged"]}

    # ================================================================================================= stored API keys (Stage 17b.2, D-040)
    @staticmethod
    def key_entry_refusal(principal: Any) -> str | None:
        """Who may use the Admin page to enter a key, before anything else is looked at: a person signed in with a password or through the identity provider, never a device token, the
        emergency administrator or the workstation's own identity (which has the command line).  The proof of presence and the setting are judged again when the key is entered."""
        if getattr(principal, "via", "token") != "session" or principal.auth_method in {"emergency", "local", "socket"}:
            if principal.auth_method in {"local", "socket", "emergency"}:
                return ("A key is entered on the Admin page only by an administrator who signed in as a person. At the workstation, use the command line: forgecommand secrets add hosted-one "
                        "--source encrypted --host api.example.test (the value is typed with hidden input). Nothing was changed.")
            return ("A key can be entered on the Admin page only by an administrator who has signed in as a person (with a password, or through the identity provider), not from a device "
                    "token. Sign in on this page, or enter the key at the workstation: forgecommand secrets add. Nothing was changed.")
        return None

    def keys_overview(self, principal: Any = None) -> dict[str, Any]:
        """The Keys section of the admin page: every key's name, source, hosts, status, version, stated expiry and users (never a value), the key store setting and whether keys may be
        entered here.  An administrator can always see all of it and choose an existing key for a connection."""
        view = self.keys.overview()
        account = acc.account_of_principal(self.db, principal.principal_id) if principal is not None and getattr(principal, "via", "") == "session" else None
        proof = None
        if account is not None:
            rows = self.db.query("SELECT method FROM password_sessions WHERE session_id=? AND ended_at IS NULL", (str(principal.token_id)[len(SESSION_TOKEN_PREFIX):],))
            proof = None if not rows else ("recent-sign-in" if rows[0]["method"] == "oidc" else "authenticator-code")
        view["entry"] = {"enabled": view["admin_entry"], "proof": proof,
                         "available": bool(view["admin_entry"]) and self.key_entry_refusal(principal) is None if principal is not None else False,
                         "attempts_left": self.keys.attempts_left(account["account_id"]) if account else None, "limit": 5,
                         "how_to_turn_on": ADMIN_ENTRY_ON, "note": ("Keys can be added and rotated on this page." if view["admin_entry"] else
                                                                      "Keys are entered at the workstation (forgecommand secrets add or rotate). A workstation administrator can allow entering them here.")}
        return view

    _KEY_FIELDS = {"add": {"source", "hosts", "expires_on", "mount", "path", "field", "value", "code"}, "rotate": {"hosts", "expires_on", "value", "code"}, "remove": {"code"}}

    def _v_key(self, target: str, params: dict[str, Any], *, verb: str) -> None:
        try:
            checked_name(target)
        except StoredKeyError as exc:
            raise AdminInvalid(str(exc)) from None
        self._only(params, self._KEY_FIELDS[verb])
        if verb == "add" and not isinstance(params.get("source"), str):
            raise AdminInvalid("Say where the key's value comes from (source): systemd, encrypted or openbao.")
        if "hosts" in params:
            try:
                existing = self.keys.store.get(target) if verb == "rotate" else None
                checked_hosts(params["hosts"], existing.purpose if existing is not None else "api")          # (an SSH key's hosts may be addresses; an API key's may not)
            except StoredKeyError as exc:
                raise AdminInvalid(str(exc)) from None
        elif verb == "add":
            raise AdminInvalid("Say which hosts the key may be sent to (hosts): one to eight host names, such as api.example.test.")
        for name, limit in (("value", 4100), ("code", 20), ("expires_on", 10), ("mount", 64), ("path", 400), ("field", 64), ("source", 20)):
            if name in params and params[name] is not None and (not isinstance(params[name], str) or len(params[name]) > limit):
                raise AdminInvalid(f"{name} must be text of at most {limit} characters.")

    def _f_key(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        info = self.keys.store.get(target) if isinstance(target, str) and target else None
        record = self.settings.current()
        return {"key": target, "exists": info is not None, "source": None if info is None else info.source, "hosts": [] if info is None else list(info.hosts),
                "version": None if info is None else info.current_version, "entry_enabled": record.keys_admin_entry}

    def _key_blocked(self, target: str, params: Mapping[str, Any], principal: Any, verb: str, *, executing: bool = False) -> str | None:
        """Why this change cannot be done from the Admin page.  The value is not in a preview (``executing`` is False), so what depends on it is judged when the change is carried out.

        A key is added on the page only with a value the administrator types (kept encrypted, or written to a key store path nothing holds): binding a secret that already exists somewhere
        (a systemd credential, or a key store secret) to hosts is a decision made at the workstation, because no value is typed to prove who is deciding.  The same holds for changing where
        a systemd key may be sent."""
        refusal = self.key_entry_refusal(principal) if principal is not None else None
        if refusal:
            return refusal
        if not self.settings.current().keys_admin_entry:
            return (f"{'Removing' if verb == 'remove' else 'Entering'} a key on the Admin page is turned off. A key is {'removed' if verb == 'remove' else 'entered'} at the workstation (forgecommand secrets {verb}), or an administrator at the workstation can turn this "
                    f"page entry on: {ADMIN_ENTRY_ON}")
        info = self.keys.store.get(target)
        if verb == "add" and info is not None:
            return f"There is already a stored key called `{target}`. Rotate it instead."
        if verb in {"rotate", "remove"} and info is None:
            return f"There is no stored key called `{target}`. The list on the page may be out of date: refresh it."
        if verb == "remove":
            try:
                users = self.keys.users(target, strict=True)
            except KeyUsersUnknown as exc:
                return str(exc)
            return self.keys.in_use_words(target, users, page=True) if users else None
        if verb == "add":
            source = params.get("source")
            if source == "systemd" or (executing and not params.get("value")):
                return (f"On this page a key is added only with a value you type here (kept encrypted in the controller, or written to a key store path that holds nothing yet). Adding a key that "
                        f"already exists somewhere else (a systemd credential, or a secret in the key store) binds it to hosts, which is decided at the workstation: forgecommand secrets add {target} "
                        f"--source {source if source in ('systemd', 'openbao') else 'systemd'} --host {', '.join(checked_hosts(params['hosts'])) if params.get('hosts') else 'api.example.test'}")
        if verb == "rotate" and info is not None and info.source == "systemd" and params.get("hosts"):
            wanted = checked_hosts(params["hosts"])
            if wanted != list(info.hosts):
                return (f"Where the systemd key `{target}` may be sent is changed only at the workstation, because no value is typed here to prove who is deciding: "
                        f"forgecommand secrets rotate {target} {' '.join('--host ' + host for host in wanted)}")
        return None

    def _p_key(self, target: str, params: dict[str, Any], principal: Any, *, verb: str) -> dict[str, Any]:
        """What entering a key will do, in words.  The value is not part of a preview (a preview is read with a GET, and an address never carries a key); the form sends it, with the
        proof of presence, only in the body of the POST that carries the change out."""
        blocked = self._key_blocked(target, params, principal, verb)
        info = self.keys.store.get(target)
        hosts = checked_hosts(params["hosts"]) if params.get("hosts") else (list(info.hosts) if info else [])
        users = self.keys.users(target)
        if verb == "remove":
            changes = [f"Remove the stored key `{target}` ({info.source if info else '?'}) and every version of it kept in the controller.",
                       "Nothing is sent to any provider. Anything that needs the key afterward (a connection you add later) needs a key entered again.",
                       *([f"It is used by {', '.join(users)}, so it cannot be removed until that is changed or removed."] if users else
                          ["What uses it could not be checked, so it cannot be removed now."] if blocked and "could not be read" in blocked else ["Nothing uses it now."])]
            warnings = ["You confirm with your current authenticator code (a password account) or a sign-in from the last five minutes (a single-sign-on account). Five attempts per account per hour."]
            return _preview(f"Remove the stored key {target}", changes, warnings=warnings, blocked=blocked, confirm="Remove the key")
        if verb == "add":
            source = str(params.get("source"))
            changes = [f"Add the stored key `{target}`: source {source}.", f"It may be sent only to: {', '.join(hosts)}.", f"Stated expiry: {params.get('expires_on') or 'none'}.",
                       "The value you type is " + ("stored encrypted in the controller's database" if source == "encrypted" else "written to the key store" if source == "openbao" and params.get("value") else
                                                   "not typed here: the controller reads it from its source") + ", and is never shown again."]
            title, confirm = f"Add the stored key {target}", "Add the key"
        else:
            changes = [f"Put a new value in the stored key `{target}` ({info.source if info else '?'}).",
                       f"It is checked with one small call (the provider's model list, no prompt) for each of: {', '.join(users) or 'nothing yet (no connection uses it)'}.",
                       "Only if every check passes is it switched in and the old one retired; if any fails nothing changes."]
            if params.get("hosts"):
                changes.append(f"Its hosts become: {', '.join(hosts)} (now {', '.join(info.hosts) if info else '?'}).")
            title, confirm = f"Rotate the stored key {target}", "Rotate the key"
        warnings = ["You confirm with your current authenticator code (a password account) or a sign-in from the last five minutes (a single-sign-on account). Five attempts per account per hour."]
        return _preview(title, changes, warnings=warnings, blocked=blocked, confirm=confirm)

    def _x_key(self, principal: Any, target: str, params: dict[str, Any], *, verb: str) -> dict[str, Any]:
        """Enter or rotate a key for a person at the Admin page.  The proof of presence is judged here, from durable state, whatever the preview said.  The result holds the key as every
        page shows it, never a value."""
        refusal = self._key_blocked(target, params, principal, verb, executing=True)
        if refusal:
            raise AdminError(refusal)
        session_id = str(principal.token_id)[len(SESSION_TOKEN_PREFIX):]
        rows = self.db.query("SELECT * FROM password_sessions WHERE session_id=? AND ended_at IS NULL", (session_id,))
        account = acc.account_of_principal(self.db, principal.principal_id)
        if not rows or account is None:
            raise AdminError("This sign-in is not a person's live sign-in, so no key was entered. Sign in again. Nothing was changed.")
        presence = self.keys.admin_entry_gate(account=account, session=dict(rows[0]), code=params.get("code"), credentials=self.credentials, removing=verb == "remove")
        value = params.get("value")
        source = str(params.get("source")) if verb == "add" else None
        if verb == "remove":
            try:
                done = self.keys.remove(target, actor=principal.principal_id, page=True)
            except StoredKeyError as exc:
                raise AdminError(str(exc)) from None
            self.keys.store.settle_attempt(str(account["account_id"]))
            return {"key": {"name": target, "removed": True}, "presence": presence, "status": done.get("status"), "notes": []}
        if verb == "add":
            ref = {name: params.get(name) for name in ("mount", "path", "field")} if source == "openbao" else None
            done = self.keys.add(target, source=source, hosts=params.get("hosts"), expires_on=params.get("expires_on"), source_ref=ref, value=value or None, actor=principal.principal_id,
                                 entered_via="admin-page", presence=presence)
        else:
            expiry = (params.get("expires_on") or None) if "expires_on" in params else "unchanged"       # an empty date clears the stated expiry; no date leaves it
            done = self.keys.rotate(target, value=value or None, hosts=params.get("hosts") or None, expires_on=expiry, actor=principal.principal_id, entered_via="admin-page", presence=presence)
        self.keys.store.settle_attempt(str(account["account_id"]))      # (the attempt was counted before the proof; this only records that it was accepted)
        return {"key": {name: done.get(name) for name in ("name", "source", "hosts", "expires_on", "version", "key_status", "status_words")}, "presence": presence,
                "status": done.get("status"), "notes": done.get("notes", [])}

    # ================================================================================================= model connections (Stage 17b.1)
    job_routes: Callable[[], Any] | None = None      # (set by the intent service: the controller's job lists, which decide what is in use)

    def _connection_jobs(self, record: Any) -> dict[str, Any] | None:
        """``connection_jobs`` for the stored lists, or ``None`` when which entry is in use cannot be worked out (the page then says so, and never guesses)."""
        if not any(connections_module.jobs_using(record.assignments, item["id"]) for item in record.connections):
            return {}
        if self.job_routes is None:
            return None
        try:
            from .job_routes import connection_jobs
            return connection_jobs(self.job_routes().overview())
        except Exception:  # noqa: BLE001 - the card is advisory; never guess
            return None

    def models_overview(self) -> dict[str, Any]:
        """The Models section of the admin page: the connections (never a program path), which jobs use each, and what a new one may be."""
        from .adapter_builtins import HOSTED_APIS, HOSTED_KIND, TOOL_KINDS
        record = self.settings.current()
        usage = {item["id"]: connections_module.jobs_using(record.assignments, item["id"]) for item in record.connections}
        try:
            versions = {info.name: info.current_version for info in self.keys.store.all()}
        except Exception:  # noqa: BLE001 - the version is a courtesy in a line of words
            versions = {}
        shown = []
        for item in record.connections:
            view = {key: value for key, value in item.items() if key != "executable"}
            view.update(description=connections_module.describe({**item, "executable": None}, versions), cloud_route=connections_module.is_cloud(item),
                        used_by=[connections_module.JOB_WORDS[job] for job in usage[item["id"]]], program_set=bool(item.get("executable")))
            if item.get("kind") == "local-model" and item.get("endpoint_id"):      # ECO-D-174: the Status page's reason, only when recorded
                try:
                    from .queries import recorded_endpoint_reason
                    connection = self.db.connect()
                    try:
                        reason = recorded_endpoint_reason(connection, str(item["endpoint_id"]))
                    finally:
                        connection.close()
                except Exception:  # noqa: BLE001 - a courtesy line; an unreadable row shows nothing
                    reason = None
                if reason:
                    view["not_dispatchable_reason"] = reason
            if item.get("kind") == "hosted-api":
                view.update(host=connections_module.base_host(str(item.get("base_url"))), key_version=versions.get(str(item.get("key"))))
            shown.append(view)
        uses = self._connection_jobs(record)
        for view in shown:
            view["job_use"] = None if uses is None else uses.get(view["id"], {"in_use": [], "fallback": [], "first_not_usable": []})
        return {"version": record.version, "readable": record.readable, "problem": record.problem, "connections": shown, "max_connections": connections_module.MAX_CONNECTIONS,
                "kinds": [{"kind": connections_module.LOCAL_MODEL, "words": "A local model: a model endpoint of the Fleet", "cloud_route": False, "efforts": []},
                          *[{"kind": kind, "words": f"An agent command-line tool ({kind}): a cloud route", "cloud_route": True, "efforts": list(info.efforts)} for kind, info in TOOL_KINDS.items()],
                          {"kind": HOSTED_KIND, "words": "A hosted API called with a stored key: a cloud route", "cloud_route": True, "efforts": [],
                           "apis": [{"api": api, "words": info.words, "efforts": list(info.efforts), "default_base_url": info.default_base_url,
                                    "guided_label": info.guided_label, "guided_address_editable": info.guided_address_editable} for api, info in HOSTED_APIS.items()]}],
                "endpoints": [], "changed_at": record.changed_at, "changed_by": record.changed_by,
                "executable_words": "The program a connection runs is set at the workstation command line (forgecommand models add or change, with --executable)."}

    def plan_templates_overview(self) -> list[dict[str, Any]]:
        """The Plan templates card (PX-1d): the newest version of every plan template, as ``PlanTemplates.describe`` shows it (no secret exists in a row).  Reading only, and carried only by the Admin
        overview's ``capabilities`` section: it is not part of any view other readers get."""
        from .plan_templates import PlanTemplates
        try:
            return PlanTemplates(self.db, clock=self._clock).list()
        except Exception:      # noqa: BLE001 - an unreadable ledger shows as no list, never as a guess
            return []

    def capabilities_overview(self) -> dict[str, Any]:
        """The Skills and Tools card (FC-20.6): the registry, each skill's latest check verdicts, each connection's latest probe health and every assignment, and (for this administrators-only overview) the security-assessment connections.  Reading only; never a
        program, an address (a host only), a stored key's name or value, or a package's contents (see ``capability_views``)."""
        from . import capability_views
        provider = getattr(self, "package_store", None)       # (set by the intent service: the stored packages are needed to match each skill's checks to what an agent tool receives)
        view = capability_views.overview(self.db, self.settings.current(), provider() if callable(provider) else None, assessments=True)
        view["plan_templates"] = self.plan_templates_overview()      # (PX-1d: the same opt-in; the shared overview other readers get never carries it)
        return view

    _MODEL_FIELDS = {"kind", "label", "endpoint_id", "model", "effort", "api", "base_url", "key"}

    def _v_model(self, target: str, params: dict[str, Any], *, verb: str) -> None:
        if not isinstance(target, str) or not connections_module.CONNECTION_ID.fullmatch(target):
            raise AdminInvalid("The target of this change is a connection id: 1 to 40 lowercase letters, digits or hyphens.")
        # (the program path is accepted here only so that the refusal can say plainly where it is set; it is never used)
        self._only(params, {"based_on", *connections_module.WORKSTATION_ONLY_FIELDS} | (set() if verb == "remove" else self._MODEL_FIELDS))
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")
        if verb == "add" and params.get("kind") is None:
            raise AdminInvalid("Say what kind of connection this is (kind): " + connections_module.kinds_words() + ".")
        if verb == "change" and not (set(params) & (self._MODEL_FIELDS - {"kind"})):
            raise AdminInvalid("Say what to change: the label, the endpoint, the model, the effort, or for a hosted API its address or key.")
        if verb == "change" and "kind" in params:
            raise AdminInvalid("A connection's kind cannot be changed. Remove it and add a new one.")
        for name in self._MODEL_FIELDS & set(params):
            if params[name] is not None and not isinstance(params[name], str):
                raise AdminInvalid(f"{name} must be text.")

    def _f_models(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self.settings.current()
        found = connections_module.by_id(record.connections).get(target)
        return {"connection": target, "settings_version": record.version, "readable": record.readable, "exists": found is not None,
                "now": None if found is None else connections_module.audit_summary([found])}

    def _model_update(self, target: str, params: Mapping[str, Any], verb: str) -> tuple[dict[str, Any], Any]:
        record = self.settings.current()
        if not record.readable:
            raise AdminInvalid("The stored settings could not be read, so no model connection can be changed until an administrator fixes them (forgecommand settings show).")
        known = connections_module.by_id(record.connections)
        if verb == "add":
            if target in known:
                raise AdminInvalid(f"There is already a model connection called {target!r}. Change it instead.")
            new = {"id": target, **{name: params[name] for name in self._MODEL_FIELDS if params.get(name) not in (None, "")}}
            try:
                items = [*record.connections, connections_module.canonical_connection(new)]
            except connections_module.ConnectionInvalid as exc:
                raise AdminInvalid(str(exc)) from None
        elif verb == "change":
            current = known.get(target)
            if current is None:
                raise AdminInvalid(f"There is no model connection called {target!r}. The list on the page may be out of date: refresh it.")
            changed = dict(current)                                 # (a program path set at the workstation is kept exactly as it is)
            for name in self._MODEL_FIELDS - {"kind"}:
                if name in params:
                    if params[name] not in (None, ""):
                        changed[name] = params[name]
                    elif name == "label":
                        changed["label"] = target
                    else:
                        changed.pop(name, None)
            try:
                items = [connections_module.canonical_connection(changed) if item["id"] == target else item for item in record.connections]
            except connections_module.ConnectionInvalid as exc:
                raise AdminInvalid(str(exc)) from None
        else:
            if target not in known:
                raise AdminInvalid(f"There is no model connection called {target!r}. The list on the page may be out of date: refresh it.")
            items = [item for item in record.connections if item["id"] != target]
        return {MODELS_CONNECTIONS: items}, record

    def _p_model(self, target: str, params: dict[str, Any], principal: Any, *, verb: str) -> dict[str, Any]:
        updates, record = self._model_update(target, params, verb)
        plan = self.settings.plan(updates, record=record)
        blocked = plan.blocked
        if blocked is None and int(params.get("based_on", -1)) != plan.based_on:
            blocked = OUTDATED
        if blocked is None and not plan.changed:
            blocked = "Nothing would change."
        title, confirm = {"add": (f"Add the model connection {target}", "Add the connection"), "change": (f"Change the model connection {target}", "Change the connection"),
                          "remove": (f"Remove the model connection {target}", "Remove the connection")}[verb]
        changes = list(plan.lines) or ["Nothing would change."]
        return _preview(title, [*changes], warnings=list(plan.notes), blocked=blocked, confirm=confirm)

    def _x_model(self, principal: Any, target: str, params: dict[str, Any], *, verb: str) -> dict[str, Any]:
        updates, _record = self._model_update(target, params, verb)
        try:
            done = self.settings.change(updates, based_on=int(params["based_on"]), actor=principal.principal_id, reason="changed on the admin page", may_remove_lock=False)
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        shown: dict[str, Any] = {"version": done["version"], "was_version": done["was_version"], "changed": done["changed"], "unchanged": done["unchanged"], "models": self.models_overview()}
        if verb != "remove":
            shown.update(self._connection_steps(target, updates[MODELS_CONNECTIONS], done["version"]))
        return shown

    def _connection_steps(self, target: str, connections: list[dict[str, Any]], version: Any) -> dict[str, Any]:
        """What the steps after adding or changing a hosted connection carry (FC-ASSIST-KEY AK2a, S4): the connection's identity digest (API, address, model, key name, key's current version),
        the host it talks to and the settings version it is in.  Nothing for a connection that is not a hosted API.  Never a key value."""
        found = connections_module.by_id(connections).get(target)
        if found is None or found.get("kind") != "hosted-api":
            return {}
        identity = self.keys.connection_identity(found)
        return {"connection": target, "connection_digest": self.keys.connection_digest(found), "settings_version": version, "host": connections_module.base_host(identity["base_url"]),
                "key_version": identity["key_version"]}

    def _v_model_test(self, target: str, params: dict[str, Any]) -> None:
        if not isinstance(target, str) or not connections_module.CONNECTION_ID.fullmatch(target):
            raise AdminInvalid("The target of this check is a connection id: 1 to 40 lowercase letters, digits or hyphens.")
        self._only(params, set(connections_module.STEP_PARAMS))
        problem = connections_module.step_params_problem(params)
        if problem is not None:
            raise AdminInvalid(problem)

    def _test_refusal(self, target: str, params: Mapping[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
        """``(why the connection is not tested, the connection)``: it must be stored, be a hosted API, and still be what the person reviewed.  (Cloud off or locked is answered in plain
        words by the test itself, which sends nothing then.)"""
        record = self.settings.current()
        if not record.readable:
            return "The stored settings could not be read, so nothing was sent. An administrator fixes them first (forgecommand settings show).", None
        connection = connections_module.by_id(record.connections).get(target)
        expected, host = params.get("expected_connection"), params.get("consented_host")
        if connection is None:
            if expected is None and host is None:
                return f"There is no model connection called {target!r}. The list on the page may be out of date: refresh it. Nothing was sent.", None
            return self.keys.connection_changed(None, expected=expected, consented_host=host, connection_id=target), None
        if connection.get("kind") != "hosted-api":
            return f"{target!r} is not a hosted API connection, so there is no key to check. Nothing was sent.", connection
        return self.keys.connection_changed(connection, expected=expected, consented_host=host), connection

    def _p_model_test(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        refusal, connection = self._test_refusal(target, params)
        changes = ["Nothing has been sent yet."]
        if connection is not None and connection.get("kind") == "hosted-api":
            changes = [f"Ask the provider at {connections_module.base_host(str(connection.get('base_url')))} for its list of models, using the stored key `{connection.get('key')}`.",
                       "No prompt, repository data or key value is sent; the answer says whether the key is accepted and the model is listed."]
            refusal = refusal or self.keys.cloud_off_words()
        return _preview(f"Check the connection {target}", changes, blocked=refusal, confirm="Check the connection")

    def _x_model_test(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refusal, connection = self._test_refusal(target, params)
        if refusal is not None or connection is None:
            raise AdminError(refusal or "Nothing was sent.")
        shown = self.keys.test_connection(connection)          # (it says in plain words, and sends nothing, when cloud connections are off or locked)
        return {**shown, "settings_version": self.settings.current().version, "connection_digest": self.keys.connection_digest(connection)}

    # ================================================================================================= sign-in with an identity provider (Stage 17a.5)
    def _redirect_origins(self) -> list[str]:
        """The dashboard addresses the listener was started for (``--api-allow-origin``)."""
        return sorted({item.rstrip("/") for item in self._allowed_origins() if isinstance(item, str) and item})

    def _redirect_origin(self) -> str | None:
        """The one dashboard address a provider returns people to when there is exactly one; with several, which one depends on the request (see ``IntentService.oidc_start``)."""
        origins = self._redirect_origins()
        return origins[0] if len(origins) == 1 else None

    def oidc_overview(self) -> dict[str, Any]:
        """The Sign-in section of the admin page: whether a provider is set up and how, who signed in through it, and the addresses to register with the provider."""
        view = self.oidc.overview()
        origins = self._redirect_origins()
        view.update(redirect_address=None if len(origins) != 1 else origins[0] + "/sign-in", redirect_addresses=[item + "/sign-in" for item in origins],
                    command="forgecommand sign-in oidc configure", workstation_only_fields=list(oidc_module.WORKSTATION_ONLY_FIELDS))
        return view

    def _oidc_check_shape(self, target: str, params: Mapping[str, Any], *, based_on: bool) -> dict[str, Any]:
        """The shape of an oidc change's params, and its fields checked by themselves; returns the fields that were given."""
        if target != "sign_in":
            raise AdminInvalid("The target of this change is 'sign_in'.")
        self._only(params, set(OIDC_FIELDS) | {"based_on"})
        if based_on:
            version = params.get("based_on")
            if isinstance(version, bool) or not isinstance(version, int) or version < 0:
                raise AdminInvalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")
        given = {key: value for key, value in params.items() if key in OIDC_FIELDS}
        stored = self.settings.current().oidc
        trial = {**(stored if stored is not None else _EXAMPLE_OIDC), **given}
        try:
            oidc_module.canonical_config(trial)
        except OidcError as exc:
            raise AdminInvalid(str(exc)) from None
        return given

    def _oidc_config(self, target: str, params: Mapping[str, Any], principal: Any, *, based_on: bool) -> dict[str, Any]:
        """The provider setting a change would produce: what is saved, with the fields given laid over it.  From an admin device (not the workstation) only the fields that do not
        decide where the secret goes may be given, and only when the setting was first made at the workstation; the stored address, client id, secret source and CA file are reused."""
        given = self._oidc_check_shape(target, params, based_on=based_on)
        stored = self.settings.current().oidc
        local = principal is not None and principal.auth_method in {"local", "socket"}
        if not local:
            if any(name in given for name in oidc_module.WORKSTATION_ONLY_FIELDS):
                raise AdminError(oidc_module.WORKSTATION_ONLY_WORDS)
            if stored is None:
                raise AdminError("Sign-in with an identity provider must first be set up at the workstation (forgecommand sign-in oidc configure), because that is where the address of the "
                                 "provider and the place the client secret is read from are chosen. After that, groups, scopes and the button can be changed here. Nothing was changed.")
        try:
            return oidc_module.canonical_config({**(stored or {}), **given})
        except OidcError as exc:
            raise AdminError(str(exc)) from None

    def _v_oidc_set(self, target: str, params: dict[str, Any]) -> None:
        self._oidc_check_shape(target, params, based_on=True)

    def _v_oidc_test(self, target: str, params: dict[str, Any]) -> None:
        self._oidc_check_shape(target, params, based_on=False)

    def _v_oidc_disable(self, target: str, params: dict[str, Any]) -> None:
        if target != "sign_in":
            raise AdminInvalid("The target of this change is 'sign_in'.")
        self._only(params, {"based_on"})
        if isinstance(params.get("based_on"), bool) or not isinstance(params.get("based_on"), int) or params["based_on"] < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Reload the page and try again.")

    def _f_oidc(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self.settings.current()
        return {"version": record.version, "readable": record.readable, "oidc": oidc_module.audit_summary(record.oidc), "params": {key: params.get(key) for key in sorted(params)}}

    def _prepare_oidc(self, principal: Any, target: str, params: dict[str, Any]) -> None:
        """The network test of a setting, run before the execution lock is taken (it can take many seconds when a provider is slow, and the lock is shared with scheduling).  Its result
        is used by the execute step of the same request; a setting that cannot even be formed is left for the execute step to refuse."""
        self._prepared.value = None
        try:
            config = self._oidc_config(target, params, principal, based_on=False)
        except ConductorError:
            return
        self._prepared.value = self.oidc.test(config, origin=self._redirect_origin())

    def _take_prepared(self, config: Mapping[str, Any]) -> dict[str, Any] | None:
        report = getattr(self._prepared, "value", None)
        self._prepared.value = None
        return report if isinstance(report, dict) and report.get("config_digest") == oidc_module.config_digest(config) else None

    def _no_other_admin_warning(self, before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> list[str]:
        """Say so when a change would leave no administrator who can sign in without the provider (the emergency administrator and the workstation stay the way back)."""
        lost = set((before or {}).get("admin_groups", [])) - set((after or {}).get("admin_groups", []))
        if after is not None and not lost:
            return []
        rows = self.db.query("SELECT COUNT(*) FROM accounts a WHERE a.role='admin' AND a.state='active' AND NOT EXISTS (SELECT 1 FROM oidc_identities i WHERE i.account_id=a.account_id) "
                             "AND NOT EXISTS (SELECT 1 FROM account_removals r WHERE r.account_id=a.account_id)")
        if rows[0][0]:
            return []
        return ["After this, no administrator signs in without the identity provider: the administrators now come from the provider's groups. If the provider becomes unreachable or the "
                "groups are wrong, nobody could use this page. The emergency administrator (set up at the workstation with forgecommand admin emergency init) and the workstation "
                "command line are the way back; create a local administrator account first if you want another."]

    def _p_oidc_set(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        config = self._oidc_config(target, params, principal, based_on=True)
        plan = self.settings.plan({SIGN_IN_OIDC: config})
        blocked = plan.blocked
        if blocked is None and int(params["based_on"]) != plan.based_on:
            blocked = OUTDATED
        lines = [*plan.lines] or ["Nothing would change: the setting already has these values."]
        lines.append("Before it is saved, the controller tests it: it reads the client secret, fetches the provider's settings over TLS and checks that the provider accepts this client. "
                     "A setting that does not pass is not saved.")
        title = f"Turn on sign-in with {config['label']}" if plan.before[SIGN_IN_OIDC] is None else f"Change sign-in with {config['label']}"
        return _preview(title, [*lines, *plan.notes], warnings=self._no_other_admin_warning(plan.before[SIGN_IN_OIDC], config), blocked=blocked, confirm="Test and save")

    def _x_oidc_set(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        config = self._oidc_config(target, params, principal, based_on=True)
        report = self._take_prepared(config)
        try:
            done = self.oidc.configure(config, based_on=int(params["based_on"]), actor=principal.principal_id, reason="sign-in provider set on the admin page", origin=self._redirect_origin(),
                                       report=report)
        except (OidcError, SettingsError) as exc:
            raise AdminError(str(exc)) from None
        self.sessions.revalidate_all()
        return {"version": done["version"], "was_version": done["was_version"], "changed": done["changed"], "unchanged": done["unchanged"], "sessions_ended": done["sessions_ended"],
                "sign_in_provider": self.oidc_overview()}

    def _p_oidc_test(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        config = self._oidc_config(target, params, principal, based_on=False)
        host = oidc_module.urllib.parse.urlsplit(config["issuer"]).netloc
        return _preview(f"Test sign-in with {config['label']}",
                        [f"The controller will contact {host} over TLS: it reads the client secret, fetches the provider's settings and sends the provider one made-up test code to see that it accepts this client.",
                         "Nothing is saved and nobody is signed in."], confirm="Run the test")

    def _x_oidc_test(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        config = self._oidc_config(target, params, principal, based_on=False)
        report = self._take_prepared(config) or self.oidc.test(config, origin=self._redirect_origin())
        return {"ok": report["ok"], "summary": report["summary"], "steps": report["steps"], "redirect_address": report["redirect_address"]}

    def _p_oidc_disable(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        plan = self.settings.plan({SIGN_IN_OIDC: None})
        blocked = plan.blocked
        if blocked is None and not plan.changed:
            blocked = "Sign-in with an identity provider is already off."
        if blocked is None and int(params["based_on"]) != plan.based_on:
            blocked = OUTDATED
        return _preview("Turn off sign-in with the identity provider", [*plan.lines, *plan.notes], warnings=self._no_other_admin_warning(plan.before[SIGN_IN_OIDC], None) if blocked is None else [],
                        blocked=blocked, confirm="Turn it off")

    def _x_oidc_disable(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            done = self.oidc.disable(based_on=int(params["based_on"]), actor=principal.principal_id, reason="sign-in provider turned off on the admin page")
        except (OidcError, SettingsError) as exc:
            raise AdminError(str(exc)) from None
        self.sessions.revalidate_all()
        return {"version": done["version"], "was_version": done["was_version"], "changed": done["changed"], "unchanged": done["unchanged"], "sessions_ended": done["sessions_ended"],
                "sign_in_provider": self.oidc_overview()}

    # ================================================================================================= emergency
    def _v_emergency(self, target: str, params: dict[str, Any]) -> None:
        if target != "emergency":
            raise AdminInvalid("The target of this change is 'emergency'.")
        self._only(params, set())

    def _f_emergency(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        status = self.emergency.status()
        return {"set_up": status["set_up"], "waiting": status["waiting_for_acknowledgement"], "last_used_at": status["last_used_at"]}

    EMERGENCY_CANNOT_ACKNOWLEDGE = ("The emergency use must be acknowledged by an administrator's own account or at the workstation, not by the emergency session itself.")

    def _p_acknowledge(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        status = self.emergency.status()
        blocked = None if status["waiting_for_acknowledgement"] else "There is no use of the emergency administrator waiting to be acknowledged."
        if principal is not None and principal.auth_method == "emergency":
            blocked = self.EMERGENCY_CANNOT_ACKNOWLEDGE
        return _preview("Acknowledge the emergency administrator's last use", [f"Last used: {status['last_used_at'] or 'never'}", "The red notice on Status goes away. The use stays in the audit trail."],
                        warnings=["Only acknowledge it when you know who used it and why. If you do not, rotate the passphrase on the workstation first: forgecommand admin emergency rotate"], blocked=blocked, confirm="Acknowledge")

    def _x_acknowledge(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if principal.auth_method == "emergency":
            raise AdminError(self.EMERGENCY_CANNOT_ACKNOWLEDGE + " Nothing was changed.")
        done = self.emergency.acknowledge(actor=principal.principal_id)
        return {"acknowledged": done["acknowledged"], "last_used_at": done["last_used_at"]}
