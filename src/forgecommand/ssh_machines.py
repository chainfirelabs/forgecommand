"""SSH machines (Stage 18c, D-037, D-040, D-044, D-046): the stored configuration, what has been proved about it, and the controller's commands for them.

An SSH machine is one machine (``machine_identities.kind = 'SSH'``).  An administrator adds it (it has no enrollment code and no certificate); it starts QUARANTINED, is **checked**
(``ssh-machine check``: the controller connects with the pinned host key, the worker says hello, reports, and passes the same self-test any worker must pass), is approved through the same
``machine approve`` a worker is, passes its D-044 test job over the session, and is then APPROVED.  Every change of its configuration is a new version; the machine is dispatchable only while
its newest version has passed its check and its test job.

Nothing here trusts what a machine says: its report is evidence, its host key is the one an administrator pinned, and its private key is a stored key the controller reads fresh at every connection.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__, remote_identity
from .database import Database, utc_now
from .enrollment import EnrollmentError, self_test_refusal
from .errors import ConductorError
from .key_rules import ssh_public_key
from .machine_ca import MachineAuthorityError, check_machine_id
from .ssh_transport import HostKey, SshProblem, checked_host, checked_port, checked_user, parse_fingerprint, parse_host_key, pin_by_fingerprint

POLICY_VERSION = "ssh-machines"
CHECK_REPORT_SECONDS = 150.0
_FROM = re.compile(r"^[A-Za-z0-9.:,*?!_/-]{1,200}$")
_ROOT = re.compile(r"^/[A-Za-z0-9._+/-]{1,200}$")


class SshMachineError(ConductorError):
    """A plain refusal about an SSH machine.  Nothing was changed."""


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True)
class SshConfig:
    host: str
    port: int
    user: str
    key_name: str
    host_key: HostKey

    @property
    def body(self) -> dict[str, Any]:
        return {"host": self.host, "port": self.port, "user": self.user, "key": self.key_name, "host_key": self.host_key.public()}

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    def public(self) -> dict[str, Any]:
        return self.body

    @classmethod
    def from_stored(cls, text: str) -> "SshConfig":
        body = json.loads(text)
        key = body["host_key"]
        host_key = HostKey(str(key["type"]), str(key["key"]))
        return cls(str(body["host"]), int(body["port"]), str(body["user"]), str(body["key"]), host_key)


@dataclass(frozen=True)
class StoredSsh:
    machine_id: str
    version: int
    config: SshConfig
    digest: str
    created_at: str
    created_by: str


class SshStore:
    def __init__(self, database: Database, *, clock: Callable[[], datetime] | None = None, keys: Callable[[], Any] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self._keys = keys

    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    # ---- reading
    def is_ssh(self, machine_id: str) -> bool:
        return bool(self.db.query("SELECT 1 FROM machine_identities WHERE machine_id=? AND kind='SSH'", (machine_id,)))

    def ids(self) -> list[str]:
        return [str(row["machine_id"]) for row in self.db.query("SELECT machine_id FROM machine_identities WHERE kind='SSH' ORDER BY machine_id")]

    def identity(self, machine_id: str) -> sqlite3.Row:
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=? AND kind='SSH'", (machine_id,))
        if not rows:
            raise SshMachineError(f"No SSH machine called {machine_id!r} has been added. See the ones there are: forgecommand ssh-machine show")
        return rows[0]

    def current(self, machine_id: str) -> StoredSsh:
        self.identity(machine_id)
        rows = self.db.query("SELECT * FROM ssh_machine_configs WHERE machine_id=? ORDER BY version DESC LIMIT 1", (machine_id,))
        return self._stored(rows[0])

    def version(self, machine_id: str, version: int) -> StoredSsh:
        rows = self.db.query("SELECT * FROM ssh_machine_configs WHERE machine_id=? AND version=?", (machine_id, version))
        if not rows:
            raise SshMachineError(f"SSH machine {machine_id} has no configuration version {version}.")
        return self._stored(rows[0])

    @staticmethod
    def _stored(row: sqlite3.Row) -> StoredSsh:
        return StoredSsh(str(row["machine_id"]), int(row["version"]), SshConfig.from_stored(row["config_json"]), str(row["config_digest"]), str(row["created_at"]), str(row["created_by"]))

    def versions(self, machine_id: str) -> list[dict[str, Any]]:
        return [{"version": row["version"], "digest": row["config_digest"], "created_at": row["created_at"], "created_by": row["created_by"], "reason": row["reason"]}
                for row in self.db.query("SELECT version,config_digest,created_at,created_by,reason FROM ssh_machine_configs WHERE machine_id=? ORDER BY version DESC LIMIT 20", (machine_id,))]

    def _refuse_duplicate(self, machine_id: str, config: "SshConfig") -> None:
        """Two machine records that reach the same account at the same address and port would share one worker folder (and its jobs): the second is refused while the first is not refused or revoked."""
        for other in self.ids():
            if other == machine_id or self.identity(other)["state"] in ("REFUSED", "REVOKED"):
                continue
            theirs = self.current(other).config
            if (theirs.host, theirs.port, theirs.user) == (config.host, config.port, config.user):
                raise SshMachineError(f"The SSH machine {other} already reaches {config.user}@{config.host} port {config.port}, and one worker account serves one machine. To replace {other}, revoke it first "
                                      f"(forgecommand machine revoke --machine-id {other} --actor operator --reason 'replaced'); to run a second worker on that machine, give it its own account and folder. Nothing was changed.")

    # ---- the pieces of a configuration
    def _check_key(self, key_name: str, host: str) -> None:
        if self._keys is None:
            return
        store = self._keys()
        info = store.get(key_name)
        if info is None:
            raise SshMachineError(f"There is no stored key called `{key_name}`. Store the machine's SSH key first: forgecommand secrets add {key_name} --purpose ssh --source encrypted --host {host} "
                                  "(type or pipe the private key). Nothing was changed.")
        refusal = store.refusal_for_use(key_name, host, "ssh")
        if refusal is not None:
            raise SshMachineError(f"The stored key `{key_name}` cannot be used for this machine: {refusal[1]}. Nothing was changed.")

    def _key_still_stored(self, connection: sqlite3.Connection, key_name: str) -> None:
        """The same existence check as ``_check_key``, read on the write transaction's own connection: a stored key removed (also one write transaction) between the first check and this
        write cannot leave a machine that names a key that is gone.  Either the machine is saved first (and the removal refuses, naming it) or the removal commits first (and this refuses)."""
        if self._keys is None:
            return
        if connection.execute("SELECT 1 FROM api_keys WHERE name=?", (key_name,)).fetchone() is None:
            raise SshMachineError(f"There is no stored key called `{key_name}`, so nothing was saved (it may have just been removed). Store the machine's SSH key first: "
                                  f"forgecommand secrets add {key_name} --purpose ssh --source encrypted (type or pipe the private key). Nothing was changed.")

    def resolve_host_key(self, host: str, port: int, *, line: str | None, fingerprint: str | None, scanner: Callable[..., list[HostKey]] | None = None,
                         pin: Callable[..., HostKey] | None = None) -> HostKey:
        """The host key to pin: the whole line an administrator gave, or the one key of the machine whose fingerprint they gave (never a key nobody checked)."""
        if bool(line) == bool(fingerprint):
            raise SshMachineError("Give the machine's host key before the first connection, either as the whole public key line (--host-key 'ssh-ed25519 AAAA...') or as its fingerprint "
                                  "(--host-key-fingerprint SHA256:...), not both. ForgeCommand never trusts a key just because the machine showed it. Nothing was changed.")
        try:
            if line:
                return parse_host_key(line)
            fp = parse_fingerprint(fingerprint)
            if fp is None:
                raise SshMachineError(f"{str(fingerprint)[:70]!r} is not a fingerprint. It looks like SHA256: and 43 more characters (print it on the machine with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). "
                                      "Nothing was changed.")
            return (pin or pin_by_fingerprint)(host, port, fp)
        except SshProblem as exc:
            raise SshMachineError(str(exc)) from None

    # ---- adding and changing
    def add(self, machine_id: str, *, host: Any, port: Any, user: Any, key_name: str, host_key: HostKey, actor: str, reason: str) -> dict[str, Any]:
        try:
            machine_id = check_machine_id(machine_id)
            config = SshConfig(checked_host(host), checked_port(port), checked_user(user), str(key_name), host_key)
        except (MachineAuthorityError, SshProblem) as exc:
            raise SshMachineError(str(exc)) from None
        self._check_key(config.key_name, config.host)
        self._refuse_duplicate(machine_id, config)
        now = _iso(self.now())
        digest = config.digest
        with self.db.transaction() as connection:
            self._key_still_stored(connection, config.key_name)
            if connection.execute("SELECT 1 FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone() is not None:
                raise SshMachineError(f"A machine called {machine_id} already exists. Choose another ID for the SSH machine (for example {machine_id}-2). Nothing was added.")
            connection.execute(
                "INSERT INTO machine_identities(machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,facts_json,self_test_json,endpoints_json,last_contact_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (machine_id, "SSH", "QUARANTINED", "NONE", None, now, now, "{}", "{}", "[]", None))
            connection.execute("INSERT INTO ssh_machine_configs(machine_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES(?,?,?,?,?,?,?,?)",
                               (machine_id, 1, json.dumps(config.body, sort_keys=True), digest, 0, now, actor[:128], reason[:300]))
            connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES(?,?,?,?,?,?)",
                               (machine_id, "ENROLLED", actor[:128], "an administrator added the SSH machine; it is quarantined until it is checked and approved",
                                json.dumps({"kind": "SSH", "config_digest": digest, "host_key": config.host_key.fingerprint}), now))
            self.db.audit(connection, actor=actor[:128], event_type="SSH_MACHINE_ADDED", reason=reason[:300] or "an SSH machine was added", controller_version=__version__, policy_version=POLICY_VERSION,
                          details={"machine_id": machine_id, "config_digest": digest, "host": config.host, "port": config.port, "user": config.user, "key": config.key_name,
                                   "host_key": config.host_key.fingerprint}, correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        return {"machine_id": machine_id, "version": 1, "config_digest": digest, "state": "QUARANTINED", "host_key_fingerprint": config.host_key.fingerprint}

    def change(self, machine_id: str, *, host: Any = None, port: Any = None, user: Any = None, key_name: str | None = None, host_key: HostKey | None = None, actor: str,
               reason: str) -> dict[str, Any]:
        identity = self.identity(machine_id)
        if identity["state"] in ("REFUSED", "REVOKED"):
            raise SshMachineError(f"{machine_id} is {identity['state'].lower()}, so its configuration cannot change. Add the machine again under a new ID. Nothing was changed.")
        current = self.current(machine_id)
        old = current.config
        try:
            config = SshConfig(checked_host(host) if host is not None else old.host, checked_port(port) if port is not None else old.port, checked_user(user) if user is not None else old.user,
                               key_name if key_name is not None else old.key_name, host_key if host_key is not None else old.host_key)
        except SshProblem as exc:
            raise SshMachineError(str(exc)) from None
        if config.digest == current.digest:
            return {"machine_id": machine_id, "version": current.version, "config_digest": current.digest, "changed": False}
        self._check_key(config.key_name, config.host)
        self._refuse_duplicate(machine_id, config)
        now = _iso(self.now())
        version = current.version + 1
        with self.db.transaction() as connection:
            self._key_still_stored(connection, config.key_name)
            connection.execute("INSERT INTO ssh_machine_configs(machine_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES(?,?,?,?,?,?,?,?)",
                               (machine_id, version, json.dumps(config.body, sort_keys=True), config.digest, current.version, now, actor[:128], reason[:300]))
            # The machine is not dispatchable again until this version has been checked and has passed its test job.
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE machine_id=?", (machine_id,))
            self.db.audit(connection, actor=actor[:128], event_type="SSH_MACHINE_CHANGED", reason=reason[:300] or "an SSH machine's configuration changed", controller_version=__version__,
                          policy_version=POLICY_VERSION, details={"machine_id": machine_id, "version": version, "config_digest": config.digest, "was": current.digest,
                                                                   "host_key": config.host_key.fingerprint, "host_key_was": old.host_key.fingerprint},
                          correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        return {"machine_id": machine_id, "version": version, "config_digest": config.digest, "changed": True, "host_key_changed": config.host_key.fingerprint != old.host_key.fingerprint}

    # ---- what has been proved
    def record_check(self, machine_id: str, stored: StoredSsh, kind: str, outcome: str, details: Mapping[str, Any], *, job_id: str | None = None, actor: str = "controller") -> int:
        with self.db.transaction() as connection:
            cursor = connection.execute(
                "INSERT INTO ssh_checks(machine_id,config_version,config_digest,kind,outcome,job_id,details_json,checked_at,checked_by) VALUES(?,?,?,?,?,?,?,?,?)",
                (machine_id, stored.version, stored.digest, kind, outcome, job_id, json.dumps(dict(details), sort_keys=True)[:16000], _iso(self.now()), actor[:128]))
            self.db.audit(connection, actor=actor[:128], event_type="SSH_MACHINE_CHECKED" if kind == "CHECK" else "SSH_MACHINE_TEST_JOB", reason=f"an SSH machine {kind.lower()} {outcome.lower()}",
                          controller_version=__version__, policy_version=POLICY_VERSION, details={"machine_id": machine_id, "version": stored.version, "job_id": job_id},
                          correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED" if outcome == "PASSED" else "FAILED"})
            return int(cursor.lastrowid)

    def latest(self, machine_id: str, kind: str, version: int | None = None) -> sqlite3.Row | None:
        if version is None:
            rows = self.db.query("SELECT * FROM ssh_checks WHERE machine_id=? AND kind=? ORDER BY check_id DESC LIMIT 1", (machine_id, kind))
        else:
            rows = self.db.query("SELECT * FROM ssh_checks WHERE machine_id=? AND kind=? AND config_version=? ORDER BY check_id DESC LIMIT 1", (machine_id, kind, version))
        return rows[0] if rows else None

    def standing(self, machine_id: str) -> dict[str, Any]:
        """Whether the machine may be given work, and if not, why in plain words with the command that fixes it."""
        identity = self.identity(machine_id)
        stored = self.current(machine_id)
        check = self.latest(machine_id, "CHECK", stored.version)
        test = self.latest(machine_id, "TEST", stored.version)
        approval = json.loads(identity["approval_json"]) if identity["approval_json"] else None
        reasons: list[str] = []
        closed = identity["state"] in ("REFUSED", "REVOKED")      # (check, change and approval are refused from here on, so no command for them is offered)
        if closed:
            reasons.append(f"the machine is {identity['state'].lower()}. It cannot be approved, checked or changed again, and its record stays here; to use that computer again, add it under a new ID (forgecommand ssh-machine add)")
        elif identity["state"] != "APPROVED":
            reasons.append(f"the machine is not approved yet (check it first, then: forgecommand machine approve --machine-id {machine_id} ...)")
        if not closed and (check is None or check["outcome"] != "PASSED"):
            reasons.append(f"configuration version {stored.version} has not passed its check (forgecommand ssh-machine check --machine-id {machine_id})" if check is None
                           else f"the check of configuration version {stored.version} did not pass (forgecommand ssh-machine check --machine-id {machine_id})")
        if identity["state"] == "APPROVED" and (test is None or test["outcome"] != "PASSED"):
            reasons.append(f"configuration version {stored.version} has not passed its test job yet (the controller runs it once the check has passed)")
        latest = self.db.query("SELECT state,end_reason FROM ssh_sessions WHERE machine_id=? ORDER BY started_at DESC, rowid DESC LIMIT 1", (machine_id,))
        if not closed and latest and latest[0]["state"] == "FAILED" and str(latest[0]["end_reason"] or "").startswith("host_key_changed"):
            reasons.append("the machine showed a different host key than the one pinned, so no session is open (forgecommand ssh-machine change --machine-id %s --host-key '...')" % machine_id)
        return {"ready": not reasons, "reasons": reasons, "version": stored.version, "config_digest": stored.digest,
                "check": None if check is None else {"outcome": check["outcome"], "checked_at": check["checked_at"]},
                "test": None if test is None else {"outcome": test["outcome"], "checked_at": test["checked_at"], "job_id": test["job_id"]},
                "approved_configuration_version": None if approval is None else approval.get("config_version")}


def authorized_key_line(public_key: str, *, worker_root: str | None, controller: str | None, worker_program: str | None = None) -> dict[str, Any]:
    """The ``authorized_keys`` line for the worker's account: the key, restricted to the one command (the worker's ``stdio``), from the controller's address only, with every forwarding off."""
    root, source, program = worker_root or "<WORKER-ROOT>", controller or "<CONTROLLER-ADDRESS>", worker_program or "<WORKER-PROGRAM>"
    if worker_root is not None and not _ROOT.fullmatch(worker_root):
        raise SshMachineError("The worker's state folder must be an absolute path with only letters, digits and . _ + - / in it (so the line needs no quoting). Nothing was printed.")
    if worker_program is not None and (not _ROOT.fullmatch(worker_program) or not worker_program.endswith("/forgecommand-worker")):
        raise SshMachineError("The worker program must be the full path of its `forgecommand-worker` file on the machine (an absolute path ending in /forgecommand-worker, with only letters, digits and . _ + - / in it). "
                              "The worker's install and `forgecommand-worker setup` print it. Nothing was printed.")
    if controller is not None and not _FROM.fullmatch(controller):
        raise SshMachineError("The controller's address (for `from=`) may hold only letters, digits and . : , * ? ! _ / - (an address, a name or a pattern; several are separated by commas). Nothing was printed.")
    if controller is not None:
        patterns = [item.strip() for item in controller.split(",") if item.strip()]
        if any(item == "*" for item in patterns) or not [item for item in patterns if not item.startswith("!")]:
            raise SshMachineError("The controller's address (for `from=`) must name where the controller connects from. A bare * lets every address in, and a list of only ! exclusions lets every address "
                                  "but those in; give the controller's own address or name instead. Nothing was printed.")
    line = f'restrict,command="{program} --root {root} stdio",from="{source}" {public_key}'
    notes = ["Put this line in the authorized_keys file of the worker's own account on the machine (an account with a locked password and no other use).",
             "`restrict` turns off port forwarding, agent forwarding, X11 and a terminal; `command=` lets this key run only the worker; `from=` lets only the controller's address use it."]
    missing = [(name, option) for name, option, given in (("<WORKER-PROGRAM>", "--worker-program", worker_program), ("<WORKER-ROOT>", "--worker-root", worker_root),
                                                          ("<CONTROLLER-ADDRESS>", "--from", controller)) if given is None]
    if missing:
        notes.append("Replace " + " and ".join(name for name, _option in missing) + " (or print the line again with " + " and ".join(option for _name, option in missing) + "). They are not guessed.")
    return {"line": line, "notes": notes}


def describe_ssh_machine(database: Any, store: SshStore, machine_id: str, *, detail: bool = False, session_state: str | None = None) -> dict[str, Any]:
    from .ssh_sessions import latest_session
    identity = store.identity(machine_id)
    stored = store.current(machine_id)
    standing = store.standing(machine_id)
    approval = json.loads(identity["approval_json"]) if identity["approval_json"] else None
    config = stored.config
    session = latest_session(database, machine_id)
    running = database.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state IN ('GRANTED','ACCEPTED')", (machine_id,))[0][0]
    waiting = database.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state='OFFERED'", (machine_id,))[0][0]
    summary: dict[str, Any] = {
        "machine_id": machine_id, "kind": "SSH", "state": identity["state"], "qualification": identity["qualification"], "host": config.host, "port": config.port, "user": config.user,
        "key": config.key_name, "host_key_type": config.host_key.key_type, "host_key_fingerprint": config.host_key.fingerprint, "configuration_version": stored.version,
        "config_digest": stored.digest, "last_check": standing["check"], "last_test": standing["test"], "ready": standing["ready"], "not_ready_because": standing["reasons"],
        "session": None if session is None else {"state": session["state"], "started_at": session["started_at"], "last_contact_at": session["last_contact_at"], "ended_at": session["ended_at"],
                                                  "words": session["end_reason"], "worker_version": session["worker_version"]},
        "session_words": session_state, "steps_running": int(running), "steps_waiting": int(waiting), "limit": None if approval is None else approval.get("concurrency"),
        "trust_zone": None if approval is None else approval.get("trust_zone"), "repositories": [] if approval is None else approval.get("repositories", []),
        "last_contact_at": identity["last_contact_at"], "approved_configuration_version": None if approval is None else approval.get("config_version"),
    }
    approved = summary["approved_configuration_version"]
    if approved is not None and approved != stored.version:
        summary["approval_note"] = (f"approved for configuration version {approved}; version {stored.version} is the current one, and no step runs on it until it has passed its check and its test job "
                                    "(the approval itself is not changed by a new version)")
    if detail:
        summary.update({"versions": store.versions(machine_id), "facts": json.loads(identity["facts_json"]), "self_test": json.loads(identity["self_test_json"]),
                        "model_endpoints": json.loads(identity["endpoints_json"]), "last_report_at": identity["last_report_at"]})
    return summary


class SshMachineMixin:
    """Mixed into ``Controller``: adding, changing, checking and showing SSH machines, and the maintenance that keeps their test jobs honest."""

    _ssh_store: SshStore | None = None
    ssh_sessions_manager: Any = None          # the SshSessionManager of a running ``serve`` (None in a command run from a terminal)
    _ssh_client_override: Any = None

    @property
    def ssh_machines(self) -> SshStore:
        if self._ssh_store is None:
            self._ssh_store = SshStore(self.db, keys=self._ssh_key_store)
        return self._ssh_store

    def _ssh_key_store(self) -> Any:
        from .key_service import KeyService
        return KeyService(self.db, state_dir=Path(self.settings.database).parent).store

    def ssh_connector(self) -> Any:
        from .ssh_sessions import SshConnector
        override = self._ssh_client_override or {}
        return SshConnector(self.db, self.ssh_machines, self._ssh_key_store, Path(self.settings.database).parent, **override)

    # ---- adding and changing (an administrator, at the workstation)
    def ssh_add(self, machine_id: str, *, host: str, port: int, user: str, key_name: str, host_key: str | None, host_key_fingerprint: str | None, actor: str, reason: str) -> dict[str, Any]:
        try:
            host, port, user = checked_host(host), checked_port(port), checked_user(user)
        except SshProblem as exc:
            raise SshMachineError(str(exc)) from None
        pinned = self.ssh_machines.resolve_host_key(host, port, line=host_key, fingerprint=host_key_fingerprint, pin=getattr(self, "_ssh_pin_override", None))
        added = self.ssh_machines.add(machine_id, host=host, port=port, user=user, key_name=key_name, host_key=pinned, actor=actor, reason=reason)
        added["next"] = [f"forgecommand ssh-machine authorized-key --print --machine-id {added['machine_id']} --worker-program WORKER-PROGRAM --worker-root WORKER-ROOT --from CONTROLLER-ADDRESS",
                         f"forgecommand ssh-machine check --machine-id {added['machine_id']}"]
        return added

    def ssh_change(self, machine_id: str, *, host: str | None, port: int | None, user: str | None, key_name: str | None, host_key: str | None, host_key_fingerprint: str | None, actor: str,
                   reason: str) -> dict[str, Any]:
        current = self.ssh_machines.current(machine_id).config
        pinned = None
        try:
            host = checked_host(host) if host else None
            port = checked_port(port) if port else None
            user = checked_user(user) if user else None
        except SshProblem as exc:
            raise SshMachineError(str(exc)) from None
        if host_key or host_key_fingerprint:
            pinned = self.ssh_machines.resolve_host_key(host or current.host, port or current.port, line=host_key, fingerprint=host_key_fingerprint, pin=getattr(self, "_ssh_pin_override", None))
        changed = self.ssh_machines.change(machine_id, host=host, port=port, user=user, key_name=key_name, host_key=pinned, actor=actor, reason=reason)
        if changed["changed"]:
            changed["next"] = [f"forgecommand ssh-machine check --machine-id {machine_id}"]
            changed["words"] = ("The machine takes no new steps until this version has been checked and has passed its test job again. Steps already running keep running.")
        return changed

    def ssh_authorized_key(self, machine_id: str, *, worker_root: str | None, controller: str | None, worker_program: str | None = None) -> dict[str, Any]:
        stored = self.ssh_machines.current(machine_id)
        keys = self._ssh_key_store()
        info = keys.get(stored.config.key_name)
        if info is None:
            raise SshMachineError(f"The stored key `{stored.config.key_name}` no longer exists, so there is nothing to print. Store the key again: forgecommand secrets add {stored.config.key_name} --purpose ssh --source encrypted --host {stored.config.host}")
        try:
            value = keys.resolve(stored.config.key_name, host=stored.config.host, purpose="ssh").value.reveal()
            public = ssh_public_key(value)
        except ConductorError as exc:
            raise SshMachineError(f"The public key could not be worked out from the stored key `{stored.config.key_name}`: {str(exc)[:200]}") from None
        printed = authorized_key_line(public, worker_root=worker_root, controller=controller, worker_program=worker_program)
        return {"machine_id": machine_id, "key": stored.config.key_name, **printed}

    # ---- checking
    def ssh_check(self, machine_id: str, *, actor: str) -> dict[str, Any]:
        return SshChecker(self).run(machine_id, actor=actor)

    def ssh_show(self, machine_id: str | None = None) -> dict[str, Any]:
        manager = self.ssh_sessions_manager
        if machine_id is None:
            return {"machines": [describe_ssh_machine(self.db, self.ssh_machines, item, session_state=None if manager is None else manager.state_of(item)) for item in self.ssh_machines.ids()]}
        return describe_ssh_machine(self.db, self.ssh_machines, machine_id, detail=True, session_state=None if manager is None else manager.state_of(machine_id))

    # ---- approving (the machine decision, with what only an SSH machine needs)
    def _ssh_approval_extra(self, machine_id: str) -> dict[str, Any]:
        """Before an SSH machine's approval is recorded: its newest configuration must have passed its check.  Returns what the approval records about the machine."""
        stored = self.ssh_machines.current(machine_id)
        check = self.ssh_machines.latest(machine_id, "CHECK", stored.version)
        if check is None or check["outcome"] != "PASSED":
            raise EnrollmentError(f"SSH machine {machine_id} has not passed its check for configuration version {stored.version}. Check it first (forgecommand ssh-machine check --machine-id {machine_id}), "
                                  "then approve it. Nothing was recorded.")
        return {"kind": "SSH", "config_version": stored.version, "config_digest": stored.digest, "host_key_fingerprint": stored.config.host_key.fingerprint}

    def _record_ssh_test(self, machine_id: str, job_id: str | None, outcome: str, verdict: dict[str, Any]) -> None:
        """The test job of an SSH machine, judged: recorded for the configuration version in force when it was made."""
        if not job_id or not self.ssh_machines.is_ssh(machine_id):
            return
        if self.db.query("SELECT 1 FROM ssh_checks WHERE job_id=? AND kind='TEST'", (job_id,)):
            return
        version = self._ssh_test_version(job_id) or self.ssh_machines.current(machine_id).version
        stored = self.ssh_machines.version(machine_id, version)
        if outcome == "PASSED":      # FC-43g2: a passed re-test makes the identity the machine showed its new baseline (recording the same job again changes nothing)
            with self.db.transaction() as connection:
                remote_identity.record_baseline(connection, self.settings, machine_id=machine_id, job_id=job_id, at=utc_now())
        self.ssh_machines.record_check(machine_id, stored, "TEST", outcome, {"checks": verdict.get("checks", [])[:12], "summary": verdict.get("summary")}, job_id=job_id)

    def _ssh_test_version(self, job_id: str) -> int | None:
        """The configuration version a test job was made for: the version of the session it was offered over (a session proves the version it was opened with, and the job runs over it), or,
        when no session record covers the offer, the newest version whose time is not after the offer."""
        rows = self.db.query("SELECT j.machine_id,j.offered_at FROM worker_jobs j WHERE j.job_id=?", (job_id,))
        if not rows:
            return None
        machine_id, offered = rows[0]["machine_id"], rows[0]["offered_at"]
        session = self.db.query("SELECT config_version FROM ssh_sessions WHERE machine_id=? AND state IN ('CONNECTED','ENDED') AND started_at<=? ORDER BY started_at DESC, rowid DESC LIMIT 1", (machine_id, offered))
        if session:
            return int(session[0]["config_version"])
        found = self.db.query("SELECT version FROM ssh_machine_configs WHERE machine_id=? AND created_at<=? ORDER BY version DESC LIMIT 1", (machine_id, offered))
        return int(found[0]["version"]) if found else None

    # ---- the maintenance pass for SSH machines
    def reconcile_ssh_machines(self) -> dict[str, list[str]]:
        """Re-test an approved SSH machine whose new configuration version has passed its check, and judge the test jobs that are over."""
        outcome: dict[str, list[str]] = {"retests": [], "judged": []}
        for machine_id in self.ssh_machines.ids():
            try:
                self._advance_ssh_retest(machine_id, outcome)
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("reconcile_ssh_machines.retest", {"machine_id": machine_id}, exc)
        return outcome

    def _advance_ssh_retest(self, machine_id: str, outcome: dict[str, list[str]]) -> None:
        from .machine_test import MachineTest, MachineTestError
        identity = self.ssh_machines.identity(machine_id)
        if identity["state"] != "APPROVED":
            return
        stored = self.ssh_machines.current(machine_id)
        check = self.ssh_machines.latest(machine_id, "CHECK", stored.version)
        if check is None or check["outcome"] != "PASSED":
            return
        pending = self.db.query(
            "SELECT j.* FROM worker_jobs j WHERE j.machine_id=? AND j.kind='MACHINE_TEST' AND j.offered_at>=? "
            "AND NOT EXISTS (SELECT 1 FROM ssh_checks c WHERE c.job_id=j.job_id AND c.kind='TEST') "
            "AND j.job_id NOT IN (SELECT test_job_id FROM service_restarts WHERE test_job_id IS NOT NULL) ORDER BY j.offered_at DESC LIMIT 1", (machine_id, check["checked_at"]))
        if pending:
            verdict = MachineTest(self).retest_verdict(pending[0])
            if verdict is not None:
                self._record_ssh_test(machine_id, str(pending[0]["job_id"]), "PASSED" if verdict["passed"] else "FAILED",
                                      {**verdict, "summary": "passed" if verdict["passed"] else "did not pass: " + "; ".join(item["detail"] for item in verdict["checks"] if not item.get("ok"))[:300]})
                outcome["judged"].append(machine_id)
                self._refresh_machine_capabilities(machine_id, force=True)
            return
        test = self.ssh_machines.latest(machine_id, "TEST", stored.version)
        if test is not None and (test["outcome"] == "PASSED" or test["check_id"] > check["check_id"]):
            return          # this version passed its test, or its test failed after the check that is in force (a person checks again to try again)
        from .ssh_sessions import session_is_live
        if not session_is_live(self.db, machine_id, now=datetime.now(UTC), version=stored.version):
            return          # the test job runs over a session opened with this very version (an older session proves nothing about it); it begins when that session is up
        try:
            MachineTest(self).begin(machine_id)
        except MachineTestError as exc:
            self.record_row_fault("reconcile_ssh_machines.retest_begin", {"machine_id": machine_id}, exc)
            return
        outcome["retests"].append(machine_id)


class SshChecker:
    """``ssh-machine check``: connect with the pinned host key, take the worker's hello and its first report, and judge the report by the same gate any worker passes.  A machine that already has
    a live session is judged from what that session brought (a second session to the same worker would be refused by the worker, on purpose)."""

    def __init__(self, controller: Any) -> None:
        self.controller = controller
        self.store: SshStore = controller.ssh_machines
        self.db = controller.db

    def run(self, machine_id: str, *, actor: str) -> dict[str, Any]:
        from .ssh_sessions import SessionConnection, latest_session, session_is_live
        import threading as _threading
        stored = self.store.current(machine_id)
        identity = self.store.identity(machine_id)
        if identity["state"] in ("REFUSED", "REVOKED"):
            raise SshMachineError(f"{machine_id} is {identity['state'].lower()}, so there is nothing to check. Nothing was recorded.")
        findings: list[dict[str, Any]] = []
        report: dict[str, Any] | None = None
        controller = self.controller
        now = datetime.now(UTC)
        live = session_is_live(self.db, machine_id, now=now, version=stored.version)
        if not live and session_is_live(self.db, machine_id, now=now):
            opened_with = (latest_session(self.db, machine_id) or {}).get("config_version")
            raise SshMachineError(f"A session to {machine_id} is open with configuration version {opened_with}, but the newest version is {stored.version}. The controller's service reconnects with version "
                                  f"{stored.version} within a few seconds, and that is the connection that proves it. Check again in a few seconds: forgecommand ssh-machine check --machine-id {machine_id}. "
                                  "Nothing was recorded.")
        if live:
            findings.append(_finding("Connection", True, "A session to the machine is open now (the controller's service holds it), so the check uses what that session brought."))
            findings.append(_finding("Host key", True, f"The machine presented the pinned host key ({stored.config.host_key.fingerprint}); a session could not be open otherwise."))
            fresh = identity["last_report_at"] is not None and (datetime.now(UTC) - datetime.fromisoformat(str(identity["last_report_at"]))).total_seconds() <= CHECK_REPORT_SECONDS * 2
            if fresh:
                report = {"self_test": json.loads(identity["self_test_json"]), "endpoints": json.loads(identity["endpoints_json"]), "facts": json.loads(identity["facts_json"])}
            else:
                findings.append(_finding("The worker's report", False, "The worker has not reported recently over the open session.", "Wait a minute for its next report, then check again."))
        else:
            report = self._connect_and_report(machine_id, stored, findings, actor)
        if report is not None:
            refusal = self_test_refusal(report["self_test"])
            findings.append(_finding("Self-test", refusal is None, "The worker passes the same self-test any worker does: the sandbox starts, the network restriction holds and the system folders are read-only." if refusal is None else refusal,
                                     "Fix that on the machine (run `forgecommand-worker self-test` there as the worker's account), then check again."))
            from .machine_test import MachineTest
            usable = [item for item in MachineTest(controller).qualified_endpoints(machine_id) if item["qualified"] and item["healthy"]]
            findings.append(_finding("Qualified model", bool(usable), (f"The machine serves {len(usable)} model endpoint(s) this controller has qualified." if usable else
                                                                      "None of the model endpoints the machine reported is one this controller has qualified (or it is not healthy)."),
                                     "Qualify the model here first (forgecommand qualification run), or have the machine serve a qualified model, then check again."))
        passed = bool(findings) and all(item["ok"] for item in findings)
        self.store.record_check(machine_id, stored, "CHECK", "PASSED" if passed else "FAILED", {"findings": findings, "live_session": live}, actor=actor)
        next_steps: list[str] = []
        if passed and identity["state"] == "QUARANTINED" and identity["approval_json"] is None:
            next_steps.append(f"forgecommand machine approve --machine-id {machine_id} --trust-zone restricted --repository REPOSITORY --concurrency 1 --actor operator --reason 'new machine'")
        return {"machine_id": machine_id, "configuration_version": stored.version, "passed": passed, "findings": findings, "next": next_steps}

    def _connect_and_report(self, machine_id: str, stored: StoredSsh, findings: list[dict[str, Any]], actor: str) -> dict[str, Any] | None:
        import threading as _threading
        from .ssh_sessions import SessionConnection
        controller = self.controller
        connector = controller.ssh_connector()
        try:
            opened = connector.open(machine_id)
        except SshProblem as exc:
            findings.append(_finding("Connection", False, str(exc), "Fix what the words above name, then check again."))
            return None
        findings.append(_finding("Connection", True, f"Connected to {stored.config.host} port {stored.config.port} as {stored.config.user}; the pinned host key matched and the key was accepted."))
        findings.append(_finding("Host key", True, f"The machine presented the pinned host key ({stored.config.host_key.fingerprint})."))
        findings.append(_finding("The worker", True, f"The worker said hello (version {opened.hello.get('worker_version') or 'unknown'})."))
        stopping = _threading.Event()
        service = _check_service(controller)
        connection = SessionConnection(opened, machine_id, controller.enrollment, service, stopping=stopping)
        before = self.db.query("SELECT last_report_at FROM machine_identities WHERE machine_id=?", (machine_id,))[0]["last_report_at"]
        try:
            connection.greet()

            def end_when_reported() -> None:
                connection.report_answered.wait(CHECK_REPORT_SECONDS)
                opened.process.terminate()
            _threading.Thread(target=end_when_reported, daemon=True).start()
            connection.run()
        except Exception as exc:  # noqa: BLE001
            findings.append(_finding("The worker's report", False, f"The session ended before the worker reported ({str(exc)[:160] or type(exc).__name__}).", "Look at the worker's log on the machine, then check again."))
            return None
        finally:
            connection.close()
            opened.process.close()
            opened.key_file.close()
        rows = self.db.query("SELECT facts_json,self_test_json,endpoints_json,last_report_at FROM machine_identities WHERE machine_id=?", (machine_id,))[0]
        if rows["last_report_at"] is None or rows["last_report_at"] == before:
            findings.append(_finding("The worker's report", False, "The worker did not send its report in time.", "Check that the worker program on the machine is the same release as this controller, then check again."))
            return None
        return {"facts": json.loads(rows["facts_json"]), "self_test": json.loads(rows["self_test_json"]), "endpoints": json.loads(rows["endpoints_json"])}


def _check_service(controller: Any) -> Any:
    from .worker_service import WorkerService
    try:
        from .activity import ActivityStore
        activity = ActivityStore(controller.db)
    except ImportError:
        activity = None
    return WorkerService(controller.db, controller.enrollment, controller.settings.runtime_dir, activity=activity, settings=lambda: controller.settings)


def _finding(name: str, ok: bool, words: str, fix: str | None = None) -> dict[str, Any]:
    return {"name": name, "ok": bool(ok), "words": words, "fix": None if ok else fix}
