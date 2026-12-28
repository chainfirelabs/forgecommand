"""Stored keys, end to end (Stage 17b.2, D-027, D-038, D-040): add, rotate, test, remove, and what the Status and Admin pages show.

``key_store`` keeps the keys and reads their values; this module is the lifecycle on top of it, shared by the command line (``forgecommand secrets``), the Admin page (the intents
``admin.keys.add`` and ``admin.keys.rotate``) and the Status page:

* **Rotation tests the new key, not the model** (D-040).  The new value is stored as PENDING; then one small authenticated call (the API's model list, no prompt) is made for **every
  connection that uses the key** (and a login for a key the key store setting uses).  Only when every proof passes does the current version switch and the old one retire.  If any
  fails, the pending version is discarded, nothing changes, and the plain error names the connection and the fixed cause.  A connection's qualification is bound to its provider,
  endpoint and model, not to the key, so it stays valid.
* **A key is bound to hosts.**  Changing them needs the value again (a rotation), and is refused while a connection of the key would be left outside them.
* **Remove** is refused while a connection (or the key store setting) uses the key.
* **Admin page entry** (a product option, off by default): an administrator who is a person (never a device token), with a fresh proof of presence (the current authenticator code for a
  password account; a sign-in within the last five minutes for a single-sign-on account), at most five attempts per account per hour.  The proof is recorded with the version.

Nothing here prints, returns or audits a value.  Every failure is in plain words: what failed, why it matters, what to do next, with the exact command.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import connections as connections_module
from . import credentials as cred
from . import hosted_api, key_rules
from .adapter_builtins import HOSTED_KIND
from .key_store import ENTRY_LIMIT_PER_HOUR, KeyInfo, KeyInvalid, KeyStore, KeyUnavailable, RotationFailed, Secret, StoredKeyError, checked_hosts
from .settings_store import SettingsStore
from .ssh_transport import SshProblem
from .structured_agents import (
    StructuredAgentConfiguration, StructuredAgentError, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut, StructuredAgentUnavailable,
)

RECENT_SIGN_IN_MINUTES = 5
ADMIN_ENTRY_ON = "forgecommand settings set keys.admin_entry on"
STORE_USER = "the key store setting"


UNKNOWN_USERS_WORDS = ("{what} could not be read, so it cannot be told whether anything still uses the stored key `{name}`, and it was not removed; nothing was changed. "
                       "Check the controller's database (forgecommand doctor), then try again.")


class KeyUsersUnknown(StoredKeyError):
    """What uses a key could not be read.  A removal refuses; nothing is assumed."""


class KeyRateLimited(StoredKeyError):
    """Too many attempts to enter a key on the Admin page."""


def cause_of(exc: BaseException) -> str:
    """The fixed words for why a check of a key failed (never what the provider said)."""
    if isinstance(exc, hosted_api.RefusedKey):
        return "the provider refused the new key"
    if isinstance(exc, StructuredAgentRateLimited):
        return "the provider rate-limited the check, so the key could not be proved yet (try again in a moment)"
    if isinstance(exc, StructuredAgentTimedOut):
        return "the provider did not answer in time"
    if isinstance(exc, hosted_api.CloudNotAsked):
        return str(exc)
    if isinstance(exc, StructuredAgentUnavailable):
        return "the provider could not be reached or is not available"
    if isinstance(exc, StructuredAgentConfiguration):
        return "the provider rejected the check (the connection's address may be wrong)"
    if isinstance(exc, StructuredAgentMalformed):
        return "the provider's answer could not be read"
    if isinstance(exc, KeyUnavailable):
        return "the key store could not be used"
    if isinstance(exc, SshProblem):
        return str(exc)[:240]
    return "the check could not be completed"


class KeyService:
    """The keys of one controller.  ``bao`` replaces the key store client and ``hosted_seams`` the hosted API transport (tests)."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, state_dir: str | Path | None = None, environ: Mapping[str, str] | None = None, bao: Any | None = None,
                 hosted_seams: Mapping[str, Any] | None = None, credentials: cred.Credentials | None = None, ssh_prover: Callable[[str, Secret], None] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self.settings = SettingsStore(database, clock=self._clock)
        self.store = KeyStore(database, clock=self._clock, state_dir=state_dir, environ=environ, bao=bao, openbao=lambda: self.settings.current().keys_openbao)
        self.hosted_seams = dict(hosted_seams or {})
        self._ssh_prover = ssh_prover          # proves an SSH key: one connect and hello with it (tests replace it); built from the machine's stored configuration when not given
        self._credentials = credentials
        self._attempts = threading.Lock()

    # ---- who uses a key
    def connections_using(self, name: str, connection: Any | None = None) -> list[dict[str, Any]]:
        return [item for item in self.settings.current(connection).connections if item.get("kind") == HOSTED_KIND and item.get("key") == name]

    def ssh_machines_using(self, name: str, connection: Any | None = None) -> list[dict[str, Any]]:
        """The SSH machines whose newest configuration signs in with this key (the machines that are not refused or revoked), with the host each is reached at.
        A database without the machine tables (an older file) has no SSH machines; any other failure to read raises ``KeyUsersUnknown``: what cannot be looked up is never taken to be nothing."""
        try:
            rows = self.db.query(
                "SELECT c.machine_id,json_extract(c.config_json,'$.host') host FROM ssh_machine_configs c JOIN machine_identities i ON i.machine_id=c.machine_id "
                "WHERE c.version=(SELECT MAX(version) FROM ssh_machine_configs x WHERE x.machine_id=c.machine_id) AND json_extract(c.config_json,'$.key')=? "
                "AND i.state IN ('QUARANTINED','APPROVED') ORDER BY c.machine_id", (name,), connection=connection)
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc):
                return []
            raise KeyUsersUnknown(UNKNOWN_USERS_WORDS.format(name=name, what="the SSH machines")) from None
        except Exception:  # noqa: BLE001 - any other failure is an unknown answer, not an empty one
            raise KeyUsersUnknown(UNKNOWN_USERS_WORDS.format(name=name, what="the SSH machines")) from None
        return [{"machine_id": str(row["machine_id"]), "host": str(row["host"])} for row in rows]

    def tool_servers_using(self, name: str, connection: Any | None = None) -> list[dict[str, Any]]:
        return [item for item in self.settings.current(connection).mcp_connections if isinstance(item, dict) and item.get("auth_key") == name]

    def assessments_using(self, name: str, connection: Any | None = None) -> list[dict[str, Any]]:
        return [item for item in self.settings.current(connection).assessment_connections if isinstance(item, dict) and item.get("auth_key") == name]

    def users(self, name: str, connection: Any | None = None, *, strict: bool = False) -> list[str]:
        """Plain names of everything that uses the key: its model connections, tool-server connections, assessment connections, the SSH machines it signs in to and, for a key the key store logs
        in with, the key store setting.  With ``connection`` (an open write transaction) the stored settings and machine configurations are read inside it, so the answer cannot change before
        the transaction ends.  ``strict`` (what a removal uses) raises ``KeyUsersUnknown`` when the stored settings or the machine records cannot be read; a page or listing (not strict) shows
        what it can read."""
        record = self.settings.current(connection)
        if strict and not record.readable:
            raise KeyUsersUnknown(UNKNOWN_USERS_WORDS.format(name=name, what="the stored settings"))
        out = [f"the connection `{item['id']}`" for item in self.connections_using(name, connection)]
        out += [f"the tool server `{item['id']}`" for item in self.tool_servers_using(name, connection)]
        out += [f"the assessment connection `{item['id']}`" for item in self.assessments_using(name, connection)]
        try:
            out += [f"the SSH machine `{item['machine_id']}`" for item in self.ssh_machines_using(name, connection)]
        except KeyUsersUnknown:
            if strict:
                raise
        config = record.keys_openbao
        if config and name in {config.get("role_id_key"), config.get("secret_id_key")}:
            out.append(STORE_USER)
        return out

    # ---- what is shown
    def view(self, info: KeyInfo) -> dict[str, Any]:
        """A key as every page and command shows it: name, source, hosts, status, version, stated expiry and users.  Never a value."""
        status = self.store.status(info)
        health = self.health(info)
        shown = {**info.view(), "users": self.users(info.name), "status": status["state"], "status_words": status["words"], "days_left": status["days_left"], "fix": status["fix"]}
        if health is not None:
            shown.update(status="needs_entry", status_words=health[1], fix=f"forgecommand secrets rotate {info.name}")
        return shown

    def health(self, info: KeyInfo) -> tuple[str, str] | None:
        """For an encrypted key: can this controller decrypt it?  A database restored on another machine, or a replaced controller key file, cannot, and the key must be entered again."""
        if info.source != "encrypted" or info.current_version is None:
            return None
        try:
            self.store.sealed_ok(info.name)         # (the tag is verified; nothing is decrypted for a page that only needs to know the key can be read here)
        except KeyUnavailable as exc:
            if exc.code in {"CONTROLLER_KEY", "KEY_MISMATCH", "KEY_DAMAGED", "KEY_MISSING"}:
                return (exc.code, f"the stored key `{info.name}` cannot be decrypted on this machine (the controller key file is missing or different, or the database came from another machine), "
                                  f"so it must be entered again here")
        return None

    def overview(self) -> dict[str, Any]:
        record = self.settings.current()
        keys = [self.view(info) for info in self.store.all()]
        return {"keys": keys, "admin_entry": record.keys_admin_entry, "store": record.keys_openbao, "settings_version": record.version, "readable": record.readable, "problem": record.problem}

    def show(self, name: str) -> dict[str, Any]:
        info = self.store.require(name)
        return {**self.view(info), "versions": self.store.versions(name), "connections": [item["id"] for item in self.connections_using(name)]}

    def status_items(self) -> list[dict[str, Any]]:
        """What needs attention on Status: a key the provider refused, one at or past its stated expiry (warned 14 days before), one that must be entered again on this machine."""
        items = []
        for info in self.store.all():
            shown = self.view(info)
            if shown["status"] != "ok":
                items.append({"key": info.name, "state": shown["status"], "words": shown["status_words"], "fix": shown["fix"], "users": shown["users"], "days_left": shown["days_left"]})
        return items

    # ---- the cloud boundary: a provider is asked only while cloud connections are on and the air-gapped lock is off
    def cloud_why_not(self) -> str | None:
        """The short reason cloud is not allowed right now (read fresh each call), or None when it is on.  The transport asks this before every request."""
        state = self.settings.current().state
        if state == "on":
            return None
        return {"locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read", "off": "cloud connections are off"}[state]

    def cloud_off_words(self) -> str | None:
        why = self.cloud_why_not()
        return None if why is None else f"{why}, so the provider was not asked and nothing was sent"

    def _seams(self) -> dict[str, Any]:
        return {**self.hosted_seams, "cloud_check": self.cloud_why_not}

    def _hosts_in_use(self, connection: Any, name: str) -> list[str]:
        """The hosts everything that uses the key is at, read from the newest settings *inside the caller's open transaction* (so a change by another process cannot slip between the check and
        the switch)."""
        row = connection.execute("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1").fetchone()
        if row is None:
            return []
        try:
            document = json.loads(row["document_json"])
        except ValueError:
            return []
        hosts = [connections_module.base_host(str(item.get("base_url"))) for item in document.get("models.connections") or [] if isinstance(item, dict) and item.get("kind") == HOSTED_KIND and item.get("key") == name]
        try:       # the SSH machines whose newest configuration signs in with this key, read inside the same transaction
            for row in connection.execute(
                    "SELECT json_extract(c.config_json,'$.host') host FROM ssh_machine_configs c JOIN machine_identities i ON i.machine_id=c.machine_id "
                    "WHERE c.version=(SELECT MAX(version) FROM ssh_machine_configs x WHERE x.machine_id=c.machine_id) AND json_extract(c.config_json,'$.key')=? AND i.state IN ('QUARANTINED','APPROVED')",
                    (name,)).fetchall():
                hosts.append(str(row["host"]))
        except Exception:  # noqa: BLE001
            pass
        config = document.get("keys.openbao")
        if isinstance(config, dict) and name in {config.get("role_id_key"), config.get("secret_id_key")}:
            hosts.append(key_rules.openbao_host(config))
        return hosts

    # ---- proving a value
    def prove_all(self, name: str, secret: Secret, version: str, hosts: Sequence[str]) -> list[str]:
        """One small authenticated call per connection that uses the key (and a login for a key the key store uses).  ``hosts`` are the hosts the key is, or after the rotation will be, bound to: the value is sent to no other host.  Returns the failures,
        each naming the connection and the fixed cause."""
        failures: list[str] = []
        for machine in self.ssh_machines_using(name):          # an SSH key is proved by one connect and hello per machine that signs in with it (D-040): no provider and no cloud are involved
            try:
                self._prove_ssh(machine["machine_id"], secret, hosts)
            except Exception as exc:  # noqa: BLE001 - a check that cannot be completed is a failed check
                failures.append(f"the SSH machine `{machine['machine_id']}`: {cause_of(exc)}")
        wrong = self._purpose_failures(name)
        if wrong:
            return failures + wrong
        off = self.cloud_off_words()
        if off is not None and self.connections_using(name):
            return [f"the connection `{item['id']}`: {off} (turn cloud connections on at the workstation: forgecommand settings set cloud.connections on)" for item in self.connections_using(name)]
        for connection in self.connections_using(name):
            spec = hosted_api.HostedSpec.from_connection(connection)
            try:
                hosted_api.prove(spec, self.store, secret, version, hosts=hosts, **self._seams())
            except StructuredAgentError as exc:
                failures.append(f"the connection `{connection['id']}`: {cause_of(exc)}")
            except Exception as exc:  # noqa: BLE001 - a check that cannot be completed is a failed check
                failures.append(f"the connection `{connection['id']}`: {cause_of(exc)}")
        config = self.settings.current().keys_openbao
        if config and name in {config.get("role_id_key"), config.get("secret_id_key")}:
            try:
                self._prove_store_login(config, name, secret)
            except KeyUnavailable:
                failures.append(f"{STORE_USER}: the key store did not accept the login with the new value")
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{STORE_USER}: {cause_of(exc)}")
        return failures

    def _purpose_failures(self, name: str) -> list[str]:
        """A connection that (against the rules) names a key that is not an API key is never proved: the value is not sent anywhere."""
        info = self.store.get(name)
        if info is None or info.purpose == "api":
            return []
        return [f"the connection `{item['id']}`: {self.store._purpose_words(info, 'api')}. Nothing was sent" for item in self.connections_using(name)]

    def _prove_ssh(self, machine_id: str, secret: Secret, hosts: Sequence[str] | None = None) -> None:
        if self._ssh_prover is not None:
            self._ssh_prover(machine_id, secret)
            return
        from .ssh_machines import SshStore
        from .ssh_sessions import SshConnector
        SshConnector(self.db, SshStore(self.db), lambda: self.store, self.store.state_dir).prove(machine_id, secret, hosts=hosts)

    def _prove_store_login(self, config: Mapping[str, Any], name: str, secret: Secret) -> None:
        from . import openbao
        host = key_rules.openbao_host(config)
        role = secret if name == config["role_id_key"] else self.store.resolve(str(config["role_id_key"]), host=host).value
        secret_id = secret if name == config["secret_id_key"] else self.store.resolve(str(config["secret_id_key"]), host=host).value
        client = openbao.BaoClient(config, credentials=lambda: (role, secret_id), context=openbao.context_for(config, self.store.state_dir))
        client.login_test(name)

    # ---- adding
    def add(self, name: str, *, source: str, hosts: Any, expires_on: Any = None, source_ref: Any = None, value: str | None = None, actor: str, entered_via: str, presence: str | None,
            purpose: str = "api") -> dict[str, Any]:
        info = self.store.add(name, source=source, hosts=hosts, expires_on=expires_on, source_ref=source_ref, value=value, actor=actor, entered_via=entered_via, presence=presence, purpose=purpose)
        shown = self.view(info)
        return {**shown, "key_status": shown["status"], "status": "ADDED"}

    # ---- rotating
    def rotate(self, name: str, *, value: str | None, hosts: Any = None, expires_on: Any = "unchanged", actor: str, entered_via: str, presence: str | None) -> dict[str, Any]:
        info = self.store.require(name)
        wanted = checked_hosts(hosts, info.purpose) if hosts else list(info.hosts)
        for machine in self.ssh_machines_using(name):
            if machine["host"] not in wanted:
                raise KeyInvalid(f"The SSH machine `{machine['machine_id']}` is reached at {machine['host']}, which would be outside the hosts for `{name}` ({', '.join(wanted)}), so nothing was changed. "
                                 f"Keep {machine['host']} among the hosts (--host {machine['host']}).")
        for connection in self.connections_using(name):
            host = connections_module.base_host(str(connection.get("base_url")))
            if host not in wanted:
                raise KeyInvalid(f"The connection `{connection['id']}` is at {host}, which would be outside the hosts for `{name}` ({', '.join(wanted)}), so nothing was changed. Keep {host} among the hosts "
                                 f"(--host {host}), or move that connection first (forgecommand models edit {connection['id']} --base-url ...).")
        config = self.settings.current().keys_openbao
        if config and name in {config.get("role_id_key"), config.get("secret_id_key")} and key_rules.openbao_host(config) not in wanted:
            raise KeyInvalid(f"The key store setting logs in with `{name}` at {key_rules.openbao_host(config)}, which would be outside the hosts ({', '.join(wanted)}), so nothing was changed. "
                             f"Keep {key_rules.openbao_host(config)} among the hosts.")
        was = info.current_version
        _info, version, new_hosts = self.store.begin_rotation(name, value=value, hosts=hosts, actor=actor, entered_via=entered_via, presence=presence)
        try:
            secret = (self.store.resolve_pending(name) if version != was else self.store.resolve(name)).value
            failures = self.prove_all(name, secret, version, wanted)
        except KeyUnavailable:
            self.store.discard_pending(name, version, actor=actor, why="the new value could not be read back")
            raise
        if failures:
            if version != was:
                self.store.discard_pending(name, version, actor=actor, why="it failed its proof: " + "; ".join(failures)[:200])
            raise RotationFailed(f"The new value for `{name}` was not switched in, because it failed its check: {'; '.join(failures)}. Nothing changed: the old key is still the one in use. "
                                 f"Check the new key with the provider, then run: forgecommand secrets rotate {name}", failures)
        done = self.store.commit_rotation(name, version, hosts=new_hosts, expires_on=expires_on, actor=actor, required_hosts=lambda connection: self._hosts_in_use(connection, name))
        proved = [item["id"] for item in self.connections_using(name)] + [f"SSH machine {item['machine_id']}" for item in self.ssh_machines_using(name)]
        notes = [] if proved or (config and name in {config.get("role_id_key"), config.get("secret_id_key")}) else \
            [f"No connection uses `{name}` yet, so the new value was not checked against any provider. Add one: forgecommand models add hosted-api-one --kind hosted-api --key {name} (and its --api, --base-url and --model)."]
        shown = self.view(done)
        return {**shown, "key_status": shown["status"], "status": "ROTATED", "was_version": was, "hosts_changed": new_hosts is not None, "proved": proved, "notes": notes}

    # ---- testing
    def test(self, name: str, *, actor: str) -> dict[str, Any]:
        """Read the key now and, for each connection that uses it, make the one small model-list call.  A key the provider accepts again is no longer marked refused."""
        info = self.store.require(name)
        resolved = self.store.resolve(name, purpose=info.purpose)
        report: list[dict[str, Any]] = []
        for machine in self.ssh_machines_using(name):
            try:
                self._prove_ssh(machine["machine_id"], resolved.value)
                report.append({"connection": f"SSH machine {machine['machine_id']}", "ok": True, "model_found": None, "words": "the machine accepted the key and its worker said hello"})
            except Exception as exc:  # noqa: BLE001
                report.append({"connection": f"SSH machine {machine['machine_id']}", "ok": False, "model_found": None, "words": cause_of(exc)})
        off = self.cloud_off_words()
        for connection in self.connections_using(name):
            spec = hosted_api.HostedSpec.from_connection(connection)
            if info.purpose != "api":
                report.append({"connection": connection["id"], "ok": False, "model_found": None, "words": self.store._purpose_words(info, "api") + ". Nothing was sent."})
                continue
            if off is not None:
                report.append({"connection": connection["id"], "ok": False, "model_found": None, "words": off})
                continue
            try:
                listing = hosted_api.prove(spec, self.store, resolved.value, resolved.version_id, hosts=info.hosts, **self._seams())
                report.append({"connection": connection["id"], "ok": True, "model_found": listing.found, "words": "the key was accepted" + ("" if listing.found else f", but the model {spec.model} was not in the list the provider returned")})
            except hosted_api.RefusedKey:
                self.store.mark_refused(name, resolved.version_id)
                report.append({"connection": connection["id"], "ok": False, "model_found": None, "words": cause_of(hosted_api.RefusedKey("", name, resolved.version_id))})
            except StructuredAgentError as exc:
                report.append({"connection": connection["id"], "ok": False, "model_found": None, "words": cause_of(exc)})
        ok = all(item["ok"] for item in report)
        cleared = ok and bool(report) and self.store.clear_refused(name, actor=actor)
        return {"name": name, "source": info.source, "version": resolved.version_id, "readable": True, "recorded_version": info.current_version, "connections": report, "ok": ok, "cleared": cleared,
                "unrecorded_change": info.source == "systemd" and info.current_version != resolved.version_id}

    # ---- removing
    def remove(self, name: str, *, actor: str, page: bool = False) -> dict[str, Any]:
        """Delete a key.  Every user of the key is looked at (model, tool-server and assessment connections, SSH machines, the key store setting) and the key is refused while any uses it;
        if the stored settings or machine records cannot be read the removal is refused too (fail closed, ``KeyUsersUnknown``).  The check and the delete are one write transaction: a
        connection or SSH machine added or changed to name the key (also one write transaction, which checks the key inside it) is either saved first, and then the key is refused, or comes
        second and is refused because the key is gone (S5).  ``page`` words the refusal for the Admin page rather than the command line."""
        self.store.require(name)

        def nothing_uses(connection: Any) -> None:
            users = self.users(name, connection, strict=True)
            if users:
                raise StoredKeyError(self.in_use_words(name, users, page=page, connection=connection))
        return {"status": "REMOVED", **self.store.remove(name, actor=actor, before_delete=nothing_uses)}

    def in_use_words(self, name: str, users: Sequence[str], *, page: bool = False, connection: Any | None = None) -> str:
        """Why a key in use is not removed, and the fix."""
        them = "it" if len(users) == 1 else "them"
        first = self.connections_using(name, connection)
        if page:
            return (f"The stored key `{name}` is used by {', '.join(users)}, so it was not removed. Removing it would leave {'that' if len(users) == 1 else 'those'} without a key. "
                    f"Change {them} to another key, or remove {them} on this page first, then remove the key. Nothing was changed.")
        if first:
            fix = f"(example: forgecommand models edit {first[0]['id']} --key other-key), naming another stored key"
        elif users and users[0].startswith("the tool server"):
            fix = "forgecommand mcp list, then (example: forgecommand mcp edit tool-one --key other-key), naming the tool server and another stored key"
        elif users and users[0].startswith("the assessment connection"):
            fix = "forgecommand assessments list, then change that connection to another key"
        elif users and users[0].startswith("the SSH machine"):
            fix = "(example: forgecommand ssh-machine change --machine-id machine-one --key other-key), naming the SSH machine and another stored key"
        else:
            fix = "forgecommand secrets store clear"
        return (f"The stored key `{name}` is used by {', '.join(users)}, so it was not removed. Move {them} to another key or remove "
                f"{them} first (for example: {fix}), then run: forgecommand secrets remove {name}. Nothing was changed.")

    # ---- a hosted connection's identity, for the steps of "Connect an assistant" (FC-ASSIST-KEY AK2a, S4)
    def connection_identity(self, connection: Mapping[str, Any]) -> dict[str, Any]:
        """What a hosted connection is, as far as a step that sends something to the provider must not change under the person: the API, the address, the model, the key's name and the
        key's current version (None: the key is not stored).  Never a value."""
        if connection.get("kind") != HOSTED_KIND:
            raise StoredKeyError(f"`{connection.get('id')}` is not a hosted API connection, so it has no key to look at. Nothing was sent.")
        name = str(connection.get("key"))
        try:
            info = self.store.get(name)
        except Exception:  # noqa: BLE001 - an unreadable key table is "not known", which no digest ever matches
            info = None
        return {"api": str(connection.get("api")), "base_url": hosted_api.normalised_base_url(str(connection.get("base_url"))), "model": str(connection.get("model")), "key": name,
                "key_version": None if info is None else info.current_version}

    @staticmethod
    def _identity_digest(identity: Mapping[str, Any]) -> str:
        return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    def connection_digest(self, connection: Mapping[str, Any]) -> str:
        """The digest of ``connection_identity``: given back by ``admin.models.add``, carried by the steps after it as ``expected_connection``."""
        return self._identity_digest(self.connection_identity(connection))

    def connection_changed(self, connection: Mapping[str, Any] | None, *, expected: Any = None, consented_host: Any = None, connection_id: str = "") -> str | None:
        """None when the stored connection is still the one the person reviewed (or when nothing was said about what was reviewed: the command line and the older pages), else the plain
        refusal, which starts "Something changed, review it:" and says what differs.  Never a key value."""
        if expected is None and consented_host is None:
            return None
        label = f"`{connection_id or (connection or {}).get('id')}`"
        if connection is None:
            return f"Something changed, review it: the connection {label} is not there any more. Nothing was sent."
        try:
            identity = self.connection_identity(connection)
        except StoredKeyError as exc:
            return f"Something changed, review it: {exc}"
        differs: list[str] = []
        if expected is not None and self._identity_digest(identity) != expected:
            version = identity["key_version"]
            differs.append(f"the connection {label} is no longer the one you reviewed (it is now {identity['api']} at {identity['base_url']}, model {identity['model']}, "
                           f"key `{identity['key']}`, {'version ' + version if version else 'a key that is not stored'})")
        host = connections_module.base_host(identity["base_url"])
        if consented_host is not None and host != str(consented_host).strip().lower():
            differs.append(f"it is now at the host {host}, which is not the host you agreed to ({str(consented_host)[:80]})")
        if not differs:
            return None
        return "Something changed, review it: " + "; ".join(differs) + ". Nothing was sent. Reload the page and look at the connection again before going on."

    # ---- a hosted connection's own test (forgecommand models test ID)
    def test_connection(self, connection: Mapping[str, Any]) -> dict[str, Any]:
        """One model-list call with the connection's key: "found, and the key was accepted".  Nothing is asked of any model."""
        spec = hosted_api.HostedSpec.from_connection(connection)
        base = {"id": connection["id"], "asked_a_model": False, "key": spec.key}
        off = self.cloud_off_words()
        if off is not None:
            return {**base, "ok": False, "found": None, "words": f"A hosted API is a cloud route: {off}. Turn cloud connections on at the workstation to test it: forgecommand settings set cloud.connections on"}
        resolved = None
        try:
            resolved = self.store.resolve(spec.key, host=spec.host)
            listing = hosted_api.prove(spec, self.store, resolved.value, resolved.version_id, hosts=self.store.require(spec.key).hosts, **self._seams())
        except hosted_api.RefusedKey:
            if resolved is not None:
                self.store.mark_refused(spec.key, resolved.version_id)
            return {**base, "ok": False, "found": None, "words": f"The provider refused the stored key `{spec.key}`. Replace it: forgecommand secrets rotate {spec.key}"}
        except KeyUnavailable as exc:
            return {**base, "ok": False, "found": None, "words": str(exc)}
        except StructuredAgentError as exc:
            return {**base, "ok": False, "found": None, "words": f"{exc}"}
        words = (f"Found, and the key was accepted: the provider lists the model {spec.model}." if listing.found else
                 f"The key was accepted, but the model {spec.model} was not in the list the provider returned. Check the model name: forgecommand models edit {connection['id']} --model ...")
        return {**base, "ok": listing.found, "found": listing.found, "key_accepted": True, "key_version": listing.version, "words": words}

    # ---- the Admin page entry
    def attempts_left(self, account_id: str) -> int:
        return max(0, ENTRY_LIMIT_PER_HOUR - self.store.entry_attempts(account_id))

    def admin_entry_gate(self, *, account: Mapping[str, Any], session: Mapping[str, Any] | None, code: Any, credentials: cred.Credentials, removing: bool = False) -> str:
        """The narrowest proof of presence the code supports.  Returns what was used (``authenticator-code`` or ``recent-sign-in``) or raises a plain refusal.

        * the setting ``keys.admin_entry`` must be on (only the workstation turns it on);
        * the request must come from a person's own sign-in (a password sign-in or a single-sign-on one), never from a device token;
        * a password account proves presence with its current authenticator code (an account without an authenticator cannot enter a key here);
        * a single-sign-on account proves it with a sign-in that is at most five minutes old;
        * at most five attempts per account per hour, counted whether or not they are accepted."""
        enter, entering, entered = ("remove", "Removing", "removed") if removing else ("enter", "Entering", "entered")      # (the same proof, worded for what is being done)
        record = self.settings.current()
        if not record.keys_admin_entry:
            raise StoredKeyError(f"{entering} a key on the Admin page is turned off. A key is {entered} at the workstation (forgecommand secrets {'remove' if removing else 'add or rotate'}), or an administrator at the workstation can turn "
                                 f"this page entry on: {ADMIN_ENTRY_ON}. Nothing was changed.")
        if session is None:
            raise StoredKeyError(f"A key can be {entered} on the Admin page only by an administrator who has signed in as a person (with a password, or through the identity provider), not from a device "
                                 f"token. Sign in on this page, or {enter} the key at the workstation: forgecommand secrets {'remove' if removing else 'add'}. Nothing was changed.")
        with self._attempts:
            if self.store.entry_attempts(str(account["account_id"])) >= ENTRY_LIMIT_PER_HOUR:
                raise KeyRateLimited(f"There have been {ENTRY_LIMIT_PER_HOUR} attempts to {enter} a key from this account in the last hour, which is the limit. Nothing was changed. Wait an hour, or {enter} the "
                                     f"key at the workstation (forgecommand secrets {'remove' if removing else 'add'}).")
            self.store.note_attempt(str(account["account_id"]), "REFUSED")    # counted first; an accepted attempt does not undo it
        method = str(session.get("method") or "")
        if method == "oidc":
            created = cred._parse(session.get("created_at"))
            if created is None or (self._clock() - created) > timedelta(minutes=RECENT_SIGN_IN_MINUTES):
                raise StoredKeyError(f"To {enter} a key here, sign in again through the identity provider and {enter} it within {RECENT_SIGN_IN_MINUTES} minutes of signing in (this sign-in is older). "
                                     "Nothing was changed.")
            return "recent-sign-in"
        try:
            credentials.verify_authenticator_code(str(account["account_id"]), code)
        except cred.CodeNeeded:
            raise StoredKeyError(f"To {enter} a key on the Admin page you prove you are present with your authenticator code, and this account has no authenticator. Turn one on on your account page, "
                                 f"or {enter} the key at the workstation (forgecommand secrets {'remove' if removing else 'add'}). Nothing was changed.") from None
        except cred.WrongCredentials:
            raise StoredKeyError(f"That authenticator code was not accepted (a code can be used once; wait for the next one). {cred.CODE_CLOCK_HINT}. Nothing was changed.") from None
        except cred.CredentialError:
            raise StoredKeyError(f"Your authenticator could not be checked right now, so no key was {entered}. Nothing was changed.") from None
        return "authenticator-code"
